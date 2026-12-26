import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { _internal } from "./index.mjs";

function makeJsonResponse(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

function testBeijingTimeAndSchedule() {
  // 2026-12-26 16:00:00Z = 2026-12-27 00:00:00+08:00
  const utc = Date.parse("2026-12-26T16:00:00.000Z");
  assert.equal(_internal.beijingDay(utc), "2026-12-27");
  assert.equal(_internal.beijingDay(utc - 1000), "2026-12-26");
  assert.equal(_internal.msUntilNextCheckinAt("00:05", utc), 5 * 60_000);
  assert.equal(_internal.msUntilNextCheckinAt("00:05", utc + 5 * 60_000), 24 * 3600_000);
  assert.equal(_internal.isBeforeTodayTarget("00:05", utc + 60_000), true);
  assert.equal(_internal.isBeforeTodayTarget("00:05", utc + 5 * 60_000), false);
  assert.equal(_internal.nextBeijingMidnightMs(utc + 1000), utc + 24 * 3600_000);
}

function testAccountSelectionAndDedup() {
  const now = Date.parse("2026-12-26T04:00:00.000Z"); // 2026-12-26 12:00+08:00
  const opts = _internal.normalizeOptions({ retryBackoffMs: 30 * 60_000 });
  const logins = [
    { agent: "plugin:workbuddy", user: "enabled-user", on: true, home: "workbuddy#on" },
    { agent: "plugin:workbuddy", user: "off-due", home: "workbuddy" },
    { agent: "plugin:workbuddy", user: "off-native-done", home: "workbuddy#done" },
    { agent: "plugin:workbuddy-ai", user: "ai-off-due", home: "workbuddy-ai#off" },
    { agent: "plugin:workbuddy-ai", user: "ai-off-held", home: "workbuddy-ai#held" },
    { agent: "plugin:trae-cn", user: "other-plugin", home: "trae-cn" },
  ];
  const pluginAuth = {
    workbuddy: { type: "oauth", access: "tok-cn", uid: "u1", domain: "www.workbuddy.cn", expires: now + 3600_000 },
    "workbuddy-ai#off": { type: "oauth", access: "tok-ai", uid: "u2", domain: "www.workbuddy.ai", expires: now + 3600_000 },
    "workbuddy-ai#held": { type: "oauth", access: "tok-held", uid: "u3", domain: "www.workbuddy.ai", expires: now + 3600_000 },
  };
  const pluginCheckin = {
    "workbuddy|workbuddy#done": { day: "2026-12-26", outcome: "claimed", credit: 100 },
  };
  const ownState = {
    "workbuddy-ai|workbuddy-ai#held": {
      day: "2026-12-26",
      at: "2026-12-26T00:06:00.000+08:00",
      outcome: "failed",
      until: _internal.nextBeijingMidnightMs(now),
    },
  };
  const settings = {
    workbuddyCheckin: true,
    pluginCheckins: { "workbuddy-ai": true },
  };
  const providersData = {
    providers: [{ id: "workbuddy-ai", proxy: "http://127.0.0.1:7890" }],
  };

  const targets = _internal.collectDisabledAccounts({
    loginsData: logins,
    pluginAuth,
    settings,
    providersData,
    pluginCheckin,
    ownState,
    options: opts,
    now,
  });

  assert.deepEqual(
    targets.map((t) => t.key),
    ["workbuddy|workbuddy", "workbuddy-ai|workbuddy-ai#off"],
  );
  assert.equal(targets[0].proxy, "");
  assert.equal(targets[1].proxy, "http://127.0.0.1:7890");
}

function testMaskSecrets() {
  const token = "secret-access-token-123456";
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature";
  const masked = _internal.maskSecrets(`Bearer ${token} failed with ${jwt} and ${token}`, token);
  assert.ok(!masked.includes(token));
  assert.ok(!masked.includes("eyJhbGci"));
  assert.ok(masked.includes("Bearer …"));
}

async function testCheckinOutcomesAndProxy() {
  const calls = [];
  const fakeFetch = async (url, init) => {
    calls.push({ url, proxy: init.proxy || "", ua: init.headers["User-Agent"] });
    if (url.endsWith("/checkin-activity-status")) {
      return makeJsonResponse({ code: 0, data: { active: true, today_checked_in: false } });
    }
    if (url.endsWith("/daily-checkin")) {
      return makeJsonResponse({ code: 0, data: { credit: 100, streak_days: 5 } });
    }
    throw new Error(`unexpected ${url}`);
  };
  const r1 = await _internal.checkinAccount(
    _internal.SITES["workbuddy-ai"],
    { access: "tok-test-123", uid: "uid-1", domain: "www.workbuddy.ai" },
    { proxy: "http://127.0.0.1:7890", fetchImpl: fakeFetch, waits: [0, 0], platform: "win32" },
  );
  assert.deepEqual(r1, { outcome: "claimed", credit: 100, streak: 5 });
  assert.equal(calls.length, 2);
  assert.equal(calls[0].proxy, "http://127.0.0.1:7890");
  assert.ok(calls[0].ua.includes("WorkBuddyAI/5.12.5 workbuddy-ai/5.12.5"));

  // 安全拦截应锁定到次日北京零点
  const fixedNow = Date.parse("2026-12-26T04:00:00.000Z");
  const blockedFetch = async () =>
    makeJsonResponse({ code: 50001, msg: "This check-in was blocked for security reasons." }, 403);
  const r2 = await _internal.checkinAccount(
    _internal.SITES.workbuddy,
    { access: "tok-test-456", uid: "uid-2", domain: "www.workbuddy.cn" },
    { fetchImpl: blockedFetch, waits: [0, 0], now: () => fixedNow },
  );
  assert.equal(r2.outcome, "failed");
  assert.equal(r2.until, _internal.nextBeijingMidnightMs(fixedNow));

  // 1001 => done
  const doneFetch = async () => makeJsonResponse({ code: 1001, msg: "already checked in" }, 200);
  const r3 = await _internal.checkinAccount(
    _internal.SITES.workbuddy,
    { access: "tok-test-789", uid: "uid-3" },
    { fetchImpl: doneFetch, waits: [0, 0] },
  );
  assert.deepEqual(r3, { outcome: "done" });

  // 端到端临时目录运行 & 幂等验证（第二次跑不再发请求）
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "wb-off-checkin-"));
  try {
    fs.writeFileSync(
      path.join(tmpDir, "logins.json"),
      JSON.stringify([
        { agent: "plugin:workbuddy", user: "u-off", home: "workbuddy#off" },
        { agent: "plugin:workbuddy", user: "u-on", on: true, home: "workbuddy#on" },
      ]),
    );
    fs.writeFileSync(
      path.join(tmpDir, "plugin-auth.json"),
      JSON.stringify({
        "workbuddy#off": {
          type: "oauth",
          access: "fake-token-abc",
          uid: "uid-off",
          domain: "www.workbuddy.cn",
          expires: fixedNow + 86400_000,
        },
      }),
    );
    fs.writeFileSync(path.join(tmpDir, "settings.json"), JSON.stringify({ workbuddyCheckin: true }));
    fs.writeFileSync(path.join(tmpDir, "providers.json"), JSON.stringify({ providers: [] }));
    fs.writeFileSync(path.join(tmpDir, "plugin-checkin.json"), JSON.stringify({}));

    let hitCount = 0;
    const mockFetch = async (url) => {
      hitCount++;
      if (url.endsWith("/checkin-activity-status")) {
        return makeJsonResponse({ code: 0, data: { active: true, today_checked_in: false } });
      }
      return makeJsonResponse({ code: 0, data: { credit: 100, streak_days: 1 } });
    };
    const opts = _internal.normalizeOptions({ configDir: tmpDir, accountDelayMs: 0 });
    const logs = [];
    const pass1 = await _internal.runCheckinPass({ options: opts, reason: "startup", fetchImpl: mockFetch, now: () => fixedNow, log: (m) => logs.push(m) });
    assert.equal(pass1.results.length, 1);
    assert.equal(pass1.results[0].outcome, "claimed");
    assert.equal(hitCount, 2);

    const pass2 = await _internal.runCheckinPass({ options: opts, reason: "interval", fetchImpl: mockFetch, now: () => fixedNow + 60_000, log: (m) => logs.push(m) });
    assert.equal(pass2.skipped, "none_due");
    assert.equal(hitCount, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

testBeijingTimeAndSchedule();
testAccountSelectionAndDedup();
testMaskSecrets();
await testCheckinOutcomesAndProxy();
console.log("PASS: all checks succeeded");
