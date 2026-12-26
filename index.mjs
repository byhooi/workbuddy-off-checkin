import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const PLUGIN_ID = "workbuddy-off-checkin";
const BJ_OFFSET_MS = 8 * 3600_000;
const DAY_MS = 24 * 3600_000;
const DEFAULT_LOCK_STALE_MS = 10 * 60_000;
const DEFAULT_EXPIRED_BACKOFF_MS = 6 * 3600_000;
const DEFAULT_RETRY_WAITS_MS = [2000, 4000];
const DEFAULT_REQUEST_TIMEOUT_MS = 20_000;
const MAX_PAST_DAYS = 14;

const CHECKIN_BLOCKED_RE = /blocked for security/i;
const CHECKIN_PATHS = new Set([
  "/v2/billing/meter/checkin-activity-status",
  "/v2/billing/meter/daily-checkin",
]);
const RESOURCE_PATHS = new Set([
  "/billing/meter/get-user-resource-summary",
]);
const CLOUD_HOSTED_RE = [
  /^[a-z0-9-]+\.sso\.copilot\.tencent\.com$/,
  /^[a-z0-9-]+\.copilot\.qq\.com$/,
  /^[a-z0-9-]+\.sso\.codebuddy\.cn$/,
];
const IOA_HOSTS = new Set([
  "tencent.sso.copilot.tencent.com",
  "tencent.sso.codebuddy.cn",
]);

// 与 @magpie-community/opencode-workbuddy-auth 0.2.91 保持一致
const SITES = {
  workbuddy: {
    id: "workbuddy",
    name: "WorkBuddy",
    endpoint: "https://copilot.tencent.com",
    app: "5.13.2",
    appName: "WorkBuddy",
    electron: { name: "WorkBuddy", chrome: "138.0.7204.251", version: "37.10.3" },
    billingLanguage: "zh",
  },
  "workbuddy-ai": {
    id: "workbuddy-ai",
    name: "WorkBuddy AI",
    endpoint: "https://www.workbuddy.ai",
    app: "5.12.5",
    appName: "workbuddy-ai",
    electron: { name: "WorkBuddyAI", chrome: "138.0.7204.251", version: "37.10.3" },
    billingLanguage: "en",
  },
};

const SETTLED_OUTCOMES = new Set([
  "claimed",
  "done",
  "ineligible",
  "inactive",
  "captcha",
  "action_required",
]);

const DEFAULT_OPTIONS = {
  enabled: true,
  checkinAt: "00:05",
  providers: ["workbuddy", "workbuddy-ai"],
  startupDelayMs: 15_000,
  checkIntervalMs: 30 * 60_000,
  retryBackoffMs: 30 * 60_000,
  accountDelayMs: 1500,
  respectNativeSwitch: true,
  dryRun: false,
  skipAccounts: [],
  configDir: "",
  stateFile: "",
};

function resolveConfigDir(options = {}) {
  if (typeof options.configDir === "string" && options.configDir.trim()) {
    return options.configDir.trim();
  }
  const envDir = process.env.MAGPIE_CONFIG_DIR;
  if (envDir && envDir.trim()) return envDir.trim();
  const xdg = process.env.XDG_CONFIG_HOME;
  if (xdg && xdg.trim()) return path.join(xdg.trim(), "magpie");
  return path.join(os.homedir(), ".config", "magpie");
}

function readJsonSafe(filePath, fallback = null) {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return fallback;
  }
}

function writeJsonAtomic(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
  fs.renameSync(tmp, filePath);
}

function beijingDay(now = Date.now()) {
  return new Date(now + BJ_OFFSET_MS).toISOString().slice(0, 10);
}

function beijingIso(now = Date.now()) {
  const d = new Date(now + BJ_OFFSET_MS);
  return d.toISOString().replace("Z", "+08:00");
}

function nextBeijingMidnightMs(now = Date.now()) {
  return (Math.floor((now + BJ_OFFSET_MS) / DAY_MS) + 1) * DAY_MS - BJ_OFFSET_MS;
}

function parseCheckinAt(value) {
  const raw = typeof value === "string" ? value.trim() : "";
  const m = /^([01]?\d|2[0-3]):([0-5]\d)$/.exec(raw);
  if (!m) return { hour: 0, minute: 5, text: "00:05" };
  const hour = Number(m[1]);
  const minute = Number(m[2]);
  return {
    hour,
    minute,
    text: `${String(hour).padStart(2, "0")}:${String(minute).padStart(2, "0")}`,
  };
}

function msUntilNextCheckinAt(checkinAt, now = Date.now()) {
  const { hour, minute } = parseCheckinAt(checkinAt);
  const bjNow = now + BJ_OFFSET_MS;
  const bjDayStart = Math.floor(bjNow / DAY_MS) * DAY_MS;
  let targetBj = bjDayStart + hour * 3600_000 + minute * 60_000;
  if (targetBj <= bjNow) targetBj += DAY_MS;
  return Math.max(1000, targetBj - bjNow);
}

function isBeforeTodayTarget(checkinAt, now = Date.now()) {
  const { hour, minute } = parseCheckinAt(checkinAt);
  const bjNow = now + BJ_OFFSET_MS;
  const bjDayStart = Math.floor(bjNow / DAY_MS) * DAY_MS;
  const targetBj = bjDayStart + hour * 3600_000 + minute * 60_000;
  return bjNow < targetBj;
}

function maskSecrets(text, accessToken = "") {
  let out = String(text ?? "");
  if (accessToken && accessToken.length >= 8) {
    out = out.split(accessToken).join("…");
  }
  out = out
    .replace(/\beyJ[\w-]{6,}\.[\w-]{6,}\.[\w-]*/g, "…")
    .replace(/\b(bearer)\s+[^\s"',;]+/gi, "$1 …");
  if (out.length > 220) out = out.slice(0, 220).trimEnd() + "…";
  return out;
}

function checkinAgent(site, platform = process.platform) {
  const e = site.electron;
  const app = site.app;
  const osToken =
    platform === "darwin" ? "Macintosh; Intel Mac OS X 10_15_7" : "Windows NT 10.0; Win64; x64";
  const names =
    e.name.toLowerCase() === site.appName.toLowerCase()
      ? `${e.name}/${app}`
      : `${e.name}/${app} ${site.appName}/${app}`;
  return `Mozilla/5.0 (${osToken}) AppleWebKit/537.36 (KHTML, like Gecko) ${names} Chrome/${e.chrome} Electron/${e.version} Safari/537.36`;
}

function endpointOf(site, auth) {
  const d = typeof auth?.domain === "string" ? auth.domain.trim().toLowerCase() : "";
  if (!d || IOA_HOSTS.has(d) || auth?.source === "key") return site.endpoint;
  return CLOUD_HOSTED_RE.some((re) => re.test(d)) ? `https://${d}` : site.endpoint;
}

function domainOf(site, auth) {
  return auth?.domain || new URL(site.endpoint).host;
}

function enterpriseHeaders(auth) {
  const id = typeof auth?.enterpriseId === "string" ? auth.enterpriseId.trim() : "";
  return id ? { "X-Enterprise-Id": id, "X-Tenant-Id": id } : {};
}

function isNativeSwitchOn(settings, provider) {
  if (!settings || typeof settings !== "object") return true;
  if (provider === "workbuddy") {
    if (typeof settings.pluginCheckins?.workbuddy === "boolean") {
      return settings.pluginCheckins.workbuddy;
    }
    return Boolean(settings.workbuddyCheckin);
  }
  if (typeof settings.pluginCheckins?.[provider] === "boolean") {
    return settings.pluginCheckins[provider];
  }
  return true;
}

function isAccountInCheckinOff(settings, key, account) {
  const list = settings?.checkinOff;
  if (!Array.isArray(list)) return false;
  return list.includes(key) || list.includes(account.home) || list.includes(account.user);
}

function shouldSkipRecord(record, today, now, retryBackoffMs) {
  if (!record || typeof record !== "object") return { skip: false, reason: "" };
  if (record.day !== today) return { skip: false, reason: "" };
  if (SETTLED_OUTCOMES.has(record.outcome) && !record.again) {
    return { skip: true, reason: `already:${record.outcome}` };
  }
  if (record.outcome === "failed") {
    const until = Number(record.until);
    if (Number.isFinite(until) && until > now) {
      return { skip: true, reason: `held_until:${new Date(until).toISOString()}` };
    }
    const atMs = Date.parse(record.at || "");
    if (Number.isFinite(atMs) && now - atMs < retryBackoffMs) {
      return { skip: true, reason: "backoff" };
    }
  }
  return { skip: false, reason: "" };
}

function getProviderProxies(providersData) {
  const out = {};
  const list = Array.isArray(providersData?.providers) ? providersData.providers : [];
  for (const p of list) {
    if (p?.id && typeof p.proxy === "string" && p.proxy.trim()) {
      out[p.id] = p.proxy.trim();
    }
  }
  return out;
}

function collectDisabledAccounts({
  loginsData,
  pluginAuth,
  settings,
  providersData,
  pluginCheckin,
  ownState,
  options,
  now = Date.now(),
}) {
  const today = beijingDay(now);
  const allowed = new Set(Array.isArray(options.providers) ? options.providers : ["workbuddy", "workbuddy-ai"]);
  const skipSet = new Set(Array.isArray(options.skipAccounts) ? options.skipAccounts : []);
  const logins = Array.isArray(loginsData) ? loginsData : Array.isArray(loginsData?.logins) ? loginsData.logins : [];
  const proxies = getProviderProxies(providersData);
  const targets = [];

  for (const login of logins) {
    const agent = typeof login?.agent === "string" ? login.agent : "";
    if (!agent.startsWith("plugin:")) continue;
    const provider = agent.slice("plugin:".length);
    if (!SITES[provider] || !allowed.has(provider)) continue;

    // 核心职责：只接管未启用账号；已启用账号交给 Magpie 原生自动签到
    if (login.on === true) continue;
    if (login.lapsed === true) continue;

    const home = typeof login.home === "string" ? login.home : "";
    if (!home) continue;
    const key = `${provider}|${home}`;
    const user = typeof login.user === "string" && login.user ? login.user : home;

    if (skipSet.has(home) || skipSet.has(user) || skipSet.has(key)) continue;
    if (options.respectNativeSwitch && !isNativeSwitchOn(settings, provider)) continue;
    if (isAccountInCheckinOff(settings, key, login)) continue;

    const nativeCheck = shouldSkipRecord(pluginCheckin?.[key], today, now, options.retryBackoffMs);
    if (nativeCheck.skip) continue;

    const ownCheck = shouldSkipRecord(ownState?.[key], today, now, options.retryBackoffMs);
    if (ownCheck.skip) continue;

    const auth = pluginAuth?.[home];
    if (!auth || auth.type !== "oauth" || !auth.access) {
      targets.push({
        key,
        provider,
        site: SITES[provider],
        user,
        home,
        proxy: proxies[provider] || "",
        auth: null,
        skipReason: "missing_oauth",
      });
      continue;
    }

    if (Number.isFinite(Number(auth.expires)) && Number(auth.expires) > 0 && Number(auth.expires) <= now) {
      targets.push({
        key,
        provider,
        site: SITES[provider],
        user,
        home,
        proxy: proxies[provider] || "",
        auth: null,
        skipReason: "token_expired",
      });
      continue;
    }

    targets.push({
      key,
      provider,
      site: SITES[provider],
      user,
      home,
      proxy: proxies[provider] || "",
      auth,
      skipReason: "",
    });
  }

  return targets;
}

async function meterRequest(site, auth, apiPath, { body = {}, proxy = "", fetchImpl = fetch, timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS, platform = process.platform } = {}) {
  const userAgent = CHECKIN_PATHS.has(apiPath) ? checkinAgent(site, platform) : `WorkBuddy/${site.app}`;
  const langHeader = RESOURCE_PATHS.has(apiPath) && site.billingLanguage ? { "Accept-Language": site.billingLanguage } : {};
  const init = {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
      "User-Agent": userAgent,
      Authorization: `Bearer ${auth.access}`,
      "X-User-Id": auth.uid ?? "",
      "X-Domain": domainOf(site, auth),
      "X-Product": "SaaS",
      "X-IDE-Type": "WorkBuddy",
      ...langHeader,
      ...enterpriseHeaders(auth),
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  };
  if (proxy) init.proxy = proxy;

  const res = await fetchImpl(endpointOf(site, auth) + apiPath, init);
  const raw = await res.text();
  let env = {};
  let parsed = true;
  try {
    env = JSON.parse(raw) ?? {};
  } catch {
    parsed = false;
  }

  if (res.ok && !parsed) {
    const unreadable = maskSecrets(raw.trim().slice(0, 120) || "(empty)", auth.access);
    throw Object.assign(new Error(`unreadable reply ${unreadable}`), {
      status: res.status,
      code: 0,
      unreadable: true,
    });
  }

  const code = Number.parseInt(env.code, 10) || 0;
  const meta = {
    status: res.status,
    code,
    invalidToken: res.status === 401 && /invalid_token/i.test(res.headers.get("www-authenticate") ?? ""),
  };
  const makeErr = (msg) => Object.assign(new Error(maskSecrets(msg, auth.access)), meta);

  if (!res.ok) {
    const field = (v) => (typeof v === "string" && v.trim() ? v : "");
    let more = field(env.message) || field(env.error?.message) || (parsed ? "" : raw.trim().slice(0, 16384));
    if (more && /^\s*</.test(more)) {
      more = more.replace(/<(script|style)[^>]*>[\s\S]*?<\/\1>/gi, " ").replace(/<[^>]*>/g, " ");
    }
    more = more.replace(/\s+/g, " ").trim();
    if (code) throw makeErr(env.msg || (more ? `error ${code}: ${more}` : `error ${code}`));
    if (env.msg) throw makeErr(env.msg);
    throw makeErr(more || `HTTP ${res.status}`);
  }

  if (code) throw makeErr(env.msg || `error ${code}`);
  return env.data ?? null;
}

function classifyVendorRefusal(err, now = Date.now()) {
  const message = maskSecrets(err?.message || `HTTP ${err?.status || "error"}`);
  const out = { outcome: "failed", message };
  if (CHECKIN_BLOCKED_RE.test(message)) {
    out.until = nextBeijingMidnightMs(now);
  }
  return out;
}

async function checkinAccount(site, auth, { proxy = "", fetchImpl = fetch, waits = DEFAULT_RETRY_WAITS_MS, sleepImpl = (ms) => new Promise((r) => setTimeout(r, ms)), now = Date.now, platform = process.platform } = {}) {
  const reqOpts = { proxy, fetchImpl, platform };
  let status;
  try {
    status = await meterRequest(site, auth, "/v2/billing/meter/checkin-activity-status", reqOpts);
  } catch (e) {
    if (e?.code === 1001) return { outcome: "done" };
    if (typeof e?.status === "number") return classifyVendorRefusal(e, now());
    throw e;
  }

  if (!status?.active) return { outcome: "inactive" };
  if (status.today_checked_in ?? status.todayCheckedIn) {
    const credit = Number(status.today_credit ?? status.daily_credit);
    return {
      outcome: "done",
      ...(Number.isFinite(credit) && credit > 0 ? { credit } : {}),
    };
  }

  for (let attempt = 0; ; attempt++) {
    try {
      const got = await meterRequest(site, auth, "/v2/billing/meter/daily-checkin", reqOpts);
      const credit = Number(got?.credit);
      const streak = Number(got?.streak_days);
      return {
        outcome: "claimed",
        ...(Number.isFinite(credit) && credit > 0 ? { credit } : {}),
        ...(Number.isFinite(streak) && streak > 0 ? { streak } : {}),
        ...(got?.message ? { message: maskSecrets(String(got.message), auth.access) } : {}),
      };
    } catch (e) {
      if (e?.code === 1001) return { outcome: "done" };
      if (e?.code === 1002) return { outcome: "ineligible", message: maskSecrets(e.message, auth.access) };
      if (e?.code === 1003) return { outcome: "inactive", message: maskSecrets(e.message, auth.access) };
      if (e?.status === 401) {
        try {
          await meterRequest(site, auth, "/billing/meter/get-user-resource-summary", reqOpts);
          return { outcome: "ineligible", message: `${site.name}'s check-in takes ${site.name}'s own app` };
        } catch {
          return {
            outcome: "failed",
            message: maskSecrets(e.message || "unauthorized (401)", auth.access),
            until: Math.min(nextBeijingMidnightMs(now()), now() + DEFAULT_EXPIRED_BACKOFF_MS),
          };
        }
      }
      if (e?.unreadable) return { outcome: "failed", message: `check-in: ${maskSecrets(e.message, auth.access)}` };
      const transient = (e?.status >= 500 || e?.code === 10000) && !CHECKIN_BLOCKED_RE.test(e?.message || "");
      if (transient && attempt < waits.length) {
        if (waits[attempt] > 0) await sleepImpl(waits[attempt]);
        continue;
      }
      if (typeof e?.status === "number") return classifyVendorRefusal(e, now());
      throw e;
    }
  }
}

function updateStateEntry(state, key, day, result, now = Date.now()) {
  const prev = state[key];
  const past = Array.isArray(prev?.past) ? prev.past.slice() : [];
  if (prev?.day && prev.day !== day) {
    past.unshift({
      day: prev.day,
      outcome: prev.outcome,
      ...(prev.credit != null ? { credit: prev.credit } : {}),
      ...(prev.message ? { message: prev.message } : {}),
    });
  }
  const next = {
    day,
    at: beijingIso(now),
    outcome: result.outcome,
    ...(Number.isFinite(result.credit) && result.credit > 0 ? { credit: result.credit } : {}),
    ...(Number.isFinite(result.streak) && result.streak > 0 ? { streak: result.streak } : {}),
    ...(result.message ? { message: result.message } : {}),
    ...(Number.isFinite(result.until) ? { until: result.until } : {}),
    ...(result.outcome === "claimed" || result.outcome === "done"
      ? { claimed: beijingIso(now) }
      : prev?.claimed
        ? { claimed: prev.claimed }
        : {}),
    ...(past.length ? { past: past.slice(0, MAX_PAST_DAYS) } : {}),
  };
  state[key] = next;
  return next;
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e?.code === "EPERM";
  }
}

function acquireLock(lockPath, now = Date.now()) {
  fs.mkdirSync(path.dirname(lockPath), { recursive: true });
  for (let i = 0; i < 2; i++) {
    try {
      const fd = fs.openSync(lockPath, "wx", 0o600);
      fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, at: now }));
      fs.closeSync(fd);
      return true;
    } catch (e) {
      if (e?.code !== "EEXIST") return false;
      const existing = readJsonSafe(lockPath, null);
      const stale =
        !existing ||
        !Number.isFinite(existing.at) ||
        now - existing.at > DEFAULT_LOCK_STALE_MS ||
        (existing.pid && !isPidAlive(existing.pid));
      if (!stale) return false;
      try {
        fs.unlinkSync(lockPath);
      } catch {
        return false;
      }
    }
  }
  return false;
}

function releaseLock(lockPath) {
  try {
    fs.unlinkSync(lockPath);
  } catch {}
}

function normalizeOptions(raw) {
  const src = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const merged = { ...DEFAULT_OPTIONS, ...src };
  if (!Array.isArray(merged.providers)) merged.providers = DEFAULT_OPTIONS.providers;
  if (!Array.isArray(merged.skipAccounts)) merged.skipAccounts = [];
  merged.startupDelayMs = Math.max(0, Number(merged.startupDelayMs) || DEFAULT_OPTIONS.startupDelayMs);
  merged.checkIntervalMs = Math.max(60_000, Number(merged.checkIntervalMs) || DEFAULT_OPTIONS.checkIntervalMs);
  merged.retryBackoffMs = Math.max(60_000, Number(merged.retryBackoffMs) || DEFAULT_OPTIONS.retryBackoffMs);
  merged.accountDelayMs = Math.max(0, Number.isFinite(Number(merged.accountDelayMs)) ? Number(merged.accountDelayMs) : DEFAULT_OPTIONS.accountDelayMs);
  return merged;
}

function formatResult(target, result) {
  const label = `${target.provider}/${target.user}`;
  if (result.outcome === "claimed") {
    const bits = [result.credit ? `+${result.credit}` : "", result.streak ? `连签 ${result.streak} 天` : ""].filter(Boolean);
    return `${label} 签到成功${bits.length ? ` (${bits.join("，")})` : ""}`;
  }
  if (result.outcome === "done") {
    return `${label} 今日已签到${result.credit ? ` (+${result.credit})` : ""}`;
  }
  if (result.message) {
    return `${label}: ${result.outcome} (${result.message})`;
  }
  return `${label}: ${result.outcome}`;
}

async function runCheckinPass({
  options,
  reason = "schedule",
  fetchImpl = fetch,
  sleepImpl = (ms) => new Promise((r) => setTimeout(r, ms)),
  now = Date.now,
  log = (msg) => console.log(`[${PLUGIN_ID}] ${msg}`),
} = {}) {
  const cfgDir = resolveConfigDir(options);
  const statePath =
    typeof options.stateFile === "string" && options.stateFile.trim()
      ? options.stateFile.trim()
      : path.join(cfgDir, "workbuddy-off-checkin.json");
  const lockPath = `${statePath}.lock`;

  if (!options.enabled) return { skipped: "disabled", results: [] };

  if (reason === "daily_timer" || reason === "interval") {
    if (isBeforeTodayTarget(options.checkinAt, now())) {
      return { skipped: "before_target_time", results: [] };
    }
  }

  if (!acquireLock(lockPath, now())) {
    return { skipped: "locked", results: [] };
  }

  const results = [];
  try {
    const loginsData = readJsonSafe(path.join(cfgDir, "logins.json"), []);
    const pluginAuth = readJsonSafe(path.join(cfgDir, "plugin-auth.json"), {});
    const settings = readJsonSafe(path.join(cfgDir, "settings.json"), {});
    const providersData = readJsonSafe(path.join(cfgDir, "providers.json"), {});
    const pluginCheckin = readJsonSafe(path.join(cfgDir, "plugin-checkin.json"), {});
    const ownState = readJsonSafe(statePath, {}) || {};

    const targets = collectDisabledAccounts({
      loginsData,
      pluginAuth,
      settings,
      providersData,
      pluginCheckin,
      ownState,
      options,
      now: now(),
    });

    if (!targets.length) return { skipped: "none_due", results: [] };

    if (options.dryRun) {
      log(`dryRun (${reason}): 发现 ${targets.length} 个待签到未启用账号: ${targets.map((t) => `${t.provider}/${t.user}`).join(", ")}`);
      return { dryRun: true, results: targets.map((t) => ({ key: t.key, user: t.user, provider: t.provider, skipReason: t.skipReason })) };
    }

    const day = beijingDay(now());
    let stateChanged = false;

    for (let i = 0; i < targets.length; i++) {
      const target = targets[i];
      if (i > 0 && options.accountDelayMs > 0) {
        await sleepImpl(options.accountDelayMs);
      }

      if (target.skipReason === "missing_oauth") {
        const res = { outcome: "failed", message: "未找到有效的 OAuth 凭证", until: now() + options.retryBackoffMs };
        updateStateEntry(ownState, target.key, day, res, now());
        stateChanged = true;
        log(formatResult(target, res));
        results.push({ key: target.key, ...res });
        continue;
      }

      if (target.skipReason === "token_expired") {
        const res = {
          outcome: "failed",
          message: "access token 已过期，等待 Magpie 自动续期",
          until: now() + Math.max(options.retryBackoffMs, 3600_000),
        };
        updateStateEntry(ownState, target.key, day, res, now());
        stateChanged = true;
        log(formatResult(target, res));
        results.push({ key: target.key, ...res });
        continue;
      }

      let res;
      try {
        res = await checkinAccount(target.site, target.auth, {
          proxy: target.proxy,
          fetchImpl,
          sleepImpl,
          now,
        });
      } catch (e) {
        res = {
          outcome: "failed",
          message: maskSecrets(e?.message || String(e), target.auth?.access),
        };
      }

      updateStateEntry(ownState, target.key, day, res, now());
      stateChanged = true;
      log(formatResult(target, res));
      results.push({ key: target.key, ...res });
    }

    if (stateChanged) {
      writeJsonAtomic(statePath, ownState);
    }

    return { skipped: "", results };
  } finally {
    releaseLock(lockPath);
  }
}

async function startPlugin(_input, rawOptions) {
  const options = normalizeOptions(rawOptions);
  if (!options.enabled) {
    console.log(`[${PLUGIN_ID}] 已通过选项禁用`);
    return {};
  }

  let running = false;
  const runSafely = async (reason) => {
    if (running) return;
    running = true;
    try {
      await runCheckinPass({ options, reason });
    } catch (e) {
      console.error(`[${PLUGIN_ID}] ${reason} 执行出错: ${maskSecrets(e?.message || String(e))}`);
    } finally {
      running = false;
    }
  };

  // 延迟启动检查：避免 Magpie 短期 CLI 命令拉起宿主时误触发请求
  const startupTimer = setTimeout(() => {
    void runSafely("startup");
  }, options.startupDelayMs);
  startupTimer.unref?.();

  // 精确定时到下一个北京时间 checkinAt
  let dailyTimer = null;
  const scheduleNextDaily = () => {
    const delay = msUntilNextCheckinAt(options.checkinAt);
    dailyTimer = setTimeout(async () => {
      await runSafely("daily_timer");
      scheduleNextDaily();
    }, delay);
    dailyTimer.unref?.();
  };
  scheduleNextDaily();

  // 周期性兜底检查（电脑休眠唤醒 / 退避重试 / 新增或停用账号补签）
  const intervalTimer = setInterval(() => {
    void runSafely("interval");
  }, options.checkIntervalMs);
  intervalTimer.unref?.();

  const { text } = parseCheckinAt(options.checkinAt);
  console.log(
    `[${PLUGIN_ID}] 已启动（每日北京时间 ${text} 签到，覆盖未启用账号: ${options.providers.join(", ")}${options.dryRun ? "，dryRun 模式" : ""}）`,
  );

  return {};
}

export default {
  id: PLUGIN_ID,
  server: startPlugin,
};

export const _internal = {
  SITES,
  beijingDay,
  nextBeijingMidnightMs,
  parseCheckinAt,
  msUntilNextCheckinAt,
  isBeforeTodayTarget,
  maskSecrets,
  checkinAgent,
  endpointOf,
  domainOf,
  enterpriseHeaders,
  isNativeSwitchOn,
  shouldSkipRecord,
  collectDisabledAccounts,
  meterRequest,
  checkinAccount,
  updateStateEntry,
  normalizeOptions,
  runCheckinPass,
};
