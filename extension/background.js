/*
 * Сквозняк — обход блокировок YouTube. Сборка 6.0.0
 *
 * Ядро:
 *  - локальный обход DPI (ciadpi/byedpi на 127.0.0.1:1080) — свой канал:
 *    проверяется той же двойной пробой и идёт первым, пул остаётся резервом;
 *  - двойная проба: сайт (m.youtube.com/robots.txt) И видео-CDN
 *    (redirector.googlevideo.com/report_mapping) — прокси без видео-пути не берём;
 *  - скоринг: вес задержки (сайт 40% / видео 60%), счётчик провалов, экспоненциальный
 *    бэкофф на мёртвых (5 мин → 6 ч), сброс при успехе;
 *  - sticky-сессия: пока голова цепочки жива, цепочка не пересобирается —
 *    чтобы не рвать воспроизведение сменой прокси;
 *  - автопоиск раз в минуту, кеш кандидатов 5 минут.
 */

const SOURCES = [
  { proto: "http", url: "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=ru&ssl=all&anonymity=all" },
  { proto: "http", url: "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=kz&ssl=all&anonymity=all" },
  { proto: "http", url: "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=by&ssl=all&anonymity=all" },
  { proto: "http", url: "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=ua&ssl=all&anonymity=all" },
  { proto: "http", url: "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt" },
  { proto: "http", url: "https://raw.githubusercontent.com/mmpx12/proxy-list/master/https.txt" },
  { proto: "http", url: "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all" },
  { proto: "http", url: "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt" },
  { proto: "http", url: "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/https.txt" },
  { proto: "http", url: "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt" },
  { proto: "http", url: "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-https.txt" },
  { proto: "http", url: "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=pl&ssl=all&anonymity=all" },
  { proto: "http", url: "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=se&ssl=all&anonymity=all" },
  { proto: "http", url: "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=lv&ssl=all&anonymity=all" },
  { proto: "http", url: "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=lt&ssl=all&anonymity=all" },
  { proto: "http", url: "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=ee&ssl=all&anonymity=all" },
  { proto: "http", url: "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=tr&ssl=all&anonymity=all" },
  { proto: "http", url: "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=fi&ssl=all&anonymity=all" },
  { proto: "http", url: "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=nl&ssl=all&anonymity=all" },
  { proto: "http", url: "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=de&ssl=all&anonymity=all" },
  { proto: "socks5", url: "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt" },
  { proto: "socks5", url: "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt" },
  { proto: "socks5", url: "https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks5&timeout=10000&country=all" },
  { proto: "socks5", url: "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt" },
  { proto: "socks5", url: "https://raw.githubusercontent.com/mmpx12/proxy-list/master/socks5.txt" },
];

const TARGET_URL = "https://www.youtube.com/";
const SITE_HOST = "m.youtube.com";
const VIDEO_HOST = "redirector.googlevideo.com";
const VIDEO_PROBE = "/report_mapping?di=no";
const SPEED_HOST = "speed.cloudflare.com";
const SPEED_URL = "https://speed.cloudflare.com/__down?bytes=300000";
const SITE_PROBE = "/robots.txt";
const MARKER = "for YouTube";
const MARKER_TAG = "no.youtubeunblocked.notld";

const BASE_DOMAINS = [
  "youtube.com",
  "youtu.be",
  "youtube-nocookie.com",
  "googlevideo.com",
  "ytimg.com",
  "ggpht.com",
  "google.com",
  "googleapis.com",
  "gstatic.com",
  MARKER_TAG,
];

const STATE_KEY = "u_state";
const POOL_KEY = "u_pool";
const LIST_KEY = "u_list";
const PIN_KEY = "u_pinned";
const SCAN_KEY = "u_scan";
const DEAD_KEY = "u_dead";
const MANUAL_KEY = "u_manual";
const AUTOSCAN_KEY = "u_autoscan";
const WANT_KEY = "u_want";
const CAND_KEY = "u_cand";
const SETTINGS_KEY = "u_settings";
const DIAG_KEY = "u_diag";
const LOCAL_KEY = "u_local";

const POOL_MAX = 60;
const POOL_TTL_MS = 12 * 3600 * 1000;
const DEAD_BASE_MS = 5 * 60 * 1000;
const DEAD_MAX_MS = 6 * 3600 * 1000;
const CAND_TTL_MS = 5 * 60 * 1000;
const CHAIN_MAX = 3;
const DEFAULT_POOL_TARGET = 12;
const SETTLE_MS = 250;
const SITE_TIMEOUT_MS = 2200;
const VIDEO_TIMEOUT_MS = 2200;
const SPEED_TIMEOUT_MS = 6000;
const GOOD_SCORE = 900;
const OK_SCORE = 1600;

// Локальный обход DPI: ciadpi (byedpi) слушает SOCKS5 на 127.0.0.1:1080.
// 90 секунд кеша хватает вотчдогу: он ходит раз в минуту и не должен долбить
// мёртвый порт на каждом тике.
const LOCAL_PORT = 1080;
const LOCAL_HOST = "127.0.0.1";
const LOCAL_TTL_MS = 90 * 1000;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// «Дорожки» для параллельной предпроверки: 4 разных хоста — по одному кандидату на дорожку.
// www.youtube.com сюда НЕ входит: это трафик пользователя, его не перехватываем.
const LANES = [
  { host: "m.youtube.com", path: "/robots.txt", kind: "yt" },
  { host: "www.youtube-nocookie.com", path: "/robots.txt", kind: "yt" },
  { host: "youtube.com", path: "/robots.txt", kind: "yt" },
  { host: "www.gstatic.com", path: "/generate_204", kind: "any" },
];
const PRE_TIMEOUT_MS = 1600;

/* ---------------------------------------------------------------- state --- */

async function setState(next) {
  const state = { ts: Date.now(), ...next };
  await chrome.storage.local.set({ [STATE_KEY]: state });
  updateBadge(state);
  try {
    chrome.runtime.sendMessage({ type: "state", state }).catch(() => {});
  } catch {
    /* попап закрыт */
  }
  return state;
}

async function getState() {
  const res = await chrome.storage.local.get([STATE_KEY]);
  return res[STATE_KEY] || { phase: "off", message: "Выключено" };
}

function updateBadge(state) {
  try {
    if (!state || state.phase !== "on") {
      chrome.action.setBadgeText({ text: "" });
      chrome.action.setTitle({ title: "Сквозняк — выключено" });
      return;
    }
    const n = (state.chain && state.chain.length) || 1;
    chrome.action.setBadgeText({ text: "ON" });
    chrome.action.setBadgeBackgroundColor({ color: "#1f9d55" });
    if (state.source === "local") {
      chrome.action.setTitle({ title: `Сквозняк — локальный обход${n > 1 ? ` + ${n - 1} в резерве` : ""}` });
      return;
    }
    chrome.action.setTitle({ title: `Сквозняк — включено (${n} прокси в цепочке)` });
  } catch {
    /* бейдж не критичен */
  }
}

async function log(event, detail) {
  try {
    const { [DIAG_KEY]: diag } = await chrome.storage.local.get([DIAG_KEY]);
    const arr = Array.isArray(diag) ? diag.slice(-19) : [];
    arr.push({ ts: Date.now(), event, detail: String(detail || "").slice(0, 300) });
    await chrome.storage.local.set({ [DIAG_KEY]: arr });
  } catch {
    /* лог не критичен */
  }
}

/* ------------------------------------------------------------- settings --- */

const DEFAULT_SETTINGS = {
  poolTarget: DEFAULT_POOL_TARGET,
  preferSocks: false,
  customDomains: [],
  blacklist: [],
  localBypass: true,
  localPort: LOCAL_PORT,
};

async function getSettings() {
  const { [SETTINGS_KEY]: s } = await chrome.storage.local.get([SETTINGS_KEY]);
  return { ...DEFAULT_SETTINGS, ...(s && typeof s === "object" ? s : {}) };
}

function targetDomains(settings) {
  const extra = (settings.customDomains || []).filter((d) => /^[a-z0-9.-]+$/i.test(d));
  const blocked = (settings.blacklist || []).filter((d) => /^[a-z0-9.-]+$/i.test(d));
  const all = [...BASE_DOMAINS, ...extra].filter((d) => !blocked.includes(d));
  return [...new Set(all)];
}

/* ------------------------------------------------------- local bypass --- */

// Локальный обход DPI — это ciadpi из byedpi: программа поднимает SOCKS5 на
// 127.0.0.1 и запутывает рукопожатие так, что DPI пропускает YouTube.
// Для Сквозняк это обычный SOCKS5-прокси, только свой: не зависит от чужих
// списков, не делит полосу и не отдаёт трафик постороннему оператору.
// Поэтому он проверяется той же двойной пробой и идёт головой цепочки,
// а пул публичных прокси остаётся резервом в PAC.

function localPort(settings) {
  const p = Number(settings && settings.localPort);
  return Number.isInteger(p) && p >= 1 && p <= 65535 ? p : LOCAL_PORT;
}

function localAddr(settings) {
  return `${LOCAL_HOST}:${localPort(settings)}`;
}

function localEntry(settings) {
  return `socks5://${localAddr(settings)}`;
}

function localWanted(settings) {
  return !settings || settings.localBypass !== false;
}

function isLocalEntry(entry, settings) {
  return !!entry && String(entry) === localEntry(settings);
}

async function getLocalHealth() {
  const { [LOCAL_KEY]: health } = await chrome.storage.local.get([LOCAL_KEY]);
  if (!health || Date.now() - (health.ts || 0) > LOCAL_TTL_MS) return null;
  return health;
}

async function saveLocalHealth(patch) {
  const health = { ts: Date.now(), ...patch };
  await chrome.storage.local.set({ [LOCAL_KEY]: health });
  return health;
}

// force=false — взять свежий кеш: вотчдогу этого достаточно.
async function probeLocal(settings, { force = false } = {}) {
  if (!localWanted(settings)) return null;
  if (!force) {
    const cached = await getLocalHealth();
    if (cached) return cached;
  }

  const entry = localEntry(settings);
  try {
    const probe = await probeEntry(entry, [], targetDomains(settings));
    await log("local-ok", `${stripProto(entry)}: ${probe.ms} мс`);
    const health = await saveLocalHealth({
      ok: true,
      addr: stripProto(entry),
      ms: probe.ms,
      vms: probe.vms,
      pop: probe.pop || "",
      error: "",
    });
    return { ...health, probed: true };
  } catch (err) {
    // прокси-настройки забрало другое расширение — это не «порт закрыт»,
    // а конфликт: пусть вызывающий покажет его как конфликт
    if (String(err && err.message) === "CONFLICT") throw err;
    const error = String((err && err.message) || err).slice(0, 120);
    const health = await saveLocalHealth({ ok: false, addr: stripProto(entry), ms: 0, vms: 0, error });
    return { ...health, probed: true };
  }
}

/* ------------------------------------------------------------------ pac --- */

function stripProto(s) {
  return String(s || "").replace(/^socks5:\/\//, "");
}

function withProto(proto, addr) {
  return proto === "socks5" ? `socks5://${addr}` : addr;
}

function pacEntry(entry) {
  return String(entry).startsWith("socks5://") ? `SOCKS5 ${stripProto(entry)}` : `PROXY ${entry}`;
}

function condOf(domains) {
  return domains.map((d) => `dnsDomainIs(host, '${d}')`).join(" || ");
}

function chainString(entries) {
  return entries.map(pacEntry).join("; ");
}

function pacForChain(entries, domains) {
  const chain = entries && entries.length ? chainString(entries) : "DIRECT";
  return `function FindProxyForURL(url, host) {
  if (${condOf(domains)} || dnsDomainIs(host, '${SITE_HOST}') || dnsDomainIs(host, '${VIDEO_HOST}')) { return '${chain}'; }
  return 'DIRECT';
}`;
}

// На время замеров через кандидата идут только служебные хосты.
function pacForProbe(entry, currentChain, domains, extraHost) {
  const rest = currentChain && currentChain.length ? chainString(currentChain) : "DIRECT";
  const extra = extraHost ? `\n  if (dnsDomainIs(host, '${extraHost}')) { return '${pacEntry(entry)}'; }` : "";
  return `function FindProxyForURL(url, host) {
  if (dnsDomainIs(host, '${SITE_HOST}') || dnsDomainIs(host, '${VIDEO_HOST}')) { return '${pacEntry(entry)}'; }${extra}
  if (${condOf(domains)}) { return '${rest}'; }
  return 'DIRECT';
}`;
}

// Разбор PAC обратно в цепочку (после перезапуска браузера): схему терять
// нельзя, иначе SOCKS5-голова превратится в «HTTP-прокси».
function chainFromPac(data) {
  return [...String(data || "").matchAll(/(PROXY|SOCKS5) ([^;']+)/g)].map((m) =>
    m[1] === "SOCKS5" ? `socks5://${m[2].trim()}` : m[2].trim()
  );
}

async function currentProxyData() {
  const cfg = await chrome.proxy.settings.get({ incognito: false });
  return {
    data: (cfg.value && cfg.value.pacScript && cfg.value.pacScript.data) || "",
    level: cfg.levelOfControl,
  };
}

let lastOwnWrite = 0;

async function setRawPac(data, { checkMarker = true } = {}) {
  lastOwnWrite = Date.now();
  await chrome.proxy.settings.set({
    value: { mode: "pac_script", pacScript: { data, mandatory: false } },
    scope: "regular",
  });
  const cur = await currentProxyData();
  if (cur.level === "controlled_by_other_extensions") throw new Error("CONFLICT");
  if (checkMarker && !cur.data.includes(MARKER_TAG)) throw new Error("CONFLICT");
}

async function setChain(entries) {
  const settings = await getSettings();
  await setRawPac(pacForChain(entries, targetDomains(settings)));
}

async function clearProxy() {
  lastOwnWrite = Date.now();
  try {
    await chrome.proxy.settings.clear({ scope: "regular" });
  } catch {
    /* настройку держит другое расширение */
  }
}

/* ----------------------------------------------------------------- pool --- */

function scoreOf(item) {
  const site = item.ms || 3000;
  const video = item.vms || item.ms || 4000;
  const base = site * 0.4 + video * 0.6;
  const fast = (item.mbps || 0) >= 1.5 ? 0 : 150;
  const fails = (item.fails || 0) * 250;
  return base + fast + fails;
}

async function getPool() {
  const { [POOL_KEY]: pool } = await chrome.storage.local.get([POOL_KEY]);
  const now = Date.now();
  return (Array.isArray(pool) ? pool : [])
    .filter((x) => x && x.addr && now - (x.ts || 0) < POOL_TTL_MS)
    .sort((a, b) => scoreOf(a) - scoreOf(b));
}

async function savePool(pool) {
  const arr = pool
    .filter((x) => x && x.addr)
    .sort((a, b) => scoreOf(a) - scoreOf(b))
    .slice(0, POOL_MAX);
  await chrome.storage.local.set({ [POOL_KEY]: arr });
  return arr;
}

async function addToPool(addr, proto, ms, vms, mbps, pop) {
  const pool = await getPool();
  const i = pool.findIndex((x) => x.addr === addr);
  const item = {
    addr,
    proto: proto || "http",
    ms,
    vms: vms || ms,
    mbps: mbps || 0,
    pop: pop || "",
    fails: 0,
    ts: Date.now(),
  };
  if (i >= 0) pool[i] = item;
  else pool.push(item);
  return savePool(pool);
}

async function dropFromPool(addr) {
  const pool = await getPool();
  return savePool(pool.filter((x) => x.addr !== addr));
}

async function bumpFails(addr) {
  const pool = await getPool();
  const item = pool.find((x) => x.addr === addr);
  if (!item) return;
  item.fails = (item.fails || 0) + 1;
  if (item.fails >= 3) await dropFromPool(addr);
  else await savePool(pool);
}

// Цепочка одного протокола; при preferSocks — сначала SOCKS5.
function chainFrom(pool, settings) {
  if (!pool.length) return [];
  // от лучшего к худшему: getPool уже сортирует, но полагаться на это не будем
  let src = pool.slice().sort((a, b) => scoreOf(a) - scoreOf(b));
  if (settings && settings.preferSocks) {
    const socks = src.filter((x) => (x.proto || "http") === "socks5");
    if (socks.length) src = [...socks, ...src.filter((x) => (x.proto || "http") !== "socks5")];
  }
  const good = src.filter((x) => scoreOf(x) <= GOOD_SCORE);
  const ok = src.filter((x) => scoreOf(x) <= OK_SCORE);
  const use = good.length ? good : ok.length ? ok : src;
  const head = use[0];
  const same = use.filter((x) => (x.proto || "http") === (head.proto || "http")).slice(0, CHAIN_MAX);
  return same.map((x) => withProto(x.proto || "http", x.addr));
}

// Голова — локальный обход, хвост — лучшие прокси пула. Chrome переходит к
// следующему элементу только когда соединение с предыдущим не установилось:
// закрытый порт 127.0.0.1 отдаёт отказ мгновенно, так что резерв подхватится
// без паузы. Если же ciadpi запущен, но перестал пробивать DPI, соединение
// устанавливается и проба уже наша — ею занимается вотчдог.
function chainWithLocal(pool, settings, local) {
  const tail = chainFrom(pool, settings);
  if (!local || !local.ok || !localWanted(settings)) return tail;
  const head = localEntry(settings);
  return [head, ...tail.filter((e) => e !== head)].slice(0, CHAIN_MAX);
}

/* ----------------------------------------------------------------- dead --- */

async function getDead() {
  const { [DEAD_KEY]: dead } = await chrome.storage.local.get([DEAD_KEY]);
  const now = Date.now();
  const obj = dead && typeof dead === "object" ? dead : {};
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    const until = typeof v === "number" ? v : (v && v.until) || 0;
    if (until > now) out[k] = until;
  }
  return out;
}

async function markDead(addr) {
  const { [DEAD_KEY]: dead } = await chrome.storage.local.get([DEAD_KEY]);
  const obj = dead && typeof dead === "object" ? dead : {};
  const prev = obj[addr];
  const n = (prev && prev.n ? prev.n : 0) + 1;
  const delay = Math.min(DEAD_BASE_MS * Math.pow(2, n - 1), DEAD_MAX_MS);
  obj[addr] = { until: Date.now() + delay, n };
  await chrome.storage.local.set({ [DEAD_KEY]: obj });
}

async function clearDead(addr) {
  const { [DEAD_KEY]: dead } = await chrome.storage.local.get([DEAD_KEY]);
  const obj = dead && typeof dead === "object" ? dead : {};
  if (!obj[addr]) return;
  delete obj[addr];
  await chrome.storage.local.set({ [DEAD_KEY]: obj });
}

/* --------------------------------------------------------------- probe --- */

async function fetchText(url, timeout) {
  const res = await fetch(url, {
    cache: "no-store",
    credentials: "omit",
    signal: AbortSignal.timeout(timeout),
  });
  if (!res.ok) throw new Error("HTTP " + res.status);
  return res.text();
}

// Двойная проба: сайт + видео-CDN. Возвращает { ms, vms, pop }.
async function probeEntry(entry, currentChain, domains) {
  await setRawPac(pacForProbe(entry, currentChain, domains), { checkMarker: false });
  await sleep(SETTLE_MS);

  const t1 = Date.now();
  const site = await fetchText(`https://${SITE_HOST}${SITE_PROBE}?t=${Date.now()}`, SITE_TIMEOUT_MS);
  if (!site.includes(MARKER)) throw new Error("сайт: не YouTube");
  const ms = Date.now() - t1;

  const t2 = Date.now();
  const video = await fetchText(`https://${VIDEO_HOST}${VIDEO_PROBE}&t=${Date.now()}`, VIDEO_TIMEOUT_MS);
  if (!video || video.length > 400) throw new Error("видео: странный ответ");
  const vms = Date.now() - t2;
  const matched = video.match(/=>\s*([^\s(]+)/);
  const pop = (matched && matched[1] ? matched[1] : "").slice(0, 40);

  return { ms, vms, pop };
}

async function measureSpeed(entry, currentChain, domains) {
  await setRawPac(pacForProbe(entry, currentChain, domains, SPEED_HOST), { checkMarker: false });
  await sleep(SETTLE_MS);
  const started = Date.now();
  const res = await fetch(SPEED_URL, {
    cache: "no-store",
    credentials: "omit",
    signal: AbortSignal.timeout(SPEED_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error("HTTP " + res.status);
  const buf = await res.arrayBuffer();
  const seconds = Math.max(0.05, (Date.now() - started) / 1000);
  return (buf.byteLength * 8) / seconds / 1e6;
}

/* ------------------------------------------------------------ candidates --- */

async function collectCandidates() {
  const results = await Promise.allSettled(
    SOURCES.map(async (src) => {
      const text = await fetchText(`${src.url}${src.url.includes("?") ? "&" : "?"}t=${Date.now()}`, 9000);
      return { proto: src.proto, text };
    })
  );

  const lists = [];
  for (const r of results) {
    if (r.status !== "fulfilled") continue;
    const arr = [];
    for (const line of r.value.text.split(/\r?\n/)) {
      const s = line.trim();
      if (/^\d{1,3}(\.\d{1,3}){3}:\d{2,5}$/.test(s)) arr.push({ addr: s, proto: r.value.proto });
    }
    if (arr.length) lists.push(arr);
  }

  const ordered = [];
  for (let i = 0; i < 300; i++) {
    let added = false;
    for (const arr of lists) {
      if (arr[i]) {
        ordered.push(arr[i]);
        added = true;
      }
    }
    if (!added) break;
  }
  return ordered;
}

async function fetchCandidates({ force = false } = {}) {
  const { [MANUAL_KEY]: manual, [CAND_KEY]: cache } = await chrome.storage.local.get([MANUAL_KEY, CAND_KEY]);

  let ordered;
  if (!force && cache && Array.isArray(cache.list) && Date.now() - cache.ts < CAND_TTL_MS) {
    ordered = cache.list;
  } else {
    ordered = await collectCandidates();
    await chrome.storage.local.set({ [CAND_KEY]: { ts: Date.now(), list: ordered.slice(0, 600) } });
  }

  const manualList = (Array.isArray(manual) ? manual : []).map((a) => ({
    addr: stripProto(a),
    proto: String(a).startsWith("socks5://") ? "socks5" : "http",
  }));

  const pool = await getPool();
  const dead = await getDead();
  const skip = new Set([...pool.map((x) => x.addr), ...Object.keys(dead)]);

  const seen = new Set();
  const out = [];
  for (const c of [...manualList, ...ordered]) {
    const addr = stripProto(c.addr);
    if (skip.has(addr) || seen.has(addr)) continue;
    seen.add(addr);
    out.push({ addr, proto: c.proto });
    if (out.length >= 200) break;
  }
  return out;
}

async function upsertList(addr, proto, ms, vms, ok, mbps, pop) {
  const { [LIST_KEY]: list } = await chrome.storage.local.get([LIST_KEY]);
  const arr = Array.isArray(list) ? list.slice() : [];
  const i = arr.findIndex((x) => x.addr === addr);
  const item = {
    addr,
    proto,
    ms: ok ? ms : null,
    vms: ok ? vms : null,
    mbps: mbps || 0,
    pop: pop || "",
    ok: !!ok,
    ts: Date.now(),
  };
  if (i >= 0) arr[i] = item;
  else arr.push(item);
  arr.sort((a, b) => Number(b.ok) - Number(a.ok) || (a.ms || 1e9) - (b.ms || 1e9));
  await chrome.storage.local.set({ [LIST_KEY]: arr.slice(0, 40) });
  return arr;
}

// Параллельная предпроверка: 4 кандидата одновременно, каждый на своём хосте.
function pacForLanes(entries, currentChain, domains) {
  const rest = currentChain && currentChain.length ? chainString(currentChain) : "DIRECT";
  const rules = entries
    .map((e, i) => `  if (host == '${LANES[i].host}') { return '${pacEntry(e)}'; }`)
    .join("\n");
  return `function FindProxyForURL(url, host) {
${rules}
  if (${condOf(domains)}) { return '${rest}'; }
  return 'DIRECT';
}`;
}

async function prefilter(entries, currentChain, domains) {
  await setRawPac(pacForLanes(entries, currentChain, domains), { checkMarker: false });
  await sleep(SETTLE_MS);
  const results = await Promise.all(
    entries.map(async (entry, i) => {
      const lane = LANES[i];
      try {
        const text = await fetchText(`https://${lane.host}${lane.path}?t=${Date.now()}`, PRE_TIMEOUT_MS);
        if (lane.kind === "yt" && !text.includes(MARKER)) return null;
        return entry;
      } catch {
        return null;
      }
    })
  );
  return results.filter(Boolean);
}

/* ----------------------------------------------------------------- scan --- */

let busy = false;

async function scanBatch({ max = 6, chain = [], onProgress = null, onHit = null, force = false } = {}) {
  const settings = await getSettings();
  const domains = targetDomains(settings);
  const candidates = await fetchCandidates({ force });
  const limit = Math.min(candidates.length, max);
  const wave = LANES.length;
  let rest = chain;
  let checked = 0;
  let added = 0;

  for (let offset = 0; offset < limit; offset += wave) {
    const batch = candidates.slice(offset, offset + wave);
    checked += batch.length;
    if (onProgress) await onProgress(Math.min(checked, limit), limit);

    const entries = batch.map((c) => withProto(c.proto, c.addr));
    let alive = [];
    try {
      alive = await prefilter(entries, rest, domains);
    } catch (err) {
      if (String(err && err.message) === "CONFLICT") throw err;
      alive = [];
    }

    for (const cand of batch) {
      const entry = withProto(cand.proto, cand.addr);
      if (!alive.includes(entry)) {
        await markDead(cand.addr);
        await upsertList(cand.addr, cand.proto, null, null, false);
        continue;
      }
      try {
        const probe = await probeEntry(entry, rest, domains);
        let mbps = 0;
        if (scoreOf({ ms: probe.ms, vms: probe.vms }) <= GOOD_SCORE) {
          try {
            mbps = await measureSpeed(entry, rest, domains);
          } catch {
            mbps = 0;
          }
        }
        await clearDead(cand.addr);
        await addToPool(cand.addr, cand.proto, probe.ms, probe.vms, mbps, probe.pop);
        await upsertList(cand.addr, cand.proto, probe.ms, probe.vms, true, mbps, probe.pop);
        added++;
        if (onHit) {
          const next = await onHit(entry, probe.ms, mbps, probe);
          if (Array.isArray(next)) rest = next;
        }
      } catch (err) {
        if (String(err && err.message) === "CONFLICT") throw err;
        await markDead(cand.addr);
        await upsertList(cand.addr, cand.proto, null, null, false);
      }
    }
  }

  return { checked: Math.min(checked, limit), added, pool: await getPool() };
}

async function restoreProxy(chain) {
  if (chain && chain.length) await setChain(chain);
  else await clearProxy();
}

function qualityHint(ms) {
  return ms && ms > 700 ? " · ищу вариант быстрее" : "";
}

async function activate(chain, pool, { openTab = false } = {}) {
  await setChain(chain);
  await chrome.storage.local.remove(WANT_KEY);
  const head = pool.find((x) => x.addr === stripProto(chain[0])) || pool[0] || {};
  await setState({
    phase: "on",
    message: `Включено — ${chain.map(stripProto).join(" → ")}${chain.length > 1 ? " (с резервом)" : ""}${qualityHint(head.ms)}`,
    proxy: stripProto(chain[0]),
    chain,
    latency: head.ms,
    vms: head.vms,
    mbps: head.mbps,
    pop: head.pop || "",
  });
  chrome.alarms.create("tick", { periodInMinutes: 1 });
  if (openTab) await openTarget();
  return getState();
}

async function activateLocal(settings, health, pool, { openTab = false } = {}) {
  const entry = localEntry(settings);
  const chain = chainWithLocal(pool, settings, health);
  await setChain(chain);
  await chrome.storage.local.remove(WANT_KEY);
  const backup = chain.length - 1;
  const ms = Math.round(health.ms || 0);
  await setState({
    phase: "on",
    source: "local",
    message: `Включено — локальный обход ${localAddr(settings)} (${ms} мс)${backup ? ` · резерв: ${backup} прокси` : ""}`,
    proxy: stripProto(entry),
    chain,
    latency: health.ms,
    vms: health.vms,
    mbps: 0,
    pop: health.pop || "",
  });
  chrome.alarms.create("tick", { periodInMinutes: 1 });
  if (openTab) await openTarget();
  return getState();
}

/* ----------------------------------------------------------------- flow --- */

async function enable({ openTab = true } = {}) {
  if (busy) return getState();
  busy = true;
  try {
    const settings = await getSettings();
    const { [PIN_KEY]: pinned } = await chrome.storage.local.get([PIN_KEY]);

    if (pinned) {
      await setState({ phase: "probing", message: `Проверяю выбранный ${stripProto(pinned)}…` });
      try {
        const probe = await probeEntry(pinned, [], targetDomains(settings));
        await setChain([pinned]);
        await addToPool(stripProto(pinned), String(pinned).startsWith("socks5://") ? "socks5" : "http", probe.ms, probe.vms, 0, probe.pop);
        chrome.storage.local.remove(WANT_KEY);
        await setState({
          phase: "on",
          message: `Включено — ${stripProto(pinned)} (${probe.ms} мс)`,
          proxy: stripProto(pinned),
          chain: [pinned],
          latency: probe.ms,
          vms: probe.vms,
          pop: probe.pop,
        });
        chrome.alarms.create("tick", { periodInMinutes: 1 });
        if (openTab) await openTarget();
        return getState();
      } catch (err) {
        if (String(err && err.message) === "CONFLICT") return blockedState();
        await chrome.storage.local.remove(PIN_KEY);
        await dropFromPool(stripProto(pinned));
        await markDead(stripProto(pinned));
      }
    }

    // 1) локальный обход DPI — свой канал, он всегда впереди пула
    if (localWanted(settings)) {
      await setState({ phase: "probing", message: "Проверяю локальный обход…" });
      let local = null;
      try {
        local = await probeLocal(settings, { force: true });
      } catch (err) {
        if (String(err && err.message) === "CONFLICT") return blockedState();
        throw err;
      }
      if (local && local.ok) {
        return await activateLocal(settings, local, await getPool(), { openTab });
      }
    }

    // 2) быстрый путь по пулу
    let pool = await getPool();
    for (let attempt = 0; attempt < Math.min(pool.length, CHAIN_MAX); attempt++) {
      const chain = chainFrom(pool, settings);
      if (!chain.length) break;
      await setState({ phase: "probing", message: `Проверяю пул (${pool.length} шт.)…` });
      try {
        await probeEntry(chain[0], chain.slice(1), targetDomains(settings));
        return await activate(chain, pool, { openTab });
      } catch (err) {
        if (String(err && err.message) === "CONFLICT") return blockedState();
        await bumpFails(stripProto(chain[0]));
        await markDead(stripProto(chain[0]));
        pool = await getPool();
      }
    }

    // 3) пул пуст — ищем и включаемся, как только найдётся
    await setState({ phase: "probing", message: "Ищу прокси…" });
    await chrome.storage.local.set({ [WANT_KEY]: { tab: !!openTab, ts: Date.now() } });

    let enabled = false;
    const res = await scanBatch({
      max: 12,
      chain: [],
      force: true,
      onProgress: async (done, total) => {
        if (!enabled) await setState({ phase: "probing", message: `Проверяю прокси (${done} из ${total})…` });
      },
      onHit: async (entry, ms, mbps, probe) => {
        if (enabled) return null;
        enabled = true;
        const chain = [entry];
        await chrome.storage.local.remove(WANT_KEY);
        await setChain(chain);
        await setState({
          phase: "on",
          message: `Включено — ${stripProto(entry)} (${ms} мс${mbps ? `, ${mbps.toFixed(1)} Мбит/с` : ""}), ищу резерв…`,
          proxy: stripProto(entry),
          chain,
          latency: ms,
          vms: probe.vms,
          mbps,
          pop: probe.pop,
        });
        chrome.alarms.create("tick", { periodInMinutes: 1 });
        if (openTab) await openTarget();
        return chain;
      },
    });

    if (!enabled) {
      await clearProxy();
      await setState({
        phase: "probing",
        message:
          "Живых прокси пока нет. Продолжаю искать в фоне — включусь автоматически, как только найдётся.",
      });
      return getState();
    }

    const chain = chainFrom(res.pool, settings);
    if (chain.length) {
      await setState({
        phase: "on",
        message: `Включено — ${chain.map(stripProto).join(" → ")}${chain.length > 1 ? " (с резервом)" : ""}`,
        proxy: stripProto(chain[0]),
        chain,
        latency: res.pool[0].ms,
        vms: res.pool[0].vms,
        mbps: res.pool[0].mbps,
        pop: res.pool[0].pop || "",
      });
      await setChain(chain);
    }
    return getState();
  } catch (e) {
    await log("enable", e && e.message);
    throw e;
  } finally {
    busy = false;
  }
}

async function scan({ count = 8 } = {}) {
  if (busy) return getState();
  busy = true;
  try {
    const st = await getState();
    const chain = st.phase === "on" ? st.chain || (st.proxy ? [st.proxy] : []) : [];
    await chrome.storage.local.set({ [SCAN_KEY]: { running: true, done: 0, total: count } });

    const res = await scanBatch({
      max: count,
      chain,
      onProgress: async (done, total) => {
        await chrome.storage.local.set({ [SCAN_KEY]: { running: true, done, total } });
      },
    });

    await chrome.storage.local.set({ [SCAN_KEY]: { running: false, done: res.checked, total: res.checked } });
    await restoreProxy(chain);
    return getState();
  } finally {
    busy = false;
  }
}

async function select(entry) {
  if (busy) return getState();
  busy = true;
  try {
    const st = await getState();
    const settings = await getSettings();
    await setState({ phase: "probing", message: `Проверяю ${stripProto(entry)}…` });
    try {
      const probe = await probeEntry(entry, [], targetDomains(settings));
      await setChain([entry]);
      await chrome.storage.local.set({ [PIN_KEY]: entry });
      const proto = String(entry).startsWith("socks5://") ? "socks5" : "http";
      await addToPool(stripProto(entry), proto, probe.ms, probe.vms, 0, probe.pop);
      await upsertList(stripProto(entry), proto, probe.ms, probe.vms, true, 0, probe.pop);
      chrome.storage.local.remove(WANT_KEY);
      await setState({
        phase: "on",
        message: `Включено — ${stripProto(entry)} (${probe.ms} мс)`,
        proxy: stripProto(entry),
        chain: [entry],
        latency: probe.ms,
        vms: probe.vms,
        pop: probe.pop,
      });
      chrome.alarms.create("tick", { periodInMinutes: 1 });
      if (st.phase !== "on") await openTarget();
      return getState();
    } catch (err) {
      await markDead(stripProto(entry));
      await upsertList(stripProto(entry), String(entry).startsWith("socks5://") ? "socks5" : "http", null, null, false);
      if (String(err && err.message) === "CONFLICT") return blockedState();
      await setState({ phase: "error", message: `${stripProto(entry)} не открывает YouTube. Выберите другой.` });
      return getState();
    }
  } finally {
    busy = false;
  }
}

async function autoMode() {
  await chrome.storage.local.remove(PIN_KEY);
  return enable({ openTab: false });
}

async function blockedState() {
  await clearProxy();
  await setState({
    phase: "blocked",
    message: "Прокси-настройки перехватило другое расширение. Отключите другой VPN/разблокировщик и повторите.",
  });
  return getState();
}

async function disable() {
  await chrome.storage.local.remove(WANT_KEY);
  await setState({ phase: "off", message: "Выключено" });
  await clearProxy();
  return getState();
}

async function openTarget() {
  try {
    await chrome.tabs.create({ url: TARGET_URL });
  } catch {
    /* вкладку создать не дали */
  }
}

/* --------------------------------------------------------------- events --- */

chrome.proxy.settings.onChange.addListener(async () => {
  if (Date.now() - lastOwnWrite < 2500) return;
  const st = await getState();
  if (st.phase !== "on") return;
  const { data } = await currentProxyData();
  if (!data.includes(MARKER_TAG)) {
    await setState({
      phase: "blocked",
      message: "Другое расширение забрало прокси-настройки. Отключите его и включите снова.",
    });
    await log("proxy-conflict", "onChange: маркер исчез");
  }
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== "tick") return;
  if (busy) return;

  const settings = await getSettings();
  const { [AUTOSCAN_KEY]: autoscanRaw, [WANT_KEY]: want, [PIN_KEY]: pinned } = await chrome.storage.local.get([
    AUTOSCAN_KEY,
    WANT_KEY,
    PIN_KEY,
  ]);
  const autoscan = autoscanRaw !== false;

  const st = await getState();
  const chain = st.phase === "on" ? (st.chain && st.chain.length ? st.chain : st.proxy ? [st.proxy] : []) : [];
  const headIsLocal = chain.length > 0 && isLocalEntry(chain[0], settings);

  // 0) локальный обход выключили в настройках — уводим трафик в пул
  if (st.phase === "on" && headIsLocal && !localWanted(settings)) {
    const pool = await getPool();
    const next = chainFrom(pool, settings);
    if (next.length) {
      await setChain(next);
      await setState({
        phase: "on",
        message: `Локальный обход выключен — ${next.map(stripProto).join(" → ")}`,
        proxy: stripProto(next[0]),
        chain: next,
        latency: pool[0].ms,
        vms: pool[0].vms,
        mbps: pool[0].mbps,
        pop: pool[0].pop || "",
      });
      return;
    }
  }

  // 1) жива ли голова цепочки (двойная проба)
  if (st.phase === "on" && chain.length) {
    try {
      // для локальной головы «остальное» — это та же цепочка: во время пробы
      // трафик вкладки должен остаться на рабочем канале, а не уехать в резерв
      const probe = await probeEntry(chain[0], headIsLocal ? chain : chain.slice(1), targetDomains(settings));
      if (headIsLocal) {
        await saveLocalHealth({
          ok: true,
          addr: stripProto(chain[0]),
          ms: probe.ms,
          vms: probe.vms,
          pop: probe.pop || "",
          error: "",
        });
        // проба ходит через кандидата, а рабочий PAC должен снова смотреть
        // в цепочку целиком — иначе панель на минуту уедет в резерв/DIRECT
        await setChain(chain);
      }
    } catch (e) {
      if (String(e && e.message) === "CONFLICT") return blockedState();
      const headAddr = stripProto(chain[0]);
      if (headIsLocal) {
        await saveLocalHealth({ ok: false, addr: headAddr, ms: 0, vms: 0, error: "проба не прошла" });
        await log("local-dead", `${headAddr}: ${e && e.message}`);
      } else {
        await bumpFails(headAddr);
        await markDead(headAddr);
        await log("head-dead", `${headAddr}: ${e && e.message}`);
      }
      const pool = await getPool();
      // локальный только что провалился — в этом тике его больше не предлагаем
      const local = !headIsLocal && localWanted(settings) ? await getLocalHealth() : null;
      const next = chainWithLocal(pool, settings, local);
      if (next.length) {
        const best = pool.find((x) => x.addr === stripProto(next[0])) || pool[0] || {};
        await setChain(next);
        await setState({
          phase: "on",
          message: `Переключился на ${next.map(stripProto).join(" → ")}`,
          proxy: stripProto(next[0]),
          chain: next,
          latency: best.ms,
          vms: best.vms,
          mbps: best.mbps,
          pop: best.pop || "",
        });
        return;
      }
      await setState({ phase: "probing", message: "Прокси отвалились, ищу новые…" });
      return;
    }
  }

  // 2) локальный обход поднялся позже — переключаемся на него, если прокси
  //    не выбран вручную. Кеш 90 с: чаще пробовать смысла нет.
  if (st.phase === "on" && chain.length && !headIsLocal && !pinned && localWanted(settings)) {
    let local = null;
    try {
      local = await probeLocal(settings);
    } catch {
      return; // конфликт прокси-настроек уже показан в onChange
    }
    if (local && local.ok) {
      const pool = await getPool();
      const next = chainWithLocal(pool, settings, local);
      if (next.length) {
        await setChain(next);
        await setState({
          phase: "on",
          source: "local",
          message: `Переключился на локальный обход ${localAddr(settings)} (${Math.round(local.ms)} мс)`,
          proxy: stripProto(next[0]),
          chain: next,
          latency: local.ms,
          vms: local.vms,
          pop: local.pop || "",
        });
        return;
      }
    }
    // проба временно уводила служебные хосты в 127.0.0.1 — возвращаем PAC
    if (local && local.probed) await setChain(chain);
  }

  if (!autoscan) return;

  // 3) добор пула
  const pool = await getPool();
  if (pool.length >= settings.poolTarget && !want) return;

  busy = true;
  try {
    const res = await scanBatch({ max: pool.length === 0 ? 12 : 8, chain });
    await chrome.storage.local.set({
      u_tick: { ts: Date.now(), checked: res.checked, added: res.added, pool: res.pool.length },
    });

    if (want && res.pool.length) {
      const next = chainFrom(res.pool, settings);
      if (next.length) {
        busy = false;
        await activate(next, res.pool, { openTab: !!want.tab });
        busy = true;
        return;
      }
    }

    await restoreProxy(chain);

    // sticky, но не слепой: если в пуле появился заметно более быстрый прокси,
    // меняем голову — не чаще раза в 5 минут и не больше 5 раз в час.
    if (st.phase === "on" && res.pool.length && chain.length) {
      const headItem = res.pool.find((x) => x.addr === stripProto(chain[0]));
      const best = res.pool[0];
      if (
        headItem &&
        best &&
        best.addr !== headItem.addr &&
        scoreOf(best) < scoreOf(headItem) * 0.6 &&
        scoreOf(best) < GOOD_SCORE
      ) {
        const { u_switch: sw } = await chrome.storage.local.get("u_switch");
        const now = Date.now();
        const hourReset = !sw || now - (sw.ts || 0) > 3600 * 1000;
        const count = hourReset ? 0 : sw.count || 0;
        const cooldownOk = !sw || now - (sw.ts || 0) > 5 * 60 * 1000;
        if (cooldownOk && count < 5) {
          const next = chainFrom(res.pool, settings);
          if (next.length) {
            await setChain(next);
            await setState({
              phase: "on",
              message: `Переключился на более быстрый — ${next.map(stripProto).join(" → ")}`,
              proxy: stripProto(next[0]),
              chain: next,
              latency: best.ms,
              vms: best.vms,
              mbps: best.mbps,
              pop: best.pop || "",
            });
            await chrome.storage.local.set({ u_switch: { ts: now, count: count + 1 } });
          }
        }
      }
    }
  } catch {
    /* тихо */
  } finally {
    busy = false;
  }
});

chrome.runtime.onStartup.addListener(async () => {
  const { data, level } = await currentProxyData();
  if (data.includes(MARKER_TAG) && level !== "controlled_by_other_extensions") {
    // Разбираем PAC целиком: схему терять нельзя, иначе SOCKS5-голова
    // превратится в «HTTP-прокси» и вотчдог выбросит рабочий канал.
    const chain = chainFromPac(data);
    await setState({ phase: "on", message: "Включено", proxy: chain.length ? stripProto(chain[0]) : "", chain });
  } else {
    await clearProxy();
    await setState({ phase: "off", message: "Выключено" });
  }
  chrome.alarms.create("tick", { periodInMinutes: 1 });
});

chrome.runtime.onInstalled.addListener(async (details) => {
  await clearProxy();
  await setState({ phase: "off", message: "Выключено" });
  chrome.alarms.create("tick", { periodInMinutes: 1 });

  if (details && details.reason === "install") {
    try {
      await chrome.tabs.create({ url: chrome.runtime.getURL("welcome.html") });
    } catch {
      /* вкладку не дали открыть */
    }
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    try {
      if (msg && msg.type === "enable") sendResponse(await enable({ openTab: msg.openTab !== false }));
      else if (msg && msg.type === "disable") sendResponse(await disable());
      else if (msg && msg.type === "scan") sendResponse(await scan({ count: msg.count }));
      else if (msg && msg.type === "select") sendResponse(await select(msg.addr));
      else if (msg && msg.type === "auto") sendResponse(await autoMode());
      else if (msg && msg.type === "diag") sendResponse(await diagnostics());
      else if (msg && msg.type === "local") sendResponse(await localCheck(msg.force !== false));
      else if (msg && msg.type === "reset") sendResponse(await resetAll());
      else sendResponse(await getState());
    } catch (e) {
      await log("message", e && e.message);
      sendResponse(await setState({ phase: "error", message: String((e && e.message) || e) }));
    }
  })();
  return true;
});

async function localCheck(force = true) {
  const settings = await getSettings();
  const base = { enabled: localWanted(settings), addr: localAddr(settings) };
  if (!base.enabled) return { ...base, ok: false };
  const health = await probeLocal(settings, { force });
  return { ...base, ...(health || {}) };
}

async function diagnostics() {
  const settings = await getSettings();
  const pool = await getPool();
  const dead = await getDead();
  const st = await getState();
  const localHealth = await getLocalHealth();
  const { [DIAG_KEY]: diag, [AUTOSCAN_KEY]: autoscan } = await chrome.storage.local.get([DIAG_KEY, AUTOSCAN_KEY]);
  const { data, level } = await currentProxyData();
  return {
    levelOfControl: level,
    pacHasMarker: data.includes(MARKER_TAG),
    state: st,
    pool: pool.length,
    dead: Object.keys(dead).length,
    chain: st.chain || [],
    local: {
      enabled: localWanted(settings),
      addr: localAddr(settings),
      inChain: (st.chain || []).some((e) => isLocalEntry(e, settings)),
      health: localHealth,
    },
    settings: { ...settings, autoscan: autoscan !== false },
    log: Array.isArray(diag) ? diag.slice(-12).reverse() : [],
    version: chrome.runtime.getManifest().version,
  };
}

async function resetAll() {
  await clearProxy();
  await chrome.storage.local.remove([POOL_KEY, DEAD_KEY, LIST_KEY, PIN_KEY, WANT_KEY, CAND_KEY, SCAN_KEY, STATE_KEY, LOCAL_KEY]);
  await setState({ phase: "off", message: "Выключено" });
  return getState();
}

(async () => {
  const st = await getState();
  const { [WANT_KEY]: want } = await chrome.storage.local.get(WANT_KEY);
  // Если идёт фоновый поиск (want), состояние не сбрасываем: иначе после
  // перезапуска service worker пользователь видит «Выключено» вместо «Ищу прокси…».
  if (st.phase === "probing" && !want) {
    await setState({ phase: "off", message: "Выключено" });
  }
})();
