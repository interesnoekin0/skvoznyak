const $ = (id) => document.getElementById(id);

const btn = $("unblock");
const btnLabel = $("unblocklabel");
const statusEl = $("status");
const detailsEl = $("details");
const pillText = $("pilltext");
const poolInfo = $("poolinfo");
const listEl = $("list");
const scanBtn = $("scan");
const scanInfo = $("scaninfo");
const autoscanEl = $("autoscan");

let phase = "off";
let currentProxy = "";
let pool = [];
let list = [];
let pinned = null;
let scanning = null;
let chain = [];
let settings = {};
let localHealth = null;

const PHASE_PILL = {
  off: "Выкл",
  on: "Вкл",
  probing: "Поиск",
  error: "Ошибка",
  blocked: "Конфликт",
};

const stripProto = (s) => String(s || "").replace(/^socks5:\/\//, "");
const entryOf = (item) => (item.proto === "socks5" ? `socks5://${item.addr}` : item.addr);

function renderState(state) {
  const p = (state && state.phase) || "off";
  phase = p;
  currentProxy = (state && state.proxy) || "";

  document.body.dataset.phase = p;
  document.body.classList.toggle("busy", p === "probing");
  pillText.textContent = PHASE_PILL[p] || "Выкл";

  const busy = p === "probing";
  btnLabel.textContent = p === "on" ? "Отключить разблокировку" : busy ? "Ищу прокси…" : "Разблокировать";

  statusEl.textContent = (state && state.message) || "Выключено";

  const details = state && state.details;
  detailsEl.hidden = !details;
  detailsEl.textContent = details || "";

  chain = (state && state.chain) || [];
}

const localAddr = () => `127.0.0.1:${Number(settings.localPort) || 1080}`;
const localEnabled = () => settings.localBypass !== false;
const localActive = () => chain.length > 0 && String(chain[0]) === `socks5://${localAddr()}`;

// Шкала запаса: 8 делений, чем ниже пинг — тем больше заполнено.
const METER_CELLS = 8;
function meterCells(ms) {
  if (!ms) return 0;
  return Math.max(1, Math.round(METER_CELLS * (1 - Math.min(1, ms / 1000))));
}

function renderPool() {
  if (localActive()) {
    poolInfo.textContent = pool.length ? `локальный обход · ${pool.length} в резерве` : "локальный обход · без резерва";
    return;
  }
  if (!pool.length) {
    poolInfo.textContent = "обход блокировок YouTube · пул пуст";
    return;
  }
  const best = Math.min(...pool.map((x) => x.ms || 1e9));
  poolInfo.textContent = `${pool.length} прокси · лучший ${Math.round(best)} мс`;
}

function makeRow({ rank, label, ms, msText, ok, current, active, dim, auto, title, onClick }) {
  const row = document.createElement("div");
  row.className =
    "row" +
    (current ? " current" : "") +
    (active ? " active" : "") +
    (auto ? " auto" : "") +
    (dim ? " dim" : "") +
    (ok ? "" : " dead");
  row.tabIndex = 0;
  row.setAttribute("role", "button");
  if (title) row.title = title;

  const rankEl = document.createElement("span");
  rankEl.className = "rank";
  rankEl.textContent = rank || "—";
  row.appendChild(rankEl);

  const a = document.createElement("span");
  a.className = "addr";
  a.textContent = label;
  row.appendChild(a);

  const msEl = document.createElement("span");
  msEl.className = "ms";
  msEl.textContent = ok ? (ms ? String(Math.round(ms)) : msText || "—") : msText || "нет";
  row.appendChild(msEl);

  const meter = document.createElement("span");
  meter.className = "meter";
  const filled = ok && ms ? meterCells(ms) : 0;
  for (let i = 0; i < METER_CELLS; i++) {
    const cell = document.createElement("i");
    if (i < filled) cell.className = "on";
    meter.appendChild(cell);
  }
  row.appendChild(meter);

  row.addEventListener("click", onClick);
  row.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      onClick();
    }
  });
  return row;
}

function renderList() {
  listEl.textContent = "";

  listEl.appendChild(
    makeRow({
      rank: "—",
      label: "Авто — лучший",
      ok: true,
      ms: pool.length ? pool[0].ms : null,
      active: !pinned && phase === "on",
      auto: true,
      title: "Автоматически выбирать лучший канал",
      onClick: () => send("auto"),
    })
  );

  // Свой канал — такая же строка списка, а не отдельная кнопка: трафик уходит
  // либо через него, либо через прокси, и выбирать надо в одном месте.
  if (localEnabled()) {
    const h = localHealth;
    const ok = !!(h && h.ok);
    listEl.appendChild(
      makeRow({
        rank: "00",
        label: "Локальный обход",
        ok: true,
        ms: ok ? h.ms : null,
        msText: ok ? null : h ? "нет" : "—",
        dim: !ok,
        current: localActive(),
        title: ok
          ? `${localAddr()} · ваш канал, видео ${Math.round(h.vms)} мс`
          : h && h.error
            ? `ciadpi на ${localAddr()}: ${h.error}`
            : `Проверить ciadpi на ${localAddr()}`,
        onClick: () => send(phase === "on" ? "auto" : "enable"),
      })
    );
  }

  pool.slice(0, 12).forEach((item, i) => {
    const entry = entryOf(item);
    listEl.appendChild(
      makeRow({
        rank: String(i + 1).padStart(2, "0"),
        label: item.addr,
        ms: item.ms,
        ok: true,
        current: item.addr === currentProxy,
        title: `${item.proto === "socks5" ? "SOCKS5" : "HTTP"} · ${item.addr} · ${Math.round(item.vms || item.ms || 0)} мс видео`,
        onClick: () => send("select", { addr: entry }),
      })
    );
  });

  const failed = list.filter((x) => !x.ok).slice(0, 5);
  for (const item of failed) {
    const entry = entryOf(item);
    listEl.appendChild(
      makeRow({
        rank: "—",
        label: item.addr,
        ok: false,
        title: `${item.proto === "socks5" ? "SOCKS5" : "HTTP"} · ${item.addr}`,
        onClick: () => send("select", { addr: entry }),
      })
    );
  }

  if (pool.length === 0 && failed.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "Пока пусто. Автопоиск уже ищет — или нажмите «Проверить».";
    listEl.appendChild(empty);
  }
}

function renderScan() {
  const running = scanning && scanning.running;
  scanBtn.disabled = !!running;
  scanInfo.hidden = !running;
  if (running) {
    const pct = scanning.total ? Math.round((scanning.done / scanning.total) * 100) : 0;
    scanInfo.textContent = `Проверяю прокси… ${scanning.done} из ${scanning.total} (${pct}%)`;
  }
}

async function load() {
  const data = await chrome.storage.local.get([
    "u_state",
    "u_pool",
    "u_list",
    "u_pinned",
    "u_scan",
    "u_autoscan",
    "u_settings",
    "u_local",
  ]);
  renderState(data.u_state || { phase: "off", message: "Выключено" });
  pool = Array.isArray(data.u_pool) ? data.u_pool : [];
  list = Array.isArray(data.u_list) ? data.u_list : [];
  pinned = data.u_pinned || null;
  scanning = data.u_scan || null;
  settings = data.u_settings || {};
  localHealth = data.u_local || null;
  autoscanEl.checked = data.u_autoscan !== false;
  renderPool();
  renderList();
  renderScan();
}

async function send(type, extra = {}) {
  try {
    const state = await chrome.runtime.sendMessage({ type, ...extra });
    if (state) renderState(state);
    await load();
  } catch (e) {
    renderState({ phase: "error", message: "Ошибка расширения: " + e.message });
  }
}

btn.addEventListener("click", () => {
  if (phase === "probing") return;
  send(phase === "on" ? "disable" : "enable");
});

scanBtn.addEventListener("click", () => send("scan", { count: 8 }));

autoscanEl.addEventListener("change", () => {
  chrome.storage.local.set({ u_autoscan: autoscanEl.checked });
});

chrome.storage.onChanged.addListener((changes) => {
  if (changes.u_state) renderState(changes.u_state.newValue || { phase: "off", message: "Выключено" });
  if (changes.u_pool) {
    pool = Array.isArray(changes.u_pool.newValue) ? changes.u_pool.newValue : [];
    renderPool();
    renderList();
  }
  if (changes.u_list) {
    list = Array.isArray(changes.u_list.newValue) ? changes.u_list.newValue : [];
    renderList();
  }
  if (changes.u_pinned) {
    pinned = changes.u_pinned.newValue || null;
    renderList();
  }
  if (changes.u_scan) {
    scanning = changes.u_scan.newValue || null;
    renderScan();
  }
  if (changes.u_settings) {
    settings = changes.u_settings.newValue || {};
    renderList();
  }
  if (changes.u_local) {
    localHealth = changes.u_local.newValue || null;
    renderList();
  }
});

$("help").addEventListener("click", () => {
  chrome.tabs.create({ url: chrome.runtime.getURL("help.html") });
});

$("settings").addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});

load();
