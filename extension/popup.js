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
}

function msClass(ms) {
  if (!ms) return "bad";
  if (ms <= 500) return "good";
  if (ms <= 900) return "mid";
  return "bad";
}

function renderPool() {
  if (!pool.length) {
    poolInfo.textContent = "YouTube без преград · пул пуст";
    return;
  }
  const best = Math.min(...pool.map((x) => x.ms || 1e9));
  poolInfo.textContent = `YouTube без преград · ${pool.length} прокси, лучший ${Math.round(best)} мс`;
}

function makeRow({ label, entry, ms, mbps, ok, current, auto, title, onClick }) {
  const row = document.createElement("div");
  row.className = "row" + (current ? " current" : "") + (auto ? " auto" : "");
  row.tabIndex = 0;
  row.setAttribute("role", "button");
  if (title) row.title = title;

  const tick = document.createElement("span");
  tick.className = "tick";
  tick.textContent = current ? "✓" : "";
  row.appendChild(tick);

  const a = document.createElement("span");
  a.className = "addr";
  a.textContent = label;
  row.appendChild(a);

  const chips = document.createElement("span");
  chips.className = "chips";

  const msChip = document.createElement("span");
  if (ok && ms) {
    msChip.className = "chip ms " + msClass(ms);
    msChip.textContent = `${Math.round(ms)} мс`;
  } else if (ok) {
    msChip.className = "chip ms muted";
    msChip.textContent = "—";
  } else {
    msChip.className = "chip ms bad";
    msChip.textContent = "таймаут";
  }
  chips.appendChild(msChip);

  if (ok && mbps) {
    const sp = document.createElement("span");
    sp.className = "chip sp";
    sp.textContent = `${mbps.toFixed(1)}M`;
    sp.title = `${mbps.toFixed(1)} Мбит/с`;
    chips.appendChild(sp);
  }

  row.appendChild(chips);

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
      label: "Авто — лучший",
      ok: true,
      ms: pool.length ? pool[0].ms : null,
      mbps: pool.length ? pool[0].mbps : null,
      current: !pinned && phase === "on",
      auto: true,
      title: "Автоматически выбирать лучший прокси из пула",
      onClick: () => send("auto"),
    })
  );

  for (const item of pool.slice(0, 12)) {
    const entry = entryOf(item);
    listEl.appendChild(
      makeRow({
        label: item.addr,
        entry,
        ms: item.ms,
        mbps: item.mbps,
        ok: true,
        current: item.addr === currentProxy,
        title: `${item.proto === "socks5" ? "SOCKS5" : "HTTP"} · ${item.addr}`,
        onClick: () => send("select", { addr: entry }),
      })
    );
  }

  const failed = list.filter((x) => !x.ok).slice(0, 5);
  for (const item of failed) {
    const entry = entryOf(item);
    listEl.appendChild(
      makeRow({
        label: item.addr,
        entry,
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
  ]);
  renderState(data.u_state || { phase: "off", message: "Выключено" });
  pool = Array.isArray(data.u_pool) ? data.u_pool : [];
  list = Array.isArray(data.u_list) ? data.u_list : [];
  pinned = data.u_pinned || null;
  scanning = data.u_scan || null;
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
});

$("help").addEventListener("click", () => {
  chrome.tabs.create({ url: chrome.runtime.getURL("help.html") });
});

$("settings").addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});

load();
