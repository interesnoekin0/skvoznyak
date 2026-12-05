const $ = (id) => document.getElementById(id);

function kv(target, pairs) {
  target.textContent = "";
  for (const [k, v, cls] of pairs) {
    const a = document.createElement("span");
    a.textContent = k;
    const b = document.createElement("span");
    b.textContent = v;
    if (cls) b.className = cls;
    target.append(a, b);
  }
}

function fmtTime(ts) {
  if (!ts) return "—";
  return new Date(ts).toLocaleString("ru-RU", { hour12: false });
}

async function render() {
  const d = await chrome.runtime.sendMessage({ type: "diag" });
  if (!d) return;

  const st = d.state || {};
  kv($("state"), [
    ["Режим", st.phase === "on" ? "включено" : st.phase === "probing" ? "идёт поиск" : st.phase === "blocked" ? "конфликт расширений" : st.phase === "error" ? "ошибка" : "выключено", st.phase === "on" ? "ok" : st.phase === "blocked" || st.phase === "error" ? "bad" : ""],
    ["Сообщение", st.message || "—"],
    ["Прокси в работе", (d.chain && d.chain.length ? d.chain.join(" → ") : st.proxy) || "—"],
    ["Пул проверенных", String(d.pool)],
    ["В карантине", String(d.dead)],
    ["Целевой размер пула", String(d.settings.poolTarget)],
    ["Предпочитать SOCKS5", d.settings.preferSocks ? "да" : "нет"],
    ["Автопоиск", d.settings.autoscan === false ? "выключен" : "включён"],
  ]);

  kv($("checks"), [
    ["Управление прокси", d.levelOfControl, d.levelOfControl === "controlled_by_other_extensions" ? "bad" : "ok"],
    ["PAC Veil активен", d.pacHasMarker ? "да" : "нет", d.pacHasMarker ? "ok" : ""],
    [
      "Конфликт расширений",
      d.levelOfControl === "controlled_by_other_extensions"
        ? "другое расширение держит прокси — выключите его"
        : "нет",
      d.levelOfControl === "controlled_by_other_extensions" ? "bad" : "ok",
    ],
    ["Версия", d.version],
  ]);

  const log = $("log");
  log.textContent = "";
  if (!d.log || !d.log.length) {
    const e = document.createElement("div");
    e.textContent = "Пока пусто — событий с ошибками не было.";
    log.appendChild(e);
  } else {
    for (const item of d.log) {
      const row = document.createElement("div");
      row.textContent = `${fmtTime(item.ts)} · ${item.event}: ${item.detail}`;
      log.appendChild(row);
    }
  }
}

$("rescan").addEventListener("click", async () => {
  $("rescan").disabled = true;
  $("rescan").textContent = "Проверяю…";
  try {
    await chrome.runtime.sendMessage({ type: "scan", count: 8 });
  } finally {
    $("rescan").disabled = false;
    $("rescan").textContent = "Проверить прокси сейчас";
    await render();
  }
});

$("reset").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "reset" });
  await render();
});

$("settings").addEventListener("click", () => chrome.runtime.openOptionsPage());

$("ver").textContent = "v" + chrome.runtime.getManifest().version;
render();
setInterval(render, 3000);
