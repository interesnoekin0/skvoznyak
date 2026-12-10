const $ = (id) => document.getElementById(id);

const lines = (v) =>
  String(v || "")
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);

function portOr(value, fallback) {
  const p = Number(value);
  return Number.isInteger(p) && p >= 1 && p <= 65535 ? p : fallback;
}

function collect() {
  const manual = lines($("manual").value)
    .map((s) => s.replace(/^https?:\/\//, "").replace(/\/+$/, ""))
    .filter((s) => /^(\d{1,3}(\.\d{1,3}){3}:\d{2,5}|socks5:\/\/.+:\d{2,5})$/.test(s));

  return {
    u_autoscan: $("autoscan").checked,
    u_manual: manual,
    u_settings: {
      poolTarget: Number($("poolTarget").value) || 12,
      preferSocks: $("preferSocks").checked,
      customDomains: lines($("customDomains").value),
      blacklist: lines($("blacklist").value),
      localBypass: $("localBypass").checked,
      localPort: portOr($("localPort").value, 1080),
    },
  };
}

async function load() {
  const d = await chrome.storage.local.get(["u_autoscan", "u_settings", "u_manual"]);
  const s = d.u_settings || {};
  $("autoscan").checked = d.u_autoscan !== false;
  $("preferSocks").checked = !!s.preferSocks;
  $("poolTarget").value = String(s.poolTarget || 12);
  $("localBypass").checked = s.localBypass !== false;
  $("localPort").value = String(portOr(s.localPort, 1080));
  $("manual").value = (Array.isArray(d.u_manual) ? d.u_manual : []).join("\n");
  $("customDomains").value = (Array.isArray(s.customDomains) ? s.customDomains : []).join("\n");
  $("blacklist").value = (Array.isArray(s.blacklist) ? s.blacklist : []).join("\n");
  $("ver").textContent = "v" + chrome.runtime.getManifest().version;
}

function flashSaved() {
  $("saved").hidden = false;
  setTimeout(() => ($("saved").hidden = true), 2000);
}

$("form").addEventListener("submit", async (e) => {
  e.preventDefault();
  await chrome.storage.local.set(collect());
  flashSaved();
});

$("localCheck").addEventListener("click", async () => {
  const btn = $("localCheck");
  const out = $("localResult");
  btn.disabled = true;
  out.className = "hint";
  out.textContent = "Проверяю…";
  try {
    // сохраняем порт до проверки — background читает его из настроек
    await chrome.storage.local.set(collect());
    const r = await chrome.runtime.sendMessage({ type: "local", force: true });
    if (!r || r.enabled === false) {
      out.textContent = "Локальный обход выключен";
    } else if (r.ok) {
      out.textContent = `Отвечает: сайт ${Math.round(r.ms)} мс, видео ${Math.round(r.vms)} мс`;
      out.className = "hint ok";
    } else {
      out.textContent = `Не отвечает на ${r.addr}: ${r.error || "нет соединения"}`;
      out.className = "hint bad";
    }
  } catch (e) {
    out.textContent = "Ошибка: " + ((e && e.message) || e);
    out.className = "hint bad";
  } finally {
    btn.disabled = false;
  }
});

$("close").addEventListener("click", () => window.close());

load();
