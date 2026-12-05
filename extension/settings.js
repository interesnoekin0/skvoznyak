const $ = (id) => document.getElementById(id);

const lines = (v) =>
  String(v || "")
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);

async function load() {
  const d = await chrome.storage.local.get(["u_autoscan", "u_settings", "u_manual"]);
  const s = d.u_settings || {};
  $("autoscan").checked = d.u_autoscan !== false;
  $("preferSocks").checked = !!s.preferSocks;
  $("poolTarget").value = String(s.poolTarget || 12);
  $("manual").value = (Array.isArray(d.u_manual) ? d.u_manual : []).join("\n");
  $("customDomains").value = (Array.isArray(s.customDomains) ? s.customDomains : []).join("\n");
  $("blacklist").value = (Array.isArray(s.blacklist) ? s.blacklist : []).join("\n");
  $("ver").textContent = "v" + chrome.runtime.getManifest().version;
}

$("form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const manual = lines($("manual").value)
    .map((s) => s.replace(/^https?:\/\//, "").replace(/\/+$/, ""))
    .filter((s) => /^(\d{1,3}(\.\d{1,3}){3}:\d{2,5}|socks5:\/\/.+:\d{2,5})$/.test(s));

  await chrome.storage.local.set({
    u_autoscan: $("autoscan").checked,
    u_manual: manual,
    u_settings: {
      poolTarget: Number($("poolTarget").value) || 12,
      preferSocks: $("preferSocks").checked,
      customDomains: lines($("customDomains").value),
      blacklist: lines($("blacklist").value),
    },
  });

  $("saved").hidden = false;
  setTimeout(() => ($("saved").hidden = true), 2000);
});

$("close").addEventListener("click", () => window.close());

load();
