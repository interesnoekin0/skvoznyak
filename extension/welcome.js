document.getElementById("ver").textContent = "v" + chrome.runtime.getManifest().version;

document.getElementById("open").addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});

document.getElementById("close").addEventListener("click", () => {
  window.close();
});
