const input = document.getElementById("mimic");
const status = document.getElementById("status");
chrome.storage.local.get("mimic").then((s) => { input.value = s.mimic || ""; });
document.getElementById("save").addEventListener("click", async () => {
  await chrome.storage.local.set({ mimic: input.value.trim() });
  const r = await chrome.runtime.sendMessage({ refresh: true });
  status.textContent = r && r.ok ? `Allowed hosts: ${r.hosts.map((h) => h.host + (h.paths ? " " + h.paths.join(" ") : "")).join(", ")}` : `Not read: ${r ? r.why : "no answer"}`;
});
