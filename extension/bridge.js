// mimic's connector: relays WebAuthn calls between page.js, in the page's own world, and the extension's worker. It
// adds nothing: the worker takes the page's URL from the browser, not from the page.
window.addEventListener("message", (e) => {
  if (e.source !== window || !e.data || e.data.mimic !== "request") return;
  const { id, kind, publicKey, credential } = e.data;
  chrome.runtime.sendMessage({ kind, publicKey, credential }, (answer) => {
    if (!answer) {
      const why = chrome.runtime.lastError ? chrome.runtime.lastError.message : "no answer from the extension";
      answer = { error: "NotAllowedError", error_description: why };
    }
    window.postMessage({ mimic: "answer", id, answer }, window.location.origin);
  });
});
