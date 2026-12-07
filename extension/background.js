// mimic's connector (sluis ADR 0057, connector 1): the extension's worker. It reads mimic's allow-list, takes over
// navigator.credentials on the pages of the listed hosts (and, for a host listed with paths, only under them), and
// forwards each WebAuthn call to mimic under the person's or the CI job's mimic session. It holds no keys: mimic makes
// every credential and signs every answer, and audits each one.

// mimic's base URL: config.json beside this file (written by a CI job before it loads the extension) wins over the
// value of the options page.
async function mimicURL() {
  try {
    const r = await fetch(chrome.runtime.getURL("config.json"));
    if (r.ok) {
      const c = await r.json();
      if (c.mimic) return c.mimic.replace(/\/+$/, "");
    }
  } catch (e) {
    // no config.json: a person's install
  }
  const s = await chrome.storage.local.get("mimic");
  return (s.mimic || "").replace(/\/+$/, "");
}

async function hostsNow() {
  const s = await chrome.storage.session.get("hosts");
  return s.hosts || [];
}

// refresh reads the allow-list and registers the two content scripts on its hosts.
async function refresh() {
  const base = await mimicURL();
  if (!base) return { ok: false, why: "no mimic URL: set it on the options page" };
  const r = await fetch(base + "/passkeys/hosts", { credentials: "include" });
  if (!r.ok) return { ok: false, why: `mimic answered ${r.status} for its allow-list` };
  const hosts = (await r.json()).hosts || [];
  await chrome.storage.session.set({ hosts });
  const matches = [];
  for (const h of hosts) {
    if (h.host === "localhost") matches.push("http://localhost/*", "https://localhost/*");
    else matches.push(`https://${h.host}/*`);
  }
  try {
    await chrome.scripting.unregisterContentScripts({ ids: ["mimic-page", "mimic-bridge"] });
  } catch (e) {
    // none registered yet
  }
  if (matches.length) {
    await chrome.scripting.registerContentScripts([
      { id: "mimic-page", matches, js: ["page.js"], runAt: "document_start", world: "MAIN" },
      { id: "mimic-bridge", matches, js: ["bridge.js"], runAt: "document_start" },
    ]);
  }
  return { ok: true, hosts };
}

// allowed applies the allow-list to the page that sent a call, as mimic does again on its side.
function allowed(hosts, pageURL) {
  let u;
  try {
    u = new URL(pageURL);
  } catch (e) {
    return false;
  }
  if (u.protocol !== "https:" && !(u.protocol === "http:" && u.hostname === "localhost")) return false;
  const h = hosts.find((x) => x.host === u.hostname);
  if (!h) return false;
  if (!h.paths || !h.paths.length) return true;
  const p = u.pathname;
  if (p.includes("/../") || p.includes("/./")) return false;
  return h.paths.some((x) => p.startsWith(x));
}

chrome.runtime.onInstalled.addListener(() => { refresh(); });
chrome.runtime.onStartup.addListener(() => { refresh(); });

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg && msg.refresh && !sender.tab) {
    refresh().then(reply, (e) => reply({ ok: false, why: String(e) }));
    return true;
  }
  if (!sender.tab || sender.frameId !== 0 || !sender.url || !msg || (msg.kind !== "create" && msg.kind !== "get")) return false;
  (async () => {
    const hosts = await hostsNow();
    if (!allowed(hosts, sender.url)) {
      return { error: "SecurityError", error_description: "the page is not on mimic's allow-list" };
    }
    const base = await mimicURL();
    const r = await fetch(`${base}/passkeys/${msg.kind}`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ origin: new URL(sender.url).origin, url: sender.url, publicKey: msg.publicKey }),
    });
    let body = {};
    try {
      body = await r.json();
    } catch (e) {
      // not JSON
    }
    if (r.ok) return { credential: body };
    return { error: body.error || "NotAllowedError", error_description: body.error_description || `mimic answered ${r.status}` };
  })().then(reply, (e) => reply({ error: "NotAllowedError", error_description: String(e) }));
  return true;
});
