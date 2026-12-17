// mimic's connector (sluis ADR 0057, connector 1): the extension's worker. It reads mimic's allow-list, takes over
// navigator.credentials on the allowed pages (a host listed with paths only under them; any other page, and any call
// when the allow-list cannot be read, is left to the browser's own WebAuthn), and
// forwards each WebAuthn call to mimic under the person's or the CI job's mimic session. It holds no keys: mimic makes
// every credential and signs every answer, and audits each one.

// The policy: the suffix list of hosts, and what to ask the person to grant.
importScripts("policy.js");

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

const SCRIPT_IDS = ["mimic-page", "mimic-bridge"];

// dropScripts takes the takeover off every page: no scripts, and no host to answer for. It runs on every way a refresh
// can fail, so that a mimic that is gone, or that dropped a host, leaves the browser's own WebAuthn alone.
async function dropScripts() {
  try {
    await chrome.storage.session.remove("hosts");
  } catch (e) {
    // nothing to remove
  }
  try {
    await chrome.scripting.unregisterContentScripts({ ids: SCRIPT_IDS });
  } catch (e) {
    // none registered
  }
}

// refresh reads the allow-list and registers the two content scripts on the pages that the policy takes and the person
// has granted: the listed paths of a host, or its whole host. A host outside the suffix list is dropped whatever mimic
// says; a host that the person has not yet granted is listed, as not granted, and gets no script (the options page asks
// for it). Whenever it cannot read the allow-list, it unregisters the scripts.
async function refresh() {
  let r;
  try {
    r = await refreshOnce();
  } catch (e) {
    r = { ok: false, why: String(e) };
  }
  if (!r.ok) await dropScripts();
  return r;
}

async function refreshOnce() {
  const base = await mimicURL();
  if (!base) return { ok: false, why: "no mimic URL: set it on the options page" };
  const r = await fetch(base + "/passkeys/hosts", { credentials: "include" });
  if (!r.ok) return { ok: false, why: `mimic answered ${r.status} for its allow-list` };
  const listed = (await r.json()).hosts || [];
  const hosts = [];
  const refused = [];
  for (const h of listed) {
    if (!entryOK(h)) {
      refused.push(String(h && h.host));
      continue;
    }
    hosts.push({ ...h, granted: await chrome.permissions.contains({ origins: originsOf(h.host) }) });
  }
  const granted = hosts.filter((h) => h.granted);
  const matches = granted.flatMap(matchesOf);
  await dropScripts();
  if (matches.length) {
    await chrome.storage.session.set({ hosts: granted });
    // Not across sessions: after a restart the scripts are back only when mimic's allow-list has been read again.
    await chrome.scripting.registerContentScripts([
      { id: "mimic-page", matches, js: ["page.js"], runAt: "document_start", world: "MAIN", persistAcrossSessions: false },
      { id: "mimic-bridge", matches, js: ["bridge.js"], runAt: "document_start", persistAcrossSessions: false },
    ]);
  }
  return { ok: true, hosts, refused };
}

chrome.runtime.onInstalled.addListener(() => { refresh(); });
chrome.runtime.onStartup.addListener(() => { refresh(); });
// A host the person grants or takes back on the options page, or in the browser's own settings, changes the scripts.
chrome.permissions.onAdded.addListener(() => { refresh(); });
chrome.permissions.onRemoved.addListener(() => { refresh(); });

// fromOptionsPage says whether a message comes from this extension's own options page. The options page opens in a tab,
// so a sender with a tab is no sign of a page's content script: the sender's id and URL are.
function fromOptionsPage(sender) {
  return sender.id === chrome.runtime.id && typeof sender.url === "string" && sender.url.split(/[?#]/)[0] === chrome.runtime.getURL("options.html");
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg && msg.refresh) {
    if (!fromOptionsPage(sender)) return false;
    refresh().then(reply, (e) => reply({ ok: false, why: String(e) }));
    return true;
  }
  if (!sender.tab || sender.frameId !== 0 || !sender.url || !msg || !["check", "create", "get"].includes(msg.kind)) return false;
  (async () => {
    const hosts = await hostsNow();
    const on = pageAllowed(hosts, sender.url);
    // "check" asks whether the page is on the allow-list. A call from a page that is not (off the paths, or after the
    // scripts were dropped) goes to the browser's own WebAuthn, as if the extension were not there.
    if (msg.kind === "check") return { allowed: on };
    if (!on) return { fallthrough: true };
    const base = await mimicURL();
    const r = await fetch(`${base}/passkeys/${msg.kind}`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      // The page as mimic may log it: origin and path. The query and the fragment of a sign-in page carry its session
      // code and tab id, and mimic needs neither.
      // credential: the passkey the person picked from mimic's list, on a get that mimic answered with that list.
      body: JSON.stringify({
        origin: new URL(sender.url).origin,
        url: new URL(sender.url).origin + rawPathOf(sender.url),
        publicKey: msg.publicKey,
        ...(msg.kind === "get" && typeof msg.credential === "string" && msg.credential ? { credential: msg.credential } : {}),
      }),
    });
    let body = {};
    try {
      body = await r.json();
    } catch (e) {
      // not JSON
    }
    if (r.ok) return { credential: body };
    // 300: the keychain holds more than one passkey for the page, and a person picks one, as on a real device.
    if (r.status === 300 && msg.kind === "get" && Array.isArray(body.choices)) return { choose: body.choices };
    return { error: body.error || "NotAllowedError", error_description: body.error_description || `mimic answered ${r.status}` };
  })().then(reply, (e) => reply({ error: "NotAllowedError", error_description: String(e) }));
  return true;
});
