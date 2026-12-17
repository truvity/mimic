// mimic's connector: runs in the page's own world, on the pages that mimic's allow-list names (the worker registers it
// on those and on nothing wider), and takes over navigator.credentials.create and .get for public-key credentials. The
// options go to mimic in their WebAuthn JSON form; mimic's answer comes back as a PublicKeyCredential. Other credential
// types go to the browser as before, and so does every call from a page that is not on the allow-list.
(() => {
  const creds = navigator.credentials;
  if (!creds || !window.PublicKeyCredential) return;
  const browserCreate = creds.create.bind(creds);
  const browserGet = creds.get.bind(creds);

  const enc = (v) => {
    const b = v instanceof ArrayBuffer ? new Uint8Array(v) : new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    let s = "";
    for (const x of b) s += String.fromCharCode(x);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const dec = (s) => {
    let t = s.replace(/-/g, "+").replace(/_/g, "/");
    while (t.length % 4) t += "=";
    const bin = atob(t);
    const b = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
    return b.buffer;
  };
  const toJSON = (o) => {
    if (o instanceof ArrayBuffer || ArrayBuffer.isView(o)) return enc(o);
    if (Array.isArray(o)) return o.map(toJSON);
    if (o && typeof o === "object") {
      const r = {};
      for (const k of Object.keys(o)) r[k] = toJSON(o[k]);
      return r;
    }
    return o;
  };

  let seq = 0;
  const pending = new Map();
  window.addEventListener("message", (e) => {
    if (e.source !== window || !e.data || e.data.mimic !== "answer") return;
    const done = pending.get(e.data.id);
    if (!done) return;
    pending.delete(e.data.id);
    done(e.data.answer);
  });
  const ask = (kind, publicKey, credential) => new Promise((resolve) => {
    seq += 1;
    const id = `mimic-${seq}-${crypto.randomUUID()}`;
    pending.set(id, resolve);
    window.postMessage({ mimic: "request", id, kind, publicKey, credential }, window.location.origin);
  });

  // chooser shows mimic's list of passkeys for the page, as a real device does when it holds more than one, and answers
  // the id the person picks, or null when they cancel. It is drawn in a closed shadow root, with text nodes only: a user
  // name is shown, never parsed as markup.
  const chooser = (choices, signal) => new Promise((resolve, reject) => {
    const host = document.createElement("div");
    const root = host.attachShadow({ mode: "closed" });
    const el = (tag, style, text) => {
      const e = document.createElement(tag);
      Object.assign(e.style, style);
      if (text !== undefined) e.textContent = text;
      return e;
    };
    const backdrop = el("div", {
      position: "fixed", inset: "0", zIndex: "2147483647", background: "rgba(0, 0, 0, 0.45)",
      display: "flex", alignItems: "center", justifyContent: "center", font: "14px/1.4 system-ui, sans-serif",
    });
    const box = el("div", {
      background: "#fff", color: "#1a1a1a", borderRadius: "8px", padding: "16px", boxSizing: "border-box",
      width: "min(26rem, calc(100vw - 32px))", maxHeight: "80vh", overflow: "auto", boxShadow: "0 8px 32px rgba(0, 0, 0, 0.3)",
    });
    box.setAttribute("role", "dialog");
    box.setAttribute("aria-modal", "true");
    box.setAttribute("aria-label", "Choose a passkey");
    box.append(el("div", { fontWeight: "600", marginBottom: "4px" }, "Choose a passkey"));
    box.append(el("div", { color: "#555", marginBottom: "12px" }, `mimic holds ${choices.length} passkeys for ${location.hostname}.`));
    const buttons = [];
    const finish = (value) => {
      host.remove();
      document.removeEventListener("keydown", onKey, true);
      if (signal) signal.removeEventListener("abort", onAbort);
      resolve(value);
    };
    const onKey = (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        finish(null);
      }
    };
    const onAbort = () => {
      host.remove();
      document.removeEventListener("keydown", onKey, true);
      reject(new DOMException("aborted", "AbortError"));
    };
    for (const c of choices) {
      const b = el("button", {
        display: "block", width: "100%", textAlign: "left", margin: "0 0 8px", padding: "8px 10px", cursor: "pointer",
        background: "#f4f4f6", color: "#1a1a1a", border: "1px solid #d0d0d6", borderRadius: "6px", font: "inherit",
      });
      b.type = "button";
      b.append(el("div", { fontWeight: "600", overflowWrap: "anywhere" }, c.user_name || "(no user name)"));
      const made = new Date(c.created);
      b.append(el("div", { color: "#555", fontSize: "12px" }, `made ${isNaN(made) ? c.created : made.toLocaleString()}`));
      b.addEventListener("click", () => finish(c.id));
      buttons.push(b);
      box.append(b);
    }
    const cancel = el("button", {
      marginTop: "4px", padding: "6px 12px", cursor: "pointer", background: "transparent", color: "#1a1a1a",
      border: "1px solid #d0d0d6", borderRadius: "6px", font: "inherit",
    }, "Cancel");
    cancel.type = "button";
    cancel.addEventListener("click", () => finish(null));
    box.append(cancel);
    backdrop.append(box);
    root.append(backdrop);
    document.addEventListener("keydown", onKey, true);
    if (signal) signal.addEventListener("abort", onAbort);
    (document.body || document.documentElement).append(host);
    if (buttons[0]) buttons[0].focus();
  });

  const own = (proto, props) => {
    const o = Object.create(proto);
    for (const [k, v] of Object.entries(props)) Object.defineProperty(o, k, { value: v, enumerable: true });
    return o;
  };
  const build = (j, kind) => {
    const r = j.response;
    let response;
    if (kind === "create") {
      const ad = dec(r.authenticatorData);
      const pk = dec(r.publicKey);
      response = own(AuthenticatorAttestationResponse.prototype, {
        clientDataJSON: dec(r.clientDataJSON),
        attestationObject: dec(r.attestationObject),
        getTransports: () => r.transports.slice(),
        getAuthenticatorData: () => ad.slice(0),
        getPublicKey: () => pk.slice(0),
        getPublicKeyAlgorithm: () => r.publicKeyAlgorithm,
      });
    } else {
      response = own(AuthenticatorAssertionResponse.prototype, {
        clientDataJSON: dec(r.clientDataJSON),
        authenticatorData: dec(r.authenticatorData),
        signature: dec(r.signature),
        userHandle: r.userHandle ? dec(r.userHandle) : null,
      });
    }
    return own(PublicKeyCredential.prototype, {
      id: j.id,
      rawId: dec(j.rawId),
      type: j.type,
      authenticatorAttachment: j.authenticatorAttachment,
      response,
      getClientExtensionResults: () => JSON.parse(JSON.stringify(j.clientExtensionResults || {})),
      toJSON: () => JSON.parse(JSON.stringify(j)),
    });
  };

  const take = (kind, browser) => async function (options) {
    if (!options || !options.publicKey) return browser(options);
    // A page that is not on mimic's allow-list (off its paths, or the scripts were dropped since) keeps the browser's own
    // WebAuthn. This runs before everything else: also the autofill call below is the browser's on such a page.
    const gate = await ask("check");
    if (!gate.allowed) return browser(options);
    // The autofill (conditional) sign-in would sign at once, with no one pressing anything: mimic answers only a
    // modal call, which the person or the CI job starts on the page.
    if (kind === "get" && options.mediation === "conditional") {
      return new Promise((_, reject) => {
        if (options.signal) options.signal.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
      });
    }
    if (options.signal && options.signal.aborted) throw new DOMException("aborted", "AbortError");
    const publicKey = toJSON(options.publicKey);
    let answer = await ask(kind, publicKey);
    if (answer.choose) {
      const picked = await chooser(answer.choose, options.signal);
      if (!picked) throw new DOMException("The operation either timed out or was not allowed.", "NotAllowedError");
      answer = await ask(kind, publicKey, picked);
    }
    if (answer.fallthrough) return browser(options);
    if (answer.error) {
      if (answer.error === "TypeError") throw new TypeError(answer.error_description);
      throw new DOMException(answer.error_description || answer.error, answer.error);
    }
    return build(answer.credential, kind);
  };
  Object.defineProperty(creds, "create", { value: take("create", browserCreate), configurable: true, writable: true });
  Object.defineProperty(creds, "get", { value: take("get", browserGet), configurable: true, writable: true });
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
  PublicKeyCredential.isConditionalMediationAvailable = async () => false;
})();
