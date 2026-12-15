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
  const ask = (kind, publicKey) => new Promise((resolve) => {
    seq += 1;
    const id = `mimic-${seq}-${crypto.randomUUID()}`;
    pending.set(id, resolve);
    window.postMessage({ mimic: "request", id, kind, publicKey }, window.location.origin);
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
    const answer = await ask(kind, toJSON(options.publicKey));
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
