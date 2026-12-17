// The worker, run in a vm with a stand-in for the chrome API and for fetch: `node --test extension/background.test.js`.
// It shows what the worker does with the scripts when a refresh succeeds and on each way it fails.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

// Values made inside the worker's vm context are of its realm; compare them as plain JSON.
const same = (a, b) => assert.deepStrictEqual(JSON.parse(JSON.stringify(a)), b);

const HUB = "idp.devel.truvity.xyz";

// worker loads background.js into a fresh context. `net` is what fetch answers for mimic's allow-list: a function that
// returns {status, body} or throws. `granted` is the set of origins that the person has granted.
function worker({ mimic = "https://mimic.example", net, granted = [] }) {
  const registered = new Map();
  const session = {};
  const listeners = { message: [] };
  const calls = [];
  const noop = { addListener() {} };
  const chrome = {
    runtime: {
      id: "ext-id",
      getURL: (p) => `chrome-extension://ext-id/${p}`,
      onInstalled: noop,
      onStartup: noop,
      onMessage: { addListener: (f) => listeners.message.push(f) },
    },
    permissions: { onAdded: noop, onRemoved: noop, contains: async ({ origins }) => origins.every((o) => granted.includes(o)) },
    storage: {
      local: { get: async () => (mimic ? { mimic } : {}) },
      session: {
        get: async () => ({ hosts: session.hosts }),
        set: async (o) => Object.assign(session, o),
        remove: async (k) => { delete session[k]; },
      },
    },
    scripting: {
      unregisterContentScripts: async ({ ids }) => { for (const id of ids) registered.delete(id); },
      registerContentScripts: async (list) => { for (const s of list) registered.set(s.id, s); },
    },
  };
  const fetch = async (url, init) => {
    calls.push(String(url));
    if (String(url).startsWith("chrome-extension://")) return { ok: false };
    const a = net(String(url), init);
    return { ok: a.status === 200, status: a.status, json: async () => a.body };
  };
  const ctx = vm.createContext({ chrome, fetch, URL, console, Set, Promise, Array, JSON, String });
  ctx.importScripts = (f) => vm.runInContext(fs.readFileSync(path.join(__dirname, f), "utf8"), ctx, { filename: f });
  vm.runInContext(fs.readFileSync(path.join(__dirname, "background.js"), "utf8"), ctx, { filename: "background.js" });
  // message sends a message to the worker and answers what it replied, or undefined when it did not take it.
  const message = (msg, sender) => new Promise((resolve) => {
    let taken = false;
    for (const l of listeners.message) {
      if (l(msg, sender, resolve)) taken = true;
    }
    if (!taken) resolve(undefined);
  });
  return { ctx, registered, session, calls, message };
}

const allowList = (hosts) => () => ({ status: 200, body: { hosts } });
const hubEntry = { host: HUB, paths: ["/realms/hub/"] };
const hubGranted = [`https://${HUB}/*`];

test("a refresh registers the scripts on the listed paths only, and not across sessions", async () => {
  const w = worker({ net: allowList([hubEntry]), granted: hubGranted });
  const r = await w.ctx.refresh();
  assert.strictEqual(r.ok, true);
  for (const id of ["mimic-page", "mimic-bridge"]) {
    same(w.registered.get(id).matches, [`https://${HUB}/realms/hub/*`]);
    assert.strictEqual(w.registered.get(id).persistAcrossSessions, false);
  }
});

test("a whole host is a pattern of the whole host, and only for a test host", async () => {
  const entries = [{ host: "rp-test.truvity.xyz", whole_host: true }, { host: "github.com", whole_host: true }];
  const w = worker({ net: allowList(entries), granted: ["https://rp-test.truvity.xyz/*"] });
  const r = await w.ctx.refresh();
  same(w.registered.get("mimic-page").matches, ["https://rp-test.truvity.xyz/*"]);
  same(r.refused, ["github.com"]);
});

test("a host that the person has not granted, or that the suffix list refuses, gets no script", async () => {
  const w = worker({ net: allowList([hubEntry, { host: "github.com", paths: ["/login/"] }]), granted: ["https://github.com/*"] });
  const r = await w.ctx.refresh();
  assert.strictEqual(w.registered.size, 0);
  same(r.refused, ["github.com"]);
  assert.strictEqual(r.hosts[0].granted, false);
});

// Each way a refresh can fail drops the scripts that an earlier refresh registered.
const failures = {
  "no mimic URL": { mimic: "", net: () => { throw new Error("not asked"); } },
  "mimic answers an error": { net: () => ({ status: 503, body: {} }) },
  "mimic answers 501, passkeys off": { net: () => ({ status: 501, body: { error: "passkeys_off" } }) },
  "mimic cannot be reached": { net: () => { throw new TypeError("Failed to fetch"); } },
  "mimic answers something that is not JSON": { net: () => ({ status: 200, get body() { throw new SyntaxError("not JSON"); } }) },
};
for (const [name, f] of Object.entries(failures)) {
  test(`a failed refresh unregisters the scripts: ${name}`, async () => {
    let failing = false;
    const w = worker({ ...f, net: (u, i) => (failing ? f.net(u, i) : allowList([hubEntry])()), granted: hubGranted, mimic: f.mimic === "" ? "" : "https://mimic.example" });
    if (f.mimic === "") {
      // with no URL there was no earlier success to undo: register by hand, as a stale script would be
      w.registered.set("mimic-page", { id: "mimic-page" });
      w.registered.set("mimic-bridge", { id: "mimic-bridge" });
    } else {
      assert.strictEqual((await w.ctx.refresh()).ok, true);
      assert.strictEqual(w.registered.size, 2);
      failing = true;
    }
    const r = await w.ctx.refresh();
    assert.strictEqual(r.ok, false);
    assert.strictEqual(w.registered.size, 0);
    assert.strictEqual(w.session.hosts, undefined);
  });
}

test("a call from a page off the listed paths falls through to the browser, and nothing goes to mimic", async () => {
  const w = worker({ net: allowList([hubEntry]), granted: hubGranted });
  await w.ctx.refresh();
  const before = w.calls.length;
  const tab = { tab: { id: 1 }, frameId: 0 };
  const on = await w.message({ kind: "check" }, { ...tab, url: `https://${HUB}/realms/hub/login` });
  const off = await w.message({ kind: "check" }, { ...tab, url: `https://${HUB}/realms/staff/login` });
  const call = await w.message({ kind: "create", publicKey: {} }, { ...tab, url: `https://${HUB}/realms/staff/login` });
  same([on, off, call], [{ allowed: true }, { allowed: false }, { fallthrough: true }]);
  assert.strictEqual(w.calls.length, before);
});

test("after a failed refresh, even a listed page falls through", async () => {
  let up = true;
  const w = worker({ net: () => (up ? allowList([hubEntry])() : { status: 503, body: {} }), granted: hubGranted });
  await w.ctx.refresh();
  up = false;
  await w.ctx.refresh();
  const answer = await w.message({ kind: "get", publicKey: {} }, { tab: { id: 1 }, frameId: 0, url: `https://${HUB}/realms/hub/login` });
  same(answer, { fallthrough: true });
});

const optionsPage = { id: "ext-id", url: "chrome-extension://ext-id/options.html", tab: { id: 7 }, frameId: 0 };

test("the options page, which opens in a tab, may ask for a refresh; a page's script and another extension may not", async () => {
  const w = worker({ net: allowList([hubEntry]), granted: hubGranted });
  const r = await w.message({ refresh: true }, optionsPage);
  assert.strictEqual(r.ok, true);
  assert.strictEqual(w.registered.size, 2);
  const w2 = worker({ net: allowList([hubEntry]), granted: hubGranted });
  const from = {
    "a page's content script": { id: "ext-id", tab: { id: 1 }, frameId: 0, url: `https://${HUB}/realms/hub/login` },
    "a page that spoofs the options page in its query": { id: "ext-id", tab: { id: 1 }, frameId: 0, url: `https://${HUB}/?chrome-extension://ext-id/options.html` },
    "another extension": { ...optionsPage, id: "other-id" },
    "the options page's URL on another extension": { ...optionsPage, url: "chrome-extension://other-id/options.html" },
    "no sender url": { id: "ext-id" },
  };
  for (const [name, sender] of Object.entries(from)) {
    assert.strictEqual(await w2.message({ refresh: true }, sender), undefined, name);
  }
  assert.strictEqual(w2.registered.size, 0);
  assert.strictEqual(w2.calls.length, 0);
});

test("mimic gets the page's origin and path, never its query or fragment", async () => {
  let sent;
  const net = (u, init) => {
    if (u.endsWith("/passkeys/hosts")) return { status: 200, body: { hosts: [hubEntry] } };
    sent = { u, body: JSON.parse(init.body) };
    return { status: 200, body: { id: "x" } };
  };
  const w = worker({ net, granted: hubGranted });
  await w.ctx.refresh();
  const url = `https://${HUB}/realms/hub/login-actions/authenticate?session_code=SECRET&tab_id=T#frag`;
  const answer = await w.message({ kind: "create", publicKey: { rp: {} } }, { tab: { id: 1 }, frameId: 0, url });
  same(answer, { credential: { id: "x" } });
  assert.strictEqual(sent.u, "https://mimic.example/passkeys/create");
  assert.strictEqual(sent.body.url, `https://${HUB}/realms/hub/login-actions/authenticate`);
  assert.strictEqual(sent.body.origin, `https://${HUB}`);
  assert.doesNotMatch(JSON.stringify(sent), /SECRET|frag/);
});

test("a get that mimic answers with a list hands the list to the page, and the person's pick goes back to mimic", async () => {
  const sent = [];
  const choices = [{ id: "bmV3", user_name: "a@trustform.test", created: "2026-12-17T20:00:00Z" }, { id: "b2xk", user_name: "b@trustform.test", created: "2026-12-16T20:00:00Z" }];
  const net = (u, init) => {
    if (u.endsWith("/passkeys/hosts")) return { status: 200, body: { hosts: [hubEntry] } };
    const body = JSON.parse(init.body);
    sent.push(body);
    return body.credential ? { status: 200, body: { id: body.credential } } : { status: 300, body: { error: "choose", choices } };
  };
  const w = worker({ net, granted: hubGranted });
  await w.ctx.refresh();
  const page = { tab: { id: 1 }, frameId: 0, url: `https://${HUB}/realms/hub/login` };
  same(await w.message({ kind: "get", publicKey: {} }, page), { choose: choices });
  assert.strictEqual("credential" in sent[0], false);
  same(await w.message({ kind: "get", publicKey: {}, credential: "b2xk" }, page), { credential: { id: "b2xk" } });
  assert.strictEqual(sent[1].credential, "b2xk");
  // A create never carries a pick, and a 300 to a create is an error like any other.
  await w.message({ kind: "create", publicKey: {}, credential: "b2xk" }, page);
  assert.strictEqual("credential" in sent[2], false);
});
