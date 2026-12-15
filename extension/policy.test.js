// The extension's policy against the table that the Go side passes too: `node --test extension/`.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const policy = require("./policy.js");

const table = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "testdata", "passkey-policy.json"), "utf8"));

test("the suffix list takes the hosts of the table and no others", () => {
  for (const c of table.hosts) assert.strictEqual(policy.hostOK(c.host), c.ok, `host ${c.host}`);
});

test("what is asked of the person is the host and nothing wider", () => {
  assert.deepStrictEqual(policy.originsOf("idp.devel.truvity.xyz"), ["https://idp.devel.truvity.xyz/*"]);
  assert.deepStrictEqual(policy.originsOf("localhost"), ["http://localhost/*", "https://localhost/*"]);
});

test("an entry names its pages one way, and no paths never means the whole host", () => {
  for (const c of table.entries) assert.strictEqual(policy.entryOK(c.entry), c.ok, JSON.stringify(c.entry));
});

test("a page is allowed by its host, its port and its path, and by no encoded dot or slash", () => {
  for (const c of table.pages) assert.strictEqual(policy.pageAllowed(table.page_entries, c.page), c.ok, `${c.name}: ${c.page}`);
});
