# The mimic extension: connector 1 of ADR 0057

A Chrome extension (Manifest V3) that carries the WebAuthn calls of an allowed page to mimic and mimic's answers back. It holds no keys. mimic makes every credential, signs every answer, and audits each one with the real subject of the session ([sluis ADR 0057](https://github.com/truvity/sluis/blob/main/docs/decisions/0057-mimic-holds-virtual-passkeys-and-mailboxes-for-test-identities.md), "Connectors").

## How it works

| File | What it does |
|---|---|
| `background.js` | Reads mimic's allow-list at `GET /passkeys/hosts` and registers the two scripts below on the listed paths of its hosts, and on nothing wider. Whenever it cannot read the allow-list (no address, mimic gone, an error, an answer that is no list) it unregisters them, and the browser's own WebAuthn is back. Forwards each call to `POST /passkeys/create` or `/passkeys/get`, with the session cookie of mimic's host and the page URL that the browser reports. It applies the allow-list's paths again before forwarding. |
| `page.js` | Runs in the page's own world, on the listed pages only; before each call it asks the worker whether the page is still on the allow-list, and a call from a page that is not goes to the browser's own `create` or `get`. Replaces `navigator.credentials.create` and `.get` for public-key credentials, and leaves every other credential type to the browser. Answers no autofill (conditional) call: only a call the person or the CI job starts on the page. When mimic answers a sign-in with a list of passkeys, it shows the list in a closed shadow root, as text only, and asks mimic again with the one the person picks. |
| `bridge.js` | Relays between `page.js` and the worker. It adds nothing of its own. |
| `policy.js` | The one place of the extension's host policy: the suffix list of hosts it may take over WebAuthn on (below). Loaded by the worker, by the options page and by the tests. |
| `options.html`, `options.js` | mimic's address, for a person's install, and the grant of each host of the allow-list. |

## Which hosts, and who decides

The extension asks for no host at install: its manifest holds `localhost` as a required host permission and `https://*/*` only as an *optional* one. A host of mimic's allow-list gets the extension's scripts only after the person grants it on the options page, one host at a time (a CI job's browser is started with the permissions granted, as its profile is its own).

Besides the person's grant, the extension takes a host only if it is on its suffix list, `HOST_SUFFIXES` and `TEST_DOMAINS` and `isTestHost` in `policy.js`, whatever mimic's allow-list says:
- `localhost`;
- a `-test` host, one under `truvity.xyz` or `truvity.com` with a label that ends in `-test`, such as `idp.devel-test.truvity.xyz`;
- a host of the development hubs: `devel.truvity.xyz` and the hosts under it.

mimic's own config check (`checkPasskeyHost` in `config.go`) applies the same list, and a test holds both to one table, `testdata/passkey-policy.json`. To add a domain, change both and the table in one commit. Run the extension's tests with `node --test extension/*.test.js`; `go test` runs them too when Node is installed.

The path guard of `policy.js` (`pathRefused`, `pageAllowed`) refuses a page whose path holds an encoded dot or slash (`%2e`, `%2f`, `%5c`), a `;`, or a `.` or `..` segment, and a page with a port off `localhost`. It is a filter, not a boundary: it keeps out the honest mistake and the obvious bypass, such as `/realms/hub/%2e%2e/staff/login`. mimic applies the same guard (`pathRefused` in `passkey.go`), and both are tested against `testdata/passkey-policy.json`.

There are four refusals in a row:
- the extension's host-and-path check;
- mimic's host check;
- mimic's check of the page URL;
- mimic's check that the host is bound to the tenant of the plugged keychain (`passkeys.hosts[].tenants`). The extension knows no tenants: this one is mimic's alone.

The worker takes the page's URL from the browser, never from the page, and sends mimic its origin and path only: no query and no fragment, which carry a sign-in's session code and tab id. mimic logs the same. The refresh message of the options page is taken only from the extension's own options page (its sender id and URL), which opens in a tab like any page.

## A person's install

1. Download the extension from mimic itself, `<mimic>/passkeys/extension.zip` (the passkey page links to it), and unzip it. It holds a `config.json` that names that mimic, and mimic's own origin is among its host permissions.
2. Load the folder as an unpacked extension (`chrome://extensions`, developer mode).
3. On the options page, grant each host of the allow-list that you want it to take over.
4. Sign in at mimic, and plug in a keychain at `/passkeys`.
5. Open a page of an allowed host. Its passkey registration and sign-in now use that keychain. When the keychain holds more than one passkey for the page, the extension shows them, newest first, and you pick one, as on a real device. A cancel is the browser's `NotAllowedError`.

Loading this folder from a checkout works too. Then set mimic's address on the options page and save: the options page asks for mimic's own origin, which the worker needs to read the allow-list.

## A CI job

1. Write `config.json` beside `manifest.json`: `{"mimic": "<mimic's address>"}`. It wins over the options page.
2. Start Chromium with the folder loaded: `--disable-extensions-except=<dir> --load-extension=<dir>`, headless as `--headless=new`. With Playwright, use `chromium.launchPersistentContext`.
3. In that browser, open mimic and hand over the job's sluis token at `POST /session`. The session cookie lands on mimic's host.
4. Plug in a keychain: `POST /<profile>/<tenant>/passkeys/<identity>/plug`, with a JSON body.
5. Drive the relying party's pages.

Automated runs use Chromium only (ADR 0057). Firefox is not built yet.

mimic's own CI does this in `TestTheExtensionInHeadlessChromium` (`browser_test.go`, `just browser`): it loads the extension as mimic serves it, on a relying party page on `localhost`, and checks a registration and a sign-in, a page off the allow-list, and the refusal of a keychain of a tenant that the host is not bound to.
