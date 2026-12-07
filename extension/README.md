# The mimic extension: connector 1 of ADR 0057

A Chrome extension (Manifest V3) that carries the WebAuthn calls of an allowed page to mimic and mimic's answers back. It holds no keys. mimic makes every credential, signs every answer, and audits each one with the real subject of the session ([sluis ADR 0057](https://github.com/truvity/sluis/blob/main/docs/decisions/0057-mimic-holds-virtual-passkeys-and-mailboxes-for-test-identities.md), "Connectors").

## How it works

| File | What it does |
|---|---|
| `background.js` | Reads mimic's allow-list at `GET /passkeys/hosts` and registers the two scripts below on its hosts. Forwards each call to `POST /passkeys/create` or `/passkeys/get`, with the session cookie of mimic's host and the page URL that the browser reports. It applies the allow-list's paths again before forwarding. |
| `page.js` | Runs in the page's own world, on the listed hosts only. Replaces `navigator.credentials.create` and `.get` for public-key credentials, and leaves every other credential type to the browser. Answers no autofill (conditional) call: only a call the person or the CI job starts on the page. |
| `bridge.js` | Relays between `page.js` and the worker. It adds nothing of its own. |
| `options.html`, `options.js` | mimic's address, for a person's install. |

There are three refusals in a row:
- the extension's host-and-path check;
- mimic's host check;
- mimic's check of the page URL.

The worker takes the page's URL from the browser, never from the page.

## A person's install

1. Load the folder as an unpacked extension (`chrome://extensions`, developer mode).
2. On the options page, set mimic's address and save. The extension reads the allow-list.
3. Sign in at mimic, and plug in a keychain at `/passkeys`.
4. Open a page of an allowed host. Its passkey registration and sign-in now use that keychain.

## A CI job

1. Write `config.json` beside `manifest.json`: `{"mimic": "<mimic's address>"}`. It wins over the options page.
2. Start Chromium with the folder loaded: `--disable-extensions-except=<dir> --load-extension=<dir>`, headless as `--headless=new`. With Playwright, use `chromium.launchPersistentContext`.
3. In that browser, open mimic and hand over the job's sluis token at `POST /session`. The session cookie lands on mimic's host.
4. Plug in a keychain: `POST /<profile>/<tenant>/passkeys/<identity>/plug`, with a JSON body.
5. Drive the relying party's pages.

Automated runs use Chromium only (ADR 0057). Firefox is not built yet.
