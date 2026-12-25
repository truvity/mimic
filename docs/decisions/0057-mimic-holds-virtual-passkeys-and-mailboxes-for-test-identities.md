# 0057 — mimic holds virtual passkey keychains and mailboxes for its test identities, and serves only the test installations

**Status:** Accepted; partly superseded by [0058](0058-a-test-identity-is-a-user-of-its-own-for-each-caller-and-run-and-a-tenant-names-its-callers.md)
**Date:** 2026-11-29
**Moved:** from [truvity/sluis](https://github.com/truvity/sluis/blob/457d24320370e5edadbcfaddeae20b5c247a8f94/docs/decisions/0057-mimic-holds-virtual-passkeys-and-mailboxes-for-test-identities.md), number and text unchanged

Proposal: [issue #1991](https://github.com/truvity/sluis/issues/1991).

## Context

[0054](0054-mimic-is-a-test-identity-provider-of-fixed-identities-on-development-only.md) makes mimic the test upstream of development: fixed identities on reserved test domains, reached through the stable sluis, with the real person or job in `act`. [0056](0056-mimic-shows-a-chooser-of-fixed-identities-when-none-is-named.md) adds a chooser of those identities.

Two parts of a sign-in still need a real person's things. A realm that asks for a passkey needs an authenticator, and the person's own security key or phone tests the person's device, not the test identity. A realm that sends a verify-email mail needs a mailbox, and a test identity's address is on a `.test` or `.example` domain that no real mail server accepts.

A test that can mint passkeys or read mail for anyone is a forgery tool. So the same rules as 0054 hold: every signature and every mailbox is tied to a real person or job, and nothing mimic makes may pass on an installation where real people sign in.

The group's rule for development sign-in bounds the scope. On development, the primary installation of the group's identity provider is the only sign-in for employees. Test identities live in the `-test` installations, the test lanes of the development installations. A `-test` realm keeps its primary's rules and differs only in its mail sink, its acceptance of passkeys and its test database. mimic serves those only, so it never stands in for an employee's own sign-in.

The maintainer decided the parts below, and accepted this record, on 2026-11-29.

## Decision

### One mimic on development

- **Development runs one mimic installation, with one tenant per party,** as in 0054. Every `-test` realm uses its own tenant's identities, keychains and mailboxes, and, like every installation on development, points its SMTP at that one installation's Mailpit.

### Virtual passkey keychains

- **mimic holds keychains.** There is one keychain per tenant and per fixed identity of 0054. A keychain holds WebAuthn credentials (passkeys): a credential id, an rpId, a user handle, a signature counter and the flags it was made with.
- **Keys are generated in mimic and never leave it.** mimic makes each credential's key pair (ES256) at registration and signs each attestation and assertion itself. The private key is kept only sealed, under a key that mimic derives from its own secret (HKDF, as for its other derived keys); the secret comes from the installation's secret store, as 0054's keys do. No API, page or export returns a private key. mimic answers registration with attestation format `none`.
- **Each credential carries mimic's own AAGUID.** It is a marker for audit and for display, not a control (see Guards below).
- **mimic signs only for an rpId on its allow-list.** The allow-list holds exact hosts, never a wildcard: the derived hosts of the `-test` installations, read from the deployment's naming data that mimic receives as config, and `localhost`. A request for any other rpId is refused and audited.
- **Every signature is audited** as a mimic signature: the tenant, the identity, the credential, the rpId, the flags, the counter, and `act` naming the real person or job of the session, as in 0054.

### The web page that controls them

mimic's web page sits behind the same sign-in at the stable sluis and the same act-as group of the tenant as 0054. A person who may act in a tenant can:

| Action | What it does |
|---|---|
| Keychains and credentials | Create, list and delete keychains and their credentials; the page shows credential ids and public keys, never a private key |
| Plug in | Choose which keychain is plugged into the person's browser; one at a time per session |
| Approve | Approve each request by hand, or auto-approve per relying party (rpId) |
| Flags | Set the authenticator data flags of the next answers: UP, UV, BE and BS |
| Failures | Inject a failure: the user cancels, a timeout, the signature counter goes backwards, or authenticator data for a wrong rpId |
| Audit | Show every signature of the keychains the person may see |

A CI job sets the same things through mimic's API with its session from 0054's hand-off (`POST /session`). The page follows 0056's page rules: escaped output, no script it does not ship, a strict content security policy and a session-bound token on every POST.

### Connectors, in build order

A connector carries a WebAuthn request from a browser to mimic and the answer back. It holds no keys.

1. **A Chrome and Firefox extension.** On allow-listed origins only, it takes over `navigator.credentials.create` and `navigator.credentials.get` in the page, forwards the request to mimic under the person's mimic session, and returns mimic's answer (UNVERIFIED 2026-11-29 that both browsers let an extension replace these calls in the page's own world). The extension holds no keys. Its origin allow-list is mimic's list of exact hosts, read from mimic, so mimic and the extension refuse the same hosts.
2. **The same extension in an automated browser.** A CI job (Playwright) starts Chromium with the extension loaded and its mimic session from 0054's hand-off, and a planned `sluis-mimic browse` command opens such a browser for a person. Automation has no connector of its own: mimic signs every request, CI's as well as a person's, and audits each one. Automated runs use Chromium only, because an automated Firefox loads an extension less readily (UNVERIFIED 2026-11-29).
3. **A virtual USB (uhid) FIDO2 device.** Parked; see Roads not taken.

### Guards

- **The rpId binds a credential to the `-test` host.** A WebAuthn credential signs only for the rpId it was made for, and a browser lets a page use only an rpId that is its own host or a parent of it. So a mimic credential made for a `-test` host cannot sign for a primary host (READ 2026-11-29, the identity provider owners' statement). The rule holds on both sides: every realm, primary and `-test` alike, uses its own installation's host as rpId, never a parent domain, and the identity provider's configuration generator checks it (READ 2026-11-29, the identity provider owners' statement). A `-test` host is a sibling of the primary host, never its parent, so no rpId of one can cover the other; mimic's exact-host list refuses a parent domain as well.
- **Three refusals stand in a row.** The browser's rpId check, the extension's host allow-list and mimic's own rpId allow-list each refuse a primary host, so a primary-lane request is refused three times before a key is used.
- **Staging and production staff realms allow only real hardware authenticators,** by an allow-list of authenticator models (READ 2026-11-29, the identity provider owners' statement).
- **The AAGUID is not a control.** With attestation `none` an AAGUID is self-asserted, so mimic's AAGUID marks a credential in audit and on pages and refuses nothing. sluis reads it the same way: its AAGUID allow-list counts only behind a verified attestation, and a passkey with format `none` is never `hardware-attested` ([0017](https://github.com/truvity/sluis/blob/457d24320370e5edadbcfaddeae20b5c247a8f94/docs/decisions/0017-identity-and-sign-in.md), READ 2026-11-29).

### Virtual mailboxes

- **mimic receives mail for its tenants' test domains,** the reserved `.test` and `.example` domains of 0054, and shows one mailbox per fixed identity, `<local part>@<tenant's domain>`, on its page, behind the same act-as group. Tests read mail through mimic's API.
- **It is built on Mailpit,** run inside the mimic installation as the SMTP sink (MIT licence and latest release v1.34.0 of 2026-11-17, MEASURED 2026-11-29 from the project's repository). mimic's page and API read Mailpit; nobody reaches Mailpit's own page or API directly.
- **Relaying out is off.** Mail to a recipient that is not at a tenant's test domain is refused at `RCPT TO` with a permanent error, not dropped. A refusal shows in the sending installation's log at once, so a primary installation pointed at mimic by mistake, or a real address in a test, fails loudly. A silent drop would hide both and lose a real person's mail. Whether Mailpit's own recipient filter does this, or mimic fronts it, is the component's build (UNVERIFIED 2026-11-29 that Mailpit has such a filter).
- **All of development sends its mail to mimic,** primary installations included. Development has no real mail provider. Employees sign in to the primary installations through their upstream, whose e-mail the realms trust, so no development flow mails an employee. A mail to a real address is refused at `RCPT TO` as above, so it fails loudly and is never delivered. Staging and production keep a real mail provider. The maintainer decided this on 2026-11-29.

### Proof of done

A test identity in a `-test` installation of the group's identity provider registers, gets its verify-email mail in mimic, opens the link in a mimic browser, and signs in with a mimic passkey.

## Consequences

- Development can test passkey registration, passkey sign-in and e-mail verification end to end, in CI and by hand, with no person's device and no real mailbox, and every signature and mail names the real person or job in `act`.
- Failure paths a real authenticator rarely shows (a cancel, a timeout, a counter that goes backwards, a wrong rpId, BE and BS combinations) become testable on purpose.
- The proof of done waits for the `-test` installations of the group's identity provider, which come in a step after the primary one. Their realm files point SMTP at mimic and accept mimic passkeys, with the rpId only on `-test` hosts.
- A brokered auto-link (account linking) needs a verified e-mail, or "trust e-mail" on the upstream. mimic's verify-email mail covers registration in the `-test` installations; the primary staff realms trust e-mail on their upstream, so they send no mail to their people. A flow that one day must mail an employee on development fails loudly at mimic and needs a decision of its own. On staging and production, mail goes to a real provider: the cloud mail service of the vendor's own account, over SMTP with STARTTLS required (READ 2026-11-29, the identity provider owners' statement).
- mimic gets durable state for the first time. Today it holds codes in memory and sessions in sealed cookies; keychains, counters and the audit must survive a restart, and its one replica stays one.
- mimic gets bigger: a WebAuthn authenticator, a page with more actions, a connector or two to keep working across browser releases, and a Mailpit to run and upgrade.
- A test tool now holds software passkey keys. They exist only for fixed test identities, on development, for `-test` hosts and `localhost`. Each is born in mimic and never leaves it, which is what [principle 1](https://github.com/truvity/sluis/blob/457d24320370e5edadbcfaddeae20b5c247a8f94/docs/principles.md#1-a-key-is-born-in-its-store-and-never-leaves-it) asks of a key; [0024](https://github.com/truvity/sluis/blob/457d24320370e5edadbcfaddeae20b5c247a8f94/docs/decisions/0024-root-custody-and-the-signing-api.md) speaks of the product's authority and wrapping keys and does not reach a test tool's keys, as it did not reach 0054's signing key.
- mimic's durable state (keychains, counters, the audit) goes in a database of its own on development, on the shared database cluster of its namespace, as the deployment places one database per release.
- The automated path costs the extension first: nothing automated runs before connector 1 exists.
- No requirement row follows: mimic is a test tool, as 0054 says.

## Roads not taken

- **A browser virtual authenticator for automation.** The W3C WebAuthn WebDriver extension ("Virtual Authenticators") and the Chrome DevTools Protocol `WebAuthn` domain give an automated browser an authenticator of its own. It signs inside the browser, and a credential is added to it with its private key (UNVERIFIED 2026-11-29), so the key would leave mimic and mimic would not see each assertion to audit it. A variant with throwaway credentials made in the browser keeps mimic's keys at home but cannot use a test identity's keychain and audits nothing. The maintainer chose on 2026-11-29 to keep every key in mimic and to run the extension in automated browsers instead.
- **Only a visible chromedp Chrome.** The passkeys exist only in that one window, so a person's own browser and a CI run cannot share a keychain.
- **An extension that holds the keys.** The key leaves the test tool and lives in every browser profile that installs it, where mimic cannot audit its use.
- **The person registers their own passkey.** It tests the person's device and binds it to a test identity, not a passkey of the test identity.
- **The operating systems' passkey-provider APIs.** A native app per operating system, to ship and sign, for what a browser connector already does.
- **A virtual USB (uhid) FIDO2 device now.** A root daemon on each machine, needed only for the operating system's own passkey dialogs; parked until a test needs those dialogs.
- **A wildcard allow-list.** A wildcard over an installation's hosts would also match its primary hosts, so the extension and mimic would let a primary-lane request through.
- **A deny-list of mimic's AAGUID.** The identity provider's WebAuthn policy has an allow-list of acceptable AAGUIDs and no deny-list, and with attestation `none` the AAGUID is self-asserted, so any software authenticator could send another (READ 2026-11-29, the identity provider owners' statement).
- **A real mail provider for development's primary installations.** No development flow mails an employee: they sign in through their upstream, whose e-mail the realms trust. A second mail path on development would be one more sender to keep, and one more place where a test mail could reach a real address.
- **A product's own Postmark or SendGrid sender.** It proves one product's mail only, and those are HTTP APIs, not the SMTP the identity provider sends with.
- **Our own SMTP server instead of Mailpit.** More code to write and keep, for a sink that exists.
- **MailHog.** Unmaintained: its latest release, v1.0.1, is of 2020-08-11, and its last push of 2024-02-13 (MEASURED 2026-11-29).

## Follow-ups

- The proposal issue of this record ([#1991](https://github.com/truvity/sluis/issues/1991)).
- The keychains, the page, the audit and connector 1, the Chrome and Firefox extension (issue to be opened).
- Connector 2: the extension in automated Chromium for CI, and `sluis-mimic browse` (issue to be opened).
- The mailbox component on Mailpit, with the refusal of other domains ([#1995](https://github.com/truvity/sluis/issues/1995)).
- The `-test` installations of the group's identity provider, whose realm files point SMTP at mimic and accept mimic passkeys; the proof of done waits for them. They are the deployment's work, outside this repository.
- Open: the exact `-test` hosts. Their form is settled by the deployment's naming (siblings of the primary host); the list itself comes with the `-test` installations, and until then the allow-list holds `localhost` only.
