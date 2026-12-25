# mimic, the test upstream

`mimic` is a small OpenID Connect provider for tests. On development it stands in for a company's Google Workspace or Microsoft Entra ID tenant, so a realm of the group's identity provider, or a sluis instance under test, can federate to an upstream that a tester may sign in to. Every identity it mints is a fixed one from its config, on a made-up test domain. Every token names the real person or CI job behind it. The decision and the roads not taken are in the proposal, [#1950](https://github.com/truvity/sluis/issues/1950). The code is this repository, and the executable is `mimic`. It moved here from `tools/mimic` of sluis, where the executable was `sluis-mimic`; the design records stay in sluis ([0054](https://sluis.id/decisions/0054-mimic-is-a-test-identity-provider-of-fixed-identities-on-development-only/), [0056](https://sluis.id/decisions/0056-mimic-shows-a-chooser-of-fixed-identities-when-none-is-named/), [0057](https://sluis.id/decisions/0057-mimic-holds-virtual-passkeys-and-mailboxes-for-test-identities/)).

## What it's for

- **Development can test sign-in through Google or Entra.** A realm whose upstream is a company's tenant gets an upstream on development that nobody has to buy, and a browser test can run the whole flow.
- **Every test sign-in has a name.** A person signs in at the stable sluis first, with its multi-factor sign-in, and a CI job hands over its own sluis token. The tokens of mimic carry that subject in `act`, so a test account always leads back to who used it.
- **No token can pass for a real customer's.** The domains are under `.test` or `.example`, the issuer is mimic's, and mimic does not start outside development.

## Where it runs

mimic runs on development only. It refuses to start unless its config says `environment: devel`, and `mimic check` refuses such a config too. An installation on staging or production refuses mimic's issuers as an upstream. That refusal belongs to the deployment that sets each realm's upstream, because a copied config file could still name a mimic issuer.

mimic is a relying party of the **stable sluis**, the released installation that people and jobs already sign in to. It is never a relying party of a sluis instance under test: that instance would federate to mimic, which would sign in at that same instance, a loop that tests nothing.

Run one replica. Authorization codes are held in memory for a minute, so a second replica would refuse the codes of the first. Sessions are sealed cookies, so they survive a restart and a stable sluis that is down.

## The image

mimic is a test tool and not part of a product release (sluis ADR 0054, decision 1). The workflow `image.yaml` builds an image on every push to `master` and pushes it as `ghcr.io/truvity/mimic:master-<commit>`, the first 12 characters of the commit, for `linux/amd64` and `linux/arm64`; a tag `vX.Y.Z` pushes `ghcr.io/truvity/mimic:X.Y.Z`. The run's summary prints the digest; pin the image by it. The image is distroless and runs as a user that is not root, its entrypoint is `/usr/bin/mimic` and its default command is `serve -config /etc/mimic/mimic.yaml`. Build the same executable locally with `just build`.

## How a subject gets a session

A person:

1. A relying party sends the browser to a mimic issuer's `authorize` endpoint.
2. With no session, mimic sends the browser to `/login`, which sends it to the stable sluis with PKCE, a state and a nonce.
3. The person signs in there, and the stable sluis returns to mimic's `/callback`.
4. mimic redeems the code and checks the ID token: the issuer, the audience, the time window, the nonce and the signature. It also checks `amr` when `require_amr` is set.
5. mimic sets its session cookie and returns to the authorization request.

A CI job:

1. The job gets a token from the stable sluis by workload identity, for mimic's audience (`sluis.audience`, by default mimic's client id).
2. The job posts it: `POST /session` with `Authorization: Bearer <token>`. mimic checks it as in step 4 above and answers `204` with the session cookie.
3. A browser test runs the ordinary flow with that cookie. In Playwright, post the token with the browser context's `request`, so the cookie lands in the context, then open the relying party.

The session lasts `session_ttl`, one hour by default. `POST /logout` ends it.

### Choosing the identity at the hand-off

A relying party may not pass the `login_hint` on. The job then names the identity in the body of the hand-off:

```sh
curl -sc cookies -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"tenant": "/entra/example-a", "identity": "bob"}' "$MIMIC/session"
```

`tenant` is the issuer's path, `/<profile>/<tenant>`. An authorization request of that tenant with no `login_hint` then takes this identity; a `login_hint` wins, and another tenant is not affected. The choice admits nobody: it is refused unless the session could ask for the identity by hint (`403` without the tenant's `act_as`, `404` for an unknown tenant or identity, `400` for half a choice or an unknown key, `415` for a body that is not JSON), and a refused hand-off starts no session. The authorization endpoint checks the choice again as a hint. Both values are given or there is no body.

## Who may act as whom

A tenant names one group, `act_as`, whose holders may use its identities. mimic reads it from the `groups` claim of the stable sluis's token, the claim sluis puts grant names in. When the config names no group, it is `devel:shared:keycloak:<tenant>:act-as`. Grant names are narrowed to the audience, so mimic's client at the stable sluis lists the act-as things in its `groups` override. Without that, the group never reaches mimic.

**Rights are per tenant, and fail closed.** A session reaches a tenant's identities, keychains and mailboxes only through a group that the tenant names. A session that holds none of them gets nothing of that tenant, whoever started it. To keep the teams of one installation apart, give each tenant its own `act_as` and grant it to that team's people and CI jobs only.

A tenant may also list `keychain_groups`: further groups whose holders may use the identities' passkey keychains and mailboxes, and nothing else. It names one exception, such as a CI job of another team that registers and signs in with a keychain of this tenant at a page of the allow-list and reads the mail. A code for an identity still needs `act_as`: a tenant is often the upstream of a staff realm, and an identity there may carry the groups of an admin. Each group must reach the token, so mimic's clients at the stable sluis must carry it (a group their `requires` names is carried). The list is empty by default.

`mimic: code issued` records the group that admitted the code as `act_as`.

The identity is the `login_hint` of the authorization request, or, with none, the one the session named for that tenant at the hand-off. A tenant with one identity needs neither. In a tenant of two or more identities, a request with neither gets the chooser ([0056](https://sluis.id/decisions/0056-mimic-shows-a-chooser-of-fixed-identities-when-none-is-named/)): a plain page that lists the tenant's identities, each by name and username. A choice resumes the same authorization request with that identity as its `login_hint`, and every check below runs on it again. CI names the identity and never sees the chooser.

Each choice is a form that posts to `<issuer>/authorize/choose` with a token, an HMAC of the session cookie, the tenant and the request under a key derived from `keys.secret`. A choice whose token does not match the browser's own session is answered `403`, so a page on another site cannot pick an identity for a person. The chooser is shown only after the client, the redirect URI, PKCE, the session and the act-as group are checked, and it loads nothing and cannot be framed.

Any other request is refused back to the relying party:

| Request | Error |
|---|---|
| The session's groups do not hold the tenant's `act_as` (`keychain_groups` does not change this) | `access_denied` |
| The `login_hint` names no identity of the tenant, or the choice names none | `access_denied` |
| `prompt=none` and no `login_hint` in a tenant of two or more identities | `account_selection_required` |
| `prompt=none` with no session | `login_required` |

With a session, the person is signed in and only the choice of an identity is missing, so a silent request gets `account_selection_required` (OpenID Connect Core 1.0, section 3.1.2.6), not `login_required`.

## A user of its own for each run

`<username>+<run id>` names a new test user with no config, such as `alice+run-42`, wherever a username is taken: the `login_hint`, a mailbox and a keychain. `<username>` is a configured identity, and the run id is 1 to 32 lower-case letters, digits and `-`. The user has the configured identity's name and groups, and the same group admits to it: nothing more, nothing less. Its `sub` and its e-mail are its own, so a relying party sees a user it does not know, and a test of a first sign-in can run again. Anything else after the `+` is no identity.

mimic keeps nothing for such a user, except the passkeys and mail that the run makes. A run that registers passkeys deletes them when it ends: a keychain of a run stays until then, or until a restart of a mimic without `passkeys.store`. Users that a relying party made for runs stay there; removing them is the deployment's job.

In a query string, write the `+` as `%2B`; a bare `+` is read as a space.

## Config

```yaml
environment: devel                     # mimic refuses any other value
public_url: https://mimic.devel.example.com
listen: 127.0.0.1:8080
session_ttl: 1h
keys:
  signing: file:/run/mimic/signing.pem # PKCS#8 PEM: ECDSA P-256 (ES256) or RSA of 2048 bits or more (RS256)
  secret: env:MIMIC_SECRET             # at least 32 random bytes
sluis:                                 # the stable sluis, never the instance under test
  issuer: https://sluis.example.com
  client_id: mimic
  client_secret: env:MIMIC_SLUIS_CLIENT_SECRET
  algorithms: [ES384]
  require_amr: [hwk]
tenants:
  - name: example-a
    profile: entra
    domain: example-a.test             # under .test or .example only
    # mail_domain defaults to domain
    clients:
      - id: idp-staff-example-a
        redirect_uris: [https://idp.devel.example.com/realms/staff-example-a/broker/mimic-entra-example-a/endpoint]
        secret: env:MIMIC_CLIENT_STAFF_EXAMPLE_A
    identities:
      - {username: alice, name: Alice Example, groups: [staff, admins]}
      - {username: bob, email: bob.builder, name: Bob Example, groups: [staff]}
  - name: example-b
    profile: google
    domain: example-b.test
    clients:
      - id: idp-staff-example-b
        redirect_uris: [https://idp.devel.example.com/realms/staff-example-b/broker/mimic-google-example-b/endpoint]
        secret: env:MIMIC_CLIENT_STAFF_EXAMPLE_B
    identities:
      - {username: carol, name: Carol Example, groups: [staff]}
```

| Field | Meaning | Default |
|---|---|---|
| `environment` | Must be `devel` | none |
| `public_url` | Where relying parties reach mimic; each issuer is `<public_url>/<profile>/<tenant>`. HTTPS, or HTTP on a loopback address for a test | none |
| `listen` | The address the server listens on, behind the TLS front | `127.0.0.1:8080` |
| `session_ttl` | How long a session lasts, from 1m to 12h | `1h` |
| `keys.signing` | The signing key of every issuer | none |
| `keys.secret` | The secret that the subject hash and the cookie key are derived from (HKDF) | none |
| `sluis.issuer`, `sluis.client_id` | The stable sluis and mimic's client there | none |
| `sluis.client_secret` | That client's secret; empty for a public client, which uses PKCE alone | empty |
| `sluis.audience` | The audience a CI job's token must carry | `sluis.client_id` |
| `sluis.scopes` | The scopes of a person's sign-in; must hold `openid` | `[openid]` |
| `sluis.algorithms` | The algorithms accepted from the stable sluis | `[ES384]` |
| `sluis.require_amr` | When set, a person's ID token must carry one of these `amr` values | empty |
| `tenants[].name`, `profile` | The tenant's path and its profile, `entra` or `google` | none |
| `tenants[].domain` | The test domain of the identities' e-mail, under `.test` or `.example` | none |
| `tenants[].mail_domain` | The test domain of the identities' mailboxes, under `.test` or `.example`; two tenants share one only when they share `act_as` and `keychain_groups` | `domain` |
| `tenants[].act_as` | The sluis group whose holders may use the identities; it alone admits a code | `devel:shared:keycloak:<name>:act-as` |
| `tenants[].keychain_groups` | Further groups whose holders may use the identities' keychains and mailboxes; a code still needs `act_as` | none |
| `tenants[].clients[]` | The relying parties: an id, the exact redirect URIs, and a secret, or none for a public client | none |
| `tenants[].identities[]` | `username` (the `login_hint`), `email` (the start of the local part, at most 51 characters; the caller's `+<tag>` follows it), `name`, `groups` | `email` is the username |

A key or a secret is a source: `file:<path>` or `env:<NAME>`. A trailing newline is dropped. A source that mimic cannot read, or an empty one (an unset or empty variable, a missing file, or a file of a newline alone), stops the start when it is one of `keys` or `sluis.client_secret`. When it is a tenant's client secret, only that tenant is not ready: mimic logs an error that names it, answers `503` to every path under its issuer, adds a line `not ready: /<profile>/<tenant>` to `/healthz` (which stays `200`), and serves the other tenants; with no tenant ready it does not start. It reads secrets at its start only, so restart it after writing one. mimic never runs a client whose secret it could not read, and never runs it as a public client instead. On development the values come from the installation's secret store, such as AWS SSM Parameter Store, through environment variables or files that the runtime mounts. Make them for mimic alone: nothing is shared with any real identity provider. Keep the secret stable, because a new one gives every identity a new `sub`, and every relying party sees new accounts.

One setting is an environment variable, not a key of the file: `MIMIC_MAILPIT_URL`, the base URL of the HTTP API of the Mailpit that receives the tenants' mail, `http` or `https`, such as `http://mimic-mailpit.mimic.svc.cluster.local:8025`. Unset or empty turns the mailboxes off. A deployment can set it beside a config file that an older mimic reads as well.

`mimic check -config <file>` reads the config and every source, and exits `0` when mimic would start and serve every tenant. `mimic serve -config <file>` runs it. Unknown keys are refused.

## Issuers and endpoints

Each tenant is one issuer, `<public_url>/<profile>/<tenant>`, for example `https://mimic.devel.example.com/entra/example-a`.

| Path under the issuer | What it does |
|---|---|
| `/.well-known/openid-configuration` | Discovery: S256 only, `authorization_response_iss_parameter_supported: true` |
| `/jwks` | The key set: one key, its `kid` the RFC 7638 thumbprint |
| `/authorize` | The code flow, with `response_type=code`, an S256 `code_challenge` and `openid` in the scope; answers with `code`, `state` and `iss` (RFC 9207) |
| `POST /authorize/choose` | A choice of the chooser: the request, the identity's username as `login_hint`, and the token of the session |
| `/token` | Redeems a code once, within a minute, for the client, the redirect URI and the PKCE verifier it was issued for; client authentication `client_secret_basic`, `client_secret_post` or `none` |
| `/userinfo` | The claims for an access token of this issuer |

mimic's own paths are `/login`, `/callback`, `POST /session`, `/logout` and `/healthz`.

## Claims

An ID token (type `JWT`) and an access token (type `at+jwt`) live ten minutes and carry:

| Claim | Value |
|---|---|
| `iss` | The tenant's issuer |
| `sub` | A keyed hash (HMAC-SHA256, base64url) of the stable sluis's `sub`, the tenant and the identity: the same on every run while the secret stays |
| `aud` | The client id |
| `email`, `name` | `<email>+<tag>@<domain>`, and the identity's name. The tag is 12 hexadecimal characters, a keyed hash of the same three as `sub`: each caller has its own address, the same on every run, and it does not say who the caller is. A relying party holds an address once, so two callers of one identity would otherwise collide |
| `groups` | The identity's groups from config |
| `act` | `{"sub": <the stable sluis's sub>}` (RFC 8693, section 4.1) |
| `nonce`, `auth_time` | The request's nonce, and when the session started (ID token) |

A profile adds what its real counterpart sends:

| Profile | Adds |
|---|---|
| `entra` | `tid`, a stable UUID of the tenant; `oid`, a stable UUID of the identity for this subject; `ver: "2.0"`; `preferred_username`, the e-mail address |
| `google` | `hd`, the tenant's domain; `email_verified: true` |

## Mailboxes

mimic shows the mail that its tenants' test domains receive ([0057](https://sluis.id/decisions/0057-mimic-holds-virtual-passkeys-and-mailboxes-for-test-identities/), "Virtual mailboxes"). The installation runs [Mailpit](https://github.com/axllent/mailpit) beside mimic as the SMTP sink of development. mimic reads Mailpit's HTTP API at `MIMIC_MAILPIT_URL` and is its only client: nobody reaches Mailpit's own page or API. The refusal of every other recipient at `RCPT TO` is Mailpit's, set by the deployment: `--smtp-allowed-recipients` takes a regular expression and refuses any other recipient with `550 5.1.0` (READ 2026-11-30, Mailpit v1.34.0, `internal/smtpd`). With no `MIMIC_MAILPIT_URL` the mailboxes are off: their pages and API answer `501` and say so, and sign-in works as before.

Each fixed identity has one mailbox for each caller, `<email>+<tag>@<mail_domain>`: the local part of the `email` claim that this session's sign-in sends, at the tenant's mail domain, which is the tenant's `domain` unless the config names another. A realm that sends mail to a brokered identity sends it to the address of the identity's `email` claim, so with the default the mail lands in the mailbox of the caller who signed in. `GET /mailboxes/{identity}/messages` names the address in `mailbox`; read it there, do not build it. A message is in a mailbox when its `To`, `Cc` or `Bcc` holds the mailbox's address exactly. Another caller's address, and the plain `<email>@<mail_domain>`, are addresses of the catch-all.

Every other address at the tenant's mail domain has a mailbox too, the catch-all, under `/addresses/{address}`. A test that registers a new user at a realm gives it an address of its own, such as `<run-id>@<mail_domain>`, because the realm refuses an e-mail address it already holds, and reads the verify-email mail of that address there. The address's domain must be the tenant's mail domain exactly, in any case: another tenant's domain, a subdomain of it and a longer name that starts with it are all refused. The local part is a conservative subset of the dot-atom of RFC 5321: letters, digits, `_`, `+` and `-`, in atoms joined by single dots, at most 64 bytes. mimic answers the address in lower case. A fixed identity's address is an address of the catch-all too.

The mailboxes sit under the tenant's issuer and take the same session as the issuer: a person's sign-in, or a CI job's hand-off at `POST /session`. The session's groups must hold the tenant's `act_as`, and the identity must be the tenant's, so a tenant never shows another's mail.

| Path under the issuer | What it does |
|---|---|
| `GET /mailboxes/{identity}/messages` | The messages of the identity's mailbox, newest first, at most 100: `{"mailbox", "messages": [{"id", "from", "to", "subject", "received", "size", "snippet"}]}` |
| `GET /mailboxes/{identity}/messages/{id}` | One message: `id`, `mailbox`, `message_id`, `from`, `to`, `cc`, `reply_to`, `subject`, `date`, `size`, `text`, `html`, `links` and `truncated` |
| `DELETE /mailboxes/{identity}/messages/{id}` | Deletes the message; `204` |
| `DELETE /mailboxes/{identity}/messages` | Clears the mailbox: `{"mailbox", "deleted"}` |
| `GET /addresses/{address}/messages`, `GET /addresses/{address}/messages/{id}` | The same list and message for an address of the catch-all |
| `DELETE /addresses/{address}/messages/{id}`, `DELETE /addresses/{address}/messages` | The same delete and clear for an address of the catch-all |
| `GET /mail` | The page of the tenant's mailboxes |
| `GET /mail/{mailbox}`, `GET /mail/{mailbox}/{id}` | The page of a mailbox, and of a message |
| `POST /mail/{mailbox}/delete` | The page's delete (`id`) or clear (`all=1`), with the session's token |

`{identity}` is the identity's username, the `login_hint`. `{address}` is a whole address, such as `run-42@example-a.test`. A page's `{mailbox}` is either: an address when it holds an `@`, which no username does, and an identity when not. An address is `{"name", "address"}`, and a time is RFC 3339 in UTC. `links` are the `http` and `https` links of the message, from the anchors of the HTML body and the URLs of the text body, each once and unescaped, such as the verify-email link of the group's identity provider. A CI job reads it from there:

```sh
curl -sb cookies "$ISSUER/mailboxes/alice/messages" | jq -r '.messages[0].id'
curl -sb cookies "$ISSUER/mailboxes/alice/messages/$ID" | jq -r '.links[0]'
curl -sb cookies "$ISSUER/addresses/$RUN_ID@example-a.test/messages" | jq -r '.messages[0].id'
```

An error is JSON, `{"error", "error_description"}`: `401 no_session`, `403 access_denied` (the session does not hold the tenant's `act_as`), `404 not_found` (no such identity, an address that is not at the tenant's mail domain, or no such message in this mailbox), `501 mail_off` and `502 mail_sink` (Mailpit failed or answered too much).

Everything from Mailpit is untrusted, because it is whatever the sender wrote. mimic reads at most 4 MiB of a list and 16 MiB of a message, cuts the text and the HTML body to 1 MiB each (and says `truncated`), a header to 998 bytes, and makes every string valid UTF-8, with no control characters in a header. The page shows a message's HTML body as escaped source, never as markup, links only `http` and `https`, loads nothing, runs no script and cannot be framed; its delete forms carry a token bound to the session, as the chooser's do. A link opens in the person's own browser: no connector of 0057 exists yet to open it in a mimic browser.

mimic logs each list, read, delete and clear, and each refusal, with the tenant, the identity (empty for the catch-all, with `catch_all: true`), the mailbox's address, the message, and the real subject as `sluis_sub`, as it logs a code it issues. A refused address is logged as sent, cut to 320 bytes, with the tenant's mail domain.

Point a realm's SMTP at the installation's Mailpit, with a sender at the tenant's mail domain, such as `no-reply@<mail_domain>`.

## Passkeys

mimic holds virtual passkey keychains for its test identities ([0057](https://sluis.id/decisions/0057-mimic-holds-virtual-passkeys-and-mailboxes-for-test-identities/), "Virtual passkey keychains"): one keychain per tenant and fixed identity. A keychain holds WebAuthn credentials, each an ES256 key pair made by mimic at registration. The private key is kept only sealed, under a key derived from `keys.secret`, and no API or page returns it. mimic answers a registration with attestation `none` and its own AAGUID, a marker and never a control. The keychains are on when the config has `passkeys`, and they are kept in memory: a restart empties them, so a CI run registers its passkeys afresh. The durable store of 0057 is a later step.

**The allow-list.** `passkeys.hosts` holds the exact hosts mimic signs for, each the relying party id of its own pages. A host must also be on the suffix list (`passkeyHostSuffixes` in `config.go`): `localhost`, a `-test` host (a host of `truvity.xyz` or `truvity.com` with a label that ends in `-test`; `x-test.attacker.com` is refused), or a host of `devel.truvity.xyz`. `mimic check` refuses any other host, and so does the extension, which holds the same list in `extension/policy.js`; a test holds the two to one table, `testdata/passkey-policy.json`.
- An entry with `whole_host: true` is allowed for every page. It is allowed only for `localhost` or a `-test` host.
- An entry with `paths` is allowed only for pages under one of them. This is a primary host of development whose listed realms are the only ones there that keep passkeys, under the amendment of 0057.
- An entry with neither is refused by `mimic check`: no `paths` never means the whole host. Nor may an entry have both.
- `tenants` binds the host to the tenants whose keychains may register and sign there, each as `<profile>/<name>`, such as `google/example-b`. An entry with `paths` must name at least one: a primary host belongs to one perimeter, and a keychain of another tenant must not make or use passkeys there. On a `whole_host` entry it is optional, and none means every tenant. `mimic check` refuses a primary entry without it, a tenant the config does not hold, and a tenant listed twice.

mimic refuses, and logs, each of these:
- an origin whose host is not listed;
- a page outside the listed paths;
- a relying party id that is not the page's own host;
- a keychain of a tenant that the host's `tenants` does not name, `403 NotAllowedError`;
- an origin that is not `https`, other than `http` on `localhost`;
- an origin with a port, other than on `localhost`;
- a page path with an encoded dot (`%2e`), slash (`%2f`) or backslash (`%5c`), a `;`, or a `.` or `..` segment, such as `/realms/hub/%2e%2e/staff/login` or `/realms/hub/..;/staff/`.

The path guard is a filter, not a boundary. The page URL is what the connector reports, and a caller who holds a session may send any claim to `POST /passkeys/create`; a script on a listed page can also open another page of the same origin and call WebAuthn there. The guard keeps out the honest mistake and the obvious bypass. What bounds the damage is the short allow-list (the suffix list and the paths of each host), the tenants each host is bound to, and the act-as group of the tenant. mimic checks the binding itself on every registration and sign-in, against the keychain plugged into the session, so a caller who sends any claim still makes or uses no passkey of another tenant on a bound host.

**The connector** is the browser extension in [`extension/`](../extension/README.md). It reads the allow-list, takes over `navigator.credentials.create` and `.get` on the listed pages, and sends each call here under the person's or the CI job's mimic session. It holds no keys.

**Who may use a keychain.** A session plugs in one keychain at a time: an identity of a tenant whose `act_as` its groups hold. From then on, every registration and sign-in that the connector carries for that session uses that keychain, on the hosts bound to its tenant only. Every keychain of a tenant is shared by everyone who may act in the tenant, as its identities are.

| Path | What it does |
|---|---|
| `GET /passkeys/hosts` | The allow-list, `{"hosts": [{"host", "paths", "whole_host", "tenants"}]}`; no session needed |
| `POST /<profile>/<tenant>/passkeys/{identity}/plug` | Plugs the identity's keychain into the session: `{"tenant", "identity", "flags", "fail"}` |
| `GET /passkeys/plug`, `DELETE /passkeys/plug` | The plugged keychain (`404` when none); unplug, `204` |
| `PUT /passkeys/settings` | `{"flags": {"up", "uv", "be", "bs"}, "fail"}`: the flags of the next answers (default UP and UV), and a failure of the next answer only: `cancel`, `timeout`, `counter_back` or `wrong_rp` |
| `POST /passkeys/create`, `POST /passkeys/get` | The connector's calls: `{"origin", "url", "publicKey"}`, with the page's options in the WebAuthn JSON form; the answer is the credential in the same form, as `PublicKeyCredential.toJSON()` gives it |
| `POST /passkeys/get` with `credential` | The same call with the passkey a person picked from the list, its id in base64url. A `get` of a person's session whose keychain holds more than one passkey that the page allows answers `300` with `{"error": "choose", "choices": [{"id", "user_name", "created"}]}`, newest first |
| `GET /passkeys/extension.zip` | The extension for a person's install: `extension/` without its tests, a `config.json` that names this mimic, and mimic's own origin among the manifest's host permissions; no session needed |
| `GET /<profile>/<tenant>/passkeys/{identity}` | The keychain's credentials: `id`, `rp_id`, `user_handle`, `user_name`, `counter`, `created`, `public_key` (the uncompressed point) and `aaguid`; never a private key |
| `DELETE /<profile>/<tenant>/passkeys/{identity}/{credential}` | Deletes a credential, `204` |
| `GET /passkeys`, `POST /passkeys` | The page: the allow-list, the plugged keychain, its flags, a failure and its credentials, and the keychains the person may plug in; its forms carry a token bound to the session |

**The rules of the API:**
- A `POST` or `PUT` takes a JSON body only (`Content-Type: application/json`). A cross-site form cannot send one, and a cross-site script must pass a preflight that mimic never answers.
- An error of a call is `{"error", "error_description"}`. For `create` and `get`, `error` is the name of the `DOMException` the connector throws: `SecurityError`, `NotAllowedError`, `InvalidStateError`, `NotSupportedError` or `TypeError`.

**What mimic does when it answers.**
- **On a registration** it builds the client data as the browser does, and checks the challenge and the relying party id. It makes ES256 only, refuses an excluded credential that the keychain holds, and replaces a credential of the same relying party and user, as an authenticator does.
- **On a sign-in** it takes a credential of the keychain for the relying party, among `allowCredentials` when the page names any, and moves its counter on by one. A person picks it when there are more than one, as on a real device: mimic answers the list and the extension shows it. A CI job's session gets the newest, so a test that registers and then signs in needs no pick. A planned failure waits for the answer that signs.

mimic logs every credential it makes and every signature with:
- the tenant and the identity;
- the credential;
- the relying party id;
- the flags and the counter;
- the failure, if one was injected;
- the page;
- the real subject, as `sluis_sub` and `via`.

A CI job hands over its token at `POST /session`, plugs in a keychain, and starts Chromium with the extension loaded, its `config.json` naming mimic and its session cookie set on mimic's host.

**Kept over a restart.** With `passkeys.store`, mimic keeps the keychains in that file and reads it back at start: the public part in the clear, the private key sealed under the passkey key, as in memory. Each change replaces the file whole, through a temporary file in the same folder. mimic does not start on a file it cannot read, or when the folder takes no new file. The plugs are not kept: after a restart a session plugs its keychain in again. A new `keys.secret` makes the stored passkeys unusable; delete the file with it. Without `passkeys.store` the keychains are in memory, and a restart empties them.

**A person's install.** The passkey page links to `GET /passkeys/extension.zip`. Unzip it and load the folder at `chrome://extensions` with the developer mode on. It already names this mimic and may reach it; on its options page, grant the hosts of the allow-list. Then sign in here, plug in a keychain at `/passkeys`, and open a page of an allowed host.

## Pointing a Keycloak realm at mimic

Add an identity provider of the type OpenID Connect v1.0 to the realm, one per mimic tenant. Then add the realm's broker endpoint to the tenant's client in mimic.

1. Set the discovery endpoint to `<issuer>/.well-known/openid-configuration`, and give the provider an alias such as `mimic-entra-example-a`.
2. Set the client id and secret to the tenant's client in mimic, with client authentication "Client secret sent as basic auth".
3. Turn PKCE on, with the method S256.
4. Turn on passing `login_hint`, so a test can name the identity. A person who signs in by hand without one picks the identity on mimic's chooser.
5. Add the realm's redirect URI, `https://<keycloak>/realms/<realm>/broker/<alias>/endpoint`, to `redirect_uris` of the tenant's client in mimic.
6. Map the claims. Take the username from `email` or `preferred_username`, and the subject from `sub`. Use an attribute importer of the claim `act.sub` to keep the real subject on the user for the audit trail. Map `groups` as the realm maps its real upstream's groups.
7. In a browser test, open the relying party with `kc_idp_hint=<alias>` and `login_hint=<username>`, after the hand-off of the CI job's token.

The realm's upstream is a per-environment value: mimic's issuer on development, and the real tenant elsewhere. On staging and production a mimic issuer is refused.

## At the stable sluis

mimic is a client of the stable sluis:

- The redirect URI is `<public_url>/callback`.
- Its `groups` override lists the things of the act-as groups it reads, such as `shared:keycloak:example-a`, so that those grant names reach it.
- A CI job that hands its token over exchanges for mimic's audience.
- A person or a job may use a tenant only while they hold the tenant's act-as grant.
