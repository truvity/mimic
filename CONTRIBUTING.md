# Contributing

Thank you for helping. People and AI agents follow the same rules. [AGENTS.md](AGENTS.md) is their short form.

## Before you start

- Look for an existing issue or pull request first.
- For a bug, open an issue with the steps to reproduce it.
- For a feature or a change of design, open an issue that describes the problem before the solution. mimic's design records are in sluis ([ADR 0054](https://github.com/truvity/sluis/blob/main/docs/decisions/0054-mimic-is-a-test-identity-provider-of-fixed-identities-on-development-only.md), [0056](https://github.com/truvity/sluis/blob/main/docs/decisions/0056-mimic-shows-a-chooser-of-fixed-identities-when-none-is-named.md), [0057](https://github.com/truvity/sluis/blob/main/docs/decisions/0057-mimic-holds-virtual-passkeys-and-mailboxes-for-test-identities.md)); a change of design gets a decision record before the code that carries it out.

## Writing documentation

- Plain English, short sentences, the same word for the same thing.
- Links inside the repository are relative. Links to other repositories are absolute GitHub URLs on the default branch.
- This repository is public. Do not write the hostnames, account ids, emails, people's names or private repository names of any installation. Use example names: `.test` and `.example` domains, and `.svc.cluster.local` service names.

## Pull requests

- One change per branch, against `master`. The repository merges by rebase only: do not merge `master` into a branch; rebase it when it must catch up.
- A pull request that changes code, flags, config keys or the build adds its entry under `Unreleased` in [CHANGELOG.md](CHANGELOG.md); a pull request of documents only does not. A breaking change says so in bold and says how a deployment migrates.
- Every pull request runs the `check` job of [ci.yaml](.github/workflows/ci.yaml). It passes when every other job passed: the lints, the build, the unit tests and the example config, the known vulnerabilities, and the extension in headless Chromium. Run it all locally with `devbox run -- just check browser`; `browser` installs Playwright's pinned Chromium unless `MIMIC_CHROMIUM` names one (Chromium, not branded Chrome).

## Changes that need the deployment's review

mimic runs in a deployment that is kept elsewhere: its chart, secrets, Mailpit and image pin follow what this repository publishes, and the tests of the identity provider that federates to mimic call its HTTP API. The files below are that contract. A pull request that changes one of them:

1. needs a review by the deployment's maintainers before it merges, and
2. says in its body, under a heading such as "What the deployment must change", what the deployment has to do: a key to add, rename or drop, a secret to make, an environment variable to set, a pin to move, a test to change. Write "nothing" when a reviewer could think otherwise, and say why.

A pull request that touches none of them needs no such review.

| Contract | Files and paths | Why the deployment cares |
| --- | --- | --- |
| The config file `mimic.yaml` | `config.go` (the keys, their defaults and the strict loader), [mimic.example.yaml](mimic.example.yaml), [docs/mimic.md](docs/mimic.md#config) | The loader refuses an unknown key, so a key renamed, removed or made required stops the deployed mimic at its next start. |
| The environment | `MIMIC_MAILPIT_URL` (`server.go`, `mailpit.go`); the secret sources `env:<NAME>` and `file:<path>` | The deployment sets the variable and mounts the secrets; an empty or unreadable source stops the start. |
| The commands and flags | `cmd/mimic/main.go`: `serve`, `check`, `version`, `-config`, `-listen` | The chart passes `serve -config /etc/mimic/mimic.yaml`. |
| The image | [image.yaml](.github/workflows/image.yaml): the name `ghcr.io/truvity/mimic`, the tags `master-<the first 12 characters of the commit>` and `X.Y.Z`, `linux/amd64` and `linux/arm64`; [deploy/image/Dockerfile](deploy/image/Dockerfile): entrypoint `/usr/bin/mimic`, default command, user 65532 | The deployment pulls the image through a registry cache and pins it by tag and digest. |
| The HTTP API | `server.go`: `POST /session`, `/login`, `/callback`, `/logout`, `/healthz`. Under each issuer `/<profile>/<tenant>` (`provider.go`, `chooser.go`, `mail.go`): `/.well-known/openid-configuration`, `/jwks`, `/authorize`, `POST /authorize/choose`, `/token`, `/userinfo`, `/mailboxes/{identity}/messages[/{id}]`, `/addresses/{address}/messages[/{id}]`, `/mail/...`, `/passkeys/{identity}[/plug|/{credential}]`; `passkey.go`, `passkey_page.go`: `/passkeys/hosts`, `/passkeys/create`, `/passkeys/get`, `/passkeys/plug`, `/passkeys/settings`, `/passkeys`; the JSON of the answers and errors | Realms federate to the issuers, and the identity provider's tests hand over CI tokens at `/session`, read mail at `/mailboxes/...` and `/addresses/...`, and plug in keychains; the extension in `extension/` calls `/passkeys/...`. |
| The tokens | The claims of each profile (`provider.go`) and the `sub` derivation (`keys.go`) | Realms map the claims; a changed `sub` makes every identity a new account. The HKDF labels in `keys.go` still say `sluis-mimic` on purpose. |
| The audit log | The table below: the messages and fields of the log lines | The deployment's log pipeline and its reviews of who used which test identity read them. |

When unsure whether a change touches a contract, ask for the review.

### The audit log

mimic writes JSON lines to standard error. These are its audit records; `sluis_sub` is always the real subject behind a test identity, and `via` says how the session started (`person` or `ci`).

| Message | When | Fields |
| --- | --- | --- |
| `mimic: session started` | A person's sign-in at the stable sluis, or a CI job's hand-off at `POST /session` | `via`, `sluis_sub` |
| `mimic: a person's sign-in was refused` | The stable sluis's ID token failed a check | `reason` |
| `mimic: a hand-off was refused` | A CI job's token failed a check | `reason` |
| `mimic: code issued` | An authorization code for an identity | `tenant`, `identity`, `sluis_sub`, `via`, `act_as` (the tenant's group, which admitted the code) |
| `mimic: identity chooser shown` | The chooser of a tenant of two or more identities | `tenant`, `sluis_sub` |
| `mimic: refused, a choice without this session's token` | A chooser post whose token is not the session's | `tenant` |
| `mimic: refused, the subject may not act in this tenant` | The session's groups do not hold the tenant's `act_as` | `tenant`, `sluis_sub` |
| `mimic: mailbox listed`, `mimic: mail read`, `mimic: mail deleted`, `mimic: mailbox cleared` | A list, read, delete or clear of a mailbox, by the API or the page | `tenant`, `identity` (empty for the catch-all), `mailbox`, `catch_all`, `sluis_sub`, `via`, and `messages` or `message` |
| `mimic: refused, the subject may not read this tenant's mail` | A mailbox read without the tenant's `act_as` | `tenant`, `sluis_sub`, `via` |
| `mimic: refused, not an address at this tenant's mail domain` | A catch-all address outside the tenant's mail domain | `tenant`, `address` (cut to 320 bytes), `mail_domain`, `sluis_sub`, `via` |
| `mimic: refused, a mail delete without this session's token` | A page's delete whose token is not the session's | `tenant`, `sluis_sub` |
| `mimic: keychain plugged in`, `mimic: keychain unplugged` | A session plugs in, or unplugs, an identity's keychain | `tenant`, `identity`, `sluis_sub`, `via` |
| `mimic: passkey made`, `mimic: passkey signed` | A registration, or a sign-in, that mimic answered with a keychain's passkey | `tenant`, `identity`, `credential`, `rp_id`, `flags`, `counter`, `failure`, `page` (cut to 512 bytes), `sluis_sub`, `via` |
| `mimic: passkey choice asked` | A person's get when the plugged keychain holds more than one passkey that the page allows: mimic answers the list, `300` | `tenant`, `identity`, `rp_id`, `choices`, `sluis_sub`, `via` |
| `mimic: the keychains' file` (error) | A write of `passkeys.store` failed; the registration or sign-in answers `500` | `error` |
| `mimic: passkey request failed on purpose` | An injected `cancel` or `timeout` | `tenant`, `identity`, `ceremony`, `failure`, `rp_id`, `sluis_sub`, `via` |
| `mimic: passkey settings set` | The flags or a failure of the next answers | `tenant`, `identity`, `flags`, `failure`, `sluis_sub`, `via` |
| `mimic: keychain listed`, `mimic: passkey deleted` | A list of a keychain, or a delete of one of its credentials | `tenant`, `identity`, `credentials` or `credential`, `sluis_sub`, `via` |
| `mimic: refused, a passkey request off the allow-list` | An origin or page that the allow-list does not hold, or a malformed one | `origin` (cut to 255 bytes), `page` (cut to 512 bytes), `reason`, `sluis_sub`, `via` |
| `mimic: refused, the keychain's tenant is not bound to this host` | A registration or a sign-in with a plugged keychain of a tenant that the host's `passkeys.hosts[].tenants` does not name | `tenant`, `identity`, `rp_id`, `page` (cut to 512 bytes), `sluis_sub`, `via` |
| `mimic: refused, a passkey request with no keychain plugged in` | A call of the connector in a session with no keychain | `origin`, `sluis_sub`, `via` |
| `mimic: refused, a passkey create`, `mimic: refused, a passkey get` | A call mimic refused after the allow-list: a relying party id that is not the page's host, an excluded credential, no ES256, no passkey for the relying party | `tenant`, `identity`, `rp_id`, `error`, `reason`, `sluis_sub`, `via` |
| `mimic: refused, a passkey form without this session's token` | A post of the passkey page whose token is not the session's | `sluis_sub` |
| `mimic: the stable sluis cannot be reached` (warn) | The sign-in could not read the stable sluis | `error` |
| `mimic: the mail sink failed` (warn) | Mailpit failed or answered too much | `tenant`, `error` |

## Releasing

Every push to `master` publishes `ghcr.io/truvity/mimic:master-<commit>`, which a development deployment pins by digest. A release is a pull request titled `chore: release vX.Y.Z` that turns the `Unreleased` section of `CHANGELOG.md` into `vX.Y.Z - <date>`; after it merges and `master`'s CI is green on the merge commit, the release tag `vX.Y.Z` goes on it (release tags are protected by a ruleset), and `image.yaml` publishes `ghcr.io/truvity/mimic:X.Y.Z`. A tag is never moved.

## Licence

By sending a contribution you agree that it is licensed under the [LICENSE](LICENSE) (MIT).
