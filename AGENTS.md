# AGENTS.md

The working rules of this repository, for AI agents. People follow the same rules; [CONTRIBUTING.md](CONTRIBUTING.md) has the long form.

## Every task

- The default branch is `master`. Work on a branch, open a pull request against `master`, and do not push to `master`.
- The repository merges by rebase only. Do not merge `master` into a branch; rebase it when it must catch up.
- This repository is public. Write no hostname of a real installation (`.svc.cluster.local` and `.test` or `.example` names in examples are fine), account id, email, person's name, ticket key or private repository name. Use example names.
- Never print a secret or a token, not in output, logs, commits or pull request text.
- mimic's design records are in [docs/decisions](docs/decisions/README.md). A change of design gets a decision record before or with the code.
- A pull request that changes code, flags, config keys or the build adds its entry under `Unreleased` in [CHANGELOG.md](CHANGELOG.md), and says there what is breaking. A pull request of documents only does not.
- Wait for the `check` job, fix what it reports, and answer review comments.

## Changes that need the deployment's review

Some files are a contract with the deployment that runs mimic: its chart, secrets, image pin and the tests of the identity provider that federate to mimic follow them. A pull request that changes one of them needs a review by the deployment's maintainers before it merges, and its body says what the deployment must change. Everything else needs no such review.

- The config file: the keys of `mimic.yaml` and their defaults (`config.go`, `mimic.example.yaml`, [docs/mimic.md](docs/mimic.md#config)). The loader is strict: an unknown key is refused, so a key renamed, removed or made required stops a running mimic.
- The environment: `MIMIC_MAILPIT_URL`, and the `env:` and `file:` secret sources.
- The commands and flags: `cmd/mimic/main.go` (`serve`, `check`, `version`, `-config`, `-listen`).
- The image: `.github/workflows/image.yaml` (the name `ghcr.io/truvity/mimic`, the tags `master-<commit>` and `X.Y.Z`) and `deploy/image/Dockerfile` (entrypoint `/usr/bin/mimic`, default command, user).
- The HTTP API that tests use: `POST /session`, `/login`, `/callback`, `/logout`, `/healthz`; under each issuer `/<profile>/<tenant>`: discovery, `/jwks`, `/authorize`, `/authorize/choose`, `/token`, `/userinfo`, `/mailboxes/...`, `/addresses/...`, `/mail/...` and `/passkeys/...`; `/passkeys/...` at the root (`server.go`, `mail.go`, `passkey.go`, `passkey_page.go`). The extension in `extension/` is a client of the root ones.
- The tokens: the claims and the `sub` derivation (`provider.go`, `keys.go`). The HKDF labels in `keys.go` still say `sluis-mimic`: changing them gives every identity a new `sub`.
- The audit log: the action table in [CONTRIBUTING.md](CONTRIBUTING.md#the-audit-log), its messages and fields.

When unsure whether a change touches a contract, ask for the review.
