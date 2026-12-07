# mimic

mimic is a test identity provider for development. It stands in for a company's Google Workspace or Microsoft Entra ID
tenant: an OpenID Connect provider with one issuer per profile and tenant, each minting fixed identities that its config
declares, on a made-up test domain under `.test` or `.example`. A person or a CI job signs in at a stable
[sluis](https://github.com/truvity/sluis) first, and every token mimic mints names that real subject in `act`
(RFC 8693, section 4.1). With `MIMIC_MAILPIT_URL` set, mimic also shows the mail its tenants' test domains receive, one
mailbox per identity and a catch-all per domain.

mimic refuses to start unless its config says `environment: devel`. It is a test tool, never part of a product.

## Design

mimic started in sluis as `tools/mimic` and moved here with its history. Its design records stay in sluis:

- [ADR 0054](https://github.com/truvity/sluis/blob/main/docs/decisions/0054-mimic-is-a-test-identity-provider-of-fixed-identities-on-development-only.md): mimic is a test identity provider of fixed identities on development only.
- [ADR 0056](https://github.com/truvity/sluis/blob/main/docs/decisions/0056-mimic-shows-a-chooser-of-fixed-identities-when-none-is-named.md): the chooser of fixed identities when none is named.
- [ADR 0057](https://github.com/truvity/sluis/blob/main/docs/decisions/0057-mimic-holds-virtual-passkeys-and-mailboxes-for-test-identities.md): virtual passkeys and mailboxes for test identities.
- [sluis's integration page](https://github.com/truvity/sluis/blob/main/docs/integrations/mimic.md), of which [docs/mimic.md](docs/mimic.md) is the copy kept with the code.

An "ADR" number in this repository's code and comments is one of sluis's.

## Use

```sh
mimic check -config mimic.yaml   # reads the config and every secret source; 0 when mimic would start
mimic serve -config mimic.yaml   # runs it
mimic version
```

[mimic.example.yaml](mimic.example.yaml) is an example config, and [docs/mimic.md](docs/mimic.md) the operator's guide: the
config keys, the issuers and endpoints, the claims, the mailboxes, and how to point a Keycloak realm at mimic.

The image is `ghcr.io/truvity/mimic`: `master-<the first 12 characters of the commit>` on every push to `master`, and
`X.Y.Z` on a tag `vX.Y.Z`, for `linux/amd64` and `linux/arm64`. Pin it by digest.

## Layout

| Path | What it is |
| --- | --- |
| `*.go` (package `mimic`) | The config and its strict loader, the server, the issuers, the chooser, sessions, keys and the mailboxes on Mailpit |
| `cmd/mimic` | The executable |
| `mimictest` | Starts mimic beside a fake stable sluis in a test, with no network |
| `internal/version` | The version, set by `-ldflags -X` |
| `internal/jwtbcp` | Test support: the negative vectors of RFC 8725 for a JWS verifier, copied from sluis |
| `deploy/image` | The Dockerfile of the image |
| `extension` | The Chrome extension that carries a page's WebAuthn calls to mimic's passkeys: connector 1 of ADR 0057 |

## Develop

```sh
devbox run -- just check    # lint, build, test, the example config, known vulnerabilities
devbox run -- just build    # bin/mimic
```

[CONTRIBUTING.md](CONTRIBUTING.md) has the rules, and the changes that need the deployment's review.
[AGENTS.md](AGENTS.md) is their short form for AI agents.

## Licence

[MIT](LICENSE).
