# Changelog

All notable changes to mimic. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the versions
follow [Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- **Virtual passkey keychains** (sluis ADR 0057, step 1, and the draft amendment that allows a primary host of development
  under listed paths). The new config key `passkeys.hosts` turns them on. With them come:
  - the API: `/passkeys/hosts`, `/passkeys/create`, `/passkeys/get`, `/passkeys/plug`, `/passkeys/settings`, and
    `/<profile>/<tenant>/passkeys/{identity}[/plug|/{credential}]`;
  - the page `/passkeys`;
  - the Chrome extension in `extension/`, the connector.

  The keychains are kept in memory; a durable store follows. Not breaking: without `passkeys` mimic is as before, and
  the new routes answer `501 passkeys_off`.

- **`tenants[].keychains_for_any_caller`** opens a tenant's passkey keychains and mailboxes to every caller that passed
  the door (a valid token of the stable sluis for mimic's audience), with no per-tenant group checked. A code for an
  identity still needs the tenant's `act_as`, so such a caller never signs in at the tenant's relying parties (a staff
  realm). Not breaking: it is off by default. The `mimic: code issued` log line gains `act_as`, the group that admitted
  the code.

### Moved from sluis

- **mimic is its own repository.** It moved from `tools/mimic` of [sluis](https://github.com/truvity/sluis) at commit
  ``, with its history. The code, the config keys, `MIMIC_MAILPIT_URL`, the HTTP API, the claims, the `sub`
  derivation and the audit log are unchanged.
- **Breaking for the deployment: the image and the executable are renamed.** The image is `ghcr.io/truvity/mimic`, tagged
  `master-<the first 12 characters of the commit>` on every push to `master` (it was `ghcr.io/truvity/sluis-mimic:main-<commit>`),
  and `X.Y.Z` on a tag `vX.Y.Z`. The executable is `/usr/bin/mimic` (it was `/usr/bin/sluis-mimic`); the image's entrypoint
  and default command `serve -config /etc/mimic/mimic.yaml` stay, so a deployment that passes only arguments moves its image pin
  and nothing else. `mimic version` prints `mimic <version>`.
- The Go module is `github.com/truvity/mimic`, with no dependency on the sluis module: the version package is
  `internal/version`, and the RFC 8725 test vectors are `internal/jwtbcp`, both copied from sluis.
