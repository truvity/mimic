# Changelog

All notable changes to mimic. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the versions
follow [Semantic Versioning](https://semver.org/).

## Unreleased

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
