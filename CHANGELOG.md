# Changelog

All notable changes to mimic. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the versions
follow [Semantic Versioning](https://semver.org/).

## Unreleased

### Changed

- **Breaking: each caller of an identity has its own e-mail address**, `<email>+<tag>@<domain>` instead of
  `<email>@<domain>`. The tag is a keyed hash of the caller, the tenant and the identity, like `sub`, so it is stable
  and does not name the caller. Before, two callers of one identity sent one address with two subjects, and a relying
  party that holds an address once refused the second. How a deployment migrates:
  - a test that compares the address with `<identity>@` must accept `<identity>+` instead;
  - read a mailbox's address from `mailbox` in the answer of `GET /mailboxes/{identity}/messages`; the identity
    mailbox is now the caller's own, and the plain address is one of the catch-all;
  - users that a relying party already made keep working: `sub` is unchanged, so their link holds;
  - a configured `email` (or `username`) longer than 51 characters is refused.

- **`<username>+<run id>` is a test user of its own**, without configuration, wherever a username is taken: for a test
  that needs a user a relying party has not seen. It has the configured identity's name, groups and rights, and its own
  `sub` and e-mail. The run id is 1 to 32 lower-case letters, digits and `-`. Not breaking.

### Added

- **Virtual passkey keychains** (sluis ADR 0057, step 1, and the draft amendment that allows a primary host of development
  under listed paths). The new config key `passkeys.hosts` turns them on. With them come:
  - the API: `/passkeys/hosts`, `/passkeys/create`, `/passkeys/get`, `/passkeys/plug`, `/passkeys/settings`, and
    `/<profile>/<tenant>/passkeys/{identity}[/plug|/{credential}]`;
  - the page `/passkeys`;
  - the Chrome extension in `extension/`, the connector.

  The keychains are kept in memory; a durable store follows. Not breaking: without `passkeys` mimic is as before, and
  the new routes answer `501 passkeys_off`.

- **A person picks the passkey** when the plugged keychain holds more than one that the page allows, as on a real
  device. `POST /passkeys/get` answers `300` with `{"error": "choose", "choices": [{"id", "user_name", "created"}]}`,
  newest first, and the extension shows the list; the pick goes back as `credential` in the same call's body. A CI
  job's session (`POST /session`) still gets the newest passkey, so its tests are unchanged. A planned failure waits
  for the answer that signs. Not breaking: one passkey for the page signs at once, as before.

- **`passkeys.store`** keeps the keychains in a file, so that a restart keeps them: the public part in the clear and
  the private key sealed under the passkey key, as in memory. Each change replaces the file whole. mimic does not start
  on a file it cannot read, or when the file's folder takes no new file. A write that fails changes nothing: the
  registration, the sign-in or the deletion answers `500`, and memory keeps what the file holds, so a passkey a person
  saw deleted never comes back at a restart. A new `keys.secret` makes the stored passkeys unusable. Not breaking:
  without it the keychains stay in memory.

- **The extension, ready for a person's install, at `GET /passkeys/extension.zip`**: the files of `extension/` with a
  `config.json` that names this mimic and mimic's own origin among the manifest's host permissions. The passkey page
  links to it. The options page now asks for mimic's own origin when the person saves its address, which the worker
  needs to read the allow-list. The extension's version is 0.2.0.

- **`tenants[].keychain_groups`** names further groups whose holders may use a tenant's passkey keychains and mailboxes,
  and nothing else: a code for an identity still needs the tenant's `act_as`. The `mimic: code issued` log line gains
  `act_as`, the group that admitted the code.

### Removed

- **Breaking for the deployment: `tenants[].keychains_for_any_caller` is gone.** It opened a tenant's keychains and
  mailboxes to every caller that passed the door. Now a session reaches a tenant only through the tenant's `act_as`, or a
  group of its `keychain_groups` for keychains and mailboxes. mimic refuses a config that still has the old key. To
  migrate, remove it in the same change that moves the image pin, and either grant each caller the tenant's `act_as` or
  list the caller's group in `keychain_groups`. People who used such a tenant without its group lose it too.

- **`POST /session` may name the identity**, `{"tenant": "/<profile>/<tenant>", "identity": "<username>"}` as JSON. An
  authorization request of that tenant with no `login_hint` then signs in as it, for a relying party that does not pass
  the hint on. It is refused unless the session could ask for the identity by hint: `403` without the tenant's `act_as`,
  `404` for an unknown tenant or identity, and then no session starts. The `mimic: session started` log line gains
  `tenant` and `identity`. Not breaking: a hand-off with no body is as before; one with a body that is not this JSON,
  which was ignored before, is now refused.

### Changed

- **Breaking for the deployment: a primary passkey host binds its tenants.** The new key `passkeys.hosts[].tenants`
  names the tenants whose keychains may register and sign on the host, each as `<profile>/<name>`. An entry with
  `paths` must name at least one; on a `whole_host` entry it is optional, and none means every tenant. `mimic check`
  refuses a primary entry without it, a tenant the config does not hold, and a tenant listed twice. mimic refuses a
  registration or a sign-in with a keychain of a tenant the host does not name: `403 NotAllowedError`, and the audit
  line `mimic: refused, the keychain's tenant is not bound to this host`. `GET /passkeys/hosts` and the passkey page
  show each host's tenants. To migrate, add `tenants` to every entry with `paths` in the same change that moves the
  image pin: this mimic refuses such an entry without it, and an older mimic refuses the new key.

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

### Fixed

- **One tenant's missing client secret no longer stops mimic.** Before, a source that could not be read, or was empty,
  failed the start for every tenant. Now that tenant alone is not ready: an error log names it, every path under its
  issuer answers `503`, and `/healthz` still answers `200` with a line `not ready: /<profile>/<tenant>`. mimic still
  never runs a client without its secret. It does not start when no tenant is ready, or without its own keys and its
  secret at the stable sluis, and `mimic check` still fails on any unreadable secret. A tenant becomes ready at the next
  restart. A deployment that mounts each secret as a required variable or volume must make it optional, or the platform
  still holds the whole process back.
