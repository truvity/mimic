# 0058 — a test identity is a user of its own for each caller and each run, and a tenant names every group that may use it

**Status:** Accepted
**Date:** 2026-12-24

Partly supersedes [0054](0054-mimic-is-a-test-identity-provider-of-fixed-identities-on-development-only.md), [0056](0056-mimic-shows-a-chooser-of-fixed-identities-when-none-is-named.md) and [0057](0057-mimic-holds-virtual-passkeys-and-mailboxes-for-test-identities.md). The changes: [#10](https://github.com/truvity/mimic/pull/10), [#17](https://github.com/truvity/mimic/pull/17), [#18](https://github.com/truvity/mimic/pull/18), [#20](https://github.com/truvity/mimic/pull/20).

## Context

[0054](0054-mimic-is-a-test-identity-provider-of-fixed-identities-on-development-only.md) gave mimic fixed identities from config, for one team's tests. Now several teams test their sign-in through one mimic, by hand and in CI. Four things stand in their way:

- **Two callers of one identity collide.** `sub` differs for each caller, but the e-mail address does not. A relying party that holds an address once takes the first caller and refuses the second.
- **No test can be a new user twice.** An identity is the same person at the relying party on every run. A test of a first sign-in passes once, and two runs share state.
- **A CI job cannot always name its identity.** It names it as `login_hint`, but the relying party builds the authorization request and may not pass the hint on. The job then lands on the chooser of 0056, a page made for a person.
- **One tenant's test things are open to every team.** `keychains_for_any_caller`, a config key that no record covers, opens a tenant's passkey keychains and mailboxes, to read and to delete, to every caller that holds a session.

## Decision

- **Each caller of an identity has its own e-mail address,** `<email>+<tag>@<the tenant's domain>`. The tag is a keyed hash of what `sub` is made of: the caller's subject at the stable sluis, the tenant and the identity. It is the same on every run while mimic's secret stays, and it does not say who the caller is. The identity's mailbox follows the address, so it is the caller's own too.
- **`<username>+<run id>` is a user of its own for one run,** wherever a username is taken and with no config. The username is a configured identity, and the run id is 1 to 32 lower-case letters, digits and `-`. The user has that identity's name and groups, and its own `sub`, e-mail address, mailbox and keychain.
- **A run id gives no right.** The same groups admit to `<username>+<run id>` as to `<username>`. What a token may claim still comes from config: a caller chooses which user it is, never its name or its groups.
- **A CI job may name its identity when it hands its session over.** The body of `POST /session` names one tenant and one identity. In that tenant, an authorization request with no `login_hint` takes that identity. A `login_hint` wins, and another tenant is not affected. mimic refuses the hand-off when the job could not ask for the identity by hint, and the authorization endpoint checks the choice again.
- **Rights are per tenant, and fail closed.** A session reaches a tenant's identities, keychains and mailboxes only through a group that the tenant names. `keychains_for_any_caller` is removed.
- **A tenant may name further groups for its keychains and mailboxes only,** in `keychain_groups`. It is for a named exception, such as a CI job of another team that tests passkeys on this tenant. Such a caller gets no code, so it never signs in at the tenant's relying parties. The list is empty by default.

### What this supersedes

| Record | What it says | What holds now |
|---|---|---|
| 0054, decision 4 | Identities are fixed and declared in config | The name, the groups and the rights are. `<username>+<run id>` makes a user of one without config. |
| 0054, "One issuer per profile and tenant" | `email` is the identity's local part at the tenant's test domain | The caller's `+<tag>` follows the local part |
| 0054, "mimic signs people in through the stable sluis" | Each tenant names one group, whose holders may use its identities | That group, `act_as`, alone admits a sign-in. `keychain_groups` may name others for keychains and mailboxes. |
| 0056, "Nothing else changes" | The hand-off behaves as before | Its body may name the identity |
| 0057, "Virtual mailboxes" | One mailbox per fixed identity, `<local part>@<tenant's domain>` | One for each caller of the identity, at the caller's address |
| 0057, "The web page that controls them" and "Virtual mailboxes" | The page and the mailboxes are behind the tenant's act-as group | Behind that group or one of `keychain_groups` |

Everything else in the three records stands. A keychain is still one per tenant and identity, shared by the callers that may use it; only a run's user has one of its own.

## Consequences

- People and jobs of several teams can use one identity at one relying party, at the same time.
- A test of a first sign-in can run again and again. Each run leaves a user at the relying party, and removing those users is the deployment's job. So a test names a run id only when it needs a user that the relying party has not seen.
- A run that registers passkeys deletes them when it ends. Otherwise its keychain stays until mimic restarts or, with `passkeys.store`, until somebody deletes it.
- The caller's own address keeps callers from colliding. It is not a secret between them: a caller that may read a tenant's mailboxes can read any address at the tenant's mail domain.
- The e-mail address and the removed key are breaking. A test that compares the address with `<identity>@` has to change. A config that still has `keychains_for_any_caller` stops mimic, so the deployment changes it together with the image pin.
- Keeping teams apart needs a group for each team's tenants. mimic enforces the groups; who holds them is the stable sluis's policy, as in 0054.

## Roads not taken

- **An address made anew at each sign-in.** The same caller would be a new user every time, and nothing that needs a second sign-in could be tested.
- **A relying party that accepts one address twice.** It changes the rule of the realm under test to suit the test.
- **An identity in config for each caller or run.** Every run would need a config change and a restart.
- **A free choice of the name or the groups.** A token could then say anything, which 0054 rules out.
- **A test that clicks the chooser.** It tests mimic's page, not the relying party, and breaks when the page changes.
- **Keeping `keychains_for_any_caller` beside the named groups.** One key set by mistake would open a tenant to every team again.

## Follow-ups

- A local mode for one developer's stack ([#12](https://github.com/truvity/mimic/pull/12)) changes who mimic trusts. It needs a record of its own before any code.
- Passkeys on a primary host of development with listed paths amend 0057, and no record here says so. The proposal is [truvity/sluis#2071](https://github.com/truvity/sluis/issues/2071).
