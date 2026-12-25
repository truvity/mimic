# Decision records

What was decided for mimic, and why. [mimic.md](../mimic.md) says how it works today.

| Record | Decision | Date |
|---|---|---|
| [0054](0054-mimic-is-a-test-identity-provider-of-fixed-identities-on-development-only.md) | mimic is a test identity provider of fixed identities, on development only | 2026-11-22 |
| [0056](0056-mimic-shows-a-chooser-of-fixed-identities-when-none-is-named.md) | A chooser of the tenant's fixed identities when a person names none | 2026-11-24 |
| [0057](0057-mimic-holds-virtual-passkeys-and-mailboxes-for-test-identities.md) | Virtual passkey keychains and mailboxes for the test identities | 2026-11-29 |
| [0058](0058-a-test-identity-is-a-user-of-its-own-for-each-caller-and-run-and-a-tenant-names-its-callers.md) | A user of its own for each caller and each run, and rights per tenant | 2026-12-24 |

## Rules

- **An accepted record is not rewritten.** A change is a new record with the next number, and the older record's status line links to it. A typo or a broken link may be fixed in place.
- **A change of design gets its record before or with the code** ([CONTRIBUTING.md](../../CONTRIBUTING.md)).

## Where 0054, 0056 and 0057 come from

They were written in [truvity/sluis](https://github.com/truvity/sluis), where mimic began, and kept their numbers when they moved here, so "ADR 0054" or "sluis ADR 0054" in this repository's code and documents means the record here. sluis's default branch has other records under these numbers. The missing numbers were never mimic's.

Only three things in them changed: the status line, a line that says where the record came from, and the links. A link to another record of sluis points at the last commit that held it.
