# A local mimic for one developer's stack (proposal)

**Status: proposed, not built.** It changes who mimic trusts, so it needs a decision record beside ADR 0054 before any code.

## Problem

A developer's own stack, or a pull request's, often needs a test sign-in and has no stable sluis to reach. mimic is a relying party of one and cannot sign anybody in without it. The fake sluis in `mimictest` takes a `testing.TB`, so it runs only inside Go tests.

## Proposal

A second command, `cmd/mimic-local`: mimic with a fake sluis in the same process. It takes a tenants file (the `tenants` section of mimic's config) and prints an address. A person who opens it is signed in at once with the `act_as` group of every tenant in the file, and a token endpoint serves `POST /session`. The fake moves from `mimictest` into an internal package that both use.

## Why it cannot run on a shared environment

A mode that admits anybody must not be one setting away from a deployment. So there is no config key and no flag for it in mimic:

1. **It is not in the release.** The image and `just build` build `./cmd/mimic` only. No value of the deployed config can start the local mode, because the released binary does not hold it.
2. **Loopback only.** It refuses a `public_url` or a `listen` address that is not loopback. Nothing outside the machine, or outside the network namespace, can reach it.
3. **Not in a cluster.** It refuses to start when `KUBERNETES_SERVICE_HOST` is set.
4. **Nothing shared.** It makes its signing key and secret anew at each start and reads none from the environment or a file. A token it signs verifies against no other mimic.

Rule 3 stops a mistake, not a person who builds the command and unsets the variable. Rules 1, 2 and 4 are what keep its tokens out of a shared environment.

## Cost

The relying party must reach the loopback address: it runs on the host network, or shares mimic-local's network namespace. A compose setup or a preview with one pod per service does not work as it is. Lifting rule 2 to allow a private network would be a different decision.

## Questions for the maintainers

- Is loopback-only enough for the stacks that would use it?
- Should it be published at all, for example as a separate image, or only run from a checkout with `go run`? This proposal says from a checkout only.
