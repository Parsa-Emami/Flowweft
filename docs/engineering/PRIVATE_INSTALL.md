# Verify a local owner installation

Use a supported Linux x86-64 host with the versions in the
[setup guide](../../README.md). From a checkout of this repository run

```sh
npm run setup
npx --no-install playwright install chromium
npm run test:clone
```

The check uses the **Git index**, including staged changes. Inspect
`git diff --cached` first. The runner creates a private temporary source
repository, clones the tree without local links, checks the tree ID and
validates the preceding C01–C29 records. It installs the locked dependencies
and builds the site again in the new checkout. The first supervised startup
and clean shutdown cover the launcher only. The independent C30 Chromium
test then runs in that same checkout with fresh, private synthetic storage.
It requires every stage to pass without retries or skips. The browser,
temporary stores and test processes are local.

## What the journey checks

- The frozen C01 inputs cover CSV, Zeek, reordered rows, a missing mapping
  and an invalid duration. The preview and the owner commit are separate.
- The owner uses the engine to prepare the workspace. The browser reads
  individual views with scoped grants. Three distinct C01 observations
  and ten earlier synthetic observations are expected. Replayed rows
  must not inflate the totals.
- Five earlier flows per transport provide the history required by the
  detector. Its single finding is an inference attached to an observed
  measurement. It is not proof of hostile activity.
- A disposable writer stops after staging a partition. The last accepted
  manifest must remain authoritative. Readiness must reflect incomplete
  recovery before the owner reconciles the workspace.
- Reopening the store and restoring to a different private root must give
  matching observations, features, statistical results and report bytes.
  The check damages a synthetic partition in the restored copy and
  requires rejection before restoring its exact original bytes.

## Read the result

The final JSON reports the staged tree and the completed journey stages.
The historical C01 specification and the C03 launcher flags retain their
original scopes. They cannot establish completion of C30 by themselves.
The C30 evidence records apply to the measured source tree and synthetic
inputs. They confer no release, production or remote access permissions.

Use `npm run test:journey` to rerun the isolated browser journey in a prepared
checkout. If a stage fails, inspect the failing test, the local readiness
panel and [diagnostic limits](../../ops/diagnostics.md). Never substitute a
live workspace or real signing material for the disposable test data.
