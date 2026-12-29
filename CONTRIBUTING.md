# Contribute to FlowWeft

Start with the [user guide](docs/release/USER_GUIDE.md), [open-source terms](OPEN_SOURCE.md), [agent instructions](AGENTS.md) and [roadmap](ROADMAP.md). For a vulnerability, use the [private reporting route](SECURITY.md). For a public bug report, reproduce the issue with synthetic data and include only the affected commit, tool versions, error code and expected behavior.

## Prepare a change

Use a topic branch from the current default branch. Run `npm run setup` and `npm run plan -- next`, then read the selected task card. Keep the change focused on a dependency-ready task. Include an observable success case and the relevant failure and recovery cases. Preserve engine, adapter and UI boundaries. Keep the existing schema, migration, environment and container files unchanged.

Use repository-authored synthetic fixtures or include a compatible license and provenance for any added material. Never commit private data, grant material or secrets. Keep upstream notices and lockfiles accurate. Do not disable checks or substitute simulated providers for evidence of real storage or runtime behavior.

## Verify and submit

```sh
npm run validate:plan
npm run check
npx --no-install playwright install chromium
npm run test:browser
git diff --cached --stat
npm run test:clone
```

Run the engine and web checks relevant to your work. Include browser checks for UI changes and the clean clone for changes to setup or the owner workflow. The clone checks the staged tree, so review and stage the intended changes first. Record actual tool versions, source and fixture identities, command results, failure cases and remaining limits. Advance the roadmap only when its evidence requirements are met.

Use focused Conventional Commits. If you can certify your contribution under the [Developer Certificate of Origin](DCO.md), sign off your own commit with `git commit -s`. Open a pull request explaining what changed, how to reproduce it, which checks ran and what remains unverified.
