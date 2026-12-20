# Contributing

Thanks for helping. Issues and pull requests are welcome.

## Setup

```bash
npm ci
npm run build
npm test
```

## Adding a rule

1. Add it to `src/rules.ts` with the next free id (`EW010`, …), a severity and a one-line summary.
2. Rules are pure functions over the snapshot in `src/types.ts`. If the rule needs new data, add the API call in `src/github.ts` and treat "could not read" as `null` (unknown), never as safe.
3. Add tests in `test/rules.test.ts`: one case that fires, one that stays silent.
4. Add the rule to the table in `README.md`.
5. If it can be fixed through the API, add a case to `src/fix.ts`.

## False positives

Publish secrets are detected by name in `src/secrets.ts`. If a common secret name is flagged wrongly (or missed), open an issue with the name.

## Releases

Bump `version` in `package.json` (the CLI and reports read it from there), update `CHANGELOG.md`, then push a `vX.Y.Z` tag. The Release workflow publishes `@obluness/envwarden` to npm.
