# Changelog

## 0.1.0 — 2026-12-20

First release, published on npm as `@obluness/envwarden`.

- `envwarden scan <org | user | owner/repo>` reading environments, reviewers, branch policies, secrets (names only), org secrets, tag rulesets, default workflow permissions and default-branch workflows.
- Rules EW001–EW009.
- Output as table, JSON or SARIF (`--format`, `--sarif`), `--fail-on` exit codes.
- `--fix` writes a reviewable `gh api` remediation script.
- Composite GitHub Action that uploads SARIF to code scanning.
