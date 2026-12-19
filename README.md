# envwarden

[![CI](https://github.com/Onur45500/envwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/Onur45500/envwarden/actions/workflows/ci.yml) [![npm](https://img.shields.io/npm/v/@onur45500/envwarden)](https://www.npmjs.com/package/@onur45500/envwarden) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Check a GitHub org for the deployment settings that let one compromised account or workflow publish a package: environments any branch can deploy to, deployments people can approve themselves, and publish tokens stored where every workflow can read them.

Static workflow linters such as [zizmor](https://github.com/zizmorcore/zizmor) read your YAML. envwarden reads the **settings** they can't see: environments, their branch rules and reviewers, where each secret lives, tag rulesets and the default token permission. Use both.

Inspired by the December 2026 Redis CI compromise. Requirements and research: [docs/](docs/requirements.md).

```
$ npx @onur45500/envwarden scan acme
envwarden 0.1.0 — acme: 42 repo(s), 17 environment(s)

HIGH   EW001 acme/sdk  env:release
       Environment "release" holds 2 secret(s) and any branch or tag can deploy to it.
       fix: Restrict "release" to protected branches, or to an explicit list of branch/tag patterns.
HIGH   EW005 acme/cli
       Repository secret NPM_TOKEN looks like a publish/deploy credential and is readable by any workflow run in this repo.
       fix: Move NPM_TOKEN into a protected environment (e.g. "release") ...
```

(Example output; `acme` is not a real scan.)

## Install

Requires Node 20+.

```bash
npx @onur45500/envwarden scan <org | user | owner/repo>

# or install the `envwarden` command globally
npm install -g @onur45500/envwarden
envwarden scan <org | user | owner/repo>
```

The package is scoped because the unscoped `envwarden` name on npm belongs to an unrelated project.

Or from source: `npm ci && npm run build && node dist/cli.js scan <target>`.

## Token

envwarden only reads. It looks for a token in `GITHUB_TOKEN`, then `GH_TOKEN`, then `gh auth token`.

| Token | What you get |
|---|---|
| None | Public repos only, 60 requests/hour. Environments and their rules are visible; secrets and Actions settings are not. |
| Classic PAT with `repo` + `read:org` (admin on the repos) | Everything, including secret names (never values) and org secrets. |
| Fine-grained PAT / GitHub App | Read access to **Administration, Environments, Secrets, Actions, Contents**; org **Secrets** for EW006. |

Anything the token can't read is reported as unknown, not as safe, and listed in the notes at the end of the report.

## Rules

| ID | Severity | What it catches |
|---|---|---|
| EW001 | high | Environment has no deployment branch/tag rule, so a workflow on any branch can use its secrets (medium if its secrets can't be listed). |
| EW002 | high | Required reviewers are set, but the person who triggered the deployment can approve it. |
| EW003 | medium | The only required reviewer is one user. |
| EW004 | medium | Environment holds secrets but has no reviewers and no wait timer. |
| EW005 | high | A publish/deploy credential (npm, PyPI, crates, Docker, cloud, signing keys, PATs…) is a repository secret. |
| EW006 | high | A publish/deploy credential is an org secret shared with all (or all private) repos. |
| EW007 | medium | Repo publishes or deploys, but no active ruleset protects tags. |
| EW008 | medium | The default `GITHUB_TOKEN` permission is read-write. |
| EW009 | high | A workflow job on the default branch uses a publish/deploy secret without an `environment:`. |

`envwarden rules` prints this list. Publish secrets are recognised by name (`src/secrets.ts`), because secret values can't be read.

## Options

```
envwarden scan <target>
  -f, --format <table|json|sarif>   output format (default: table)
  -o, --output <file>               write the report to a file
  --sarif <file>                    also write SARIF
  --fix <file>                      write a reviewable remediation script (nothing is executed)
  --rules EW001,EW005               run only these rules
  --max-repos <n>                   scan at most n repos
  --include-archived, --include-forks
  --fail-on <high|medium|low|none>  exit 1 at or above this severity (default: high)
```

### `--fix`

Writes a bash script of `gh api` calls for the settings that can be fixed through the API: environment branch rules and self-review (one update per environment, keeping its other settings), tag rulesets and the default token permission. Secrets can't be moved through the API because their values are write-only, so those findings become manual steps. **Read the script before you run it.**

## GitHub Action

```yaml
name: envwarden
on:
  schedule: [{ cron: "0 6 * * 1" }]
  workflow_dispatch:
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: Onur45500/envwarden@main
        with:
          token: ${{ secrets.ENVWARDEN_TOKEN }}   # read-only PAT; the default token can't see secrets or settings
          fail-on: high
```

Findings appear in the repository's **Security > Code scanning** tab. Settings findings have no file, so they point at `.github`; the repo and environment are in the message.

## Limits (v0.1)

- Workflows are read from the default branch only. Workflows that exist only on other branches are not checked yet.
- GitHub.com only (no GHES base URL option yet).
- Secret detection is by name.

## Development

```bash
npm ci
npm test        # vitest
npm run build
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately: [SECURITY.md](SECURITY.md).

## License

MIT
