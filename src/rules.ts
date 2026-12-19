import { isAutoEnvironment, isPublishSecret } from "./secrets.js";
import type { EnvSnapshot, Finding, OrgSnapshot, RepoSnapshot, Rule, Severity } from "./types.js";
import { parseWorkflow } from "./workflows.js";

const repoId = (r: RepoSnapshot) => `${r.owner}/${r.name}`;

function activeRepos(org: OrgSnapshot): RepoSnapshot[] {
  return org.repos.filter((r) => !r.archived);
}

function envHasSecrets(env: EnvSnapshot): boolean | null {
  return env.secrets === null ? null : env.secrets.length > 0;
}

/** Secret names a repo can use from any level, or null if none of them could be read. */
function allSecretNames(repo: RepoSnapshot): string[] | null {
  const parts = [repo.repoSecrets, repo.orgSecretsVisible, ...repo.environments.map((e) => e.secrets)];
  if (parts.every((p) => p === null)) return null;
  return parts.flatMap((p) => p ?? []);
}

/** Does the repo look like it publishes or deploys anything? */
function repoPublishes(repo: RepoSnapshot): boolean {
  if (repo.environments.some((e) => !isAutoEnvironment(e.name))) return true;
  if ((allSecretNames(repo) ?? []).some(isPublishSecret)) return true;
  return repo.workflows.some((w) => parseWorkflow(w.content)?.releaseTriggered);
}

function finding(rule: Rule, f: Omit<Finding, "ruleId" | "ruleName" | "severity"> & { severity?: Severity }): Finding {
  return { ruleId: rule.id, ruleName: rule.name, severity: f.severity ?? rule.severity, ...f };
}

export const rules: Rule[] = [
  {
    id: "EW001",
    name: "env-any-branch-can-deploy",
    severity: "high",
    summary: "Environment has no deployment branch/tag rule, so a workflow on any branch can use its secrets.",
    check(org) {
      const out: Finding[] = [];
      for (const repo of activeRepos(org)) {
        for (const env of repo.environments) {
          if (env.branchPolicy !== null) continue;
          const has = envHasSecrets(env);
          if (has === false) continue;
          // Auto-created environments (copilot, github-pages, Vercel previews) are noise unless secrets are known.
          if (has === null && isAutoEnvironment(env.name)) continue;
          out.push(
            finding(this, {
              severity: has ? "high" : "medium",
              target: repoId(repo),
              environment: env.name,
              message:
                has
                  ? `Environment "${env.name}" holds ${env.secrets!.length} secret(s) and any branch or tag can deploy to it.`
                  : `Environment "${env.name}" allows any branch or tag to deploy (its secrets could not be listed with this token).`,
              remediation: `Restrict "${env.name}" to protected branches, or to an explicit list of branch/tag patterns (Settings > Environments > Deployment branches and tags).`,
            }),
          );
        }
      }
      return out;
    },
  },
  {
    id: "EW002",
    name: "env-self-review-allowed",
    severity: "high",
    summary: "Required reviewers are set, but the person who triggered the deployment can approve it.",
    check(org) {
      const out: Finding[] = [];
      for (const repo of activeRepos(org)) {
        for (const env of repo.environments) {
          if (env.reviewers.length === 0 || env.preventSelfReview !== false) continue;
          out.push(
            finding(this, {
              target: repoId(repo),
              environment: env.name,
              message: `Environment "${env.name}" requires review, but self-review is allowed, so one compromised account can approve its own deployment.`,
              remediation: `Enable "Prevent self-review" on "${env.name}".`,
            }),
          );
        }
      }
      return out;
    },
  },
  {
    id: "EW003",
    name: "env-single-reviewer",
    severity: "medium",
    summary: "The only required reviewer is a single user.",
    check(org) {
      const out: Finding[] = [];
      for (const repo of activeRepos(org)) {
        for (const env of repo.environments) {
          if (env.reviewers.length !== 1 || env.reviewers[0].type !== "User") continue;
          out.push(
            finding(this, {
              target: repoId(repo),
              environment: env.name,
              message: `Environment "${env.name}" has one reviewer (${env.reviewers[0].name}). If that account is compromised or unavailable, nothing else stands in the way.`,
              remediation: `Add a second reviewer or a team as reviewer on "${env.name}", with self-review prevented.`,
            }),
          );
        }
      }
      return out;
    },
  },
  {
    id: "EW004",
    name: "env-secrets-without-reviewers",
    severity: "medium",
    summary: "Environment holds secrets but has no required reviewers and no wait timer.",
    check(org) {
      const out: Finding[] = [];
      for (const repo of activeRepos(org)) {
        for (const env of repo.environments) {
          if (envHasSecrets(env) !== true || env.reviewers.length > 0 || env.waitTimer > 0) continue;
          out.push(
            finding(this, {
              target: repoId(repo),
              environment: env.name,
              message: `Environment "${env.name}" holds ${env.secrets!.length} secret(s) and deployments to it need no approval.`,
              remediation: `Add required reviewers (with self-review prevented) to "${env.name}" if it publishes or deploys.`,
            }),
          );
        }
      }
      return out;
    },
  },
  {
    id: "EW005",
    name: "publish-secret-at-repo-level",
    severity: "high",
    summary: "A publish/deploy credential is a repository secret, so every workflow on every branch can read it.",
    check(org) {
      const out: Finding[] = [];
      for (const repo of activeRepos(org)) {
        for (const name of (repo.repoSecrets ?? []).filter(isPublishSecret)) {
          out.push(
            finding(this, {
              target: repoId(repo),
              message: `Repository secret ${name} looks like a publish/deploy credential and is readable by any workflow run in this repo.`,
              remediation: `Move ${name} into a protected environment (e.g. "release") with branch rules and reviewers, delete the repository secret, and add \`environment: release\` to the publishing job.`,
            }),
          );
        }
      }
      return out;
    },
  },
  {
    id: "EW006",
    name: "publish-secret-at-org-level",
    severity: "high",
    summary: "A publish/deploy credential is an org secret shared with all (or all private) repositories.",
    check(org) {
      return (org.orgSecrets ?? [])
        .filter((s) => s.visibility !== "selected" && isPublishSecret(s.name))
        .map((s) =>
          finding(this, {
            target: org.org,
            message: `Org secret ${s.name} looks like a publish/deploy credential and is shared with ${s.visibility === "all" ? "all" : "all private"} repositories.`,
            remediation: `Limit ${s.name} to selected repositories, or move it into protected environments in the repos that publish.`,
          }),
        );
    },
  },
  {
    id: "EW007",
    name: "release-tags-unprotected",
    severity: "medium",
    summary: "Repo publishes or deploys, but no active ruleset protects tags.",
    check(org) {
      const out: Finding[] = [];
      for (const repo of activeRepos(org)) {
        if (repo.tagRulesetActive !== false || !repoPublishes(repo)) continue;
        out.push(
          finding(this, {
            target: repoId(repo),
            message: `No active ruleset protects tags, so anyone with write access can create, move or delete release tags that trigger publishing.`,
            remediation: `Add a tag ruleset (target: tag, pattern e.g. v*) that blocks updates and deletions, and restricts creation to release managers.`,
          }),
        );
      }
      return out;
    },
  },
  {
    id: "EW008",
    name: "default-token-write",
    severity: "medium",
    summary: "The default GITHUB_TOKEN permission for workflows is read-write.",
    check(org) {
      const out: Finding[] = [];
      for (const repo of activeRepos(org)) {
        if (repo.defaultWorkflowPermissions !== "write") continue;
        out.push(
          finding(this, {
            target: repoId(repo),
            message: `Workflows get a read-write GITHUB_TOKEN by default, so any job can push code and tags unless it narrows its own permissions.`,
            remediation: `Set the default workflow permissions to read (Settings > Actions > General), and grant write per job with \`permissions:\`.`,
          }),
        );
      }
      return out;
    },
  },
  {
    id: "EW009",
    name: "publish-secret-used-outside-environment",
    severity: "high",
    summary: "A job uses a publish/deploy secret without declaring an environment.",
    check(org) {
      const out: Finding[] = [];
      for (const repo of activeRepos(org)) {
        for (const wf of repo.workflows) {
          const parsed = parseWorkflow(wf.content);
          if (!parsed) continue;
          for (const job of parsed.jobs) {
            if (job.environment !== null) continue;
            const used = job.secrets.filter(isPublishSecret);
            if (used.length === 0) continue;
            out.push(
              finding(this, {
                target: repoId(repo),
                file: wf.path,
                message: `Job "${job.job}" uses ${used.join(", ")} without an \`environment:\`, so no branch rule or reviewer gates it.`,
                remediation: `Put the secret(s) in a protected environment and add \`environment: <name>\` to job "${job.job}".`,
              }),
            );
          }
        }
      }
      return out;
    },
  },
];

const ORDER: Record<Severity, number> = { high: 0, medium: 1, low: 2 };

export function runRules(org: OrgSnapshot, only?: string[]): Finding[] {
  const selected = only && only.length ? rules.filter((r) => only.includes(r.id)) : rules;
  return selected
    .flatMap((r) => r.check(org))
    .sort((a, b) => ORDER[a.severity] - ORDER[b.severity] || a.target.localeCompare(b.target) || a.ruleId.localeCompare(b.ruleId));
}
