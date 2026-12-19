import type { EnvSnapshot, Finding, OrgSnapshot } from "./types.js";

/**
 * Builds a reviewable bash script of `gh api` calls that fix what can be fixed through the API.
 * Nothing is executed. Secrets cannot be moved through the API (values are write-only), so those
 * findings become manual steps in comments.
 *
 * Environment updates send the full current state with the one change applied, because
 * PUT /environments/{name} replaces the protection settings.
 */
function envBody(env: EnvSnapshot, change: { restrictBranches?: boolean; preventSelfReview?: boolean }, reviewerIds: string) {
  const branchPolicy = change.restrictBranches
    ? { protected_branches: true, custom_branch_policies: false }
    : env.branchPolicy
      ? { protected_branches: env.branchPolicy.protectedBranches, custom_branch_policies: env.branchPolicy.customBranchPolicies }
      : null;
  const body: Record<string, unknown> = {
    wait_timer: env.waitTimer,
    deployment_branch_policy: branchPolicy,
  };
  if (env.reviewers.length > 0) {
    body.prevent_self_review = change.preventSelfReview ?? env.preventSelfReview ?? false;
    body.reviewers = reviewerIds;
  }
  return body;
}

function q(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

export function fixScript(org: OrgSnapshot, findings: Finding[]): string {
  const out: string[] = [
    "#!/usr/bin/env bash",
    `# envwarden remediation script for ${org.org}`,
    "# Review every command before running it. Requires: gh (authenticated with admin rights), jq.",
    "set -euo pipefail",
    "",
  ];

  const envOf = (f: Finding): EnvSnapshot | undefined =>
    org.repos.find((r) => `${r.owner}/${r.name}` === f.target)?.environments.find((e) => e.name === f.environment);

  // EW001 and EW002 on the same environment must become ONE update, or the second PUT undoes the first.
  const envChanges = new Map<string, { restrictBranches?: boolean; preventSelfReview?: boolean }>();
  for (const f of findings) {
    if (f.ruleId !== "EW001" && f.ruleId !== "EW002") continue;
    const key = `${f.target}\u0000${f.environment}`;
    const c = envChanges.get(key) ?? {};
    if (f.ruleId === "EW001") c.restrictBranches = true;
    else c.preventSelfReview = true;
    envChanges.set(key, c);
  }
  const envDone = new Set<string>();

  for (const f of findings) {
    out.push(`# ${f.ruleId} ${f.target}${f.environment ? ` env:${f.environment}` : ""}${f.file ? ` ${f.file}` : ""}`);
    out.push(`# ${f.message}`);
    const env = envOf(f);
    switch (f.ruleId) {
      case "EW001":
      case "EW002": {
        if (!env) break;
        const key = `${f.target}\u0000${f.environment}`;
        if (envDone.has(key)) {
          out.push("# (fixed by the environment update above)");
          break;
        }
        envDone.add(key);
        const path = `repos/${f.target}/environments/${encodeURIComponent(env.name)}`;
        // Reviewer ids are not in the snapshot; read them back from the API at run time.
        const change = envChanges.get(key)!;
        const body = envBody(env, change, "__REVIEWERS__");
        const json = JSON.stringify(body).replace('"__REVIEWERS__"', "$REVIEWERS");
        out.push(
          `REVIEWERS=$(gh api ${q(path)} --jq '[.protection_rules[]? | select(.type=="required_reviewers") | .reviewers[] | {type: .type, id: .reviewer.id}]')`,
          `gh api -X PUT ${q(path)} --input - <<EOF`,
          json,
          "EOF",
        );
        if (change.restrictBranches) out.push("# Note: this allows protected branches only. Add tag patterns instead if you release from tags.");
        break;
      }
      case "EW007":
        out.push(
          `gh api -X POST ${q(`repos/${f.target}/rulesets`)} --input - <<'EOF'`,
          JSON.stringify({
            name: "protect-release-tags",
            target: "tag",
            enforcement: "active",
            conditions: { ref_name: { include: ["refs/tags/v*"], exclude: [] } },
            rules: [{ type: "update" }, { type: "deletion" }, { type: "non_fast_forward" }],
          }),
          "EOF",
        );
        break;
      case "EW008":
        out.push(`gh api -X PUT ${q(`repos/${f.target}/actions/permissions/workflow`)} -f default_workflow_permissions=read`);
        break;
      default:
        out.push(`# Manual step: ${f.remediation}`);
    }
    out.push("");
  }
  return out.join("\n");
}
