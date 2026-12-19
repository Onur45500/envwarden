export type Severity = "high" | "medium" | "low";

export interface Reviewer {
  type: "User" | "Team";
  name: string;
}

export interface EnvSnapshot {
  name: string;
  /** null = any branch or tag may deploy to this environment. */
  branchPolicy: { protectedBranches: boolean; customBranchPolicies: boolean } | null;
  /** Names of custom branch/tag patterns, when customBranchPolicies is true. */
  customPolicies: string[];
  reviewers: Reviewer[];
  /** null when the environment has no required-reviewers rule. */
  preventSelfReview: boolean | null;
  waitTimer: number;
  /** null = could not be read (token lacks admin rights on the repo). */
  secrets: string[] | null;
}

export interface WorkflowFile {
  path: string;
  content: string;
}

export interface RepoSnapshot {
  owner: string;
  name: string;
  defaultBranch: string;
  archived: boolean;
  private: boolean;
  environments: EnvSnapshot[];
  /** null = could not be read. */
  repoSecrets: string[] | null;
  /** Org secrets this repo can use. null = could not be read. */
  orgSecretsVisible: string[] | null;
  /** true = at least one active ruleset targets tags. null = could not be read. */
  tagRulesetActive: boolean | null;
  /** "read" | "write", null = could not be read. */
  defaultWorkflowPermissions: "read" | "write" | null;
  workflows: WorkflowFile[];
}

export interface OrgSecret {
  name: string;
  visibility: "all" | "private" | "selected";
}

export interface OrgSnapshot {
  org: string;
  /** null = not an org, or could not be read. */
  orgSecrets: OrgSecret[] | null;
  repos: RepoSnapshot[];
  /** Things that could not be checked, for the report footer. */
  notes: string[];
}

export interface Finding {
  ruleId: string;
  ruleName: string;
  severity: Severity;
  /** "owner/repo", or the org name for org-level findings. */
  target: string;
  environment?: string;
  /** Workflow file path, for workflow findings. */
  file?: string;
  message: string;
  remediation: string;
}

export interface Rule {
  id: string;
  name: string;
  severity: Severity;
  summary: string;
  check(org: OrgSnapshot): Finding[];
}
