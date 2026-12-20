import { execFileSync } from "node:child_process";
import { Octokit } from "@octokit/rest";
import { retry } from "@octokit/plugin-retry";
import { throttling } from "@octokit/plugin-throttling";
import type { EnvSnapshot, OrgSecret, OrgSnapshot, RepoSnapshot, Reviewer, WorkflowFile } from "./types.js";

const MyOctokit = Octokit.plugin(retry, throttling);
type Client = InstanceType<typeof MyOctokit>;

export interface CollectOptions {
  token?: string;
  includeArchived?: boolean;
  includeForks?: boolean;
  maxRepos?: number;
  concurrency?: number;
  onProgress?: (msg: string) => void;
}

/** GITHUB_TOKEN / GH_TOKEN, then `gh auth token`, else undefined (unauthenticated, 60 requests/hour). */
export function resolveToken(explicit?: string): string | undefined {
  if (explicit) return explicit;
  const env = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  if (env) return env;
  try {
    const t = execFileSync("gh", ["auth", "token"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    return t || undefined;
  } catch {
    return undefined;
  }
}

export function makeClient(token?: string): Client {
  return new MyOctokit({
    auth: token,
    userAgent: "envwarden",
    // Missing permissions are expected and reported in the notes, so don't print each failed request.
    log: { debug: () => {}, info: () => {}, warn: console.warn, error: () => {} },
    throttle: {
      onRateLimit: (_after: number, _opts: unknown, _o: unknown, retryCount: number) => retryCount < 2,
      onSecondaryRateLimit: (_after: number, _opts: unknown, _o: unknown, retryCount: number) => retryCount < 2,
    },
  });
}

/** Run a request; return null on 403/404 (no access / feature missing) instead of throwing. */
async function maybe<T>(fn: () => Promise<T>): Promise<T | null> {
  try {
    return await fn();
  } catch (e: unknown) {
    const status = (e as { status?: number }).status;
    if (status === 403 || status === 404 || status === 401) return null;
    throw e;
  }
}

async function mapLimit<T, R>(items: T[], limit: number, fn: (t: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let i = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (i < items.length) {
      const idx = i++;
      out[idx] = await fn(items[idx]);
    }
  });
  await Promise.all(workers);
  return out;
}

interface RawRule {
  type: string;
  prevent_self_review?: boolean;
  wait_timer?: number;
  reviewers?: { type: string; reviewer: { login?: string; slug?: string; name?: string } }[];
}

async function collectEnvironments(gh: Client, owner: string, repo: string): Promise<EnvSnapshot[]> {
  const res = await maybe(() =>
    gh.paginate("GET /repos/{owner}/{repo}/environments", { owner, repo, per_page: 100 }),
  );
  const envs = (res ?? []) as unknown as {
    name: string;
    protection_rules?: RawRule[];
    deployment_branch_policy: { protected_branches: boolean; custom_branch_policies: boolean } | null;
  }[];

  return Promise.all(
    envs.map(async (e) => {
      const rules = e.protection_rules ?? [];
      const reviewerRule = rules.find((r) => r.type === "required_reviewers");
      const reviewers: Reviewer[] = (reviewerRule?.reviewers ?? []).map((r) => ({
        type: r.type === "Team" ? "Team" : "User",
        name: r.reviewer.login ?? r.reviewer.slug ?? r.reviewer.name ?? "?",
      }));
      const waitTimer = rules.find((r) => r.type === "wait_timer")?.wait_timer ?? 0;
      const bp = e.deployment_branch_policy;

      let customPolicies: string[] = [];
      if (bp?.custom_branch_policies) {
        const p = await maybe(() =>
          gh.request("GET /repos/{owner}/{repo}/environments/{environment_name}/deployment-branch-policies", {
            owner, repo, environment_name: e.name, per_page: 100,
          }),
        );
        customPolicies = (p?.data.branch_policies ?? []).map((x) => `${x.type ?? "branch"}:${x.name}`);
      }

      const secretsRes = await maybe(() =>
        gh.request("GET /repos/{owner}/{repo}/environments/{environment_name}/secrets", {
          owner, repo, environment_name: e.name, per_page: 100,
        }),
      );

      return {
        name: e.name,
        branchPolicy: bp ? { protectedBranches: bp.protected_branches, customBranchPolicies: bp.custom_branch_policies } : null,
        customPolicies,
        reviewers,
        preventSelfReview: reviewerRule ? reviewerRule.prevent_self_review ?? false : null,
        waitTimer,
        secrets: secretsRes ? secretsRes.data.secrets.map((s) => s.name) : null,
      } satisfies EnvSnapshot;
    }),
  );
}

async function collectWorkflows(gh: Client, owner: string, repo: string, ref: string): Promise<WorkflowFile[]> {
  const dir = await maybe(() => gh.request("GET /repos/{owner}/{repo}/contents/{path}", { owner, repo, path: ".github/workflows", ref }));
  if (!dir || !Array.isArray(dir.data)) return [];
  const files = dir.data.filter((f) => f.type === "file" && /\.ya?ml$/i.test(f.name));
  const out: WorkflowFile[] = [];
  for (const f of files) {
    const res = await maybe(() => gh.request("GET /repos/{owner}/{repo}/contents/{path}", { owner, repo, path: f.path, ref }));
    const data = res?.data as { content?: string; encoding?: string } | undefined;
    if (data?.content && data.encoding === "base64") {
      out.push({ path: f.path, content: Buffer.from(data.content, "base64").toString("utf8") });
    }
  }
  return out;
}

export async function collectRepo(
  gh: Client,
  r: { owner: string; name: string; default_branch: string; archived: boolean; private: boolean },
): Promise<RepoSnapshot> {
  const { owner, name } = r;
  const [environments, repoSecrets, orgSecretsVisible, rulesets, perms, workflows] = await Promise.all([
    collectEnvironments(gh, owner, name),
    maybe(() => gh.request("GET /repos/{owner}/{repo}/actions/secrets", { owner, repo: name, per_page: 100 })),
    maybe(() => gh.request("GET /repos/{owner}/{repo}/actions/organization-secrets", { owner, repo: name, per_page: 100 })),
    maybe(() => gh.request("GET /repos/{owner}/{repo}/rulesets", { owner, repo: name, includes_parents: true, per_page: 100 })),
    maybe(() => gh.request("GET /repos/{owner}/{repo}/actions/permissions/workflow", { owner, repo: name })),
    collectWorkflows(gh, owner, name, r.default_branch),
  ]);

  return {
    owner,
    name,
    defaultBranch: r.default_branch,
    archived: r.archived,
    private: r.private,
    environments,
    repoSecrets: repoSecrets ? repoSecrets.data.secrets.map((s) => s.name) : null,
    orgSecretsVisible: orgSecretsVisible ? orgSecretsVisible.data.secrets.map((s) => s.name) : null,
    tagRulesetActive: rulesets
      ? (rulesets.data as { target?: string; enforcement?: string }[]).some((x) => x.target === "tag" && x.enforcement === "active")
      : null,
    defaultWorkflowPermissions: perms ? (perms.data.default_workflow_permissions as "read" | "write") : null,
    workflows,
  };
}

/** target: "org", "user", or "owner/repo". */
export async function collect(target: string, opts: CollectOptions = {}): Promise<OrgSnapshot> {
  const gh = makeClient(opts.token);
  const progress = opts.onProgress ?? (() => {});
  const notes: string[] = [];
  if (!opts.token) notes.push("No token: unauthenticated requests (60/hour), secrets and settings cannot be read.");

  type RepoLite = { owner: { login: string }; name: string; default_branch?: string; archived?: boolean; private: boolean; fork: boolean };
  let repos: RepoLite[];
  let owner: string;
  let orgSecrets: OrgSecret[] | null = null;

  if (target.includes("/")) {
    const [o, n] = target.split("/");
    owner = o;
    const { data } = await gh.request("GET /repos/{owner}/{repo}", { owner: o, repo: n });
    repos = [data as unknown as RepoLite];
  } else {
    owner = target;
    const org = await maybe(() => gh.request("GET /orgs/{org}", { org: target }));
    if (org) {
      repos = (await gh.paginate("GET /orgs/{org}/repos", { org: target, per_page: 100, type: "all" })) as unknown as RepoLite[];
      const s = await maybe(() => gh.paginate("GET /orgs/{org}/actions/secrets", { org: target, per_page: 100 }));
      orgSecrets = s ? (s as unknown as OrgSecret[]).map((x) => ({ name: x.name, visibility: x.visibility })) : null;
      if (orgSecrets === null) notes.push(`Org secrets of ${target} could not be listed (needs an org admin token): EW006 skipped.`);
    } else {
      repos = (await gh.paginate("GET /users/{username}/repos", { username: target, per_page: 100, type: "owner" })) as unknown as RepoLite[];
      notes.push(`${target} is a user account: only its public repos are listed.`);
    }
  }

  let selected = repos.filter((r) => (opts.includeArchived || !r.archived) && (opts.includeForks || !r.fork));
  if (opts.maxRepos && selected.length > opts.maxRepos) {
    notes.push(`Limited to the first ${opts.maxRepos} of ${selected.length} repositories (--max-repos).`);
    selected = selected.slice(0, opts.maxRepos);
  }

  let done = 0;
  const snapshots = await mapLimit(selected, opts.concurrency ?? 5, async (r) => {
    const snap = await collectRepo(gh, {
      owner: r.owner.login,
      name: r.name,
      default_branch: r.default_branch ?? "main",
      archived: !!r.archived,
      private: r.private,
    });
    progress(`[${++done}/${selected.length}] ${r.owner.login}/${r.name}`);
    return snap;
  });

  const unreadable = snapshots.filter((s) => s.repoSecrets === null).length;
  if (unreadable > 0) {
    notes.push(`${unreadable} of ${snapshots.length} repo(s): secrets and Actions settings could not be read (needs admin access). EW004, EW005 and EW008 may miss findings there; EW001 reports such environments as medium.`);
  }

  return { org: owner, orgSecrets, repos: snapshots, notes };
}
