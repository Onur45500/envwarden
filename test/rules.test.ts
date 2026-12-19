import { describe, expect, it } from "vitest";
import { fixScript } from "../src/fix.js";
import { toSarif } from "../src/report.js";
import { runRules } from "../src/rules.js";
import { isPublishSecret } from "../src/secrets.js";
import type { EnvSnapshot, OrgSnapshot, RepoSnapshot } from "../src/types.js";
import { parseWorkflow, secretRefs } from "../src/workflows.js";

function env(p: Partial<EnvSnapshot> = {}): EnvSnapshot {
  return {
    name: "release",
    branchPolicy: { protectedBranches: true, customBranchPolicies: false },
    customPolicies: [],
    reviewers: [{ type: "Team", name: "maintainers" }],
    preventSelfReview: true,
    waitTimer: 0,
    secrets: ["NPM_TOKEN"],
    ...p,
  };
}

function repo(p: Partial<RepoSnapshot> = {}): RepoSnapshot {
  return {
    owner: "acme",
    name: "lib",
    defaultBranch: "main",
    archived: false,
    private: false,
    environments: [],
    repoSecrets: [],
    orgSecretsVisible: [],
    tagRulesetActive: true,
    defaultWorkflowPermissions: "read",
    workflows: [],
    ...p,
  };
}

function org(repos: RepoSnapshot[], p: Partial<OrgSnapshot> = {}): OrgSnapshot {
  return { org: "acme", orgSecrets: [], repos, notes: [], ...p };
}

const ids = (o: OrgSnapshot) => runRules(o).map((f) => f.ruleId);

describe("isPublishSecret", () => {
  it.each(["NPM_TOKEN", "PYPI_API_TOKEN", "AWS_SECRET_ACCESS_KEY", "GH_PAT", "RELEASE_SIGNING_KEY", "APP_PRIVATE_KEY", "DOCKERHUB_PASSWORD", "CARGO_REGISTRY_TOKEN"])(
    "flags %s",
    (n) => expect(isPublishSecret(n)).toBe(true),
  );
  it.each(["GITHUB_TOKEN", "CODECOV_TOKEN", "SLACK_WEBHOOK", "APP_ID", "SENTRY_DSN", "PATH_PREFIX", "DOCKERHUB_TOKEN_RO", "CLOUDFLARE_ZONE_ID", "NETLIFY_DOCS_BUILD_HOOK", "AWS_REGION", "DOCKER_USERNAME"])("ignores %s", (n) =>
    expect(isPublishSecret(n)).toBe(false),
  );
});

describe("a well-configured repo", () => {
  it("has no findings", () => {
    expect(ids(org([repo({ environments: [env()] })]))).toEqual([]);
  });
});

describe("EW001 env-any-branch-can-deploy", () => {
  it("is high when the environment holds secrets", () => {
    const f = runRules(org([repo({ environments: [env({ branchPolicy: null })] })]), ["EW001"]);
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("high");
  });
  it("is medium when secrets could not be read", () => {
    const f = runRules(org([repo({ environments: [env({ branchPolicy: null, secrets: null })] })]), ["EW001"]);
    expect(f[0].severity).toBe("medium");
  });
  it("is silent when the environment has no secrets", () => {
    expect(runRules(org([repo({ environments: [env({ branchPolicy: null, secrets: [] })] })]), ["EW001"])).toEqual([]);
  });
  it("ignores auto-created environments when secrets are unknown", () => {
    for (const name of ["copilot", "github-pages", "Preview", "Preview – docs"]) {
      expect(runRules(org([repo({ environments: [env({ name, branchPolicy: null, secrets: null })] })]), ["EW001"])).toEqual([]);
    }
  });
  it("still reports an auto-created environment that holds secrets", () => {
    expect(runRules(org([repo({ environments: [env({ name: "copilot", branchPolicy: null })] })]), ["EW001"])).toHaveLength(1);
  });
  it("skips archived repos", () => {
    expect(runRules(org([repo({ archived: true, environments: [env({ branchPolicy: null })] })]), ["EW001"])).toEqual([]);
  });
});

describe("environment reviewer rules", () => {
  it("EW002 flags self-review", () => {
    expect(ids(org([repo({ environments: [env({ preventSelfReview: false })] })]))).toContain("EW002");
  });
  it("EW003 flags a single user reviewer but not a single team", () => {
    expect(ids(org([repo({ environments: [env({ reviewers: [{ type: "User", name: "bob" }] })] })]))).toContain("EW003");
    expect(ids(org([repo({ environments: [env()] })]))).not.toContain("EW003");
  });
  it("EW004 flags secrets with no reviewers and no wait timer", () => {
    const e = env({ reviewers: [], preventSelfReview: null });
    expect(ids(org([repo({ environments: [e] })]))).toContain("EW004");
    expect(ids(org([repo({ environments: [{ ...e, waitTimer: 30 }] })]))).not.toContain("EW004");
  });
});

describe("secret placement", () => {
  it("EW005 flags publish secrets at repo level only", () => {
    const f = runRules(org([repo({ repoSecrets: ["NPM_TOKEN", "CODECOV_TOKEN"] })]), ["EW005"]);
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain("NPM_TOKEN");
  });
  it("EW006 flags org publish secrets unless limited to selected repos", () => {
    const o = org([], {
      orgSecrets: [
        { name: "PYPI_TOKEN", visibility: "all" },
        { name: "DOCKER_PASSWORD", visibility: "selected" },
        { name: "SLACK_WEBHOOK", visibility: "all" },
      ],
    });
    const f = runRules(o, ["EW006"]);
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain("PYPI_TOKEN");
  });
});

describe("EW007 release-tags-unprotected", () => {
  it("flags a publishing repo without a tag ruleset", () => {
    expect(ids(org([repo({ tagRulesetActive: false, environments: [env()] })]))).toContain("EW007");
  });
  it("ignores repos that do not publish", () => {
    expect(ids(org([repo({ tagRulesetActive: false })]))).not.toContain("EW007");
  });
  it("does not count an auto-created environment as publishing", () => {
    expect(ids(org([repo({ tagRulesetActive: false, environments: [env({ name: "copilot", secrets: [] })] })]))).not.toContain("EW007");
  });
  it("counts a tag-triggered workflow as publishing", () => {
    const wf = { path: ".github/workflows/r.yml", content: "on:\n  push:\n    tags: ['v*']\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps: []\n" };
    expect(ids(org([repo({ tagRulesetActive: false, workflows: [wf] })]))).toContain("EW007");
  });
  it("does not guess when rulesets could not be read", () => {
    expect(ids(org([repo({ tagRulesetActive: null, environments: [env()] })]))).not.toContain("EW007");
  });
});

describe("EW008 default-token-write", () => {
  it("flags write default only", () => {
    expect(ids(org([repo({ defaultWorkflowPermissions: "write" })]))).toContain("EW008");
    expect(ids(org([repo({ defaultWorkflowPermissions: null })]))).not.toContain("EW008");
  });
});

describe("workflows", () => {
  const publish = `
on: release
env:
  TWINE_PASSWORD: \${{ secrets.PYPI_TOKEN }}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo \${{ secrets['CODECOV_TOKEN'] }}
  publish:
    runs-on: ubuntu-latest
    environment: pypi
    steps:
      - run: twine upload dist/*
  docker:
    runs-on: ubuntu-latest
    steps:
      - run: echo \${{ secrets.DOCKERHUB_TOKEN }}
`;

  it("finds secret references in both syntaxes", () => {
    expect(secretRefs("${{ secrets.A_B }} ${{ secrets['C'] }}").sort()).toEqual(["A_B", "C"]);
  });

  it("parses jobs, environments and triggers", () => {
    const p = parseWorkflow(publish)!;
    expect(p.releaseTriggered).toBe(true);
    expect(p.jobs.find((j) => j.job === "publish")!.environment).toBe("pypi");
    // workflow-level env secrets count for every job
    expect(p.jobs.find((j) => j.job === "test")!.secrets).toContain("PYPI_TOKEN");
  });

  it("returns null for invalid YAML", () => {
    expect(parseWorkflow("jobs: [unclosed")).toBeNull();
  });

  it("EW009 flags jobs using publish secrets without an environment", () => {
    const f = runRules(org([repo({ workflows: [{ path: ".github/workflows/p.yml", content: publish }] })]), ["EW009"]);
    expect(f.map((x) => x.message.match(/Job "(\w+)"/)![1]).sort()).toEqual(["docker", "test"]);
  });
});

describe("fixScript", () => {
  it("merges EW001 and EW002 on one environment into one update", () => {
    const o = org([repo({ environments: [env({ branchPolicy: null, preventSelfReview: false })] })]);
    const script = fixScript(o, runRules(o));
    expect(script.match(/gh api -X PUT 'repos\/acme\/lib\/environments\/release'/g)).toHaveLength(1);
    expect(script).toContain('"prevent_self_review":true');
    expect(script).toContain('"protected_branches":true');
    expect(script).toContain("$REVIEWERS");
  });

  it("writes manual steps for secrets and API calls for settings", () => {
    const o = org([repo({ repoSecrets: ["NPM_TOKEN"], defaultWorkflowPermissions: "write", tagRulesetActive: false })]);
    const script = fixScript(o, runRules(o));
    expect(script).toContain("# Manual step: Move NPM_TOKEN");
    expect(script).toContain("default_workflow_permissions=read");
    expect(script).toContain("repos/acme/lib/rulesets");
  });
});

describe("toSarif", () => {
  it("produces valid SARIF results with a location for every finding", () => {
    const o = org([repo({ repoSecrets: ["NPM_TOKEN"] })]);
    const sarif = JSON.parse(toSarif(o, runRules(o)));
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].results).toHaveLength(1);
    expect(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe(".github");
    expect(sarif.runs[0].tool.driver.rules.length).toBe(9);
  });
});
