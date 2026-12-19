import { parse } from "yaml";

export interface JobSecretUse {
  job: string;
  /** Environment name, or null if the job has no `environment:`. Expressions are kept as written. */
  environment: string | null;
  secrets: string[];
}

export interface ParsedWorkflow {
  /** Jobs and the secrets each references (workflow-level `env:` secrets count for every job). */
  jobs: JobSecretUse[];
  /** Triggered by tag pushes or release events. */
  releaseTriggered: boolean;
  /** Workflow-level permissions grant contents: write (or write-all). */
  contentsWriteAtTop: boolean;
}

const SECRET_REF = /secrets\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]*)|\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\])/g;

export function secretRefs(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(SECRET_REF)) out.add(m[1] ?? m[2]);
  return [...out];
}

function envName(env: unknown): string | null {
  if (env == null) return null;
  if (typeof env === "string") return env;
  if (typeof env === "object" && "name" in (env as Record<string, unknown>)) {
    const n = (env as Record<string, unknown>).name;
    return typeof n === "string" ? n : String(n);
  }
  return null;
}

function isReleaseTriggered(on: unknown): boolean {
  if (on == null) return false;
  if (typeof on === "string") return on === "release";
  if (Array.isArray(on)) return on.includes("release");
  if (typeof on === "object") {
    const o = on as Record<string, unknown>;
    if ("release" in o) return true;
    const push = o.push as Record<string, unknown> | null | undefined;
    if (push && typeof push === "object" && ("tags" in push || "tags-ignore" in push)) return true;
  }
  return false;
}

function grantsContentsWrite(perms: unknown): boolean {
  if (perms === "write-all") return true;
  if (perms && typeof perms === "object") {
    return (perms as Record<string, unknown>).contents === "write";
  }
  return false;
}

/** Returns null if the file is not valid YAML or not a workflow. */
export function parseWorkflow(content: string): ParsedWorkflow | null {
  let doc: unknown;
  try {
    doc = parse(content);
  } catch {
    return null;
  }
  if (!doc || typeof doc !== "object") return null;
  const wf = doc as Record<string, unknown>;
  const jobsObj = wf.jobs;
  if (!jobsObj || typeof jobsObj !== "object") return null;

  const topLevelSecrets = secretRefs(JSON.stringify(wf.env ?? {}));
  const jobs: JobSecretUse[] = [];
  for (const [id, raw] of Object.entries(jobsObj as Record<string, unknown>)) {
    if (!raw || typeof raw !== "object") continue;
    const job = { ...(raw as Record<string, unknown>) };
    const environment = envName(job.environment);
    delete job.environment;
    const secrets = new Set([...topLevelSecrets, ...secretRefs(JSON.stringify(job))]);
    jobs.push({ job: id, environment, secrets: [...secrets] });
  }
  return {
    jobs,
    releaseTriggered: isReleaseTriggered(wf.on ?? wf[true as unknown as string]),
    contentsWriteAtTop: grantsContentsWrite(wf.permissions),
  };
}
