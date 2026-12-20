import pc from "picocolors";
import { rules } from "./rules.js";
import type { Finding, OrgSnapshot, Severity } from "./types.js";

import { VERSION } from "./version.js";

const SEV_COLOR: Record<Severity, (s: string) => string> = {
  high: (s) => pc.red(pc.bold(s)),
  medium: pc.yellow,
  low: pc.dim,
};

function where(f: Finding): string {
  return [f.target, f.environment ? `env:${f.environment}` : "", f.file ?? ""].filter(Boolean).join("  ");
}

export function toTable(org: OrgSnapshot, findings: Finding[]): string {
  const lines: string[] = [];
  lines.push(pc.bold(`envwarden ${VERSION} — ${org.org}: ${org.repos.length} repo(s), ${org.repos.reduce((n, r) => n + r.environments.length, 0)} environment(s)`));
  lines.push("");
  if (findings.length === 0) {
    lines.push(pc.green("No findings."));
  } else {
    for (const f of findings) {
      lines.push(`${SEV_COLOR[f.severity](f.severity.toUpperCase().padEnd(6))} ${pc.cyan(f.ruleId)} ${where(f)}`);
      lines.push(`       ${f.message}`);
      lines.push(pc.dim(`       fix: ${f.remediation}`));
    }
  }
  const count = (s: Severity) => findings.filter((f) => f.severity === s).length;
  lines.push("");
  lines.push(`${pc.red(`${count("high")} high`)}, ${pc.yellow(`${count("medium")} medium`)}, ${count("low")} low`);
  for (const n of org.notes) lines.push(pc.dim(`note: ${n}`));
  return lines.join("\n");
}

export function toJson(org: OrgSnapshot, findings: Finding[]): string {
  return JSON.stringify(
    {
      tool: "envwarden",
      version: VERSION,
      target: org.org,
      repos: org.repos.length,
      environments: org.repos.reduce((n, r) => n + r.environments.length, 0),
      findings,
      notes: org.notes,
    },
    null,
    2,
  );
}

const SARIF_LEVEL: Record<Severity, string> = { high: "error", medium: "warning", low: "note" };

/**
 * SARIF 2.1.0 for GitHub code scanning. Settings findings have no file, so they point at `.github`;
 * the repository and environment are in the message.
 */
export function toSarif(_org: OrgSnapshot, findings: Finding[]): string {
  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "envwarden",
              version: VERSION,
              informationUri: "https://github.com/Onur45500/envwarden",
              rules: rules.map((r) => ({
                id: r.id,
                name: r.name,
                shortDescription: { text: r.summary },
                defaultConfiguration: { level: SARIF_LEVEL[r.severity] },
                properties: { "security-severity": r.severity === "high" ? "8.0" : r.severity === "medium" ? "5.0" : "2.0", tags: ["security", "supply-chain"] },
              })),
            },
          },
          results: findings.map((f) => ({
            ruleId: f.ruleId,
            level: SARIF_LEVEL[f.severity],
            message: { text: `[${where(f)}] ${f.message} Fix: ${f.remediation}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.file ?? ".github" },
                  region: { startLine: 1 },
                },
              },
            ],
            partialFingerprints: { envwarden: [f.ruleId, f.target, f.environment ?? "", f.file ?? "", f.message].join("|") },
          })),
        },
      ],
    },
    null,
    2,
  );
}
