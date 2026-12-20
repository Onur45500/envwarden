#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { Command } from "commander";
import { fixScript } from "./fix.js";
import { collect, resolveToken } from "./github.js";
import { toJson, toSarif, toTable } from "./report.js";
import { rules, runRules } from "./rules.js";
import { VERSION } from "./version.js";

const program = new Command();

program
  .name("envwarden")
  .description("Audit a GitHub org, user or repo for deployment-environment and secret-placement misconfigurations.")
  .version(VERSION);

program
  .command("scan")
  .argument("<target>", "org, user, or owner/repo")
  .option("-f, --format <format>", "table | json | sarif", "table")
  .option("-o, --output <file>", "write the report to a file")
  .option("--sarif <file>", "also write SARIF to this file (in addition to --format)")
  .option("--fix <file>", "write a reviewable gh-api remediation script (nothing is executed)")
  .option("--rules <ids>", "comma-separated rule ids to run, e.g. EW001,EW005")
  .option("--max-repos <n>", "scan at most n repositories", (v) => parseInt(v, 10))
  .option("--include-archived", "include archived repositories")
  .option("--include-forks", "include forks")
  .option("--fail-on <severity>", "exit 1 if any finding is at or above: high | medium | low | none", "high")
  .action(async (target: string, opts) => {
    const token = resolveToken();
    const progress = opts.format === "table" && !opts.output && process.stderr.isTTY ? (m: string) => process.stderr.write(`\r${m}`.padEnd(80)) : undefined;
    const org = await collect(target, {
      token,
      includeArchived: opts.includeArchived,
      includeForks: opts.includeForks,
      maxRepos: opts.maxRepos,
      onProgress: progress,
    });
    if (progress) process.stderr.write("\r".padEnd(81) + "\r");

    const findings = runRules(org, opts.rules ? String(opts.rules).split(",").map((s: string) => s.trim()) : undefined);
    const render = opts.format === "json" ? toJson : opts.format === "sarif" ? toSarif : toTable;
    const text = render(org, findings);
    if (opts.output) writeFileSync(opts.output, text);
    else console.log(text);
    if (opts.sarif) writeFileSync(opts.sarif, toSarif(org, findings));
    if (opts.fix) {
      writeFileSync(opts.fix, fixScript(org, findings));
      console.error(`Remediation script written to ${opts.fix}. Review it before running.`);
    }

    const order = ["high", "medium", "low"];
    const limit = order.indexOf(opts.failOn);
    if (limit >= 0 && findings.some((f) => order.indexOf(f.severity) <= limit)) process.exitCode = 1;
  });

program
  .command("rules")
  .description("list the rules")
  .action(() => {
    for (const r of rules) console.log(`${r.id}  ${r.severity.padEnd(6)}  ${r.name}\n        ${r.summary}`);
  });

program.parseAsync().catch((e) => {
  console.error(e instanceof Error ? e.message : e);
  process.exit(2);
});
