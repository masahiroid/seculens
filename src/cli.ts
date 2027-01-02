#!/usr/bin/env node
import { Command } from "commander";
import { wizard } from "./wizard.js";
let uiLanguage: "en" | "ja" = "en";
import {
  readFile,
  writeFile,
  mkdir,
  mkdtemp,
  rename,
  rm,
  chmod,
} from "node:fs/promises";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import {
  scanSbom,
  scanPromptDirectory,
  validateDocument,
  parseSbom,
  fetchDatabase,
  validateDatabase,
  sha256,
  writeWordReport,
  analyze,
  checkLockfileIntegrity,
  assessPackageCoolOff,
  COOL_OFF_LIMITATION,
  parseCoolOffDays,
  runMcpServer,
  applyWaivers,
  validateWaivers,
  unwaived,
  applyNotes,
  validateNotes,
  validateTemplate,
  diffReports,
  failingNew,
  VERSION,
} from "./index.js";
import type { Report } from "./types.js";
import type { Policy } from "./types.js";
const WAIVER_LIMITATION =
  "Waivers record customer-approved decisions that SecuLens does not verify; waived findings remain in the report and are excluded only from exit codes.";
const NOTES_LIMITATION =
  "Reviewer notes are supplied commentary that SecuLens does not verify.";
const cli = new Command()
  .name("seculens")
  .description("SBOM assessment and evidence-based customer reports")
  .version("1.11.0");
cli
  .command("validate")
  .description("Validate SBOM or report JSON offline against bundled schemas")
  .argument("<file>")
  .option(
    "--kind <kind>",
    "sbom, report, waivers, diff, notes or template",
    "sbom",
  )
  .action(async (file, opts) => {
    if (
      !["sbom", "report", "waivers", "diff", "notes", "template"].includes(
        opts.kind,
      )
    )
      throw new Error(
        "Kind must be sbom, report, waivers, diff, notes or template",
      );
    const result = validateDocument(
      JSON.parse(await readFile(file, "utf8")),
      opts.kind,
    );
    console.log(JSON.stringify(result, null, 2));
    if (!result.valid) process.exitCode = 2;
  });
async function readReport(file: string): Promise<Report> {
  const input = JSON.parse(await readFile(file, "utf8"));
  const result = validateDocument(input, "report");
  if (!result.valid)
    throw new Error(
      `${file} is not a valid SecuLens report: ${result.errors.map((e) => `${e.path || "/"} ${e.message}`).join("; ")}`,
    );
  return input as Report;
}
cli
  .command("diff")
  .description(
    "Compare the findings of a baseline report.json with a current report.json",
  )
  .argument("<baseline>")
  .argument("<current>")
  .option("-o, --output <file>", "Write the diff JSON to a file")
  .option(
    "--fail-on-new",
    "Exit 1 for new affected vulnerabilities, denied licenses or security candidates",
  )
  .action(async (baselineFile, currentFile, opts) => {
    const diff = diffReports(
      await readReport(baselineFile),
      await readReport(currentFile),
      VERSION,
    );
    const text = JSON.stringify(diff, null, 2) + "\n";
    if (opts.output) {
      await writeFile(opts.output, text, { mode: 0o600 });
      const { summary: s } = diff;
      console.log(
        uiLanguage === "ja"
          ? `新規 ${s.new}件、解消 ${s.resolved}件、変更 ${s.changed}件、変更なし ${s.unchanged}件。差分: ${opts.output}`
          : `${s.new} new; ${s.resolved} resolved; ${s.changed} changed; ${s.unchanged} unchanged. Diff: ${opts.output}`,
      );
    } else process.stdout.write(text);
    if (opts.failOnNew && failingNew(diff).length) process.exitCode = 1;
  });
cli
  .command("prompt-scan")
  .description(
    "Inspect a local checkout for invisible Unicode and hidden prompt-injection candidates (offline)",
  )
  .argument("<directory>")
  .option("--fail-on-findings", "Exit 1 for high/medium risk candidates")
  .option(
    "--show-decoded-tags",
    "Include untrusted decoded ASCII tag previews for human review only",
  )
  .action(async (directory, opts) => {
    const result = await scanPromptDirectory(directory, {
      showDecodedTags: opts.showDecodedTags,
    });
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
    if (!result.complete) process.exitCode = 2;
    else if (
      opts.failOnFindings &&
      result.findings.some((f) => f.risk !== "low")
    )
      process.exitCode = 1;
  });
cli
  .command("mcp")
  .description("Start the SecuLens Model Context Protocol (MCP) stdio server")
  .action(async () => {
    await runMcpServer();
  });
cli
  .command("sbom")
  .description(
    "Generate SPDX or CycloneDX JSON for an installed npm project using npm sbom",
  )
  .argument("<project>")
  .option("--format <format>", "cyclonedx or spdx", "cyclonedx")
  .requiredOption("-o, --output <file>")
  .action(async (project, opts) => {
    if (!["cyclonedx", "spdx"].includes(opts.format))
      throw new Error("Format must be cyclonedx or spdx");
    const { stdout } = await promisify(execFile)(
      process.platform === "win32" ? "npm.cmd" : "npm",
      ["sbom", `--sbom-format=${opts.format}`],
      {
        cwd: path.resolve(project),
        maxBuffer: 64 * 1024 * 1024,
        timeout: 300000,
      },
    );
    parseSbom(JSON.parse(stdout));
    const temporary = await mkdtemp(
      path.join(path.dirname(path.resolve(opts.output)), ".seculens-"),
    );
    try {
      await writeFile(path.join(temporary, "sbom.json"), stdout, {
        mode: 0o600,
      });
      await rename(path.join(temporary, "sbom.json"), opts.output);
    } finally {
      await rm(temporary, { recursive: true, force: true });
    }
    console.log(
      uiLanguage === "ja"
        ? `SBOMを保存しました: ${opts.output}`
        : `SBOM written to ${opts.output}`,
    );
  });
cli
  .command("scan")
  .description(
    "Scan SPDX/CycloneDX JSON with a local OSV snapshot, or fetch candidates explicitly",
  )
  .argument("<sbom>")
  .option("--db <file>", "Local OSV JSON snapshot")
  .option(
    "--fetch-osv",
    "Send package names/ecosystems to OSV and save a database snapshot",
  )
  .option("--policy <file>", "License policy JSON")
  .option(
    "--waivers <file>",
    "Waiver JSON: waived findings stay in the report but do not set the exit code",
  )
  .option(
    "--notes <file>",
    "Reviewer notes JSON: notes are attached to matching findings",
  )
  .option(
    "--template <file>",
    "Report template JSON: title, introduction, closing and layout defaults for the Word report",
  )
  .option("--source <directory>", "Run JS/TS AST review rules")
  .option(
    "--cool-off <days>",
    "Flag npm, PyPI and Packagist releases younger than N days (1-3650); sends package names/versions to those registries",
  )
  .option("--customer <name>", "Customer name", "Customer")
  .option("--target <name>", "Human-readable system or project name")
  .option(
    "--report-style <style>",
    "Word layout: standard or customer",
    "standard",
  )
  .option("--issuer <name>", "Report preparer name for the customer cover", "")
  .option("--lang <language>", "Word report language: en or ja", "en")
  .option("-o, --output <directory>", "Output directory", "reports")
  .option(
    "--fail-on-findings",
    "Exit 1 for affected vulnerabilities, denied licenses or security candidates",
  )
  .action(async (file, opts, command: Command) => {
    const template = opts.template
      ? validateTemplate(JSON.parse(await readFile(opts.template, "utf8")))
      : undefined;
    // Explicit command-line options win over the template; the template wins over defaults.
    const fromTemplate = (
      option: string,
      key: "style" | "language" | "issuer",
    ) =>
      template?.[key] !== undefined &&
      command.getOptionValueSource(option) === "default"
        ? template[key]
        : opts[option];
    opts.reportStyle = fromTemplate("reportStyle", "style");
    opts.lang = fromTemplate("lang", "language");
    opts.issuer = fromTemplate("issuer", "issuer");
    if (Boolean(opts.db) === Boolean(opts.fetchOsv))
      throw new Error("Specify exactly one of --db or --fetch-osv");
    const coolOffDays =
      opts.coolOff === undefined ? undefined : parseCoolOffDays(opts.coolOff);
    if (!["standard", "customer"].includes(opts.reportStyle))
      throw new Error("Report style must be standard or customer");
    if (!["en", "ja"].includes(opts.lang))
      throw new Error("Language must be en or ja");
    const input = await readFile(file, "utf8");
    const sbom = parseSbom(JSON.parse(input));
    let databaseText: string, records;
    if (opts.db) {
      databaseText = await readFile(opts.db, "utf8");
      records = validateDatabase(JSON.parse(databaseText));
    } else {
      console.error(
        uiLanguage === "ja"
          ? "OSVから取得中: パッケージ名とエコシステムをapi.osv.devへ送信します。"
          : "Fetching OSV candidates: package names and ecosystems are sent to api.osv.dev.",
      );
      records = await fetchDatabase(sbom.components);
      databaseText = JSON.stringify({ records }, null, 2) + "\n";
    }
    let policy: Policy = {};
    if (opts.policy) {
      policy = JSON.parse(await readFile(opts.policy, "utf8"));
      if (
        !policy ||
        typeof policy !== "object" ||
        ["allow", "deny"].some(
          (k) =>
            (policy as any)[k] !== undefined &&
            (!Array.isArray((policy as any)[k]) ||
              (policy as any)[k].some((x: unknown) => typeof x !== "string")),
        )
      )
        throw new Error("Policy allow/deny must be string arrays");
    }
    const waivers = opts.waivers
      ? validateWaivers(JSON.parse(await readFile(opts.waivers, "utf8")))
      : undefined;
    const notes = opts.notes
      ? validateNotes(JSON.parse(await readFile(opts.notes, "utf8")))
      : undefined;
    const report = scanSbom(input, records, {
      customer: opts.customer,
      target: opts.target || path.basename(file),
      policy,
      databaseSource: opts.db
        ? path.basename(opts.db)
        : "OSV API candidate snapshot",
      databaseHash: sha256(databaseText),
    });
    if (opts.source) {
      report.findings.push(...(await analyze(opts.source)));
      report.findings.push(
        ...(await checkLockfileIntegrity(opts.source, sbom)),
      );
      report.sourceAnalysis = {
        language: "JavaScript/TypeScript",
        target: path.basename(path.resolve(opts.source)),
      };
    } else {
      report.findings.push(
        ...(await checkLockfileIntegrity(
          path.dirname(path.resolve(file)),
          sbom,
        )),
      );
    }
    if (coolOffDays !== undefined) {
      const coolOff = await assessPackageCoolOff(sbom.components, coolOffDays);
      report.findings.push(...coolOff.findings);
      if (coolOff.unverified.length)
        report.limitations.push(COOL_OFF_LIMITATION);
    }
    if (waivers) {
      report.findings = applyWaivers(
        report.findings,
        waivers.waivers,
        report.createdAt.slice(0, 10),
      );
      report.limitations.push(WAIVER_LIMITATION);
    }
    if (notes) {
      report.findings = applyNotes(report.findings, notes.notes);
      report.limitations.push(NOTES_LIMITATION);
    }
    await mkdir(opts.output, { recursive: true, mode: 0o700 });
    const temporary = await mkdtemp(path.join(opts.output, ".seculens-"));
    try {
      await writeFile(path.join(temporary, "sbom.json"), input, {
        mode: 0o600,
      });
      await writeFile(path.join(temporary, "database.json"), databaseText, {
        mode: 0o600,
      });
      await writeFile(
        path.join(temporary, "report.json"),
        JSON.stringify(report, null, 2) + "\n",
        { mode: 0o600 },
      );
      await writeWordReport(
        report,
        path.join(temporary, "report.docx"),
        opts.lang,
        {
          style: opts.reportStyle,
          issuer: opts.issuer,
          title: template?.title,
          introduction: template?.introduction,
          closing: template?.closing,
          includeComponents: template?.includeComponents,
        },
      );
      for (const name of [
        "sbom.json",
        "database.json",
        "report.json",
        "report.docx",
      ]) {
        await chmod(path.join(temporary, name), 0o600);
        await rename(path.join(temporary, name), path.join(opts.output, name));
      }
    } finally {
      await rm(temporary, { recursive: true, force: true });
    }
    console.log(
      uiLanguage === "ja"
        ? `構成部品 ${report.sbom.components.length}件、指摘 ${report.findings.length}件、未評価 ${report.checks.filter((c) => c.status === "unassessed").length}件。レポート: ${opts.output}`
        : `${report.sbom.components.length} components; ${report.findings.length} findings; ${report.checks.filter((c) => c.status === "unassessed").length} incomplete component assessments. Reports: ${opts.output}`,
    );
    const counted = unwaived(report.findings);
    if (
      opts.failOnFindings &&
      counted.some(
        (f) =>
          f.status === "affected" ||
          f.status === "denied" ||
          f.category === "security",
      )
    )
      process.exitCode = 1;
    else if (counted.some((f) => f.status === "unassessed"))
      process.exitCode = 2;
  });
cli
  .command("wizard")
  .description("Interactive setup in English or Japanese")
  .option("--lang <language>", "Wizard language: en or ja (default en)")
  .action(async (opts) => {
    if (opts.lang && !["en", "ja"].includes(opts.lang))
      throw new Error("Language must be en or ja");
    const result = await wizard(opts.lang);
    uiLanguage = result.language;
    if (result.args) await cli.parseAsync(result.args, { from: "user" });
  });
async function main() {
  const args = process.argv.slice(2);
  if (!args.length) {
    const result = await wizard();
    uiLanguage = result.language;
    if (!result.args) return;
    await cli.parseAsync(result.args, { from: "user" });
  } else await cli.parseAsync(args, { from: "user" });
}
main().catch((error: Error) => {
  console.error(`SecuLens: ${error.message}`);
  process.exitCode = 2;
});
