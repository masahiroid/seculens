import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import path from "node:path";
import { tmpdir } from "node:os";
import {
  applyNotes,
  validateNotes,
  validateTemplate,
  upgradeTarget,
  validateDocument,
  handleMcpRequest,
} from "../dist/index.js";
const exec = promisify(execFile);
const load = (name) =>
  JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url)));
const remediation = load("remediation.json");
const notes = load("notes.json");
const templates = load("template.json");
for (const c of remediation.cases)
  test(`remediation: ${c.name}`, () => {
    assert.equal(upgradeTarget(c.component, c.records) ?? null, c.expected);
  });
test("remediation: a component without a version has no target", () => {
  const { version, ...component } = remediation.cases[0].component;
  assert.equal(
    upgradeTarget(component, remediation.cases[0].records),
    undefined,
  );
});
for (const c of notes.cases)
  test(`notes: ${c.name}`, () => {
    assert.deepEqual(applyNotes(c.findings, c.notes), c.expected);
  });
for (const [kind, fixture, check] of [
  ["notes", notes, validateNotes],
  ["template", templates, validateTemplate],
]) {
  test(`${kind}: accepts valid files in code and schema`, () => {
    for (const file of fixture.valid) {
      assert.deepEqual(check(file), file);
      assert.equal(validateDocument(file, kind).valid, true);
    }
  });
  test(`${kind}: rejects invalid files in code and schema`, () => {
    for (const file of fixture.invalid) {
      assert.throws(() => check(file), /Notes|Template/, JSON.stringify(file));
      assert.equal(
        validateDocument(file, kind).valid,
        false,
        JSON.stringify(file),
      );
    }
  });
}
test("CLI: notes, template and remediation reach report.json and report.docx", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "seculens-notes-"));
  const notesFile = path.join(dir, "notes.json");
  const templateFile = path.join(dir, "template.json");
  await writeFile(
    notesFile,
    JSON.stringify({
      schemaVersion: "1.0",
      notes: [
        { ruleId: "SECULENS-DEMO-001", author: "Alice", text: "Fix planned" },
        { ruleId: "NO-SUCH-RULE", author: "Bob", text: "Stale" },
      ],
    }),
  );
  await writeFile(
    templateFile,
    JSON.stringify({
      schemaVersion: "1.0",
      title: "Quarterly Supplier Review",
      closing: "Contact the security desk with questions.",
      style: "customer",
      language: "ja",
      includeComponents: false,
    }),
  );
  const out = path.join(dir, "out");
  const { stdout } = await exec(process.execPath, [
    "dist/cli.js",
    "scan",
    "examples/spdx.json",
    "--db",
    "examples/database.json",
    "--notes",
    notesFile,
    "--template",
    templateFile,
    "--lang",
    "en",
    "--output",
    out,
  ]);
  assert.match(stdout, /findings/);
  const report = JSON.parse(
    await readFile(path.join(out, "report.json"), "utf8"),
  );
  assert.equal(report.schemaVersion, "1.4");
  assert.equal(validateDocument(report, "report").valid, true);
  const finding = report.findings.find((f) => f.ruleId === "SECULENS-DEMO-001");
  assert.deepEqual(finding.notes, [
    { source: "notes[0]", author: "Alice", text: "Fix planned" },
  ]);
  assert.ok(report.findings.some((f) => f.ruleId === "NOTE-UNMATCHED"));
  assert.deepEqual(finding.remediation, { upgradeTo: "4.17.21" });
  assert.match(finding.recommendation, /^Upgrade to 4\.17\.21 or later/);
  const docx = await readFile(path.join(out, "report.docx"));
  assert.ok(docx.length > 1000);
  const older = { ...report, schemaVersion: "1.3" };
  assert.equal(validateDocument(older, "report").valid, false);
});
test("CLI: rejects an invalid template with exit code 2", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "seculens-template-"));
  const templateFile = path.join(dir, "template.json");
  await writeFile(
    templateFile,
    JSON.stringify({ schemaVersion: "1.0", style: "x" }),
  );
  await assert.rejects(
    exec(process.execPath, [
      "dist/cli.js",
      "scan",
      "examples/spdx.json",
      "--db",
      "examples/database.json",
      "--template",
      templateFile,
      "--output",
      path.join(dir, "out"),
    ]),
    (e) => e.code === 2 && e.stderr.includes("Template style"),
  );
});
test("MCP: seculens_scan attaches notes and rejects invalid notes", async () => {
  const call = (args) =>
    handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "seculens_scan",
        arguments: {
          sbomPath: "examples/spdx.json",
          dbPath: "examples/database.json",
          ...args,
        },
      },
    });
  const response = await call({
    notes: {
      schemaVersion: "1.0",
      notes: [{ ruleId: "SECULENS-DEMO-001", author: "A", text: "T" }],
    },
  });
  const body = JSON.parse(response.result.content[0].text);
  assert.equal(
    body.findings.find((f) => f.ruleId === "SECULENS-DEMO-001").notes[0].source,
    "notes[0]",
  );
  assert.equal((await call({ notes: { notes: [] } })).result.isError, true);
});
