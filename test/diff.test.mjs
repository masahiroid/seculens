import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import path from "node:path";
import { tmpdir } from "node:os";
import {
  diffFindings,
  diffReports,
  validateDocument,
  handleMcpRequest,
} from "../dist/index.js";
const exec = promisify(execFile);
const fixture = JSON.parse(
  readFileSync(new URL("./fixtures/diff.json", import.meta.url)),
);
for (const c of fixture.cases)
  test(`diff: ${c.name}`, () => {
    assert.deepEqual(diffFindings(c.baseline, c.current, c.date), c.expected);
  });
test("diff: rejects an invalid evaluation date", () => {
  assert.throws(() => diffFindings([], [], "2026-02-30"), /Diff date/);
});
async function reports() {
  const dir = await mkdtemp(path.join(tmpdir(), "seculens-diff-"));
  await exec(process.execPath, [
    "dist/cli.js",
    "scan",
    "examples/spdx.json",
    "--db",
    "examples/database.json",
    "--output",
    path.join(dir, "out"),
  ]);
  const current = path.join(dir, "out", "report.json");
  const report = JSON.parse(await readFile(current, "utf8"));
  const baseline = path.join(dir, "baseline.json");
  await writeFile(baseline, JSON.stringify({ ...report, findings: [] }));
  return { dir, baseline, current, report };
}
test("diff: report diffs validate against the diff schema", async () => {
  const { report } = await reports();
  const diff = diffReports({ ...report, findings: [] }, report, "9.9.9");
  assert.equal(diff.tool.version, "9.9.9");
  assert.equal(diff.summary.new, report.findings.length);
  assert.equal(validateDocument(diff, "diff").valid, true);
  assert.equal(
    validateDocument({ ...diff, summary: { new: 1 } }, "diff").valid,
    false,
  );
  const broken = structuredClone(diff);
  delete broken.entries[0].current;
  assert.equal(validateDocument(broken, "diff").valid, false);
});
test("CLI: diff writes a file and --fail-on-new exits 1 for new findings", async () => {
  const { dir, baseline, current } = await reports();
  const output = path.join(dir, "diff.json");
  const { stdout } = await exec(process.execPath, [
    "dist/cli.js",
    "diff",
    baseline,
    current,
    "-o",
    output,
  ]);
  assert.match(stdout, /new; 0 resolved/);
  const diff = JSON.parse(await readFile(output, "utf8"));
  assert.equal(validateDocument(diff, "diff").valid, true);
  await assert.rejects(
    exec(process.execPath, [
      "dist/cli.js",
      "diff",
      baseline,
      current,
      "--fail-on-new",
    ]),
    (e) => e.code === 1 && JSON.parse(e.stdout).summary.new > 0,
  );
  const same = await exec(process.execPath, [
    "dist/cli.js",
    "diff",
    current,
    current,
    "--fail-on-new",
  ]);
  assert.equal(JSON.parse(same.stdout).summary.new, 0);
});
test("CLI: diff rejects an invalid report with exit code 2", async () => {
  const { dir, current } = await reports();
  const bad = path.join(dir, "bad.json");
  await writeFile(bad, JSON.stringify({ schemaVersion: "1.3" }));
  await assert.rejects(
    exec(process.execPath, ["dist/cli.js", "diff", bad, current]),
    (e) => e.code === 2 && e.stderr.includes("not a valid SecuLens report"),
  );
});
test("MCP: seculens_diff compares two reports", async () => {
  const { baseline, current, report } = await reports();
  const call = (args) =>
    handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "seculens_diff", arguments: args },
    });
  const response = await call({ baselinePath: baseline, currentPath: current });
  const body = JSON.parse(response.result.content[0].text);
  assert.equal(body.summary.new, report.findings.length);
  const bad = await call({ baselinePath: "package.json", currentPath: current });
  assert.equal(bad.result.isError, true);
});
