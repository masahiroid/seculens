import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import path from "node:path";
import { tmpdir } from "node:os";
import { analyze } from "../dist/index.js";

const fixture = JSON.parse(
  readFileSync(new URL("./fixtures/dataflow.json", import.meta.url)),
);
const taint = (findings) =>
  findings
    .filter((f) => f.ruleId.startsWith("JS-TAINT-"))
    .sort((a, b) => a.line - b.line)
    .map((f) => ({
      rule: f.ruleId.slice(3),
      line: f.line,
      evidence: f.evidence,
    }));

for (const c of fixture.cases.filter((x) => x.language === "javascript"))
  test(`dataflow: ${c.name}`, async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "seculens-df-"));
    await writeFile(path.join(dir, c.file), c.code);
    const findings = await analyze(dir);
    assert.deepEqual(taint(findings), c.expected);
    for (const f of findings.filter((x) => x.ruleId.startsWith("JS-TAINT-"))) {
      assert.equal(f.category, "security");
      assert.equal(f.status, "review");
    }
  });

test("dataflow: no flow without a source, through a sanitizer or across functions", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "seculens-df-"));
  await writeFile(
    path.join(dir, "safe.js"),
    [
      'const { exec } = require("child_process");',
      "function a(input) { exec(input); }",
      "function b(req) { const v = req.query.v; return () => exec(v); }",
      "function c(req) { exec(encodeURIComponent(req.query.v)); }",
      "function d(req) { const exec2 = req.query.v; /re/.exec(exec2); }",
    ].join("\n"),
  );
  assert.deepEqual(taint(await analyze(dir)), []);
});

test("dataflow: compound assignment keeps and adds taint", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "seculens-df-"));
  await writeFile(
    path.join(dir, "concat.js"),
    'import * as cp from "child_process";\nfunction f(req) {\n  let c = "ls ";\n  c += req.body.dir;\n  cp.spawn(c);\n}\n',
  );
  assert.deepEqual(taint(await analyze(dir)), [
    {
      rule: "TAINT-COMMAND",
      line: 5,
      evidence: "source req.body (line 4) -> sink cp.spawn (line 5)",
    },
  ]);
});
