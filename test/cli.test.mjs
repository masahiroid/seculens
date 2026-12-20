import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { tmpdir } from "node:os";
const exec = promisify(execFile);
test("CLI generates real Word ZIP and reports vulnerability exit policy", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "seculens-cli-"));
  await exec(process.execPath, [
    "dist/cli.js",
    "scan",
    "examples/spdx.json",
    "--db",
    "examples/database.json",
    "--policy",
    "examples/policy.json",
    "--output",
    dir,
  ]);
  const bytes = await readFile(path.join(dir, "report.docx"));
  assert.equal(bytes.subarray(0, 2).toString(), "PK");
  const report = JSON.parse(
    await readFile(path.join(dir, "report.json"), "utf8"),
  );
  assert.equal(report.sbom.components.length, 3);
  assert.equal(
    report.findings.filter((f) => f.category === "vulnerability").length,
    1,
  );
  await assert.rejects(
    exec(process.execPath, [
      "dist/cli.js",
      "scan",
      "examples/spdx.json",
      "--db",
      "examples/database.json",
      "--output",
      dir,
      "--fail-on-findings",
    ]),
    (e) => e.code === 1,
  );
});
test("CLI rejects ambiguous DB options before producing a report", async () => {
  await assert.rejects(
    exec(process.execPath, [
      "dist/cli.js",
      "scan",
      "examples/spdx.json",
      "--db",
      "examples/database.json",
      "--fetch-osv",
    ]),
    (e) => e.code === 2 && e.stderr.includes("exactly one"),
  );
});
test("CLI returns incomplete coverage for unsupported package identity", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "seculens-coverage-"));
  const sbom = path.join(dir, "input.json");
  await writeFile(
    sbom,
    JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [{ name: "unknown" }],
    }),
  );
  await assert.rejects(
    exec(process.execPath, [
      "dist/cli.js",
      "scan",
      sbom,
      "--db",
      "examples/database.json",
      "--output",
      path.join(dir, "reports"),
    ]),
    (e) => e.code === 2,
  );
  const report = JSON.parse(
    await readFile(path.join(dir, "reports/report.json"), "utf8"),
  );
  assert.equal(report.checks[0].status, "unassessed");
});

test("report output replaces symlinks without overwriting their targets", async () => {
  const { symlink, lstat, rm } = await import("node:fs/promises");
  const dir = await mkdtemp(path.join(tmpdir(), "seculens-links-"));
  try {
    const sentinel = path.join(dir, "private.txt");
    await writeFile(sentinel, "DO NOT CHANGE");
    for (const name of [
      "sbom.json",
      "database.json",
      "report.json",
      "report.docx",
    ])
      await symlink(sentinel, path.join(dir, name));
    await exec(process.execPath, [
      "dist/cli.js",
      "scan",
      "examples/spdx.json",
      "--db",
      "examples/database.json",
      "-o",
      dir,
    ]);
    assert.equal(await readFile(sentinel, "utf8"), "DO NOT CHANGE");
    for (const name of [
      "sbom.json",
      "database.json",
      "report.json",
      "report.docx",
    ])
      assert.equal((await lstat(path.join(dir, name))).isSymbolicLink(), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
test("CLI rejects an invalid --cool-off before writing a report", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "seculens-cli-"));
  for (const value of ["0", "abc", "3651"]) {
    await assert.rejects(
      exec(process.execPath, [
        "dist/cli.js",
        "scan",
        "examples/spdx.json",
        "--db",
        "examples/database.json",
        "--cool-off",
        value,
        "--output",
        dir,
      ]),
      (e) => e.code === 2 && e.stderr.includes("Cool-off must be a whole number"),
    );
  }
  await assert.rejects(readFile(path.join(dir, "report.json")));
});
test("CLI reports insecure lockfile URLs next to the SBOM", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "seculens-cli-"));
  await writeFile(
    path.join(dir, "sbom.json"),
    await readFile("examples/cyclonedx.json", "utf8"),
  );
  await writeFile(
    path.join(dir, "composer.lock"),
    JSON.stringify({ packages: [{ name: "acme/http", dist: { url: "http://mirror.example/a.zip" } }] }),
  );
  await exec(process.execPath, [
    "dist/cli.js",
    "scan",
    path.join(dir, "sbom.json"),
    "--db",
    "examples/database.json",
    "--output",
    path.join(dir, "out"),
  ]);
  const report = JSON.parse(await readFile(path.join(dir, "out", "report.json"), "utf8"));
  assert.ok(
    report.findings.some((f) => f.ruleId === "SC-INSECURE-REGISTRY-URL" && f.subject === "acme/http"),
  );
});
test("CLI records a limitation when cool-off release dates cannot be retrieved", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "seculens-cli-"));
  const offline = path.join(dir, "offline.mjs");
  await writeFile(offline, 'globalThis.fetch = async () => { throw new Error("offline"); };\n');
  await exec(process.execPath, [
    "--import",
    offline,
    "dist/cli.js",
    "scan",
    "examples/cyclonedx.json",
    "--db",
    "examples/database.json",
    "--cool-off",
    "7",
    "--output",
    path.join(dir, "out"),
  ]).catch((e) => {
    if (e.code !== 1) throw e;
  });
  const report = JSON.parse(await readFile(path.join(dir, "out", "report.json"), "utf8"));
  assert.ok(report.limitations.some((l) => l.includes("Release dates could not be retrieved")));
  assert.equal(report.findings.filter((f) => f.ruleId === "SC-PACKAGE-AGE-UNVERIFIED").length, 0);
});
