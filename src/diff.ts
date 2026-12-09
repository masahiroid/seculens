/** Baseline diffs: compare the findings of two SecuLens reports. */
import type { AppliedWaiver, Finding, Report } from "./types.js";
import { isCalendarDate } from "./waivers.js";

export type DiffChange = "new" | "resolved" | "changed" | "unchanged";
export type DiffField = "status" | "severity" | "priority" | "waiver";
export interface DiffEntry {
  change: DiffChange;
  key: { category: string; ruleId: string; subject: string; file?: string };
  changes: DiffField[];
  baseline?: Finding;
  current?: Finding;
  carriedWaiver?: AppliedWaiver;
}
export interface DiffSummary {
  new: number;
  resolved: number;
  changed: number;
  unchanged: number;
}
export interface FindingsDiff {
  summary: DiffSummary;
  entries: DiffEntry[];
}
export interface ReportSide {
  createdAt: string;
  target: string;
  sbomSha256: string;
  toolVersion: string;
  schemaVersion: string;
}
export interface ReportDiff extends FindingsDiff {
  schemaVersion: "1.1";
  tool: { name: "SecuLens"; version: string };
  baseline: ReportSide;
  current: ReportSide;
}
const keyOf = (f: Finding) =>
  JSON.stringify([f.category, f.ruleId, f.subject, f.file ?? null]);
const same = (a: unknown, b: unknown) =>
  JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
const waiverText = (w?: AppliedWaiver) =>
  w === undefined ? null : [w.source, w.justification, w.approvedBy, w.expires];
/**
 * Pairs findings by category, ruleId, subject and file (line numbers are ignored), in order.
 * A current finding without a waiver carries its baseline waiver while that waiver is still
 * active on `date` (YYYY-MM-DD). Entries follow the current report, then resolved findings.
 */
export function diffFindings(
  baseline: Finding[],
  current: Finding[],
  date: string,
): FindingsDiff {
  if (!isCalendarDate(date)) throw new Error("Diff date must be YYYY-MM-DD");
  const used = new Set<number>();
  const summary: DiffSummary = {
    new: 0,
    resolved: 0,
    changed: 0,
    unchanged: 0,
  };
  const entries: DiffEntry[] = [];
  const keyFields = (f: Finding) => ({
    category: f.category,
    ruleId: f.ruleId,
    subject: f.subject,
    ...(f.file !== undefined ? { file: f.file } : {}),
  });
  for (const finding of current) {
    const index = baseline.findIndex(
      (b, i) => !used.has(i) && keyOf(b) === keyOf(finding),
    );
    if (index < 0) {
      summary.new++;
      entries.push({
        change: "new",
        key: keyFields(finding),
        changes: [],
        current: finding,
      });
      continue;
    }
    used.add(index);
    const before = baseline[index];
    const carried =
      finding.waiver === undefined &&
      before.waiver !== undefined &&
      before.waiver.expires >= date
        ? before.waiver
        : undefined;
    const changes: DiffField[] = [];
    if (before.status !== finding.status) changes.push("status");
    if (!same(before.severity?.level, finding.severity?.level))
      changes.push("severity");
    if (!same(before.priority?.level, finding.priority?.level))
      changes.push("priority");
    if (!same(waiverText(before.waiver), waiverText(finding.waiver ?? carried)))
      changes.push("waiver");
    const change = changes.length ? "changed" : "unchanged";
    summary[change]++;
    entries.push({
      change,
      key: keyFields(finding),
      changes,
      baseline: before,
      current: finding,
      ...(carried ? { carriedWaiver: carried } : {}),
    });
  }
  baseline.forEach((finding, i) => {
    if (used.has(i)) return;
    summary.resolved++;
    entries.push({
      change: "resolved",
      key: keyFields(finding),
      changes: [],
      baseline: finding,
    });
  });
  return { summary, entries };
}
const side = (r: Report): ReportSide => ({
  createdAt: r.createdAt,
  target: r.target,
  sbomSha256: r.sbomSha256,
  toolVersion: r.tool.version,
  schemaVersion: r.schemaVersion,
});
/** Diffs two validated reports, evaluating carried waivers on the current report's date (UTC). */
export function diffReports(
  baseline: Report,
  current: Report,
  version: string,
): ReportDiff {
  return {
    schemaVersion: "1.1",
    tool: { name: "SecuLens", version },
    baseline: side(baseline),
    current: side(current),
    ...diffFindings(
      baseline.findings,
      current.findings,
      current.createdAt.slice(0, 10),
    ),
  };
}
/** New findings that would fail `scan --fail-on-findings` (no waiver can apply to them). */
export const failingNew = (diff: FindingsDiff) =>
  diff.entries.filter(
    (e) =>
      e.change === "new" &&
      e.current!.waiver === undefined &&
      (e.current!.status === "affected" ||
        e.current!.status === "denied" ||
        e.current!.category === "security"),
  );
