/** Reviewer notes: recorded commentary attached to matching findings. */
import type { Finding, ReviewerNote, NotesFile } from "./types.js";
const KEYS = ["ruleId", "subject", "author", "text"];
const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is string =>
  typeof value === "string" && value.trim() !== "";
export function validateNotes(input: unknown): NotesFile {
  if (!isObject(input)) throw new Error("Notes file must be an object");
  for (const key of Object.keys(input))
    if (!["schemaVersion", "notes"].includes(key))
      throw new Error(`Notes file has unknown key ${key}`);
  if (input.schemaVersion !== "1.0")
    throw new Error("Notes file schemaVersion must be 1.0");
  if (!Array.isArray(input.notes))
    throw new Error("Notes file notes must be an array");
  input.notes.forEach((entry: unknown, index: number) => {
    const path = `notes[${index}]`;
    if (!isObject(entry)) throw new Error(`Notes ${path} must be an object`);
    for (const key of Object.keys(entry))
      if (!KEYS.includes(key))
        throw new Error(`Notes ${path} has unknown key ${key}`);
    for (const key of ["ruleId", "author", "text"])
      if (!isText(entry[key]))
        throw new Error(`Notes ${path}.${key} is required`);
    if (entry.subject !== undefined && !isText(entry.subject))
      throw new Error(`Notes ${path}.subject must be a non-empty string`);
  });
  return input as unknown as NotesFile;
}
const matches = (n: ReviewerNote, f: Finding) =>
  (n.ruleId === f.ruleId || (f.aliases || []).includes(n.ruleId)) &&
  (n.subject === undefined || n.subject === f.subject);
/**
 * Attaches every matching note to each finding, in file order, and appends a review
 * finding for each note that matched nothing.
 */
export function applyNotes(
  findings: Finding[],
  notes: ReviewerNote[],
): Finding[] {
  const used = new Set<number>();
  const result = findings.map((finding) => {
    const attached = notes
      .map((n, i) => (matches(n, finding) ? i : -1))
      .filter((i) => i >= 0);
    if (!attached.length) return finding;
    attached.forEach((i) => used.add(i));
    return {
      ...finding,
      notes: [
        ...(finding.notes || []),
        ...attached.map((i) => ({
          source: `notes[${i}]`,
          author: notes[i].author,
          text: notes[i].text,
        })),
      ],
    };
  });
  notes.forEach((n, i) => {
    if (!used.has(i))
      result.push({
        category: "quality",
        ruleId: "NOTE-UNMATCHED",
        subject: `notes[${i}]`,
        status: "review",
        summary: "Reviewer note matched no finding",
        evidence: `${n.ruleId}${n.subject !== undefined ? ` on ${n.subject}` : ""}; by ${n.author}`,
        recommendation: "Remove the note, or correct its ruleId or subject.",
      });
  });
  return result;
}
