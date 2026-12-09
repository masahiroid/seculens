/** Report templates: customer wording and layout choices for the Word report. */
import type { ReportTemplate } from "./types.js";
const TEXT = ["title", "introduction", "closing", "issuer"];
export function validateTemplate(input: unknown): ReportTemplate {
  if (typeof input !== "object" || input === null || Array.isArray(input))
    throw new Error("Template must be an object");
  const t = input as Record<string, unknown>;
  for (const key of Object.keys(t))
    if (
      ![
        "schemaVersion",
        ...TEXT,
        "style",
        "language",
        "includeComponents",
      ].includes(key)
    )
      throw new Error(`Template has unknown key ${key}`);
  if (t.schemaVersion !== "1.0")
    throw new Error("Template schemaVersion must be 1.0");
  for (const key of TEXT)
    if (
      t[key] !== undefined &&
      (typeof t[key] !== "string" || (t[key] as string).trim() === "")
    )
      throw new Error(`Template ${key} must be a non-empty string`);
  if (
    t.style !== undefined &&
    !["standard", "customer"].includes(t.style as string)
  )
    throw new Error("Template style must be standard or customer");
  if (t.language !== undefined && !["en", "ja"].includes(t.language as string))
    throw new Error("Template language must be en or ja");
  if (
    t.includeComponents !== undefined &&
    typeof t.includeComponents !== "boolean"
  )
    throw new Error("Template includeComponents must be a boolean");
  return input as ReportTemplate;
}
