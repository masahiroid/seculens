import { readFileSync } from "node:fs";
import { Ajv, type ValidateFunction } from "ajv";
import addFormats from "ajv-formats";
import addInternationalFormats from "ajv-formats-draft2019";

export interface ValidationResult {
  valid: boolean;
  schema: string;
  errors: { path: string; message: string }[];
}
const cache = new Map<string, ValidateFunction>();
function validator(name: string): ValidateFunction {
  const previous = cache.get(name);
  if (previous) return previous;
  const ajv = new Ajv({
    strict: false,
    allErrors: false,
    validateFormats: true,
  });
  (addFormats as unknown as (ajv: Ajv) => void)(ajv);
  addInternationalFormats(ajv);
  const load = (file: string) =>
    JSON.parse(
      readFileSync(new URL(`../schemas/${file}`, import.meta.url), "utf8"),
    );
  for (const file of [
    "spdx.schema.json",
    "jsf-0.82.schema.json",
    "cryptography-defs.schema.json",
  ])
    ajv.addSchema(load(file));
  const compiled = ajv.compile(load(name));
  cache.set(name, compiled);
  return compiled;
}
export function validateDocument(
  input: unknown,
  kind: "sbom" | "report" | "waivers" | "diff" | "notes" | "template" = "sbom",
): ValidationResult {
  let schema: string;
  if (kind === "report") {
    const version = (input as { schemaVersion?: unknown } | null)
      ?.schemaVersion;
    schema =
      version === "1.1" || version === "1.2" || version === "1.3"
        ? `report-${version}.schema.json`
        : "report-1.4.schema.json";
  } else if (kind === "waivers") schema = "waivers-1.0.schema.json";
  else if (kind === "diff")
    schema =
      (input as { schemaVersion?: unknown } | null)?.schemaVersion === "1.0"
        ? "diff-1.0.schema.json"
        : "diff-1.1.schema.json";
  else if (kind === "notes") schema = "notes-1.0.schema.json";
  else if (kind === "template") schema = "template-1.0.schema.json";
  else if (kind !== "sbom")
    throw new Error(
      "Kind must be sbom, report, waivers, diff, notes or template",
    );
  else {
    const d = input as Record<string, unknown> | null;
    if (
      d &&
      typeof d === "object" &&
      !Array.isArray(d) &&
      d.bomFormat === "CycloneDX" &&
      ["1.4", "1.5", "1.6", "1.7"].includes(String(d.specVersion))
    )
      schema = `bom-${d.specVersion}.schema.json`;
    else if (
      d &&
      typeof d === "object" &&
      !Array.isArray(d) &&
      ["SPDX-2.2", "SPDX-2.3"].includes(String(d.spdxVersion))
    )
      schema = `spdx-${String(d.spdxVersion).slice(5)}.schema.json`;
    else
      return {
        valid: false,
        schema: "",
        errors: [
          { path: "", message: "Expected supported SPDX or CycloneDX version" },
        ],
      };
  }
  const check = validator(schema);
  const valid = Boolean(check(input));
  return {
    valid,
    schema,
    errors: (check.errors || []).map((e) => ({
      path: e.instancePath,
      message: e.message || e.keyword,
    })),
  };
}
