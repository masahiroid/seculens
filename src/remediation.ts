/** Remediation: the lowest upgrade that leaves no merged advisory affecting the component. */
import { compare, matchRecord, samePackage } from "./matcher.js";
import type { Component, OsvRecord } from "./types.js";
/**
 * Returns the lowest `fixed` version above the component version that every record reports
 * as not affected, or undefined when the supplied records name no such version.
 */
export function upgradeTarget(
  component: Component,
  records: OsvRecord[],
): string | undefined {
  const { version, ecosystem } = component;
  if (!version || !ecosystem) return undefined;
  const candidates: string[] = [];
  for (const r of records)
    for (const a of r.affected)
      if (samePackage(component, a.package))
        for (const range of a.ranges || [])
          if (["SEMVER", "ECOSYSTEM"].includes(range.type))
            for (const e of range.events)
              if (
                typeof e.fixed === "string" &&
                (compare(e.fixed, version, ecosystem) ?? 0) > 0
              )
                candidates.push(e.fixed);
  candidates.sort(
    (a, b) => (compare(a, b, ecosystem) ?? 0) || (a < b ? -1 : a > b ? 1 : 0),
  );
  for (const candidate of candidates)
    if (
      records.every(
        (r) =>
          matchRecord({ ...component, version: candidate }, r) ===
          "not-affected",
      )
    )
      return candidate;
  return undefined;
}
