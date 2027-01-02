# SecuLens architecture

This is the Node.js/TypeScript implementation. The [Python](https://github.com/masahiroid/seculens-python) and [PHP](https://github.com/masahiroid/seculens-php) implementations run independently and share the report contract and assessment fixtures. They do not depend on a Python runtime or remote assessment service.

## Processing

1. Read an existing SPDX or CycloneDX JSON SBOM, or generate one through npm.
2. Normalize package URLs, identities, licenses and dependency edges.
3. Load an OSV snapshot or explicitly download candidates without a version filter.
4. Match versions locally, preserving unknown coverage.
5. Evaluate license expressions against an explicit customer policy, and rank vulnerabilities when the policy states a `context`.
6. Optionally apply JS/TS AST review rules, including intraprocedural taint tracking from user input sources to sinks (`src/dataflow.ts`).
7. Save a versioned JSON result, evidence snapshots and a Word document.

Input and DB hashes bind the report to exact evidence. Matching uses version semantics per ecosystem; it never substitutes string comparison. Advisory alias sets merge duplicates per component. Unsupported inputs remain unassessed. The tool does not execute analyzed source code.

## Cross-language contract

All implementations share `schemas/report-1.4.schema.json`, whose report concepts are: components, dependency edges, checks, findings, database identity, coverage limitations. Use the same advisory fixtures and boundary cases to establish parity. CLI timestamps may differ, but findings should agree for identical inputs, policy and DB snapshots. Each implementation analyzes source in its own language; the shared `dataflow.json` fixture holds the dataflow cases and expected findings for all three, and each repository checks the cases for its language.

## Next releases

- Documented framework coverage for the dataflow rules (1.10.0 tracks sources and sinks within a function).
- OS package and vendor advisories, and configurable DB providers.
- Schema-aware SPDX 3 and XML adapters.

SecuLens does not claim Trivy feature parity. It focuses on auditable SBOM assessment and reporting.

See the README customer report mode section for severity evidence and layout options.

## Supply-chain checks

Lockfile integrity (`package-lock.json`, `composer.lock`) runs on every scan without network access. `--cool-off` looks up release dates for npm, PyPI and Packagist components and evaluates them with a pure function, so the decision is tested offline against the shared `supply-chain.json` fixture, which all three implementations must reproduce field for field. Failed lookups produce no finding; the subjects without a usable date are returned as `unverified`, and any such subject adds a fixed coverage limitation to the report (`expectedUnverified` in the shared fixture).

## Waivers

`--waivers` reads a file that follows `schemas/waivers-1.0.schema.json`. Waivers are applied after every other check, by a pure function evaluated on the report date (UTC), so the shared `waivers.json` fixture tests matching, expiry and the `WAIVER-EXPIRED` and `WAIVER-UNMATCHED` findings offline in all three implementations. A waived finding keeps its status; only exit codes ignore it.

## Prompt scan

`seculens prompt-scan` is independent of SBOM reports and their schema. The text scan is a pure function, and the shared `prompt-scan.json` fixture checks its rules, risks and positions in all three implementations. Character classes are explicit code point ranges, so findings do not depend on a runtime's Unicode version, and columns count UTF-16 code units everywhere. The directory scan does not follow symbolic links and records what it could not inspect in `incomplete`. It makes no network or model calls. Comment text is never returned, and decoded tag previews are available only from the CLI and library, never through MCP, so that hidden instructions are not passed on to an AI client.

## Baseline diffs

`seculens diff` reads two reports that pass report schema validation and compares their findings with a pure function, so the shared `diff.json` fixture checks pairing, change detection and waiver carry-over offline in all three implementations. Carried waivers are evaluated on the current report's date (UTC); the diff itself has no timestamp, so the same two reports always produce the same output. The output follows `schemas/diff-1.1.schema.json`.

## Remediation, notes and templates

The upgrade target of a vulnerability finding is computed by a pure function of the component and the OSV records merged into the finding: the lowest `fixed` event above the installed version that every record reports as not affected, using the same version comparison as matching. Reviewer notes are applied after waivers by a pure function, like waivers. The shared `remediation.json` and `notes.json` fixtures check both offline in all three implementations; `template.json` checks template validation. Templates affect only the Word report.
