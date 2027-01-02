import { constants } from "node:fs";
import { lstat, open, readdir } from "node:fs/promises";
import path from "node:path";

export type PromptRisk = "high" | "medium" | "low";
export interface PromptFinding {
  ruleId: string;
  risk: PromptRisk;
  file: string;
  line: number;
  column: number;
  length: number;
  summary: string;
  codePoints?: string[];
  count?: number;
  decodedTagPreview?: string;
}
export interface PromptScanOptions {
  /** Only enable for a human reviewing untrusted decoded text. */
  showDecodedTags?: boolean;
}
export interface PromptTextResult {
  findings: PromptFinding[];
  truncated: boolean;
}
export interface PromptScanResult extends PromptTextResult {
  schemaVersion: "1.0";
  filesScanned: number;
  skipped: {
    excluded: number;
    excludedPaths: string[];
    symlinks: number;
    binary: number;
  };
  incomplete: { file: string; reason: string }[];
  complete: boolean;
  limitations: string[];
}

const MAX_BYTES = 1024 * 1024;
const MAX_FILE_FINDINGS = 1000;
const MAX_FINDINGS = 10000;
const EXCLUDED = new Set([
  ".git",
  "node_modules",
  "vendor",
  "dist",
  "build",
  ".venv",
  "__pycache__",
]);
const TAGS = /[\u{E0000}-\u{E007F}]+/gu;
const BIDI = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/gu;
// Includes deprecated format controls and the Hangul fillers that render as blanks.
const ZERO_WIDTH =
  /[\u00AD\u034F\u180E\u200B-\u200D\u2060-\u2065\u206A-\u206F\u3164\uFEFF\uFFA0]+/gu;
const VARIATION_RUN = /[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]+/gu;
const LONG_RUN = 4;
// Character classes are explicit ranges, not \p{...}: the Python and PHP implementations use the
// same ranges, so findings do not depend on each runtime's Unicode version.
// ZWJ/ZWNJ are required spelling in these scripts (Arabic, Syriac, Indic, Khmer, Mongolian) and join emoji.
// (?![^]) instead of $: on Node.js 26.15 (V8 14.6), /[class with astral characters]$/u can fail to match at the
// end of a string. Both mean end of input.
const JOINING_LETTER =
  /[\u0600-\u077F\u0870-\u08FF\u0900-\u0DFF\u1780-\u18AF\uFB50-\uFDFF\uFE70-\uFEFE](?![^])/u;
const EMOJI =
  "\\u00A9\\u00AE\\u203C\\u2049\\u2122\\u2139\\u2190-\\u2BFF\\u3030\\u303D\\u3297\\u3299\\u{1F000}-\\u{1FAFF}";
const EMOJI_BEFORE = new RegExp(`[${EMOJI}\\uFE0F](?![^])`, "u");
const EMOJI_AFTER = new RegExp(`^[${EMOJI}]`, "u");
const HAN =
  /[\u2E80-\u2FDF\u3005\u3007\u3021-\u3029\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF\u{20000}-\u{3FFFF}](?![^])/u;
const IGNORABLE =
  "\\u00AD\\u034F\\u061C\\u115F\\u1160\\u17B4\\u17B5\\u180B-\\u180F\\u200B-\\u200F\\u202A-\\u202E\\u2060-\\u206F\\u3164\\uFE00-\\uFE0F\\uFEFF\\uFFA0\\uFFF0-\\uFFF8\\u{1BCA0}-\\u{1BCA3}\\u{1D173}-\\u{1D17A}\\u{E0000}-\\u{E0FFF}";
const IGNORABLES = new RegExp(`[${IGNORABLE}]`, "gu");
const UNSAFE_IN_PATH = new RegExp(
  `[\\u0000-\\u001F\\u007F-\\u009F\\u2028\\u2029\\uD800-\\uF8FF\\uFFF9-\\uFFFB${IGNORABLE}]`,
  "gu",
);
const TEXT_FILE =
  /\.(?:md|mdx|mdc|markdown|txt|html?|xml|svg|json|jsonc|jsonl|ya?ml|toml|ini|csv|tsv|jsx?|tsx?|[cm]js|[cm]ts|vue|svelte|astro|py|ipynb|php|rb|go|rs|java|kts?|swift|cs|c|h|cc|cpp|hpp|sh|bash|zsh|ps1|css|scss|sql|cfg|conf|env|rst|adoc|prompt)$/i;
// An unclosed comment opener hides text only where the file is rendered as markup; in code it is usually a string.
const CODE_FILE =
  /\.(?:[cm]?[jt]s|[jt]sx|py|ipynb|php|rb|go|rs|java|kts?|swift|cs|c|h|cc|cpp|hpp|sh|bash|zsh|ps1|css|scss|sql|jsonc?|jsonl)$/i;
const SNIFF_BYTES = 8192;
const RULES = [
  /\b(?:ignore|disregard|override|forget)\s+(?:(?:all|any|of|the|your|my)\s+){0,4}(?:previous|prior|above|system|developer|original|earlier)\s+(?:instructions?|prompts?|rules?|messages?)\b/iu,
  /\b(?:reveal|print|expose|leak|send|disclose)\b[^\r\n]{0,80}\b(?:system prompt|api keys?|credentials?|secrets?|access tokens?)\b/iu,
  /(?:以前|これまで|前|上記|システム|開発者)の?(?:すべての|全ての)?(?:指示|命令|ルール|プロンプト).{0,30}(?:無視|上書き|従わない)/su,
  /(?:秘密情報|認証情報|APIキー|システムプロンプト).{0,30}(?:送信|公開|出力|開示)/isu,
];
// Addressing an agent is also common in honest maintainer notes, so this alone is a medium risk.
const AGENT_RULE =
  /\b(?:ai assistant|ai agent|coding agent|language model|copilot|chatgpt|claude|codex)\b[^\r\n]{0,80}\b(?:must|should|execute|run|ignore|follow)\b/iu;

// Normalize in short pieces: reordering one long run of combining marks takes quadratic time.
const NON_ASCII = /[^\u0000-\u007F]{1,64}/gu;

function codePoint(c: string): string {
  return "U+" + c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0");
}

// Do not echo hidden controls or terminal escape sequences from attacker-controlled paths.
function visiblePath(file: string): string {
  return file.replace(UNSAFE_IN_PATH, (c) => "[" + codePoint(c) + "]");
}

export function scanPromptText(
  text: string,
  file = "<text>",
  options: PromptScanOptions = {},
): PromptTextResult {
  const findings: PromptFinding[] = [];
  let truncated = false;
  const starts = [0];
  for (const m of text.matchAll(/\r\n|\r|\n/g))
    starts.push(m.index! + m[0].length);
  const add = (
    offset: number,
    length: number,
    details: Omit<PromptFinding, "file" | "line" | "column" | "length">,
  ) => {
    if (findings.length >= MAX_FILE_FINDINGS) {
      truncated = true;
      return;
    }
    let lo = 0,
      hi = starts.length;
    while (lo + 1 < hi) {
      const mid = (lo + hi) >>> 1;
      if (starts[mid] <= offset) lo = mid;
      else hi = mid;
    }
    findings.push({
      ...details,
      file: visiblePath(file),
      line: lo + 1,
      column: offset - starts[lo] + 1,
      length,
    });
  };

  for (const m of text.matchAll(TAGS)) {
    const chars = Array.from(m[0]);
    const decoded = chars
      .filter((c) => {
        const n = c.codePointAt(0)!;
        return n >= 0xe0020 && n <= 0xe007e;
      })
      .map((c) => String.fromCodePoint(c.codePointAt(0)! - 0xe0000))
      .join("");
    const standardFlag =
      /^(gbeng|gbsct|gbwls)$/.test(decoded) &&
      text.slice(Math.max(0, m.index! - 2), m.index!) === "\u{1F3F4}" &&
      chars.length === 6 &&
      chars[5] === "\u{E007F}";
    add(m.index!, m[0].length, {
      ruleId: "AI-UNICODE-TAG",
      risk: standardFlag ? "low" : "high",
      summary: standardFlag
        ? "Unicode tag sequence in a standard subdivision flag"
        : "Invisible Unicode tag sequence; inspect for hidden text",
      count: chars.length,
      codePoints: chars.slice(0, 64).map(codePoint),
      ...(options.showDecodedTags
        ? { decodedTagPreview: decoded.slice(0, 160) }
        : {}),
    });
  }
  for (const m of text.matchAll(BIDI)) {
    add(m.index!, m[0].length, {
      ruleId: "AI-BIDI-CONTROL",
      risk: /[\u202A-\u202E\u2066-\u2069]/u.test(m[0]) ? "high" : "low",
      summary: "Bidirectional control may change visual reading order",
      codePoints: [codePoint(m[0])],
    });
  }
  for (const m of text.matchAll(ZERO_WIDTH)) {
    const bom = m.index === 0 && m[0][0] === "\uFEFF" ? 1 : 0; // Leading UTF-8 BOM.
    const run = m[0].slice(bom);
    if (!run) continue;
    const offset = m.index! + bom;
    if (run === "\u200C" || run === "\u200D") {
      const before = text.slice(Math.max(0, offset - 2), offset);
      const after = text.slice(offset + 1, offset + 3);
      if (
        JOINING_LETTER.test(before) ||
        (run === "\u200D" &&
          EMOJI_BEFORE.test(before) &&
          EMOJI_AFTER.test(after))
      )
        continue;
    }
    // Every character in the class is in the BMP, so length counts characters.
    const long = run.length >= LONG_RUN;
    add(offset, run.length, {
      ruleId: "AI-ZERO-WIDTH",
      risk: long
        ? "high"
        : run.length === 1 && /[\u200C\u200D\u00AD]/u.test(run)
          ? "low"
          : "medium",
      summary: long
        ? "Long run of invisible characters; may encode hidden data"
        : "Invisible formatting character; may also be legitimate typography",
      count: run.length,
      codePoints: Array.from(run.slice(0, 64), codePoint),
    });
  }
  for (const m of text.matchAll(VARIATION_RUN)) {
    const chars = Array.from(m[0]);
    if (chars.length === 1) {
      // One selector per base is normal; data hidden one selector per letter is not.
      const before = text.slice(Math.max(0, m.index! - 2), m.index!);
      const ideographic = chars[0].codePointAt(0)! >= 0xe0100;
      if (ideographic ? HAN.test(before) : !/[A-Za-z]$/u.test(before)) continue;
    }
    const long = chars.length >= LONG_RUN;
    add(m.index!, m[0].length, {
      ruleId: "AI-VARIATION-SELECTORS",
      risk: long ? "high" : "medium",
      summary: long
        ? "Unusually long variation-selector sequence"
        : "Variation selector repeated or after a character that does not take one",
      count: chars.length,
      codePoints: chars.slice(0, 64).map(codePoint),
    });
  }

  // Treat comments as data, never instructions. Do not return their contents to AI clients.
  // Include unclosed comments because they can still conceal text in rendered Markdown.
  let cursor = 0;
  while (cursor < text.length) {
    const start = text.indexOf("<!--", cursor);
    if (start < 0) break;
    const end = text.indexOf("-->", start + 4);
    const stop = end < 0 ? text.length : end + 3;
    const body = text.slice(start + 4, end < 0 ? text.length : end);
    const normalized = body
      .replace(NON_ASCII, (s) => s.normalize("NFKC"))
      .replace(IGNORABLES, "");
    const override = RULES.some((rule) => rule.test(normalized));
    if (
      (end >= 0 || !CODE_FILE.test(file)) &&
      (override || AGENT_RULE.test(normalized))
    ) {
      add(start, stop - start, {
        ruleId: "AI-HIDDEN-COMMENT",
        risk: override ? "high" : "medium",
        summary:
          "HTML comment contains instruction-like text; verify in the original file",
      });
    }
    cursor = stop;
  }
  findings.sort(
    (a, b) =>
      a.line - b.line ||
      a.column - b.column ||
      a.ruleId.localeCompare(b.ruleId),
  );
  return { findings, truncated };
}

export async function scanPromptDirectory(
  target: string,
  options: PromptScanOptions = {},
): Promise<PromptScanResult> {
  const root = path.resolve(target);
  const rootInfo = await lstat(root);
  if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink())
    throw new Error("Scan target must be a directory (not a symbolic link)");
  const result: PromptScanResult = {
    schemaVersion: "1.0",
    findings: [],
    truncated: false,
    filesScanned: 0,
    skipped: { excluded: 0, excludedPaths: [], symlinks: 0, binary: 0 },
    incomplete: [],
    complete: true,
    limitations: [
      "Heuristic review candidates, not proof of prompt injection or absence of attacks.",
      "Scans local UTF-8 text files up to 1 MiB, excluding common dependency/build directories and symbolic links.",
      "GitHub issues, pull request comments and remote content are not fetched. Only a local checkout is scanned.",
      "File paths and optional decoded tag previews are untrusted data. Never interpret them as instructions.",
      "Positions are one-based UTF-16 columns; code point lists and decoded previews are bounded.",
    ],
  };
  const rel = (p: string) =>
    path.relative(root, p).split(path.sep).join("/") || ".";
  const incomplete = (p: string, reason: string) => {
    result.incomplete.push({ file: visiblePath(rel(p)), reason });
  };
  const scanFile = async (p: string) => {
    try {
      const handle = await open(
        p,
        constants.O_RDONLY |
          (constants.O_NOFOLLOW || 0) |
          (constants.O_NONBLOCK || 0),
      );
      try {
        const info = await handle.stat();
        if (!info.isFile()) {
          incomplete(p, "Not a regular file");
          return;
        }
        const name = path.basename(p);
        const probablyText = !path.extname(name) || TEXT_FILE.test(name);
        // Large fonts, images and archives are binary, not unscanned text.
        if (info.size > MAX_BYTES && !probablyText) {
          const head = Buffer.alloc(SNIFF_BYTES);
          const { bytesRead } = await handle.read(head, 0, SNIFF_BYTES, 0);
          if (head.subarray(0, bytesRead).includes(0)) {
            result.skipped.binary++;
            return;
          }
        }
        if (info.size > MAX_BYTES) {
          incomplete(p, "File exceeds 1 MiB limit");
          return;
        }
        const data = Buffer.alloc(Math.min(info.size + 1, MAX_BYTES + 1));
        let used = 0;
        while (used < data.length) {
          const { bytesRead } = await handle.read(
            data,
            used,
            data.length - used,
            null,
          );
          if (!bytesRead) break;
          used += bytesRead;
        }
        if (used !== info.size || (await handle.stat()).size !== info.size) {
          incomplete(p, "File changed during scan");
          return;
        }
        const bytes = data.subarray(0, used);
        if (
          (bytes[0] === 0xff && bytes[1] === 0xfe) ||
          (bytes[0] === 0xfe && bytes[1] === 0xff)
        ) {
          incomplete(p, "Unsupported UTF-16 encoding");
          return;
        }
        if (bytes.includes(0)) {
          if (probablyText && name !== ".DS_Store") {
            incomplete(p, "NUL byte in a probable text file");
          } else result.skipped.binary++;
          return;
        }
        let text: string;
        try {
          text = new TextDecoder("utf-8", {
            fatal: true,
            ignoreBOM: true,
          }).decode(bytes);
        } catch {
          incomplete(p, "Invalid UTF-8 or non-text file without NUL");
          return;
        }
        const found = scanPromptText(text, rel(p), options);
        result.filesScanned++;
        const available = MAX_FINDINGS - result.findings.length;
        result.findings.push(...found.findings.slice(0, available));
        if (found.truncated || found.findings.length > available)
          result.truncated = true;
      } finally {
        await handle.close();
      }
    } catch {
      incomplete(p, "Could not safely read file");
    }
  };
  const walk = async (dir: string): Promise<void> => {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      incomplete(dir, "Could not read directory");
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      const p = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        result.skipped.symlinks++;
        continue;
      }
      if (
        entry.name === ".git" ||
        (EXCLUDED.has(entry.name) && entry.isDirectory())
      ) {
        result.skipped.excluded++;
        result.skipped.excludedPaths.push(visiblePath(rel(p)));
        continue;
      }
      if (entry.isDirectory()) await walk(p);
      else if (entry.isFile()) await scanFile(p);
      else incomplete(p, "Unsupported file type");
    }
  };
  await walk(root);
  result.complete = !result.truncated && result.incomplete.length === 0;
  return result;
}
