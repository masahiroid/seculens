import ts from "typescript";
import type { Finding } from "./types.js";

/**
 * Intraprocedural taint tracking: user input assigned to local variables is
 * followed, in source order, to dangerous calls within the same function (or
 * the file's top level). Nested functions are separate scopes. There is no
 * interprocedural or type-based resolution.
 */
export type SinkKind =
  "CODE" | "COMMAND" | "SQL" | "HTML" | "PATH" | "DESERIALIZATION";

export const TAINT_SUMMARIES: Record<SinkKind, string> = {
  CODE: "Untrusted input reaches dynamic code execution",
  COMMAND: "Untrusted input reaches command execution",
  SQL: "Untrusted input reaches a query string",
  HTML: "Untrusted input reaches HTML output",
  PATH: "Untrusted input reaches a file path",
  DESERIALIZATION: "Untrusted input reaches deserialization",
};
export const TAINT_RECOMMENDATION =
  "Validate, escape or parameterize the input before this call, or confirm the value cannot be controlled by a user.";

interface Origin {
  source: string;
  line: number;
}
interface Hit extends Origin {
  pos: number;
}

const REQUEST_FIELDS = ["query", "body", "params", "headers", "cookies"];
const LOCATION_FIELDS = ["search", "hash", "href"];
const SANITIZERS = new Set([
  "parseInt",
  "parseFloat",
  "Number",
  "Boolean",
  "encodeURIComponent",
  "encodeURI",
  "escape",
  "escapeHtml",
  "sanitize",
]);
const COMMANDS = new Set([
  "exec",
  "execSync",
  "spawn",
  "spawnSync",
  "execFile",
  "execFileSync",
]);
const FILES = new Set([
  "readFile",
  "readFileSync",
  "writeFile",
  "writeFileSync",
  "appendFile",
  "appendFileSync",
  "createReadStream",
  "createWriteStream",
  "unlink",
  "unlinkSync",
  "rm",
  "rmSync",
  "readdir",
  "readdirSync",
  "open",
  "openSync",
]);
const CHILD_MODULES = new Set(["child_process", "node:child_process"]);
const FS_MODULES = new Set([
  "fs",
  "node:fs",
  "fs/promises",
  "node:fs/promises",
]);

interface ModuleNames {
  namespaces: Set<string>;
  named: Map<string, string>;
}

function moduleBindings(source: ts.SourceFile, modules: Set<string>) {
  const names: ModuleNames = { namespaces: new Set(), named: new Map() };
  const isRequire = (e: ts.Expression | undefined): boolean =>
    !!e &&
    ts.isCallExpression(e) &&
    ts.isIdentifier(e.expression) &&
    e.expression.text === "require" &&
    e.arguments.length === 1 &&
    ts.isStringLiteralLike(e.arguments[0]) &&
    modules.has(e.arguments[0].text);
  function visit(n: ts.Node) {
    if (
      ts.isImportDeclaration(n) &&
      ts.isStringLiteral(n.moduleSpecifier) &&
      modules.has(n.moduleSpecifier.text) &&
      n.importClause
    ) {
      const clause = n.importClause;
      if (clause.name) names.namespaces.add(clause.name.text);
      const bindings = clause.namedBindings;
      if (bindings && ts.isNamespaceImport(bindings))
        names.namespaces.add(bindings.name.text);
      if (bindings && ts.isNamedImports(bindings))
        for (const e of bindings.elements)
          names.named.set(e.name.text, (e.propertyName ?? e.name).text);
    }
    if (ts.isVariableDeclaration(n) && isRequire(n.initializer)) {
      if (ts.isIdentifier(n.name)) names.namespaces.add(n.name.text);
      else if (ts.isObjectBindingPattern(n.name))
        for (const e of n.name.elements)
          if (ts.isIdentifier(e.name))
            names.named.set(
              e.name.text,
              e.propertyName && ts.isIdentifier(e.propertyName)
                ? e.propertyName.text
                : e.name.text,
            );
    }
    ts.forEachChild(n, visit);
  }
  visit(source);
  return { names, isRequire };
}

export function dataflowFindings(
  source: ts.SourceFile,
  relative: string,
): Finding[] {
  const findings: Finding[] = [];
  const child = moduleBindings(source, CHILD_MODULES);
  const fs = moduleBindings(source, FS_MODULES);
  const lineOf = (n: ts.Node) =>
    source.getLineAndCharacterOfPosition(n.getStart(source)).line + 1;
  const text = (n: ts.Node) => n.getText(source);

  function sourceLabel(n: ts.Node): string | undefined {
    if (!ts.isPropertyAccessExpression(n)) return;
    const base = n.expression;
    const field = n.name.text;
    if (ts.isIdentifier(base)) {
      if (
        (base.text === "req" || base.text === "request") &&
        REQUEST_FIELDS.includes(field)
      )
        return `${base.text}.${field}`;
      if (base.text === "process" && field === "argv") return "process.argv";
      if (base.text === "location" && LOCATION_FIELDS.includes(field))
        return `location.${field}`;
      if (base.text === "document" && (field === "cookie" || field === "URL"))
        return `document.${field}`;
    }
    if (
      ts.isPropertyAccessExpression(base) &&
      ts.isIdentifier(base.expression) &&
      ["window", "document"].includes(base.expression.text) &&
      base.name.text === "location" &&
      LOCATION_FIELDS.includes(field)
    )
      return `location.${field}`;
  }

  function calleeName(e: ts.Expression): string | undefined {
    if (ts.isIdentifier(e)) return e.text;
    if (ts.isPropertyAccessExpression(e)) return e.name.text;
  }

  function moduleCall(
    call: ts.CallExpression,
    binding: ReturnType<typeof moduleBindings>,
    members: Set<string>,
  ): boolean {
    const e = call.expression;
    if (ts.isIdentifier(e)) {
      const imported = binding.names.named.get(e.text);
      return !!imported && members.has(imported);
    }
    return (
      ts.isPropertyAccessExpression(e) &&
      members.has(e.name.text) &&
      ((ts.isIdentifier(e.expression) &&
        binding.names.namespaces.has(e.expression.text)) ||
        binding.isRequire(e.expression))
    );
  }

  function sinkOf(
    n: ts.Node,
  ): { kind: SinkKind; label: string; args: ts.Expression[] } | undefined {
    if (ts.isNewExpression(n)) {
      if (ts.isIdentifier(n.expression) && n.expression.text === "Function")
        return {
          kind: "CODE",
          label: "Function",
          args: [...(n.arguments ?? [])],
        };
      return;
    }
    if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isPropertyAccessExpression(n.left) &&
      ["innerHTML", "outerHTML"].includes(n.left.name.text)
    )
      return { kind: "HTML", label: text(n.left), args: [n.right] };
    if (!ts.isCallExpression(n)) return;
    const e = n.expression;
    const args = [...n.arguments];
    const label = text(e);
    const first = args.slice(0, 1);
    if (ts.isIdentifier(e) && e.text === "eval")
      return { kind: "CODE", label, args };
    if (moduleCall(n, child, COMMANDS)) return { kind: "COMMAND", label, args };
    if (moduleCall(n, fs, FILES)) return { kind: "PATH", label, args: first };
    if (!ts.isPropertyAccessExpression(e)) return;
    const member = e.name.text;
    const receiver = ts.isIdentifier(e.expression) ? e.expression.text : "";
    if (receiver === "res" || receiver === "response") {
      if (member === "send") return { kind: "HTML", label, args };
      if (member === "sendFile" || member === "download")
        return { kind: "PATH", label, args: first };
    }
    if (receiver === "document" && (member === "write" || member === "writeln"))
      return { kind: "HTML", label, args };
    if (member === "insertAdjacentHTML") return { kind: "HTML", label, args };
    if (["query", "execute", "raw"].includes(member))
      return { kind: "SQL", label, args: first };
  }

  function scan(body: ts.Node) {
    const tainted = new Map<string, Origin>();

    function taintOf(expr: ts.Node): Origin | undefined {
      let best: Hit | undefined;
      const consider = (hit: Hit) => {
        if (!best || hit.pos < best.pos) best = hit;
      };
      function visit(n: ts.Node) {
        if (ts.isFunctionLike(n)) return;
        if (
          ts.isCallExpression(n) &&
          SANITIZERS.has(calleeName(n.expression) ?? "")
        )
          return;
        const label = sourceLabel(n);
        if (label) {
          consider({ source: label, line: lineOf(n), pos: n.getStart(source) });
          return;
        }
        if (ts.isIdentifier(n)) {
          const origin = tainted.get(n.text);
          const parent = n.parent;
          const isMemberName =
            parent &&
            ts.isPropertyAccessExpression(parent) &&
            parent.name === n;
          if (origin && !isMemberName)
            consider({ ...origin, pos: n.getStart(source) });
          return;
        }
        ts.forEachChild(n, visit);
      }
      visit(expr);
      return best && { source: best.source, line: best.line };
    }

    function bind(name: ts.BindingName, origin: Origin | undefined) {
      if (ts.isIdentifier(name)) {
        if (origin) tainted.set(name.text, origin);
        else tainted.delete(name.text);
        return;
      }
      for (const element of name.elements)
        if (!ts.isOmittedExpression(element)) bind(element.name, origin);
    }

    function walk(n: ts.Node) {
      if (n !== body && ts.isFunctionLike(n)) return;
      const sink = sinkOf(n);
      if (sink) {
        let origin: Origin | undefined;
        for (const arg of sink.args) {
          const found = taintOf(arg);
          if (found) {
            origin = found;
            break;
          }
        }
        if (origin) {
          const line = lineOf(n);
          findings.push({
            category: "security",
            ruleId: `JS-TAINT-${sink.kind}`,
            subject: relative,
            status: "review",
            summary: TAINT_SUMMARIES[sink.kind],
            evidence: `source ${origin.source} (line ${origin.line}) -> sink ${sink.label} (line ${line})`,
            recommendation: TAINT_RECOMMENDATION,
            file: relative,
            line,
          });
        }
      }
      if (
        (ts.isForOfStatement(n) || ts.isForInStatement(n)) &&
        ts.isVariableDeclarationList(n.initializer)
      )
        for (const d of n.initializer.declarations)
          bind(d.name, taintOf(n.expression));
      ts.forEachChild(n, walk);
      if (ts.isVariableDeclaration(n) && n.initializer)
        bind(n.name, taintOf(n.initializer));
      if (
        ts.isBinaryExpression(n) &&
        ts.isIdentifier(n.left) &&
        n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
        n.operatorToken.kind <= ts.SyntaxKind.LastAssignment
      ) {
        const origin = taintOf(n.right);
        if (n.operatorToken.kind === ts.SyntaxKind.EqualsToken)
          bind(n.left, origin);
        else if (origin) bind(n.left, origin);
      }
    }
    walk(body);
  }

  function scopes(n: ts.Node) {
    if (ts.isFunctionLike(n) && "body" in n && n.body) scan(n.body as ts.Node);
    ts.forEachChild(n, scopes);
  }
  scan(source);
  scopes(source);
  return findings;
}
