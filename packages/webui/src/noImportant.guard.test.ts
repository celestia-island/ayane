// Zero-!important iron-law guard (2027-01-01 user ruling).
//
// Walks every authored stylesheet, markup shell, and Vue/TS/TSX/JS source file
// under `packages/webui` (excluding tests, build output, generated assets, and
// vendored trees), strips comments while preserving string literals, regex
// literals, and URLs, and catches any live CSS `!important` declaration or
// CSSOM `style.setProperty(..., "important")`.
// MUT:ayane-zero-important-live / MUT:ayane-zero-important-walker-sanity

import { readdirSync, readFileSync } from "node:fs";
import { dirname, extname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

const here = dirname(fileURLToPath(import.meta.url));
const webuiRoot = resolve(here, "..");
const SCAN_ROOTS = [resolve(webuiRoot, "src")];
const EXTRA_FILES = [resolve(webuiRoot, "index.html")];
const SOURCE_EXTENSIONS = new Set([
  ".css",
  ".scss",
  ".sass",
  ".less",
  ".vue",
  ".html",
  ".htm",
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
]);
const SKIP_DIRS = new Set([
  "node_modules",
  "dist",
  "generated",
  "vendor",
  "__tests__",
  "__fixtures__",
  "coverage",
]);
const TEST_FILE_RE = /\.(?:test|spec|stories)\.|testSupport/i;

function blankPreservingNewlines(segment: string): string {
  return segment.replace(/[^\n]/g, " ");
}

function prevAllowsRegex(src: string, idx: number): boolean {
  let j = idx - 1;
  while (j >= 0 && /[ \t\r\n]/.test(src[j]!)) j -= 1;
  if (j < 0) return true;
  const ch = src[j]!;
  if ("([{,;:=!&|?~^+*%<>\n".includes(ch)) return true;
  if (/[A-Za-z]/.test(ch)) {
    let k = j;
    while (k >= 0 && /[A-Za-z0-9_$]/.test(src[k]!)) k -= 1;
    const word = src.slice(k + 1, j + 1);
    return [
      "return",
      "case",
      "throw",
      "typeof",
      "void",
      "delete",
      "in",
      "of",
      "instanceof",
      "yield",
      "await",
      "else",
      "do",
    ].includes(word);
  }
  return false;
}

function stripCssComments(src: string): string {
  let out = "";
  let i = 0;
  let quote: string | null = null;
  while (i < src.length) {
    const ch = src[i]!;
    const next = src[i + 1];
    if (quote !== null) {
      out += ch;
      if (ch === "\\" && i + 1 < src.length) {
        out += src[i + 1]!;
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      out += ch;
      i += 1;
      continue;
    }
    if (
      (i === 0 || !/[A-Za-z0-9_-]/.test(src[i - 1]!)) &&
      src.slice(i, i + 4).toLowerCase() === "url("
    ) {
      const m = /^url\([^)\s]+\)/i.exec(src.slice(i));
      if (m) {
        out += "url(" + " ".repeat(Math.max(0, m[0].length - 5)) + ")";
        i += m[0].length;
        continue;
      }
    }
    if (ch === "/" && next === "*") {
      const end = src.indexOf("*/", i + 2);
      if (end < 0) break;
      out += blankPreservingNewlines(src.slice(i, end + 2));
      i = end + 2;
      continue;
    }
    if (ch === "/" && next === "/") {
      const prev = i > 0 ? src[i - 1] : "\n";
      if (prev !== ":") {
        const nl = src.indexOf("\n", i + 2);
        if (nl < 0) break;
        out += " ".repeat(nl - i);
        i = nl;
        continue;
      }
    }
    out += ch;
    i += 1;
  }
  return out;
}

function stripCodeComments(src: string): string {
  const withoutStyles = src.replace(
    /(<style\b[^>]*>)([\s\S]*?)(<\/style\s*>)/gi,
    (_m, open: string, body: string, close: string) =>
      open + stripCssComments(body) + close,
  );
  const withoutHtmlComments = withoutStyles.replace(/<!--[\s\S]*?-->/g, (m) =>
    blankPreservingNewlines(m),
  );
  let out = "";
  let i = 0;
  let quote: string | null = null;
  let inRegex = false;
  let inRegexClass = false;
  while (i < withoutHtmlComments.length) {
    const ch = withoutHtmlComments[i]!;
    const next = withoutHtmlComments[i + 1];
    if (quote !== null) {
      out += ch;
      if (ch === "\\" && i + 1 < withoutHtmlComments.length) {
        out += withoutHtmlComments[i + 1]!;
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i += 1;
      continue;
    }
    if (inRegex) {
      if (ch === "\\" && i + 1 < withoutHtmlComments.length) {
        out += "  ";
        i += 2;
        continue;
      }
      if (ch === "[") {
        inRegexClass = true;
        out += ch;
      } else if (ch === "]") {
        inRegexClass = false;
        out += ch;
      } else if ((ch === "/" && !inRegexClass) || ch === "\n") {
        inRegex = false;
        inRegexClass = false;
        out += ch;
      } else {
        out += " ";
      }
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      const end = withoutHtmlComments.indexOf("*/", i + 2);
      if (end < 0) break;
      out += blankPreservingNewlines(withoutHtmlComments.slice(i, end + 2));
      i = end + 2;
      continue;
    }
    if (ch === "/" && next === "/") {
      const nl = withoutHtmlComments.indexOf("\n", i + 2);
      if (nl < 0) break;
      out += " ".repeat(nl - i);
      i = nl;
      continue;
    }
    if (ch === "/" && prevAllowsRegex(withoutHtmlComments, i)) {
      inRegex = true;
      inRegexClass = false;
      out += ch;
      i += 1;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function walkAuthoredFiles(dir: string, out: string[]): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) walkAuthoredFiles(join(dir, entry.name), out);
      continue;
    }
    if (!entry.isFile()) continue;
    if (TEST_FILE_RE.test(entry.name)) continue;
    if (!SOURCE_EXTENSIONS.has(extname(entry.name).toLowerCase())) continue;
    out.push(join(dir, entry.name));
  }
}

interface Violation {
  file: string;
  line: number;
  rule: "css-important" | "cssom-set-property-important";
  snippet: string;
}

const CSS_IMPORTANT_RE = /![ \t]*important(?:\b|(?=[;})\s'"`]))/gi;
const CSSOM_IMPORTANT_RE =
  /\.\s*setProperty\s*\([^;]*?,\s*(?:priority\s*=\s*)?["'`]important["'`]\s*,?\s*\)/gi;

function scanSource(relPath: string, content: string): Violation[] {
  const ext = extname(relPath).toLowerCase();
  const stripped =
    ext === ".css" || ext === ".scss" || ext === ".sass" || ext === ".less"
      ? stripCssComments(content)
      : stripCodeComments(content);
  const rawLines = content.split("\n");
  const hits: Violation[] = [];
  const seen = new Set<string>();

  for (const match of stripped.matchAll(CSS_IMPORTANT_RE)) {
    const line = stripped.slice(0, match.index ?? 0).split("\n").length;
    const key = `${line}:css-important`;
    if (seen.has(key)) continue;
    seen.add(key);
    hits.push({
      file: relPath,
      line,
      rule: "css-important",
      snippet: (rawLines[line - 1] ?? "").trim().slice(0, 120),
    });
  }

  for (const match of stripped.matchAll(CSSOM_IMPORTANT_RE)) {
    const line = stripped.slice(0, match.index ?? 0).split("\n").length;
    const key = `${line}:cssom-set-property-important`;
    if (seen.has(key)) continue;
    seen.add(key);
    hits.push({
      file: relPath,
      line,
      rule: "cssom-set-property-important",
      snippet: (rawLines[line - 1] ?? "").trim().slice(0, 120),
    });
  }

  return hits;
}

describe("zero-!important iron rule (2027-01-01)", () => {
  // MUT:ayane-zero-important-walker-sanity
  it("discovers the real authored stylesheet, TSX, and HTML shell trees", () => {
    const files: string[] = [];
    for (const root of SCAN_ROOTS) walkAuthoredFiles(root, files);
    for (const extra of EXTRA_FILES) files.push(extra);
    const rels = files.map((f) => relative(webuiRoot, f).replace(/\\/g, "/"));
    expect(rels.filter((f) => f.endsWith(".css") || f.endsWith(".scss")).length).toBeGreaterThanOrEqual(3);
    expect(rels.filter((f) => f.endsWith(".tsx")).length).toBeGreaterThanOrEqual(10);
    expect(rels).toContain("index.html");
    expect(rels).toContain("src/app.css");
  });

  // Catches any live !important or setProperty(..., "important") declaration introduced in packages/webui.
  // MUT:ayane-zero-important-live
  it("has zero live !important or setProperty(..., 'important') across packages/webui", () => {
    const files: string[] = [];
    for (const root of SCAN_ROOTS) walkAuthoredFiles(root, files);
    for (const extra of EXTRA_FILES) files.push(extra);

    const violations: Violation[] = [];
    for (const abs of files) {
      const rel = relative(webuiRoot, abs).replace(/\\/g, "/");
      const content = readFileSync(abs, "utf8");
      violations.push(...scanSource(rel, content));
    }

    expect(
      violations,
      `Found ${violations.length} !important violation(s):\n${violations
        .map((v) => `  ${v.file}:${v.line} (${v.rule}): ${v.snippet}`)
        .join("\n")}`,
    ).toEqual([]);
  });

  it("pins the structural Gmail-blend sidebar selector and catches detector controls", () => {
    const appCss = readFileSync(resolve(webuiRoot, "src/app.css"), "utf8");
    expect(appCss).toContain("html:root body #app .s-admin-shell-body aside");

    expect(scanSource("probe.css", ".x { border-right: 0 ! /* split */ IMPORTANT; }\n")).toHaveLength(1);
    expect(scanSource("probe.scss", '.x { margin: 0 #{"!important"}; }\n')).toHaveLength(1);
    expect(scanSource("probe.ts", "el.style.setProperty('display', 'none', 'important');\n")).toHaveLength(1);
    expect(
      scanSource(
        "clean.scss",
        "/* never use !important */\n// no !important\n.a { background: url(https://example.com/!important/x.png); }\n",
      ),
    ).toEqual([]);
    expect(scanSource("clean.ts", "// el.style.setProperty('a', 'b', 'important')\nconst r = /!important/;\n")).toEqual([]);
  });
});
