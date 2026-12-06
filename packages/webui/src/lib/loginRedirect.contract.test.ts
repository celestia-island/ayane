/**
 * The three call sites that carry an address into the sign-in flow —
 * source pins in the house shape (TrafficGlobe.contract). None of the
 * three can be observed from a unit test: importing `main.ts` mounts the
 * app, and the two unlock re-entries sit inside a shell and a page that
 * need a session to render. Each assertion reads the source as its
 * compiler does — a `.tsx` component IS a TypeScript source file, so a
 * comment, a string or a literal that merely SPELLS the call is not a
 * call — and requires the REAL call expression exactly once. A second
 * site is the other regression this class produces.
 *
 * CONVERSION (the account page's `.vue` → `.tsx` slice): both script
 * views were already read this way; the account page was the last `.vue`
 * here, so the file keeps ONE code reader for both. The Vue SFC parser
 * is gone with it. Its guarantees are carried over, not dropped:
 *
 *   - the <.vue> TEMPLATE arm read the directive and interpolation
 *     EXPRESSIONS only, so a call spelled in element text, a static
 *     attribute or an HTML comment never counted. In JSX every element
 *     attribute value is a braced EXPRESSION and direct element text is
 *     JSX_TEXT — `nonCodeRanges` blanks JSXText (and each expression's
 *     string literals), which is the same rule stated in the one grammar
 *     the file now has;
 *   - the SFC arm read only the ROOT <script> blocks, so a column-0
 *     `<script>` inside a `<pre>` was an element, not a block. There are
 *     no blocks to confuse anymore: such a tag is JSX_TEXT inside a
 *     `<pre>` element, i.e. exactly as inert as an element's text.
 *
 * The decoy pins that used to run through the SFC parser now run through
 * the `.tsx` one, against the REAL account page: each decoy is injected
 * into the real source in a shape that the retired reader would have
 * counted, and the count must not move.
 */
import ts from "typescript";
import { describe, expect, it } from "vitest";

import mainSource from "../main.ts?raw";
import shellSource from "../layouts/ShellLayout.tsx?raw";
import accountSource from "../views/AccountView.tsx?raw";

/**
 * The ranges of a parsed script that are not code: comments and literal
 * text. The TypeScript PARSER is walked down to every token — not a line
 * scanner — so a regex literal's `/` is a regex, a `//` inside a string is
 * a string, and a trailing `//` after a real call is a comment. String,
 * template and regex literals and JSX text are blanked too: a call spelled
 * inside one is not a call, while a `${}` expression inside a template
 * literal stays (it is code).
 */
function nonCodeRanges(sf: ts.SourceFile): Array<[number, number]> {
  const text = sf.text;
  const ranges: Array<[number, number]> = [];
  const comments = (list: ts.CommentRange[] | undefined) => {
    if (list) for (const c of list) ranges.push([c.pos, c.end]);
  };
  const literal = (node: ts.Node): boolean =>
    ts.isStringLiteral(node) ||
    ts.isNoSubstitutionTemplateLiteral(node) ||
    ts.isTemplateHead(node) ||
    ts.isTemplateMiddle(node) ||
    ts.isTemplateTail(node) ||
    ts.isRegularExpressionLiteral(node) ||
    ts.isJsxText(node);
  const visit = (node: ts.Node): void => {
    comments(ts.getLeadingCommentRanges(text, node.getFullStart()));
    comments(ts.getTrailingCommentRanges(text, node.getEnd()));
    if (literal(node)) ranges.push([node.getStart(sf), node.getEnd()]);
    for (const child of node.getChildren(sf)) visit(child);
  };
  visit(sf);
  ranges.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged: Array<[number, number]> = [];
  for (const range of ranges) {
    const last = merged[merged.length - 1];
    if (last && range[0] <= last[1]) last[1] = Math.max(last[1], range[1]);
    else merged.push([range[0], range[1]]);
  }
  return merged;
}

function blank(text: string, ranges: Array<[number, number]>): string {
  let out = "";
  let copied = 0;
  for (const [start, end] of ranges) {
    out += text.slice(copied, start) + " ".repeat(end - start);
    copied = end;
  }
  return out + text.slice(copied);
}

/**
 * A `.ts` / `.tsx` source with every comment and literal blanked. The one
 * reader for the whole file: `main.ts`, `ShellLayout.tsx` and
 * `AccountView.tsx` are all TypeScript now (the account page was the last
 * `.vue` component among the three).
 */
function scriptCode(text: string, fileName: string): string {
  const kind = fileName.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, false, kind);
  return blank(text, nonCodeRanges(sf));
}

/** How many times `call` occurs in the code of `source`. */
function callSites(source: string, fileName: string, call: RegExp): number {
  return scriptCode(source, fileName).match(call)?.length ?? 0;
}

/**
 * A SYNTHETIC `.tsx` component carrying the same shapes the retired SFC
 * walk had to separate, so the reader's own contract stays pinned where
 * no real view exercises it: a call in element TEXT, in a static-looking
 * attribute (it is a string literal in JSX), inside a `<pre>` whose text
 * spells a `<script>` block, inside an HTML comment and a JS- block
 * comment — and the LIVE calls: a braced attribute value, an
 * interpolation, a `.map` body and a conditional arm.
 */
const SYNTHETIC_TSX = [
  "/** probe: unlockRedirect(route.fullPath) in a doc comment */",
  "export default function Probe() {",
  "  // unlockRedirect(route.fullPath) in a line comment",
  "  const label = 'unlockRedirect(route.fullPath)';",
  "  return (",
  "    <div>",
  "      <span>unlockRedirect(route.fullPath)</span>",
  '      <span title="unlockRedirect(route.fullPath)" />',
  "      <pre>",
  "        <script>",
  "          unlockRedirect(route.fullPath)",
  "        </script>",
  "      </pre>",
  "      {/* <HkButton onClick={() => unlockRedirect(route.fullPath)} /> */}",
  "      {label}",
  "      {[1].map((item) => item ? unlockRedirect(route.fullPath) : null)}",
  "      {true ? <b>{unlockRedirect(route.fullPath)}</b> : null}",
  "      <HkButton onClick={() => router.push(unlockRedirect(route.fullPath))} />",
  "    </div>",
  "  );",
  "}",
].join("\n");

describe("the sign-in flow's three call sites, in code (not comments)", () => {
  it("the auth guard answers an anonymous visitor with loginRedirect(to.fullPath)", () => {
    // A bare `/login` here is the owner's report: the asked-for address
    // always travels through this one call, and through nothing else.
    // MUT:call-site-main
    expect(callSites(mainSource, "main.ts", /\bloginRedirect\(\s*to\.fullPath\s*\)/g)).toBe(1);
  });

  it("the shell's locked-session re-entry hands route.fullPath to the unlock card", () => {
    // The page it leaves always travels; a bare `/login?unlock=1` would
    // land the unlock on the inbox.
    // MUT:call-site-shell
    expect(callSites(shellSource, "ShellLayout.tsx", /\bunlockRedirect\(\s*route\.fullPath\s*\)/g)).toBe(1);
  });

  it("the account page's unlock button hands route.fullPath to the unlock card", () => {
    // The button itself carries the address — a helper holding the call
    // while the button reverts is the shape this count refuses.
    // MUT:call-site-account
    expect(callSites(accountSource, "AccountView.tsx", /\bunlockRedirect\(\s*route\.fullPath\s*\)/g)).toBe(1);
  });
});

describe("the stripper: only code survives", () => {
  const CALL = /\bunlockRedirect\(\s*route\.fullPath\s*\)/g;
  const count = (script: string) => scriptCode(script, "x.ts").match(CALL)?.length ?? 0;
  const countTsx = (component: string) => scriptCode(component, "x.tsx").match(CALL)?.length ?? 0;

  /** The real unlock button's line in `AccountView.tsx`. */
  const BUTTON =
    '              onClick={() => router.push(unlockRedirect(route.fullPath))}';
  /** The real `AccountView.tsx` with `decoy` dropped into its render
   *  right above the unlock button, the real call kept or swapped for a
   *  bare `noop()`. */
  function accountWith(decoy: string, keepCall: boolean): string {
    const lines = accountSource.split("\n");
    const at = lines.findIndex((line) => line.includes(BUTTON.trim()));
    expect(at, "the real button line is unique").toBeGreaterThan(0);
    expect(
      lines.filter((line) => line.includes(BUTTON.trim())).length,
      "the real button line is unique",
    ).toBe(1);
    const button = keepCall ? BUTTON : BUTTON.replace(/onClick=\{[^}]*\}/, "onClick={() => noop()}");
    const next = [...lines];
    next.splice(at, 0, ...decoy.split("\n"));
    if (!keepCall) next.splice(at + decoy.split("\n").length, 1, button);
    return next.join("\n");
  }

  it("drops a trailing // decoy on a code line (the S1 shape)", () => {
    // A line-shape stripper kept this line: its trimmed text starts with
    // `const`, not `//`. A trailing comment is never code.
    // MUT:line-shape-stripper
    expect(count("const router = useRouter(); // unlockRedirect(route.fullPath)")).toBe(0);
  });

  it("counts a real call followed by a trailing comment exactly once", () => {
    // The comment goes; the call before it stays.
    // MUT:drop-commented-lines
    expect(count("router.push(unlockRedirect(route.fullPath)); // back to the page")).toBe(1);
  });

  it("does not count a call spelled inside a string or a template literal", () => {
    // …while a `${}` expression inside a template literal is code.
    // MUT:literal-aware-stripper
    expect(count('const s = "unlockRedirect(route.fullPath)";')).toBe(0);
    expect(count("const s = `unlockRedirect(route.fullPath)`;")).toBe(0);
    expect(count("const s = `${unlockRedirect(route.fullPath)}`;")).toBe(1);
  });

  it("blanks a string literal and a trailing comment on the SAME statement, in any visit order", () => {
    // The ranges are merged assuming start order. Visited out of order,
    // the trailing comment's range would swallow the literal's without
    // moving its start, and the literal would count.
    // MUT:unsorted-ranges
    const both = 'const s = "unlockRedirect(route.fullPath)"; // unlockRedirect(route.fullPath)';
    expect(count(both)).toBe(0);
    expect(count(`${both}\nrouter.push(unlockRedirect(route.fullPath));`)).toBe(1);
  });

  it("does not count a call spelled inside a regex literal", () => {
    // MUT:literal-aware-stripper MUT:regex-literal-unblanked
    expect(count("const re = /unlockRedirect(route.fullPath)/;")).toBe(0);
  });

  it("drops a /* */ comment in the middle of a line", () => {
    // MUT:naive-slash-slash
    expect(count("foo(/* unlockRedirect(route.fullPath) */ 1);")).toBe(0);
  });

  it("reads a :// inside a string as a string, not a comment", () => {
    // A stripper that treats the first `//` as a comment start swallows
    // the rest of this line, call included.
    // MUT:naive-slash-slash MUT:drop-commented-lines
    expect(count('const u = "https://evil.example/"; router.push(unlockRedirect(route.fullPath));')).toBe(1);
  });

  it("reads a regex literal's slashes as a regex, not a comment", () => {
    // The scanner-only form cannot tell this `/` from a comment's.
    // MUT:naive-slash-slash MUT:drop-commented-lines
    expect(count("const re = /\\//; router.push(unlockRedirect(route.fullPath));")).toBe(1);
  });

  it("reads a .tsx component as its code only — never its text, literals or comments", () => {
    // The render-function counterpart of the old synthetic <template>
    // probe: the doc comment, the line comment, the string constant, the
    // element text, the static-looking attribute, the column-0 `<script>`
    // inside a `<pre>` and the JSX brace comment are all gone; the live
    // calls are the `.map` body, the conditional arm and the braced
    // attribute — three (measured; the `{label}` interpolation carries a
    // string, not a call).
    // MUT:line-shape-stripper MUT:whole-template MUT:jsx-text-is-code
    expect(countTsx(SYNTHETIC_TSX)).toBe(3);
  });

  it("does not count a literal in an element's text on the real account page, alone or beside the real call", () => {
    // MUT:pattern-confined-template MUT:raw-expressions
    const decoy = '              <span>unlockRedirect(route.fullPath)</span>';
    expect(countTsx(accountWith(decoy, false))).toBe(0);
    expect(countTsx(accountWith(decoy, true))).toBe(1);
  });

  it("does not count a comment inside a handler value on the real account page", () => {
    // MUT:pattern-confined-template MUT:raw-expressions
    const decoy =
      '              {/* <HkButton onClick={() => unlockRedirect(route.fullPath)} /> */}';
    expect(countTsx(accountWith(decoy, false))).toBe(0);
    expect(countTsx(accountWith(decoy, true))).toBe(1);
  });

  it("does not count a static attribute on the real account page", () => {
    // In JSX a quoted attribute value IS a string literal — the retired
    // template reader ignored static attributes for the same reason.
    // MUT:pattern-confined-template MUT:static-attributes-are-code
    const decoy = '              <span title="unlockRedirect(route.fullPath)" />';
    expect(countTsx(accountWith(decoy, false))).toBe(0);
    expect(countTsx(accountWith(decoy, true))).toBe(1);
  });

  it("does not count a static attribute holding a <script> on the real account page", () => {
    // MUT:pattern-confined-template MUT:static-attributes-are-code
    const decoy =
      '              <span data-x="<script>unlockRedirect(route.fullPath)</script>" />';
    expect(countTsx(accountWith(decoy, false))).toBe(0);
    expect(countTsx(accountWith(decoy, true))).toBe(1);
  });

  it("treats a column-0 <script> inside a <pre> as element text, not code", () => {
    // The old SFC arm read only ROOT <script> blocks, so a column-0
    // `<script>` inside a `<pre>` was an element of the template. In JSX
    // the same shape is JSX_TEXT inside a `<pre>` element — inert by the
    // same rule.
    // MUT:block-regex-vue
    const decoy =
      "              <pre>\n<script>\nunlockRedirect(route.fullPath)\n</script>\n</pre>";
    expect(countTsx(accountWith(decoy, false))).toBe(0);
    expect(countTsx(accountWith(decoy, true))).toBe(1);
  });
});
