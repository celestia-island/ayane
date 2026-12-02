/**
 * The three call sites that carry an address into the sign-in flow —
 * source pins in the house shape (TrafficGlobe.contract). None of the
 * three can be observed from a unit test: importing `main.ts` mounts the
 * app, and the two unlock re-entries sit inside a shell and a page that
 * need a session to render. Each assertion reads the source as its
 * compilers do — a script through the TypeScript parser with every comment
 * and literal blanked; a `.vue` component through Vue's SFC parser, its
 * root script blocks read that way and its template reduced to the
 * directive expressions and interpolations Vue evaluates — and requires
 * the REAL call expression exactly once. Text a comment, a string, a
 * static attribute or an element could satisfy is not a pin, and a second
 * site is the other regression this class produces.
 */
import ts from "typescript";
import { parse } from "vue/compiler-sfc";
import { describe, expect, it } from "vitest";

import mainSource from "../main.ts?raw";
import shellSource from "../layouts/ShellLayout.tsx?raw";
import accountSource from "../views/AccountView.vue?raw";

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

/** A `.ts` / `.tsx` script with every comment and literal blanked. */
function scriptCode(text: string, fileName: string): string {
  const kind = fileName.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, false, kind);
  return blank(text, nonCodeRanges(sf));
}

/**
 * `@vue/compiler-core`'s `NodeTypes` for the two node kinds the template
 * walk reads. The enum is not re-exported by `vue/compiler-sfc`, and this
 * package has no `@vue/compiler-dom`; the numbers have been stable since
 * 3.0, and the synthetic component below reds if they shift (nothing would
 * be walked, and its live attribute would stop counting).
 * MUT:node-types-shifted
 */
const NODE = { INTERPOLATION: 5, DIRECTIVE: 7 } as const;

/**
 * The shape of a template AST node the walk reads. Every node carries
 * `loc.source` — the exact text it was parsed from — which is what the
 * walk hands the script stripper, so the count reads the file text
 * verbatim. (`exp.content` would behave the same for the directives in
 * this repo: on this Vue the parser yields a simple expression node for
 * every directive, `v-for` included; a compound node appears only in
 * transforms.)
 */
interface AstNode {
  type: number;
  loc: { source: string };
  children?: unknown[];
  props?: Array<{ type: number; exp?: { loc: { source: string } } }>;
  content?: { loc: { source: string } } | string;
}

/** A child that is a node (a compound expression's children also hold
 *  raw operator text, which the walk has no business with). */
function isNode(value: unknown): value is AstNode {
  return typeof value === "object" && value !== null && "type" in value && "loc" in value;
}

/**
 * A template's CODE, as Vue's template compiler sees it: every directive
 * expression (`@click="…"`, `:message="…"`, `v-if="…"`, `v-for="…"`) and
 * every `{{ }}` interpolation, each run through the script stripper — so a
 * comment or a string inside a handler value is not a call. A static
 * attribute (`title="…"`), element text and HTML comments are not
 * evaluated by Vue and are not read.
 */
function templateCode(root: AstNode): string {
  const parts: string[] = [];
  const walk = (node: AstNode): void => {
    if (node.type === NODE.INTERPOLATION && typeof node.content === "object" && node.content) {
      parts.push(scriptCode(node.content.loc.source, "exp.ts"));
    }
    for (const prop of node.props ?? []) {
      if (prop.type === NODE.DIRECTIVE && prop.exp) parts.push(scriptCode(prop.exp.loc.source, "exp.ts"));
    }
    for (const child of node.children ?? []) if (isNode(child)) walk(child);
  };
  walk(root);
  return parts.join("\n");
}

/**
 * A `.vue` component's code, as Vue's SFC parser sees it: the ROOT
 * `<script>` blocks (a `<script>` nested in a `<pre>` is an element of the
 * template, not a block) read through the script stripper, and the
 * template through `templateCode`. Anything else at the root — a comment,
 * a `<style>` block — is not read.
 */
function vueCode(text: string): string {
  const { descriptor } = parse(text);
  const parts: string[] = [];
  for (const block of [descriptor.script, descriptor.scriptSetup]) {
    if (block) parts.push(scriptCode(block.content, "block.ts"));
  }
  if (descriptor.template?.ast) parts.push(templateCode(descriptor.template.ast));
  return parts.join("\n");
}

/** `source` with everything that is not code removed. */
function codeOnly(source: string, fileName: string): string {
  return fileName.endsWith(".vue") ? vueCode(source) : scriptCode(source, fileName);
}

/** How many times `call` occurs in the code of `source`. */
function callSites(source: string, fileName: string, call: RegExp): number {
  return codeOnly(source, fileName).match(call)?.length ?? 0;
}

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
    expect(callSites(accountSource, "AccountView.vue", /\bunlockRedirect\(\s*route\.fullPath\s*\)/g)).toBe(1);
  });
});

describe("the stripper: only code survives", () => {
  const CALL = /\bunlockRedirect\(\s*route\.fullPath\s*\)/g;
  const count = (script: string) => scriptCode(script, "x.ts").match(CALL)?.length ?? 0;
  const countVue = (component: string) => vueCode(component).match(CALL)?.length ?? 0;

  /** The real unlock button's line in `AccountView.vue`. */
  const BUTTON =
    '      <HkButton size="sm" variant="secondary" @click="router.push(unlockRedirect(route.fullPath))">';
  /** The real `AccountView.vue` with `decoy` dropped into its template
   *  right above the unlock button, the real call kept or swapped for a
   *  bare `noop()`. */
  function accountWith(decoy: string, keepCall: boolean): string {
    expect(accountSource.split(BUTTON).length - 1, "the real button line is unique").toBe(1);
    const button = keepCall ? BUTTON : BUTTON.replace(/@click="[^"]*"/, '@click="noop()"');
    return accountSource.replace(BUTTON, `${decoy}\n${button}`);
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

  it("reads a synthetic .vue component as its script's code and its template's code only", () => {
    const sfc = [
      '<script setup lang="ts">',
      "const router = useRouter(); // unlockRedirect(route.fullPath)",
      "</script>",
      "<!-- unlockRedirect(route.fullPath) -->",
      '<!-- <HkButton @click="unlockRedirect(route.fullPath)" /> -->',
      "<template>",
      "  <!-- unlockRedirect(route.fullPath) -->",
      '  <!-- <HkButton @click="unlockRedirect(route.fullPath)" /> -->',
      "  <span>unlockRedirect(route.fullPath)</span>",
      "  {{ unlockRedirect(route.fullPath) }}",
      '  <HkButton @click="router.push(unlockRedirect(route.fullPath))" />',
      '  <li v-for="item in unlockRedirect(route.fullPath)" :key="item" />',
      '  <template v-if="x">unlockRedirect(route.fullPath)</template>',
      "</template>",
      '<style>.a::after { content: "unlockRedirect(route.fullPath)" }</style>',
    ].join("\n");
    // The script's trailing comment, the root-level comment, both HTML
    // comments (a commented-out attribute included), the element text, the
    // nested template's text and the CSS are all gone; the mustache, the
    // live attribute value and the `v-for` expression (a compound node, read
    // by its source) are the three calls — each of the two node kinds has a
    // LIVE call here, so a shifted number stops counting and reds this.
    // MUT:line-shape-stripper MUT:whole-template MUT:node-types-shifted
    expect(countVue(sfc)).toBe(3);
  });

  it("does not count a mustache string on the real account page, alone or beside the real call", () => {
    // MUT:pattern-confined-template MUT:raw-expressions
    const decoy = '      {{ "unlockRedirect(route.fullPath)" }}';
    expect(countVue(accountWith(decoy, false))).toBe(0);
    expect(countVue(accountWith(decoy, true))).toBe(1);
  });

  it("does not count a comment inside a handler value on the real account page", () => {
    // MUT:pattern-confined-template MUT:raw-expressions
    const decoy = '      <HkButton @click="foo() // unlockRedirect(route.fullPath)" />';
    expect(countVue(accountWith(decoy, false))).toBe(0);
    expect(countVue(accountWith(decoy, true))).toBe(1);
  });

  it("does not count a static attribute on the real account page", () => {
    // MUT:pattern-confined-template MUT:static-attributes-are-code
    const decoy = '      <span title="unlockRedirect(route.fullPath)" />';
    expect(countVue(accountWith(decoy, false))).toBe(0);
    expect(countVue(accountWith(decoy, true))).toBe(1);
  });

  it("does not count a static attribute holding a <script> on the real account page", () => {
    // MUT:pattern-confined-template MUT:static-attributes-are-code
    const decoy = '      <span data-x="<script>unlockRedirect(route.fullPath)</script>" />';
    expect(countVue(accountWith(decoy, false))).toBe(0);
    expect(countVue(accountWith(decoy, true))).toBe(1);
  });

  it("treats a column-0 <script> inside a template <pre> as an element, not a block", () => {
    // Both tags at column 0 on their own lines: the shape a line-anchored
    // block pattern reads as a root script and this parser reads as an
    // element of the template.
    // MUT:block-regex-vue
    const decoy = "<pre>\n<script>\nunlockRedirect(route.fullPath)\n</script>\n</pre>";
    expect(countVue(accountWith(decoy, false))).toBe(0);
    expect(countVue(accountWith(decoy, true))).toBe(1);
  });
});
