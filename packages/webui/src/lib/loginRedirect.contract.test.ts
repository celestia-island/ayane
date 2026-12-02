/**
 * The three call sites that carry an address into the sign-in flow —
 * source pins in the house shape (TrafficGlobe.contract). None of the
 * three can be observed from a unit test: importing `main.ts` mounts the
 * app, and the two unlock re-entries sit inside a shell and a page that
 * need a session to render. Each assertion reads the source with every
 * comment and literal removed and requires the REAL call expression
 * exactly once — text a comment or a string could satisfy is not a pin,
 * and a second site is the other regression this class produces.
 */
import ts from "typescript";
import { describe, expect, it } from "vitest";

import mainSource from "../main.ts?raw";
import shellSource from "../layouts/ShellLayout.tsx?raw";
import accountSource from "../views/AccountView.vue?raw";

/**
 * The ranges of a parsed script that are not code: comments and literal
 * text. The TypeScript PARSER is walked down to every token — not a line
 * scanner — so a regex literal's `/` is a regex, a `//` inside a string is
 * a string, and a trailing `//` after a real call is a comment. String and
 * template literals and JSX text are blanked too: a call spelled inside
 * one is not a call, while a `${}` expression inside a template literal
 * stays (it is code).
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
 * The code of a template: its attribute values and its `{{ }}`
 * expressions — the only text Vue evaluates. Element text is not code.
 * HTML comments go first, so a commented-out `@click="…"` cannot leak
 * through the attribute pattern.
 */
function templateCode(template: string): string {
  const parts: string[] = [];
  const patterns = /="([^"]*)"|='([^']*)'|\{\{([\s\S]*?)\}\}/g;
  for (const m of template.replace(/<!--[\s\S]*?-->/g, "").matchAll(patterns)) {
    parts.push(m[1] ?? m[2] ?? m[3] ?? "");
  }
  return parts.join("\n");
}

/**
 * A `.vue` component's code: each root `<script>` block through the
 * parser, and the root `<template>` as `templateCode` reads it. Only those
 * blocks are read: a root-level comment, a `<style>` block or anything
 * else outside them is not code by construction. Both blocks are anchored
 * to the column where SFC blocks start, so a nested indented
 * `<template v-if>` neither opens nor closes the root one.
 */
function vueCode(text: string): string {
  const parts: string[] = [];
  for (const match of text.matchAll(/^<script\b[^>]*>([\s\S]*?)^<\/script>/gm)) {
    parts.push(scriptCode(match[1]!, "block.ts"));
  }
  const template = text.match(/^<template\b[^>]*>([\s\S]*)^<\/template>/m)?.[1];
  if (template !== undefined) parts.push(templateCode(template));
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

  it("reads a .vue component's script through the parser and its template's code only", () => {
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
      '  <HkButton @click="router.push(unlockRedirect(route.fullPath))" />',
      '  <template v-if="x">unlockRedirect(route.fullPath)</template>',
      "</template>",
      '<style>.a::after { content: "unlockRedirect(route.fullPath)" }</style>',
    ].join("\n");
    // The script's trailing comment, the root-level comment, both HTML
    // comments (a commented-out attribute included), the element text, the
    // nested template's text and the CSS are all gone; the live attribute
    // value is the one call.
    // MUT:line-shape-stripper MUT:naive-slash-slash MUT:whole-template
    expect(vueCode(sfc).match(CALL)?.length ?? 0).toBe(1);
  });
});
