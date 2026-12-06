/**
 * The composer's stylesheet contract.
 *
 * The `.vue` SFC carried fourteen rules in a `<style scoped>` block, and
 * two of them were the load-bearing ones: `.compose` makes the sheet own
 * the viewport, and the `:deep(.hk-section-card)` / `:deep(.hk-card)` /
 * `:deep(.hk-card-body)` chain hands the leftover height down to the
 * editor (`min-height: 0` on EVERY column-flex link — see the sheet's own
 * comment: without the closed chain the card scrolls the caret out of
 * sight with no bar). A render-function component has no style block: the
 * rules ride ComposeView.scss through a plain GLOBAL import.
 *
 * This leg pins:
 *
 * - the LOAD: ComposeView.tsx imports the sheet (MUT:compose-css-import-
 *   dropped);
 * - the DISPOSITION: every class the render writes is declared here or
 *   owned elsewhere (MUT:compose-css-selector-lost);
 * - the DEEP CHAIN: the descendant selectors that replaced `:deep()` are
 *   still there, and still closed (the `min-height: 0` links are the only
 *   thing standing between a long preview and an unscrollable card);
 * - no scoped-only syntax survives.
 */
import { readFileSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { blankComments } from "../lib/commentBlank";
import viewSource from "./ComposeView.tsx?raw";

/** Comments blanked (length-preserving): a class spelled only in a
 *  comment is not a live class. */
const viewSourceBlanked = blankComments("ComposeView.tsx", viewSource);

/** The sheet's SOURCE, read off disk (the AccountView precedent). */
const SHEET = readFileSync(path.join(process.cwd(), "src/views/ComposeView.scss"), "utf8");

/** Every class the render writes — from `class="…"` string literals AND
 *  from the static JSX token forms a render function may carry
 *  (`class={"a b"}`, `class={["a", cond ? "b" : ""]}`). Read off the
 *  comment-blanked source, so a prose mention is never a producer. */
function liveClasses(): string[] {
  const found = new Set<string>();
  for (const match of viewSourceBlanked.matchAll(/class="([^"]+)"/g)) {
    for (const token of match[1].split(/\s+/)) if (token) found.add(token);
  }
  for (const match of viewSourceBlanked.matchAll(/class=\{([\s\S]*?)\}/g)) {
    for (const lit of match[1].matchAll(/"([^"]+)"|'([^']+)'/g)) {
      for (const token of (lit[1] ?? lit[2] ?? "").split(/\s+/)) if (token) found.add(token);
    }
  }
  return [...found].sort();
}

/** The classes the sheet DECLARES — read off each rule's own selector head
 *  (`selector {`), never off every dotted token in the file: the header
 *  comment names owners and markers freely, and a prose name is not a
 *  declaration. Every dotted class in the head is collected, so a compound
 *  qualifier (`.read-body.html h2`) contributes both of its members. */
function declaredClasses(): string[] {
  const found = new Set<string>();
  const rules = SHEET.replace(/\/\*[\s\S]*?\*\//g, "");
  for (const match of rules.matchAll(/(?:^|[},])\s*([^{}]+?)\{/g)) {
    for (const compound of match[1].split(",")) {
      for (const part of compound.matchAll(/\.([a-z][a-z0-9-]*)/g)) found.add(part[1]);
    }
  }
  return [...found].sort();
}

/** The classes this page writes that another layer owns BY DESIGN. */
const OWNED_ELSEWHERE: Record<string, string> = {
  muted: "app.css — the house secondary-text tone",
};

describe("the composer loads its stylesheet", () => {
  it("ComposeView.tsx imports ComposeView.scss (the <style scoped> counterpart)", () => {
    // MUT:compose-css-import-dropped — deleting the import reddens this.
    expect(viewSource).toContain('import "./ComposeView.scss";');
  });
});

describe("every live class resolves against a declared rule", () => {
  it("no class the render writes goes undeclared and unowned", () => {
    // MUT:compose-css-selector-lost — dropping a rule (or renaming a
    // class on one side only) reddens this.
    const live = liveClasses();
    expect(live.length).toBeGreaterThan(0);
    const declared = new Set(declaredClasses());
    const orphaned = live.filter((name) => !declared.has(name) && !(name in OWNED_ELSEWHERE));
    expect(orphaned, `undeclared + unowned classes: ${orphaned.join(", ")}`).toEqual([]);
  });

  it("every class the render writes is a rule's OWN head, not a trailing compound", () => {
    // The orphan check above is satisfied by ANY selector mentioning the
    // class — including a compound tail (`.compose-attach:hover .face`).
    // A rule the producer actually relies on must stand at its own head.
    // MUT:compose-css-selector-lost — renaming a rule's head while a
    // compound elsewhere still names the class reddens HERE.
    for (const name of liveClasses()) {
      if (name in OWNED_ELSEWHERE) continue;
      expect(SHEET, `${name} must head a rule of its own`).toMatch(
        new RegExp(`(?:^|[},])\\s*\\.${name}(?![a-z0-9-])[^{}]*\\{`, "m"),
      );
    }
  });

  it("the deep chain survives as plain descendant selectors, still closed", () => {
    // The three `:deep()` targets, whose host elements are children of
    // this component's own subtree (not teleported furniture), so the
    // plain descendant selector is an exact replacement.
    for (const target of ["hk-section-card", "hk-card", "hk-card-body", "hk-md-editor"]) {
      expect(SHEET, `${target} must be reached from the composer root`).toMatch(
        new RegExp(`^\\.compose[^\\n{]*\\.${target}\\b`, "m"),
      );
    }
    // The chain is CLOSED only while every link keeps its floor: the card,
    // the body and the fields/editor column all carry `min-height: 0`.
    expect(SHEET).toMatch(/^\.compose \.hk-section-card,[\s\S]*?min-height: 0; \}/m);
    expect(SHEET).toMatch(/^\.compose \.hk-card-body \{[^}]*min-height: 0;[^}]*\}/m);
    expect(SHEET).toMatch(/^\.compose-fields \{[^}]*min-height: 0;[^}]*\}/m);
    // The short-stage fallback keeps Send inside the card.
    expect(SHEET).toMatch(/@media \(max-height: 700px\) \{[\s\S]*?min-height: 7rem;/);
  });

  it("the sheet keeps no scoped-only or :deep() syntax", () => {
    const rules = SHEET.replace(/\/\*[\s\S]*?\*\//g, "");
    expect(rules).not.toContain(":deep(");
    expect(SHEET).not.toContain("data-v-");
    expect(SHEET).not.toContain("<style");
  });

  it("the shared lanes are NOT re-owned here", () => {
    for (const name of Object.keys(OWNED_ELSEWHERE)) {
      expect(SHEET, `${name} must stay in ${OWNED_ELSEWHERE[name]}`).not.toContain(`.${name} {`);
      expect(SHEET).not.toContain(`.${name}{`);
    }
  });
});
