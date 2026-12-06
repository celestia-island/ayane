/**
 * The net lists page's stylesheet contract.
 *
 * The `.vue` SFC carried three rules in a `<style scoped>` block, and
 * `scoped` was doing real work: `.ay-card-loading` and `.ay-dialog-form`
 * are lived-in vocabulary that AccountView.scss, UsersView.scss and
 * NetMcpView.scss each write too, so a scoped rule here never collided
 * with them. A render-function component has no style block: the rules
 * ride NetListsView.scss through a plain GLOBAL import, where a shared
 * name would leak (and, worse, a global copy would make a later
 * conversion of one owner delete styles this page still needs).
 *
 * This is the net lists leg of the `*.style.contract` family (the
 * AccountView precedent, one view over). It pins the two halves nothing
 * else observes:
 *
 * - the LOAD: NetListsView.tsx imports the sheet (MUT:lists-css-import-
 *   dropped — the exact slice-A finding: `<style src>` dropped with
 *   nothing reading CSS);
 * - the DISPOSITION: every class the render writes is either declared in
 *   this sheet, or explicitly owned elsewhere (MUT:lists-css-selector-
 *   lost — a rebuild that drops a rule strands a live class, and no test
 *   mounts this page's geometry).
 */
import { readFileSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { blankComments } from "../lib/commentBlank";
import viewSource from "./NetListsView.tsx?raw";

/** Comments blanked (length-preserving): a class spelled only in a
 *  comment is not a live class. */
const viewSourceBlanked = blankComments("NetListsView.tsx", viewSource);

/** The sheet's SOURCE, read off disk. `?raw` on a stylesheet would go
 *  through Vite's CSS pipeline in this lane (preprocessed, and the query
 *  string reaches Sass as a stray token), so the literal file text is the
 *  honest read — the same bytes the build compiles. Resolved from the
 *  package root (the lane's cwd, cf. AppShell.contract's `dist` read). */
const SHEET = readFileSync(path.join(process.cwd(), "src/views/NetListsView.scss"), "utf8");

/** Every `class="…"` the render writes, split into class tokens. */
function liveClasses(): string[] {
  const found = new Set<string>();
  for (const match of viewSourceBlanked.matchAll(/class="([^"]+)"/g)) {
    for (const token of match[1].split(/\s+/)) if (token) found.add(token);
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

/**
 * The classes this page writes that another layer owns BY DESIGN.
 * Each entry must stay in the owner — the failure mode is a copy here,
 * which would silently become the only definition once the owner is
 * converted and its scoped rule changes with it.
 */
const OWNED_ELSEWHERE: Record<string, string> = {
  "ay-page": "app.css — the scroll viewport's own page box",
  "ay-section": "app.css — the section rhythm",
  muted: "app.css — the house secondary-text tone",
};

describe("the net lists page loads its stylesheet", () => {
  it("NetListsView.tsx imports NetListsView.scss (the <style scoped> counterpart)", () => {
    // MUT:lists-css-import-dropped — deleting the import reddens this;
    // the old `.vue` shipped its rules through the SFC's style block, so
    // nothing else in the build carries them.
    expect(viewSource).toContain('import "./NetListsView.scss";');
  });
});

describe("every live class resolves against a declared rule", () => {
  it("no class the render writes goes undeclared and unowned", () => {
    // MUT:lists-css-selector-lost — dropping a rule (or renaming a class
    // on one side only) reddens this.
    const live = liveClasses();
    expect(live.length).toBeGreaterThan(0);
    const declared = new Set(declaredClasses());
    const orphaned = live.filter((name) => !declared.has(name) && !(name in OWNED_ELSEWHERE));
    expect(orphaned, `undeclared + unowned classes: ${orphaned.join(", ")}`).toEqual([]);
  });

  it("the sheet declares what the render lives on, at its own brace", () => {
    // Line-anchored at the brace: a substring test survives a one-sided
    // rename and a wrong-shape move (the slice-B round-3 probe set).
    for (const name of ["ay-card-loading", "ay-dialog-form", "ay-dialog-note"]) {
      expect(SHEET, `${name} must be declared at its own brace`).toMatch(
        new RegExp(`^\\.${name}\\s*\\{`, "m"),
      );
    }
  });

  it("the teleport-lane rules are GLOBAL, never wrapper-prefixed", () => {
    // The add-rule form lives inside HkAdaptiveDialog, whose shell
    // TELEPORTS to `#hk-overlay-root` at <body> — outside any page
    // wrapper. A `.ay-page .ay-dialog-form` rule would never reach it.
    for (const name of ["ay-dialog-form", "ay-dialog-note"]) {
      expect(SHEET, `${name} must NOT hide under the page wrapper`).not.toMatch(
        new RegExp(`^\\.ay-page \\.${name}\\s*\\{`, "m"),
      );
    }
  });

  it("the sheet keeps no scoped-only or :deep() syntax", () => {
    // A render-function component has no style block, so neither marker
    // can survive: `:deep()` becomes a plain descendant selector and the
    // `[data-v-…]` attributes are gone with the compiler that added them.
    const rules = SHEET.replace(/\/\*[\s\S]*?\*\//g, "");
    expect(rules).not.toContain(":deep(");
    expect(SHEET).not.toContain("data-v-");
    expect(SHEET).not.toContain("<style");
  });

  it("the shared lanes are NOT re-owned here", () => {
    // Every OWNED_ELSEWHERE name stays in its owner: a copy in this
    // global sheet would outlive the owner's conversion and shadow it.
    for (const name of Object.keys(OWNED_ELSEWHERE)) {
      expect(SHEET, `${name} must stay in ${OWNED_ELSEWHERE[name]}`).not.toContain(`.${name} {`);
      expect(SHEET).not.toContain(`.${name}{`);
    }
  });
});
