/**
 * The account page's stylesheet contract.
 *
 * The `.vue` SFC carried fifteen `.ay-*` rules in a `<style scoped>`
 * block, and `scoped` was doing real work: `.ay-card-loading` and
 * `.ay-dialog-form` are lived-in vocabulary that NetListsView, NetMcpView
 * and UsersView each style in their OWN scoped block, so a scoped rule
 * here never collided with them. A render-function component has no style
 * block: the rules ride AccountView.scss through a plain GLOBAL import,
 * where a shared name would leak (and, worse, a global copy would make a
 * later conversion of one owner delete styles this page still needs).
 *
 * So this file pins the two halves that nothing else observes:
 *
 * - the LOAD: AccountView.tsx imports the sheet (MUT:account-css-import-
 *   dropped — the exact slice-A finding, one view over: `<style src>`
 *   dropped with nothing reading CSS);
 * - the DISPOSITION: every class the render writes is either declared
 *   under this page's own wrapper, or explicitly owned by another sheet
 *   (MUT:account-css-selector-lost — a rebuild that drops a rule strands
 *   a live class, and no test mounts this page's geometry).
 */
import { readFileSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import accountSource from "./AccountView.tsx?raw";

/** The sheet's SOURCE, read off disk. `?raw` on a stylesheet would go
 *  through Vite's CSS pipeline in this lane (preprocessed, and the query
 *  string reaches Sass as a stray token), so the literal file text is the
 *  honest read — the same bytes the build compiles. Resolved from the
 *  package root (the lane's cwd, cf. AppShell.contract's `dist` read). */
const SHEET = readFileSync(path.join(process.cwd(), "src/views/AccountView.scss"), "utf8");

/** Every `class="…"` the render writes, split into class tokens. */
function liveClasses(): string[] {
  const found = new Set<string>();
  for (const match of accountSource.matchAll(/class="([^"]+)"/g)) {
    for (const token of match[1].split(/\s+/)) if (token) found.add(token);
  }
  return [...found].sort();
}

/** The classes the sheet declares, read at their own brace. */
function declaredClasses(): string[] {
  const found = new Set<string>();
  for (const match of SHEET.matchAll(/(?:^|[\s,>+~()])\.([a-z][a-z0-9-]*)/gm)) found.add(match[1]);
  return [...found].sort();
}

/**
 * The classes this page writes that another view's sheet owns BY DESIGN.
 * Each entry must stay in the owner's sheet — the failure mode is a copy
 * here, which would silently become the only definition once the owner is
 * converted and its scoped rule changes with it.
 */
// The teleport lanes (card-loading, dialog-form) are NOT listed here:
// this sheet declares them GLOBALLY on purpose — the account page's
// dialogs teleport to the document body, outside the page wrapper, and
// the old owners are lazy chunks a direct visit to this route never
// loads (the round-1 finding). Their brace pins live with the other
// declarations below.
const OWNED_ELSEWHERE: Record<string, string> = {
  // app.css is the app-wide layer every view resolves against (the same
  // sheets App.tsx imports); the SFC's scoped block never declared these,
  // so they were already global before the conversion.
  "ay-page": "app.css — the scroll viewport's own page box",
  "ay-card-col": "app.css — the centred page column",
  "ay-section": "app.css — the section rhythm",
  muted: "app.css — the house secondary-text tone",
};

describe("the account page loads its stylesheet", () => {
  it("AccountView.tsx imports AccountView.scss (the <style scoped> counterpart)", () => {
    // MUT:account-css-import-dropped — deleting the import reddens this;
    // the old `.vue` shipped its rules through the SFC's style block, so
    // nothing else in the build carries them.
    expect(accountSource).toContain('import "./AccountView.scss";');
  });
});

describe("every live class resolves against a declared rule", () => {
  it("no class the render writes goes undeclared and unowned", () => {
    // MUT:account-css-selector-lost — dropping a rule (or renaming a
    // class on one side only) reddens this.
    const live = liveClasses();
    expect(live.length).toBeGreaterThan(0);
    const declared = new Set(declaredClasses());
    const orphaned = live.filter(
      (name) => !declared.has(name) && !(name in OWNED_ELSEWHERE),
    );
    expect(orphaned, `undeclared + unowned classes: ${orphaned.join(", ")}`).toEqual([]);
  });

  it("the page's own rules are namespaced under the page wrapper", () => {
    // `class="ay-page"` is the root HkScrollContainer's viewport — the
    // wrapper every renamed (was: scoped) selector hangs off. Untouched
    // (`.ay-card-col`, `.ay-section`, `.muted`) stay app.css's own.
    expect(accountSource).toContain('<HkScrollContainer class="ay-page"');
    // The page's OWN rules: what this sheet declares and no other layer
    // owns (app.css and the surviving scoped sheets are excluded).
    const own = declaredClasses().filter((name) => !(name in OWNED_ELSEWHERE));
    expect(own.length).toBeGreaterThan(0);
    // The teleport lanes are declared GLOBALLY (no wrapper): the account
    // page's dialogs teleport to the document body — outside the page
    // wrapper — and the old owners are lazy chunks a direct visit to this
    // route never loads. Every other own class is namespaced.
    const TELEPORT_LANES = ["ay-card-loading", "ay-dialog-form"];
    for (const name of own) {
      // LINE-ANCHORED AT ITS BRACE: a substring test survives both a
      // one-sided rename (the tail of `.ay-account-band-renamed {`) and a
      // wrong-shape move (a teleport lane prefixed with the page wrapper
      // still contains the unprefixed form; a doubled wrapper still
      // contains the single-prefix form). Anchoring at line start kills
      // all three (round-3 probe set).
      if (TELEPORT_LANES.includes(name)) {
        expect(SHEET, `${name} must stay GLOBAL at its own brace`).toMatch(
          new RegExp(`^\\.${name}\\s*\\{`, "m"),
        );
        expect(SHEET, `${name} must NOT hide under the page wrapper`).not.toMatch(
          new RegExp(`^\\.ay-page \\.${name}\\s*\\{`, "m"),
        );
      } else {
        expect(SHEET, `${name} is not namespaced at its own brace`).toMatch(
          new RegExp(`^\\.ay-page \\.${name}\\s*\\{`, "m"),
        );
      }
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

  it("the shared lanes are NOT duplicated here", () => {
    // The two names a surviving .vue view still owns: a copy in this
    // global sheet would outlive the owner's conversion and shadow it.
    for (const name of Object.keys(OWNED_ELSEWHERE)) {
      expect(SHEET, `${name} must stay in ${OWNED_ELSEWHERE[name]}`).not.toContain(
        `.${name} {`,
      );
      expect(SHEET).not.toContain(`.${name}{`);
    }
  });
});
