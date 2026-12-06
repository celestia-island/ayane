/**
 * The users (admin) page's stylesheet contract.
 *
 * The `.vue` SFC carried four rules in a `<style scoped>` block, and every
 * one of them styles content INSIDE a secondary WINDOW — `.ay-dialog-form`
 * is shared family vocabulary (AccountView.scss and NetListsView.scss
 * declare it too), while `.ay-dialog-row` / `.ay-dialog-entity` /
 * `.ay-dialog-error` are this page's own. A render-function component has
 * no style block: the rules ride UsersView.scss through a plain GLOBAL
 * import.
 *
 * The teleport constraint is the whole disposition: HkAdaptiveDialog's
 * shell teleports to `#hk-overlay-root` at <body> (confirmed in the
 * installed 0.55.540 source), so a rule under this page's `.ay-page`
 * wrapper would never reach the form. Every rule here is GLOBAL, and this
 * leg pins that shape rather than a wrapper prefix.
 *
 * Pins: the LOAD (MUT:users-css-import-dropped), the DISPOSITION
 * (MUT:users-css-selector-lost), the GLOBAL form of every own rule, and
 * the absence of scoped-only syntax.
 */
import { readFileSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { blankComments } from "../lib/commentBlank";
import viewSource from "./UsersView.tsx?raw";

/** Comments blanked (length-preserving): a class spelled only in a
 *  comment is not a live class. */
const viewSourceBlanked = blankComments("UsersView.tsx", viewSource);

/** The sheet's SOURCE, read off disk (the AccountView precedent). */
const SHEET = readFileSync(path.join(process.cwd(), "src/views/UsersView.scss"), "utf8");

/** Every `class="…"` the render writes, split into class tokens. */
function liveClasses(): string[] {
  const found = new Set<string>();
  for (const match of viewSourceBlanked.matchAll(/class="([^"]+)"/g)) {
    for (const token of match[1].split(/\s+/)) if (token) found.add(token);
  }
  // DYNAMIC bindings: `class={["a", cond ? "b" : ""]}`. The static regex
  // above never sees these, so a render-written class could be deleted
  // with this contract green (the `ay-dialog-disabled` auditor affordance
  // was exactly that — round-3 S2). Every string literal inside a class
  // brace-expression is a live class.
  for (const match of viewSourceBlanked.matchAll(/class=\{([\s\S]*?)\}\s*(?=[>\n])/g)) {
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
  "ay-page": "app.css — the scroll viewport's own page box",
  muted: "app.css — the house secondary-text tone",
};

describe("the RBAC affordance classes stay bound", () => {
  it("the auditor read-only class is written under the canAdmin gate", () => {
    // #100's auditor affordance: the dialog form gets `ay-dialog-disabled`
    // ONLY while the viewer cannot administer. Both halves are load-bearing
    // and neither is pinned by the orphan/brace checks (a class may be
    // declared yet never bound). Round-3 S2: deleting BOTH the rule and
    // the binding left the whole suite green.
    // MUT:users-rbac-disabled-class — dropping either half reddens this.
    expect(viewSourceBlanked).toContain('!canAdmin.value ? "ay-dialog-disabled" : ""');
    expect(SHEET).toMatch(/^\.ay-dialog-disabled\s*\{/m);
  });
});

describe("the users page loads its stylesheet", () => {
  it("UsersView.tsx imports UsersView.scss (the <style scoped> counterpart)", () => {
    // MUT:users-css-import-dropped — deleting the import reddens this.
    expect(viewSource).toContain('import "./UsersView.scss";');
  });
});

describe("every live class resolves against a declared rule", () => {
  it("no class the render writes goes undeclared and unowned", () => {
    // MUT:users-css-selector-lost — dropping a rule (or renaming a class
    // on one side only) reddens this.
    const live = liveClasses();
    expect(live.length).toBeGreaterThan(0);
    const declared = new Set(declaredClasses());
    const orphaned = live.filter((name) => !declared.has(name) && !(name in OWNED_ELSEWHERE));
    expect(orphaned, `undeclared + unowned classes: ${orphaned.join(", ")}`).toEqual([]);
  });

  it("every own rule is GLOBAL at its own brace (the windows teleport)", () => {
    // All four classes style HkAdaptiveDialog bodies, which land at
    // <body> via the overlay root — outside `.ay-page`.
    const own = declaredClasses().filter((name) => !(name in OWNED_ELSEWHERE));
    expect(own.length).toBeGreaterThan(0);
    expect(own).toEqual(
      expect.arrayContaining([
        "ay-dialog-form",
        "ay-dialog-row",
        "ay-dialog-entity",
        "ay-dialog-error",
      ]),
    );
    for (const name of own) {
      expect(SHEET, `${name} must be declared at its own brace`).toMatch(
        new RegExp(`^\\.${name}\\s*\\{`, "m"),
      );
      expect(SHEET, `${name} must NOT hide under the page wrapper`).not.toMatch(
        new RegExp(`^\\.ay-page \\.${name}\\s*\\{`, "m"),
      );
    }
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
