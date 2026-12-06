/**
 * The MCP page's stylesheet contract.
 *
 * The `.vue` SFC carried three rules in a `<style scoped>` block, and
 * `scoped` was doing real work: `.ay-card-loading` is lived-in vocabulary
 * that AccountView.scss, NetListsView.scss and this sheet each declare,
 * while `.ay-mcp-token` / `.ay-mcp-minted` are this page's own. A
 * render-function component has no style block: the rules ride
 * NetMcpView.scss through a plain GLOBAL import.
 *
 * The pins are the AccountView precedent's, one view over:
 *
 * - the LOAD: NetMcpView.tsx imports the sheet (MUT:mcp-css-import-
 *   dropped — the slice-A finding: the style block is gone and nothing
 *   else carries these rules);
 * - the DISPOSITION: every class the render writes is declared here or
 *   owned elsewhere (MUT:mcp-css-selector-lost).
 *
 * This page's own classes are marked GLOBAL on purpose: both are written
 * INSIDE the minted-token HkAdaptiveDialog, which teleports to
 * `#hk-overlay-root` at <body> — outside any page wrapper — so the
 * teleport-lane pin below requires them at their own brace and NOT under
 * the wrapper (the round-1 lesson that made AccountView's copy global).
 */
import { readFileSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { blankComments } from "../lib/commentBlank";
import viewSource from "./NetMcpView.tsx?raw";

/** Comments blanked (length-preserving): a class spelled only in a
 *  comment is not a live class. */
const viewSourceBlanked = blankComments("NetMcpView.tsx", viewSource);

/** The sheet's SOURCE, read off disk (the AccountView precedent: `?raw`
 *  on a stylesheet would reach Sass as a stray token). */
const SHEET = readFileSync(path.join(process.cwd(), "src/views/NetMcpView.scss"), "utf8");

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

/** The classes this page writes that another layer owns BY DESIGN. */
const OWNED_ELSEWHERE: Record<string, string> = {
  "ay-page": "app.css — the scroll viewport's own page box",
  "ay-section": "app.css — the section rhythm",
  muted: "app.css — the house secondary-text tone",
};

/** This page's OWN rules that must be GLOBAL: they style content inside
 *  the teleported mint window. */
const TELEPORT_LANES = ["ay-mcp-token", "ay-mcp-minted"];

describe("the MCP page loads its stylesheet", () => {
  it("NetMcpView.tsx imports NetMcpView.scss (the <style scoped> counterpart)", () => {
    // MUT:mcp-css-import-dropped — deleting the import reddens this.
    expect(viewSource).toContain('import "./NetMcpView.scss";');
  });
});

describe("every live class resolves against a declared rule", () => {
  it("no class the render writes goes undeclared and unowned", () => {
    // MUT:mcp-css-selector-lost — dropping a rule (or renaming a class on
    // one side only) reddens this.
    const live = liveClasses();
    expect(live.length).toBeGreaterThan(0);
    const declared = new Set(declaredClasses());
    const orphaned = live.filter((name) => !declared.has(name) && !(name in OWNED_ELSEWHERE));
    expect(orphaned, `undeclared + unowned classes: ${orphaned.join(", ")}`).toEqual([]);
  });

  it("the page's own rules are declared at their own brace", () => {
    for (const name of [...TELEPORT_LANES, "ay-card-loading"]) {
      expect(SHEET, `${name} must be declared at its own brace`).toMatch(
        new RegExp(`^\\.${name}\\s*\\{`, "m"),
      );
    }
  });

  it("the teleport lanes are GLOBAL, never wrapper-prefixed", () => {
    // The mint window teleports to the document body. The landing lane
    // (.ay-card-loading) never does — it lives in the page's own card —
    // but it stays unprefixed too, because the sheet declares no wrapper
    // at all and a half-prefixed sheet is the shape that hides rules.
    for (const name of TELEPORT_LANES) {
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
