/**
 * The reading pane's stylesheet contract.
 *
 * The `.vue` SFC carried the largest scoped block of the five converted
 * views — the whole `read*` vocabulary, plus three `:deep()` rules that
 * reached INTO the v-html body (links, and the img/video/iframe ban). A
 * render-function component has no style block: the rules ride
 * ReadView.scss through a plain GLOBAL import.
 *
 * Two halves nothing else observes:
 *
 * - the LOAD: ReadView.tsx imports the sheet (MUT:read-css-import-
 *   dropped). This one matters most of the family: the sheet is what
 *   hides remote `img`/`video`/`iframe` inside a message body, so a
 *   dropped import does not just lose polish — it turns the tracking-pixel
 *   defence off.
 * - the DISPOSITION: every class the render writes is declared here or
 *   owned elsewhere, the `:deep()` rules survive as their plain
 *   descendant forms, and the sheet carries no scoped-only syntax.
 */
import { readFileSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { blankComments } from "../lib/commentBlank";
import viewSource from "./ReadView.tsx?raw";

/** Comments blanked (length-preserving): a class spelled only in a
 *  comment is not a live class. */
const viewSourceBlanked = blankComments("ReadView.tsx", viewSource);

/** The sheet's SOURCE, read off disk (the AccountView precedent). */
const SHEET = readFileSync(path.join(process.cwd(), "src/views/ReadView.scss"), "utf8");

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
 * The classes this render writes that are NOT styled by the sheet at all:
 * they are state MARKERS the sheet only ever reads as a compound qualifier
 * (`html` rides `.read-body.html …`; the bare `.html` rule does not exist
 * and must not spring into existence).
 */
const MARKERS: Record<string, string> = {
  html: "a body marker: every sheet rule spells it as the compound .read-body.html, never as a rule of its own",
};

/** The classes this page writes that another layer owns BY DESIGN. */
const OWNED_ELSEWHERE: Record<string, string> = {
  muted: "app.css — the house secondary-text tone",
};

describe("the reading pane loads its stylesheet", () => {
  it("ReadView.tsx imports ReadView.scss (the <style scoped> counterpart)", () => {
    // MUT:read-css-import-dropped — deleting the import reddens this.
    expect(viewSource).toContain('import "./ReadView.scss";');
  });
});

describe("every live class resolves against a declared rule", () => {
  it("no class the render writes goes undeclared and unowned", () => {
    // MUT:read-css-selector-lost — dropping a rule (or renaming a class
    // on one side only) reddens this.
    const live = liveClasses();
    expect(live.length).toBeGreaterThan(0);
    const declared = new Set(declaredClasses());
    const orphaned = live.filter(
      (name) => !declared.has(name) && !(name in OWNED_ELSEWHERE) && !(name in MARKERS),
    );
    expect(orphaned, `undeclared + unowned classes: ${orphaned.join(", ")}`).toEqual([]);
  });

  it("the root class the whole sheet hangs off is on the render root", () => {
    // `.read` is the namespace: every rule in the sheet is either the
    // root's own or a descendant of it (that is why nothing here is
    // wrapper-prefixed — the root IS the wrapper, and both hosts — the
    // route page and the inbox's embedded detail pane — render under it).
    expect(viewSourceBlanked).toContain('class={["read", props.embedded ? "read-embedded" : ""]}');
    expect(SHEET).toMatch(/^\.read \{/m);
  });

  it("the :deep() body rules survive as plain descendant selectors", () => {
    // `.read-body.html :deep(img)` meant "hide every image the sanitised
    // body could carry". In a render-function component there is no scope
    // attribute to strip, so the plain descendant selector IS the rule —
    // and it is what turns a dropped sanitizer assumption into a silent
    // tracking pixel, hence its own pin.
    for (const el of ["img", "video", "iframe"]) {
      expect(SHEET, `the remote ${el} ban must survive`).toMatch(
        new RegExp(`\\.read-body\\.html ${el}\\b`, "m"),
      );
    }
    expect(SHEET).toMatch(/\.read-body\.html img,[\s\S]*?\.read-body\.html video,[\s\S]*?\.read-body\.html iframe \{ display: none; \}/);
    expect(SHEET).toMatch(/^\.read-body\.html a \{ color:/m);
  });

  it("the sanitised body element carries the marker the ban hangs on", () => {
    // The tracking-pixel ban is `.read-body.html img/video/iframe
    // { display: none }` — it matches ONLY while the body element carries
    // BOTH tokens. Pinning the sheet alone protects the rule's existence,
    // not its reach: dropping `html` from the render left the whole suite
    // green while remote img/video/iframe stopped being hidden
    // (round-3 finding, the source-side twin of the artifact hole).
    // MUT:read-body-marker-dropped — renaming the class on one side
    // reddens here.
    expect(viewSourceBlanked).toContain('class="read-body html"');
    expect(viewSourceBlanked).toContain("innerHTML={message.value.html}");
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

  it("the body marker never grows a rule of its own", () => {
    // `html` qualifies `.read-body`'s descendants; a standalone `.html`
    // rule would style any element carrying the marker — including one a
    // future caller drops in for other reasons.
    for (const name of Object.keys(MARKERS)) {
      expect(SHEET, `${name} must stay a compound qualifier`).not.toMatch(
        new RegExp(`^\.${name}\s*\{`, "m"),
      );
    }
  });
});
