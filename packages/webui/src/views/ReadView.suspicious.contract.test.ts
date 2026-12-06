/**
 * The suspicious-links findings ride the standard thin-line list
 * (HkCardList + HkListRow) inside an unpadded-framed section card —
 * with the evidence affordances kept: the URL is a free-form <code>
 * (fixed width defends against homoglyph look-alikes on
 * attacker-controlled strings), the reasons a de-emphasised line.
 *
 * MUT:suspicious-is-cardlist — reverting the block to the hand-rolled
 * <ul class="read-links"> (or stripping the <code> affordance into a
 * plain row title) reddens this.
 *
 * CONVERSION (the `.vue` SFC became the `.tsx` render-function
 * component): the block was found by its `v-for` anchor and its plain
 * `<HkCardList>` / `</HkCardList>` tags; JSX has no closing tag for a
 * component with children, so the block is found by the map it owns and
 * bounded by the section card's own frame:
 *
 *   v-for="link in suspicious"   →  suspicious.value.map((link) =>
 *   <code>{{ link.url }}</code>  →  <code>{link.url}</code>
 *   :key="link.url"              →  key={link.url}
 *   :title="link.url"            →  title={link.url}
 *
 * Comments are blanked first (a token that survives only in a comment
 * must not satisfy a pin).
 */
import { describe, expect, it } from "vitest";

import { blankComments } from "../lib/commentBlank";
import viewSource from "./ReadView.tsx?raw";

/** Comments blanked (length-preserving): the assertions read the
 *  rendered shape, never a comment. */
const source = blankComments("ReadView.tsx", viewSource);

describe("the suspicious-links findings list", () => {
  it("rides the standard list with the code affordance kept", () => {
    const listAt = source.indexOf("suspicious.value.map((link) =>");
    expect(listAt).toBeGreaterThan(0);
    // The block's own extent: from its HkCardList back-anchor to the
    // section card's close. JSX carries no `</HkCardList>`; the frame
    // that bounds it is the HkSectionCard the list rides in, whose
    // opening tag the card list sits directly under.
    const cardAt = source.lastIndexOf("<HkCardList>", listAt);
    expect(cardAt).toBeGreaterThan(0);
    const sectionAt = source.lastIndexOf("<HkSectionCard", cardAt);
    expect(sectionAt).toBeGreaterThan(0);
    const sectionHead = source.slice(sectionAt, cardAt);
    // The section card frames the list unpadded (the list carries its
    // own surface).
    expect(sectionHead).not.toContain("padded");
    // The block runs to the section card's own close — the attachments
    // card is the next sibling, so it is NOT inside this slice.
    const nextSectionAt = source.indexOf("<HkSectionCard", listAt);
    expect(nextSectionAt).toBeGreaterThan(listAt);
    const block = source.slice(cardAt, nextSectionAt);
    expect(block).toContain("suspicious.value.map((link) =>");
    // The evidence affordance: the URL stays a <code> element in the
    // row's free-form slot, the reasons stay a de-emphasised line.
    expect(block).toContain("<code>{link.url}</code>");
    expect(block).toContain('class="muted"');
    expect(block).toContain('link.reasons.join("；")');
    // No hand-rolled ul survives, and no title/subtitle downcast of the
    // URL (the plain-text row title renders nowrap/ellipsis — the wrong
    // shape for attacker-controlled evidence strings).
    expect(block).not.toContain("<ul");
    expect(block).not.toContain("title={link.url}");
  });
});
