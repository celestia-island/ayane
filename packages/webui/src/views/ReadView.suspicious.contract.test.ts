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
 */
import { describe, expect, it } from "vitest";

import viewSource from "./ReadView.vue?raw";

/** HTML comments stripped: the assertions read the rendered shape. */
const source = viewSource.replace(/<!--[\s\S]*?-->/g, "");

describe("the suspicious-links findings list", () => {
  it("rides the standard list with the code affordance kept", () => {
    const listAt = source.indexOf('v-for="link in suspicious"');
    expect(listAt).toBeGreaterThan(0);
    // The block's own extent: from its HkCardList back-anchor to the
    // closing tag after the rows.
    const cardAt = source.lastIndexOf("<HkCardList>", listAt);
    expect(cardAt).toBeGreaterThan(0);
    const closeAt = source.indexOf("</HkCardList>", listAt);
    expect(closeAt).toBeGreaterThan(listAt);
    const block = source.slice(cardAt, closeAt);
    expect(block).toContain('<HkListRow v-for="link in suspicious"');
    // The evidence affordance: the URL stays a <code> element in the
    // row's free-form slot, the reasons stay a de-emphasised line.
    expect(block).toContain("<code>{{ link.url }}</code>");
    expect(block).toContain('class="muted"');
    expect(block).toContain('link.reasons.join("；")');
    // No hand-rolled ul survives, and no title/subtitle downcast of the
    // URL (the plain-text row title renders nowrap/ellipsis — the wrong
    // shape for attacker-controlled evidence strings).
    expect(block).not.toContain("<ul");
    expect(block).not.toContain(':title="link.url"');
    // The section card frames the list unpadded (the list carries its
    // own surface).
    const sectionAt = source.lastIndexOf("<HkSectionCard", cardAt);
    const sectionHead = source.slice(sectionAt, cardAt);
    expect(sectionHead).not.toContain("padded");
  });
});
