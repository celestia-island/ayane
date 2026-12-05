/**
 * The reading pane's no-body fallback is the family's empty-state panel.
 *
 * The html → text → panel chain ends in HkEmptyState; a bare muted <p>
 * there was the last bare-text empty lane in the mail views. Both pins
 * are load-bearing: R2's mutation round showed a bare-line swap stays
 * suite-green wherever no source pin exists.
 *
 * MUT:read-nobody-is-panel — reverting the fallback to a bare text line
 * reddens this. The pin's scope is the fallback arm itself (the v-else
 * shape inside the html→text→panel chain): bare elements appended
 * elsewhere in the chain are other lanes' concern, not this pin's.
 */
import { describe, expect, it } from "vitest";

import viewSource from "./ReadView.vue?raw";

/** HTML comments stripped: the assertions read the rendered shape. */
const source = viewSource.replace(/<!--[\s\S]*?-->/g, "");

describe("the reading pane's no-body arm", () => {
  it("the body-render chain ends in the panel, never a bare line", () => {
    const chainStart = source.indexOf('v-if="message.html"');
    expect(chainStart).toBeGreaterThan(0);
    // The chain's own extent: up to the attachments card that follows it
    // — a fixed window would either spill or fall short as the template
    // grows.
    const chainEnd = source.indexOf("<HkSectionCard", chainStart);
    expect(chainEnd).toBeGreaterThan(chainStart);
    const chain = source.slice(chainStart, chainEnd);
    // Whitespace-normalized: the verbatim literal reddened on a
    // semantics-preserving multi-line reflow of the same tag (B-R1 S1) —
    // the pin must survive prettier, not police it.
    const flat = (s: string) => s.replace(/\s+/g, " ");
    const chainFlat = flat(chain);
    // Order: sanitised html → text pre → the panel, last.
    const textAt = chainFlat.indexOf('v-else-if="message.text"');
    const panelAt = chainFlat.indexOf("<HkEmptyState");
    expect(textAt).toBeGreaterThan(0);
    expect(panelAt).toBeGreaterThan(textAt);
    // The fallback arm, in its panel form: swapping it for ANY bare
    // element (R2's mutation: `<p v-else class="muted read-body">`)
    // MUT:read-nobody-is-panel — the exact-form positive pin is
    // load-bearing: swapping the panel for any bare element removes
    // this line and reddens the pin.
    expect(chainFlat).toContain(`<HkEmptyState v-else :title="t('read.noBody')" />`);
    // The bare-line ban is scoped to the fallback arm's shape, NOT the
    // whole chain: a chain-wide "<p" ban false-positives on the legit
    // <pre> (its "<p" prefix — found live in the first run of this test).
    expect(chainFlat).not.toContain("<p v-else");
  });
});
