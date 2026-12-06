/**
 * The reading pane's no-body fallback is the family's empty-state panel.
 *
 * The html → text → panel chain ends in HkEmptyState; a bare muted <p>
 * there was the last bare-text empty lane in the mail views. Both pins
 * are load-bearing: R2's mutation round showed a bare-line swap stays
 * suite-green wherever no source pin exists.
 *
 * MUT:read-nobody-is-panel — reverting the fallback to a bare text line
 * reddens this. The pin's scope is the fallback arm itself (the last arm
 * of the html→text→panel chain): bare elements appended elsewhere in the
 * chain are other lanes' concern, not this pin's.
 *
 * CONVERSION (the `.vue` SFC became the `.tsx` render-function
 * component): the chain's anchors were re-targeted to their JSX forms
 * and comments are blanked first (a token that survives only in a
 * comment must not satisfy a pin):
 *
 *   v-if="message.html"          →  message.value.html ? (
 *   v-else-if="message.text"     →  ) : message.value.text ? (
 *   <HkEmptyState v-else … />    →  ) : (<HkEmptyState … />)
 *   v-html="message.html"        →  innerHTML={message.value.html}
 *
 * The whitespace-normalised comparison survives the same way it did in
 * the SFC form: JSX line-wraps a tag exactly as the template did, and
 * the pin must survive prettier, not police it.
 */
import { describe, expect, it } from "vitest";

import { blankComments } from "../lib/commentBlank";
import viewSource from "./ReadView.tsx?raw";

/** Comments blanked (length-preserving): the assertions read the
 *  rendered shape, never a comment. */
const source = blankComments("ReadView.tsx", viewSource);

describe("the reading pane's no-body arm", () => {
  it("the body-render chain ends in the panel, never a bare line", () => {
    const chainStart = source.indexOf("message.value.html ? (");
    expect(chainStart).toBeGreaterThan(0);
    // The chain's own extent: up to the attachments card that follows it
    // — a fixed window would either spill or fall short as the render
    // grows.
    const chainEnd = source.indexOf("<HkSectionCard", chainStart);
    expect(chainEnd).toBeGreaterThan(chainStart);
    const chain = source.slice(chainStart, chainEnd);
    // Whitespace-normalized: the verbatim literal reddened on a
    // semantics-preserving multi-line reflow of the same expression
    // (B-R1 S1) — the pin must survive prettier, not police it.
    const flat = (s: string) => s.replace(/\s+/g, " ");
    const chainFlat = flat(chain);
    // Order: sanitised html → text pre → the panel, last.
    const textAt = chainFlat.indexOf("message.value.text ? (");
    const panelAt = chainFlat.indexOf("<HkEmptyState");
    expect(textAt).toBeGreaterThan(0);
    expect(panelAt).toBeGreaterThan(textAt);
    // The fallback arm, in its panel form: swapping it for ANY bare
    // element (R2's mutation: `<p class="muted read-body">`) removes this
    // form and reddens the pin. An attribute-carrying panel is NOT the
    // same pin (the failure face above, `class="read-failed"`, must never
    // satisfy it), so each arm is asserted with its own opening tag.
    // MUT:read-nobody-is-panel — the exact-form positive pin is
    // load-bearing.
    expect(chainFlat).toContain(
      `) : ( <HkEmptyState title={t("read.noBody")} />`,
    );
    // The bare-line ban is scoped to the fallback arm's shape, NOT the
    // whole chain: a chain-wide "<p" ban false-positives on the legit
    // <pre> (its "<p" prefix — found live in the first run of this test,
    // and re-found live in this conversion: the substring form reddened
    // on `<pre class="read-body">`). The JSX form of the same ban is the
    // element-tag boundary — `<p` followed by a name terminator, never by
    // another letter.
    expect(chainFlat).not.toMatch(/<p[\s/>]/);
  });
});
