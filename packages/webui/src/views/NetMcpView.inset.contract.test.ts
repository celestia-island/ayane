/**
 * NetMcpView's in-card loading lane: the skeleton rides inside the rows'
 * inset so the card's rounded corners never cut through full-bleed bars
 * — the same lane contract the account page and the net lists pin.
 *
 * R11 finding: this view's lane shipped unpinned, so reverting it to the
 * master form (a bare full-bleed skeleton) was invisible to the suite.
 *
 * MUT:mcp-inset-lane — unwrapping the skeleton (or moving the lane after
 * it) reddens this.
 *
 * CONVERSION (the `.vue` SFC became the `.tsx` render-function
 * component): the slot anchors were re-targeted to their JSX forms and
 * comments are blanked first (a token that survives only in a comment
 * must not satisfy a pin):
 *
 *   <template v-if="!loading && !loadFailed">  →  default: () =>
 *                                                  !loading.value && !loadFailed.value ? (
 *   <template #empty>                          →  empty: () => (
 *   v-if="loading"                             →  loading.value ? (
 *   v-else-if="loadFailed"                     →  ) : loadFailed.value ? (
 *   :count="CATALOG.length"                    →  count={CATALOG.length}
 */
import { describe, expect, it } from "vitest";

import { blankComments } from "../lib/commentBlank";
import viewSource from "./NetMcpView.tsx?raw";

/** Comments blanked (length-preserving): the assertions read the
 *  rendered shape, never a comment. */
const source = blankComments("NetMcpView.tsx", viewSource);

/** The `empty: () => ( … )` slot, cut to its own extent (the JSX
 *  analogue of the old "up to its closing </template>" slice — it
 *  survives lane growth for the same reason). */
function emptySlot(): string {
  const at = source.indexOf("empty: () => (");
  expect(at).toBeGreaterThan(0);
  const open = at + "empty: () => (".length - 1;
  let depth = 0;
  for (let i = open; i < source.length; i += 1) {
    const ch = source[i];
    if (ch === "(" || ch === "{" || ch === "[") depth += 1;
    else if (ch === ")" || ch === "}" || ch === "]") {
      depth -= 1;
      if (depth === 0) return source.slice(open, i + 1);
    }
  }
  return source.slice(open);
}

describe("the mcp catalog's empty slot", () => {
  it("the skeleton rides in the inset lane", () => {
    const body = emptySlot();
    const laneAt = body.indexOf('class="ay-card-loading"');
    expect(laneAt).toBeGreaterThan(0);
    const skeletonAt = body.indexOf("<HkSkeletonList");
    expect(skeletonAt).toBeGreaterThan(laneAt);
    expect(body).toContain("count={CATALOG.length}");
  });

  it("a refused read hides the rows and names the failure (R9/R17)", () => {
    // The catalog rows are STATIC — without the loadFailed term in their
    // guard, a refused read rendered all four tools as switched-off facts
    // about data the page never saw (the exact species the rules list's
    // refusal fix closed). The failure arm is the answer, never the rows.
    // MUT:mcp-refusal-not-a-fact — dropping the loadFailed term from the
    // rows' guard (or the failure arm) reddens this.
    const gate = "!loading.value && !loadFailed.value";
    const gateAt = source.indexOf(gate);
    expect(gateAt).toBeGreaterThan(0);
    // The guard sits on the card's default slot (the rows' lane)...
    const rowsAt = source.indexOf("CATALOG.map((tool) =>");
    expect(rowsAt).toBeGreaterThan(gateAt);
    const rowsGate = source.slice(source.lastIndexOf("default: () =>", rowsAt), rowsAt);
    expect(rowsGate).toContain(gate);
    // ...and the empty slot is what carries the failure arm.
    const slotBody = emptySlot();
    expect(source.indexOf("empty: () => (")).toBeGreaterThan(gateAt);
    expect(slotBody).toContain("loadFailed.value ? (");
    expect(slotBody).toContain("<HkEmptyState");
    expect(slotBody).toContain('t("net.mcp.loadFailedTitle")');
    // The failure arm follows the loading lane inside the slot.
    expect(slotBody.indexOf("loadFailed.value ? (")).toBeGreaterThan(
      slotBody.indexOf("loading.value ? ("),
    );
  });
});
