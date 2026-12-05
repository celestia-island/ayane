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
 */
import { describe, expect, it } from "vitest";

import viewSource from "./NetMcpView.vue?raw";

/** HTML comments stripped: the assertions read the rendered shape. */
const source = viewSource.replace(/<!--[\s\S]*?-->/g, "");

describe("the mcp catalog's empty slot", () => {
  it("the skeleton rides in the inset lane", () => {
    const emptyAt = source.indexOf("<template #empty>");
    expect(emptyAt).toBeGreaterThan(0);
    // The slot's own extent — the pre-existing fixed 300 window was
    // narrower than the slot it reads (B-R2 S3): fragile against lane
    // growth.
    const slotEnd = source.indexOf("</template>", emptyAt);
    expect(slotEnd).toBeGreaterThan(emptyAt);
    const body = source.slice(emptyAt, slotEnd);
    const laneAt = body.indexOf('class="ay-card-loading"');
    expect(laneAt).toBeGreaterThan(0);
    const skeletonAt = body.indexOf("<HkSkeletonList");
    expect(skeletonAt).toBeGreaterThan(laneAt);
    expect(body).toContain(':count="CATALOG.length"');
  });

  it("a refused read hides the rows and names the failure (R9/R17)", () => {
    // The catalog rows are STATIC — without the loadFailed term in their
    // gate, a refused read rendered all four tools as switched-off facts
    // about data the page never saw (the exact species the rules list's
    // refusal fix closed). The failure arm is the answer, never the rows.
    // MUT:mcp-refusal-not-a-fact — dropping the loadFailed term from the
    // rows' gate (or the failure arm) reddens this.
    const gateAt = source.indexOf('v-if="!loading && !loadFailed"');
    expect(gateAt).toBeGreaterThan(0);
    const emptyAt = source.indexOf("<template #empty>");
    expect(emptyAt).toBeGreaterThan(gateAt);
    // The slot's own extent: up to its closing </template>.
    const slotBody = source.slice(emptyAt, source.indexOf("</template>", emptyAt));
    expect(slotBody).toContain('v-else-if="loadFailed"');
    expect(slotBody).toContain("<HkEmptyState");
    expect(slotBody).toContain("t('net.mcp.loadFailedTitle')");
    // The failure arm follows the loading lane inside the slot.
    expect(slotBody.indexOf('v-else-if="loadFailed"')).toBeGreaterThan(
      slotBody.indexOf('v-if="loading"'),
    );
  });
});
