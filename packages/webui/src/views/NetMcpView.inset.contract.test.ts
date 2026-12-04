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
    const body = source.slice(emptyAt, emptyAt + 300);
    const laneAt = body.indexOf('class="ay-card-loading"');
    expect(laneAt).toBeGreaterThan(0);
    const skeletonAt = body.indexOf("<HkSkeletonList");
    expect(skeletonAt).toBeGreaterThan(laneAt);
    expect(body).toContain(':count="CATALOG.length"');
  });
});
