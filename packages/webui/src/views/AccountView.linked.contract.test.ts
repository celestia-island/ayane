/**
 * The linked sign-ins roster's settled-empty state is the family's
 * empty-state panel, never a bare text line (and never the skeleton —
 * the 2026-12-04 report's defect species).
 *
 * MUT:linked-none-is-panel — reverting the settled arm to a bare text
 * line, or breaking the loading split (removing the skeleton's v-if or
 * reordering skeleton/panel), reddens this.
 */
import { describe, expect, it } from "vitest";

import viewSource from "./AccountView.vue?raw";

/** HTML comments stripped: the assertions read the rendered shape. */
const source = viewSource.replace(/<!--[\s\S]*?-->/g, "");

describe("the linked sign-ins roster's empty slot", () => {
  it("skeleton while loading, panel when settled-empty", () => {
    const rosterAt = source.indexOf('v-for="identity in identities"');
    expect(rosterAt).toBeGreaterThan(0);
    const emptyAt = source.indexOf("<template #empty>", rosterAt);
    expect(emptyAt).toBeGreaterThan(rosterAt);
    // The slot's own extent (up to its closing </template>): bounded
    // windows stay correct as the template grows, where fixed windows
    // spill into the neighbours (R1 finding on the net-lists pin).
    const slotEnd = source.indexOf("</template>", emptyAt);
    expect(slotEnd).toBeGreaterThan(emptyAt);
    const body = source.slice(emptyAt, slotEnd);
    // The loading split: skeleton first, panel second, both in order.
    expect(body.indexOf('v-if="loading"')).toBeGreaterThan(0);
    expect(body.indexOf("<HkSkeletonList")).toBeGreaterThan(0);
    expect(body.indexOf("<HkSkeletonList")).toBeLessThan(body.indexOf("<HkEmptyState"));
    expect(body).toContain("<HkEmptyState");
    expect(body).toContain("t('account.linked.none')");
    // MUT:linked-none-is-panel — the negative pin catches the bare-line
    // swap outright.
    expect(body).not.toContain("<p");
  });
});
