/**
 * The linked sign-ins roster's settled-empty state is the family's
 * empty-state panel, never a bare text line (and never the skeleton —
 * the 2026-12-04 report's defect species).
 *
 * MUT:linked-none-is-panel — reverting the settled arm to a bare text
 * line, or breaking the loading split (removing the skeleton's condition
 * or reordering skeleton/panel), reddens this.
 *
 * CONVERSION: the source is the `.tsx` render-function component, read
 * through the house comment blanker (the SFC's `<!-- -->` strip is the
 * blanker's job now). The slot's extent is the card's `empty:` entry —
 * the JSX counterpart of `<template #empty>` — bounded by the entry's own
 * closing `),` so fixed windows cannot spill into the neighbours.
 */
import { describe, expect, it } from "vitest";

import { blankComments } from "../lib/commentBlank";
import viewSource from "./AccountView.tsx?raw";

/** Comments blanked (length-preserving): the assertions read the shape. */
const source = blankComments("AccountView.tsx", viewSource);

describe("the linked sign-ins roster's empty slot", () => {
  it("skeleton while loading, panel when settled-empty", () => {
    const rosterAt = source.indexOf("identities.value.map((identity) =>");
    expect(rosterAt).toBeGreaterThan(0);
    const emptyAt = source.indexOf("empty: () => (", rosterAt);
    expect(emptyAt).toBeGreaterThan(rosterAt);
    // The slot's own extent: the entry ends at its own closing `),` at
    // the slot's indent — the `.tsx` spelling of `</template>`.
    const slotEnd = source.indexOf("\n              ),", emptyAt);
    expect(slotEnd).toBeGreaterThan(emptyAt);
    const body = source.slice(emptyAt, slotEnd);
    // The loading split: skeleton first, panel second, both in order.
    expect(body.indexOf("loading.value ?")).toBeGreaterThan(0);
    expect(body.indexOf("<HkSkeletonList")).toBeGreaterThan(0);
    expect(body.indexOf("<HkSkeletonList")).toBeLessThan(body.indexOf("<HkEmptyState"));
    expect(body).toContain("<HkEmptyState");
    expect(body).toContain('t("account.linked.none")');
    // MUT:linked-none-is-panel — the negative pin catches the bare-line
    // swap outright.
    // `<p` without a trailing space: a BARE `<p>text</p>` is exactly the
    // "bare text line" form the MUT names.
    expect(body).not.toMatch(/<p[\s>]/);
  });
});
