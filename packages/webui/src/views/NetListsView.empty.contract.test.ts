/**
 * The net lists' settled-empty state is explicit, never a skeleton.
 *
 * Same 2026-12-04 user report as the account page's roster: an empty
 * deny/allow list used to render the skeleton forever, because the
 * skeleton was the EMPTY slot — a state that never resolves for a list
 * with zero rules. The skeleton is now the loading lane only; the
 * settled answer is the copy.
 *
 * MUT:lists-empty-is-explicit — removing the `v-if="loading"` split (or
 * the empty copy) reddens this.
 */
import { describe, expect, it } from "vitest";

import viewSource from "./NetListsView.vue?raw";

/** HTML comments stripped: the assertions read the rendered shape. */
const source = viewSource.replace(/<!--[\s\S]*?-->/g, "");

describe("the rules list's empty slot", () => {
  it("skeleton while loading, copy when settled-empty", () => {
    const emptyAt = source.indexOf("<template #empty>", source.indexOf("v-for=\"rule in rules"));
    expect(emptyAt).toBeGreaterThan(0);
    const body = source.slice(emptyAt, emptyAt + 400);
    expect(body).toContain('v-if="loading"');
    expect(body).toContain("<HkSkeletonList");
    expect(body).toContain('t("net.lists.empty")');
    expect(body.indexOf('v-else')).toBeGreaterThan(body.indexOf('v-if="loading"'));
  });
});
