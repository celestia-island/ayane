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
  it("skeleton while loading, failure state on a refused read, copy when settled-empty", () => {
    const emptyAt = source.indexOf("<template #empty>", source.indexOf("v-for=\"rule in rules"));
    expect(emptyAt).toBeGreaterThan(0);
    const body = source.slice(emptyAt, emptyAt + 700);
    expect(body).toContain('v-if="loading"');
    expect(body).toContain("<HkSkeletonList");
    expect(body).toContain('t("net.lists.empty")');
    // A refused read is an unknown answer, never the empty copy — the
    // deny list's emptiness is a security-relevant fact (R9).
    // MUT:lists-refusal-not-a-fact — collapsing the failure branch into
    // the empty copy reddens this.
    const failedAt = body.indexOf('v-else-if="loadFailed"');
    expect(failedAt).toBeGreaterThan(body.indexOf('v-if="loading"'));
    // Attribute-bound expressions quote the key with single quotes.
    expect(body).toContain("t('net.lists.loadFailedTitle')");
    // ...and the plain empty copy is the LAST arm, after the failure one.
    const emptyCopyAt = body.indexOf('t("net.lists.empty")');
    expect(emptyCopyAt).toBeGreaterThan(failedAt);
    expect(body.indexOf('v-else')).toBeGreaterThan(body.indexOf('v-if="loading"'));
    // The whole lane rides in the rows' inset — full-bleed bars would be
    // cut by the card's rounded corners (R12: the sibling view's lane was
    // pinned while this one walked back in silently).
    // MUT:lists-inset-lane — unwrapping the lane reddens this.
    const laneAt = body.indexOf('class="ay-card-loading"');
    expect(laneAt).toBeGreaterThan(0);
    expect(laneAt).toBeLessThan(body.indexOf("<HkSkeletonList"));

    // BOTH rule cards share this slot shape — the switches card's own
    // #empty sits further down and needs its own scoped check (R13: the
    // rules window never reaches it, so unwrapping that lane was green).
    // MUT:lists-switches-inset-lane — unwrapping the switches lane
    // reddens this.
    const switchesEmptyAt = source.indexOf("<template #empty>", emptyAt + 1);
    expect(switchesEmptyAt).toBeGreaterThan(emptyAt);
    const switchesBody = source.slice(switchesEmptyAt, switchesEmptyAt + 300);
    const switchesLaneAt = switchesBody.indexOf('class="ay-card-loading"');
    expect(switchesLaneAt).toBeGreaterThan(0);
    const switchesSkeletonAt = switchesBody.indexOf("<HkSkeletonList");
    expect(switchesSkeletonAt).toBeGreaterThan(switchesLaneAt);
    expect(switchesBody).toContain(':count="SWITCHES.length"');
  });

  it("the load records its own failure", () => {
    // MUT:lists-failure-flag — removing the flag's set or reset reddens
    // this.
    const loadAt = source.indexOf("async function load");
    const loadBody = source.slice(loadAt, loadAt + 900);
    expect(loadBody).toContain("loadFailed.value = false;");
    expect(loadBody).toContain("loadFailed.value = true;");
  });
});
