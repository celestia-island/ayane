/**
 * The net lists' settled-empty state is explicit, never a skeleton.
 *
 * Same 2026-12-04 user report as the account page's roster: an empty
 * deny/allow list used to render the skeleton forever, because the
 * skeleton was the EMPTY slot — a state that never resolves for a list
 * with zero rules. The skeleton is now the loading lane only; the
 * settled answer is the family's empty-state panel (hikari's universal
 * placeholder — 2026-12-05: the bare text line retired family-wide).
 *
 * MUT:lists-empty-is-explicit — removing the `v-if="loading"` split (or
 * downgrading the settled arm back to a bare text line) reddens this.
 */
import { describe, expect, it } from "vitest";

import viewSource from "./NetListsView.vue?raw";

/** HTML comments stripped: the assertions read the rendered shape. */
const source = viewSource.replace(/<!--[\s\S]*?-->/g, "");

describe("the rules list's empty slot", () => {
  it("skeleton while loading, failure state on a refused read, panel when settled-empty", () => {
    const emptyAt = source.indexOf("<template #empty>", source.indexOf("v-for=\"rule in rules"));
    expect(emptyAt).toBeGreaterThan(0);
    // The slot's OWN extent (up to its closing </template>), not a fixed
    // window: a fixed 700-char slice spilled into the neighbouring
    // switches section, so a legitimate <p> added THERE would redden a
    // correct view (R1 finding — false-positive pin). Every slot-content
    // assertion reads this bounded slice; the switches card keeps its own
    // scoped check below.
    const slotEnd = source.indexOf("</template>", emptyAt);
    expect(slotEnd).toBeGreaterThan(emptyAt);
    const body = source.slice(emptyAt, slotEnd);
    expect(body).toContain('v-if="loading"');
    expect(body).toContain("<HkSkeletonList");
    // The settled-empty arm is the family's empty-state panel (hikari's
    // universal placeholder), not a bare text line — every "nothing here
    // yet" lane in the webui rides that panel.
    // MUT:lists-empty-is-hikari-panel — swapping the panel for a bare
    // text line reddens this.
    expect(body).toContain("<HkEmptyState");
    expect(body).not.toContain("<p");
    // Attribute-bound expressions quote the key with single quotes.
    expect(body).toContain("t('net.lists.empty')");
    // A refused read is an unknown answer, never the empty copy — the
    // deny list's emptiness is a security-relevant fact (R9).
    // MUT:lists-refusal-not-a-fact — collapsing the failure branch into
    // the empty copy reddens this.
    const failedAt = body.indexOf('v-else-if="loadFailed"');
    expect(failedAt).toBeGreaterThan(body.indexOf('v-if="loading"'));
    expect(body).toContain("t('net.lists.loadFailedTitle')");
    // ...and the settled-empty panel is the LAST arm, after the failure one.
    const emptyCopyAt = body.indexOf("t('net.lists.empty')");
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
    // The switches slot's own extent too — the fixed +300 window was the
    // same false-positive species as the rules slot's (B-R2 S2): a legit
    // longer lane redden a correct view.
    const switchesSlotEnd = source.indexOf("</template>", switchesEmptyAt);
    expect(switchesSlotEnd).toBeGreaterThan(switchesEmptyAt);
    const switchesBody = source.slice(switchesEmptyAt, switchesSlotEnd);
    const switchesLaneAt = switchesBody.indexOf('class="ay-card-loading"');
    expect(switchesLaneAt).toBeGreaterThan(0);
    const switchesSkeletonAt = switchesBody.indexOf("<HkSkeletonList");
    expect(switchesSkeletonAt).toBeGreaterThan(switchesLaneAt);
    expect(switchesBody).toContain(':count="SWITCHES.length"');
  });

  it("a good read lands the server's data (R19 finding)", () => {
    // MUT:lists-success-lands-data — replacing the success assignments
    // (a healthy deployment rendering "No rules yet") reddens this.
    const loadAt = source.indexOf("async function load");
    const loadBody = source.slice(loadAt, source.indexOf("onMounted(load)"));
    const tryEnd = loadBody.indexOf("} catch");
    const tryBody = loadBody.slice(0, tryEnd);
    expect(tryBody).toContain("rules.allowlist = result.allowlist;");
    expect(tryBody).toContain("rules.denylist = result.denylist;");
  });

  it("the load records its own failure", () => {
    // MUT:lists-failure-flag — removing the flag's set or reset reddens
    // this.
    const loadAt = source.indexOf("async function load");
    // Element-scoped: the whole function, to the mount call that follows
    // it (a fixed-width window broke when R17's fix grew the body — the
    // fragility R15 recorded, now fixed).
    const loadBody = source.slice(loadAt, source.indexOf("onMounted(load)"));
    expect(loadBody).toContain("loadFailed.value = false;");
    expect(loadBody).toContain("loadFailed.value = true;");
    // MUT:lists-failure-clears-rows — the refusal also clears the data:
    // stale rules posing as a fresh answer would keep the failure state
    // unreachable (R17 — the precedence fix). The clears are pinned
    // inside the catch slice, severally (R19: a decoy in the try block
    // satisfied a loadBody-wide check; this view has no NotConfigured
    // arm — that anchor belongs to AccountView's roster loader).
    const catchStart = loadBody.indexOf("} catch");
    expect(catchStart).toBeGreaterThan(0);
    const catchBody = loadBody.slice(catchStart, loadBody.indexOf("} finally"));
    expect(catchBody).toContain("rules.allowlist = [];");
    expect(catchBody).toContain("rules.denylist = [];");
    expect(catchBody).toContain("variants[key] = false;");
  });

  it("a refused read wins over stale rows in BOTH cards (R17 precedence)", () => {
    // The switches card's rows are static, so without a template gate
    // they would render cleared positions as facts while the failure
    // state sat unreachable in a slot that can never fire.
    // The switches card's own gate is the ONLY occurrence of the full
    // gate string, sitting between the two cards. The previous anchor —
    // lastIndexOf from the v-for — fell back to the RULES card's bare
    // `v-if="!loading"` the moment the switches gate lost its loadFailed
    // term, so a refused read would have rendered the four switch
    // positions as facts again with the pin reading green (C-R1's S1:
    // the pin was the defect, not the template).
    // MUT:lists-switches-precedence — dropping the loadFailed term from
    // the switches gate (the full string disappears), restructuring it,
    // or removing the switches failure arm reddens this.
    const switchesAt = source.indexOf('v-for="row in SWITCHES"');
    expect(switchesAt).toBeGreaterThan(0);
    const rulesGateAt = source.indexOf('v-if="!loading"');
    expect(rulesGateAt).toBeGreaterThan(0);
    const swGateAt = source.indexOf('v-if="!loading && !loadFailed"');
    expect(swGateAt).toBeGreaterThan(rulesGateAt);
    expect(swGateAt).toBeLessThan(switchesAt);
    const switchesEmptyAt = source.indexOf("<template #empty>", switchesAt);
    expect(switchesEmptyAt).toBeGreaterThan(switchesAt);
    // The slot's own extent (B-R2 S2: the fixed +600 window kept the
    // false-positive species alive here — a legit <p> in the switches
    // slot reddened a correct view). The first </template> closes this
    // slot while its arms stay flat; a nested-template arm would need a
    // depth-aware extent.
    const switchesSlotEnd = source.indexOf("</template>", switchesEmptyAt);
    expect(switchesSlotEnd).toBeGreaterThan(switchesEmptyAt);
    const switchesBody = source.slice(switchesEmptyAt, switchesSlotEnd);
    expect(switchesBody).toContain('v-else-if="loadFailed"');
    expect(switchesBody).toContain("t('net.lists.loadFailedTitle')");
  });
});
