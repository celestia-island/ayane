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
 * MUT:lists-empty-is-explicit — removing the `loading` guard on the rows
 * (or downgrading the settled arm back to a bare text line) reddens
 * this.
 *
 * CONVERSION (the `.vue` SFC became the `.tsx` render-function
 * component): the pins used to read the template as flat text and find
 * a slot by `indexOf("<template #empty>")`. A render function has no
 * template, so every anchor was re-targeted to the JSX form that owns
 * the same lane, and comments are blanked first (the SFC's `<!-- -->`
 * strip is the house blanker's job now — a token that survives only in
 * a comment must not satisfy a pin):
 *
 *   <template v-if="!loading">  →  default: () => !loading.value ? (
 *   <template #empty>           →  empty: () => (
 *   v-if="loading"              →  loading.value ? (
 *   v-else-if="loadFailed"      →  ) : loadFailed.value ? (
 *   v-else                      →  ) : (
 *   v-for="rule in rules…"      →  rules[list.key].map((rule) =>
 *   v-for="row in SWITCHES"     →  SWITCHES.map((row) =>
 *   :count="SWITCHES.length"    →  count={SWITCHES.length}
 *
 * The slot's own EXTENT is now the `empty: () => ( … ),` FUNCTION, read
 * by brace matching from its opening paren to the balanced close — the
 * `.tsx` analogue of the old "up to its closing </template>" slice, and
 * it survives growth for the same reason.
 */
import { describe, expect, it } from "vitest";

import { blankComments } from "../lib/commentBlank";
import viewSource from "./NetListsView.tsx?raw";

/** Comments blanked (length-preserving): the assertions read the
 *  rendered shape, never a comment. */
const source = blankComments("NetListsView.tsx", viewSource);

/** The stretch of `source` from `at` to the close that balances the
 *  `{`/`(`/`[` it sits in — the JSX analogue of "this slot's own
 *  extent". Bracket types are tracked together because a slot body mixes
 *  them (an arrow's `(` wrapping a JSX `{…}` attribute). */
function balancedFrom(at: number): string {
  let depth = 0;
  for (let i = at; i < source.length; i += 1) {
    const ch = source[i];
    if (ch === "(" || ch === "{" || ch === "[") depth += 1;
    else if (ch === ")" || ch === "}" || ch === "]") {
      depth -= 1;
      if (depth === 0) return source.slice(at, i + 1);
    }
  }
  return source.slice(at);
}

/** Every `empty: () => (` slot in source order, each cut to its own
 *  extent. The rules card's slot is the first, the switches card's the
 *  second (the switches card's needs its own scoped check — R13: the
 *  rules window never reaches it, so unwrapping that lane was green). */
function emptySlots(): string[] {
  const slots: string[] = [];
  for (const match of source.matchAll(/empty: \(\) => \(/g)) {
    slots.push(balancedFrom(match.index! + match[0].length - 1));
  }
  return slots;
}

describe("the rules list's empty slot", () => {
  it("skeleton while loading, failure state on a refused read, panel when settled-empty", () => {
    // The card's own default slot is the rules rows' lane; it gates on
    // the load having finished (the skeleton owns the other half).
    const rulesRowsAt = source.indexOf("rules[list.key].map((rule) =>");
    expect(rulesRowsAt).toBeGreaterThan(0);
    const rowsGateAt = source.indexOf("default: () =>", rulesRowsAt - 400);
    expect(rowsGateAt).toBeGreaterThan(0);
    expect(rowsGateAt).toBeLessThan(rulesRowsAt);
    const rowsGate = source.slice(rowsGateAt, rulesRowsAt);
    expect(rowsGate).toContain("!loading.value");

    const slots = emptySlots();
    expect(slots.length).toBeGreaterThanOrEqual(2);
    // The slot's OWN extent (R1 finding — false-positive pin): every
    // slot-content assertion reads this bounded slice.
    const body = slots[0];
    expect(body).toContain("loading.value ? (");
    expect(body).toContain("<HkSkeletonList");
    // The settled-empty arm is the family's empty-state panel (hikari's
    // universal placeholder), not a bare text line — every "nothing here
    // yet" lane in the webui rides that panel.
    // MUT:lists-empty-is-hikari-panel — swapping the panel for a bare
    // text line reddens this.
    expect(body).toContain("<HkEmptyState");
    expect(body).not.toContain("<p");
    // Attribute-bound expressions quote the key with double quotes in
    // JSX (a static attribute value cannot carry single quotes here).
    expect(body).toContain('t("net.lists.empty")');
    // A refused read is an unknown answer, never the empty copy — the
    // deny list's emptiness is a security-relevant fact (R9).
    // MUT:lists-refusal-not-a-fact — collapsing the failure branch into
    // the empty copy reddens this.
    const failedAt = body.indexOf("loadFailed.value ? (");
    expect(failedAt).toBeGreaterThan(body.indexOf("loading.value ? ("));
    expect(body).toContain('t("net.lists.loadFailedTitle")');
    // ...and the settled-empty panel is the LAST arm, after the failure one.
    const emptyCopyAt = body.indexOf('t("net.lists.empty")');
    expect(emptyCopyAt).toBeGreaterThan(failedAt);
    // The whole lane rides in the rows' inset — full-bleed bars would be
    // cut by the card's rounded corners (R12: the sibling view's lane was
    // pinned while this one walked back in silently).
    // MUT:lists-inset-lane — unwrapping the lane reddens this.
    const laneAt = body.indexOf('class="ay-card-loading"');
    expect(laneAt).toBeGreaterThan(0);
    expect(laneAt).toBeLessThan(body.indexOf("<HkSkeletonList"));

    // BOTH rule cards share this slot shape — the switches card's own
    // empty lane sits further down and needs its own scoped check (R13).
    // MUT:lists-switches-inset-lane — unwrapping the switches lane
    // reddens this.
    const switchesBody = slots[1];
    const switchesLaneAt = switchesBody.indexOf('class="ay-card-loading"');
    expect(switchesLaneAt).toBeGreaterThan(0);
    const switchesSkeletonAt = switchesBody.indexOf("<HkSkeletonList");
    expect(switchesSkeletonAt).toBeGreaterThan(switchesLaneAt);
    expect(switchesBody).toContain("count={SWITCHES.length}");
  });

  it("a good read lands the server's data (R19 finding)", () => {
    // MUT:lists-success-lands-data — replacing the success assignments
    // (a healthy deployment rendering "No rules yet") reddens this.
    const loadAt = source.indexOf("async function load()");
    const loadBody = source.slice(loadAt, source.indexOf("onMounted(load)"));
    const tryEnd = loadBody.indexOf("} catch");
    const tryBody = loadBody.slice(0, tryEnd);
    expect(tryBody).toContain("rules.allowlist = result.allowlist;");
    expect(tryBody).toContain("rules.denylist = result.denylist;");
  });

  it("the load records its own failure", () => {
    // MUT:lists-failure-flag — removing the flag's set or reset reddens
    // this.
    const loadAt = source.indexOf("async function load()");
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
    // The switches card's rows are static, so without a guard they would
    // render cleared positions as facts while the failure state sat
    // unreachable in a slot that can never fire.
    // The switches card's own gate is the ONLY occurrence of the full
    // gate expression, sitting between the two cards. The previous anchor
    // — lastIndexOf from the v-for — fell back to the RULES card's bare
    // `!loading` the moment the switches gate lost its loadFailed term,
    // so a refused read would have rendered the four switch positions as
    // facts again with the pin reading green (C-R1's S1: the pin was the
    // defect, not the template). In JSX the gate is one `&&` expression
    // and the dead-token form is the gate WITHOUT the loadFailed term.
    // MUT:lists-switches-precedence — dropping the loadFailed term from
    // the switches gate (the full string disappears), restructuring it,
    // or removing the switches failure arm reddens this.
    const switchesAt = source.indexOf("SWITCHES.map((row) =>");
    expect(switchesAt).toBeGreaterThan(0);
    const rulesGateAt = source.indexOf("!loading.value ? (");
    expect(rulesGateAt).toBeGreaterThan(0);
    const swGate = "!loading.value && !loadFailed.value";
    const swGateAt = source.indexOf(swGate);
    expect(swGateAt).toBeGreaterThan(rulesGateAt);
    expect(swGateAt).toBeLessThan(switchesAt);
    // The switches lane's own extent (B-R2 S2: the fixed +600 window kept
    // the false-positive species alive here — a legit longer lane
    // reddened a correct view).
    const switchesBody = emptySlots()[1];
    expect(switchesBody).toContain("loadFailed.value ? (");
    expect(switchesBody).toContain('t("net.lists.loadFailedTitle")');
  });
});
