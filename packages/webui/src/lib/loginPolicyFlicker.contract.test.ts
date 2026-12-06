/**
 * The channel strip must not undo the visitor's choice.
 *
 * 2026-12-03 user report: clicking the Celestia tab flipped the strip
 * back to the mailbox card before the redirect — the login-policy watch
 * overwrote `channel` unconditionally when the policy flight settled
 * (which, since the probe is kicked at import time, is exactly the
 * moment a click lands).
 *
 * MUT:policy-watch-no-touched-guard — deleting the `channelTouched`
 * early-return reddens this: the watcher must stop overriding once the
 * visitor has picked a channel themselves.
 */
import { describe, expect, it } from "vitest";
import ts from "typescript";

import viewSource from "../views/LoginView.tsx?raw";

/** The whole component source with comments blanked (the house idiom —
 *  a `.tsx` file IS a TS source file, so the parser reads it whole; no
 *  SFC block extraction). */
const sfc = (() => {
  const sf = ts.createSourceFile(
    "LoginView.tsx",
    viewSource,
    ts.ScriptTarget.Latest,
    false,
    ts.ScriptKind.TSX,
  );
  const ranges: Array<[number, number]> = [];
  const walk = (node: ts.Node): void => {
    if (node.kind >= ts.SyntaxKind.FirstTriviaToken && node.kind <= ts.SyntaxKind.LastTriviaToken) {
      ranges.push([node.getStart(sf), node.getEnd()]);
    }
    ts.forEachChild(node, walk);
  };
  ts.forEachChild(sf, walk);
  ranges.sort((a, b) => a[0] - b[0]);
  let out = "";
  let copied = 0;
  for (const [start, end] of ranges) {
    if (start < copied) continue;
    out += viewSource.slice(copied, start) + " ".repeat(end - start);
    copied = end;
  }
  return out + viewSource.slice(copied);
})();

describe("the channel strip keeps the visitor's choice", () => {
  it("the policy watch defers to a visitor's own selection", () => {
    // The guard must be the FIRST thing the watcher checks.
    const watchAt = sfc.indexOf("watch(loginPolicy");
    const guardAt = sfc.indexOf("if (channelTouched.value) return;");
    const setAt = sfc.indexOf("channel.value = plan.defaultChannel");
    expect(watchAt).toBeGreaterThan(0);
    expect(guardAt).toBeGreaterThan(watchAt);
    expect(setAt).toBeGreaterThan(guardAt);
    // And the choice marker is set on the sso click (searched FROM the
    // handler: the tab-pick handler below also sets the marker).
    const clickAt = sfc.indexOf("function onSsoClick");
    const touchAt = sfc.indexOf("channelTouched.value = true;", clickAt);
    expect(clickAt).toBeGreaterThan(0);
    expect(touchAt).toBeGreaterThan(clickAt);
  });

  it("a tab pick routes through the choice marker, not a bare v-model", () => {
    // 2026-12-06 user report: on a fresh (warm-cache) load the strip
    // paints before the policy flight settles, and a Celestia TAB click
    // written straight into `channel` by `v-model` bypassed the marker —
    // the settling flight snapped the strip back to the mailbox card and
    // the visitor had to click twice. The strip must bind one-way and
    // route its update through the marking handler.
    // MUT:tab-pick-bypasses-marker — dropping the marking line from
    // `onChannelPick`, or restoring a bare `v-model="channel"`, reddens
    // this test (both mutations measured 2026-12-06, one failed each).
    expect(viewSource).not.toMatch(/v-model="channel"/);
    expect(viewSource).toContain("modelValue={channel.value}");
    expect(viewSource).toContain("onUpdate:modelValue={onChannelPick}");
    // The handler marks the choice BEFORE assigning it, so a flight
    // settling in the same window reads the marker.
    const pickAt = sfc.indexOf("function onChannelPick");
    const pickTouchAt = sfc.indexOf("channelTouched.value = true;", pickAt);
    const pickSetAt = sfc.indexOf("channel.value = key;", pickAt);
    expect(pickAt).toBeGreaterThan(0);
    expect(pickTouchAt).toBeGreaterThan(pickAt);
    expect(pickSetAt).toBeGreaterThan(pickTouchAt);
  });
});
