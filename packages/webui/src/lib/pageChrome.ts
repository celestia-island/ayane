/**
 * The page-chrome affordances — ayane's thin slice of the family grammar
 * (hikari docs, design/page-chrome.md, + hikari `useActionBar`'s SLOT_RANK):
 *
 *  - a page's primary CREATE action is the SOLID, LABELLED button in the
 *    app header's top-right cluster (Create slot, leftmost), NEVER a button
 *    in the page body — and the fill-in form it opens is the page's own
 *    HkAdaptiveDialog secondary window (2026-12-01 user direction: every
 *    data-entry form lives in a secondary window; nothing expands inline);
 *  - the create button IS hikari's `usePageCreateAction` (2026-12-03
 *    ruling): the family owns the shape — primary/sm + plus glyph + the
 *    visible title — so this module only names the label and the opener.
 *    It used to hand-roll a ghost `HkIconButton` with a bare plus here,
 *    which is exactly the affordance the ruling retired (the glyph alone
 *    was the accessible name's only visible carrier);
 *  - geometry rides `useChromeActionSize` so the whole cluster reads as
 *    one row of chrome, and the filler between the canonical slots and the
 *    shell's own gear item is an `HkIconButton` squared to the same rung;
 *  - there is no refresh affordance anywhere: a list page keeps itself
 *    current through `useAutoRefresh` and the bottom-left status light
 *    turns yellow when its data falls behind. A page that opts out of
 *    polling shows what it loaded once and does not pretend to be live;
 *  - registration dies with the page's scope (hikari's own dispose), so a
 *    page without a create action simply shows no plus.
 */

import { computed, h, provide, ref, type Component, type Ref } from "vue";

import {
  HkIconButton,
  HK_CONNECTION_PROBE,
  useActionBar,
  useChromeActionSize,
  usePageCreateAction as useHikariPageCreateAction,
  type ProbeResult,
  type UsePageCreateActionOptions,
} from "@celestia-island/hikari";
import { rpc } from "./rpc";

/**
 * The client's latest round trip as a reactive reading. The footer's status
 * light reads it through a computed, which tracks a ref but not a plain
 * field - so the client's `onLatency` report is folded into a ref here (the
 * transport itself stays free of any reactivity). Module-level: one client,
 * one reading; seeded from the client's current value so a late subscriber
 * does not start blind.
 */
export const rpcLatency = ref<number | null>(rpc.latencyMs);
rpc.onLatency = (ms) => {
  rpcLatency.value = ms;
};

/** The create registration as a page hands it over: the family's own
 *  options, unchanged — `label` is now the button's VISIBLE title (the
 *  accessible name is the same string), not just a tooltip. */
export type PageCreateActionOptions = UsePageCreateActionOptions;

/** Registers the page's create button in the app header's action cluster
 *  (Create slot, leftmost). `label` is the button's visible title;
 *  `onCreate` opens the page's own dialog. */
export function usePageCreateAction(options: PageCreateActionOptions): void {
  useHikariPageCreateAction(options);
}

/** Registers a secondary-window opener (Window slot): header chrome whose
 *  click opens a dialog holding content the page must NOT expand inline.
 *  The glyph is the caller's; the slot grammar seats the button after the
 *  canonical create/filter/search ranks. */
export function usePageWindowAction(options: {
  label: string | (() => string);
  icon: Component;
  onOpen: () => unknown;
  disabled?: Ref<boolean> | (() => boolean);
  visible?: () => boolean;
}): void {
  const bar = useActionBar();
  const chromeSize = useChromeActionSize();
  bar.setActions(() => {
    if (options.visible?.() === false) return [];
    const disabled = options.disabled
      ? typeof options.disabled === "function"
        ? options.disabled()
        : options.disabled.value
      : false;
    const label = typeof options.label === "function" ? options.label() : options.label;
    const Icon = options.icon;
    return [
      h(HkIconButton, { variant: "ghost", size: chromeSize.value, disabled, "aria-label": label, title: label }, {
        default: () => h(Icon, { size: 16, "aria-hidden": "true" }),
      }),
    ];
  }, "window");
}

/** The link's verdict as the family's status light reads it. `Connection
 *  state` is ayane's own RPC client's word ("connected" / "connecting" /
 *  "reconnecting" / anything else); the probe is the frozen shape hikari
 *  injects into HkConnectionStatus. */
export type PageChromeLinkState = "connected" | "connecting" | "reconnecting" | (string & {});

/**
 * The injected probe for one link reading: the verdict from the client's
 * state word, the round trip from its latest measurement. Same reading every
 * render, so a re-render cannot invent a retry counter the client never
 * reported.
 *
 * NO quality verdict is ever set (2026-12-28): hikari's
 * `deriveConnectionQuality` classifies the round trip with its own ladder
 * (<=120 excellent / <=350 good / <=900 fair / else poor) only when the probe
 * supplies none, and a poor one turns the light YELLOW "degraded" instead of
 * green. A link that is not connected has no round trip, so a stale one from
 * the dead link never reaches the fresh lane.
 */
export function pageChromeProbe(
  state: PageChromeLinkState,
  latencyMs: number | null = null,
): ProbeResult {
  const verdict: ProbeResult["state"] =
    state === "connected"
      ? "connected"
      : state === "reconnecting"
        ? "reconnecting"
        : state === "connecting"
          ? "connecting"
          : "disconnected";
  return {
    connected: verdict === "connected",
    state: verdict,
    // ayane's transport is the family's websocket RPC client.
    transportTier: "ws",
    tier: "ws",
    latencyMs: verdict === "connected" ? latencyMs : null,
    attemptNumber: 0,
    retryCount: 0,
    retryTotal: 0,
    countdown: 0,
  };
}

/** The shell's read channels, claimed once per shell: the connection
 *  probe the footer's status light injects. The probe shape is derived
 *  per subscription, so the light follows the link without the shell
 *  re-providing anything; `retryNow` is what a click on a non-green light
 *  runs (the buried-client reconnect — never beside it as a second
 *  recovery button).
 *
 *  The action BAR is deliberately NOT provided here: `HkAdminShell` (and
 *  `HkFaceShell` under it) already provides one, and Vue resolves an
 *  injection to the NEAREST provider — a bar provided at this level would
 *  sit ABOVE the shell's and never reach the header cluster or the pages
 *  inside it. The shell's own gear and a page's create button therefore
 *  share the shell's bar because the shell provides a single one, not
 *  because this composable makes a second. */
export function usePageChrome(
  state: Ref<PageChromeLinkState>,
  retryNow: () => void,
  latencyMs: Ref<number | null> = rpcLatency,
): void {
  // Both inputs are refs: the client reports a new round trip on every
  // answered call without a state transition, and a computed over a plain
  // field would freeze the reading at its first evaluation.
  provide(HK_CONNECTION_PROBE, {
    result: computed(() => pageChromeProbe(state.value, latencyMs.value)),
    retryNow,
  });
}
