/**
 * The page-chrome affordances — ayane's thin slice of the family grammar
 * (hikari docs, design/page-chrome.md, + chest `useActionBar`'s SLOT_RANK):
 *
 *  - a page's primary CREATE action is the "+" icon button in the app
 *    header's top-right cluster (Create slot, leftmost), NEVER a button in
 *    the page body — and the fill-in form it opens is the page's own
 *    HkAdaptiveDialog secondary window (2026-12-01 user direction: every
 *    data-entry form lives in a secondary window; nothing expands inline);
 *  - geometry rides `useChromeActionSize` so the whole cluster reads as
 *    one row of chrome;
 *  - registration dies with the page's scope (hikari's own dispose), so a
 *    page without a create action simply shows no plus.
 */

import { h, type Component, type Ref } from "vue";
import { Plus } from "lucide-vue-next";

import { HkIconButton, useActionBar, useChromeActionSize } from "@celestia-island/hikari";

/** Registers the page's "+" (Create slot) in the app header's action
 *  cluster. `label` is the accessible name + tooltip (what an in-page
 *  button used to print); `onCreate` opens the page's own dialog. */
export function usePageCreateAction(options: {
  label: string | (() => string);
  onCreate: () => unknown;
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
    return [
      h(HkIconButton, { variant: "ghost", size: chromeSize.value, disabled, "aria-label": label, title: label }, {
        default: () => h(Plus, { size: 16, "aria-hidden": "true" }),
      }),
    ];
  }, "create");
}

/** Registers a secondary-window opener (Window slot): header chrome whose
 *  click opens a dialog holding content the page must NOT expand inline.
 *  The glyph is the caller's (the slot grammar renders it after refresh). */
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
