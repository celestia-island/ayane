/** The four module pages, their modules in landing order, and their
 *  dock labels — the ONE table the router (unknown-segment fallback),
 *  the shell footer (the switcher pills) and the views (module from
 *  route) all read, so the three can never disagree. */

export const MODULE_PAGES = {
  "/net-cert/:module": {
    key: "net-cert",
    labelKey: "net.modules",
    modules: [
      { value: "tls", labelKey: "net.cert" },
      { value: "dns", labelKey: "admin.dns" },
      { value: "health", labelKey: "net.health" },
    ],
  },
  "/net-traffic/:module": {
    key: "net-traffic",
    labelKey: "net.modules",
    modules: [
      { value: "dashboard", labelKey: "net.dash.module" },
      { value: "inbound", labelKey: "net.traffic.in" },
      { value: "outbound", labelKey: "net.traffic.out" },
    ],
  },
  "/admin/:module": {
    key: "admin",
    labelKey: "admin.modules",
    modules: [
      { value: "accounts", labelKey: "admin.modules.accounts" },
      { value: "domains", labelKey: "admin.modules.domains" },
      { value: "dns", labelKey: "admin.modules.dns" },
      { value: "groups", labelKey: "admin.modules.groups" },
    ],
  },
} as const;

export type ModulePage = keyof typeof MODULE_PAGES;

/** The page key ("net-cert") for a path, or null. */
export function modulePageOf(path: string): ModulePage | null {
  const hit = (Object.keys(MODULE_PAGES) as ModulePage[]).find(
    (pattern) => path === `/${MODULE_PAGES[pattern].key}` || path.startsWith(`/${MODULE_PAGES[pattern].key}/`),
  );
  return hit ?? null;
}

/** The page's modules, first one first (the landing module). */
export function modulesOf(page: ModulePage): readonly { value: string; labelKey: string }[] {
  return MODULE_PAGES[page].modules;
}

/** The module segment for a path: the real one when known, else the
 *  page's landing module (an unknown segment never stays in the bar). */
export function moduleOf(path: string): string {
  const page = modulePageOf(path);
  if (!page) return "";
  const segment = path.split("/")[2] ?? "";
  return MODULE_PAGES[page].modules.some((m) => m.value === segment)
    ? segment
    : MODULE_PAGES[page].modules[0].value;
}
