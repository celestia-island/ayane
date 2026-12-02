import { createApp } from "vue";
import { createRouter, createWebHistory } from "vue-router";
import { MODULE_PAGES } from "./lib/modules";

import "@celestia-island/hikari/styles/index.scss";
// The theme engine: emits the --color-* token sheet every hikari component
// reads. Without initTheme() the tokens are undefined and components fall
// back to light defaults (the un-themed gray-card / white-band renders).
import {
  createErrorReporting,
  initTheme,
  installHkTooltipBridge,
  setLocale,
} from "@celestia-island/hikari";

import { locale as appLocale } from "./lib/i18n";
import { loginRedirect } from "./lib/loginRedirect";

import App from "./App.vue";

initTheme();
// Native `title` tooltips upgrade to the house tooltip document-wide (the
// bridge reads `title=` wherever it appears — today the globe's visitor
// tags and region chips, tomorrow any call site — with zero per-component
// wiring). Installing once at boot; idempotent per document.
installHkTooltipBridge();
// Dark-first SEED: the mail surface reads best dark, but the choice is the
// user's — the theme panel (HkThemePanelContent) owns `hikari-theme-mode`
// from its first change, and this pin must never override it again.
if (!localStorage.getItem("hikari-theme-mode")) {
  localStorage.setItem("hikari-theme-mode", "dark");
}
const bootMode = localStorage.getItem("hikari-theme-mode") ?? "dark";
document.documentElement.setAttribute("data-mode", bootMode);
// hikari's own strings (Sign in / Password / …) follow the locale.
void setLocale(appLocale());

/** Each module page's modules, first one first: an unknown segment in the
 *  address falls back to the first (the page's landing module). */
const MODULE_FALLBACK: Record<string, readonly string[]> = Object.fromEntries(
  Object.entries(MODULE_PAGES).map(([pattern, page]) => [
    pattern,
    page.modules.map((m) => m.value),
  ]),
);

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: "/login", component: () => import("./views/LoginView.vue") },
    {
      path: "/",
      component: () => import("./layouts/ShellLayout.tsx"),
      children: [
        { path: "", redirect: "/inbox" },
        // Every mailbox is its own route: the URL carries the folder, not an
        // IMAP enumeration in a query string. The wire name (INBOX/Sent/…)
        // stays a route-prop concern and never reaches the address bar.
        { path: "inbox", component: () => import("./views/InboxView.tsx"), props: { mailbox: "INBOX" } },
        { path: "starred", component: () => import("./views/InboxView.tsx"), props: { mailbox: "Starred" } },
        { path: "sent", component: () => import("./views/InboxView.tsx"), props: { mailbox: "Sent" } },
        { path: "drafts", component: () => import("./views/InboxView.tsx"), props: { mailbox: "Drafts" } },
        { path: "trash", component: () => import("./views/InboxView.tsx"), props: { mailbox: "Trash" } },
        {
          path: "read/:box/:uid",
          component: () => import("./views/ReadView.vue"),
          props: (route) => {
            // The id is the maildir file name; `Number()` here would turn it
            // into NaN and every open message would 404 against the reader.
            const FOLDER_BY_KEY: Record<string, string> = {
              inbox: "INBOX",
              starred: "Starred",
              sent: "Sent",
              drafts: "Drafts",
              trash: "Trash",
            };
            const key = String(route.params.box || "inbox").toLowerCase();
            return {
              uid: decodeURIComponent(String(route.params.uid)),
              mailbox: FOLDER_BY_KEY[key] ?? "INBOX",
            };
          },
        },
        { path: "compose", component: () => import("./views/ComposeView.vue") },
        // Linked sign-ins: the one place a provider identity is linked to
        // (or unlinked from) the signed-in mailbox.
        { path: "account", component: () => import("./views/AccountView.vue") },
        // The three multi-module pages carry their module as a path SEGMENT
        // (the bottom dock switches it): a refresh or a deep link lands on
        // the module directly, and the sidebar highlights by page prefix.
        // The bare paths stay as redirects, so the links from before the
        // split keep working and land on the page's first module. Anything
        // but a known module name reads as that first module (each view's
        // own fallback).
        { path: "admin", redirect: "/admin/accounts" },
        { path: "admin/:module", component: () => import("./views/UsersView.vue") },
        { path: "net-cert", redirect: "/net-cert/tls" },
        { path: "net-cert/:module", component: () => import("./views/NetCertView.tsx") },
        { path: "net-traffic", redirect: "/net-traffic/dashboard" },
        { path: "net-traffic/:module", component: () => import("./views/NetTrafficView.tsx") },

        { path: "net-lists", component: () => import("./views/NetListsView.vue") },
        { path: "net-audit", component: () => import("./views/NetAuditView.tsx") },
        { path: "net-mcp", component: () => import("./views/NetMcpView.vue") },
        // The catch-all stays LAST: vue-router scores paths (static beats
        // splat) so placement is not load-bearing today, but reading the
        // table bottom-up keeps the "unknown falls through to here" intent
        // obvious. No route falls through to a blank page: an unknown path
        // lands on the mailbox (the auth guard sends an unauthenticated
        // visitor to the sign-in, which is where they were heading anyway).
        { path: "/:pathMatch(.*)*", redirect: "/" },
      ],
    },
  ],
});

router.beforeEach((to) => {
  // Legacy deep links from before every mailbox had its own route: the old
  // read shape was /read/:uid?box=Sent (folder AND uid both in play — the
  // uid must travel to the new three-segment shape, not be dropped onto the
  // folder list), and the old list shape was /inbox?box=Sent.
  const FOLDERS = new Set(["inbox", "starred", "sent", "drafts", "trash"]);
  const legacyRead = to.path.match(/^\/read\/([^/]+)$/);
  if (legacyRead) {
    const rawBox = typeof to.query.box === "string" ? to.query.box.toLowerCase() : "";
    const folder = FOLDERS.has(rawBox) ? rawBox : "inbox";
    return { path: `/read/${folder}/${legacyRead[1]}`, query: {} };
  }
  const legacyBox = typeof to.query.box === "string" ? to.query.box.toLowerCase() : "";
  if (legacyBox && FOLDERS.has(legacyBox) && legacyBox !== "inbox") {
    return { path: `/${legacyBox}`, query: {} };
  }
  // Route matching ignores case, the views do not: they compare the module
  // segment as a string, so `/net-cert/DNS` would render the TLS module
  // under an address that names DNS. The segment lands lower-cased instead.
  // The address is rebuilt from the matched record's pattern (never by
  // trimming the typed path, whose segment may be percent-encoded).
  const module = to.params.module;
  const pattern = to.matched[to.matched.length - 1]?.path ?? "";
  if (typeof module === "string" && pattern.includes(":module")) {
    // Two normalisations, both rebuilding the address from the matched
    // record's PATTERN (never by trimming the typed path, whose segment
    // may be percent-encoded):
    //  - an unknown segment falls back to the page's first module, so a
    //    dead address never stays in the bar showing a page it does not
    //    name (and the dock's already-selected pill is never a dead press);
    //  - a known segment lands lower-cased (route matching ignores case,
    //    the views compare strings).
    const known = MODULE_FALLBACK[pattern] ?? [];
    const wanted = known.length > 0 && !known.includes(module.toLowerCase())
      ? known[0]
      : module.toLowerCase();
    if (wanted !== module) {
      return {
        path: pattern.replace(/:module(\([^)]*\))?[+*?]?/, wanted),
        query: to.query,
        hash: to.hash,
        replace: true,
      };
    }
  }
  // The sign-in carries the address the visitor asked for (query and hash
  // included), so the hand-off brings them back to it instead of the
  // inbox. Guards run on the location AFTER record redirects, so a bare
  // `/net-traffic` is already `/net-traffic/dashboard` here.
  if (to.path !== "/login" && !localStorage.getItem("ayane.session")) {
    return loginRedirect(to.fullPath);
  }
});

const app = createApp(App);
// The family error landing, installed BEFORE mount: on install it reads the
// `hk-server-error` island the server injects into index.html when the
// navigation itself failed (the OAuth callback, a revoked link, a gateway
// 502) and raises the unified card at the real HTTP status; afterwards it
// catches what crashes the running app. Mounting first would paint the
// normal shell and bury the server's verdict.
app.use(createErrorReporting());
app.use(router);
app.mount("#app");