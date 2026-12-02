import { hkIsSameOriginPath } from "@celestia-island/hikari";

/** The sign-in page's own address: its path part (before any query or
 *  hash) reads as `/login`, compared the way the router matches the route —
 *  case-insensitive, trailing slash optional. */
function isSignInPage(fullPath: string): boolean {
  return /^\/login\/?(?:[?#]|$)/i.test(fullPath);
}

/**
 * `fullPath` when a sign-in hand-off may bring the visitor back to it,
 * else `""` — the one rule every `returnTo` producer shares. A foreign
 * address never travels (`hkIsSameOriginPath` admits a same-origin path
 * only: no `//host`, no backslash, no control or format characters, not
 * the bare root), and the sign-in page never names itself: a carried
 * `/login` would land the hand-off on the sign-in page again, now signed
 * in, with nowhere left to go.
 */
function safeReturnTo(fullPath: string): string {
  return isSignInPage(fullPath) || !hkIsSameOriginPath(fullPath) ? "" : fullPath;
}

/** Where an anonymous visitor who asked for `fullPath` is sent: the
 *  sign-in page, carrying that address (query and hash intact) as
 *  `returnTo` so the sign-in brings them back to it — or the bare
 *  sign-in page when the address cannot travel (`safeReturnTo`). */
export function loginRedirect(fullPath: string): "/login" | { path: "/login"; query: { returnTo: string } } {
  const returnTo = safeReturnTo(fullPath);
  return returnTo === "" ? "/login" : { path: "/login", query: { returnTo } };
}

/** The mailbox-unlock card's address (`/login?unlock=1`), carrying the
 *  page the person came from as `returnTo` when it can travel: the unlock
 *  is a detour, and the landing goes back to where it started. */
export function unlockRedirect(
  fullPath: string,
): { path: "/login"; query: { unlock: "1" } | { unlock: "1"; returnTo: string } } {
  const returnTo = safeReturnTo(fullPath);
  return { path: "/login", query: returnTo === "" ? { unlock: "1" } : { unlock: "1", returnTo } };
}
