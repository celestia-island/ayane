import { describe, expect, it } from "vitest";

import { loginRedirect, unlockRedirect } from "./loginRedirect";

/** A deep link with everything an address can carry: path, query, hash. */
const DEEP_LINK = "/net-traffic/dashboard?range=24h#peers";

/** The bare sign-in page: no `returnTo` at all. */
const BARE = "/login";

describe("loginRedirect — the guard's answer for an anonymous visitor", () => {
  it("sends them to the sign-in page carrying the address they asked for", () => {
    // The asked-for address always travels as `returnTo`; a bare `/login`
    // here is the owner's report (sign in, land on the inbox).
    // MUT:drop-query
    expect(loginRedirect("/settings/general?tab=x")).toEqual({
      path: "/login",
      query: { returnTo: "/settings/general?tab=x" },
    });
  });

  it("keeps the whole address — query and hash included", () => {
    // MUT:drop-query
    expect(loginRedirect(DEEP_LINK)).toEqual({ path: "/login", query: { returnTo: DEEP_LINK } });
    // A maildir-shaped read address (percent-encoded, flagged) travels as is.
    expect(loginRedirect("/read/inbox/abc%3A2,S")).toEqual({
      path: "/login",
      query: { returnTo: "/read/inbox/abc%3A2,S" },
    });
  });

  it("keeps BOTH the query and the hash — the hash half has no server-side pin", () => {
    // The Rust test pins `safe_return_to("/inbox?box=Sent")`: the query
    // half only. The hash survives here or nowhere — the whole address
    // always travels, `#msg-7` included.
    // MUT:drop-query
    expect(loginRedirect("/inbox?box=Sent#msg-7")).toEqual({
      path: "/login",
      query: { returnTo: "/inbox?box=Sent#msg-7" },
    });
  });

  it("names the bare sign-in page when the address is the sign-in page itself", () => {
    // A carried `/login` would land the hand-off on the sign-in page again,
    // now signed in, with nowhere left to go: the sign-in page never names
    // itself. The router matches the route case-insensitively and with an
    // optional trailing slash; so does this.
    // MUT:drop-loop-guard
    const own = ["/login", "/login/", "/Login", "/LOGIN/?x", "/login?returnTo=/inbox", "/login#top", "/login/?unlock=1"];
    for (const address of own) expect(loginRedirect(address), address).toBe(BARE);
  });

  it("names the bare sign-in page for an address that is not a same-origin path", () => {
    // The backslash cases are the ones a hand-rolled check forgets: a
    // backslash reads as a slash, so `/` + `\` + host leaves the origin, and
    // the shared validator never admits one — nor an absolute or
    // protocol-relative address, nor the bare root.
    // MUT:accept-backslash
    const foreign = ["https://evil.example/", "//evil.example/", "/\\evil.example/", "/inbox\\..\\evil", "inbox", "/"];
    for (const address of foreign) expect(loginRedirect(address), address).toBe(BARE);
  });

  it("refuses control and format characters, as the shared validator does", () => {
    // MUT:accept-backslash — the weakened check lost these too.
    expect(loginRedirect("/inbox\n")).toBe(BARE);
    expect(loginRedirect("/in\u200bbox")).toBe(BARE);
    expect(loginRedirect("/inbox\u2028")).toBe(BARE);
  });

  it("is a loop guard, not a word match — only the PATH part naming the page is refused", () => {
    // A query value is content, not an address…
    expect(loginRedirect("/compose?to=login")).toEqual({ path: "/login", query: { returnTo: "/compose?to=login" } });
    // …and a path that merely STARTS with the word is another page.
    // MUT:drop-query
    expect(loginRedirect("/loginx")).toEqual({ path: "/login", query: { returnTo: "/loginx" } });
  });
});

describe("unlockRedirect — the mailbox-unlock card's address", () => {
  it("opens the unlock card carrying the page the person came from", () => {
    expect(unlockRedirect("/account")).toEqual({ path: "/login", query: { unlock: "1", returnTo: "/account" } });
    expect(unlockRedirect(DEEP_LINK)).toEqual({ path: "/login", query: { unlock: "1", returnTo: DEEP_LINK } });
  });

  it("still opens the card, without a returnTo, for an address that cannot travel", () => {
    // `/login` never names itself; a backslash address never travels.
    // MUT:drop-loop-guard MUT:accept-backslash
    for (const address of ["/login", "https://evil.example/", "/\\evil.example/"]) {
      expect(unlockRedirect(address), address).toEqual({ path: "/login", query: { unlock: "1" } });
    }
  });
});
