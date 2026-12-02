/**
 * The three call sites that carry an address into the sign-in flow —
 * source pins in the house shape (TrafficGlobe.contract). None of the
 * three can be observed from a unit test: importing `main.ts` mounts the
 * app, and the two unlock re-entries sit inside a shell and a page that
 * need a session to render. Each assertion reads the comment-stripped
 * source and requires the REAL call expression exactly once — a substring
 * a comment could satisfy is not a pin, and a second site is the other
 * regression this class produces.
 */
import { describe, expect, it } from "vitest";

import mainSource from "../main.ts?raw";
import shellSource from "../layouts/ShellLayout.tsx?raw";
import accountSource from "../views/AccountView.vue?raw";

/** The source with every comment removed: slash-slash lines, block
 *  comments and, for the Vue template, HTML comments too. Every assertion
 *  here is a claim about CODE, and a count satisfied by prose is not a
 *  pin at all. */
function stripped(raw: string): string {
  return raw
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/<!--[\s\S]*?-->/g, "")
    .split("\n")
    .filter((line) => !line.trim().startsWith("//"))
    .join("\n");
}

/** How many times `call` occurs in the comment-stripped `raw`. */
function callSites(raw: string, call: RegExp): number {
  return stripped(raw).match(call)?.length ?? 0;
}

describe("the sign-in flow's three call sites, in code (not comments)", () => {
  it("the auth guard answers an anonymous visitor with loginRedirect(to.fullPath)", () => {
    // A bare `/login` here is the owner's report: the asked-for address
    // always travels through this one call, and through nothing else.
    // MUT:call-site-main
    expect(callSites(mainSource, /\bloginRedirect\(\s*to\.fullPath\s*\)/g)).toBe(1);
  });

  it("the shell's locked-session re-entry hands route.fullPath to the unlock card", () => {
    // The page it leaves always travels; a bare `/login?unlock=1` would
    // land the unlock on the inbox.
    // MUT:call-site-shell
    expect(callSites(shellSource, /\bunlockRedirect\(\s*route\.fullPath\s*\)/g)).toBe(1);
  });

  it("the account page's unlock button hands route.fullPath to the unlock card", () => {
    // The button itself carries the address — a helper holding the call
    // while the button reverts is the shape this count refuses.
    // MUT:call-site-account
    expect(callSites(accountSource, /\bunlockRedirect\(\s*route\.fullPath\s*\)/g)).toBe(1);
  });
});
