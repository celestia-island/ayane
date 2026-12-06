/**
 * The auth surfaces read hikari's error table, and render inside hikari's
 * page shell.
 *
 * Two halves, both invisible to a behaviour test that only mounts the view
 * with a stubbed i18n layer:
 *
 *  1. **No second vocabulary.** `oauthErrorKey` (the app's own switch over
 *     `login.error.*`) is gone; both call sites that show a provider
 *     failure — the sign-in view's failed screen and the account page's
 *     link notice — go through hikari's `oauthErrorText`. Re-adding a
 *     local switch is the regression this pins.
 *  2. **No hand-rolled geometry.** The sign-in page used to be a
 *     `min-height: 100vh; display: flex; align-items: center` box of its
 *     own; it is now hikari's `HkAuthScreen` (whose stage centres
 *     structurally). A `100vh` centre coming back is the other regression.
 *
 * Both views are render-function components now (the `.vue` SFC parser
 * arm this file used to carry is gone with the last auth-surface
 * conversion — no auth view IS a `.vue` file anymore). A `.tsx` file IS a
 * TypeScript source file, so its comments are blanked with the TypeScript
 * parser first: a comment that merely SPELLS a call is not mistaken for
 * one.
 */
import { describe, expect, it } from "vitest";

import { blankComments } from "../lib/commentBlank";

import loginSource from "../views/LoginView.tsx?raw";
import accountSource from "../views/AccountView.tsx?raw";

interface Surface {
  name: string;
  script: string;
  template: string;
}

/**
 * A render-function component is ONE TS file: the "script" is the
 * comment-blanked whole, and the "template" is the comment-blanked JSX
 * from the shell tag onward — a comment spelling an anchor must not
 * satisfy the template pins.
 */
/** Blank COMMENTS only (delegates to the package's real blanker). */
function stripComments(name: string, text: string): string {
  return blankComments(name, text);
}

function surface(name: string, source: string): Surface {
  // Every auth surface is a `.tsx` render-function component: ONE TS file,
  // so the "script" is the comment-blanked whole and the "template" is the
  // comment-blanked JSX from the shell tag onward (a comment spelling an
  // anchor must not satisfy the template pins). The SFC block parser rode
  // the .vue files and went with them.
  const script = stripComments(name, source);
  const shellAt = script.indexOf("<HkAuthScreen>");
  return { name, script, template: shellAt >= 0 ? script.slice(shellAt) : "" };
}

const LOGIN = surface("LoginView.tsx", loginSource);
const ACCOUNT = surface("AccountView.tsx", accountSource);

describe("no local provider-error dictionary", () => {
  it("neither view imports or calls the retired `oauthErrorKey`", () => {
    // MUT:oauth-local-dictionary-returns
    for (const view of [LOGIN, ACCOUNT]) {
      expect(view.script, view.name).not.toContain("oauthErrorKey");
      expect(view.template, view.name).not.toContain("oauthErrorKey");
      expect(view.script, view.name).not.toContain("login.error.");
    }
  });

  it("both call sites render the code through hikari's table", () => {
    // Both surfaces go through ONE helper (`signInFailureLine`), which is
    // the layer that reads hikari's table and appends ayane's remedy — so
    // the sentence and the remedy cannot drift between the two screens.
    // MUT:oauth-code-rendered-raw (printing `?oauth_error=` verbatim).
    expect(LOGIN.script).toContain("signInFailureLine(");
    expect(ACCOUNT.script).toContain("signInFailureLine(");
    // The translator is hikari's own, so the sentence follows hikari's
    // active locale rather than the app's catalogue.
    expect(LOGIN.script).toContain("useI18n()");
    expect(ACCOUNT.script).toContain("useI18n()");
  });

  it("the failure is stored as a CODE and derived for display", () => {
    // Storing the rendered sentence would leave a stale language on screen
    // after a locale switch; the sentence is a computed over the code.
    // MUT:oauth-failure-stored-as-sentence
    expect(LOGIN.script).toContain("failureCode = ref(");
    expect(LOGIN.script).toContain("const failureText = computed(");
    expect(ACCOUNT.script).toContain("const linkFailureText = computed(");
  });
});

describe("the sign-in page renders in hikari's shell", () => {
  it("wraps every phase in HkAuthScreen", () => {
    // MUT:auth-page-hand-rolled-geometry
    expect(LOGIN.template).toContain("<HkAuthScreen>");
    expect(LOGIN.template).toContain("</HkAuthScreen>");
    // The shell must enclose the whole phase switch, not just one branch:
    // the failed hand-off, the claim card and the login flow all live in it.
    const open = LOGIN.template.indexOf("<HkAuthScreen>");
    const close = LOGIN.template.indexOf("</HkAuthScreen>");
    expect(open).toBeGreaterThanOrEqual(0);
    expect(close).toBeGreaterThan(open);
    for (const anchor of ['"completing"', '"failed"', '"claim"', "<HkLoginFlow"]) {
      const at = LOGIN.template.indexOf(anchor);
      expect(at, anchor).toBeGreaterThan(open);
      expect(at, anchor).toBeLessThan(close);
    }
  });

  it("carries no hand-rolled centring box of its own", () => {
    // The retired geometry: a full-viewport flex centre on a page div.
    // The centring is hikari's business now (HkAuthScreen's stage), and
    // the view's own styles live in the app-wide app.css (guarded by
    // AppShell's dist pin) — the .tsx source carries no inline style of
    // its own, so the assertions run against the SOURCE (a hardcoded
    // `style: ""` here would make them tautological).
    // MUT:auth-page-hand-rolled-geometry
    expect(loginSource).not.toContain("100vh");
    expect(loginSource).not.toContain('class="login-page"');
  });
});
