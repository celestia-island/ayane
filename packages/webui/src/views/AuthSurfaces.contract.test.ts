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
 * The views are read the way their compilers read them: a `.vue` file goes
 * through Vue's SFC parser (the account page, until its own conversion);
 * a `.tsx` file IS a TypeScript source file, and its comments are blanked
 * with the TypeScript parser first, so a comment that merely SPELLS a call
 * is not mistaken for one.
 */
import { describe, expect, it } from "vitest";
import ts from "typescript";
import { parse } from "vue/compiler-sfc";

import loginSource from "../views/LoginView.tsx?raw";
import accountSource from "../views/AccountView.vue?raw";

/** Blank COMMENTS only (string literals stay: a call's argument is one). */
function stripComments(name: string, text: string): string {
  const sf = ts.createSourceFile(
    name,
    text,
    ts.ScriptTarget.Latest,
    false,
    name.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
  );
  const ranges: Array<[number, number]> = [];
  const walk = (node: ts.Node): void => {
    const isComment =
      node.kind >= ts.SyntaxKind.FirstTriviaToken && node.kind <= ts.SyntaxKind.LastTriviaToken;
    if (isComment) ranges.push([node.getStart(sf), node.getEnd()]);
    ts.forEachChild(node, walk);
  };
  walk(sf);
  ranges.sort((a, b) => a[0] - b[0]);
  let out = "";
  let copied = 0;
  for (const [start, end] of ranges) {
    if (start < copied) continue;
    out += text.slice(copied, start) + " ".repeat(end - start);
    copied = end;
  }
  return out + text.slice(copied);
}

interface Surface {
  name: string;
  script: string;
  template: string;
  style: string;
}

function surface(name: string, source: string): Surface {
  if (name.endsWith(".tsx")) {
    // A render-function component is ONE TS file: the "script" is the
    // comment-blanked whole, and the "template" is the JSX from the shell
    // tag onward (the same block the SFC parser would have handed over).
    const script = stripComments(name, source);
    const shellAt = source.indexOf("<HkAuthScreen>");
    return { name, script, template: shellAt >= 0 ? source.slice(shellAt) : "", style: "" };
  }
  const sfc = parse(source, { filename: name });
  return {
    name,
    script: sfc.descriptor.scriptSetup ? stripComments(name, sfc.descriptor.scriptSetup.content) : "",
    template: sfc.descriptor.template?.content ?? "",
    style: sfc.descriptor.styles.map((s) => s.content).join("\n"),
  };
}

const LOGIN = surface("LoginView.tsx", loginSource);
const ACCOUNT = surface("AccountView.vue", accountSource);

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
    // The centring is hikari's business now (HkAuthScreen's stage).
    // MUT:auth-page-hand-rolled-geometry
    expect(LOGIN.style).not.toContain("100vh");
    expect(LOGIN.style.trim()).toBe("");
    expect(LOGIN.template).not.toContain('class="login-page"');
  });
});
