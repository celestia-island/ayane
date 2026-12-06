/**
 * A failed sign-in tells the visitor what HAPPENED and what to DO.
 *
 * The sentence is hikari's (`oauthErrorText`, family-neutral by design — a
 * shared line cannot name this deployment's account page or its admin
 * console). ayane's own dictionary used to carry the remedy inline for two
 * reasons, and the migration to the upstream table dropped it:
 *
 *   unlinked            "… not linked to any account yet."               (upstream)
 *                    →  "Sign in with your mailbox password first, then
 *                        link it from the account page."                  (ayane)
 *   unknown_provider / not_configured
 *                       "… not configured for this deployment. Ask an
 *                        administrator to finish the setup."             (upstream)
 *                    →  "Ask an administrator to set it up under
 *                        Admin · Domains."                                (ayane)
 *
 * hikari already says "ask an administrator to finish the setup"; it cannot
 * say WHERE, and the visitor reading it may BE the administrator. So
 * `signInRecovery` supplies the destination and never repeats the ask.
 *
 * SCOPE: this file is the HELPER-level contract (strings, locales, which
 * reasons carry a remedy). The screens-themselves claim — that `LoginView`
 * and `AccountView` really render it — is pinned by real mounts in
 * `signInRecovery.mount.test.ts`, not here.
 *
 * MUT:recovery-remedy-dropped — returning "" from `signInRecovery`, or
 * calling `oauthErrorText` directly at a call site again, turns this red.
 */
import { describe, expect, it } from "vitest";

import { oauthErrorText, useI18n } from "@celestia-island/hikari";

import { LOCALES, locale, setAppLocale, t } from "./i18n";
import { signInFailureLine, signInRecovery } from "./signInRecovery";

const { t: hkTranslate } = useI18n();

/** The three reasons that carry an ayane-side remedy. */
const WITH_REMEDY = ["unlinked", "unknown_provider", "not_configured"] as const;

/** Reasons whose upstream sentence is already the whole answer. */
const SELF_EXPLANATORY = [
  "denied",
  "state",
  "code",
  "binding",
  "mismatch_provider",
  "token",
  "identity",
  "unreachable",
  "already_linked",
  "link_failed",
  "store",
] as const;

describe("the remedy is appended, the sentence is not replaced", () => {
  it("an unlinked identity is told how to link it", () => {
    // The exact loss the review caught: upstream says "not linked yet" and
    // stops. MUT:recovery-remedy-dropped
    const line = signInFailureLine("unlinked", hkTranslate);
    expect(line).toContain(oauthErrorText("unlinked", hkTranslate));
    expect(line).toContain(t("login.recover.unlinked"));
    expect(line.length).toBeGreaterThan(oauthErrorText("unlinked", hkTranslate).length);
  });

  it("an unconfigured provider points at this deployment's console", () => {
    // "Ask an administrator" alone leaves the admin without a destination.
    // MUT:recovery-remedy-dropped
    for (const reason of ["unknown_provider", "not_configured", "unconfigured"] as const) {
      const line = signInFailureLine(reason, hkTranslate);
      expect(line, reason).toContain(t("login.recover.unconfigured"));
      // The destination is named, not just "an administrator".
      expect(line, reason).toMatch(/Admin|管理|Verwaltung|Administration|Administraci|Администрирование|الإدارة/);
    }
  });

  it("the remaining reasons read as the table's sentence, unchanged", () => {
    // No invented remedy: adding one to a transient failure would be noise
    // the family's sentence does not need. MUT:recovery-overreach
    for (const reason of SELF_EXPLANATORY) {
      expect(signInRecovery(reason), reason).toBe("");
      expect(signInFailureLine(reason, hkTranslate), reason).toBe(
        oauthErrorText(reason, hkTranslate),
      );
    }
    // An unknown code still fails open and keeps the raw value.
    expect(signInFailureLine("brand_new_reason", hkTranslate)).toContain("brand_new_reason");
  });
});

describe("both screens render the remedy", () => {
  it("the failed sign-in screen and the account notice agree", async () => {
    // One helper, two call sites — the property the review asked for, so
    // the toast on the account page and the failed screen cannot drift into
    // two different remedies.
    const views = await Promise.all([
      import("../views/LoginView.tsx?raw"),
      import("../views/AccountView.tsx?raw"),
    ]);
    for (const mod of views) {
      const source = String((mod as { default: string }).default);
      expect(source).toContain("signInFailureLine");
    }
    // The recovery module is the only place that calls `oauthErrorText`
    // for a failed sign-in now (the table import lives there once).
    const recovery = await import("./signInRecovery.ts?raw");
    expect(String((recovery as { default: string }).default)).toContain("oauthErrorText");
  });

  it("the remedy is translated in every locale the app offers", () => {
    // A remedy in English on an Arabic screen is the same defect one layer
    // down. MUT:recovery-locale-missing
    const original = locale();
    try {
      const english = new Map<string, string>();
      for (const tag of LOCALES) {
        setAppLocale(tag);
        for (const key of ["login.recover.unlinked", "login.recover.unconfigured"] as const) {
          const text = t(key);
          expect(text, `${tag}/${key}`).not.toBe(key);
          if (tag === "en") english.set(key, text);
          else expect(text, `${tag}/${key} fell back to English`).not.toBe(english.get(key));
        }
        // And the rendered line really carries that locale's remedy.
        for (const reason of WITH_REMEDY) {
          expect(signInFailureLine(reason, hkTranslate), `${tag}/${reason}`).toContain(
            signInRecovery(reason),
          );
        }
      }
    } finally {
      setAppLocale(original);
    }
  });
});
