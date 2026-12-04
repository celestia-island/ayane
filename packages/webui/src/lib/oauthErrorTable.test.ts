/**
 * The provider sign-in vocabulary, after the app-side dictionary retired.
 *
 * A callback failure reaches the SPA as `?oauth_error=<code>`, where the
 * code is one of ayane's `OAuthError::as_str` wire reasons — a CLOSED set
 * the server writes verbatim into a 302 (crates/core/src/auth.rs). The SPA
 * used to own a dictionary for it (`oauthErrorKey`, nine locales, seven of
 * the reasons named and the rest folded into one sentence) and now renders
 * every code through hikari's shared table (`oauthErrorText`).
 *
 * That migration has one failure mode worth a test of its own: a reason the
 * local switch used to fold into a shared sentence — or one it never named —
 * silently degrading to "Unknown sign-in error" on a real user's screen.
 * Nobody would see it in a diff; the copy would just get worse. So the set
 * below is not copied from hikari's own list (that would only prove the
 * table agrees with itself): it is the server's list, and every entry is
 * asserted to read as its OWN sentence.
 *
 * The translator handed to `oauthErrorText` is the REAL one — hikari's
 * `useI18n().t` over hikari's own bundles, the same pair the two views pass
 * at runtime — because that `t` falls back to English for a key a locale
 * bundle lacks. A hand-rolled stub `(key) => key` would make every one of
 * these assertions pass over an empty catalogue (the family's recorded trap).
 *
 * MUT:oauth-wire-code-not-in-table — dropping any one reason from hikari's
 * hand-off set, or repointing a host call site back at a local switch,
 * turns this file red.
 */
import { describe, expect, it } from "vitest";

import {
  HIKARI_HANDOFF_ERROR_CODES,
  isKnownOAuthErrorCode,
  oauthErrorKey,
  oauthErrorText,
  setLocale,
  useI18n,
} from "@celestia-island/hikari";

import { assertInstalledHikari } from "./hikariVersion";
import { LOCALES, locale, setAppLocale, t } from "./i18n";

// Which upstream this file is testing is answered off disk, not from the
// module graph — see `hikariVersion.ts` for the three in-process attempts
// that failed (a warm transform cache kept serving the previous version's
// module, so a re-pointed symlink left every assertion below green).
assertInstalledHikari("oauthErrorTable.test");

/** The fourteen reasons ayane's `OAuthError::as_str` writes into
 *  `?oauth_error=`, in the enum's own order. Transcribed from
 *  crates/core/src/auth.rs — not imported from hikari — so a table that
 *  quietly lost one cannot hide behind its own copy. */
const WIRE_REASONS = [
  "denied",
  "state",
  "code",
  "binding",
  "mismatch_provider",
  "token",
  "identity",
  "unreachable",
  "unknown_provider",
  "not_configured",
  "unlinked",
  "already_linked",
  "link_failed",
  "store",
] as const;

/** The one member no server emits today but deployed front ends still pass
 *  (`unconfigured`): it stays readable rather than falling to the generic
 *  sentence. Together with the fourteen it is hikari's hand-off set. */
const DEPLOYED_ONLY = ["unconfigured"] as const;

const ALL = [...WIRE_REASONS, ...DEPLOYED_ONLY];

/** hikari's own translator over hikari's own bundles — the pair the views
 *  pass at runtime. */
const { t: hkTranslate } = useI18n();

/** The generic sentence every unknown code falls back to. A known code that
 *  reads as this has lost its own copy — the exact regression here. */
const GENERIC = oauthErrorText("xyz-not-a-code", hkTranslate);

/** The generic sentence WITHOUT the code it keeps in brackets. A reason
 *  whose own copy was replaced by exactly this string would otherwise pass
 *  a `not.toBe(GENERIC)` check while still reading as "Unknown" — the trap
 *  the first mutation round walked straight through. */
const EN_UNKNOWN = GENERIC.replace(/ \(.*\)$/, "");

describe("the lane really loaded hikari 0.55.540 (not whatever is linked)", () => {
  it("the symbols this slice consumes exist at runtime", () => {
    // The hard guard is the module-scope `assertHikariIsTheCodeTable` above
    // (it must fire before any test is collected). This repeats the same
    // facts as a named test so a reader sees where the contract lives.
    // MUT:hikari-link-stale-537
    // S2 (2026-12-04 review): `vitest` and `vue-tsc` did NOT resolve the same
    // upstream. With the worktree's hikari symlink re-pointed at 0.55.537 —
    // where `oauthErrorText`, `HIKARI_HANDOFF_ERROR_CODES` and the
    // `hikari::oauthError.*` keys do not exist at all — the suite stayed
    // GREEN (12 files / 99 tests) while vue-tsc failed with six TS2305s.
    // The lane's module graph had cached the PREVIOUS resolution, so the
    // hundred tests were asserting against a table the lockfile never named.
    //
    // This check makes "which upstream ran" provable from inside the run:
    // if the lane is not on the version the lock pins, it is red for the
    // right reason. MUT:hikari-link-stale-537
    expect(typeof oauthErrorText).toBe("function");
    expect(typeof oauthErrorKey).toBe("function");
    expect(typeof isKnownOAuthErrorCode).toBe("function");
    expect(Array.isArray(HIKARI_HANDOFF_ERROR_CODES)).toBe(true);
    // `store` is the reason 0.55.537's table never knew: its presence is
    // the version-sensitive half (an older table would answer the generic
    // sentence and fail the assertion below, not just this one).
    expect([...HIKARI_HANDOFF_ERROR_CODES]).toContain("store");
    expect([...HIKARI_HANDOFF_ERROR_CODES]).toContain("link_failed");
    // The bundle half: a 0.55.537 install has no `hikari::oauthError.*` at
    // all, so the translator would hand back its own fallback string.
    const marked = hkTranslate("hikari::oauthError.store", "__MISSING__");
    expect(marked).not.toBe("__MISSING__");
    expect(marked.length).toBeGreaterThan(0);
  });
});

describe("the provider failure vocabulary is ayane's own wire set", () => {
  it("names all fourteen reasons the server can put in the redirect", () => {
    // MUT:oauth-wire-code-not-in-table
    expect(WIRE_REASONS).toHaveLength(14);
    for (const reason of WIRE_REASONS) {
      expect(isKnownOAuthErrorCode(reason), reason).toBe(true);
    }
  });

  it("hikari's hand-off set is exactly those fourteen plus unconfigured", () => {
    // Not vacuous: it pins that hikari did not ship a NARROWER set than the
    // server's, and that the one deployed-only member is still there. A
    // sublist would pass an `includes` check per reason but fail this
    // equality.
    // MUT:oauth-handoff-set-drifts
    expect([...HIKARI_HANDOFF_ERROR_CODES].sort()).toEqual([...ALL].sort());
  });

  it("every one of the fifteen reads as its OWN sentence, never as Unknown", () => {
    // THE regression pin for this slice: ayane deleted `oauthErrorKey`, so
    // this table is the only thing standing between a real server reason
    // and "Unknown sign-in error (store)". Each reason must (a) be known,
    // (b) render a sentence, (c) not carry the generic fallback, (d) not
    // echo the code itself, and (e) not be an empty or key-looking string —
    // a table that answered with its own key would look "distinct" while
    // being unreadable.
    // MUT:oauth-local-dictionary-returns (restoring the old switch, which
    // answered `unknown_provider` / `not_configured` with one shared
    // sentence and had no arm for code / mismatch_provider / token /
    // identity / link_failed / store).
    for (const reason of ALL) {
      expect(isKnownOAuthErrorCode(reason), reason).toBe(true);
      const text = oauthErrorText(reason, hkTranslate);
      expect(text.length, reason).toBeGreaterThan(0);
      expect(text, reason).not.toBe(GENERIC);
      expect(text, reason).not.toContain("Unknown sign-in error");
      // Independent of what GENERIC resolves to: the English sentence for
      // an unknown code must never be a known reason's whole copy.
      expect(text.trim(), reason).not.toBe(reason);
      expect(text.replace(/ \(.*\)$/, ""), reason).not.toBe(EN_UNKNOWN);
      // A sentence, not a bare key: the three locales where `unknown_provider`
      // and `not_configured` share copy (the same remedy for the same
      // problem) are NOT a fold — the strings are prose in both cases.
      expect(text, reason).toContain(" ");
      expect(text, reason).not.toContain("hikari::");
      // The key behind it is the family's own, so a host can target it.
      expect(oauthErrorKey(reason), reason).toBe(`hikari::oauthError.${reason}`);
    }
  });

  it("the six reasons the old switch never named read as their own sentences", () => {
    // The whole point of the lift: these six used to land on the app's
    // single generic sentence (`login.error.generic`) because the local
    // switch had no arm for them — a real `store` failure told the visitor
    // only "The sign-in could not be completed."
    // MUT:oauth-folded-reasons-stay-generic
    for (const reason of ["code", "mismatch_provider", "token", "identity", "link_failed", "store"]) {
      expect(isKnownOAuthErrorCode(reason), reason).toBe(true);
      expect(oauthErrorText(reason, hkTranslate), reason).not.toBe(GENERIC);
      expect(oauthErrorText(reason, hkTranslate), reason).not.toContain("Unknown sign-in error");
    }
  });

  it("the generic sentence is the one an UNKNOWN code gets", () => {
    // The control for every `not.toBe(GENERIC)` above: an unknown code must
    // carry the code, so a bundle whose entry degenerated INTO the generic
    // sentence cannot pass those assertions as "its own sentence".
    // (Caught in mutation round: dropping `store`'s copy to the generic text
    // left `not.toBe(GENERIC)` green because GENERIC itself had moved.)
    expect(GENERIC).toContain("xyz-not-a-code");
    expect(oauthErrorText("store", hkTranslate), "store degenerated to the generic").not.toContain(
      "xyz-not-a-code",
    );
  });

  it("an unknown reason still fails open and keeps the raw code", () => {
    // The table does not swallow evidence: a code it has never seen stays on
    // screen for the support call. MUT:oauth-unknown-code-swallowed
    const text = oauthErrorText("some_new_provider_reason", hkTranslate);
    expect(text).toContain("some_new_provider_reason");
    expect(isKnownOAuthErrorCode("some_new_provider_reason")).toBe(false);
  });
});

describe("every reason reads in every locale the app offers", () => {
  it("the app's locale list is the family's eleven", () => {
    // The app shipped nine while the family baseline is eleven. This pins
    // the gap shut — and the loop below proves hikari really carries a
    // bundle for each one.
    // MUT:locale-list-drops-ar-or-pt
    expect([...LOCALES].sort()).toEqual([
      "ar",
      "de",
      "en",
      "es",
      "fr",
      "ja",
      "ko",
      "pt",
      "ru",
      "zh-Hans",
      "zh-Hant",
    ]);
  });

  it("every app locale resolves hikari's sentence for all fifteen", async () => {
    // hikari's `t` falls back to English for a key a bundle lacks, so
    // "not the English sentence" is what proves the locale's entry exists.
    // The ar / pt bundles are the newest and the likeliest to be half
    // filled. MUT:oauth-locale-entry-missing
    const original = locale();
    try {
      for (const tag of LOCALES) {
        await setLocale(tag);
        const english = new Map(ALL.map((reason) => [reason, oauthErrorText(reason)]));
        for (const reason of ALL) {
          const text = oauthErrorText(reason, hkTranslate);
          expect(text.length, `${tag}/${reason}`).toBeGreaterThan(0);
          expect(text, `${tag}/${reason}`).not.toContain("Unknown sign-in error");
          expect(text, `${tag}/${reason}`).not.toContain("hikari::");
          if (tag === "en") continue;
          expect(text, `${tag}/${reason} fell back to English`).not.toBe(english.get(reason));
        }
      }
    } finally {
      await setLocale(original);
    }
  });

  it("every app locale carries an app copy table of its own", () => {
    // A locale in the picker with no table renders English for the whole
    // panel while claiming to be translated (the nine-locale era shipped
    // exactly that gap for ar / pt). MUT:locale-table-missing
    const original = locale();
    try {
      for (const tag of LOCALES) {
        setAppLocale(tag);
        expect(locale(), tag).toBe(tag);
        // A key the app owns in all eleven; reading the key back means the
        // locale resolved nothing at all.
        expect(t("settings.title"), tag).not.toBe("settings.title");
        expect(t("login.title"), tag).not.toBe("login.title");
        if (tag !== "en") {
          // English copy is the fallback signal: a locale that resolved
          // nothing reads the English sentence back.
          expect(t("menu.logout"), `${tag} fell back to English`).not.toBe("Sign out");
        }
      }
    } finally {
      setAppLocale(original);
    }
  });
});

describe("the app no longer owns a second vocabulary", () => {
  it("no app key names a provider failure any more", () => {
    // The copy was deleted with the switch (nine locales × eight keys). A
    // key that survived would be dead weight that hides the next drift —
    // and worse, a half-finished reader would still find it.
    // MUT:oauth-copy-survives-the-switch
    for (const key of [
      "login.error.denied",
      "login.error.state",
      "login.error.binding",
      "login.error.unlinked",
      "login.error.unreachable",
      "login.error.already_linked",
      "login.error.unconfigured",
      "login.error.generic",
    ]) {
      expect(t(key), key).toBe(key);
    }
  });
});
