/**
 * The verify card announces what the SERVER announced (2026-12-04 ruling:
 * a passkey the account holds is a second factor the panel may offer, never
 * an opening lane on the login page).
 *
 * MUT:announced-factors — hardcoding `["totp"]` again reddens this.
 * MUT:passkey-factor-ceremony — dropping the passkey arm reddens this.
 */
import { describe, expect, it } from "vitest";

import { t, TABLES } from "../lib/i18n";
import viewSource from "./LoginView.tsx?raw";
import { blankComments } from "../lib/commentBlank";

/** Comments blanked (length-preserving): an anchor or arm token left
 *  ONLY in a comment must never satisfy these pins. */
const source = blankComments("LoginView.tsx", viewSource);
/** Whitespace-collapsed: the arms wrap the same admission condition
 *  differently, and appended clauses must break a whole-condition pin
 *  rather than ride along as extra substrings (R12 findings). */
const flat = source.replace(/\s+/g, " ");

describe("the verify card announces the server's factor set", () => {
  it("reads `factors` from the login answer instead of hardcoding totp", () => {
    const loginCallAt = source.indexOf('}>("session.login", {');
    expect(loginCallAt).toBeGreaterThan(0);
    const at = source.indexOf("if (result.totp_required) {", loginCallAt);
    expect(at).toBeGreaterThan(loginCallAt);
    const body = source.slice(at, at + 900);
    expect(body).toContain("result.factors ??");
    // Same whole-condition pin on the collapsed text (R12: appended
    // clauses survived the substring and single-line forms).
    const flatBody = body.replace(/\s+/g, " ");
    expect(flatBody).toContain('(f): f is "totp" | "passkey" => f === "totp" || (f === "passkey" && passkeySupported())');
    expect(flatBody).not.toContain('|| f === "sms"');
    expect(flatBody).not.toContain('|| f === "passkey"');
    expect(flatBody).not.toContain('|| f === (');
    // The legacy-server fallback is ["totp"] (R16-A: ["passkey"] survived
    // — it would hand a TOTP-less account a box no code can satisfy).
    expect(flatBody).toContain('result.factors ?? ["totp"]');
    // The hardcoded shape must be gone from the login arm.
    expect(body).not.toContain('verifyFactors.value = ["totp"];\n        return;');
  });

  it("runs the address-scoped ceremony for a passkey proof", () => {
    expect(source).toContain('kind !== "passkey") return;');
    const at = source.indexOf('if (kind === "passkey") {');
    expect(at).toBeGreaterThan(0);
    const body = source.slice(at, at + 1400);
    expect(body).toContain("startPasskeyLogin(target)");
    // A locked provider session MAY run it: the ceremony mints an
    // unlocked session of its own (the unlock arm routes through here).
    expect(body).toContain("passkeySupported()");
    // The arm registers its OWN generation BEFORE the await (R14-B S1:
    // the arm's `pendingGens.add` sits inside this branch; the window's
    // only other match is the shared TOTP path's, two chars past the
    // arm's end — deleting the arm's registration left every suite
    // green). Pinned by position: add-before-await, inside the arm.
    const armStart = source.indexOf('if (kind === "passkey") {');
    const awaitAt = source.indexOf("await startPasskeyLogin(target);", armStart);
    expect(awaitAt).toBeGreaterThan(armStart);
    const preAwait = source.slice(armStart, awaitAt);
    expect(preAwait).toContain("pendingGens.add(generation);");
    // And the arm releases its registration in its OWN finally (R14-B:
    // MUT:pendingGens-release-in-arm — the delete was never pinned; R15-C: the unbounded form matched the
    // shared TOTP path's release instead of the arm's; R16-A: moving the
    // delete out of the finally kept the position). Bounded: the arm's
    // finally is the first `finally` inside the slice, and its body must
    // carry the delete.
    const finallyAt = body.indexOf("} finally {");
    expect(finallyAt).toBeGreaterThan(0);
    // Bound the finally by its OWN closing brace — a delete moved out of
    // the block (R16-A M-A) falls outside the slice and reddens. MUT:pendingGens-release-in-arm
    // The anchor depth is the `.tsx` arm's own (the component body nests
    // inside setup(), two levels deeper than the old SFC script block).
    const finallyClose = body.indexOf("\n        }", finallyAt);
    expect(finallyClose).toBeGreaterThan(finallyAt);
    const finallyBody = body.slice(finallyAt, finallyClose);
    expect(finallyBody).toContain("pendingGens.delete(generation);");
    // A stray cross-arm delete before the shared add is refused too.
    expect(finallyBody.indexOf("pendingGens.delete(generation);")).toBe(
      finallyBody.lastIndexOf("pendingGens.delete(generation);"),
    );
    // The card CLOSES on success (R12-B M7: deleting the close survived —
    // the session lands while the doomed card stays up).
    expect(body).toContain("verifyOpen.value = false;");
    // The ceremony registers its generation (R13-B SW10: deleting it
    // survived — the longest await in the flow ran with no spinner) ...
    expect(body).toContain("pendingGens.add(generation);");
    // ... and lands on the visitor's detour target, not a literal
    // (R13-B SW11: `push("/inbox")` survived — landingPath consults
    // `returnTo`).
    expect(body).toContain("router.push(landingPath())");
    // The browser's own cancel is silence. The EXACT filter statement —
    // a decoy string elsewhere in the window satisfied the bare substring
    // (R15-B M22b).
    expect(body).toContain("if (!(e instanceof PasskeyCancelled)) toastError(e);");
  });

  it("the unlock card offers the ceremony and exits terminally when nothing is provable", () => {
    // MUT:unlock-passkey-only-honest / MUT:passkey-unlock-route — the
    // server refuses any typed code for a passkey-only account, so the
    // card must announce the ceremony rather than a box that never works.
    // The region is bounded by the NEXT call site: a fixed window
    // overran into the login branch and its toast satisfied the pin even
    // with the unlock arm's own exit deleted (R5 finding).
    const at = source.indexOf('("session.unlockMailbox", {');
    expect(at).toBeGreaterThan(0);
    const loginAt = source.indexOf('}>("session.login", {', at);
    expect(loginAt).toBeGreaterThan(at);
    const body = source.slice(at, loginAt);
    expect(body).toContain('(result.factors ?? ["totp"]).filter(');
    // The admission guard is pinned as the WHOLE condition on the
    // whitespace-collapsed text: the arm wraps it across lines, and both
    // prior shapes (substring tokens, single-line pin) were evaded by
    // appended clauses (R7-A sms; R12 `|| f === "sms"`, `|| f === "passkey"`,
    // `|| f === ("sms" as "totp")`).
    // Per-ARM: the identical predicate exists in both arms, so a
    // file-wide `toContain` is satisfied by the OTHER arm's copy while
    // this arm's filter mutates (R13-A). Scope it to this arm's slice.
    const flatBody = body.replace(/\s+/g, " ");
    expect(flatBody).toContain('(f): f is "totp" | "passkey" => f === "totp" || (f === "passkey" && passkeySupported())');
    expect(flatBody).not.toContain('|| f === "sms"');
    expect(flatBody).not.toContain('|| f === "passkey"');
    expect(flatBody).not.toContain('|| f === (');
    expect(body).toContain("verifyFactors.value = announced;");
    // The empty-announced exit is TERMINAL and must be asserted per BLOCK:
    // the exit block runs from its `if` to the arm's own
    // `verifyFactors.value = announced;` — a fixed window overruns into
    // neighbouring code whose tokens satisfy the assertions vacuously
    // (round-5 and round-6 findings).
    const exitAt = body.indexOf("if (announced.length === 0)");
    expect(exitAt).toBeGreaterThan(0);
    const exitEnd = body.indexOf("verifyFactors.value = announced;", exitAt);
    // Bound against 0, not exitAt: the -1 sentinel must not pass (R14-C —
    // an inverted exit condition otherwise left the block unguarded).
    expect(exitEnd).toBeGreaterThan(0);
    const exitBlock = body.slice(exitAt, exitEnd);
    expect(exitBlock).toContain("unlockAddress.value = null;");
    expect(exitBlock).toContain("attemptGeneration += 1;");
    expect(exitBlock).toContain("resetTotpStage();");
    expect(exitBlock).toContain("verifyOpen.value = false;");
    expect(exitBlock).toContain('toastWarning(t("login.unlock.passkeyOnly"))');
    // The toast must carry the i18n KEY, not a literal (R7-B W19: a
    // literal copy survived the toast-pin deletion).
    expect(exitBlock).toContain('t("login.unlock.passkeyOnly")');
    // MUT:unlock-terminal-strip — R8-B W4: deleting the query strip left
    // every suite green, and a reload/Back would re-arm unlock mode
    // against a lock the server no longer holds. The strip statement is
    // pinned inside the exit block.
    expect(exitBlock).toContain("unlock: undefined");
    expect(exitBlock).toContain("router");
    // The strip must SPREAD the existing query (R10-A MUT-A: dropping
    // `returnTo` from the rebuild survives everything else, and the
    // visitor's detour target would be lost).
    expect(exitBlock).toContain("...route.query");
    // The R5 livelock shapes — a restored `onVerifyBack();` or a
    // close-then-reopen `verifyOpen.value = true;` inside the exit —
    // redden this: neither statement can appear in the block.
    expect(exitBlock).not.toContain("onVerifyBack();");
    expect(exitBlock).not.toContain("verifyOpen.value = true;");
  });

  it("the ceremony serves a locked session as its way forward", () => {
    const at = source.indexOf('if (kind === "passkey") {');
    expect(at).toBeGreaterThan(0);
    const body = source.slice(at, at + 1100);
    // The address is the UNLOCKING one when a lock is in play.
    expect(body).toContain("unlockAddress.value || account.value");
    expect(body).toContain("startPasskeyLogin(target)");
    // The first-cut guard that stranded the visitor must be gone.
    expect(body).not.toContain('if (unlockAddress.value !== null || !passkeySupported()) return;');
  });

  it("the ceremony's catch drops stale answers before toasting", () => {
    // MUT:catch-stale-guard — R7-B S8: the catch-side stale guard
    // survived deletion (effect: a spurious toast on an abandoned
    // attempt). Pinned by ORDER inside the arm's catch.
    const armAt = source.indexOf('if (kind === "passkey") {');
    const catchAt = source.indexOf("} catch (e) {", armAt);
    expect(catchAt).toBeGreaterThan(armAt);
    const catchBody = source.slice(catchAt, catchAt + 300);
    const guardAt = catchBody.indexOf("if (stale()) return;");
    const toastAt = catchBody.indexOf("toastError");
    expect(guardAt).toBeGreaterThan(0);
    expect(toastAt).toBeGreaterThan(guardAt);
  });

  it("a late-landing ceremony cannot mint for an abandoned attempt", () => {
    // MUT:stale-guard — the generation guard sits between the await and
    // the mint (R32 M7: deleting it survived every test because nothing
    // mounts the view; this pins its ORDER in the arm).
    const at = source.indexOf('const result = await startPasskeyLogin(target);');
    expect(at).toBeGreaterThan(0);
    const after = source.slice(at, at + 400);
    const guardAt = after.indexOf("if (stale()) return;");
    const mintAt = after.indexOf("setSessionToken(result.token)");
    expect(guardAt).toBeGreaterThan(0);
    expect(mintAt).toBeGreaterThan(guardAt);
    // The remembered name is the display name when the server gave one.
    expect(after).toContain("result.display_name ?? result.address");
  });

  it("multi-factor accounts get a picker; unsupported platforms get no doomed box", () => {
    // MUT:picker-when-multiple — hardcoding the picker off again reddens
    // this (a TOTP+passkey account was staged passkey-first with no way to
    // reach the six digits).
    expect(source).toContain('verifyShowFactorPicker={verifyFactors.value.length > 1}');
    // MUT:no-doomed-box — the login arm's `["totp"]` fallback drew a box
    // whose every code the server refuses for a passkey-only account on a
    // platform without WebAuthn; the honest exit replaced it.
    // BOTH arms have the exit; anchor each by its own call site
    // (R3-C: the unscoped indexOf found the UNLOCK branch, so a mutation
    // of the LOGIN branch survived).
    const unlockAt = source.indexOf('("session.unlockMailbox", {');
    const loginAt = source.indexOf('}>("session.login", {');
    expect(unlockAt).toBeGreaterThan(0);
    expect(loginAt).toBeGreaterThan(unlockAt);
    // Per-block: each exit is bounded by its own trailing assignment.
    const unlockExit = source.slice(
      source.indexOf("if (announced.length === 0)", unlockAt),
      source.indexOf("verifyFactors.value = announced;", source.indexOf("if (announced.length === 0)", unlockAt)),
    );
    expect(unlockExit).toContain('toastWarning(t("login.unlock.passkeyOnly"))');
    const loginExit = source.slice(
      source.indexOf("if (announced.length === 0)", loginAt),
      source.indexOf("verifyFactors.value = announced;", source.indexOf("if (announced.length === 0)", loginAt)),
    );
    expect(loginExit).toContain('toastWarning(t("login.unlock.passkeyOnly"))');
    // The login arm legitimately escapes via onVerifyBack (no unlock
    // context to re-open) — the UNLOCK arm's block, sliced above, must
    // not contain the call (asserted in its own pin).
    expect(loginExit).toContain("onVerifyBack()");
    // Clearing the unlock context is the UNLOCK arm's signature move
    // (R7-A: injecting it here survived every other assertion); the
    // login arm has no unlock context to clear.
    expect(loginExit).not.toContain("unlockAddress.value = null;");
    // The close-then-reopen shape is refused in BOTH arms (R8-B W2: the
    // login branch survived while only the unlock branch carried the
    // negative assertion).
    expect(loginExit).not.toContain("verifyOpen.value = true;");
    expect(source).not.toContain('announced.length ? announced : ["totp"]');
  });

  it("the passkeyOnly copy resolves in every locale", () => {
    // MUT:i18n-key-exists — R5-B's S-f: deleting the `en` entry left all
    // suites green and the toast rendered the literal key. Mirrors
    // loginClaim.contract.test.ts's every-locale precedent.
    const keys = [
      "login.unlock.passkeyOnly",
      "account.passkeyAlreadyRegistered",
      "account.passkeyEdgeAdvisory",
    ];
    for (const [name, table] of Object.entries(TABLES)) {
      for (const key of keys) {
        expect(table[key], `${name} carries ${key}`).toBeTypeOf("string");
        expect((table[key] as string).length, `${name}: ${key} non-empty`).toBeGreaterThan(0);
      }
    }
    // PER-LOCALE PAIRWISE DISTINCTNESS (R9-t2-c: swapping two keys'
    // values within one locale survived the flattened-set membership
    // test) — each locale's three keys must be pairwise different.
    for (const [name, table] of Object.entries(TABLES)) {
      expect(table["login.unlock.passkeyOnly"], `${name}: passkeyOnly ≠ alreadyRegistered`)
        .not.toBe(table["account.passkeyAlreadyRegistered"]);
      expect(table["login.unlock.passkeyOnly"], `${name}: passkeyOnly ≠ edgeAdvisory`)
        .not.toBe(table["account.passkeyEdgeAdvisory"]);
      expect(table["account.passkeyAlreadyRegistered"], `${name}: alreadyRegistered ≠ edgeAdvisory`)
        .not.toBe(table["account.passkeyEdgeAdvisory"]);
    }
    // SET DISJOINTNESS across locales (stronger than per-pair identity):
    // R3-t2-c caught passkeyOnly == alreadyRegistered in ar/pt; R7-t6-c
    // caught edgeAdvisory == alreadyRegistered in every locale at once
    // (a per-locale `not.toBe` passes when ALL locales collapse onto the
    // same foreign sentence). No passkey-copy value may ever equal an
    // already-registered value in ANY locale.
    // Only the two COPY keys are compared — the already-registered key's
    // own values are the reference set, not members of the copy set.
    const copyKeys = keys.filter((k) => k !== "account.passkeyAlreadyRegistered");
    const copyValues = new Set(copyKeys.flatMap((k) => Object.values(TABLES).map((t) => t[k])));
    const registeredValues = new Set(
      Object.values(TABLES).map((t) => t["account.passkeyAlreadyRegistered"]),
    );
    for (const v of copyValues) {
      expect(registeredValues.has(v), `copy leaked into alreadyRegistered: ${v.slice(0, 30)}…`).toBe(false);
    }
    // The en table is the copy's source of truth: the passkeyOnly slot
    // must not carry the already-registered sentence (R13-A CA/CD/CH:
    // inequality alone missed wrong-distinct-prose and full swaps).
    expect(TABLES.en["login.unlock.passkeyOnly"]).not.toContain("already registered");
    expect(TABLES.en["account.passkeyAlreadyRegistered"]).toContain("already registered");
  });

  it("the opening lanes stay two (no passkey tab on the login page)", () => {
    // 12-02 ruling stands: factor ≠ opening lane.
    const at = source.indexOf("const channels = computed<HkLoginChannel[]>");
    const body = source.slice(at, at + 1200);
    expect(body).not.toContain('key: "passkey"');
  });
});
