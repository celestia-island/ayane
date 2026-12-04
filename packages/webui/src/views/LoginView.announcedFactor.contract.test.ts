/**
 * The verify card announces what the SERVER announced (2026-12-04 ruling:
 * a passkey the account holds is a second factor the panel may offer, never
 * an opening lane on the login page).
 *
 * MUT:announced-factors — hardcoding `["totp"]` again reddens this.
 * MUT:passkey-factor-ceremony — dropping the passkey arm reddens this.
 */
import { describe, expect, it } from "vitest";

import viewSource from "./LoginView.vue?raw";

/** HTML comments stripped: the assertions read the rendered shape. */
const source = viewSource.replace(/<!--[\s\S]*?-->/g, "");

describe("the verify card announces the server's factor set", () => {
  it("reads `factors` from the login answer instead of hardcoding totp", () => {
    const at = source.indexOf("if (result.totp_required) {", source.indexOf('"session.login"'));
    expect(at).toBeGreaterThan(0);
    const body = source.slice(at, at + 900);
    expect(body).toContain("result.factors ??");
    expect(body).toContain('f === "passkey" && passkeySupported()');
    // The hardcoded shape must be gone from the login arm.
    expect(body).not.toContain('verifyFactors.value = ["totp"];\n        return;');
  });

  it("runs the address-scoped ceremony for a passkey proof", () => {
    expect(source).toContain('kind !== "passkey") return;');
    const at = source.indexOf('if (kind === "passkey") {');
    expect(at).toBeGreaterThan(0);
    const body = source.slice(at, at + 600);
    expect(body).toContain("startPasskeyLogin(account.value)");
    // A locked provider session never runs it: unlock is the TOTP card's job.
    expect(body).toContain("unlockAddress.value !== null");
    // The browser's own cancel is silence.
    expect(body).toContain("instanceof PasskeyCancelled");
  });

  it("the unlock card refuses honestly for a passkey-only account", () => {
    // MUT:unlock-passkey-only-honest — hardcoding `["totp"]` back on the
    // unlock arm reddens this (the server refuses any code for a
    // passkey-only account; a six-digit box would never be accepted).
    const at = source.indexOf('"session.unlockMailbox"');
    expect(at).toBeGreaterThan(0);
    const body = source.slice(at, at + 1200);
    expect(body).toContain('(result.factors ?? []).includes("totp")');
    expect(body).toContain('t("login.unlock.passkeyOnly")');
    expect(body).not.toContain('verifyFactors.value = ["totp"];\n        return;');
  });

  it("a late-landing ceremony cannot mint for an abandoned attempt", () => {
    // MUT:stale-guard — the generation guard sits between the await and
    // the mint (R32 M7: deleting it survived every test because nothing
    // mounts the view; this pins its ORDER in the arm).
    const at = source.indexOf('const result = await startPasskeyLogin(account.value);');
    expect(at).toBeGreaterThan(0);
    const after = source.slice(at, at + 400);
    const guardAt = after.indexOf("if (stale()) return;");
    const mintAt = after.indexOf("setSessionToken(result.token)");
    expect(guardAt).toBeGreaterThan(0);
    expect(mintAt).toBeGreaterThan(guardAt);
    // The remembered name is the display name when the server gave one.
    expect(after).toContain("result.display_name ?? result.address");
  });

  it("the opening lanes stay two (no passkey tab on the login page)", () => {
    // 12-02 ruling stands: factor ≠ opening lane.
    const at = source.indexOf("const channels = computed<HkLoginChannel[]>");
    const body = source.slice(at, at + 1200);
    expect(body).not.toContain('key: "passkey"');
  });
});
