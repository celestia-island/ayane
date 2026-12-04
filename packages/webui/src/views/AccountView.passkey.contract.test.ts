/**
 * The account page's passkey card: always offered, list-driven states,
 * and skeletons that are loading-only lanes inset inside the card.
 *
 * 2026-12-04 user report (with screenshots): the roster showed a
 * permanent skeleton for an account with zero passkeys — the skeleton
 * was the EMPTY slot, so it never resolved — and the full-bleed bars
 * were cut through by the card's rounded corners. The same round fixed
 * the availability posture per user ruling (passkey = the account's
 * SECOND factor, managed like chest's security tile): the surface is
 * ALWAYS offered, the browser capability surfaces as a hint inside the
 * enrolment window, and the roster list itself is the dynamic answer.
 *
 * MUT:passkey-tile-always-offered — re-adding any config/capability
 * gate on the row, the roster section or the create action reddens
 * this (the 12-01 probe-visibility posture is retired).
 * MUT:notconfigured-structured-path — back to substring-matching the
 * error MESSAGE instead of the RpcError's machine path reddens this.
 * MUT:roster-empty-is-explicit — putting a skeleton back into the
 * roster's empty slot reddens this.
 */
import { describe, expect, it } from "vitest";

import viewSource from "./AccountView.vue?raw";

/** HTML comments stripped: the assertions read the rendered shape. */
const source = viewSource.replace(/<!--[\s\S]*?-->/g, "");

describe("the passkey card is always offered", () => {
  it("the security row and the roster section carry no availability gate", () => {
    // The row follows the TOTP row above it: unconditional.
    const rowAt = source.indexOf(':title="t(\'account.passkeyTitle\')"');
    expect(rowAt).toBeGreaterThan(0);
    const rowTagAt = source.lastIndexOf("<HkListRow", rowAt);
    expect(source.slice(rowTagAt, rowAt)).not.toContain("v-if");
    // The roster section header stands with no section-level gate.
    const headerAt = source.indexOf("passkeyRoster");
    const sectionAt = source.lastIndexOf("<section", headerAt);
    expect(source.slice(sectionAt, headerAt)).not.toContain("v-if");
  });

  it("the header create action has no visible gate", () => {
    const createAt = source.indexOf("usePageCreateAction({");
    const block = source.slice(createAt, createAt + 260);
    expect(block).toContain('label: () => t("account.passkeyAdd")');
    expect(block).not.toContain("visible:");
  });

  it("the browser capability surfaces inside the enrolment window", () => {
    const dialogAt = source.indexOf('v-model="passkeyEnrolling"');
    expect(dialogAt).toBeGreaterThan(0);
    const body = source.slice(dialogAt, dialogAt + 1200);
    expect(body).toContain("v-if=\"!passkeyPlatformOk\"");
    expect(body).toContain("t('account.passkeyUnsupported')");
    // ...and the ceremony submit is impossible where it cannot run:
    // the exact attribute, not merely the expression's presence (the
    // hint's v-if carries the same substring — R2's vacuous-assertion
    // finding; MUT:passkey-submit-gate pins the attribute).
    expect(body).toContain(':disabled="!canChange || !passkeyPlatformOk"');
  });

  it("the refusal is matched on the structured path, never the message prose", () => {
    expect(source).not.toContain('message.includes("Passkey.NotConfigured")');
    const pathAt = source.indexOf(
      'err instanceof RpcError && err.path === "Passkey.NotConfigured"',
    );
    expect(pathAt).toBeGreaterThan(0);
  });

  it("the retired probe flag is gone", () => {
    expect(source).not.toContain("passkeyReady");
    expect(source).not.toContain("passkeyOffered");
  });

  it("an always-offered surface still respects the mailbox lock (R4 finding)", () => {
    // The roster rows' ⋯ menu and the rename dialog's Save carry the
    // lock gate like every sibling row action; the handlers re-check it.
    // MUT:passkey-lock-gates — dropping either attribute or a handler
    // guard reddens this.
    expect(source).toContain(':disabled="!canChange || passkeyBusy"');
    expect(source).toContain(':disabled="!canChange"\n          @click="applyRename');
    expect(source).toContain("if (!entry || !canChange.value) return;");
  });
});

describe("the roster's states", () => {
  it("settled-empty is an explicit empty state, never a skeleton", () => {
    const emptySlotAt = source.indexOf("<template #empty>", source.indexOf("passkeyRoster"));
    expect(emptySlotAt).toBeGreaterThan(0);
    const emptyBody = source.slice(emptySlotAt, emptySlotAt + 700);
    expect(emptyBody).toContain("<HkEmptyState");
    // Attribute-bound expressions quote the key with single quotes.
    expect(emptyBody).toContain("t('account.passkeyEmptyTitle')");
    expect(emptyBody).toContain("t('account.passkeyEmptyHint')");
    expect(emptyBody).not.toContain("<HkSkeletonList");
    // The empty state names the way out: the add action.
    expect(emptyBody).toContain('t("account.passkeyAdd")');
  });

  it("the roster skeleton is the loading lane only", () => {
    const loadingAt = source.indexOf('v-if="!passkeyLoaded"');
    expect(loadingAt).toBeGreaterThan(0);
    const skeletonAt = source.indexOf("<HkSkeletonList", loadingAt);
    expect(skeletonAt).toBeGreaterThan(loadingAt);
    // The skeleton stands BEFORE the rows branch, not after it in an
    // empty slot.
    const rowsAt = source.indexOf('v-for="entry in passkeys"', loadingAt);
    expect(rowsAt).toBeGreaterThan(skeletonAt);
  });

  it("every in-card skeleton sits inside the inset lane", () => {
    // Each skeleton is wrapped in .ay-card-loading so the card's rounded
    // corners never cut through full-bleed bars.
    const skeletons = source.match(/<HkSkeletonList/g)?.length ?? 0;
    expect(skeletons).toBe(4);
    let from = 0;
    for (let i = 0; i < skeletons; i += 1) {
      const at = source.indexOf("<HkSkeletonList", from);
      const laneAt = source.lastIndexOf('class="ay-card-loading"', at);
      expect(laneAt, `skeleton #${i + 1} has no inset lane around it`).toBeGreaterThan(0);
      expect(laneAt, `skeleton #${i + 1} has no inset lane around it`).toBeGreaterThan(
        at - 160,
      );
      from = at + 1;
    }
  });
});
