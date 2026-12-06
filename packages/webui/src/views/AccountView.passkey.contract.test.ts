/**
 * The account page's passkey card: always offered, list-driven states,
 * and skeletons that are loading-only lanes inset inside the card.
 * Pins: MUT:passkey-tile-always-offered MUT:notconfigured-structured-path
 * MUT:roster-empty-is-explicit MUT:passkey-refusal-not-a-fact
 * MUT:passkey-unknown-lifecycle MUT:passkey-error-reset
 * MUT:passkey-create-lock-gate MUT:passkey-manage-gate.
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
 *
 * CONVERSION (the `.vue` SFC became the `.tsx` render-function component):
 * the source pins read the COMMENT-BLANKED `.tsx` (the SFC's `<!-- -->`
 * strip is the blanker's job now — a token that survives only in a
 * comment must not satisfy a pin), and each Vue-template spelling was
 * re-targeted to its JSX form:
 *
 *   :title="t('account.passkeyTitle')"  →  title={t("account.passkeyTitle")}
 *   v-if="!passkeyPlatformOk"           →  {!passkeyPlatformOk ? (…)
 *   v-for="entry in passkeys"           →  passkeys.value.map((entry) =>
 *   :closable="!passkeyBusy"            →  closable={!passkeyBusy.value}
 *   :disabled="!canChange"              →  disabled={!canChange.value}
 *   <template #empty>                   →  empty: () => (
 *
 * Where the SFC could scope a pin by finding the owning TAG (the template
 * was flat text), the `.tsx` scopes it by the slot FUNCTION that owns the
 * lane (`empty: () => (`, `trailing: () => (`) or by the `<HkListRow`
 * that opens the row — the one thing an editor cannot reorder away.
 */
import { describe, expect, it, vi } from "vitest";

import {
  classifyPasskeyFailure,
  isEdgeLike,
  passkeySupported,
  rpIdValidForOrigin,
} from "../utils/passkey";
import { blankComments } from "../lib/commentBlank";
import viewSource from "./AccountView.tsx?raw";
import netListsViewSource from "./NetListsView.tsx?raw";
import netMcpViewSource from "./NetMcpView.tsx?raw";
import usersViewSource from "./UsersView.tsx?raw";
import passkeyUtilSource from "../utils/passkey.ts?raw";

/** Comments blanked (length-preserving): an anchor or arm token left
 *  ONLY in a comment must never satisfy these pins. */
const source = blankComments("AccountView.tsx", viewSource);

/** The stretch of `source` that the WHOLE `<HkListRow …>` tag occupies,
 *  opening tag only (the JSX analogue of the SFC's
 *  `lastIndexOf("<HkListRow", at)` … `indexOf(">", at)` pair). The tag
 *  ends at the first `>` that is not inside a `{…}` expression, so a
 *  `=>` in an arrow handler cannot be mistaken for it. */
function rowTagAt(at: number): string {
  const open = source.lastIndexOf("<HkListRow", at);
  expect(open, "a <HkListRow opens before the anchor").toBeGreaterThan(0);
  let depth = 0;
  for (let i = open; i < source.length; i += 1) {
    const ch = source[i];
    if (ch === "{") depth += 1;
    else if (ch === "}") depth -= 1;
    else if (ch === ">" && depth === 0) return source.slice(open, i + 1);
  }
  return source.slice(open);
}

/** The stretch of `source` from `at` to the first `}` in the SAME
 *  expression scope — the JSX equivalent of "this tag's attribute". */
function exprAt(at: number): string {
  let depth = 0;
  for (let i = at; i < source.length; i += 1) {
    const ch = source[i];
    if (ch === "{") depth += 1;
    else if (ch === "}") {
      if (depth === 0) return source.slice(at, i + 1);
      depth -= 1;
    }
  }
  return source.slice(at);
}

describe("the passkey card is always offered", () => {
  it("the security row and the roster section carry no availability gate", () => {
    // The hinge the gates read: both conjuncts (lock proven false AND
    // no identity op in flight). R27: dropping EITHER conjunct alone
    // was invisible — reintroducing the R4 defect at five sites at
    // once. MUT:passkey-can-change — deleting a conjunct reddens this.
    expect(source).toContain(
      "const canChange = computed(() => locked.value === false && busy.value === null);",
    );
    // ...and the hinge's INPUT is pinned to its polarity source (R29:
    // inverting the assignment inverted every gate in the app while the
    // suite stayed green). The pre-reset is pinned with it — a stale
    // answer must never survive a load.
    // MUT:passkey-lock-source — inverting the assignment, moving it out
    // of the try, string-neutering it, or parking a carrier decoy in
    // another function: ALL redden this. Structural, not textual: the
    // page carries exactly two `locked.value =` writes; the pre-reset
    // precedes the try; the try body assigns the whoami field as a
    // statement (newline + row indent — an in-string copy does not
    // match).
    const loadFnAt = source.indexOf("async function load(): Promise<void>");
    expect(loadFnAt).toBeGreaterThan(0);
    expect(source.match(/locked\.value = /g)?.length).toBe(2);
    // The load's body reaches to its OWN closing brace (the `.tsx` arm
    // carries one more indent level than the SFC script block did).
    const lockLoadBody = source.slice(loadFnAt, source.indexOf("\n    }\n\n    /** Leave for the provider"));
    expect(lockLoadBody.length).toBeGreaterThan(0);
    const lockTryStart = lockLoadBody.indexOf("try {");
    const lockTryBody = lockLoadBody.slice(lockTryStart, lockLoadBody.indexOf("} catch"));
    expect(lockTryBody).toContain(
      "\n        locked.value = whoami.needs_mailbox_password;",
    );
    // R31 M7b: the pinned line is dead if an early return precedes it
    // (a locked mailbox returning before the assignment leaves every
    // gate reading "unknown"). The try body is plain assignments — no
    // return anywhere.
    // MUT:passkey-lock-reachability — planting a return above the
    // assignment reddens this.
    expect(lockTryBody).not.toContain("return");
    const preResetAt = lockLoadBody.indexOf("locked.value = null;");
    expect(preResetAt).toBeGreaterThan(0);
    expect(preResetAt).toBeLessThan(lockTryStart);
    // The row follows the TOTP row above it: unconditional. In the JSX
    // the prop spelling is the anchor and the row's OWN tag is the scope.
    const rowAt = source.indexOf('title={t("account.passkeyTitle")}');
    expect(rowAt).toBeGreaterThan(0);
    // An unconditional row in a render function: the gap BETWEEN the
    // previous sibling's close and this row's own tag carries no render
    // gate — a wrapping gate (`{cond ? <HkListRow …>}`) is textually
    // BEFORE the tag, so the assertion must read the BACKWARD gap, not
    // the tag head (a head-anchored slice starts with `<HkListRow` by
    // construction — round-2's tautology, measured surviving a gate).
    // `?` INSIDE the tag stays legitimate (the `subtitle` value is its
    // own conditional).
    const prevRowClose = source.lastIndexOf("</HkListRow>", rowAt);
    const rowGap = source.slice(prevRowClose < 0 ? 0 : prevRowClose, rowAt);
    expect(rowGap).not.toContain("? ");
    expect(rowGap).not.toContain("&&");
    // The roster section header stands with no section-level gate: the
    // same BACKWARD gap, from the previous section's close to the header.
    const headerAt = source.indexOf("passkeyRoster");
    const prevSectionClose = source.lastIndexOf("</section>", headerAt);
    const sectionGap = source.slice(prevSectionClose < 0 ? 0 : prevSectionClose, headerAt);
    expect(sectionGap).not.toContain("? ");
    expect(sectionGap).not.toContain("&&");
  });

  it("the header create action has no visible gate", () => {
    const createAt = source.indexOf("usePageCreateAction({");
    const block = source.slice(createAt, createAt + 260);
    expect(block).toContain('label: () => t("account.passkeyAdd")');
    expect(block).not.toContain("visible:");
    // The lock gate rides the disabled expression at its own site
    // (R15: the fifth lock site, severally unpinned until now).
    // MUT:passkey-create-lock-gate — dropping the canChange term
    // reddens this.
    expect(block).toContain("disabled: () => !canChange.value || passkeyBusy.value");
  });

  it("the browser capability surfaces inside the enrolment window", () => {
    const dialogAt = source.indexOf("modelValue={passkeyEnrolling.value}");
    expect(dialogAt).toBeGreaterThan(0);
    const body = source.slice(dialogAt, dialogAt + 1600);
    expect(body).toContain("!passkeyPlatformOk ?");
    expect(body).toContain('t("account.passkeyUnsupported")');
    // ...and the ceremony submit is impossible where it cannot run:
    // the exact expression, on the SUBMIT BUTTON'S OWN TAG (R26: the
    // window decoupled the capability leg from its consumer —
    // hardcoding the flag or dropping the submit gate walked through).
    // MUT:passkey-submit-gate pins the expression at its element.
    const submitAt = source.indexOf("onClick={enrollPasskey}");
    expect(submitAt).toBeGreaterThan(dialogAt);
    const submitTagAt = source.lastIndexOf("<HkButton", submitAt);
    expect(submitTagAt).toBeGreaterThan(0);
    const submitTagEnd = source.indexOf(">", submitAt);
    expect(submitTagEnd).toBeGreaterThan(submitTagAt);
    expect(source.slice(submitTagAt, submitTagEnd)).toContain(
      "disabled={!canChange.value || !passkeyPlatformOk}",
    );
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

  it("the capability gate names the WebAuthn interface (R24 finding)", () => {
    // MUT:passkey-capability-check — dropping the PublicKeyCredential
    // leg reddens this (a credentials-API-only browser would be
    // promised a ceremony the create call crashes out of; chest's
    // isPasskeyAvailable checks all three). R32: the textual pin was
    // satisfied by the util's own comment — the EXECUTED function is
    // pinned below, in a stubbed window.
    expect(passkeyUtilSource).toContain(
      'typeof window.PublicKeyCredential !== "undefined"',
    );
  });

  it("passkeySupported executes the WebAuthn interface check (R32 finding)", () => {
    // MUT:passkey-capability-exec — deleting the PublicKeyCredential
    // conjunct reddens this: the stubbed window HAS a secure context
    // and the credentials API but no WebAuthn interface, so the
    // executed answer must be false.
    const originalPKC = window.PublicKeyCredential;
    const originalSecure = Object.getOwnPropertyDescriptor(window, "isSecureContext");
    const originalCredentials = Object.getOwnPropertyDescriptor(navigator, "credentials");
    const set = (target: object, key: string, value: unknown): void => {
      Object.defineProperty(target, key, { value, configurable: true });
    };
    try {
      set(window, "isSecureContext", true);
      set(window, "PublicKeyCredential", undefined);
      set(navigator, "credentials", {});
      // Secure context + credentials API but NO WebAuthn interface.
      expect(passkeySupported()).toBe(false);
      // With the interface present the answer flips true.
      set(window, "PublicKeyCredential", class {});
      expect(passkeySupported()).toBe(true);
      // No credentials API at all: false even with the interface.
      set(navigator, "credentials", undefined);
      expect(passkeySupported()).toBe(false);
    } finally {
      if (originalSecure) Object.defineProperty(window, "isSecureContext", originalSecure);
      else delete (window as { isSecureContext?: unknown }).isSecureContext;
      if (originalPKC !== undefined) set(window, "PublicKeyCredential", originalPKC);
      else delete (window as { PublicKeyCredential?: unknown }).PublicKeyCredential;
      if (originalCredentials) Object.defineProperty(navigator, "credentials", originalCredentials);
      else delete (navigator as { credentials?: unknown }).credentials;
    }
  });

  it("the ceremony windows are not closable mid-ceremony (R24 finding)", () => {
    // MUT:passkey-dialogs-closable — dropping EITHER dialog's gate
    // reddens this: each gate is asserted on its own tag (R26 — a
    // file-wide toContain was satisfied by the sibling while one
    // reverted; Escape/overlay/✕ during the browser prompt would close
    // the window and let the header "+" reopen it into a second
    // concurrent ceremony — two permanent credentials).
    const enrolAt = source.indexOf("modelValue={passkeyEnrolling.value}");
    expect(enrolAt).toBeGreaterThan(0);
    const enrolTagAt = source.lastIndexOf("<HkAdaptiveDialog", enrolAt);
    expect(enrolTagAt).toBeGreaterThan(0);
    const enrolTagEnd = source.indexOf(">\n", enrolAt);
    expect(enrolTagEnd).toBeGreaterThan(enrolAt);
    expect(source.slice(enrolTagAt, enrolTagEnd)).toContain(
      "closable={!passkeyBusy.value}",
    );
    // Anchor on the dialog's OWN title key — the one attribute that
    // cannot be reordered away (it IS the dialog's identity) — and take
    // the whole block up to the next dialog: order-agnostic within the
    // tag, so an attribute reorder cannot drop the gate from the window
    // (R30: the @update anchor preceded :closable and a
    // semantics-preserving reorder excluded it).
    const renameTitleAt = source.indexOf('title={t("account.passkeyRename")}');
    expect(renameTitleAt).toBeGreaterThan(0);
    const renameTagAt = source.lastIndexOf("<HkAdaptiveDialog", renameTitleAt);
    expect(renameTagAt).toBeGreaterThan(0);
    const renameNextAt = source.indexOf("<HkAdaptiveDialog", renameTitleAt);
    const renameEnd = renameNextAt > 0 ? renameNextAt : renameTitleAt + 800;
    const renameWindow = source.slice(renameTagAt, renameEnd);
    expect(renameWindow).toContain("closable={!passkeyBusy.value}");
    expect(renameWindow).toContain("modelValue={passkeyRenaming.value !== null}");
    // ...and the opener short-circuits while a ceremony is live, BEFORE
    // the window opens (R31 M14: the guard after the open reopens the
    // window mid-ceremony — R24's two-concurrent-credentials defect).
    // MUT:passkey-opener-order — moving the guard below the open
    // reddens this. R32: the guard's POLARITY is pinned too — an
    // inverted or always-false condition would leave the exact literal
    // absent.
    const openAt = source.indexOf("function openPasskeyEnroll");
    const openBody = source.slice(openAt, openAt + 240);
    // R33 M17: the LIVE (last) occurrences — a dead pinned block planted
    // early must not satisfy the order; the last occurrences are the
    // shipped path.
    const guardAt = openBody.lastIndexOf("if (passkeyBusy.value) return;");
    expect(guardAt).toBeGreaterThan(0);
    const openLineAt = openBody.lastIndexOf("passkeyEnrolling.value = true;");
    expect(openLineAt).toBeGreaterThan(0);
    expect(guardAt).toBeLessThan(openLineAt);
    expect(openBody).not.toContain("if (!passkeyBusy.value) return;");
    expect(openBody).not.toContain("if (passkeyBusy.value === false) return;");
  });

  it("every way-in action on the page carries the lock gate (R28 finding)", () => {
    // MUT:passkey-page-lock-inventory — dropping ANY of the six
    // exact-gate sites or either provider-op guard reddens this. The
    // linked card's unlink ⋯ was the R4 defect species, live for a
    // locked session (R28's rendered probe: unlink enabled while
    // password/TOTP/manage/roster were disabled).
    expect(source.match(/disabled=\{!canChange\.value\}/g)?.length).toBe(6);
    // The password row's gate: its own tag too (R31 M10 — the count was
    // its only cover; a decoy on the rename Cancel kept it at six).
    // MUT:passkey-password-row-gate — dropping it reddens this.
    const passwordAt = source.indexOf("onSelect={() => openPasswordModal()}");
    expect(passwordAt).toBeGreaterThan(0);
    const passwordTagAt = source.lastIndexOf("<HkRowActions", passwordAt);
    expect(passwordTagAt).toBeGreaterThan(0);
    const passwordTag = exprAt(source.indexOf("{", passwordAt));
    expect(source.slice(passwordTagAt, passwordAt + passwordTag.length)).toContain(
      "disabled={!canChange.value}",
    );
    // The linked rows' unlink gate: anchored on its own select handler.
    const unlinkAt = source.indexOf("onSelect={() => (unlinkTarget.value = identity)}");
    expect(unlinkAt).toBeGreaterThan(0);
    const unlinkTagAt = source.lastIndexOf("<HkRowActions", unlinkAt);
    expect(unlinkTagAt).toBeGreaterThan(0);
    // Scope to THAT tag only: the lane's own opening tag carries the gate.
    expect(source.slice(unlinkTagAt, unlinkAt)).toContain("disabled={!canChange.value}");
    // The provider-op guards re-check the lock themselves, severally.
    const linkAt = source.indexOf("async function link");
    expect(linkAt).toBeGreaterThan(0);
    const linkBody = source.slice(linkAt, source.indexOf("async function confirmUnlink"));
    expect(linkBody).toContain("if (!canChange.value) return;");
    const confirmAt = source.indexOf("async function confirmUnlink");
    const confirmBody = source.slice(confirmAt, confirmAt + 400);
    expect(confirmBody).toContain("if (!row || !canChange.value) return;");
  });

  it("the enrolment window's error lane resets on each open (R11 finding)", () => {
    // A failed ceremony leaves its error in the alert; reopening the
    // window against a changed context must not re-render it.
    // MUT:passkey-error-reset — dropping the reset reddens this.
    const openAt = source.indexOf("function openPasskeyEnroll");
    expect(openAt).toBeGreaterThan(0);
    const openBody = source.slice(openAt, openAt + 220);
    expect(openBody).toContain('passkeyError.value = "";');
    expect(openBody.indexOf("passkeyEnrolling.value = true;")).toBeGreaterThan(
      openBody.indexOf('passkeyError.value = "";'),
    );
  });

  it("an always-offered surface still respects the mailbox lock (R4 finding)", () => {
    // The roster rows' ⋯ menu, the rename dialog's Save and the handlers
    // each carry the lock gate like every sibling row action on the page.
    // SITE-ANCHORED on purpose (R6 finding): the gates appear at several
    // call sites with identical text, so a file-wide `toContain` would be
    // satisfied by a sibling while the roster reverted — the R4 S2 crept
    // back in as a surviving mutation. Each assertion therefore scopes to
    // the element that owns it.
    // MUT:passkey-lock-gates — reverting ANY single site reddens this:
    // the row menu's gate, the rename Save's gate, or either handler's
    // re-check.
    const rowMenuAt = source.indexOf("passkeys.value.map((entry) =>");
    expect(rowMenuAt).toBeGreaterThan(0);
    // The row's own ⋯ lane sits AFTER its map in the render, and the
    // lane's scope runs to its own closing tag — a sibling lane (the
    // empty state's add button carries the same expression) cannot
    // satisfy the assertion on the reverted row's behalf.
    const rowMenuTagAt = source.indexOf("<HkRowActions", rowMenuAt);
    expect(rowMenuTagAt).toBeGreaterThan(rowMenuAt);
    const rowMenuTagEnd = source.indexOf("/>", rowMenuTagAt);
    expect(rowMenuTagEnd).toBeGreaterThan(rowMenuTagAt);
    expect(source.slice(rowMenuTagAt, rowMenuTagEnd)).toContain(
      "disabled={!canChange.value || passkeyBusy.value}",
    );

    // The security row's ⋯ (manage) is the enrolment window's entry from
    // the security card — its gate is its own site (R13: the only lock
    // gate with no pin; removing it was invisible).
    // MUT:passkey-manage-gate — deleting the expression reddens this.
    const manageAt = source.indexOf('t("account.passkeyManage")');
    expect(manageAt).toBeGreaterThan(0);
    const manageTagAt = source.lastIndexOf("<HkRowActions", manageAt);
    expect(manageTagAt).toBeGreaterThan(0);
    const manageTagEnd = source.indexOf("/>", manageAt);
    expect(manageTagEnd).toBeGreaterThan(manageAt);
    expect(source.slice(manageTagAt, manageTagEnd)).toContain(
      "disabled={!canChange.value}",
    );

    // The rename dialog's Save, anchored on its own click binding.
    expect(source).toContain(
      "disabled={!canChange.value}\n                onClick={() => applyRename(renamingEntry.value)}",
    );

    // The empty state's add button carries the same gate at its own site
    // (R12: the row menu's twin used to satisfy a file-wide check).
    const addBtnAt = source.indexOf("onClick={() => openPasskeyEnroll()}");
    expect(addBtnAt).toBeGreaterThan(0);
    const addBtnTagAt = source.lastIndexOf("<HkButton", addBtnAt);
    expect(addBtnTagAt).toBeGreaterThan(0);
    const addBtnTagEnd = source.indexOf(">", addBtnAt);
    expect(addBtnTagEnd).toBeGreaterThan(addBtnTagAt);
    expect(source.slice(addBtnTagAt, addBtnTagEnd)).toContain(
      "disabled={!canChange.value || passkeyBusy.value}",
    );

    // Both handlers re-check the lock themselves (severally, not jointly):
    // applyRename's guard, then dropPasskey's, each in its own function.
    const applyAt = source.indexOf("async function applyRename");
    const dropAt = source.indexOf("async function dropPasskey");
    expect(applyAt).toBeGreaterThan(0);
    expect(dropAt).toBeGreaterThan(applyAt);
    expect(source.slice(applyAt, dropAt)).toContain(
      "if (!entry || !canChange.value) return;",
    );
    expect(source.slice(dropAt, dropAt + 400)).toContain(
      "if (!entry || !canChange.value) return;",
    );
  });
});

describe("the roster's states", () => {
  it("settled-empty is an explicit empty state, never a skeleton", () => {
    // The roster's empty LANE: in the SFC it was `<template #empty>`, in
    // JSX it is the card's `empty: () => (` slot entry.
    const emptySlotAt = source.indexOf("empty: () => (", source.indexOf("passkeyRoster"));
    expect(emptySlotAt).toBeGreaterThan(0);
    const emptyBody = source.slice(emptySlotAt, emptySlotAt + 1600);
    expect(emptyBody).toContain("<HkEmptyState");
    expect(emptyBody).toContain('title={t("account.passkeyEmptyTitle")}');
    expect(emptyBody).toContain('description={t("account.passkeyEmptyHint")}');
    expect(emptyBody).not.toContain("<HkSkeletonList");
    // The empty state names the way out: the add action.
    expect(emptyBody).toContain('t("account.passkeyAdd")');
  });

  it("a refused read is an unknown state, never a false 'none yet' (R7 finding)", () => {
    // A locked session is refused BEFORE the ceremony is consulted
    // (`account.passkey.list` dispatches through require_mailbox_unlocked
    // first), so the roster must render "unavailable", not "no passkeys".
    // MUT:passkey-refusal-not-a-fact — collapsing the unknown state back
    // into the empty one reddens this.
    const emptySlotAt = source.indexOf("empty: () => (", source.indexOf("passkeyRoster"));
    // Wide enough for BOTH arms (unknown + settled-empty): element-scoped
    // finds inside, not a fixed window that shrinks under edits.
    const emptyBody = source.slice(emptySlotAt, emptySlotAt + 2600);
    // The unknown branch leads, keyed on its own flag.
    expect(emptyBody).toContain("passkeyUnknown.value ?");
    const unknownAt = emptyBody.indexOf("passkeyUnknown.value ?");
    expect(unknownAt).toBeGreaterThan(0);
    expect(emptyBody).toContain('t("account.passkeyUnknownTitle")');
    expect(emptyBody).toContain('t("account.passkeyUnknownHint")');
    // The genuine empty state is the SECOND arm — found structurally:
    // the unknown tag OPENS before its own condition, so the next
    // HkEmptyState after that condition is the settled-empty one
    // (R19: M21–M23 reddened on a whitespace-verbatim literal rather
    // than the property; this match is structural instead).
    const condAt = emptyBody.indexOf("passkeyUnknown.value ?");
    expect(condAt).toBeGreaterThan(0);
    // In a render function the condition governs a ternary whose arms are
    // the two panels: the UNKNOWN panel sits between the condition and the
    // `: (`, the settled-empty one after it. Anchor on the titles — the
    // tags themselves never carry the condition in JSX.
    const ternaryAt = emptyBody.indexOf(": (", condAt);
    expect(ternaryAt).toBeGreaterThan(condAt);
    const unknownTagAt = emptyBody.indexOf('t("account.passkeyUnknownTitle")', condAt);
    expect(unknownTagAt).toBeGreaterThan(condAt);
    const elseTagAt = emptyBody.indexOf('t("account.passkeyEmptyTitle")', condAt);
    expect(elseTagAt).toBeGreaterThan(ternaryAt);
    const elseBody = emptyBody.slice(elseTagAt - 200, elseTagAt + 300);
    expect(elseBody).toContain('t("account.passkeyEmptyTitle")');
    // ...and the flag is driven by the refusal path only.
    const loadAt = source.indexOf("async function loadPasskeys");
    const loadBody = source.slice(loadAt, source.indexOf("async function enrollPasskey"));
    expect(loadBody).toContain("passkeyUnknown.value = true;");
    // NotConfigured is still the "no roster" answer, not an unknown read.
    expect(loadBody).toContain('err.path === "Passkey.NotConfigured"');
    // The page keeps exactly ONE unlock call site (the locked strip at
    // the top) — the unknown state must not add a second.
    expect(source.match(/unlockRedirect\(route\.fullPath\)/g)?.length).toBe(1);
  });

  it("the dialog footers use the slot HkAdaptiveDialog actually reads (R35 finding)", () => {
    // HkAdaptiveDialog reads the `footer` SLOT (either shell) and the
    // `footerActions` PROP — never a `footerActions` slot. Every dialog
    // here used `<template #footerActions>`, which no shell reads: its
    // buttons (Cancel / Save / Add passkey / Enable TOTP) rendered
    // NOWHERE. Probed empirically with the pinned 0.55.537 build.
    // In the render-function form the slot is an `footer: () => (`
    // entry of the children object; the dead spelling has no JSX form
    // at all, so the negative pin reads the SFC token and the positive
    // one counts the live slot entries.
    // MUT:passkey-dialog-footer-slot — reverting a footer reddens this.
    expect(source).not.toContain("#footerActions");
    expect(source.match(/footer: \(\) => \(/g)?.length).toBe(5);
    // The same dead slot lived in three other views (11 sites repo-wide);
    // all are converted, so the family-wide sweep is pinned too. The
    // three sources are READ COMMENTS-BLANKED now (the `.vue` → `.tsx`
    // slice): every one of them documents the dead spelling in its own
    // header, and a token that survives only in a comment is not a slot.
    // The dead spelling has no JSX form at all, so the negative pin reads
    // the SFC token on the blanked text — an editor cannot reintroduce it
    // by writing a comment.
    // MUT:footer-slot-sweep — reintroducing `#footerActions` anywhere
    // reddens this.
    const otherViews = [
      blankComments("NetListsView.tsx", netListsViewSource),
      blankComments("NetMcpView.tsx", netMcpViewSource),
      blankComments("UsersView.tsx", usersViewSource),
    ].join("\n");
    expect(otherViews).not.toContain("#footerActions");
  });

  it("the enrol handler awaits the ceremony and closes in its SUCCESS branch (R34 finding)", () => {
    // MUT:passkey-enrol-await-and-close — firing the ceremony without
    // awaiting it, removing the close-after-success, moving the close
    // into a finally (a genuine failure now closes the window and
    // discards the operator's label), leaving no arm to close it, or
    // commenting the close out — ALL redden this. R34: the close is
    // pinned to the TRY BODY (comment-stripped), after the awaited
    // ceremony, and with no finally in the handler.
    const enrolAt = source.indexOf("async function enrollPasskey");
    expect(enrolAt).toBeGreaterThan(0);
    const enrolBody = source.slice(enrolAt, source.indexOf("async function applyRename"));
    // The handler pins read comment-blanked text (R34 M17 — a
    // commented-out close survived): the house blanker already ran over
    // the whole source, so no second stripper is needed here.
    const tryStart = enrolBody.indexOf("try {");
    expect(tryStart).toBeGreaterThan(0);
    const tryBody = enrolBody.slice(tryStart, enrolBody.indexOf("} catch"));
    const awaitedAt = tryBody.indexOf("await registerPasskey(name);");
    expect(awaitedAt).toBeGreaterThan(0);
    const closeAt = tryBody.indexOf("passkeyEnrolling.value = false;", awaitedAt);
    expect(closeAt).toBeGreaterThan(awaitedAt);
    // Success-branch ownership (R34): the close lives INSIDE the try —
    // a finally-close or a no-arm close leaves tryBody without it, and
    // the handler's own busy-clearing finally is outside this slice.
  });

  it("the unknown flag has a lifecycle, not just a branch (R8 finding)", () => {
    // MUT:passkey-unknown-lifecycle — dropping the success-path reset,
    // the refusal's row clear, or the failure's row clear reddens this.
    // R8: a stale roster plus a set flag read as fresh data; the rows
    // must clear on EVERY non-success answer.
    const loadAt = source.indexOf("async function loadPasskeys");
    const loadBody = source.slice(loadAt, source.indexOf("async function enrollPasskey"));
    const tryEnd = loadBody.indexOf("} catch");
    const catchEnd = loadBody.indexOf("} finally");
    const tryBody = loadBody.slice(0, tryEnd);
    const catchBody = loadBody.slice(tryEnd, catchEnd);
    // Success: rows land AND the flag resets.
    expect(tryBody).toContain("passkeys.value = await listPasskeys();");
    expect(tryBody).toContain("passkeyUnknown.value = false;");
    // NotConfigured: a genuine zero — rows cleared, flag stays false.
    const notConfiguredAt = catchBody.indexOf('err.path === "Passkey.NotConfigured"');
    const catchAfter = catchBody.slice(notConfiguredAt, catchBody.indexOf("return;", notConfiguredAt));
    expect(catchAfter).toContain("passkeys.value = [];");
    // R10: the arm's own flag line — without this, flagging an
    // unconfigured deployment as "unknown" stayed green, inverting the
    // false-negative the unknown state exists to prevent.
    expect(catchAfter).toContain("passkeyUnknown.value = false;");
    // Any other refusal: unknown AND rows cleared (stale rows must not
    // pose as a fresh answer, and a cleared flag over kept rows would
    // be exactly that).
    const tail = catchBody.slice(catchBody.indexOf("return;", notConfiguredAt));
    expect(tail).toContain("passkeys.value = [];");
    expect(tail).toContain("passkeyUnknown.value = true;");
    // R25: the unknown card IS the statement of the refusal — the catch
    // never toasts (the gate this replaces could not see the strip's
    // render timing, and toasting the card's own sentence a second time
    // is duplication in every regime).
    // MUT:passkey-refusal-no-toast — re-adding any toast to the read
    // path reddens this.
    expect(loadBody).not.toContain("toastError");
    // The settle latch is the hinge between "loading" and "answered":
    // without this pin, dropping the finally's write reintroduces the
    // skeleton-forever defect silently (R12).
    // MUT:passkey-settle-latch — deleting the finally's write reddens
    // this.
    const finallyBody = loadBody.slice(catchEnd);
    expect(finallyBody).toContain("passkeyLoaded.value = true;");
  });

  it("the roster skeleton is the loading lane only", () => {
    const loadingAt = source.indexOf("!passkeyLoaded.value ?");
    expect(loadingAt).toBeGreaterThan(0);
    const skeletonAt = source.indexOf("<HkSkeletonList", loadingAt);
    expect(skeletonAt).toBeGreaterThan(loadingAt);
    // The skeleton stands BEFORE the rows branch, not after it in an
    // empty slot.
    const rowsAt = source.indexOf("passkeys.value.map((entry) =>", loadingAt);
    expect(rowsAt).toBeGreaterThan(skeletonAt);
  });

  it("every in-card skeleton sits inside the inset lane", () => {
    // MUT:passkey-inset-lane — each skeleton is wrapped in
    // .ay-card-loading so the card's rounded corners do not cut through
    // full-bleed bars.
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

describe("the enrolment flow classifies the authenticator's refusals (WP-C)", () => {
  it("MUT:already-registered-classified — a re-enrolment is the friendly outcome", () => {
    // The browser's InvalidStateError AND the server's named refusal both
    // classify to the already-registered copy (R12-A chest parity).
    expect(source).toContain("classifyPasskeyFailure(err)");
    expect(source).toContain('kind === "already_registered"');
    // The server refusal is matched on the STRUCTURED path (the master
    // law: err.path, never the message prose) — MUT:already-registered-structured.
    expect(source).toContain('err.path === "Passkey.AlreadyRegistered"');
    expect(source).not.toContain('includes("Passkey.AlreadyRegistered")');
    // The branch BODY reads the friendly key (R7-t6-b M5c: reverting the
    // assignment to generic prose while keeping the branch shape survived
    // everything). Bounded: between the arm's condition and the else's
    // generic assignment, only the friendly form may appear.
    const armAt = source.indexOf('kind === "already_registered" ||');
    const elseAt = source.indexOf("passkeyError.value = String(err instanceof Error", armAt);
    expect(elseAt).toBeGreaterThan(armAt);
    // The region INCLUDING the else's generic assignment: an appended
    // overwrite after the else (R14-A's escape) would make the generic
    // count 2 instead of the exactly-one legitimate else assignment.
    const region = source.slice(armAt, elseAt + 240);
    expect(region.split("passkeyError.value = String(err instanceof Error").length - 1).toBe(1);
    const armBlock = source.slice(armAt, elseAt);
    expect(armBlock).toContain('passkeyError.value = t("account.passkeyAlreadyRegistered")');
    expect(armBlock).not.toContain("passkeyError.value = String");
    // The util maps the browser's error name.
    expect(classifyPasskeyFailure(new DOMException("dup", "InvalidStateError"))).toBe(
      "already_registered",
    );
  });

  it("MUT:rp-id-preflight — the ceremony refuses a mismatched RP ID by name", () => {
    // C3 (chest parity): structural pre-check AFTER the options arrive.
    expect(rpIdValidForOrigin("mail.example.test", "https://mail.example.test")).toBe(true);
    expect(rpIdValidForOrigin("example.test", "https://mail.example.test")).toBe(true);
    expect(rpIdValidForOrigin("other.test", "https://mail.example.test")).toBe(false);
    expect(rpIdValidForOrigin("example.test", "not a url")).toBe(false);
    // Both sides canonicalise: unicode RP IDs (punycode'd on comparison)
    // and case-insensitivity (R10-t3-a's S2).
    expect(rpIdValidForOrigin("例え.test", "https://例え.test")).toBe(true);
    expect(rpIdValidForOrigin("EXAMPLE.TEST", "https://mail.example.test")).toBe(true);
    expect(rpIdValidForOrigin("例え.test", "https://xn--r8jz45g.test")).toBe(true);
    // Both ceremonies carry the GATE LINE — R1-t2-a: the occurrence
    // count included doc comments, so deleting one call site still
    // passed. Count the exact gate lines instead.
    expect(passkeyUtilSource.match(/if \(!rpIdValidForOrigin\(options\.rp_id, window\.location\.origin\)\)/g)?.length ?? 0).toBe(2);
    // And the port must NOT break the pre-flight (R1-t2-c S0): hostname,
    // not host.
    expect(passkeyUtilSource).toContain("new URL(origin).hostname");
  });

  it("MUT:edge-dual-store-advisory — the enrolment editor warns on Edge", () => {
    // C4 (chest parity): Edge keeps two passkey stores; the advisory is
    // UA-triggered inside the enrolment editor.
    // INSIDE the enrolment form (after the unsupported hint), not
    // card-wide — R1-t2-c: a card-level banner nagged every Edge visitor
    // whether or not they were enrolling.
    const formUnsupported = source.indexOf('message={t("account.passkeyUnsupported")}');
    const edgeAt = source.indexOf("edgeLike ?");
    const formError = source.indexOf("passkeyError.value ?");
    expect(formUnsupported).toBeGreaterThan(0);
    expect(edgeAt).toBeGreaterThan(formUnsupported);
    expect(formError).toBeGreaterThan(edgeAt);
    expect(source).toContain('message={t("account.passkeyEdgeAdvisory")}');
    // The UA MATCH itself (R1-t2-b M5: `isEdgeLike() → false` survived the
    // type-only pin) — behaviour, not just type.
    vi.stubGlobal("navigator", { userAgent: "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0" });
    expect(isEdgeLike()).toBe(true);
    vi.stubGlobal("navigator", { userAgent: "Mozilla/5.0 (Macintosh) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36" });
    expect(isEdgeLike()).toBe(false);
    vi.unstubAllGlobals();
    expect(isEdgeLike()).toBeTypeOf("boolean");
  });
});
