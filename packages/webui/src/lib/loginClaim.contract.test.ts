/**
 * The registration form's contract (2026-12-02, option 1: a first sign-in
 * claims a mailbox the administrator PRE-CREATED; nothing is provisioned).
 *
 * Two halves are pinned here, because neither is observable from a unit
 * test: the view's own wiring (the form is gated on the phase the callback
 * lands in, and the submit is the ONE call that turns the claim into a
 * link) and the copy (a screen nobody can read is not a screen).
 *
 * The view is read as its compiler reads it: a `.tsx` file IS a TypeScript
 * source file, so comments are stripped with the TypeScript parser before
 * counting — a comment or a string that merely spells the call is not a
 * call, while the call's own string argument stays.
 *
 * The old SFC split script/template blocks; the `.tsx` port keeps that
 * scoping by splitting at the render function (everything before
 * `return () => (` is the setup body, everything after is the JSX) —
 * whole-file assertions would let a render-side token satisfy a
 * setup-side pin and vice versa.
 */
import { describe, expect, it } from "vitest";
import ts from "typescript";

import viewSource from "../views/LoginView.tsx?raw";
import { t } from "../lib/i18n";

/** Blank COMMENTS only. The call's argument is a string literal, so it is
 *  kept: what must not count is a comment spelling the call. */
const commentFree = (() => {
  const sf = ts.createSourceFile(
    "LoginView.tsx",
    viewSource,
    ts.ScriptTarget.Latest,
    false,
    ts.ScriptKind.TSX,
  );
  const ranges: Array<[number, number]> = [];
  const walk = (node: ts.Node): void => {
    const isComment =
      node.kind >= ts.SyntaxKind.FirstTriviaToken &&
      node.kind <= ts.SyntaxKind.LastTriviaToken;
    if (isComment) {
      ranges.push([node.getStart(sf), node.getEnd()]);
    }
    ts.forEachChild(node, walk);
  };
  walk(sf);
  ranges.sort((a, b) => a[0] - b[0]);
  let out = "";
  let copied = 0;
  for (const [start, end] of ranges) {
    if (start < copied) continue;
    out += viewSource.slice(copied, start) + " ".repeat(end - start);
    copied = end;
  }
  return out + viewSource.slice(copied);
})();

/** The two regions, split at the render function. */
const renderAt = commentFree.indexOf("return () => (");
const scriptCode = renderAt > 0 ? commentFree.slice(0, renderAt) : commentFree;
const template = renderAt > 0 ? commentFree.slice(renderAt) : "";

/** Occurrences of `needle` in the setup body (never in a comment). */
function callsTo(needle: string): number {
  return scriptCode.split(needle).length - 1;
}

describe("the first-sign-in registration form", () => {
  it("submits the claim through exactly one RPC", () => {
    // MUT:claim-submit-missing — the form without its call links nothing.
    expect(callsTo(`"session.claimMailbox"`)).toBe(1);
  });

  it("is the screen the callback's claim lands on", () => {
    // The route reads `?claim=` and enters the claim phase; the render
    // gates the card on it.
    expect(scriptCode).toContain('route.query.claim');
    expect(scriptCode).toContain(`phase.value = "claim"`);
    expect(template).toContain(`phase.value === "claim" ?`);
    // MUT:claim-form-unreachable — a phase nothing renders is a dead end.
    expect(template).toContain("void submitClaim();");
  });

  it("edits the mailbox NAME through HkInput's suffix, never the domain", () => {
    // 2026-12-03 ruling + review: the name is editable through the family
    // input's SUFFIX slot (the domain is the server's, matched), and the
    // submit sends only the local part — the server re-derives the domain
    // from the claim.
    expect(template).toContain("<HkInput");
    expect(template).toContain("modelValue={claimLocal.value}");
    expect(template).toContain("suffix: () =>");
    expect(template).toContain("{claimDomain.value}");
    expect(scriptCode).toContain("local_part: claimLocal.value.trim()");
    expect(scriptCode.includes("domain:")).toBe(false);
  });

  it("gates the credentials card on the server's password flag", () => {
    // R2 F-R2-6: under the federated sign-in the credentials card would
    // submit to a server that refuses password logins. The gate reads the
    // discovery's own word, and it is MUT-pinned (carrying the card
    // unconditionally is the regression).
    expect(scriptCode).toContain("loginPolicy.value.password === true");
    expect(scriptCode).toContain("mailboxAllowed ? [mailbox] : []");
  });

  it("reads the claim query before stripping it", () => {
    // R1 F2: the URL strip used to run BEFORE the reads, so the form
    // always rendered an empty mailbox. The read index must precede the
    // replace index in the mounted hook.
    const readAt = scriptCode.indexOf("String(route.query.address");
    const stripAt = scriptCode.indexOf('router.replace({ path: "/login"');
    expect(readAt).toBeGreaterThan(0);
    expect(stripAt).toBeGreaterThan(0);
    // MUT:claim-read-after-strip — swapping the order reddens this.
    expect(readAt).toBeLessThan(stripAt);
  });

  it("carries its copy in every locale", () => {
    // A missing key renders the raw key in front of a first-time visitor.
    for (const key of [
      "claim.title",
      "claim.desc",
      "claim.addressLabel",
      "claim.nameLabel",
      "claim.submit",
      "claim.pending",
      "err.claimInvalid",
    ]) {
      expect(t(key)).not.toBe(key);
    }
  });
});
