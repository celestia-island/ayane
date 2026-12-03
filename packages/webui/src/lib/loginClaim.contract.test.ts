/**
 * The registration form's contract (2026-12-02, option 1: a first sign-in
 * claims a mailbox the administrator PRE-CREATED; nothing is provisioned).
 *
 * Two halves are pinned here, because neither is observable from a unit
 * test: the view's own wiring (the form is gated on the phase the callback
 * lands in, and the submit is the ONE call that turns the claim into a
 * link) and the copy (a screen nobody can read is not a screen).
 *
 * The view is read as its compilers read it: a comment or a string that
 * merely spells the call is not a call, so the script block is stripped
 * with the TypeScript parser before counting.
 */
import { describe, expect, it } from "vitest";
import ts from "typescript";
import { parse } from "vue/compiler-sfc";

import viewSource from "../views/LoginView.vue?raw";
import { t } from "../lib/i18n";

/** Blank COMMENTS only. The call's argument is a string literal, so it is
 *  kept: what must not count is a comment spelling the call. */
function stripComments(text: string): string {
  const sf = ts.createSourceFile(
    "LoginView.ts",
    text,
    ts.ScriptTarget.Latest,
    false,
    ts.ScriptKind.TS,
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
    out += text.slice(copied, start) + " ".repeat(end - start);
    copied = end;
  }
  return out + text.slice(copied);
}

const sfc = parse(viewSource, { filename: "LoginView.vue" });
const scriptCode = sfc.descriptor.scriptSetup
  ? stripComments(sfc.descriptor.scriptSetup.content)
  : "";
const template = sfc.descriptor.template?.content ?? "";

/** Occurrences of `needle` in the code (never in a comment or a string). */
function callsTo(needle: string): number {
  return scriptCode.split(needle).length - 1;
}

describe("the first-sign-in registration form", () => {
  it("submits the claim through exactly one RPC", () => {
    // MUT:claim-submit-missing — the form without its call links nothing.
    expect(callsTo(`"session.claimMailbox"`)).toBe(1);
  });

  it("is the screen the callback's claim lands on", () => {
    // The route reads `?claim=` and enters the claim phase; the template
    // gates the card on it.
    expect(scriptCode).toContain('route.query.claim');
    expect(scriptCode).toContain(`phase.value = "claim"`);
    expect(template).toContain(`phase === 'claim'`);
    // MUT:claim-form-unreachable — a phase nothing renders is a dead end.
    expect(template).toContain("submitClaim");
  });

  it("lets the visitor edit the mailbox NAME but never the domain", () => {
    // 2026-12-03 ruling: the local part is editable (it can even name a
    // mailbox that will then be provisioned), while the DOMAIN is the
    // server's — matched, shown read-only beside the editable handle.
    expect(template).toContain("v-model=\"claimLocal\"");
    expect(template).toContain('class="claim-domain"');
    expect(template).toContain("{{ claimDomain }}");
    // The server re-derives the domain from the claim; the form sends
    // only the local part.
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
    const stripAt = scriptCode.indexOf("router.replace({ path: \"/login\"");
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