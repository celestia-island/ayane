/**
 * The domains page's health module: the audit's rows, rendered.
 *
 * Source pins in the house style (the rendered shape is the contract, and
 * an editor cannot reorder a slot away):
 *
 * MUT:health-module-route-arm — collapsing the module resolver back to
 * `dns ? dns : tls` reddens this (the health segment would silently
 * render TLS).
 * MUT:health-fetch-arm — dropping `health` from the fetch guard reddens
 * this (the module would show a skeleton forever, or another module's
 * answer).
 * MUT:health-row-key-unique — pointing `rowKey` back at the raw `id`
 * reddens this: the same check can fire per DOMAIN, so id alone
 * duplicates rows and Vue's keying collapses them.
 * MUT:health-severity-badge — rendering the severity as bare text
 * instead of a badge (error red / warn amber) reddens this.
 * MUT:health-issue-localized — rendering `row.id` directly instead of
 * through `issueLabelKey` reddens this.
 * MUT:health-empty-explicit — a bare text line instead of the family
 * empty-state panel reddens this.
 *
 * The shell half lives here too, as source pins on the layout: the badge
 * rides the net-cert menu item in the SAME field the inbox unread count
 * uses (`badge`), and the poll is gated on the session being an admin's.
 */
import { describe, expect, it } from "vitest";

import { blankComments } from "../lib/commentBlank";
import viewSource from "./NetCertView.tsx?raw";
import shellSource from "../layouts/ShellLayout.tsx?raw";

/** Comments blanked (length-preserving): the assertions read the
 *  rendered shape, never a comment. */
const source = blankComments("NetCertView.tsx", viewSource);
const shell = blankComments("ShellLayout.tsx", shellSource);

describe("the health module's routing and fetch", () => {
  it("resolves its own URL segment", () => {
    expect(source.indexOf(`if (route.params.module === "health") return "health";`)).toBeGreaterThan(0);
  });

  it("fetches through the same guarded arm the other modules use", () => {
    const arm = source.indexOf(`else if (stage === "health") void loadHealth(ticket);`);
    expect(arm).toBeGreaterThan(0);
    // The guard is one stamp shared by all three arms: a slow answer from
    // one module can never land in another.
    expect(source.indexOf(`const ticket = ++fetches;`)).toBeGreaterThan(0);
  });
});

describe("the health table", () => {
  it("keys rows on a composite, not the raw id", () => {
    expect(source.indexOf("rowId: `${row.id}:${row.domain ?? \"global\"}:${index}`")).toBeGreaterThan(0);
    expect(source.indexOf(`rowKey="rowId"`)).toBeGreaterThan(0);
    expect(source.indexOf(`rowKey="id"`)).toBe(-1);
  });

  it("badges the severity, error red / warn amber", () => {
    const at = source.indexOf(`"cell-severity"`);
    expect(at).toBeGreaterThan(0);
    const arm = source.slice(at, source.indexOf("cell-issue"));
    expect(arm).toContain(`"error"`);
    expect(arm).toContain(`"warning"`);
  });

  it("renders the localized issue label and the global scope fallback", () => {
    expect(source.indexOf(`t(issueLabelKey(row.id))`)).toBeGreaterThan(0);
    expect(source.indexOf(`row.domain ?? t("health.scope.global")`)).toBeGreaterThan(0);
  });

  it("settles an empty audit on the family empty-state panel", () => {
    expect(source.indexOf(`emptyTitle={t("health.empty")}`)).toBeGreaterThan(0);
  });
});

describe("the shell half", () => {
  it("rides the net-cert menu item's badge field", () => {
    const at = shell.indexOf(`key: "net-cert"`);
    expect(at).toBeGreaterThan(0);
    const entry = shell.slice(at, shell.indexOf(`key: "net-traffic"`));
    expect(entry).toContain("badge:");
    expect(entry).toContain("configIssueCount()");
  });

  it("polls only for an admin session, on the interval bus", () => {
    expect(shell.indexOf("if (who.admin) {")).toBeGreaterThan(0);
    expect(shell.indexOf("scheduleInterval(() => void refreshConfigHealth()")).toBeGreaterThan(0);
  });
});
