/**
 * The config-health store: the badge's count and the label map.
 *
 * The badge counts rows — both severities (a warning is exactly the thing
 * an operator wants to see before it becomes an error), zero for no audit
 * yet, and it never decrements on anything but a fresh audit. The label
 * map keys on the server's machine ids; an id this build does not know
 * renders AS THE ID — visible and honest, never a blank row when the
 * server learns a new check first.
 *
 * MUT:health-count-both-severities — dropping `warn` rows from the count
 * (or counting `null` as zero-length noise) reddens this.
 * MUT:health-unknown-id-visible — mapping an unknown id to an empty
 * string reddens this.
 */
import { describe, expect, it } from "vitest";

import {
  configIssueCount,
  configIssues,
  issueLabelKey,
  type ConfigIssue,
} from "./configHealth";

function issue(id: string, severity: ConfigIssue["severity"]): ConfigIssue {
  return { id, severity, summary: "x" };
}

describe("configIssueCount", () => {
  it("counts rows of both severities", () => {
    configIssues.value = [
      issue("cert.expired", "error"),
      issue("cert.expiring", "warn"),
      issue("dkim.key-missing", "error"),
    ];
    expect(configIssueCount()).toBe(3);
  });

  it("is zero for a clean audit and for no audit yet", () => {
    configIssues.value = [];
    expect(configIssueCount()).toBe(0);
    configIssues.value = null;
    expect(configIssueCount()).toBe(0);
  });

  it("follows the store's ref (the sidebar reads it at render)", () => {
    configIssues.value = [issue("cert.expired", "error")];
    expect(configIssueCount()).toBe(1);
    configIssues.value = [];
    expect(configIssueCount()).toBe(0);
    configIssues.value = null;
  });
});

describe("issueLabelKey", () => {
  it("maps the server's machine ids to label keys", () => {
    expect(issueLabelKey("dkim.key-missing")).toBe("health.issue.dkimKeyMissing");
    expect(issueLabelKey("cert.expired")).toBe("health.issue.certExpired");
    expect(issueLabelKey("apply.dkim-stale")).toBe("health.issue.applyDkimStale");
  });

  it("renders an unknown id as itself, never blank", () => {
    expect(issueLabelKey("some-future-check")).toBe("some-future-check");
  });
});
