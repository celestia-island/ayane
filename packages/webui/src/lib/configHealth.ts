/** The configuration audit shared across the shell and the health module.
 *
 *  The sidebar's config badge must move while the user is on ANY page (a
 *  check the deployment just grew, a fix applied in another tab), so the
 *  issue list lives in one module-scope ref the shell's nav reads at
 *  render — the same direction the inbox unread count flows, just with a
 *  different NATURE: the number is problems found, not mail waiting, and
 *  nothing here ever decrements on a click. Only the audit fixing itself
 *  clears it.
 *
 *  Polled only for admins (`session.whoami`'s answer gates the start):
 *  the RPC is an auditor-tier read, and a plain user's panel would just
 *  collect rejections. A failed poll keeps the last list — the badge
 *  must not flicker off because one probe timed out.
 */

import { ref } from "vue";

import { rpc } from "./rpc";

/** One row of `admin.health.config`'s reply. */
export interface ConfigIssue {
  /** Stable machine id (`dkim.key-missing`, `cert.expired`, …). */
  id: string;
  /** `error` or `warn`. */
  severity: "error" | "warn";
  /** The hosted domain, when the issue is per-domain. */
  domain?: string;
  /** What was found, in one line (server-written English, like the DNS
   *  wizard's detail column). */
  summary: string;
}

/** The last audit's rows, `null` until the first poll answers (and after
 *  a logout-and-back, where a stale list would badge a fresh session). */
export const configIssues = ref<ConfigIssue[] | null>(null);

/** Issue rows the badge counts: both severities — a warning is exactly
 *  the thing an operator wants to see before it becomes an error. */
export function configIssueCount(): number {
  return configIssues.value?.length ?? 0;
}

/** One poll. Errors are swallowed by design: the audit is a convenience
 *  over a working panel, not a dependency of it. */
export async function refreshConfigHealth(): Promise<void> {
  try {
    const reply = await rpc.call<{ items: ConfigIssue[] }>("admin.health.config");
    configIssues.value = reply.items;
  } catch {
    // Keep the last answer (or `null`): a badge that vanishes on a
    // transient failure would hide exactly the problem it exists to show.
  }
}

/** Machine id → i18n key for the short label. Ids are the server's
 *  contract; a row whose id this map does not know renders the raw id —
 *  visible, honest, and never a blank row when the server learns a new
 *  check before this build does. */
const ISSUE_LABEL_KEYS: Record<string, string> = {
  "state.invalid": "health.issue.stateInvalid",
  "apply.no-snapshot": "health.issue.applyNoSnapshot",
  "apply.dkim-stale": "health.issue.applyDkimStale",
  "dkim.selector-missing": "health.issue.dkimSelectorMissing",
  "dkim.key-missing": "health.issue.dkimKeyMissing",
  "dkim.key-invalid": "health.issue.dkimKeyInvalid",
  "tls.unloadable": "health.issue.tlsUnloadable",
  "cert.unreadable": "health.issue.certUnreadable",
  "cert.expired": "health.issue.certExpired",
  "cert.expiring": "health.issue.certExpiring",
};

/** The localized short label for an issue; unknown ids render as themselves. */
export function issueLabelKey(id: string): string {
  return ISSUE_LABEL_KEYS[id] ?? id;
}
