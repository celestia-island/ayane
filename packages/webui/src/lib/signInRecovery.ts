/**
 * What to DO about a provider sign-in failure.
 *
 * hikari's table (`oauthErrorText`) answers "what happened" — and it answers
 * it in the family's neutral voice, correctly: a shared sentence cannot name
 * this deployment's account page or its admin console. Two of ayane's own
 * reasons carry a remedy that is genuinely ayane's:
 *
 *  - `unlinked` — the identity proved itself but no mailbox is linked to it.
 *    "Not linked yet" without "sign in with your password, then link it from
 *    the account page" leaves the visitor with a closed door and no handle.
 *  - `unknown_provider` / `not_configured` — federated sign-in is not set up
 *    on THIS server. hikari already says "ask an administrator to finish the
 *    setup"; what it cannot say is WHERE, so the remedy supplies only the
 *    destination ("Admin · Domains") and never repeats the ask.
 *
 * So the reason's sentence stays hikari's, and the remedy is appended here —
 * one helper, both call sites (the failed sign-in screen and the account
 * page's link notice), so the two can never drift into two remedies.
 *
 * The strings are ayane's catalogue (`login.recover*`), so they follow the
 * panel's own language, like the rest of the app's copy. They are written to
 * COMPLETE hikari's sentence, not to restate it (2026-12-04 review, R3: the
 * first draft produced "Ask an administrator to finish the setup. Ask an
 * administrator to set it up under Admin · Domains." — the phrase twice).
 */
import { oauthErrorText, type OAuthErrorTranslate } from "@celestia-island/hikari";

import { t } from "./i18n";

// No install-time gate here: this module is on the APP's import chain, and
// the probe reads `node:fs` (R4 — it had no business in a shipped bundle).
// The gate runs at module scope in the two test files that depend on it. Note
// for anyone tempted to re-add it: the line below is a CALL site, so under a
// re-pointed symlink with a warm cache `oauthErrorText` is undefined HERE
// rather than at a type error — which is why that case is caught by the
// disk probe in `hikariVersion.test.ts`, not by this comment.
/** The reason's own remedy, or "" when the table's sentence is all there is
 *  to say (the remaining twelve reasons are self-explanatory: "try again",
 *  "the provider could not be reached", "this sign-in expired"). */
export function signInRecovery(reason: string): string {
  switch (reason) {
    case "unlinked":
      return t("login.recover.unlinked");
    case "unknown_provider":
    case "not_configured":
    case "unconfigured":
      return t("login.recover.unconfigured");
    default:
      return "";
  }
}

/** One line for a failed sign-in: the table's sentence, then — when the
 *  reason has one — ayane's remedy. `translate` is hikari's own, so the
 *  sentence is in the family's language and the remedy in the panel's. */
export function signInFailureLine(reason: string, translate: OAuthErrorTranslate): string {
  const sentence = oauthErrorText(reason, translate);
  const recovery = signInRecovery(reason);
  return recovery ? `${sentence} ${recovery}` : sentence;
}
