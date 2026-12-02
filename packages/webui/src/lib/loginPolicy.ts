import { ref, type Ref } from "vue";

import { rpc } from "./rpc";
import type { HkLoginDiscovery } from "@celestia-island/hikari";

/**
 * The deployment's login policy, fetched ONCE per page load and shared by
 * every sign-in surface (today: the login page's channel strip).
 *
 * 2026-12-02 user report: the channel strip appeared only after the
 * policy round trip completed — the page booted with one tab and grew the
 * rest mid-flight. The fix is the family's own shape (erp's
 * `useLoginMethods`): a MODULE-LEVEL single-flight promise kicked at
 * import time, so the request races the first paint instead of waiting
 * for a component mount.
 *
 * The failure contract is fail-open on purpose (the same rule erp
 * states): while unanswered, `policy` keeps the LOCAL shape
 * (`password: true`, no provider lanes) — the mailbox card always works,
 * so a transient probe failure can never brick the sign-in. A settled
 * probe replaces the local shape exactly once; there is no retry loop
 * (a refresh re-runs everything, and an unconfigured lane must not
 * surface as a dead option).
 */

/** The local fallback: the mailbox card alone, before/unless the server
 *  names more lanes. */
export const LOCAL_LOGIN_POLICY: HkLoginDiscovery = {
  version: 1,
  mode: "local",
  password: true,
  methods: [],
};

/** The shared state: the policy once settled, else the local fallback. */
export const loginPolicy: Ref<HkLoginDiscovery> = ref(LOCAL_LOGIN_POLICY);

let inflight: Promise<void> | null = null;

async function probe(): Promise<void> {
  try {
    loginPolicy.value = await rpc.call<HkLoginDiscovery>("session.loginPolicy", {
      token: null,
    });
  } catch {
    // Fail-open: the local shape IS the settled value already.
  }
}

/** Kicked at module import; idempotent — later callers join the same
 *  single flight instead of re-fetching. */
inflight = probe();

/** Joins the module-level flight (never a second request). Returns when
 *  the policy has settled (local fallback counts as settled). */
export function ensureLoginPolicy(): Promise<void> {
  return inflight ?? Promise.resolve();
}
