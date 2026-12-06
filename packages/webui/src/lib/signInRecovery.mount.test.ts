/**
 * A failed sign-in tells the visitor what HAPPENED and what to DO — pinned
 * by MOUNTING the two real screens, not by reading a helper.
 *
 * The sentence is hikari's (`oauthErrorText`, family-neutral by design — a
 * shared line cannot name this deployment's account page or its admin
 * console). ayane's own dictionary carried the remedy inline for two
 * reasons, and the migration to the upstream table dropped it:
 *
 *   unlinked            "… not linked to any account yet."               (upstream)
 *                    →  "Sign in with your mailbox password first, then
 *                        link it from the account page."                  (ayane)
 *   unknown_provider / not_configured / unconfigured
 *                       "… not configured for this deployment. Ask an
 *                        administrator to finish the setup."             (upstream)
 *                    →  "Ask an administrator to set it up under
 *                        Admin · Domains."                                (ayane)
 *
 * "Ask an administrator" is true and unactionable; the visitor reading it
 * may BE the administrator. So `signInRecovery` appends ayane's half, and
 * these tests mount `LoginView` and `AccountView` for real (raw `createApp`,
 * the repo's convention) and read the rendered line.
 *
 * MUT:recovery-remedy-dropped — returning "" from `signInRecovery`, or
 * calling `oauthErrorText` directly at a call site again, turns this red.
 */
import { createApp, nextTick, type App } from "vue";
import { afterEach, describe, expect, it } from "vitest";
import { createMemoryHistory, createRouter } from "vue-router";

import { rpc } from "./rpc";
import { LOCALES, locale, setAppLocale, t } from "./i18n";
import { signInRecovery } from "./signInRecovery";

import AccountView from "../views/AccountView.tsx";
import LoginView from "../views/LoginView.tsx";

const mounted: Array<{ app: App; container: HTMLElement }> = [];

/** Stub the transport: every call answers with the given value, and the
 *  surfaces' reads resolve instead of hanging on a socket. */
function stubRpc(answers: Record<string, unknown>): () => void {
  const original = rpc.call;
  const spied = rpc as unknown as { call: typeof original };
  spied.call = (async (method: string) => answers[method] ?? null) as typeof original;
  return () => {
    spied.call = original;
  };
}

async function settle(rounds = 6): Promise<void> {
  for (let i = 0; i < rounds; i += 1) {
    await nextTick();
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

async function mountAt(component: unknown, path: string): Promise<HTMLElement> {
  const router = createRouter({
    history: createMemoryHistory(),
    // Every address resolves to a real (empty) component: the views under
    // test are mounted directly and only use the router for READS.
    routes: [{ path: "/:rest(.*)*", component: { render: () => null } }],
  });
  await router.push(path);
  await router.isReady();
  const container = document.createElement("div");
  document.body.appendChild(container);
  const app = createApp(component as never);
  app.use(router);
  app.mount(container);
  mounted.push({ app, container });
  await settle();
  return container;
}

/** The rendered text, whitespace-collapsed. */
function text(node: HTMLElement): string {
  return (node.textContent ?? "").replace(/\s+/g, " ").trim();
}

afterEach(() => {
  for (const entry of mounted.splice(0)) {
    entry.app.unmount();
    entry.container.remove();
  }
});

describe("the failed sign-in screen renders the remedy", () => {
  it("an unlinked identity lands with 'link it from the account page'", async () => {
    // The exact loss: upstream says "not linked yet" and stops.
    // MUT:recovery-remedy-dropped
    const restore = stubRpc({});
    try {
      const view = await mountAt(LoginView, "/login?oauth_error=unlinked");
      const rendered = text(view);
      // The table's sentence AND ayane's destination are both on screen.
      expect(rendered).toContain(t("login.recover.unlinked"));
      expect(rendered).toContain("account");
    } finally {
      restore();
    }
  });

  it("an unconfigured provider names where to configure it", async () => {
    // "Ask an administrator" alone leaves the admin without a destination.
    // MUT:recovery-remedy-dropped
    const restore = stubRpc({});
    try {
      const view = await mountAt(LoginView, "/login?oauth_error=unknown_provider");
      expect(text(view)).toContain(t("login.recover.unconfigured"));
    } finally {
      restore();
    }
  });

  it("a self-explanatory failure carries no invented remedy", async () => {
    // The other reasons keep the family's sentence alone.
    // MUT:recovery-overreach
    const restore = stubRpc({});
    try {
      const view = await mountAt(LoginView, "/login?oauth_error=denied");
      const rendered = text(view);
      expect(rendered.length).toBeGreaterThan(0);
      expect(rendered).not.toContain(t("login.recover.unlinked"));
      expect(rendered).not.toContain(t("login.recover.unconfigured"));
    } finally {
      restore();
    }
  });
});

describe("the account page's link notice renders the same remedy", () => {
  it("a link that came back unlinked shows the remedy in the notice", async () => {
    // One helper, two screens: the toast and the notice cannot drift.
    // MUT:recovery-remedy-dropped
    const restore = stubRpc({
      "session.whoami": {
        address: "someone@example.test",
        display_name: "Someone",
        locked: false,
        admin: false,
      },
      "account.identities": [],
      "account.passkeys": [],
    });
    try {
      const view = await mountAt(AccountView, "/account?oauth_error=unlinked");
      expect(text(view)).toContain(t("login.recover.unlinked"));
    } finally {
      restore();
    }
  });
});

describe("the remedy is translated everywhere the panel is", () => {
  it("no locale falls back to the English remedy", () => {
    // A remedy in English on an Arabic screen is the same defect one layer
    // down. MUT:recovery-locale-missing
    const original = locale();
    try {
      const english = new Map<string, string>();
      for (const tag of LOCALES) {
        setAppLocale(tag);
        for (const key of ["login.recover.unlinked", "login.recover.unconfigured"] as const) {
          const copy = t(key);
          expect(copy, `${tag}/${key}`).not.toBe(key);
          if (tag === "en") english.set(key, copy);
          else expect(copy, `${tag}/${key} fell back to English`).not.toBe(english.get(key));
        }
      }
    } finally {
      setAppLocale(original);
    }
  });

  it("the rendered line never repeats hikari's phrasing", () => {
    // R3: the first draft appended "Ask an administrator to set it up…" to
    // hikari's "…Ask an administrator to finish the setup." — the same ask
    // twice. The remedy completes the sentence; it must not restate it.
    // MUT:recovery-repeats-hikari
    const restore = stubRpc({});
    return (async () => {
      try {
        for (const reason of ["unknown_provider", "not_configured"] as const) {
          const view = await mountAt(LoginView, `/login?oauth_error=${reason}`);
          const rendered = text(view).toLowerCase();
          const asks = rendered.split("ask an administrator").length - 1;
          expect(asks, `${reason}: "ask an administrator" appears ${asks}×`).toBeLessThanOrEqual(1);
        }
      } finally {
        restore();
      }
    })();
  });

  it("every reason with a remedy actually reads one", () => {
    // The helper's own contract, next to the mounts above.
    for (const reason of ["unlinked", "unknown_provider", "not_configured", "unconfigured"]) {
      expect(signInRecovery(reason), reason).not.toBe("");
    }
    for (const reason of ["denied", "state", "store", "link_failed"]) {
      expect(signInRecovery(reason), reason).toBe("");
    }
  });
});

describe("the claim form's locked-mailbox lane", () => {
  it("a claimed locked mailbox verifies through session.unlockMailbox with its address", async () => {
    // The registration submit's `needs_mailbox_password` arm MUST arm the
    // unlock context (unlockAddress + account): unlockAddress is the gate
    // that routes the verify call to `session.unlockMailbox` instead of
    // `session.login`. The source pins alone missed a conversion that
    // dropped BOTH assignments (138 green tests, wrong unlock lane), and
    // an address-on-screen pin missed the single-line drop of
    // `unlockAddress` (account supplies the address through the step-up
    // copy independently) — so this pin observes the ROUTE the verify
    // proof takes, plus the unlock copy.
    // MUT:claim-unlock-context-armed — deleting EITHER assignment from
    // submitClaim's needs_mailbox_password branch reddens this:
    // unlockAddress flips the route to `session.login`; account removes
    // the address from the step-up copy.
    const calls: string[] = [];
    const restore = stubRpc({
      "session.claimMailbox": {
        token: "tok",
        address: "mx@example.test",
        display_name: "mx",
        needs_mailbox_password: true,
        return_to: null,
      },
      "session.unlockMailbox": { totp_required: false },
    });
    const spied = rpc as unknown as { call: typeof rpc.call };
    const inner = spied.call;
    spied.call = (async (method: string) => {
      calls.push(method);
      return await (inner as (m: string) => Promise<unknown>)(method);
    }) as typeof rpc.call;
    try {
      const view = await mountAt(LoginView, "/login?claim=tok");
      // The claim card is up; fill the two HkInputs and submit the form.
      const local = view.querySelector('input[name="mailbox-local"]') as HTMLInputElement | null;
      const display = view.querySelector('input[name="mailbox-display"]') as HTMLInputElement | null;
      expect(local, "the claim card renders its inputs").not.toBeNull();
      local!.value = "mx";
      local!.dispatchEvent(new Event("input"));
      display!.value = "mx";
      display!.dispatchEvent(new Event("input"));
      await settle();
      const submit = view.querySelector('button[type="submit"]') as HTMLButtonElement | null;
      expect(submit, "the claim card renders its submit").not.toBeNull();
      submit!.click();
      await settle();
      // The step-up card is the UNLOCK card (its copy names the mailbox).
      expect(text(view)).toContain(t("login.unlock.title"));
      expect(text(view)).toContain("mx@example.test");
      // Prove the ladder: the password factor submits to the UNLOCK lane.
      const password = view.querySelector('input[name="mfa-verify-password"]') as HTMLInputElement | null;
      expect(password, "the unlock card asks for the mailbox password").not.toBeNull();
      password!.value = "pw";
      password!.dispatchEvent(new Event("input"));
      await settle();
      const verifyButton = [...view.querySelectorAll("button")].find((button) =>
        (button.textContent ?? "").includes("Verify"),
      ) as HTMLButtonElement | null;
      expect(verifyButton, "the verify card renders its submit").not.toBeNull();
      verifyButton!.click();
      await settle();
      expect(calls, "the verify proof took the unlock lane").toContain("session.unlockMailbox");
      expect(calls, "the verify proof must not fall back to the login ladder").not.toContain("session.login");
    } finally {
      spied.call = inner;
      restore();
    }
  });
});

describe("the handoff lane's locked-mailbox bridge", () => {
  it("a handoff that needs the mailbox password opens the unlock card with the address", async () => {
    // claim()'s `needs_mailbox_password` arm arms the SAME unlock context
    // the registration submit's arm does (slice A's residual: the source
    // pins alone missed a conversion that dropped both assignments there,
    // 142 green). This drives the ?handoff= lane — the claim() function —
    // and pins the unlock card, the route the password proof takes, and
    // the absence of the login fallback.
    // MUT:claim-handoff-unlock-context — deleting EITHER assignment from
    // claim()'s needs_mailbox_password branch reddens this (the unlock
    // title falls back and the route flips to session.login).
    const calls: string[] = [];
    const restore = stubRpc({
      "session.claimHandoff": {
        token: "tok",
        address: "hm@example.test",
        display_name: "hm",
        needs_mailbox_password: true,
        return_to: null,
      },
      "session.unlockMailbox": { totp_required: false },
    });
    const spied = rpc as unknown as { call: typeof rpc.call };
    const inner = spied.call;
    spied.call = (async (method: string) => {
      calls.push(method);
      return await (inner as (m: string) => Promise<unknown>)(method);
    }) as typeof rpc.call;
    try {
      const view = await mountAt(LoginView, "/login?handoff=tok");
      await settle();
      // The handoff skips the claim card entirely: the unlock card is up.
      expect(text(view)).toContain(t("login.unlock.title"));
      expect(text(view)).toContain("hm@example.test");
      // The password factor submits to the UNLOCK lane.
      const password = view.querySelector('input[name="mfa-verify-password"]') as HTMLInputElement | null;
      expect(password, "the unlock card asks for the mailbox password").not.toBeNull();
      password!.value = "pw";
      password!.dispatchEvent(new Event("input"));
      await settle();
      const verifyButton = [...view.querySelectorAll("button")].find((button) =>
        (button.textContent ?? "").includes("Verify"),
      ) as HTMLButtonElement | null;
      expect(verifyButton, "the verify card renders its submit").not.toBeNull();
      verifyButton!.click();
      await settle();
      expect(calls, "the proof took the unlock lane").toContain("session.unlockMailbox");
      expect(calls, "no login fallback").not.toContain("session.login");
    } finally {
      spied.call = inner;
      restore();
    }
  });
});
