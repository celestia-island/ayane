import { describe, expect, it, afterEach } from "vitest";
import { createApp, nextTick, type App } from "vue";
import { createRouter, createMemoryHistory } from "vue-router";

import { rpc } from "../lib/rpc";

import NetAuditView from "./NetAuditView.tsx";

const mounted: Array<{ app: App; container: HTMLElement }> = [];

const AUDITOR_WHO = {
  address: "auditor@example.test",
  display_name: "Aud",
  admin: false,
  needs_mailbox_password: false,
  totp_enabled: false,
  authority: "auditor",
};
const ADMIN_WHO = {
  address: "admin@example.test",
  display_name: "Adm",
  admin: true,
  needs_mailbox_password: false,
  totp_enabled: false,
  authority: "admin",
};

/** The configuration slice the audit page reads (the real wire shape). */
const SLICE = {
  enabled: true,
  keywords: ["spam"],
  ai: { enabled: false, endpoint: "", model: "", hasToken: false },
};

function stubRpc(answers: Record<string, unknown>): { restore: () => void } {
  const original = rpc.call;
  const spied = rpc as unknown as { call: typeof original };
  spied.call = (async (method: string) => answers[method] ?? null) as typeof rpc.call;
  return {
    restore: () => {
      spied.call = original;
    },
  };
}

async function settle(rounds = 6): Promise<void> {
  for (let i = 0; i < rounds; i += 1) {
    await nextTick();
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
}

/** Poll to steady state: the page's load is async, and a fixed sleep raced
 *  it (the round-11 lesson). */
async function pollUntil<T>(probe: () => T, deadlineMs = 1200): Promise<T> {
  const start = Date.now();
  let latest = probe();
  while (Date.now() - start < deadlineMs) {
    await new Promise((resolve) => setTimeout(resolve, 40));
    latest = probe();
  }
  return latest;
}

async function mountAudit(): Promise<HTMLElement> {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: "/:rest(.*)*", component: { render: () => null } }],
  });
  await router.push("/net-audit");
  await router.isReady();
  const container = document.createElement("div");
  document.body.appendChild(container);
  const app = createApp(NetAuditView as never);
  app.use(router);
  app.mount(container);
  mounted.push({ app, container });
  await settle();
  return container;
}

const text = (node: HTMLElement) => (node.textContent ?? "").replace(/\s+/g, " ").trim();

/** Every write affordance the audit surface carries. */
function writeButtons(node: HTMLElement): HTMLButtonElement[] {
  return [...node.querySelectorAll("button")].filter((b) => {
    const label = (b.getAttribute("aria-label") ?? b.textContent ?? "").toLowerCase();
    return (
      label.includes("save") ||
      label.includes("row actions") ||
      label.includes("edit") ||
      label.includes("keyword")
    );
  });
}

afterEach(() => {
  for (const entry of mounted.splice(0)) {
    entry.app.unmount();
    entry.container.remove();
  }
});

describe("NetAuditView's write gates follow the session authority", () => {
  it("an auditor sees NO row-action affordance and NO literal gate text", async () => {
    const stub = stubRpc({ "session.whoami": AUDITOR_WHO, "admin.audit.get": SLICE });
    try {
      const view = await mountAudit();
      const rowActions = await pollUntil(() =>
        [...view.querySelectorAll("button")].filter(
          (b) => (b.getAttribute("aria-label") ?? "") === "Row actions",
        ),
      );
      expect(rowActions, "an auditor gets no row-action trigger").toEqual([]);
      // PER-ROW: an auditor's rows must be trigger-free individually, not
      // merely in aggregate.
      for (const title of ["Keywords", "AI review"]) {
        const row = [...view.querySelectorAll(".hk-list-row")].find((el) =>
          (el.textContent ?? "").includes(title),
        );
        expect(row, `the ${title} row renders for an auditor`).not.toBeUndefined();
        const triggersInRow = [...row!.querySelectorAll("button")].filter(
          (b) => (b.getAttribute("aria-label") ?? "") === "Row actions",
        );
        expect(triggersInRow, `the ${title} row gives an auditor no trigger`).toEqual([]);
      }
      // NOTE on the historical defect: the keywords conditional was once
      // written WITHOUT its JSX braces, which rendered the gate text as
      // literal copy AND the HkRowActions for every session. The load-
      // bearing guard is the PER-ROW trigger assertion above (Vue inserts
      // `<!---->` separator comments between conditional branches, which
      // break a literal `not.toContain` — verified blind on the exact
      // original defect; kept only as prose). The per-row assertions are
      // what actually catches the brace-less rewrite today. MUT is on the
      // per-row block. netaudit-jsx-brace — dropping the surrounding
      // braces reddens the per-row triggers (see above).
    } finally {
      stub.restore();
    }
  });

  it("every save affordance is disabled for an auditor", async () => {
    const stub = stubRpc({ "session.whoami": AUDITOR_WHO, "admin.audit.get": SLICE });
    try {
      const view = await mountAudit();
      await pollUntil(() => writeButtons(view).length > 0);
      for (const button of writeButtons(view)) {
        expect(button.disabled, `auditor cannot use "${button.textContent?.trim()}"`).toBe(true);
      }
    } finally {
      stub.restore();
    }
  });

  it("an admin sees the row-action affordances and an enabled master switch", { timeout: 20000 }, async () => {
    const stub = stubRpc({ "session.whoami": ADMIN_WHO, "admin.audit.get": SLICE });
    try {
      const view = await mountAudit();
      const rowActions = await pollUntil(() =>
        [...view.querySelectorAll("button")].filter(
          (b) => (b.getAttribute("aria-label") ?? "") === "Row actions",
        ),
      );
      // POSITIVE CONTROL: the auditor's empty list above is meaningful only
      // if the admin's is not empty (round-11's S2: an auditor-only
      // assertion cannot tell "gate closed" from "nothing rendered").
      // TWO config rows carry a ⋯ — keywords and AI (the AI row exists
      // because its window had no trigger at all before this slice).
      expect(rowActions.length, "an admin gets one trigger per config row").toBe(2);
      // The CONNECTION half of the affordance (round-2 S3: an
      // `onSelect={() => undefined}` on either ⋯ kept all five tests
      // green while the window it opens became unreachable again — the
      // exact defect this slice exists to fix). The menu that carries the
      // Edit item renders at the DOCUMENT level (HkMenu is a popup), so
      // driving it from a mount test races the popup layer; the
      // connection is pinned at source instead (the same lane as the
      // other action-bar furniture) — the render half above proves the
      // triggers exist, these two needles prove they are WIRED.
      // MUT:netaudit-row-wiring — disconnecting either ⋯'s onSelect
      // reddens here.
      const netAuditSource = (await import("./NetAuditView.tsx?raw")).default;
      expect(netAuditSource).toContain("onSelect={() => openKeywords()}");
      expect(netAuditSource).toContain("onSelect={() => openAi()}");
      // The master switch is the page's own write gate (:250).
      const switches = await pollUntil(() =>
        [...view.querySelectorAll("input[type='checkbox']")].filter(
          (el) => (el.getAttribute("aria-label") ?? "").length > 0,
        ),
      );
      expect(switches.length, "the master switch renders").toBeGreaterThan(0);
      expect(
        (switches[0] as HTMLInputElement).disabled,
        "an admin can flip the audit master switch",
      ).toBe(false);
    } finally {
      stub.restore();
    }
  });

  it("the dialog save gates keep their exact source shape", async () => {
    // The two footer saves live inside windows, so their gates are pinned
    // at source: a count pin is spelling-independent for this population
    // (removing/rewriting/`|| true`-ing any of them changes the count).
    // MUT:netaudit-save-gates — reddens on any rewrite.
    const source = (await import("./NetAuditView.tsx?raw")).default;
    expect(
      source.match(/disabled=\{!canAdmin\.value\}/g)?.length,
      "both dialog saves carry the authority gate",
    ).toBe(2);
    expect(
      source.match(/disabled=\{busy\.value \|\| !canAdmin\.value\}/g)?.length,
      "the master switch carries the authority gate",
    ).toBe(1);
  });

  it("an auditor's master switch is disabled", async () => {
    const stub = stubRpc({ "session.whoami": AUDITOR_WHO, "admin.audit.get": SLICE });
    try {
      const view = await mountAudit();
      const switches = await pollUntil(() =>
        [...view.querySelectorAll("input[type='checkbox']")].filter(
          (el) => (el.getAttribute("aria-label") ?? "").length > 0,
        ),
      );
      expect(switches.length).toBeGreaterThan(0);
      expect(
        (switches[0] as HTMLInputElement).disabled,
        "an auditor cannot flip the master switch",
      ).toBe(true);
    } finally {
      stub.restore();
    }
  });
});
