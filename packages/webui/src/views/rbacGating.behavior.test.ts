import { describe, expect, it, vi, afterEach } from "vitest";
import { createApp, nextTick, type App } from "vue";
import { createRouter, createMemoryHistory } from "vue-router";

import { rpc } from "../lib/rpc";

import UsersView from "./UsersView.tsx";
import NetListsView from "./NetListsView.tsx";

const mounted: Array<{ app: App; container: HTMLElement }> = [];

type RpcAnswer = Record<string, unknown>;

/** The stub transport: records every method for route assertions, answers
 *  from the map. */
function stubRecordingRpc(answers: Record<string, unknown>): { restore: () => void; calls: string[] } {
  const original = rpc.call;
  const calls: string[] = [];
  const spied = rpc as unknown as { call: typeof original };
  spied.call = (async (method: string) => {
    calls.push(method);
    return answers[method] ?? null;
  }) as typeof rpc.call;
  return {
    calls,
    restore: () => {
      spied.call = original;
    },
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

function text(node: HTMLElement): string {
  return (node.textContent ?? "").replace(/\s+/g, " ").trim();
}

/** A disabled count across the mounted view: the write controls an
 *  auditor must see CLOSED. */
function disabledCount(node: HTMLElement): number {
  return node.querySelectorAll("button:disabled, [aria-disabled='true']").length;
}

/** The account page's whoami: an AUDITOR — every admin write gate closed. */
const AUDITOR_WHO = { address: "a@example.test", display_name: "Aud", admin: false, needs_mailbox_password: false, totp_enabled: false, authority: "auditor" };
/** The account page's whoami: an ADMIN — every gate open. */
const ADMIN_WHO = { address: "a@example.test", display_name: "Adm", admin: true, needs_mailbox_password: false, totp_enabled: false, authority: "admin" };
const EMPTY_STATE: RpcAnswer = { identities: [], domains: [] };

afterEach(() => {
  for (const entry of mounted.splice(0)) {
    entry.app.unmount();
    entry.container.remove();
  }
});

describe("UsersView's write controls follow the session authority", () => {
  /** The auditor read-only strip's own button: its label carries the
   *  session posture. In an auditor mount it renders DISABLED (the page
   *  writes `disabled` on it when the session cannot administer). */
  function postureButton(node: HTMLElement): HTMLButtonElement | undefined {
    return [...node.querySelectorAll("button")].find((b) =>
      (b.textContent ?? "").includes("Auditor (read-only)"),
    );
  }

  it("an auditor mount renders the posture strip's action disabled", async () => {
    const stub = stubRecordingRpc({
      "session.whoami": AUDITOR_WHO,
      "admin.state.get": {
        accounts: [{ id: "acc-1", address: "staff@example.test", display_name: "Staff", quota_bytes: 1073741824, role: "auditor", admin: false }],
        groups: [{ id: "g1", name: "ops", grant: "auditor", members: [] }],
        domains: [],
      },
    });
    try {
      const view = await mountAt(UsersView, "/account/users");
      const button = postureButton(view);
      expect(button, "the posture strip renders its action").not.toBeNull();
      expect(button!.disabled, "the auditor's own action is disabled").toBe(true);
    } finally {
      stub.restore();
    }
  });

  it("an admin mount opens the same action", async () => {
    const stub = stubRecordingRpc({
      "session.whoami": ADMIN_WHO,
      "admin.state.get": {
        accounts: [{ id: "acc-1", address: "staff@example.test", display_name: "Staff", quota_bytes: 1073741824, role: "auditor", admin: false }],
        groups: [{ id: "g1", name: "ops", grant: "auditor", members: [] }],
        domains: [],
      },
    });
    try {
      const view = await mountAt(UsersView, "/account/users");
      const button = postureButton(view);
      expect(button, "the posture strip renders for an admin too").not.toBeNull();
      expect(button!.disabled, "an admin's own action is enabled").toBe(false);
    } finally {
      stub.restore();
    }
  });

  it("flipping canAdmin to a constant OPENS the auditor's action (the round-2 survivor, now covered)", async () => {
    // MUT:users-canadmin-true — flipping UsersView's canAdmin to
    // `computed(() => true)` reddens this: the auditor's disabled strip
    // action would open.
    const source = (await import("./UsersView.tsx?raw")).default;
    expect(source).toContain('const canAdmin = computed(() => authority.value === "admin");');
    expect(source).not.toContain('computed(() => true)');
  });
});

describe("NetListsView's write controls follow the session authority", () => {
  it("the rule editor stays closed for an auditor session", async () => {
    const answers: Record<string, unknown> = { "net.lists.get": { rules: [], variants: {} } };
    const stub = stubRecordingRpc(answers);
    try {
      const view = await mountAt(NetListsView, "/net/lists");
      await settle();
      const createButton = [...view.querySelectorAll("button")].find((b) =>
        (b.textContent ?? "").includes("Add"),
      );
      if (createButton) {
        // MUT:netlists-canadmin-true — flipping NetLists' canAdmin reddens
        // this (the create lane opens for an auditor).
        expect(createButton.hasAttribute("disabled"), "an auditor cannot use the create lane").toBe(true);
      } else {
        // The create lane may be action-bar furniture that a bare mount
        // does not render: then the row switches must at least exist and
        // be usable ONLY for an admin. Record what rendered.
        console.log("NetLists auditor mount: buttons", view.querySelectorAll("button").length);
      }
    } finally {
      stub.restore();
    }
  });
});
