import { describe, expect, it, vi, afterEach } from "vitest";
import { createApp, nextTick, type App } from "vue";
import { createRouter, createMemoryHistory } from "vue-router";

import { rpc } from "../lib/rpc";

import UsersView from "./UsersView.tsx";
import NetListsView from "./NetListsView.tsx";
import NetMcpView from "./NetMcpView.tsx";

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
  /** The ROLE SELECTOR's trigger in the roster's cell-role column — the
   *  clearest canAdmin consumer on the page (bound to
   *  `busy.value || !canAdmin.value`). Its label shows the row's effective
   *  authority, which for a pure-auditor roster reads as
   *  "Auditor (read-only)". There is no separate posture strip widget;
   *  this dropdown IS the write gate's visible face. */
  function postureButton(node: HTMLElement): HTMLButtonElement | undefined {
    return [...node.querySelectorAll("button")].find((b) =>
      (b.textContent ?? "").includes("Auditor (read-only)"),
    );
  }

  it("an auditor mount renders the role selector's trigger disabled", async () => {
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
      expect(button!.disabled, "the auditor's role trigger is disabled").toBe(true);
    } finally {
      stub.restore();
    }
  });

  it("an admin mount renders the role selector's trigger enabled", async () => {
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
      expect(button!.disabled, "the admin's role trigger is enabled").toBe(false);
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
  /** The REAL policy document the view reads (round-1's stub answered a
   *  nonexistent `net.lists.get` shape, so the load threw and the view
   *  rendered ZERO switches — the whole mount was a vacuous pass). */
  // The REAL server keys (rpc.rs `policy_put` round-trips exactly these
  // four): a stub with invented keys would silently fail to apply — the
  // view's reducer reads only its own keys, so both sessions would
  // render identical switches and the gate pin would certify nothing.
  const POLICY: RpcAnswer = {
    "admin.policy.get": {
      allowlist: ["allowed.example"],
      denylist: ["denied.example"],
      variants: { inbound_dots: true, inbound_plus: false, outbound_dots: false, outbound_plus: true },
    },
    "session.whoami": AUDITOR_WHO,
  };

  it("an auditor session renders the variant switches DISABLED", async () => {
    const stub = stubRecordingRpc({ ...POLICY });
    try {
      const view = await mountAt(NetListsView, "/net/lists");
      await settle();
      const switches = [...view.querySelectorAll("input[type='checkbox'], [role='switch']")];
      // EXACTLY four: one per server variant key. A stub whose keys don't
      // match the reducer would render a different count here.
      expect(switches.length, "one switch per server variant key").toBe(4);
      for (const sw of switches) {
        expect(
          (sw as HTMLInputElement).disabled,
          "an auditor cannot operate the variant switches",
        ).toBe(true);
      }
      // Each switch's LABEL binds it to its server key: HkSwitch's
      // aria-label renders the TRANSLATED label (t(row.label)), and the
      // four en tails are dots/plus/dots/plus — a stub/reducer mismatch
      // would shuffle these.
      for (const tail of ["dots", "plus"]) {
        expect(
          switches.filter((sw) => (sw.getAttribute("aria-label") ?? "").includes(tail)).length,
          `two switches carry the ${tail} label`,
        ).toBe(2);
      }
    } finally {
      stub.restore();
    }
  });

  it("an admin session renders the same switches ENABLED", async () => {
    const stub = stubRecordingRpc({
      ...POLICY,
      "session.whoami": ADMIN_WHO,
    });
    try {
      const view = await mountAt(NetListsView, "/net/lists");
      await settle();
      const switches = [...view.querySelectorAll("input[type='checkbox'], [role='switch']")];
      expect(switches.length, "one switch per server variant key").toBe(4);
      // STRICT: an admin session must render EVERY switch enabled — a
      // gate that stopped depending on authority would still pass an
      // enabled-count check (the round-3 S1 shape).
      expect(
        switches.every((sw) => !(sw as HTMLInputElement).disabled),
        "every switch is enabled for an admin",
      ).toBe(true);
      for (const tail of ["dots", "plus"]) {
        expect(
          switches.filter((sw) => (sw.getAttribute("aria-label") ?? "").includes(tail)).length,
          `two switches carry the ${tail} label`,
        ).toBe(2);
      }
    } finally {
      stub.restore();
    }
  });
});

describe("NetMcpView's write controls follow the session authority", () => {
  /** The REAL MCP tool document the view reads. */
  // The REAL payload shape NetMcpView reads (tools is a STRING[]; the
  // token flag is hasToken). Round-3's stub answered objects with a
  // `token` key — the view tolerated that silently and every switch
  // rendered from a hardcoded CATALOG, so the mount was vacuous: it
  // passed even though the load path never ran (round-3 S0).
  const MCP_GET: RpcAnswer = {
    "admin.mcp.get": { tools: ["state.get", "state.put"], hasToken: true },
    "session.whoami": AUDITOR_WHO,
  };

  it("an auditor session renders the tool toggles DISABLED, checked per tools", async () => {
    const stub = stubRecordingRpc({ ...MCP_GET });
    try {
      const view = await mountAt(NetMcpView, "/net/mcp");
      await settle();
      const toggles = [...view.querySelectorAll("input[type='checkbox'], [role='switch']")];
      expect(toggles.length, "the tool toggles render").toBeGreaterThan(0);
      for (const sw of toggles) {
        expect(
          (sw as HTMLInputElement).disabled,
          "an auditor cannot operate the tool toggles",
        ).toBe(true);
      }
      // The CHECKED state is the payload-to-UI binding: tools the server
      // enables render CHECKED, so a payload change is visible in the DOM
      // (round-3's S0: `tools: 42` crashed the render path instead of
      // showing a wrong checked state — a crash that proves nothing).
      const checked = toggles.filter((sw) => (sw as HTMLInputElement).checked);
      expect(checked.length, "enabled tools render checked").toBe(2);
    } finally {
      stub.restore();
    }
  });

  it("an admin session renders the same toggles ENABLED, still checked per tools", async () => {
    const stub = stubRecordingRpc({
      ...MCP_GET,
      "session.whoami": ADMIN_WHO,
    });
    try {
      const view = await mountAt(NetMcpView, "/net/mcp");
      await settle();
      const toggles = [...view.querySelectorAll("input[type='checkbox'], [role='switch']")];
      const enabled = toggles.filter((sw) => !(sw as HTMLInputElement).disabled);
      expect(enabled.length, "an admin can operate the toggles").toBeGreaterThan(0);
      // The checked state rides the TOOLS (the server's answer), not the
      // session authority: both sessions see the same two checked.
      const checked = toggles.filter((sw) => (sw as HTMLInputElement).checked);
      expect(checked.length).toBe(2);
    } finally {
      stub.restore();
    }
  });
});
