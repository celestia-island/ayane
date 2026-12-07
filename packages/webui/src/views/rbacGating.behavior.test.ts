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
function stubRecordingRpc(answers: Record<string, unknown>): { restore: () => void } {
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
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

async function mountAt(component: unknown, path: string): Promise<HTMLElement> {
  const router = createRouter({
    history: createMemoryHistory(),
    // The REAL route shape UsersView reads: `admin/:module` is what fills
    // `route.params.module` (its `activeModule`). A bare catch-all leaves
    // that param undefined, so every mount silently fell back to the
    // accounts module — a domains/groups-only regression was invisible.
    routes: [
      { path: "/admin/:module", component: { render: () => null } },
      { path: "/:rest(.*)*", component: { render: () => null } },
    ],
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

/** The account page's whoami: an AUDITOR — every admin write gate closed. */
const AUDITOR_WHO = { address: "a@example.test", display_name: "Aud", admin: false, needs_mailbox_password: false, totp_enabled: false, authority: "auditor" };
/** The account page's whoami: an ADMIN — every gate open. */
const ADMIN_WHO = { address: "a@example.test", display_name: "Adm", admin: true, needs_mailbox_password: false, totp_enabled: false, authority: "admin" };
/** HkSwitch's aria-label — the TRANSLATED t(row.label) / the RPC method
 *  name, which is what the checked/disabled assertions anchor on. */
const labelOf = (sw: Element) => sw.getAttribute("aria-label") ?? "";

/** Poll for a DOM predicate with a deadline — settle-sleeps race the
 *  table's async render (the row-action trigger appears well after the
 *  first paints; a fixed sleep made the manageable pin pass vacuously on
 *  BOTH sessions — round-9's finding). Returns the LAST observed value
 *  (the steady state, not an early sample). */
async function pollUntil<T>(probe: () => T, deadlineMs = 1500): Promise<T> {
  const start = Date.now();
  let latest = probe();
  while (Date.now() - start < deadlineMs) {
    await new Promise((resolve) => setTimeout(resolve, 40));
    latest = probe();
  }
  return latest;
}

/** The three admin tables' live row-action triggers under a mounted
 *  session — the BEHAVIORAL face of the `manageable` function gate
 *  (hikari's rowManageMode() renders no trigger when gate(row) is falsy). */
async function rowActionTriggers(view: HTMLElement): Promise<HTMLButtonElement[]> {
  return pollUntil(() =>
    [...view.querySelectorAll("button")].filter(
      (b) => (b.getAttribute("aria-label") ?? "") === "Row actions",
    ),
  );
}

/** The NORMALIZED text of the line carrying `needle`: whitespace collapsed,
 *  no trailing comma/comment noise. Whole-line EQUALITY is the structural
 *  gate pin — unlike a containment substring, ANY change to the expression
 *  (an `|| true` append, a ternary re-gate, a gate-drop, parenthesising,
 *  a `!== false` flip) alters the normalized line and reddens. Nine rounds
 *  of per-spelling rejection regexes kept losing to the next spelling;
 *  this is the spelling-independent form. */
function gateLine(source: string, needle: string): string {
  const line = source.split("\n").find((candidate) => candidate.includes(needle));
  expect(line, `a line carrying ${JSON.stringify(needle)} exists`).not.toBeUndefined();
  return line!.replace(/,\s*$/, "").replace(/\s+/g, " ").trim();
}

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
   *  "Auditor (read-only)". There is no separate status widget;
   *  this dropdown IS the write gate's visible face. */
  function roleTrigger(node: HTMLElement): HTMLButtonElement | undefined {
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
      const view = await mountAt(UsersView, "/admin/accounts");
      const button = roleTrigger(view);
      expect(button, "the role selector's trigger renders").not.toBeNull();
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
      const view = await mountAt(UsersView, "/admin/accounts");
      const button = roleTrigger(view);
      expect(button, "the role selector's trigger renders for an admin too").not.toBeNull();
      expect(button!.disabled, "the admin's role trigger is enabled").toBe(false);
    } finally {
      stub.restore();
    }
  });

  it("the remaining canAdmin gates keep their exact source shape", async () => {
    // MUT:netmcp-window-visibility / MUT:users-dialog-role-gate — the
    // rotate/mint window action and the account dialog's role selector
    // are action-bar/dialog furniture a bare mount cannot render; their
    // gates are pinned at source level instead (same lane as the
    // canAdmin definition pin below).
    const netlists = (await import("./NetListsView.tsx?raw")).default;
    // The header create action's gate, pinned in BOTH directions: the
    // exact shape must be present AND a truthiness-.append must be absent
    // (round-6 S2: `canAdmin.value || true` preserves the needle's shape
    // and silently opens the gate for auditors — containment alone can't
    // see it).
    expect(gateLine(netlists, "visible: () =>")).toBe("visible: () => canAdmin.value");
    // The create dialog's submit gate has no literal of its own to lean
    // on — pin its full exact shape (round-6 S2: dropping the canAdmin
    // conjunct passed the whole suite).
    expect(gateLine(netlists, "disabled={!createDraft.value.trim()")).toBe(
      "disabled={!createDraft.value.trim() || !canAdmin.value}",
    );
    const netmcp = (await import("./NetMcpView.tsx?raw")).default;
    // Whole-line equality covers every spelling an append/ternary/
    // paren/gate-drop can produce — the per-spelling rejections this
    // replaces (rounds 6-8) each lost to the next spelling.
    expect(gateLine(netmcp, "visible: () =>")).toBe(
      "visible: () => !loadFailed.value && !loading.value && canAdmin.value",
    );
    const users = (await import("./UsersView.tsx?raw")).default;
    // The three admin tables' manageability gate: a FUNCTION per row (an
    // auditor's rows render no row-action trigger) — never the bare prop,
    // which hikari's rowManageMode() reads as "on" for EVERY session
    // (round-9's F1: a bare prop posed a live trigger to auditors).
    // MUT:users-manageable-gate — reverting any table to the bare prop
    // reddens here.
    expect(
      users.match(/manageable=\{\(row: unknown\) => canAdmin\.value\}/g)?.length,
      "all three tables gate manageability by the session authority",
    ).toBe(3);
    // BEHAVIORAL half (round-10 S3-c: the source count alone cannot see a
    // shape-preserving regression): an auditor mount renders NO live
    // row-action trigger on any of the three tables (accounts carries the
    // one seeded row; domains/groups render headers with no seed). The
    // poll rides the table's async render to its steady state.
    const stub = stubRecordingRpc({
      "session.whoami": AUDITOR_WHO,
      "admin.state.get": {
        accounts: [
          {
            id: "acc-1",
            address: "staff@example.test",
            display_name: "Staff",
            quota_bytes: 1073741824,
            role: "user",
            admin: false,
          },
        ],
        groups: [{ id: "g1", name: "ops", grant: "auditor", members: [] }],
        domains: [{ name: "example.test", catch_all: null, enabled: true }],
      },
    });
    try {
      // ALL THREE TABLES, not just accounts: `activeModule` is
      // route-derived and the three tables are mutually exclusive, so a
      // single mount can only ever exercise one of them (round-11's S3 —
      // a domains/groups-only regression was invisible).
      // MUT:users-manageable-gate — any table reverting to the bare prop
      // reddens its own route here.
      for (const route of ["/admin/accounts", "/admin/domains", "/admin/groups"]) {
        const view = await mountAt(UsersView, route);
        const triggers = await rowActionTriggers(view);
        expect(triggers, `an auditor sees no row-action trigger on ${route}`).toEqual([]);
      }
    } finally {
      stub.restore();
    }
    // the create/edit draft's role, and its disabled gate must sit in the
    // same element block. A bare substring would bind to ANY of the nine
    // `disabled={!canAdmin.value}` gates in this file — the dialog gate
    // could open wide while the pin stayed green (round-5 S1, reproduced).
    // MUT:users-dialog-role-gate — dropping THIS gate (or moving it off
    // the draft role selector) reddens here.
    expect(users).toMatch(
      /modelValue=\{accountDraft\.value\.role\}[\s\S]{0,240}disabled=\{!canAdmin\.value\}/,
    );
    // UsersView's header create gate gets the same append rejection
    // (round-7 S1: the sibling of the NetLists header fix).
    expect(gateLine(users, "visible: () =>")).toBe(
      'visible: () => activeModule.value !== "dns" && canAdmin.value',
    );
    // The 15 write gates UsersView carries — 14 inside its dialogs plus
    // the inline table role selector (:753, page chrome) — pinned by
    // EXACT COUNT, in three homogeneous shapes. A count pin is
    // spelling-independent for this population: removing a gate,
    // appending `|| true`, or replacing the expression with `false` all
    // change the count (an append reddens via the line-shape assertion,
    // not the count — noted for precision). The 9 + 5 + 1 breakdown is
    // the honest census.
    // MUT:users-dialog-gate-count — deleting or re-wording any of these
    // gates reddens here.
    expect(
      users.match(/disabled=\{!canAdmin\.value\}/g)?.length,
      "nine plain dialog gates carry !canAdmin",
    ).toBe(9);
    expect(
      users.match(/disabled=\{busy\.value \|\| !canAdmin\.value\}/g)?.length,
      "five busy-composite gates carry !canAdmin",
    ).toBe(5);
    expect(
      users.match(/!canAdmin\.value \? "ay-dialog-disabled" : ""/g)?.length,
      "the read-only window class is bound under canAdmin",
    ).toBe(1);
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
      // Each switch's LABEL binds it to its server key: the aria-label is
      // the TRANSLATED t(row.label) ("Inbound · dots" et al), so a stub
      // with invented keys shuffles BOTH the labels and the checked set.
      expect(switches.map(labelOf).sort()).toEqual([
        "Inbound · dots",
        "Inbound · plus",
        "Outbound · dots",
        "Outbound · plus",
      ]);
      // The CHECKED state is the payload-to-UI binding (round-3's S2-a:
      // invented keys left this unasserted — a payload that never applies
      // passed 7/7 while every switch silently rendered false). The stub's
      // true keys are inbound_dots + outbound_plus, and the DOM must say
      // exactly those two.
      const checked = switches.filter((sw) => (sw as HTMLInputElement).checked).map(labelOf).sort();
      expect(checked, "checked switches mirror the stub's true keys").toEqual([
        "Inbound · dots",
        "Outbound · plus",
      ]);
      // The rule rows RENDER (allowlist/denylist each carry a rule), and
      // the row's remove action is a canAdmin-conditional render — an
      // auditor sees NO row action anywhere (round-4 S1: forcing the gate
      // true left the whole suite green while the delete affordance
      // appeared for read-only sessions).
      // MUT:netlists-rowactions-gate — forcing that gate true reddens.
      // HkRowActions renders its trigger with the generic "Row actions"
      // label (the "Remove rule" item only exists once the menu opens).
      const rowActionTriggers = [...view.querySelectorAll("button")].filter((b) =>
        (b.getAttribute("aria-label") ?? b.title ?? "") === "Row actions",
      );
      expect(rowActionTriggers, "an auditor sees no row-action trigger").toEqual([]);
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
      expect(switches.map(labelOf).sort()).toEqual([
        "Inbound · dots",
        "Inbound · plus",
        "Outbound · dots",
        "Outbound · plus",
      ]);
      // The admin session DOES see the rule rows' remove actions (the
      // canAdmin-conditional render opens for the writer).
      const rowActionTriggers = [...view.querySelectorAll("button")].filter((b) =>
        (b.getAttribute("aria-label") ?? b.title ?? "") === "Row actions",
      );
      // One per rule row: the stub seeds allowlist + denylist, so 2.
      expect(rowActionTriggers.length, "an admin sees both rows' action triggers").toBe(2);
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
      const checked = toggles.filter((sw) => (sw as HTMLInputElement).checked)
        .map((sw) => sw.getAttribute("aria-label") ?? "").sort();
      expect(checked, "exactly the stub's tools render checked").toEqual([
        "state.get",
        "state.put",
      ]);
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
      // The whole CATALOG renders (four tool rows) and an admin operates
      // every one of them.
      expect(enabled.length, "an admin can operate every toggle").toBe(4);
      // The checked state rides the TOOLS (the server's answer), not the
      // session authority: both sessions see exactly the same two checked.
      const checked = toggles.filter((sw) => (sw as HTMLInputElement).checked)
        .map((sw) => sw.getAttribute("aria-label") ?? "").sort();
      expect(checked).toEqual(["state.get", "state.put"]);
    } finally {
      stub.restore();
    }
  });
});
