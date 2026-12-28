import { createApp, defineComponent, h, inject, nextTick, ref, type App, type VNode } from "vue";
import { afterEach, describe, expect, it } from "vitest";

import {
  HkAdminShell,
  HK_CONNECTION_PROBE,
  useActionBar,
  type HkConnectionProbeSource,
} from "@celestia-island/hikari";

import { pageChromeProbe, usePageChrome, usePageCreateAction } from "./pageChrome";

/**
 * ayane's page-chrome registrations against hikari 0.55.530:
 *
 *  - the CREATE affordance is the family's labelled solid button, not a
 *    bare plus (the 2026-12-03 ruling — a page that hand-rolled a ghost
 *    icon button would read as a different button family in the same
 *    cluster, and nothing in a type check would notice);
 *  - the link verdict the footer's status light reads comes in through the
 *    family's ONE probe injection, in the frozen ProbeResult shape;
 *  - a page's create registration reaches the cluster HkAdminShell
 *    provides — the same bar the gear joins.
 *    MUT:create-in-foreign-bar
 *
 * Exercised through real mounts with a stand-in shell (repo convention:
 * raw createApp + container queries, no mock of the modules under test).
 */

const mounts: Array<{ app: App; container: HTMLElement }> = [];

async function settle(): Promise<void> {
  await nextTick();
  await new Promise((resolve) => setTimeout(resolve, 20));
}

/** Both breakpoint rungs read `window.innerWidth`. */
async function setViewport(width: number): Promise<void> {
  Object.defineProperty(window, "innerWidth", { configurable: true, writable: true, value: width });
  window.dispatchEvent(new Event("resize"));
  await settle();
}

function mountRoot(content: () => VNode): HTMLElement {
  const container = document.createElement("div");
  document.body.appendChild(container);
  const app = createApp({ setup: () => content });
  app.mount(container);
  mounts.push({ app, container });
  return container;
}

/** A child that publishes the injected probe to the test body. */
function probeReader(sink: { source: HkConnectionProbeSource | null }) {
  return defineComponent({
    name: "ProbeReader",
    setup() {
      sink.source = inject(HK_CONNECTION_PROBE, null);
      return () => null;
    },
  });
}

afterEach(async () => {
  for (const mount of mounts.splice(0)) {
    mount.app.unmount();
    mount.container.remove();
  }
  await setViewport(1280);
});

describe("pageChromeProbe", () => {
  it("maps the client's verdict onto the family's frozen probe shape", () => {
    expect(pageChromeProbe("connected")).toMatchObject({ state: "connected", connected: true });
    expect(pageChromeProbe("connecting")).toMatchObject({ state: "connecting", connected: false });
    expect(pageChromeProbe("reconnecting")).toMatchObject({ state: "reconnecting", connected: false });
    expect(pageChromeProbe("disconnected")).toMatchObject({ state: "disconnected", connected: false });
    // MUT:probe-unknown-verdict-green
    expect(pageChromeProbe("closed" as never).state).toBe("disconnected");
  });

  it("reports no measured latency and no invented retry counter", () => {
    const probe = pageChromeProbe("connected");
    expect(probe.latencyMs).toBeNull();
    expect(probe.attemptNumber).toBe(0);
    expect(probe.retryCount).toBe(0);
    expect(probe.countdown).toBe(0);
    // ayane's transport IS the family's websocket RPC client.
    expect(probe.transportTier).toBe("ws");
  });

  it("hands the measured round trip to the light and never a quality verdict", () => {
    // 2026-12-28: the client now measures its calls. The probe passes the
    // round trip through and sets NO quality, so hikari classifies it with
    // its own ladder - a slow link (>900ms) turns the light YELLOW
    // "degraded" instead of green. Forwarding a literal "unknown" would
    // short-circuit that ladder and pin the slow link green.
    // MUT:latency-dropped - return null here and a slow link reads green.
    expect(pageChromeProbe("connected", 1500).latencyMs).toBe(1500);
    expect(pageChromeProbe("connected", 1500).quality).toBeUndefined();
    expect(pageChromeProbe("connected", 1500).degraded).toBeUndefined();
  });

  it("carries no round trip while the link is down - a dead one never reaches the next lane", () => {
    // MUT:latency-kept-when-down - pass the stale value through and the
    // fresh lane inherits the dead link's measurement.
    for (const state of ["connecting", "reconnecting", "disconnected"] as const) {
      expect(pageChromeProbe(state, 1500).latencyMs).toBeNull();
    }
  });
});

describe("usePageChrome", () => {
  it("provides the probe the light reads", async () => {
    const sink: { source: HkConnectionProbeSource | null } = { source: null };
    const Reader = probeReader(sink);
    const Shell = defineComponent({
      name: "ChromeShell",
      setup() {
        usePageChrome(ref("connected"), () => {});
        return () => h(Reader);
      },
    });
    mountRoot(() => h(Shell));
    await settle();
    expect(sink.source).not.toBeNull();
    expect(sink.source!.result.value.state).toBe("connected");
  });

  it("follows the link verdict reactively", async () => {
    const sink: { source: HkConnectionProbeSource | null } = { source: null };
    const Reader = probeReader(sink);
    const state = ref<string>("connected");
    const Shell = defineComponent({
      name: "ChromeShell",
      setup() {
        usePageChrome(state, () => {});
        return () => h(Reader);
      },
    });
    mountRoot(() => h(Shell));
    await settle();
    expect(sink.source!.result.value.state).toBe("connected");
    state.value = "reconnecting";
    await settle();
    expect(sink.source!.result.value.state).toBe("reconnecting");
    expect(sink.source!.result.value.connected).toBe(false);
  });

  it("follows the client's round trip without a state transition", async () => {
    // A new measurement arrives on every answered call while the state stays
    // "connected"; the light must still read the new number.
    const sink: { source: HkConnectionProbeSource | null } = { source: null };
    const Reader = probeReader(sink);
    const latency = ref<number | null>(null);
    const Shell = defineComponent({
      name: "ChromeShell",
      setup() {
        usePageChrome(ref("connected"), () => {}, latency);
        return () => h(Reader);
      },
    });
    mountRoot(() => h(Shell));
    await settle();
    expect(sink.source!.result.value.latencyMs).toBeNull();
    latency.value = 1500;
    await settle();
    expect(sink.source!.result.value.latencyMs).toBe(1500);
    expect(sink.source!.result.value.state).toBe("connected");
  });

  it("hands the light a retry that is the host's reconnect", async () => {
    const sink: { source: HkConnectionProbeSource | null } = { source: null };
    const Reader = probeReader(sink);
    let retried = 0;
    const Shell = defineComponent({
      name: "ChromeShell",
      setup() {
        usePageChrome(ref("disconnected"), () => {
          retried += 1;
        });
        return () => h(Reader);
      },
    });
    mountRoot(() => h(Shell));
    await settle();
    sink.source!.retryNow();
    expect(retried).toBe(1);
  });
});

describe("usePageCreateAction", () => {
  /** Mount a page with a create action inside the REAL HkAdminShell, the
   *  way ShellLayout does: the shell provides the one action bar, and the
   *  page (its RouterView) registers into it. `usePageChrome` must NOT be
   *  the bar's owner — the shell is — which is exactly what the old
   *  stand-in shell (a bar of its own on top) could not prove. */
  function mountCreatePage(options: {
    label?: string;
    visible?: () => boolean;
    // MUT:create-in-foreign-bar
    withChrome?: boolean;
  }): { container: HTMLElement } {
    const Page = defineComponent({
      name: "PageWithCreate",
      setup() {
        usePageCreateAction({
          label: options.label ?? "New rule",
          onCreate: () => {},
          visible: options.visible,
        });
        return () => null;
      },
    });
    const App = defineComponent({
      name: "AppUnderRealShell",
      setup() {
        if (options.withChrome !== false) usePageChrome(ref("connected"), () => {});
        return () =>
          h(
            HkAdminShell,
            { navTitle: "probe" },
            {
              sidebar: () => h("nav", { class: "probe-nav" }),
              content: () => h(Page),
              // HkAdminShell hands its header slot the bar's renderers; render
              // them where a real header would, so the assertion reads the
              // cluster the shell actually serves.
              header: (p: { actions?: VNode[] }) =>
                h("div", { class: "probe-cluster" }, p.actions ?? []),
            },
          );
      },
    });
    const container = mountRoot(() => h(App));
    return { container };
  }

  // The create affordance is the family's labelled solid button: a ghost
  // icon button never satisfies it. MUT:create-in-foreign-bar
  // MUT:create-ghost-icon-only
  it("lands in the shell's cluster whether or not the page-chrome provides", async () => {
    // MUT:create-in-foreign-bar — a bar provided above the shell would
    // capture the page's registration and this render would come out empty.
    await setViewport(1280);
    const withChrome = mountCreatePage({ label: "New rule", withChrome: true });
    await settle();
    expect(withChrome.container.querySelector(".probe-cluster button")).not.toBeNull();
    const without = mountCreatePage({ label: "New rule", withChrome: false });
    await settle();
    expect(without.container.querySelector(".probe-cluster button")).not.toBeNull();
  });

  it("registers the family's LABELLED solid button in the shell's cluster", async () => {
    await setViewport(1280);
    const { container } = mountCreatePage({ label: "New rule" });
    await settle();
    const button = container.querySelector(".probe-cluster button");
    expect(button).not.toBeNull();
    // MUT:create-ghost-icon-only
    expect(button!.className).toContain("hk-btn");
    expect(button!.className).toContain("hk-btn-primary");
    expect(button!.className).toContain("hk-btn-sm");
    expect(button!.className).not.toContain("hk-btn-ghost");
    expect(button!.querySelector(".hk-btn-label")?.textContent).toBe("New rule");
    expect(button!.getAttribute("aria-label")).toBe("New rule");
    // MUT:create-glyph-not-plus
    expect(button!.querySelector(".hk-btn-icon svg")?.classList.contains("lucide-plus")).toBe(true);
  });

  it("collapses to the named icon square on a phone, never losing the name", async () => {
    await setViewport(480);
    const { container } = mountCreatePage({ label: "New rule" });
    await settle();
    const button = container.querySelector(".probe-cluster button");
    expect(button).not.toBeNull();
    // Below 640px the family hides the label and keeps the square…
    expect(button!.className).toContain("hk-btn-label-collapse-sm");
    // …whose accessible name is still the page's words.
    expect(button!.getAttribute("aria-label")).toBe("New rule");
  });

  it("hides the button when the page reports it invisible", async () => {
    const { container } = mountCreatePage({ visible: () => false });
    await settle();
    expect(container.querySelector(".probe-cluster button")).toBeNull();
  });
});
