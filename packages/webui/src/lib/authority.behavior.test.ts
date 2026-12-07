import { afterEach, describe, expect, it, vi } from "vitest";
import { createApp, defineComponent, nextTick, toValue, type App } from "vue";
import { createRouter, createMemoryHistory } from "vue-router";
import { rpc } from "./rpc";

import { useAuthority } from "./authority";

const mounted: Array<{ app: App; container: HTMLElement }> = [];
/** Hand-assigned `rpc.call` patches to undo — `vi.restoreAllMocks()` does NOT
 *  restore a hand-assigned property, so a red assertion before cleanup()
 *  used to leak the stub into the rest of the file (round-11 S3). */
const patched: Array<() => void> = [];

/** A `useAuthority()` needs a component context for `onMounted`: mount a
 *  minimal host and hand back the composable's result. */
function withAuthority(authorityAnswer: unknown): { authority: unknown; canAdmin: unknown; settle: () => Promise<void>; cleanup: () => void } {
  let result: { authority: unknown; canAdmin: unknown } | undefined;
  const spied = rpc as unknown as { call: typeof rpc.call };
  const original = spied.call;
  spied.call = (async () => {
    if (authorityAnswer instanceof Error) throw authorityAnswer;
    return authorityAnswer;
  }) as typeof rpc.call;
  // Registered AFTER the assignment so even a throwing assertion before
  // cleanup() cannot leave the patch behind.
  patched.push(() => {
    spied.call = original;
  });
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: "/:rest(.*)*", component: { render: () => null } }],
  });
  const container = document.createElement("div");
  document.body.appendChild(container);
  const host = defineComponent({
    setup() {
      result = useAuthority() as never;
      return () => null;
    },
  });
  const app = createApp(host);
  app.use(router);
  app.mount(container);
  mounted.push({ app, container });
  return {
    get authority() {
      return toValue(result!.authority);
    },
    get canAdmin() {
      return toValue(result!.canAdmin);
    },
    async settle(rounds = 4): Promise<void> {
      for (let i = 0; i < rounds; i += 1) {
        await nextTick();
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
    },
    cleanup(): void {
      spied.call = original;
      app.unmount();
      container.remove();
    },
  };
}

afterEach(() => {
  for (const restore of patched.splice(0)) restore();
  for (const entry of mounted.splice(0)) {
    entry.app.unmount();
    entry.container.remove();
  }
  vi.restoreAllMocks();
});

describe("useAuthority derives the panel's write gate from the whoami ladder", () => {
  it("an admin answer opens canAdmin", async () => {
    const session = withAuthority({ admin: false, authority: "admin" });
    await session.settle();
    expect(session.authority).toBe("admin");
    expect(session.canAdmin).toBe(true);
    session.cleanup();
  });

  it("an auditor answer keeps canAdmin closed", async () => {
    const session = withAuthority({ admin: false, authority: "auditor" });
    await session.settle();
    expect(session.authority).toBe("auditor");
    expect(session.canAdmin).toBe(false);
    session.cleanup();
  });

  it("a plain user answer keeps canAdmin closed", async () => {
    const session = withAuthority({ admin: false, authority: "user" });
    await session.settle();
    expect(session.canAdmin).toBe(false);
    session.cleanup();
  });

  it("the legacy admin flag backs the ladder when the field is absent", async () => {
    // The wire's older shape: `authority` missing, `admin: true` carries it.
    const session = withAuthority({ admin: true });
    await session.settle();
    expect(session.canAdmin).toBe(true);
    session.cleanup();
  });

  it("the probe FAILING keeps the least-authority posture (never admin)", async () => {
    // MUT:authority-fail-open-admin — flipping the catch's posture to
    // `authority.value = "admin"` reddens this: a broken whoami probe must
    // close every write control, never open one.
    const session = withAuthority(new Error("whoami refused"));
    await session.settle();
    expect(session.authority).toBe("user");
    expect(session.canAdmin).toBe(false);
    session.cleanup();
  });
});
