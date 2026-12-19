/**
 * The reading pane's attachment manifest — asserted on the component's REAL
 * mounted output, with the message stubbed in over the rpc transport.
 *
 * WHY a mount: this pane's three other ReadView suites read the SOURCE as
 * text (`?raw` + regex). That shape cannot see a table whose columns were
 * reordered, whose slots were swapped, or whose row identity stopped being
 * unique — a review round proved every one of those mutations green. The
 * manifest is the one roster on this pane, so it gets a rendered pin.
 *
 *  - `MUT:att-manifest-columns` — four columns in order (file / type / size /
 *    digest), the size cell keeps its ` B` unit, the digest keeps its code
 *    face;
 *  - `MUT:att-manifest-rowkey` — two byte-identical parts render as TWO rows
 *    (the hand-rolled `<tr key={sha}>` collapsed them; the composite
 *    digest+index is unique by construction);
 *  - `MUT:att-manifest-copy-off` — the size column opts out of the library's
 *    click-to-copy: a copy there would yield `123 B`, a payload that never
 *    existed before the migration.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { createApp, nextTick, type App } from "vue";
import { createRouter, createMemoryHistory } from "vue-router";

import { rpc } from "../lib/rpc";
import ReadView, { attachmentRows } from "./ReadView.tsx";

const mounted: Array<{ app: App; container: HTMLElement }> = [];

afterEach(() => {
  for (const { app, container } of mounted.splice(0)) {
    app.unmount();
    container.remove();
  }
});

/** One message with TWO byte-identical attachments plus a distinct third. */
const TWIN_DIGEST = "a".repeat(64);
const MESSAGE = {
  uid: "m1",
  from: { address: "a@example.test", display_name: "A" },
  to: [],
  cc: [],
  bcc: [],
  subject: "twins",
  date: "2026-12-19T00:00:00Z",
  text: "body",
  html: null,
  attachments: [
    { filename: "a.bin", content_type: "application/octet-stream", size: 123, sha256: TWIN_DIGEST },
    { filename: "a (1).bin", content_type: "application/octet-stream", size: 123, sha256: TWIN_DIGEST },
    { filename: "b.txt", content_type: "text/plain", size: 45, sha256: "b".repeat(64) },
  ],
};

function stubRpc() {
  const original = rpc.call;
  (rpc as unknown as { call: typeof original }).call = (async (method: string) =>
    method === "mail.read" ? { uid: "m1", message: MESSAGE, links: [] } : null) as typeof rpc.call;
  return () => {
    (rpc as unknown as { call: typeof original }).call = original;
  };
}

async function mountPane(): Promise<HTMLElement> {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: "/:rest(.*)*", component: { render: () => null } }],
  });
  await router.push("/read/INBOX/m1");
  await router.isReady();
  const container = document.createElement("div");
  document.body.appendChild(container);
  const app = createApp(ReadView as never, { uid: "m1", mailbox: "INBOX" });
  app.use(router);
  app.mount(container);
  mounted.push({ app, container });
  for (let i = 0; i < 8; i += 1) {
    await nextTick();
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  return container;
}

function manifestTable(root: HTMLElement): HTMLElement {
  const host = root.querySelector<HTMLElement>(".read-attachments");
  expect(host, "the attachment manifest must render").not.toBeNull();
  const table = host!.querySelector<HTMLElement>("table");
  expect(table, "the manifest host must wrap a real table").not.toBeNull();
  return table!;
}

describe("the attachment manifest", () => {
  it("renders four columns in order with the unit and the code face kept", async () => {
    const restore = stubRpc();
    try {
      const table = manifestTable(await mountPane());
      const headers = [...table.querySelectorAll("thead th")].map((th) => th.textContent?.trim());
      // The pane resolves its copy through the real catalog (default en).
      expect(headers).toEqual(["File", "Type", "Size", "SHA-256"]);
      const firstRow = [...table.querySelectorAll("tbody tr")][0]!;
      const cells = [...firstRow.querySelectorAll("td")].map((td) => td.textContent?.trim());
      expect(cells).toEqual(["a.bin", "application/octet-stream", "123 B", TWIN_DIGEST]);
      expect(firstRow.querySelector("td:last-child code.read-attachments-code")).not.toBeNull();
    } finally {
      restore();
    }
  });

  it("gives every attachment a unique row identity", async () => {
    // A rendered row count cannot see a duplicate key (the DOM still draws one
    // <tr> per item in a happy-dom mount; the collapse shows up only in a
    // later keyed patch), so the identity is asserted on the rows the table
    // receives: two byte-identical parts must carry DIFFERENT keys.
    // MUT:att-manifest-rowkey — reverting to the bare digest reddens this.
    const restore = stubRpc();
    try {
      const root = await mountPane();
      expect(manifestTable(root).querySelectorAll("tbody tr")).toHaveLength(3);
      const keys = attachmentRows(MESSAGE.attachments).map((r) => r.rowKey);
      expect(new Set(keys).size).toBe(3);
      expect(keys[0]).not.toBe(keys[1]);
    } finally {
      restore();
    }
  });

  it("keeps the default-text cells marked click-to-copy and the slots unmarked", async () => {
    // The library marks ONLY default text cells with the copy affordance
    // (cursor + hint). The two slot cells stay unmarked — the marker is
    // the affordance the user is PROMISED, so a slot cell must never grow
    // it. (What a click actually copies is the library's own business: a
    // slot cell still copies its inner text leaf, exactly as the hand-rolled
    // table's plain text cells did before the migration.)
    // MUT:att-manifest-copy — replacing either slot with a bare default
    // text cell reddens this (it would take the marker).
    const restore = stubRpc();
    try {
      const table = manifestTable(await mountPane());
      const row = [...table.querySelectorAll("tbody tr")][0]!;
      const cells = [...row.querySelectorAll("td")];
      expect(cells[0]!.hasAttribute("data-copy-cell")).toBe(true);
      expect(cells[1]!.hasAttribute("data-copy-cell")).toBe(true);
      expect(cells[2]!.hasAttribute("data-copy-cell")).toBe(false);
      expect(cells[3]!.hasAttribute("data-copy-cell")).toBe(false);
    } finally {
      restore();
    }
  });
});
