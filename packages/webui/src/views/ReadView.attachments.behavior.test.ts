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
 *  - `MUT:att-manifest-rowkey` — two byte-identical parts carry DIFFERENT
 *    row keys (the hand-rolled `<tr key={sha}>` collided on them; the
 *    composite digest+index is unique by construction);
 *  - `MUT:att-manifest-copy` — the default-text cells carry the library's
 *    copy affordance and the two slot cells never grow it. (What a click
 *    copies is the library's own business: a slot cell still copies its
 *    inner text, exactly as the hand-rolled plain-text cells did.);
 *  - `MUT:att-manifest-rowkey-binding` — the table is BOUND to the field the
 *    builder mints under (a `rowKey` typed elsewhere silently falls back to
 *    the row index — a source pin, the DOM cannot show it);
 *  - `MUT:att-manifest-type` — the 13px reading size reaches the CELLS (a
 *    bare root rule sits on the table's host and never does — source pin);
 *  - `MUT:att-manifest-dist` — the committed dist renders the roster through
 *    HkTable, told apart by the ELEMENT the bundle creates, not the class.
 */
import { afterEach, describe, expect, it } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { createApp, nextTick, type App } from "vue";
import { createRouter, createMemoryHistory } from "vue-router";

import { rpc } from "../lib/rpc";
import ReadView, { ATTACHMENT_ROW_KEY, attachmentRows } from "./ReadView.tsx";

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
      // The builder mints the key under the SAME field the table reads it
      // from (a shared constant), so the two cannot drift.
      const built = attachmentRows(MESSAGE.attachments);
      expect(Object.keys(built[0]!)).toContain(ATTACHMENT_ROW_KEY);
      const keys = built.map((r) => r[ATTACHMENT_ROW_KEY]);
      expect(new Set(keys).size).toBe(3);
      expect(keys[0]).not.toBe(keys[1]);
    } finally {
      restore();
    }
  });

  it("pins three seams a mounted DOM cannot observe", () => {
    // Source + committed artifact, one pin per seam. Each is verified red on
    // the mutation it names.
    //
    //  - `MUT:att-manifest-rowkey-binding` — the `rowKey` BINDING: a prop typed
    //    as some other string falls back to the row index silently (the
    //    builder above would then mint keys for nothing).
    //  - `MUT:att-manifest-type` — the 13px reading size must reach the CELLS:
    //    a bare root rule sits on the table's host, where the library's own
    //    `.hk-table` font-size wins over an inherited value.
    //  - `MUT:att-manifest-dist` — the committed dist must actually render the
    //    table THROUGH HkTable. This repo embeds dist into the binary, so a
    //    source-only change leaves the disk-served app on the hand-rolled
    //    roster. The two shapes are told apart by the ELEMENT the bundle
    //    creates, not by the class: the hand-rolled table creates a `table`
    //    element, the migrated one creates the HkTable COMPONENT with
    //    `columns`/`rowKey` props (both carry the same `class` string).
    const src = readFileSync(join(import.meta.dirname, "ReadView.tsx"), "utf8");
    expect(src).toMatch(/rowKey=\{ATTACHMENT_ROW_KEY\}/);
    expect(src).not.toMatch(/rowKey="sha256"/);

    const sheet = readFileSync(join(import.meta.dirname, "ReadView.scss"), "utf8");
    expect(sheet).toMatch(/\.read-attachments\s+\.hk-table-cell\s*\{[^}]*font-size:\s*13px/);

    const assets = join(import.meta.dirname, "..", "..", "dist", "assets");
    const chunks = readdirSync(assets).filter((name) => /^ReadView-.*\.js$/.test(name));
    expect(chunks.length, "the committed ReadView chunks must exist").toBeGreaterThan(0);
    const code = chunks.map((name) => readFileSync(join(assets, name), "utf8")).join("\n");
    // The composite key is minted in the shipped bundle (minified: the
    // template literal survives as `sha256}-${<one-letter index>}`)...
    expect(code.includes("sha256}-${")).toBe(true);
    // ...and the roster is rendered as the HkTable COMPONENT, not as a bare
    // <table> ELEMENT (the hand-rolled shape coming back would create the
    // element with this same class string).
    const handRolled = "(`table`,{class:`read-attachments`";
    expect(code.includes(handRolled), "the ledger must be created as a component").toBe(false);
    expect(code).toMatch(/\(`?[A-Za-z_$][\w$]*`?,\s*\{class:`read-attachments`,\s*size:`sm`/);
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
