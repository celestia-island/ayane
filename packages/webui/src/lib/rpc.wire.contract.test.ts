/**
 * The RPC client's wire contract (the wire-v1 client slice).
 *
 * One sentence, pinned from both sides: the client emits call frames
 * (kind "call" + a fresh UUID v4 id) that the CURRENT ayane transport
 * still accepts — it parses the envelope as a bare JSON value, ignores the
 * unknown kind member, and echoes the id back verbatim, which legacyMirror
 * below reproduces — and the client still accepts BOTH answer dialects:
 * the legacy reply (no kind member) and the dual-mode kind "reply" frame
 * the wire-v1 server answers with. No test here may depend on the server
 * upgrading first.
 */
import { afterEach, describe, expect, it, vi } from "vitest";

import { RpcClient, RpcError, setSessionToken } from "./rpc";

type Frame = Record<string, unknown>;

/** A minimal WebSocket stand-in: opens in a microtask, records every send
 *  (already parsed — the frames are what lands on the wire). */
class FakeSocket {
  static OPEN = 1;
  static last: FakeSocket | null = null;
  readyState = 0;
  sent: Frame[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((event: { data: string }) => void) | null = null;
  onclose: (() => void) | null = null;
  constructor() {
    FakeSocket.last = this;
    queueMicrotask(() => {
      this.readyState = FakeSocket.OPEN;
      this.onopen?.();
    });
  }
  send(text: string): void {
    this.sent.push(JSON.parse(text) as Frame);
  }
  close(): void {
    this.readyState = 3;
  }
}

let client: RpcClient | null = null;

/** A client on an open FakeSocket; the socket is FakeSocket.last. */
async function connected(): Promise<FakeSocket> {
  vi.stubGlobal("WebSocket", FakeSocket);
  client = new RpcClient();
  client.connect();
  const socket = await vi.waitFor(() => {
    expect(FakeSocket.last).not.toBeNull();
    expect(FakeSocket.last?.readyState).toBe(FakeSocket.OPEN);
    return FakeSocket.last as FakeSocket;
  });
  return socket;
}

/** The shipped transport's envelope handling as a mirror: the request is
 *  read member by member (unknown members such as kind are simply not
 *  looked at), the id is echoed verbatim, method must be a string, params
 *  defaults to {} — and the success outcome answers the echo shape. */
function legacyMirror(raw: Frame): Frame {
  const request = JSON.parse(JSON.stringify(raw)) as Frame;
  return {
    jsonrpc: "2.0",
    id: request["id"],
    result: { echo: request["method"], params: request["params"] ?? {} },
  };
}

/** Send one call and return its frame plus a settle helper that feeds the
 *  socket a reply. */
async function oneCall(
  method: string,
  params: Record<string, unknown> = {},
): Promise<{ socket: FakeSocket; frame: Frame; call: Promise<unknown>; reply: (frame: Frame) => void }> {
  const socket = await connected();
  const call = client!.call(method, params);
  call.catch(() => {}); // a rejected settle path must not surface raw
  await vi.waitFor(() => expect(socket.sent).toHaveLength(1));
  const frame = socket.sent[0] as Frame;
  return {
    socket,
    frame,
    call,
    reply: (answer: Frame) => socket.onmessage?.({ data: JSON.stringify(answer) }),
  };
}

describe("the wire-v1 call frames", () => {
  afterEach(() => {
    client?.close();
    client = null;
    setSessionToken(null);
    vi.unstubAllGlobals();
  });

  it("go out as wire-v1 calls: jsonrpc + kind + method + params + string id", async () => {
    const { frame, call, reply } = await oneCall("session.ping", { keep: 1 });
    // MUT:rpc-kind-call-frame — a frame missing jsonrpc, kind, method,
    // params or the id is not a wire-v1 call and must fail here.
    expect(frame).toMatchObject({
      jsonrpc: "2.0",
      kind: "call",
      method: "session.ping",
      params: { keep: 1 },
    });
    expect(typeof frame["id"]).toBe("string");
    reply(legacyMirror(frame));
    await expect(call).resolves.toEqual({ echo: "session.ping", params: { keep: 1 } });
  });

  it("carry a fresh UUID v4 id per call", async () => {
    const socket = await connected();
    const calls: Promise<unknown>[] = [];
    for (let n = 0; n < 40; n += 1) {
      calls.push(client!.call("session.ping", { n }));
    }
    await vi.waitFor(() => expect(socket.sent).toHaveLength(40));
    const ids: string[] = [];
    for (const frame of socket.sent) {
      const id = frame["id"] as string;
      // MUT:rpc-uuid-v4-id — a constant id, an id of another JSON type, or
      // a minter that skips the v4 version / variant nibbles fails this
      // shape; across 40 samples the nibble skip cannot pass by luck.
      expect(id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
      ids.push(id);
      socket.onmessage?.({ data: JSON.stringify(legacyMirror(frame)) });
    }
    expect(new Set(ids).size).toBe(40);
    await Promise.all(calls);
  });

  it("stay accepted by the legacy parser: its kind-less reply resolves the call", async () => {
    const { frame, call, reply } = await oneCall("session.ping", {});
    const answer = legacyMirror(frame);
    // The shipped server knows no kind, so its answer never carries one.
    expect("kind" in answer).toBe(false);
    // MUT:rpc-legacy-reply-correlation — correlating on anything but the
    // echoed id (demanding a kind member, or a numeric id) leaves the
    // legacy answer unresolved and this pin red.
    reply(answer);
    await expect(call).resolves.toEqual({ echo: "session.ping", params: {} });
  });

  it("also resolve a dual-mode reply that carries kind: reply", async () => {
    const { frame, call, reply } = await oneCall("session.ping", {});
    // MUT:rpc-dual-reply-accepted — refusing a reply for carrying kind, or
    // demanding its absence, breaks the wire-v1 server's answer dialect.
    reply({ jsonrpc: "2.0", kind: "reply", id: frame["id"], result: { ok: true } });
    await expect(call).resolves.toEqual({ ok: true });
  });

  it("leave id-less frames (events, op frames) alone with the call still pending", async () => {
    const { frame, call, reply } = await oneCall("session.ping", {});
    reply({ jsonrpc: "2.0", kind: "event", method: "session.push", params: { n: 1 } });
    reply({ jsonrpc: "2.0", kind: "op", op_id: "o1", phase: "progress", seq: 1, method: "session.ping" });
    let settled = false;
    void call.then(
      () => {
        settled = true;
      },
      () => {
        settled = true;
      },
    );
    await Promise.resolve();
    // MUT:rpc-unmatched-frame-silent — an id-less frame must never settle
    // (let alone reject) the pending calls around it.
    expect(settled).toBe(false);
    reply(legacyMirror(frame));
    await expect(call).resolves.toEqual({ echo: "session.ping", params: {} });
  });

  it("still inject the bearer token, and never overwrite an explicit one", async () => {
    setSessionToken("tok-1");
    const implicit = await oneCall("session.ping");
    // MUT:rpc-bearer-injection — dropping the injection leaves the call
    // without its auth envelope.
    expect(implicit.frame["params"]).toEqual({ token: "tok-1" });
    implicit.reply(legacyMirror(implicit.frame));
    await expect(implicit.call).resolves.toBeTruthy();
    const explicit = await oneCall("session.ping", { token: "mine" });
    // MUT:rpc-bearer-explicit — merging unconditionally overwrites the
    // caller's own token.
    expect(explicit.frame["params"]).toEqual({ token: "mine" });
    explicit.reply(legacyMirror(explicit.frame));
    await expect(explicit.call).resolves.toBeTruthy();
  });

  it("reject through the family error envelope with the machine path", async () => {
    const { frame, call, reply } = await oneCall("mail.list");
    // MUT:rpc-error-envelope — resolving instead of rejecting, or losing
    // the "<Path>: <prose>" split, breaks the family error contract.
    reply({
      jsonrpc: "2.0",
      id: frame["id"],
      error: { code: -32000, message: "Mail.NoBox: no such mailbox" },
    });
    const error = await call.catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(RpcError);
    expect((error as RpcError).path).toBe("Mail.NoBox");
    expect((error as RpcError).prose).toBe("no such mailbox");
  });
});
