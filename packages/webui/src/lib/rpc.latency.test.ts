/**
 * The RPC client's round-trip measurement - the number the footer's status
 * light reads to decide whether a CONNECTED link is healthy (green) or
 * degraded (yellow). hikari classifies it (<=120 excellent / <=350 good /
 * <=900 fair / else poor); the client's job is only to measure honestly:
 *
 *  - the published value is the FASTEST fresh sample (a call's duration
 *    includes the server's own work - one slow method must not paint a
 *    fast link yellow, while a genuinely slow link lifts every sample);
 *  - a sample expires after a minute, so a link that degrades later does
 *    not stay green on the memory of a fast past;
 *  - a link that goes down has no round trip: the dead one's measurement
 *    never reaches the next lane.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { RpcClient } from "./rpc";

type Frame = Record<string, unknown>;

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

/** `vi.waitFor` polls on the real clock while the client reads `Date.now()`
 *  under fake timers, so a measured round trip carries a small real-time
 *  overhead on top of the advanced `ms`. Every assertion compares with
 *  `closeTo` rather than exact equality; the 10x gaps between the samples
 *  under test dwarf it. */
const CLOCK_SLACK_MS = 400;
function closeTo(actual: number, expected: number): void {
  expect(Math.abs(actual - expected)).toBeLessThan(CLOCK_SLACK_MS);
}

/** Answer the i-th frame, advancing the fake clock by `ms` first so the
 *  client measures that round trip (plus the real-time slack above). */
async function roundTrip(client: RpcClient, socket: FakeSocket, ms: number): Promise<void> {
  const call = client.call("ping");
  call.catch(() => {});
  await vi.waitFor(() => expect(socket.sent.length).toBeGreaterThan(0));
  const frame = socket.sent[socket.sent.length - 1] as Frame;
  vi.advanceTimersByTime(ms);
  socket.onmessage?.({ data: JSON.stringify({ jsonrpc: "2.0", id: frame["id"], result: { ok: true } }) });
  await Promise.resolve();
}

let client: RpcClient | null = null;

async function connected(): Promise<FakeSocket> {
  vi.stubGlobal("WebSocket", FakeSocket);
  client = new RpcClient();
  client.connect();
  return vi.waitFor(() => {
    expect(FakeSocket.last?.readyState).toBe(FakeSocket.OPEN);
    return FakeSocket.last as FakeSocket;
  });
}

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  client?.close();
  client = null;
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("the client's round-trip measurement", () => {
  it("publishes the fastest recent round trip, not the slowest", async () => {
    const socket = await connected();
    await roundTrip(client!, socket, 5000);
    await roundTrip(client!, socket, 5000);
    await roundTrip(client!, socket, 40);
    // MUT:publish-latest - publish the LAST sample and this reds (a slow
    // export would paint a fast link yellow).
    closeTo(client!.latencyMs as number, 40);
  });

  it("lifts with a link that stays slow - the floor follows every fresh sample", async () => {
    const socket = await connected();
    for (let i = 0; i < 8; i += 1) await roundTrip(client!, socket, 1500 + i);
    // The window holds 8 samples: the fast past is gone, so the floor is slow.
    expect(client!.latencyMs).toBeGreaterThanOrEqual(1500);
  });

  it("forgets samples older than a minute", async () => {
    const socket = await connected();
    await roundTrip(client!, socket, 30);
    closeTo(client!.latencyMs as number, 30);
    // MUT:no-expiry - keep old samples and the fast 30ms outlives its window.
    vi.advanceTimersByTime(61_000);
    await roundTrip(client!, socket, 5000);
    closeTo(client!.latencyMs as number, 5000);
  });

  it("drops the measurement when the link goes down and reports the change", async () => {
    const socket = await connected();
    const seen: Array<number | null> = [];
    client!.onLatency = (ms) => seen.push(ms);
    await roundTrip(client!, socket, 90);
    expect(client!.latencyMs).not.toBeNull();
    socket.readyState = 3;
    socket.onclose?.();
    // MUT:keep-on-close - skip the reset and the dead link's 90ms reaches
    // the next lane as its own.
    expect(client!.latencyMs).toBeNull();
    expect(seen.at(-1)).toBeNull();
  });

  it("does not report a round trip for a call that times out unanswered", async () => {
    // Past the 30s timeout, not merely past a quiet spell: a mutant that
    // records a "round trip" in the timeout callback survives a 5s advance
    // and dies only here (review round 1, MINOR).
    const socket = await connected();
    const seen: Array<number | null> = [];
    client!.onLatency = (ms) => seen.push(ms);
    const call = client!.call("hang");
    call.catch(() => {});
    await vi.waitFor(() => expect(socket.sent).toHaveLength(1));
    vi.advanceTimersByTime(30_001);
    expect(client!.latencyMs).toBeNull();
    expect(seen).toEqual([]);
  });

  it("starts the clock when the frame leaves, not while the socket is still dialing", async () => {
    // Every page load's first call is placed BEFORE the socket is open and
    // waits on the 120ms poll. Recording `sentAt` at call time would bill
    // the whole handshake to the link and paint a healthy one yellow on the
    // first screen (review round 1, MAJOR).
    let openNow: (() => void) | null = null;
    class SlowDialSocket extends FakeSocket {
      constructor() {
        super();
        // Override the base class's auto-open: the test opens the socket.
        queueMicrotask(() => {
          this.readyState = 0;
          openNow = () => {
            this.readyState = FakeSocket.OPEN;
            this.onopen?.();
          };
        });
      }
    }
    vi.stubGlobal("WebSocket", SlowDialSocket);
    client = new RpcClient();
    client.onLatency = () => {};
    const call = client.call("first");
    call.catch(() => {});
    // The dial "takes" four seconds of fake time while the call waits.
    vi.advanceTimersByTime(4_000);
    await vi.waitFor(() => expect(openNow).not.toBeNull());
    openNow!();
    const socket = await vi.waitFor(() => {
      expect(FakeSocket.last?.sent.length).toBe(1);
      return FakeSocket.last as FakeSocket;
    });
    const frame = socket.sent[0] as Frame;
    // The server answers ~10ms of fake time after the frame left.
    vi.advanceTimersByTime(10);
    socket.onmessage?.({ data: JSON.stringify({ jsonrpc: "2.0", id: frame["id"], result: { ok: true } }) });
    await Promise.resolve();
    // MUT:clock-at-call-time - record sentAt before the dial and the 4000ms
    // handshake lands in the measurement instead of the 10ms round trip.
    closeTo(client.latencyMs as number, 10);
  });
});