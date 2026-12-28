/**
 * The JSON-RPC WebSocket client — the family transport, lean edition.
 *
 * Calls go out as the family wire-v1 call frame: `kind: "call"` with a
 * fresh UUID v4 id. The shipped ayane transport parses the envelope as a
 * bare JSON value, so the `kind` member is ignored there and the id is
 * echoed back verbatim — meaning this client's frames are accepted by the
 * CURRENT server and by the wire-v1 dual reader the server-side slice
 * brings, with no negotiate handshake and no server dependency. Replies
 * are correlated by id alone: the legacy server answers without a `kind`
 * member, a dual-mode server answers with `kind: "reply"`, and both must
 * resolve the same pending call. Id-less frames (events, op frames) never
 * touch one.
 *
 * Reconnect with capped backoff, one pending-map by request id, the bearer
 * token injected into every call's params, and a reactive connection state
 * the footer status light consumes. Application errors arrive as the
 * family envelope: code -32000 with a `"<Path>: <prose>"` message — the
 * path prefix is the machine channel.
 */

export class RpcError extends Error {
  readonly path: string;
  readonly prose: string;

  constructor(message: string) {
    super(message);
    const idx = message.indexOf(": ");
    this.path = idx > 0 ? message.slice(0, idx) : "Rpc.Unknown";
    this.prose = idx > 0 ? message.slice(idx + 2) : message;
  }
}

export type ConnectionState = "connected" | "connecting" | "reconnecting" | "disconnected";

/** Invoked when the server answers Session.Required — the session is
 *  gone (expired or service restart); the host clears the token and
 *  returns to the login page instead of leaving a dead shell up. */
export const onSessionRequired: { handler: (() => void) | null } = {
  handler: null,
};

type Pending = {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: number;
  /** When the frame left - the round trip the footer's status light reads. */
  sentAt: number;
};

/** How many answered calls the latency reading remembers, and how old a
 *  sample may be. The published round trip is the MINIMUM of the fresh ones:
 *  a call's duration includes the server's own work, so one slow method must
 *  not paint a fast link yellow, while a genuinely slow link lifts every
 *  sample at once. */
const RTT_SAMPLES = 8;
const RTT_WINDOW_MS = 60_000;

/** MUT:rpc-uuid-v4-id — every call id is a FRESH UUID v4 string, built from
 *  crypto.getRandomValues with the v4 version and variant nibbles set by
 *  hand: crypto.randomUUID needs a secure context and the webmail is also
 *  served over plain HTTP. The wire-v1 call frame requires a UUID string id;
 *  the legacy transport accepts any id and echoes it back verbatim, so the
 *  string survives the round trip and re-correlates the reply. */
function uuidV4(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return (
    hex.slice(0, 8) + "-" + hex.slice(8, 12) + "-" + hex.slice(12, 16) + "-" +
    hex.slice(16, 20) + "-" + hex.slice(20)
  );
}

const TOKEN_KEY = "ayane.session";

export function sessionToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setSessionToken(token: string | null): void {
  if (token === null) localStorage.removeItem(TOKEN_KEY);
  else localStorage.setItem(TOKEN_KEY, token);
}

export class RpcClient {
  private socket: WebSocket | null = null;
  private pending = new Map<string, Pending>();
  private retry = 0;
  private wantOpen = true;

  state: ConnectionState = "disconnected";
  onChange: ((state: ConnectionState) => void) | null = null;
  /** Recent answered round trips (time-stamped); see RTT_SAMPLES. */
  private rttSamples: Array<{ at: number; ms: number }> = [];
  /** The last round trip the status light should read: null = no measurement. */
  latencyMs: number | null = null;
  /** Reports every round-trip change (a new measurement, or null when the
   *  link goes down). The status light turns it into a reactive reading; the
   *  client itself stays free of any reactivity - it reports, it does not
   *  track. Same shape as `onChange`. */
  onLatency: ((ms: number | null) => void) | null = null;

  /** The fastest fresh round trip, or null when nothing fresh remains. */
  private currentLatency(): number | null {
    const now = Date.now();
    const fresh = this.rttSamples.filter((s) => now - s.at <= RTT_WINDOW_MS);
    if (fresh.length === 0) return null;
    return Math.min(...fresh.map((s) => s.ms));
  }

  /** Forget every measurement - a link that went down has no round trip. */
  private clearLatency(): void {
    this.rttSamples = [];
    this.setLatency(null);
  }

  private setLatency(ms: number | null): void {
    this.latencyMs = ms;
    this.onLatency?.(ms);
  }

  connect(): void {
    this.wantOpen = true;
    this.open();
  }

  close(): void {
    this.wantOpen = false;
    this.socket?.close();
    this.socket = null;
    this.setState("disconnected");
  }

  call<T>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    const token = sessionToken();
    const merged = token && !("token" in params) ? { ...params, token } : params;
    return new Promise<T>((resolve, reject) => {
      this.send(method, merged, (value) => resolve(value as T), reject);
    });
  }

  private send(
    method: string,
    params: Record<string, unknown>,
    resolve: (value: unknown) => void,
    reject: (error: Error) => void,
  ): void {
    // MUT:rpc-kind-call-frame — every frame is a wire-v1 call: jsonrpc 2.0 +
    // kind "call" + a UUID v4 id + method + params. The current transport
    // reads the envelope member by member (unknown members ignored), so the
    // frame stays acceptable there while the dual reader takes it natively;
    // nothing here may regress to a frame the old parser must refuse.
    const id = uuidV4();
    const timer = window.setTimeout(
      () => {
        this.pending.delete(id);
        reject(new RpcError("Rpc.Timeout: no answer in 30s"));
      },
      30_000,
    );
    this.pending.set(id, { resolve, reject, timer, sentAt: Date.now() });
    const frame = JSON.stringify({ jsonrpc: "2.0", kind: "call", id, method, params });
    // The round trip starts when the frame LEAVES, not when the caller asked:
    // a call placed while the socket is still dialing would otherwise carry
    // the whole handshake in its measurement and paint a healthy link yellow
    // on the very first screen (every page load dials through this branch).
    const depart = (): void => {
      const entry = this.pending.get(id);
      if (entry) entry.sentAt = Date.now();
      this.socket!.send(frame);
    };
    if (this.socket?.readyState === WebSocket.OPEN) {
      depart();
    } else {
      this.connect();
      const wait = window.setInterval(() => {
        if (this.socket?.readyState === WebSocket.OPEN) {
          window.clearInterval(wait);
          depart();
        }
      }, 120);
      window.setTimeout(() => window.clearInterval(wait), 15_000);
    }
  }

  /** Record one answered round trip and publish the fastest fresh one. */
  private noteLatency(ms: number): void {
    const now = Date.now();
    this.rttSamples.push({ at: now, ms: Math.max(0, Math.round(ms)) });
    if (this.rttSamples.length > RTT_SAMPLES) this.rttSamples.shift();
    this.setLatency(this.currentLatency());
  }

  private open(): void {
    if (this.socket && this.socket.readyState <= WebSocket.OPEN) return;
    // A (re)dial is a new link: the old one's measurements do not describe it.
    this.clearLatency();
    this.setState(this.retry === 0 ? "connecting" : "reconnecting");
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const socket = new WebSocket(`${proto}://${location.host}/api/ws`);
    this.socket = socket;
    socket.onopen = () => {
      this.retry = 0;
      this.setState("connected");
    };
    socket.onmessage = (event) => {
      const reply = JSON.parse(event.data as string) as {
        id?: string;
        kind?: string;
        result?: unknown;
        error?: { code: number; message: string };
      };
      // MUT:rpc-legacy-reply-correlation — correlation is by id ALONE: a
      // legacy reply carries no kind member and a dual-mode reply carries
      // kind "reply"; both resolve the same pending call, and an id-less
      // frame (event / op) never touches one.
      if (reply.id === undefined || reply.id === null) return;
      const pending = this.pending.get(reply.id);
      if (!pending) return;
      this.pending.delete(reply.id);
      window.clearTimeout(pending.timer);
      this.noteLatency(Date.now() - pending.sentAt);
      if (reply.error) {
        const err = new RpcError(reply.error.message);
        if (err.path === "Session.Required") {
          onSessionRequired.handler?.();
        }
        pending.reject(err);
      } else {
        pending.resolve(reply.result);
      }
    };
    socket.onclose = () => {
      this.socket = null;
      this.clearLatency();
      for (const pending of this.pending.values()) {
        window.clearTimeout(pending.timer);
        pending.reject(new RpcError("Rpc.Disconnected: the socket went down"));
      }
      this.pending.clear();
      if (this.wantOpen) {
        this.retry += 1;
        this.setState("reconnecting");
        const delay = Math.min(800 * this.retry, 5000);
        window.setTimeout(() => this.wantOpen && this.open(), delay);
      } else {
        this.setState("disconnected");
      }
    };
  }

  private setState(state: ConnectionState): void {
    if (this.state === state) return;
    this.state = state;
    this.onChange?.(state);
  }
}

export const rpc = new RpcClient();
