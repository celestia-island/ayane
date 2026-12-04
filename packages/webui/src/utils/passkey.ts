/**
 * Passkey ceremony transport for the webmail — shittim-chest's util
 * adapted to the WS RPC. The ceremony helpers are kirino's own
 * (`@celestia-island/kirino`'s web_ts passkey module: base64url shapes,
 * `navigator.credentials` plumbing); the endpoints are the account's own
 * `account.passkey.*` and the public `session.passkey*`. Binary fields
 * travel base64url unpadded end to end.
 */
import {
  prepareCreationOptions,
  serializeRegistration,
  prepareRequestOptions,
  serializeAssertion,
} from "@celestia-island/kirino";
import { rpc } from "../lib/rpc";

/** Shapes the roster renders. The key material never leaves the server. */
export interface PasskeyEntry {
  id: string;
  name: string;
  created_at: number;
  transports: string[];
}

interface CreationOptionsResponse {
  rp_name?: string;
  rp_id: string;
  user_id_b64: string;
  username: string;
  display_name?: string;
  challenge_b64: string;
  exclude_credentials_b64?: string[];
  require_user_verification?: boolean;
}

interface AssertionOptionsResponse {
  rp_id: string;
  challenge_b64: string;
  allow_credentials_b64?: string[];
  require_user_verification?: boolean;
}

/** The platform can run the ceremony at all: secure context, the
 *  credentials API, AND the WebAuthn interface itself — a browser can
 *  expose `navigator.credentials` without `PublicKeyCredential`, and
 *  gating only on the former let the enrolment window promise a
 *  ceremony the create call would crash out of (chest's
 *  `isPasskeyAvailable` checks all three). A plain HTTP origin (no TLS)
 *  can never. */
export function passkeySupported(): boolean {
  return (
    typeof window !== "undefined" &&
    window.isSecureContext === true &&
    typeof window.PublicKeyCredential !== "undefined" &&
    !!navigator.credentials
  );
}

/** The browser-side DOM categories, separated for the hosts' copy:
 *  cancel (NotAllowed/Abort — the visitor backed out), unsupported
 *  (Security/NotSupported — the platform refuses), and anything else. */
export type PasskeyFailureKind =
  | "cancelled"
  | "unsupported"
  | "already_registered"
  | "error";

export function classifyPasskeyFailure(err: unknown): PasskeyFailureKind {
  if (err instanceof DOMException) {
    if (err.name === "NotAllowedError" || err.name === "AbortError") return "cancelled";
    if (err.name === "SecurityError" || err.name === "NotSupportedError") return "unsupported";
    // Chest's posture: the authenticator refuses a RE-ENROLMENT of a
    // credential it already holds as InvalidStateError — a distinct,
    // friendly outcome ("use it to sign in"), not a generic failure.
    if (err.name === "InvalidStateError") return "already_registered";
  }
  return "error";
}

/** C3 (chest parity): the RP ID must equal the origin's host or be a
 *  registrable suffix of it — checked AFTER the options arrive, so a
 *  misconfigured deployment fails with a named reason instead of an
 *  opaque browser error deep inside the ceremony. */
/// Known limitation (shared with chest's check): a dot-label suffix is
/// accepted, so a public-suffix RP ID (e.g. `test`) passes for any
/// `*.test` origin. The authoritative gate is the server's own
/// `ceremony_config`, which the deployment configures correctly; this
/// pre-flight exists to name obvious misconfigurations early.
export function rpIdValidForOrigin(rpId: string, origin: string): boolean {
  try {
    // .hostname (not .host): the RP ID never carries a port, and a
    // non-default-port deployment must not fail the pre-flight — the
    // server's own origin handling strips the port the same way. BOTH
    // sides canonicalise through the URL parser (punycode + lowercase):
    // a unicode-configured RP ID compared raw against the punycode
    // hostname refused legitimate deployments (R10-t3-a).
    const rp = new URL(`https://${rpId}`).hostname;
    const host = new URL(origin).hostname;
    return host === rp || host.endsWith(`.${rp}`);
  } catch {
    return false;
  }
}

/** C4: Edge keeps TWO passkey stores (profile vs wallet); registering
 *  through one and later asserting through the other fails signature
 *  verification server-side. The advisory is UA-triggered, like chest's. */
export function isEdgeLike(): boolean {
  return /\bEdg(?:A|iOS)?\//.test(navigator.userAgent);
  // Desktop Edg/, Android EdgA/ and iOS EdgiOS/ all carry the dual-store
  // concern (R14-B S3: mobile Edge never saw the advisory).
}

/** The ceremony lifetime belongs to the browser: when a platform
 *  provider bounces the user through a system page, the transaction is
 *  already aborted on return — the same shape chest saw, surfaced as a
 *  cancelled ceremony rather than an error. */
export class PasskeyCancelled extends Error {
  constructor() {
    super("the passkey ceremony was cancelled");
  }
}

async function createCredential(server: CreationOptionsResponse): Promise<ReturnType<typeof serializeRegistration>> {
  const publicKey = prepareCreationOptions({
    rp_name: server.rp_name,
    rp_id: server.rp_id,
    user_id_b64: server.user_id_b64,
    username: server.username,
    display_name: server.display_name,
    challenge_b64: server.challenge_b64,
    exclude_credentials_b64: server.exclude_credentials_b64,
    require_user_verification: server.require_user_verification,
  });
  const credential = await navigator.credentials
    .create({ publicKey })
    .catch((err: unknown) => {
      throw classifyPasskeyFailure(err) === "cancelled" ? new PasskeyCancelled() : err;
    }) as PublicKeyCredential;
  return serializeRegistration(credential);
}

async function getAssertion(
  server: AssertionOptionsResponse,
): Promise<ReturnType<typeof serializeAssertion>> {
  const publicKey = prepareRequestOptions({
    rp_id: server.rp_id,
    challenge_b64: server.challenge_b64,
    allow_credentials_b64: server.allow_credentials_b64,
    require_user_verification: server.require_user_verification,
  });
  const credential = await navigator.credentials
    .get({ publicKey })
    .catch((err: unknown) => {
      throw classifyPasskeyFailure(err) === "cancelled" ? new PasskeyCancelled() : err;
    }) as PublicKeyCredential;
  return serializeAssertion(credential);
}

/** Enroll one credential on the signed-in account. `name` is the
 *  friendly label the roster shows ("YubiKey", "This laptop"). */
export async function registerPasskey(name: string): Promise<{ id: string }> {
  const options = await rpc.call<CreationOptionsResponse>("account.passkey.options");
  // C3: structural pre-check before the ceremony — a mismatched RP ID
  // would otherwise fail deep inside createCredential with an opaque
  // browser error instead of a named one.
  if (!rpIdValidForOrigin(options.rp_id, window.location.origin)) {
    throw new Error(`passkey: RP ID ${options.rp_id} is not valid for ${window.location.origin}`);
  }
  const registration = await createCredential(options);
  const answer = await rpc.call<{ passkey: { id: string } }>("account.passkey.register", {
    id: registration.id,
    raw_id_b64: registration.raw_id_b64,
    transports: registration.transports,
    attestation_object_b64: registration.attestation_object_b64,
    client_data_json_b64: registration.client_data_json_b64,
    name,
  });
  return { id: answer.passkey.id };
}

export async function listPasskeys(): Promise<PasskeyEntry[]> {
  const answer = await rpc.call<{ passkeys: PasskeyEntry[] }>("account.passkey.list");
  return answer.passkeys;
}

export async function renamePasskey(id: string, name: string): Promise<void> {
  await rpc.call("account.passkey.rename", { id, name });
}

export async function deletePasskey(id: string): Promise<void> {
  await rpc.call("account.passkey.remove", { id });
}

/** The login ceremony: one assertion, one session. `address` scopes the
 *  authenticator to one account's credentials; without it the
 *  authenticator's own picker chooses (discoverable credentials). */
export async function startPasskeyLogin(
  address?: string,
): Promise<{ token: string; address: string; display_name?: string }> {
  const options = await rpc.call<AssertionOptionsResponse>("session.passkeyBegin", {
    address: address || undefined,
    token: null,
  });
  // C3: same structural pre-check as enrolment — a mismatched RP ID
  // fails with a named reason instead of an opaque browser error.
  if (!rpIdValidForOrigin(options.rp_id, window.location.origin)) {
    throw new Error(`passkey: RP ID ${options.rp_id} is not valid for ${window.location.origin}`);
  }
  const assertion = await getAssertion(options);
  return rpc.call<{ token: string; address: string; display_name?: string }>("session.passkeyLogin", {
    id: assertion.id,
    authenticator_data_b64: assertion.authenticator_data_b64,
    client_data_json_b64: assertion.client_data_json_b64,
    signature_b64: assertion.signature_b64,
    token: null,
  });
}
