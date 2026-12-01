<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";

import {
  HkAuthHandoff,
  HkLoginFlow,
  hkIsSameOriginPath,
  hkLoginPlanFromDiscovery,
  type HkLoginChannel,
  type HkLoginCredentialsChannel,
  type HkLoginDiscovery,
  type HkLoginSsoChannel,
  type HkMfaFactor,
} from "@celestia-island/hikari";

import { oauthErrorKey, t } from "../lib/i18n";
import { toastError, toastSuccess } from "../lib/toast";

import { RpcError, rpc, setSessionToken } from "../lib/rpc";
import { PasskeyCancelled, passkeySupported, startPasskeyLogin } from "../utils/passkey";

import logoUrl from "../res/ayane.webp";

/**
 * The sign-in channels come from the server's login policy (the family
 * contract): the password card, plus one TAB per provider the deployment
 * CONFIGURED. A deployment with no provider renders a plain card — an
 * unconfigured provider must never surface as a dead option. hikari's
 * adapter maps the document to channels; this view enriches the password
 * card with its own copy and turns every provider into its own sso tab
 * (the navigation target needs a server ticket, so the tab carries no
 * href — the click starts the sign-in instead).
 */
const policy = ref<HkLoginDiscovery | null>(null);

const LOCAL_POLICY: HkLoginDiscovery = { version: 1, mode: "local", password: true, methods: [] };

/** The server localises nothing: a provider row is named by its id, here. */
function providerLabel(id: string): string {
  const key = `login.provider.${id}`;
  const label = t(key);
  return label === key ? id : label;
}

/** The segment label of a provider tab: the app copy for a KNOWN
 *  provider, else the family-neutral tab word — a server-carried
 *  provider string never reaches the tab. */
function providerTabLabel(id: string): string {
  const key = `login.provider.${id}`;
  const label = t(key);
  return label === key ? t("login.channel.provider") : label;
}

/** Where the browser asked to land after signing in (a same-origin path). */
const returnTo = computed(() => {
  const raw = route.query.returnTo;
  return typeof raw === "string" && hkIsSameOriginPath(raw) ? raw : "";
});

const router = useRouter();
const route = useRoute();
const channel = ref("credentials");
/** The identifier collected in stage one — the ladder needs it again. */
const account = ref("");
/** Stage two is open once stage one has an account: the password is proven
 *  there, never on the opening card. */
const verifyOpen = ref(false);
/**
 * The generations with an in-flight verify call. A Set, not a boolean:
 * an answer from an ABANDONED attempt must not turn the card's spinner
 * off while the current attempt is still running (the abandoned one's
 * `finally` runs whenever its promise settles — possibly after the next
 * attempt started). Each attempt removes exactly its own generation.
 */
const pendingGens = new Set<string>();
const pending = computed(() => pendingGens.size > 0);
/**
 * The factors the verify card announces. `password` is the default stage;
 * when a login answer comes back `totp_required`, the card switches to the
 * authenticator's six digits — the family's factor shape (`HkLoginFlow`
 * renders the code box from the announced factors alone).
 */
const verifyFactors = ref<HkMfaFactor[]>(["password"]);
/**
 * The password proven at the password stage, replayed with the code at the
 * TOTP stage (the login RPC takes both in one call). Held only across the
 * two stages of one sign-in and cleared on every exit from the flow — it
 * is never persisted and never leaves this component.
 */
let stagePassword = "";
/** Whether the current verify stage is the TOTP one (the password has
 *  already been proven once and the card is collecting the code). */
let totpStage = false;
/**
 * The sign-in attempt's generation. Every entry into the verify flow (a
 * new account submitted, a back navigation, a reset) bumps it; an answer
 * that arrives for an older generation is dropped instead of writing a
 * stale password or pushing a route the user already left. Without this,
 * an in-flight `session.login` can land AFTER `onVerifyBack` and either
 * overwrite `stagePassword` with the previous account's password or walk
 * the user into the app they backed out of.
 */
let attemptGeneration = 0;
/** The provider row whose sign-in is being started (it stays disabled). */
const starting = ref<string | null>(null);
const passkeyFailures = ref(0);
const passkeyDisabled = ref(false);

type Phase = "form" | "completing" | "failed";
/** `completing` and `failed` are the hand-off screens (no form at all). */
const phase = ref<Phase>("form");
const failureText = ref("");

/**
 * Unlock mode: the session exists (a provider proved the identity) but owes
 * the mailbox password. The SAME verify card collects it; nothing is
 * logged in again.
 */
const unlockAddress = ref<string | null>(null);
/** The server-carried landing path of a provider sign-in. */
const providerReturnTo = ref("");

onMounted(async () => {
  // The callback lands here with a one-time handoff code, a closed failure
  // reason, or the unlock marker (the shell sends a locked session back).
  const handoff = route.query.handoff;
  const error = route.query.oauth_error;
  const unlock = route.query.unlock;
  const code = typeof handoff === "string" ? handoff : "";
  const reason = typeof error === "string" ? error : "";
  if (code || reason || unlock !== undefined) {
    // Strip the query after reading it: a handoff code must not survive a
    // refresh, and a failure must not loop.
    void router.replace({ path: "/login", query: returnTo.value ? { returnTo: returnTo.value } : {} });
  }
  if (code) {
    phase.value = "completing";
    await claim(code);
    return;
  }
  if (reason) {
    phase.value = "failed";
    failureText.value = t(oauthErrorKey(reason));
    return;
  }
  if (unlock !== undefined) {
    unlockAddress.value = localStorage.getItem("ayane.address") || "";
    account.value = unlockAddress.value;
    verifyOpen.value = true;
  }
  try {
    policy.value = await rpc.call<HkLoginDiscovery>("session.loginPolicy", { token: null });
  } catch {
    // The probe is an enhancement, not a gate: credentials always work.
    policy.value = LOCAL_POLICY;
  }
});

/**
 * The segment group the family's login pages share: the mailbox card,
 * the family IdP as a PEER lane (Celestia ID is a named TAB, never a row
 * under the mailbox card), and every other configured provider as its
 * OWN sso tab — the alternative-row syntax under the card is gone from
 * the family contract.
 */
const PEER_PROVIDER = "celestia";

const channels = computed<HkLoginChannel[]>(() => {
  const plan = hkLoginPlanFromDiscovery(policy.value ?? LOCAL_POLICY, {
    credentialsKey: "credentials",
  });
  // The passkey channel is host-offered first, then hidden after three
  // failed ceremonies on this visit: a broken platform provider must not
  // wedge the visitor out of the password tab.
  const passkey = !passkeyDisabled.value && passkeySupported() && plan.channels.some((entry) => entry.key === "passkey")
    ? [{
        key: "passkey",
        mode: "sso" as const,
        label: t("login.passkey"),
        buttonLabel: t("login.passkey"),
      }]
    : [];
  const rows = [
    ...passkey,
    ...plan.channels.filter(
      (entry): entry is HkLoginSsoChannel => entry.mode === "sso" && entry.key !== "passkey",
    ),
  ];
  const peer = rows.find((row) => row.key === PEER_PROVIDER);
  const others = rows.filter((row) => row !== peer);

  const mailbox: HkLoginCredentialsChannel = {
    key: "credentials",
    mode: "credentials",
    label: t("login.channel.mailbox"),
    title: t("login.title"),
    subtitle: t("login.subtitle"),
    usernameType: "email",
    usernamePlaceholder: "you@example.com",
    usernameAutocomplete: "email",
    // Account-first: the opening card collects the mailbox only. The
    // password is a factor, and factors are proven on the verify step.
    passwordField: false,
  };

  // One tab per provider: the peer keeps its named tab, the rest get the
  // row copy on the card button and the app's tab word (or the neutral
  // one) on the segment. No href — the target needs a server ticket, so
  // the click starts the sign-in and navigates. No icon — the wire
  // carries an icon URL, and the row renders vnodes, not strings.
  const list: HkLoginChannel[] = [mailbox];
  if (peer !== undefined) {
    list.push({
      key: peer.key,
      mode: "sso",
      label: t("login.provider.celestia"),
      title: t("login.title"),
      subtitle: t("login.subtitle"),
      icon: undefined,
      buttonLabel: providerLabel(peer.key),
    });
  }
  for (const row of others) {
    // One copy source for the passkey row (the host's login.passkey, for
    // both the tab and the card button) — the provider rows keep their
    // label chains.
    const copy = row.key === "passkey" ? t("login.passkey") : null;
    list.push({
      key: row.key,
      mode: "sso",
      label: copy ?? providerTabLabel(row.key),
      title: t("login.title"),
      subtitle: t("login.subtitle"),
      icon: undefined,
      buttonLabel: copy ?? providerLabel(row.key),
      // While a provider sign-in is starting, every provider tab rests.
      disabled: starting.value !== null,
    });
  }
  return list;
});

// The active segment follows the policy once it arrives (the plan names
// the default channel; it is the password card in every mode ayane serves).
watch(policy, (discovered) => {
  const plan = hkLoginPlanFromDiscovery(discovered ?? LOCAL_POLICY, {
    credentialsKey: "credentials",
  });
  channel.value = plan.defaultChannel ?? "credentials";
});

/** The landing path of a finished sign-in: the server-carried one, else
 *  the page's own `returnTo`, else the inbox — never a foreign address. */
function landingPath(serverCarried?: string | null): string {
  for (const candidate of [serverCarried, returnTo.value]) {
    if (candidate && hkIsSameOriginPath(candidate)) return candidate;
  }
  return "/inbox";
}

/** Remember who is signed in (the shell reads these before it connects). */
function remember(address: string, displayName: string): void {
  localStorage.setItem("ayane.displayName", displayName || "");
  localStorage.setItem("ayane.address", address);
}

/**
 * Redeem the one-time handoff the callback parked. An own-domain mailbox
 * answers `needs_mailbox_password`: the session exists but is locked, and
 * the verify card asks for that password once (kept for the session only).
 */
async function claim(code: string): Promise<void> {
  pendingGens.add("claim");
  try {
    const result = await rpc.call<{
      token: string;
      address: string;
      display_name: string;
      needs_mailbox_password: boolean;
      return_to: string | null;
    }>("session.claimHandoff", { code });
    setSessionToken(result.token);
    remember(result.address, result.display_name);
    if (result.needs_mailbox_password) {
      unlockAddress.value = result.address;
      account.value = result.address;
      providerReturnTo.value = result.return_to ?? "";
      verifyOpen.value = true;
      phase.value = "form";
      return;
    }
    await router.push(landingPath(result.return_to));
  } catch (e) {
    phase.value = "failed";
    failureText.value = t("err.handoffInvalid");
    toastError(e);
  } finally {
    pendingGens.delete("claim");
  }
}

/** A provider tab was picked: ask for a ticket and leave. The tab's
 *  channel key IS the provider id, so every provider tab lands here. */
function onSsoClick(provider: string): void {
  // The passkey channel is its own ceremony: the assertion mints the
  // session directly, no oauth ticket and no navigation.
  if (provider === "passkey") {
    void startPasskey();
    return;
  }
  void startProvider(provider);
}

async function startPasskey(): Promise<void> {
  if (starting.value !== null) return;
  starting.value = "passkey";
  try {
    const result = await startPasskeyLogin();
    setSessionToken(result.token);
    // The identity the shell shows must be THIS account's, not whatever
    // a previous login left in localStorage.
    remember(result.address, "");
    toastSuccess(t("login.passkeyWelcome"));
    await router.push(landingPath());
  } catch (err) {
    passkeyFailures.value += 1;
    if (err instanceof PasskeyCancelled) {
      // A cancel is the visitor's own choice: no strike, no toast.
      return;
    }
    // A cancel is the visitor's own choice (handled above); everything
    // else shares one voice — never WHICH step failed.
    toastError(t("login.passkeyFailed"));
    if (passkeyFailures.value >= 3) {
      passkeyDisabled.value = true;
    }
  } finally {
    starting.value = null;
  }
}

async function startProvider(provider: string): Promise<void> {
  if (starting.value !== null) return;
  starting.value = provider;
  try {
    // `token: null` keeps the client from attaching a stored bearer to a
    // sign-in. The server reads no token here either way:
    // `session.oauthBegin` is always the login purpose; linking is
    // `session.linkIdentity`, from the account page alone.
    const result = await rpc.call<{ href: string }>("session.oauthBegin", {
      provider,
      token: null,
      returnTo: returnTo.value || undefined,
    });
    if (hkIsSameOriginPath(result.href)) {
      window.location.assign(result.href);
      return;
    }
    toastError(new Error("Session.OAuthFailed: the sign-in target is not a same-origin path"));
  } catch (e) {
    toastError(e);
  } finally {
    starting.value = null;
  }
}

/** Stage one: the account name. Nothing is proven yet — open the step-up. */
function onAccountSubmit(_channel: string, username: string): void {
  const name = username.trim();
  if (!name) return;
  // A new name is a new attempt: whatever an older in-flight call was
  // proving belongs to the previous account and must not land.
  attemptGeneration += 1;
  resetTotpStage();
  account.value = name;
  verifyOpen.value = true;
}

/**
 * Stage two: the password, then — when the account carries a TOTP factor
 * — the authenticator's six digits on the same card. The password stage's
 * proof is replayed with the code (`session.login` takes both in one
 * call); a `totp_required` answer swaps the card's announced factor to
 * `totp` and keeps the stage open, never minting a session early.
 *
 * Generation discipline: the call registers itself in `pendingGens`, and
 * an answer whose attempt was abandoned is dropped BEFORE any effect —
 * it may not overwrite the held password and may not navigate. The
 * navigation itself sits OUTSIDE the try: a failed redirect (an aborted
 * navigation rejects its promise) is post-success plumbing, not a
 * credentials failure, and must not fall into the catch that toasts and
 * resets the card.
 */
async function onVerify(kind: HkMfaFactor, proof: string): Promise<void> {
  if (kind !== "password" && kind !== "totp") return;
  const generation = `verify:${attemptGeneration}`;
  const stale = () => generation !== `verify:${attemptGeneration}`;
  pendingGens.add(generation);
  let landed: { token: string; address: string; display_name: string } | "unlocked" | null = null;
  let landAt: string | null = null;
  try {
    if (kind === "password") stagePassword = proof;
    const totpCode = kind === "totp" ? proof : undefined;
    if (unlockAddress.value !== null) {
      const result = await rpc.call<{ totp_required?: boolean }>("session.unlockMailbox", {
        password: stagePassword,
        totp_code: totpCode,
      });
      if (stale()) return;
      if (result.totp_required) {
        totpStage = true;
        verifyFactors.value = ["totp"];
        return;
      }
      resetTotpStage();
      landed = "unlocked";
      landAt = landingPath(providerReturnTo.value);
    } else {
      const result = await rpc.call<{ totp_required?: boolean; token: string; address: string; display_name: string }>(
        "session.login",
        { address: account.value, password: stagePassword, totp_code: totpCode },
      );
      if (stale()) return;
      if (result.totp_required) {
        totpStage = true;
        verifyFactors.value = ["totp"];
        return;
      }
      resetTotpStage();
      setSessionToken(result.token);
      remember(result.address, result.display_name);
      landed = result;
      landAt = landingPath();
    }
  } catch (e) {
    if (stale()) return;
    // The refusal's PATH decides the card's next stage: `TotpInvalid`
    // means the password is already proven and the card stays on the
    // code box; any other refusal (a wrong password on a stage whose
    // account has no factor) returns it to the password stage, the
    // proof the server would actually accept next.
    if ((e as RpcError).path !== "Session.TotpInvalid") resetTotpStage();
    toastError(e);
    return;
  } finally {
    pendingGens.delete(generation);
  }
  if (landed === "unlocked") {
    await router.push(landAt ?? "/inbox").catch(() => {});
  } else if (landed) {
    await router.push(landAt ?? "/inbox").catch(() => {});
  }
}

/** The two-stage bookkeeping resets when the flow leaves the verify
 *  stage: the held password dies with it. */
function resetTotpStage(): void {
  totpStage = false;
  stagePassword = "";
  verifyFactors.value = ["password"];
}

function onVerifyBack(): void {
  // Abandon the attempt: an answer still in flight belongs to it.
  attemptGeneration += 1;
  resetTotpStage();
  verifyOpen.value = false;
  // A locked session has nowhere to go back to: the card is the only way
  // forward, so the step stays open.
  if (unlockAddress.value !== null) verifyOpen.value = true;
}

/** The failed screen's one action: back to the sign-in card. */
function onHandoffBack(): void {
  phase.value = "form";
  void router.replace({ path: "/login" });
}
</script>

<template>
  <div class="login-page">
    <HkAuthHandoff v-if="phase === 'completing'" status="completing" :logo-src="logoUrl" />
    <HkAuthHandoff
      v-else-if="phase === 'failed'"
      status="failed"
      :description="failureText"
      :logo-src="logoUrl"
      @back="onHandoffBack"
    />
    <HkLoginFlow
      v-else
      v-model="channel"
      :channels="channels"
      :step="verifyOpen ? 'verify' : 'account'"
      :loading="pending"
      :initial-username="account"
      :verify-factors="verifyFactors"
      :verify-account-name="account"
      :verify-loading="pending"
      :verify-show-factor-picker="false"
      :verify-title="unlockAddress !== null ? t('login.unlock.title') : undefined"
      :verify-subtitle="unlockAddress !== null ? t('login.unlock.subtitle', { name: account }) : undefined"
      :logo-src="logoUrl"
      @account-submit="onAccountSubmit"
      @sso-click="onSsoClick"
      @verify="onVerify"
      @verify-back="onVerifyBack"
    />
  </div>
</template>

<style scoped lang="scss">
.login-page {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
}
</style>
