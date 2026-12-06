import { computed, defineComponent, h, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";

import {
  HkAlert,
  HkAuthCard,
  HkAuthHandoff,
  HkAuthScreen,
  HkButton,
  HkInput,
  HkLoginFlow,
  hkIsSameOriginPath,
  hkLoginPlanFromDiscovery,
  useI18n,
  type HkLoginChannel,
  type HkLoginCredentialsChannel,
  type HkLoginSsoChannel,
  type HkMfaFactor,
} from "@celestia-island/hikari";

import { locale, t } from "../lib/i18n";
import { signInFailureLine } from "../lib/signInRecovery";
import { ensureLoginPolicy, loginPolicy } from "../lib/loginPolicy";
import { PasskeyCancelled, passkeySupported, startPasskeyLogin } from "../utils/passkey";
import { toastError, toastSuccess, toastWarning } from "../lib/toast";

import { RpcError, rpc, setSessionToken } from "../lib/rpc";
import logoUrl from "../res/ayane.webp";
import celestiaLogoUrl from "../res/celestia.webp";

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

export default defineComponent({
  name: "LoginView",
  setup() {
    /** Where the browser asked to land after signing in (a same-origin path). */
    const returnTo = computed(() => {
      const raw = route.query.returnTo;
      return typeof raw === "string" && hkIsSameOriginPath(raw) ? raw : "";
    });

    const router = useRouter();
    const route = useRoute();
    const channel = ref("credentials");
    /**
     * The policy-default latch, armed at BOTH strip entrances: a tab pick
     * (`onChannelPick`) and an sso start (`onSsoClick`). Once armed it stays
     * armed for the life of the page — the policy settles at most once (the
     * probe is a single flight), so the latch costs exactly one assignment,
     * and it is deliberately NOT reset on a failed sso start: a reset would
     * let a late-settling flight snap the strip away from the provider the
     * visitor just tried. The latch exists because on a warm reload the
     * strip paints instantly from the sessionStorage cache while the probe
     * is still in flight — a click lands before the flight settles, and the
     * settling assignment used to snap the strip back to the mailbox card
     * (2026-12-03 user report: the sso-button path; 2026-12-06 follow-up:
     * the same snap on the TAB path, which the first fix missed because
     * `v-model` wrote the pick straight into the ref, bypassing this
     * marker — the visitor had to click Celestia twice after every fresh
     * load).
     */
    const channelTouched = ref(false);
    /** A strip tab was picked: record the choice BEFORE the write, so a
     *  policy flight settling in the same window sees the marker and keeps
     *  its default to itself. */
    function onChannelPick(key: string): void {
      channelTouched.value = true;
      channel.value = key;
    }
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
     * when a login answer comes back `totp_required` (the legacy key that now
     * means "a second factor is required"), the card switches to the server's
     * announced set — the family's factor shape (`HkLoginFlow`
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
    type Phase = "form" | "completing" | "failed" | "claim";
    /** `completing`, `failed` and `claim` are the hand-off screens (no form at all). */
    const phase = ref<Phase>("form");
    /** The failure the callback parked, as its WIRE CODE (empty when the
     *  failure came from the hand-off exchange itself). Kept as a code, not as
     *  a rendered sentence: the sentence is derived below, so a language
     *  switch mid-screen re-renders it instead of leaving the old one stuck. */
    const failureCode = ref("");

    /**
     * Unlock mode: the session exists (a provider proved the identity) but owes
     * the mailbox password. The SAME verify card collects it; nothing is
     * logged in again.
     */
    const unlockAddress = ref<string | null>(null);
    /** The server-carried landing path of a provider sign-in. */
    const providerReturnTo = ref("");
    /**
     * First sign-in (2026-12-02, option 1): an UNLINKED identity whose verified
     * email named a mailbox the administrator pre-created. The server parked a
     * claim; this form asks for the display name and turns it into the link +
     * the session. Nothing is created here — the mailbox already exists.
     */
    const claimCode = ref("");
    /** The matched mailbox split for the form: the LOCAL part is editable
     *  (2026-12-03 ruling), the domain is the server's and shows read-only. */
    const claimLocal = ref("");
    const claimDomain = ref("");
    const claimAddress = ref("");
    const claimName = ref("");
    const claimPending = ref(false);
    const claimError = ref("");

    onMounted(async () => {
      // The callback lands here with a one-time handoff code, a closed failure
      // reason, or the unlock marker (the shell sends a locked session back).
      const handoff = route.query.handoff;
      const error = route.query.oauth_error;
      const unlock = route.query.unlock;
      const claimParam = route.query.claim;
      const code = typeof handoff === "string" ? handoff : "";
      const reason = typeof error === "string" ? error : "";
      const claimToken = typeof claimParam === "string" ? claimParam : "";
      // Read EVERYTHING out of the query first; only then strip it. The
      // replace is fire-and-forget (the URL is cosmetic from here), so reads
      // that happen after it would see the stripped query — the exact bug the
      // registration form shipped with (2026-12-02 review R1, F2: the claim
      // card always rendered an empty mailbox).
      const address = String(route.query.address ?? "");
      const name = String(route.query.name ?? "");
      const at = address.indexOf("@");
      const claimLocalPart = at > 0 ? address.slice(0, at) : "";
      const claimDomainPart = at > 0 ? address.slice(at) : "";
      if (code || reason || claimToken || unlock !== undefined) {
        // Strip the query after reading it: a handoff code must not survive a
        // refresh, and a failure must not loop.
        void router.replace({ path: "/login", query: returnTo.value ? { returnTo: returnTo.value } : {} });
      }
      if (code) {
        phase.value = "completing";
        await claim(code);
        return;
      }
      if (claimToken) {
        // The registration form: the address is the one the server matched, so
        // the visitor confirms rather than types it.
        claimCode.value = claimToken;
        claimLocal.value = claimLocalPart;
        claimDomain.value = claimDomainPart;
        claimAddress.value = address;
        claimName.value = name;
        phase.value = "claim";
        return;
      }
      if (reason) {
        phase.value = "failed";
        // The failure is a wire CODE (`OAuthError::as_str`), rendered from
        // hikari's shared table rather than an app-side dictionary: that table
        // names every code the server can write (including the six this view
        // used to fold into one sentence) and keeps an unknown code on screen
        // instead of swallowing it.
        failureCode.value = reason;
        return;
      }
      if (unlock !== undefined) {
        unlockAddress.value = localStorage.getItem("ayane.address") || "";
        account.value = unlockAddress.value;
        verifyOpen.value = true;
      }
      // The channel strip's data: the module-level flight was kicked at
      // import time, so this joins it — the request races the first paint
      // instead of starting after the mount.
      await ensureLoginPolicy();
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
      const plan = hkLoginPlanFromDiscovery(loginPolicy.value, {
        credentialsKey: "credentials",
      });
      // 2026-12-02 user ruling: the login page offers TWO credentials — the
      // mailbox and Celestia ID. The passkey sign-in is a capability of
      // enrolled accounts (the account page enrolls; the RPC stays), not a
      // third peer lane on this page. (2026-12-04 user framing: passkey is
      // the account's SECOND factor — set up after a password/provider
      // sign-in exists, popping up mid-login when set — never an opening
      // lane here.)
      const rows = plan.channels.filter(
        (entry): entry is HkLoginSsoChannel => entry.mode === "sso",
      );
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

      // One tab per provider: the peer keeps its named tab (branded with the
      // family IdP's mark), the rest get the row copy on the card button and
      // the app's tab word (or the neutral one) on the segment. No href — the
      // target needs a server ticket, so the click starts the sign-in and
      // navigates.
      // A mailbox without a password cannot use the credentials card: under
      // the federated sign-in it would submit to a server that refuses
      // password logins (`Session.PasswordLoginDisabled`) — a permanent dead
      // end drawn as a form (2026-12-02 review, S2). The discovery's
      // `password` flag is the server's own word on this.
      const mailboxAllowed = loginPolicy.value.password === true;
      const list: HkLoginChannel[] = mailboxAllowed ? [mailbox] : [];
      if (peer !== undefined) {
        list.push({
          key: peer.key,
          mode: "sso",
          label: t("login.provider.celestia"),
          title: t("login.title"),
          subtitle: t("login.subtitle"),
          // The family IdP signs in under its own brand: the Celestia mark
          // rides the channel row's framed square.
          icon: h("img", { src: celestiaLogoUrl, alt: "" }),
          buttonLabel: providerLabel(peer.key),
        });
      }
      for (const row of others) {
        list.push({
          key: row.key,
          mode: "sso",
          label: providerTabLabel(row.key),
          title: t("login.title"),
          subtitle: t("login.subtitle"),
          icon: undefined,
          buttonLabel: providerLabel(row.key),
          // While a provider sign-in is starting, every provider tab rests.
          disabled: starting.value !== null,
        });
      }
      return list;
    });

    // The active segment follows the policy once it arrives (the plan names
    // the default channel; it is the password card in every mode ayane serves).
    watch(loginPolicy, (discovered) => {
      if (channelTouched.value) return;
      const plan = hkLoginPlanFromDiscovery(discovered, {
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
        failureCode.value = "";
        toastError(e);
      } finally {
        pendingGens.delete("claim");
      }
    }

    /** The local part as the callback matched it (the "no edit" baseline). */
    function claimLocalPart0(): string {
      return claimAddress.value.slice(0, claimAddress.value.indexOf("@"));
    }

    /**
     * The registration form's submit: link the identity that just signed in to
     * the pre-created mailbox and mint the session in the same call. A failure
     * keeps the form up (the claim code may be spent or expired, which the
     * copy says outright).
     */
    async function submitClaim(): Promise<void> {
      if (claimPending.value) return;
      claimPending.value = true;
      claimError.value = "";
      try {
        const result = await rpc.call<{
          token: string;
          address: string;
          display_name: string;
          needs_mailbox_password: boolean;
          return_to: string | null;
        }>("session.claimMailbox", {
          code: claimCode.value,
          // An edited local part is the registration form's point: the server
          // claims that mailbox, or provisions it when it does not exist.
          local_part: claimLocal.value.trim() === claimLocalPart0() ? undefined : claimLocal.value.trim(),
          display_name: claimName.value.trim() || undefined,
        });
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
        claimError.value = t("err.claimInvalid");
        toastError(e);
      } finally {
        claimPending.value = false;
      }
    }

    /** A provider tab was picked: ask for a ticket and leave. The tab's
     *  channel key IS the provider id, so every provider tab lands here. */
    function onSsoClick(provider: string): void {
      channelTouched.value = true;
      void startProvider(provider);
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
     * Stage two: the password, then the account's second factor on the same
     * card — the six digits when a TOTP secret is enrolled, the passkey
     * ceremony when the account holds a credential. The password stage's
     * proof is replayed with the code (`session.login` takes both in one
     * call); a `totp_required` answer swaps the card onto the server's
     * announced set and keeps the stage open, never minting a session early.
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
      if (kind !== "password" && kind !== "totp" && kind !== "passkey") return;
      const generation = `verify:${attemptGeneration}`;
      const stale = () => generation !== `verify:${attemptGeneration}`;
      // MUT:passkey-factor-ceremony — a `passkey` proof is the browser
      // ceremony against the announced account, never a typed string: the
      // address-scoped assertion mints the session itself (the password
      // stage already proved, the ceremony the second factor). The unlock
      // path (a locked provider session) takes the TOTP code only.
      if (kind === "passkey") {
        if (!passkeySupported()) return;
        // MUT:passkey-unlock-route — a LOCKED provider session on a
        // passkey-holding account has no typed proof (the server refuses any
        // code: MUT:unlock-passkey-only-refuses), so the ceremony is its real
        // way forward: it proves the credential and mints an UNLOCKED session
        // of its own. Refusing here (the first cut) stranded the visitor on a
        // dead card.
        const target = unlockAddress.value || account.value;
        pendingGens.add(generation);
        try {
          const result = await startPasskeyLogin(target);
          if (stale()) return;
          setSessionToken(result.token);
          remember(result.address, result.display_name ?? result.address);
          verifyOpen.value = false;
          await router.push(landingPath()).catch(() => {});
        } catch (e) {
          if (stale()) return;
          // The browser's own cancel is silence, not a refusal.
          if (!(e instanceof PasskeyCancelled)) toastError(e);
        } finally {
          pendingGens.delete(generation);
        }
        return;
      }
      pendingGens.add(generation);
      let landed: { token: string; address: string; display_name: string } | "unlocked" | null = null;
      let landAt: string | null = null;
      try {
        if (kind === "password") stagePassword = proof;
        const totpCode = kind === "totp" ? proof : undefined;
        if (unlockAddress.value !== null) {
          const result = await rpc.call<{ totp_required?: boolean; factors?: string[] }>("session.unlockMailbox", {
            password: stagePassword,
            totp_code: totpCode,
          });
          if (stale()) return;
          if (result.totp_required) {
            // The typed-code proof below runs only when a TOTP secret exists;
            // a passkey rides the ceremony, which mints an unlocked session of
            // its own. When the announced set is empty after the capability
            // filter, the card closes for good (see the MUT:unlock-terminal-exit
            // arm) — no box that no code can ever satisfy.
            const announced = (result.factors ?? ["totp"]).filter(
              (f): f is "totp" | "passkey" =>
                f === "totp" || (f === "passkey" && passkeySupported()),
            );
            if (announced.length === 0) {
              // MUT:unlock-terminal-exit — nothing is provable in this browser
              // (a passkey-only account without WebAuthn): close the card for
              // good. Calling `onVerifyBack()` here would RE-OPEN it (its
              // unlock guard re-sets verifyOpen while the factors reset to
              // ["password"]), and the password can never succeed for this
              // account — a toast→password→toast livelock (round-5 finding).
              // Clear the unlock context too: with it set, the account card's
              // resubmit would route straight back into this doomed card
              // (round-6 finding: a 3-click livelock). Without it the
              // resubmit runs the standard login ladder, which refuses again
              // with the same explanation — user-driven, never automatic.
              unlockAddress.value = null;
              attemptGeneration += 1;
              resetTotpStage();
              verifyOpen.value = false;
              toastWarning(t("login.unlock.passkeyOnly"));
              // MUT:unlock-terminal-strip — strip the `unlock` query too: the
              // flag re-arms unlock mode from localStorage on every reload or
              // Back (onMounted reads it whenever the query is present), which
              // would replay this card against a lock the server no longer
              // holds — the correct password refused as wrong, forever.
              router
                .replace({ query: { ...route.query, unlock: undefined } })
                .catch(() => {});
              return;
            }
            verifyFactors.value = announced;
            return;
          }
          resetTotpStage();
          landed = "unlocked";
          landAt = landingPath(providerReturnTo.value);
        } else {
          const result = await rpc.call<{
            totp_required?: boolean;
            factors?: string[];
            token: string;
            address: string;
            display_name: string;
          }>("session.login", {
            address: account.value,
            password: stagePassword,
            totp_code: totpCode,
          });
          if (stale()) return;
          if (result.totp_required) {
            // MUT:announced-factors — the card announces what the SERVER
            // announced: `passkey` rides beside `totp` when the account holds
            // a credential, and only where the platform can run the ceremony.
            const announced = (result.factors ?? ["totp"]).filter(
              (f): f is "totp" | "passkey" => f === "totp" || (f === "passkey" && passkeySupported()),
            );
            if (announced.length === 0) {
              // The server announced factors but this browser can prove none
              // (a passkey-only account on a platform without WebAuthn): the
              // old `["totp"]` fallback drew a box whose every code the server
              // refuses — an endless loop. Say so instead.
              // MUT:no-doomed-box — hardcoding the fallback back reddens this.
              toastWarning(t("login.unlock.passkeyOnly"));
              onVerifyBack();
              return;
            }
            verifyFactors.value = announced;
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

    /** hikari's own translator: the error-code table's sentences live in
     *  hikari's bundles (all eleven locales), so the codes read in the same
     *  voice as the hand-off screen around them. */
    const { t: hkTranslate } = useI18n();

    /** The failed screen's line: the table's sentence for the parked code, or
     *  the exchange's own copy when no code was parked. Derived, not stored, so
     *  switching language on a failed screen re-renders the sentence. */
    const failureText = computed(() => {
      void locale();
      // The sentence is hikari's (family-neutral); the remedy for the two
      // reasons where it matters — an unlinked identity, an unconfigured
      // provider — is ayane's own, appended by the shared helper so the failed
      // screen and the account page can never disagree.
      return failureCode.value
        ? signInFailureLine(failureCode.value, hkTranslate)
        : t("err.handoffInvalid");
    });

    /** The failed screen's one action: back to the sign-in card. */
    function onHandoffBack(): void {
      phase.value = "form";
      void router.replace({ path: "/login" });
    }

    // The family's page shell (hikari's HkAuthScreen): header strip, a
    // stage that centres whatever the phase renders, footer. The phase
    // used to sit in a hand-rolled full-viewport flex box — the exact
    // geometry hikari lifted out of the apps, so the centring contract
    // lives there instead of here.
    return () => (
      <HkAuthScreen>
        {phase.value === "completing" ? (
          <HkAuthHandoff status="completing" logoSrc={logoUrl} />
        ) : phase.value === "failed" ? (
          <HkAuthHandoff
            status="failed"
            description={failureText.value}
            logoSrc={logoUrl}
            onBack={onHandoffBack}
          />
        ) : phase.value === "claim" ? (
          <HkAuthCard title={t("claim.title")} subtitle={t("claim.desc")}>
            <div class="s-auth-form">
              <form
                class="s-auth-credentials"
                onSubmit={(event: Event) => {
                  event.preventDefault();
                  void submitClaim();
                }}
              >
                <HkInput
                  modelValue={claimLocal.value}
                  onUpdate:modelValue={(value: string) => (claimLocal.value = value)}
                  label={t("claim.addressLabel")}
                  type="text"
                  name="mailbox-local"
                  {...{ maxlength: 64 }}
                  autocomplete="username"
                  spellcheck={false}
                  required
                >
                  {{
                    // The suffix slot (see HkInput's forwarding contract): the
                    // domain is the server's, never the visitor's.
                    suffix: () => <span class="claim-domain">{claimDomain.value}</span>,
                  }}
                </HkInput>
                <HkInput
                  modelValue={claimName.value}
                  onUpdate:modelValue={(value: string) => (claimName.value = value)}
                  label={t("claim.nameLabel")}
                  type="text"
                  name="mailbox-display"
                  {...{ maxlength: 120 }}
                  autocomplete="name"
                />
                {claimError.value ? <HkAlert variant="error" message={claimError.value} /> : null}
                <HkButton {...{ type: "submit" }} variant="primary" loading={claimPending.value} disabled={claimPending.value}>
                  {claimPending.value ? t("claim.pending") : t("claim.submit")}
                </HkButton>
              </form>
            </div>
          </HkAuthCard>
        ) : (
          <HkLoginFlow
            modelValue={channel.value}
            onUpdate:modelValue={onChannelPick}
            channels={channels.value}
            step={verifyOpen.value ? "verify" : "account"}
            loading={pending.value}
            initialUsername={account.value}
            verifyFactors={verifyFactors.value}
            verifyAccountName={account.value}
            verifyLoading={pending.value}
            verifyShowFactorPicker={verifyFactors.value.length > 1}
            verifyTitle={unlockAddress.value !== null ? t("login.unlock.title") : undefined}
            verifySubtitle={unlockAddress.value !== null ? t("login.unlock.subtitle", { name: account.value }) : undefined}
            logoSrc={logoUrl}
            onAccount-submit={onAccountSubmit}
            onSso-click={onSsoClick}
            onVerify={(kind: HkMfaFactor, proof: string) => void onVerify(kind, proof)}
            onVerify-back={onVerifyBack}
          />
        )}
      </HkAuthScreen>
    );
  },
});
