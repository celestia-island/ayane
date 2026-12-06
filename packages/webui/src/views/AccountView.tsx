import { computed, defineComponent, onMounted, ref } from "vue";
import { useRoute, useRouter } from "vue-router";
import { KeyRound, Link2, Link2Off, ShieldCheck, Trash2, Upload, Usb } from "lucide-vue-next";

import {
  HkAlert,
  HkAvatar,
  HkButton,
  HkAdaptiveDialog,
  HkCardList,
  HkConfirmDialog,
  HkEmptyState,
  HkInput,
  HkListRow,
  HkPageHeader,
  HkQrCode,
  HkRowActions,
  HkScrollContainer,
  HkSectionHeader,
  HkSkeletonList,
  HkTag,
  useI18n,
  type HkMenuItem,
  type HkLoginDiscovery,
} from "@celestia-island/hikari";

import {
  classifyPasskeyFailure,
  deletePasskey,
  isEdgeLike,
  listPasskeys,
  PasskeyCancelled,
  passkeySupported as passkeySupportedCheck,
  registerPasskey,
  renamePasskey,
} from "../utils/passkey";
import { avatarUrl, compressToAvatar, removeAvatar, setAvatar } from "../lib/avatar";
import { locale, t } from "../lib/i18n";
import { signInFailureLine } from "../lib/signInRecovery";
import { rpc, RpcError } from "../lib/rpc";
import { toastError, toastSuccess, toastWarning } from "../lib/toast";
import { usePageCreateAction } from "../lib/pageChrome";
import { unlockRedirect } from "../lib/loginRedirect";

import "./AccountView.scss";

/**
 * The account page — identity, security and linked sign-ins in one
 * non-blocking surface (the header's account row lands here). The shape
 * is the family's account-settings page read through the card list: one
 * Identity section, one Security section, the passkey roster and one
 * Linked section — each a `HkCardList` whose rows carry their `⋯`
 * actions, and every editor unfolds under the row it edits. The header's
 * avatar modal is gone; this page is the account's only surface.
 *
 * The passkey card is account-security furniture, ALWAYS offered — the
 * chest posture: hiding it behind a capability or deployment-config
 * probe made users believe passkey was missing entirely. The roster
 * list is the dynamic answer (rows when keys exist, an explicit empty
 * state when none); the browser's secure-context capability surfaces as
 * a hint inside the enrolment window; and a deployment without a
 * relying party answers its own ceremony with `Passkey.NotConfigured`
 * (matched on the structured path, read as an empty roster). A skeleton
 * means "loading", never "empty", and the in-card loading lanes sit
 * inside the card's row inset so the card's rounded corners never cut
 * through them.
 */

interface LinkedIdentity {
  provider: string;
  subject: string;
  created_at: string | null;
  last_login_at: string | null;
}

/** The whoami facts the page renders (the server's live answers). */
interface Whoami {
  address: string;
  display_name: string;
  admin: boolean;
  needs_mailbox_password: boolean;
  totp_enabled: boolean;
}

interface PasskeyEntry {
  id: string;
  name: string;
  created_at: number;
  transports: string[];
}

export default defineComponent({
  name: "AccountView",
  setup() {
    const route = useRoute();
    const router = useRouter();

    const identities = ref<LinkedIdentity[]>([]);
    /** Every provider this deployment offers (from the login policy). */
    const providers = ref<string[]>([]);
    const loading = ref(true);
    /** The provider whose link/unlink is in flight. */
    const busy = ref<string | null>(null);
    /** The row the unlink confirm is armed on (the dialog owns the rest). */
    const unlinkTarget = ref<LinkedIdentity | null>(null);
    /**
     * Whether the mailbox is still locked, as this load PROVED with
     * `session.whoami`: `null` until then. The mailbox password is the
     * account's second factor for changing its ways in — the server refuses
     * every action below on a locked session — so they stay disabled while
     * the lock is unknown or set.
     */
    const locked = ref<boolean | null>(null);
    const who = ref<Whoami | null>(null);
    /** A closed-vocabulary reason of a link attempt that landed back here. */
    const linkFailure = ref("");

    /** Link and unlink are offered only to a session proven unlocked and idle. */
    // MUT:passkey-can-change — the one hinge every lock gate on this page
    // reads; dropping either conjunct re-opens a locked session's actions
    // (the server refuses regardless — this keeps the posture honest).
    const canChange = computed(() => locked.value === false && busy.value === null);

    /* ── the avatar (browser-local; the note says so) ─────────────────── */

    const avatarBusy = ref(false);
    const avatarInput = ref<HTMLInputElement>();

    async function onAvatarFile(e: Event): Promise<void> {
      const input = e.target as HTMLInputElement;
      const file = input.files?.[0];
      input.value = "";
      if (!file) return;
      avatarBusy.value = true;
      try {
        setAvatar(await compressToAvatar(file));
        toastSuccess(t("account.avatarSaved"));
      } catch (err) {
        toastError(err);
      } finally {
        avatarBusy.value = false;
      }
    }

    /* ── the password ─────────────────────────────────────────────────── */

    const passwordOpen = ref(false);
    const currentPassword = ref("");
    const newPassword = ref("");
    const confirmPassword = ref("");
    const passwordBusy = ref(false);
    /** The field-level message the modal shows; cleared on each open. */
    const passwordError = ref("");

    function openPasswordModal(): void {
      currentPassword.value = "";
      newPassword.value = "";
      confirmPassword.value = "";
      passwordError.value = "";
      closeEditors();
      passwordOpen.value = true;
    }

    async function changePassword(): Promise<void> {
      passwordError.value = "";
      if (newPassword.value !== confirmPassword.value) {
        passwordError.value = t("account.passwordMismatch");
        return;
      }
      if (newPassword.value.length < 8) {
        passwordError.value = t("account.passwordShort");
        return;
      }
      passwordBusy.value = true;
      try {
        await rpc.call("account.password.change", {
          current: currentPassword.value,
          next: newPassword.value,
        });
        passwordOpen.value = false;
        toastSuccess(t("account.passwordSaved"));
      } catch (err) {
        toastError(err);
      } finally {
        passwordBusy.value = false;
      }
    }

    /* ── the TOTP factor ──────────────────────────────────────────────── */

    const totpOpen = ref(false);
    const totpSecret = ref("");
    const totpUri = ref("");
    const totpCode = ref("");
    const totpBusy = ref(false);
    const totpError = ref("");
    /** The armed disable flow: the dialog asks for the password again. */
    const totpDisableOpen = ref(false);
    const totpDisablePassword = ref("");

    function openTotpSetup(): void {
      totpSecret.value = "";
      totpUri.value = "";
      totpCode.value = "";
      totpError.value = "";
      closeEditors();
      totpOpen.value = true;
      void startTotpSetup();
    }

    async function startTotpSetup(): Promise<void> {
      totpError.value = "";
      totpBusy.value = true;
      try {
        const result = await rpc.call<{ secret: string; otpauth: string }>("account.totp.setup", {});
        totpSecret.value = result.secret;
        totpUri.value = result.otpauth;
      } catch (err) {
        totpError.value = String(err instanceof Error ? err.message : err);
      } finally {
        totpBusy.value = false;
      }
    }

    async function enableTotp(): Promise<void> {
      totpError.value = "";
      totpBusy.value = true;
      try {
        await rpc.call("account.totp.enable", { code: totpCode.value.trim() });
        totpOpen.value = false;
        toastSuccess(t("account.totpSaved"));
        await load();
      } catch (err) {
        toastError(err);
      } finally {
        totpBusy.value = false;
      }
    }

    function openTotpDisable(): void {
      totpDisablePassword.value = "";
      closeEditors();
      totpDisableOpen.value = true;
    }

    async function disableTotp(): Promise<void> {
      if (!totpDisablePassword.value) return;
      totpBusy.value = true;
      try {
        await rpc.call("account.totp.disable", { password: totpDisablePassword.value });
        totpDisableOpen.value = false;
        toastSuccess(t("account.totpRemoved"));
        await load();
      } catch (err) {
        toastError(err);
      } finally {
        totpBusy.value = false;
      }
    }

    /* ── passkeys: roster, enrolment, rename, drop ────────────────────── */

    const passkeys = ref<PasskeyEntry[]>([]);
    /** The roster RPC has answered; rows or the empty state follow it. */
    const passkeyLoaded = ref(false);
    /** The roster read was REFUSED or failed: the state is unknown, which
     *  is not the same statement as "no passkeys". A locked session is
     *  refused before the ceremony is consulted, so this is the ordinary
     *  shape for it — never render "none yet" over an unknown answer. */
    const passkeyUnknown = ref(false);
    /** The platform can run the ceremony: secure context + credentials API. */
    const passkeyPlatformOk = passkeySupportedCheck();
    const passkeyBusy = ref(false);
    const passkeyError = ref("");
    /** C4: Edge keeps two passkey stores — the enrolment editor warns. */
    const edgeLike = isEdgeLike();
    /** The enrolment editor: a device label, then the browser ceremony. */
    const passkeyEnrolling = ref(false);
    const passkeyAddName = ref("");
    /** The rename editor's key: which credential is being relabelled. */
    const passkeyRenaming = ref<string | null>(null);

    /** One inline editor at a time (constitution §4): every row action closes
     *  whatever was open before it opens its own, so two editors can never be
     *  unfolded at once — and an editor is always reachable again from its
     *  own ⋯ (the state that had no close path when two were open). */
    /** The enrolment editor's single entry point (the ⋯ menu, the header
     *  "+", the empty state's action): short-circuits while a ceremony is
     *  in flight, so a closed-mid-ceremony window cannot be reopened into
     *  a second concurrent ceremony (R24). */
    function openPasskeyEnroll(): void {
      if (passkeyBusy.value) return;
      closeEditors();
      passkeyError.value = "";
      passkeyEnrolling.value = true;
    }

    /** The header "+": this page's one create action — enrol a passkey.
     *  Always offered (the chest posture: hiding the tile behind a
     *  capability or config probe made users believe passkey was missing
     *  entirely); a browser that cannot run the ceremony gets the hint
     *  inside the enrolment window. The form lives in the enrolment
     *  window (the 2026-12-01 ruling), never in the page body. */
    usePageCreateAction({
      label: () => t("account.passkeyAdd"),
      onCreate: () => openPasskeyEnroll(),
      disabled: () => !canChange.value || passkeyBusy.value,
    });

    function closeEditors(): void {
      passwordOpen.value = false;
      totpOpen.value = false;
      totpDisableOpen.value = false;
      passkeyEnrolling.value = false;
      passkeyRenaming.value = null;
    }
    const passkeyNewName = ref("");
    /** The drop confirm is armed on this credential. */
    const passkeyRemoving = ref<PasskeyEntry | null>(null);

    async function loadPasskeys(): Promise<void> {
      try {
        passkeys.value = await listPasskeys();
        passkeyUnknown.value = false;
      } catch (err) {
        // Only a config-less deployment's refusal means "there is no
        // roster" — the list genuinely reads as empty there (the chest
        // posture: the ceremony reports its own missing config inside the
        // enrolment window). Every OTHER refusal renders the unknown state
        // and nothing else: the card IS the persistent statement of the
        // refusal, in every regime — a locked session is refused before
        // the ceremony is consulted (`account.passkey.list` dispatches
        // through `require_mailbox_unlocked` first) and its strip owns the
        // unlock affordance; an unknown lock (the whoami read itself
        // failed) has no strip, so toasting there would be the card's own
        // sentence a second time; and telling any of them "No passkeys
        // yet" would state something false about its credentials. The rows
        // go too: a page renders only what THIS cycle proved — stale rows
        // with no marker would pose old data as a fresh answer (R8).
        if (err instanceof RpcError && err.path === "Passkey.NotConfigured") {
          passkeys.value = [];
          passkeyUnknown.value = false;
          return;
        }
        passkeys.value = [];
        passkeyUnknown.value = true;
      } finally {
        // The roster stops loading either way: rows, the explicit empty
        // state, or the unknown state follow from the flags above.
        passkeyLoaded.value = true;
      }
    }

    async function enrollPasskey(): Promise<void> {
      passkeyError.value = "";
      const name = passkeyAddName.value.trim() || t("account.passkeyDefaultName");
      passkeyBusy.value = true;
      try {
        await registerPasskey(name);
        passkeyEnrolling.value = false;
        passkeyAddName.value = "";
        toastSuccess(t("account.passkeyEnrolled"));
        await loadPasskeys();
      } catch (err) {
        if (err instanceof PasskeyCancelled) return; // the browser's own cancel
        // C2 (chest parity): a re-enrolment of a credential the authenticator
        // already holds is a friendly "use it to sign in" outcome, not a
        // failure — both the browser's InvalidStateError and the server's
        // named refusal classify here.
        const kind = classifyPasskeyFailure(err);
        // The server's refusal is matched on the STRUCTURED path, never the
        // message prose (the master law for this card).
        if (
          kind === "already_registered" ||
          (err instanceof RpcError && err.path === "Passkey.AlreadyRegistered")
        ) {
          passkeyError.value = t("account.passkeyAlreadyRegistered");
        } else {
          passkeyError.value = String(err instanceof Error ? err.message : err);
        }
      } finally {
        passkeyBusy.value = false;
      }
    }

    async function applyRename(entry: PasskeyEntry | null): Promise<void> {
      // A locked session owes the mailbox password before any way-in moves
      // (the server refuses regardless; the guard keeps the posture honest).
      if (!entry || !canChange.value) return;
      const name = passkeyNewName.value.trim();
      if (!name || name === entry.name) {
        passkeyRenaming.value = null;
        return;
      }
      passkeyBusy.value = true;
      try {
        await renamePasskey(entry.id, name);
        entry.name = name;
        passkeyRenaming.value = null;
        toastSuccess(t("account.passkeyRenamed"));
      } catch (err) {
        toastError(err);
      } finally {
        passkeyBusy.value = false;
      }
    }

    async function dropPasskey(): Promise<void> {
      const entry = passkeyRemoving.value;
      // Same lock posture as applyRename: the server refuses a locked
      // session's passkey mutations; the guard keeps the affordance honest.
      if (!entry || !canChange.value) return;
      passkeyBusy.value = true;
      try {
        await deletePasskey(entry.id);
        passkeys.value = passkeys.value.filter((row) => row.id !== entry.id);
        passkeyRemoving.value = null;
        toastSuccess(t("account.passkeyRemoved"));
      } catch (err) {
        toastError(err);
      } finally {
        passkeyBusy.value = false;
      }
    }

    /** The credential being relabelled, resolved once for the editor. */
    const renamingEntry = computed(
      () => passkeys.value.find((entry) => entry.id === passkeyRenaming.value) ?? null,
    );

    function startRename(entry: PasskeyEntry): void {
      closeEditors();
      passkeyRenaming.value = entry.id;
      passkeyNewName.value = entry.name;
    }

    function formatDateShort(seconds: number): string {
      return new Date(seconds * 1000).toLocaleDateString();
    }

    /* ── linked sign-ins (unchanged semantics) ────────────────────────── */

    /** The server localises nothing: a provider is named by its id, here. */
    function providerLabel(id: string): string {
      const key = `login.provider.${id}`;
      const label = t(key);
      return label === key ? id : label;
    }

    const unlinkedProviders = computed(() =>
      providers.value.filter(
        (provider) => !identities.value.some((identity) => identity.provider === provider),
      ),
    );

    function formatDate(iso: string | null): string {
      if (!iso) return "—";
      const date = new Date(iso);
      return Number.isNaN(date.getTime()) ? "—" : date.toLocaleDateString();
    }

    async function load(): Promise<void> {
      loading.value = true;
      // Unknown until this load's own answer: a refresh never keeps an older
      // "unlocked" on file.
      locked.value = null;
      try {
        const [linked, policy, whoami] = await Promise.all([
          rpc.call<{ identities: LinkedIdentity[] }>("session.identities"),
          rpc.call<HkLoginDiscovery>("session.loginPolicy"),
          rpc.call<Whoami>("session.whoami"),
        ]);
        identities.value = linked.identities;
        providers.value = (policy.methods ?? [])
          .filter((method) => method.kind === "oauth")
          .map((method) => method.id);
        who.value = whoami;
        locked.value = whoami.needs_mailbox_password;
      } catch (e) {
        toastError(e);
      } finally {
        loading.value = false;
      }
      // The passkey roster is the account's own dynamic list; it answers
      // independently of the policy fetch above.
      void loadPasskeys();
    }

    /** Leave for the provider: the server issues a one-time ticket and the
     *  browser carries this session's mailbox through the round trip. */
    async function link(provider: string): Promise<void> {
      if (!canChange.value) return;
      busy.value = provider;
      try {
        const result = await rpc.call<{ href: string }>("session.linkIdentity", { provider });
        const href = result.href;
        if (href.startsWith("/") && !href.startsWith("//")) {
          window.location.assign(href);
          return;
        }
        toastError(new Error("Session.OAuthFailed: the sign-in target is not a same-origin path"));
      } catch (e) {
        toastError(e);
      } finally {
        busy.value = null;
      }
    }

    async function confirmUnlink(): Promise<void> {
      const row = unlinkTarget.value;
      if (!row || !canChange.value) return;
      busy.value = row.provider;
      try {
        await rpc.call("session.unlinkIdentity", { provider: row.provider });
        toastSuccess(t("account.linked.unlinked", { provider: providerLabel(row.provider) }));
        unlinkTarget.value = null;
        await load();
      } catch (e) {
        toastError(e);
      } finally {
        busy.value = null;
      }
    }

    /** hikari's own translator: a provider failure is a wire CODE, and the
     *  table's sentences live in hikari's bundles (all eleven locales) — the
     *  same voice as the hand-off screen that parks the visitor here. */
    const { t: hkTranslate } = useI18n();

    /** The notice's sentence, derived from the parked code so a language
     *  switch re-renders it (hikari's table reads hikari's active locale). */
    const linkFailureText = computed(() => {
      void locale();
      return linkFailure.value ? signInFailureLine(linkFailure.value, hkTranslate) : "";
    });

    onMounted(async () => {
      // The provider's redirect lands back here with the outcome in the query:
      // a linked provider, or a closed failure reason. Read, toast, strip.
      //
      // The reason is a wire CODE, not prose: it goes through hikari's shared
      // table, which knows every code this server writes and falls back to the
      // generic sentence with the raw code kept for an unknown one. The app
      // used to carry its own narrower switch here (it read six of the
      // fourteen reasons and folded the rest into one sentence).
      const linked = typeof route.query.linked === "string" ? route.query.linked : "";
      const failed = typeof route.query.oauth_error === "string" ? route.query.oauth_error : "";
      if (linked || failed) {
        void router.replace("/account");
        if (linked) toastSuccess(t("account.linked.linked", { provider: providerLabel(linked) }));
        // A failure also stays on the page as a notice: the toast is gone in
        // a few seconds, and the list below shows nothing changed.
        if (failed) {
          linkFailure.value = failed;
          toastWarning(signInFailureLine(failed, hkTranslate));
        }
      }
      await load();
    });

    return () => (
      <HkScrollContainer class="ay-page" keyboardScroll={false}>
        <HkPageHeader
          class="ay-card-col"
          title={t("account.pageTitle")}
          subtitle={t("account.subtitle")}
        />
        {linkFailure.value ? (
          <HkAlert
            class="ay-card-col ay-account-band"
            variant="warning"
            message={linkFailureText.value}
            closable
            onClose={() => {
              linkFailure.value = "";
            }}
          />
        ) : null}
        {/* A provider-minted session owes the mailbox password: the second
            factor for the account's ways in. The shell sends such a session
            to the verify card; the actions are disabled here regardless. The
            button carries this page's address along, so the unlock lands
            back here instead of on the inbox. */}
        {locked.value === true ? (
          <div class="ay-card-col ay-account-band ay-account-locked">
            <HkAlert variant="warning" message={t("account.linked.locked")} />
            <HkButton size="sm" variant="secondary" onClick={() => router.push(unlockRedirect(route.fullPath))}>
              {t("login.unlock.title")}
            </HkButton>
          </div>
        ) : null}

        {/* ── Identity ──────────────────────────────────────────────────── */}
        <section class="ay-section">
          <HkSectionHeader level="h2" title={t("account.identity")} />
          <HkCardList>
            {{
              default: () =>
                !loading.value ? (
                  <HkListRow>
                    {{
                      default: () => (
                        <>
                          {/* The row's own leading block: the avatar is not an icon
                              chip, so the default slot draws the whole identity line
                              (avatar, name, administrator tag, address, avatar note)
                              instead of the `icon` slot. The note rides HERE rather
                              than the row's `subtitle` prop: HkListRow renders
                              subtitle ABOVE the default slot, which would float the
                              note over the name. */}
                          <div class="ay-identity">
                            <HkAvatar
                              src={avatarUrl.value || undefined}
                              name={who.value?.display_name || "?"}
                              size="lg"
                            />
                            <div class="ay-identity-meta">
                              <div class="ay-identity-line">
                                <span class="ay-identity-name">
                                  {who.value?.display_name || "—"}
                                </span>
                                {who.value?.admin ? (
                                  <HkTag variant="primary">{t("account.admin")}</HkTag>
                                ) : null}
                              </div>
                              <div class="muted ay-identity-address">{who.value?.address || "—"}</div>
                              <div class="muted ay-identity-note">{t("account.avatarNote")}</div>
                            </div>
                          </div>
                          <input
                            ref={avatarInput}
                            type="file"
                            accept="image/*"
                            style={{ display: "none" }}
                            onChange={onAvatarFile}
                          />
                        </>
                      ),
                      trailing: () => (
                        <HkRowActions
                          disabled={avatarBusy.value}
                          items={[
                            { key: "upload", label: t("account.uploadAvatar"), icon: Upload },
                            ...(avatarUrl.value
                              ? [
                                  {
                                    key: "remove",
                                    label: t("account.removeAvatar"),
                                    icon: Trash2,
                                    danger: true,
                                  },
                                ]
                              : []),
                          ]}
                          onSelect={(item: HkMenuItem) =>
                            item.key === "upload" ? avatarInput.value?.click() : removeAvatar()
                          }
                        />
                      ),
                    }}
                  </HkListRow>
                ) : null,
              empty: () => (
                <div class="ay-card-loading">
                  <HkSkeletonList count={1} />
                </div>
              ),
            }}
          </HkCardList>
        </section>

        {/* ── Security ──────────────────────────────────────────────────── */}
        <section class="ay-section">
          <HkSectionHeader level="h2" title={t("account.security")} />
          <HkCardList>
            {{
              default: () =>
                !loading.value ? (
                  <>
                    <HkListRow
                      icon={KeyRound}
                      iconTone="muted"
                      title={t("account.password")}
                      subtitle={t("account.passwordHint")}
                    >
                      {{
                        trailing: () => (
                          <HkRowActions
                            items={[{ key: "change", label: t("account.change") }]}
                            disabled={!canChange.value}
                            onSelect={() => openPasswordModal()}
                          />
                        ),
                      }}
                    </HkListRow>

                    <HkListRow
                      icon={ShieldCheck}
                      iconTone="muted"
                      title={t("account.totp")}
                      subtitle={
                        who.value?.totp_enabled ? t("account.totpEnabledHint") : t("account.totpHint")
                      }
                    >
                      {{
                        trailing: () => (
                          <HkRowActions
                            items={[
                              {
                                key: "totp",
                                label: who.value?.totp_enabled
                                  ? t("account.totpDisable")
                                  : t("account.totpSetup"),
                                icon: who.value?.totp_enabled ? Trash2 : undefined,
                                danger: who.value?.totp_enabled === true,
                              },
                            ]}
                            disabled={!canChange.value}
                            onSelect={() =>
                              who.value?.totp_enabled ? openTotpDisable() : openTotpSetup()
                            }
                          />
                        ),
                      }}
                    </HkListRow>

                    {/* Always offered, like the TOTP row above it: the chest
                        posture — hiding the tile behind a capability or config
                        probe made users believe passkey was missing entirely.
                        The roster below carries the actual dynamic list. */}
                    <HkListRow
                      icon={Usb}
                      iconTone="muted"
                      title={t("account.passkeyTitle")}
                      subtitle={
                        passkeys.value.length
                          ? t("account.passkeyCount", { n: passkeys.value.length })
                          : t("account.passkeyHint")
                      }
                    >
                      {{
                        trailing: () => (
                          <HkRowActions
                            items={[{ key: "manage", label: t("account.passkeyManage") }]}
                            disabled={!canChange.value}
                            onSelect={() => openPasskeyEnroll()}
                          />
                        ),
                      }}
                    </HkListRow>
                  </>
                ) : null,
              empty: () => (
                <div class="ay-card-loading">
                  <HkSkeletonList count={3} />
                </div>
              ),
            }}
          </HkCardList>
        </section>

        {/* ── Passkeys: the roster ──────────────────────────────────────── */}
        <section class="ay-section">
          {/* No description here: the security card's passkey row already
              carries account.passkeyHint, and the two sat one above the
              other saying the same sentence. */}
          <HkSectionHeader level="h2" title={t("account.passkeyRoster")} />
          <HkCardList>
            {{
              default: () =>
                !passkeyLoaded.value ? (
                  /* The roster's loading lane: the skeleton sits inside the
                      card's row inset — the card's rounded corners must never cut
                      through it. */
                  <div class="ay-card-loading">
                    <HkSkeletonList count={2} />
                  </div>
                ) : (
                  passkeys.value.map((entry) => (
                    <HkListRow
                      key={entry.id}
                      icon={Usb}
                      iconTone="muted"
                      title={entry.name}
                      subtitle={t("account.passkeySince", { date: formatDateShort(entry.created_at) })}
                    >
                      {{
                        trailing: () => (
                          <HkRowActions
                            items={[
                              { key: "rename", label: t("account.passkeyRename") },
                              {
                                key: "remove",
                                label: t("account.passkeyRemove"),
                                icon: Trash2,
                                danger: true,
                              },
                            ]}
                            disabled={!canChange.value || passkeyBusy.value}
                            onSelect={(item: HkMenuItem) =>
                              item.key === "rename"
                                ? startRename(entry)
                                : (passkeyRemoving.value = entry)
                            }
                          />
                        ),
                      }}
                    </HkListRow>
                  ))
                ),
              empty: () => (
                <>
                  {/* Settled-empty is an explicit state, never a skeleton: a
                      skeleton means loading, and this lane is the answer. An
                      UNKNOWN answer (a refused read — the locked session's
                      ordinary shape) is not "none yet": saying so would be a
                      false statement about the account's own credentials. */}
                  {/* The unknown state names no button of its own: the locked
                      strip at the top of this page already carries the unlock
                      action, and this page may hold exactly ONE such call site
                      (loginRedirect.contract.test.ts pins the count). */}
                  {passkeyUnknown.value ? (
                    <HkEmptyState
                      title={t("account.passkeyUnknownTitle")}
                      description={t("account.passkeyUnknownHint")}
                    />
                  ) : (
                    <HkEmptyState
                      title={t("account.passkeyEmptyTitle")}
                      description={t("account.passkeyEmptyHint")}
                    >
                      {{
                        action: () => (
                          <HkButton
                            size="sm"
                            disabled={!canChange.value || passkeyBusy.value}
                            onClick={() => openPasskeyEnroll()}
                          >
                            {t("account.passkeyAdd")}
                          </HkButton>
                        ),
                      }}
                    </HkEmptyState>
                  )}
                </>
              ),
            }}
          </HkCardList>
        </section>

        {/* The rename window: the row's ⋯ opens it, one credential at a
            time. */}
        <HkAdaptiveDialog
          modelValue={passkeyRenaming.value !== null}
          title={t("account.passkeyRename")}
          width="28rem"
          closable={!passkeyBusy.value}
          onUpdate:modelValue={(v: boolean) => {
            if (!v) passkeyRenaming.value = null;
          }}
        >
          {{
            default: () => (
              <div class="ay-dialog-form">
                <HkInput
                  modelValue={passkeyNewName.value}
                  onUpdate:modelValue={(value: string) => (passkeyNewName.value = value)}
                  label={t("account.passkeyName")}
                />
              </div>
            ),
            footer: () => (
              <>
              <HkButton
                variant="ghost"
                disabled={passkeyBusy.value}
                onClick={() => (passkeyRenaming.value = null)}
              >
                {t("admin.cancel")}
              </HkButton>
              <HkButton
                disabled={!canChange.value}
                onClick={() => applyRename(renamingEntry.value)}
              >
                {t("admin.save")}
              </HkButton>
              </>
            ),
          }}
        </HkAdaptiveDialog>

        {/* The enrolment window: the label, then the browser ceremony — the
            header's "+" (the page's one create action) opens it. */}
        <HkAdaptiveDialog
          modelValue={passkeyEnrolling.value}
          title={t("account.passkeyAdd")}
          width="28rem"
          closable={!passkeyBusy.value}
          onUpdate:modelValue={(value: boolean) => (passkeyEnrolling.value = value)}
        >
          {{
            default: () => (
              <div class="ay-dialog-form">
                <HkInput
                  modelValue={passkeyAddName.value}
                  onUpdate:modelValue={(value: string) => (passkeyAddName.value = value)}
                  label={t("account.passkeyName")}
                  hint={t("account.passkeyNameHint")}
                />
                {/* The chest posture: the surface stays offered; a browser that
                    cannot run the ceremony gets its hint inside the form. */}
                {!passkeyPlatformOk ? (
                  <HkAlert
                    variant="warning"
                    size="sm"
                    message={t("account.passkeyUnsupported")}
                  />
                ) : null}

                {/* C4 (chest posture): Edge keeps two passkey stores; the
                    advisory lives INSIDE the enrolment form, not card-wide. */}
                {edgeLike ? (
                  <HkAlert
                    variant="warning"
                    size="sm"
                    message={t("account.passkeyEdgeAdvisory")}
                  />
                ) : null}

                {passkeyError.value ? (
                  <HkAlert variant="error" size="sm" message={passkeyError.value} />
                ) : null}
              </div>
            ),
            footer: () => (
              <>
                <HkButton
                  variant="ghost"
                  disabled={passkeyBusy.value}
                  onClick={() => (passkeyEnrolling.value = false)}
                >
                  {t("admin.cancel")}
                </HkButton>
                <HkButton
                  variant="primary"
                  loading={passkeyBusy.value}
                  disabled={!canChange.value || !passkeyPlatformOk}
                  onClick={enrollPasskey}
                >
                  {t("account.passkeyAdd")}
                </HkButton>
              </>
            ),
          }}
        </HkAdaptiveDialog>

        {/* ── Linked sign-ins ───────────────────────────────────────────── */}
        <section class="ay-section">
          <HkSectionHeader
            level="h2"
            title={t("account.linked.title")}
            description={t("account.linked.hint")}
          />
          <HkCardList>
            {{
              default: () =>
                !loading.value ? (
                  <>
                    {identities.value.map((identity) => (
                      <HkListRow
                        key={identity.provider}
                        icon={Link2}
                        iconTone="muted"
                        title={providerLabel(identity.provider)}
                        subtitle={t("account.linked.since", { date: formatDate(identity.created_at) })}
                      >
                        {{
                          trailing: () => (
                            <HkRowActions
                              items={[
                                {
                                  key: "unlink",
                                  label: t("account.linked.unlink"),
                                  icon: Link2Off,
                                  danger: true,
                                },
                              ]}
                              disabled={!canChange.value}
                              onSelect={() => (unlinkTarget.value = identity)}
                            />
                          ),
                        }}
                      </HkListRow>
                    ))}
                    {unlinkedProviders.value.map((provider) => (
                      <HkListRow
                        key={provider}
                        icon={Link2}
                        iconTone="muted"
                        title={providerLabel(provider)}
                      >
                        {{
                          trailing: () => (
                            <HkRowActions
                              items={[
                                {
                                  key: "link",
                                  label: t("account.linked.link", { provider: providerLabel(provider) }),
                                  icon: Link2,
                                },
                              ]}
                              disabled={!canChange.value}
                              onSelect={() => link(provider)}
                            />
                          ),
                        }}
                      </HkListRow>
                    ))}
                  </>
                ) : null,
              empty: () => (
                <div class="ay-card-loading">
                  {loading.value ? (
                    <HkSkeletonList count={3} />
                  ) : (
                    <HkEmptyState title={t("account.linked.none")} />
                  )}
                </div>
              ),
            }}
          </HkCardList>
        </section>

        {/* The password window: the fill-in form the row's ⋯ opens (the
            2026-12-01 ruling folds every form into a secondary window). */}
        <HkAdaptiveDialog
          modelValue={passwordOpen.value}
          title={t("account.password")}
          width="28rem"
          onUpdate:modelValue={(value: boolean) => (passwordOpen.value = value)}
        >
          {{
            default: () => (
              <div class="ay-dialog-form">
                <HkInput
                  modelValue={currentPassword.value}
                  onUpdate:modelValue={(value: string) => (currentPassword.value = value)}
                  type="password"
                  label={t("account.currentPassword")}
                  autocomplete="current-password"
                />
                <HkInput
                  modelValue={newPassword.value}
                  onUpdate:modelValue={(value: string) => (newPassword.value = value)}
                  type="password"
                  label={t("account.newPassword")}
                  hint={t("account.passwordShort")}
                  autocomplete="new-password"
                />
                <HkInput
                  modelValue={confirmPassword.value}
                  onUpdate:modelValue={(value: string) => (confirmPassword.value = value)}
                  type="password"
                  label={t("account.confirmPassword")}
                  error={passwordError.value || undefined}
                  autocomplete="new-password"
                />
              </div>
            ),
            footer: () => (
              <>
                <HkButton
                  variant="ghost"
                  disabled={passwordBusy.value}
                  onClick={() => (passwordOpen.value = false)}
                >
                  {t("admin.cancel")}
                </HkButton>
                <HkButton variant="primary" loading={passwordBusy.value} onClick={changePassword}>
                  {t("account.change")}
                </HkButton>
              </>
            ),
          }}
        </HkAdaptiveDialog>

        {/* The TOTP enrolment window: the QR, the secret and the code live
            in the window until the first code proves the enrolment. */}
        <HkAdaptiveDialog
          modelValue={totpOpen.value}
          title={t("account.totpSetup")}
          width="28rem"
          onUpdate:modelValue={(value: boolean) => (totpOpen.value = value)}
        >
          {{
            default: () => (
              <div class="ay-dialog-form">
                <p class="muted ay-totp-scan">{t("account.totpScanHint")}</p>
                {totpUri.value ? (
                  <div class="ay-totp-qr">
                    <HkQrCode value={totpUri.value} size={168} />
                  </div>
                ) : null}
                {totpSecret.value ? (
                  <div class="ay-totp-secret">
                    <span class="muted">{t("account.totpSecretLabel")}</span>
                    <code class="ay-totp-secret-code">{totpSecret.value}</code>
                  </div>
                ) : null}
                <HkInput
                  modelValue={totpCode.value}
                  onUpdate:modelValue={(value: string) => (totpCode.value = value)}
                  {...{ inputmode: "numeric" }}
                  label={t("account.totpCodeLabel")}
                />
                {totpError.value ? (
                  <HkAlert variant="error" size="sm" message={totpError.value} />
                ) : null}
              </div>
            ),
            footer: () => (
              <>
                <HkButton variant="ghost" disabled={totpBusy.value} onClick={() => (totpOpen.value = false)}>
                  {t("admin.cancel")}
                </HkButton>
                <HkButton
                  variant="primary"
                  loading={totpBusy.value}
                  disabled={!totpSecret.value || totpCode.value.trim().length !== 6}
                  onClick={enableTotp}
                >
                  {t("account.totpEnable")}
                </HkButton>
              </>
            ),
          }}
        </HkAdaptiveDialog>

        {/* Disabling the factor re-proves the password, in its window. */}
        <HkAdaptiveDialog
          modelValue={totpDisableOpen.value}
          title={t("account.totpDisable")}
          width="28rem"
          onUpdate:modelValue={(value: boolean) => (totpDisableOpen.value = value)}
        >
          {{
            default: () => (
              <div class="ay-dialog-form">
                <p class="muted">{t("account.totpDisableHint")}</p>
                <HkInput
                  modelValue={totpDisablePassword.value}
                  onUpdate:modelValue={(value: string) => (totpDisablePassword.value = value)}
                  type="password"
                  label={t("account.currentPassword")}
                  autocomplete="current-password"
                />
              </div>
            ),
            footer: () => (
              <>
                <HkButton
                  variant="ghost"
                  disabled={totpBusy.value}
                  onClick={() => (totpDisableOpen.value = false)}
                >
                  {t("admin.cancel")}
                </HkButton>
                <HkButton
                  variant="danger"
                  loading={totpBusy.value}
                  disabled={!totpDisablePassword.value}
                  onClick={disableTotp}
                >
                  <Trash2 size={14} /> {t("account.totpDisable")}
                </HkButton>
              </>
            ),
          }}
        </HkAdaptiveDialog>

        {/* Unlinking removes a way in (never the password): a destructive
            action is confirmed, the family principle. */}
        <HkConfirmDialog
          open={unlinkTarget.value !== null}
          title={t("account.linked.unlinkTitle", {
            provider: unlinkTarget.value ? providerLabel(unlinkTarget.value.provider) : "",
          })}
          message={t("account.linked.unlinkMessage", {
            provider: unlinkTarget.value ? providerLabel(unlinkTarget.value.provider) : "",
          })}
          confirmLabel={t("account.linked.unlink")}
          loading={busy.value !== null && busy.value === unlinkTarget.value?.provider}
          onConfirm={confirmUnlink}
          onCancel={() => {
            unlinkTarget.value = null;
          }}
          onUpdate:open={(v: boolean) => {
            if (!v) unlinkTarget.value = null;
          }}
        />
        <HkConfirmDialog
          open={passkeyRemoving.value !== null}
          title={t("account.passkeyRemoveTitle", { name: passkeyRemoving.value?.name ?? "" })}
          message={t("account.passkeyRemoveMessage", { name: passkeyRemoving.value?.name ?? "" })}
          confirmLabel={t("account.passkeyRemove")}
          loading={passkeyBusy.value}
          onConfirm={dropPasskey}
          onCancel={() => {
            passkeyRemoving.value = null;
          }}
          onUpdate:open={(v: boolean) => {
            if (!v) passkeyRemoving.value = null;
          }}
        />
      </HkScrollContainer>
    );
  },
});
