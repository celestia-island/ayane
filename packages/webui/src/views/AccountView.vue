<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { useRoute, useRouter } from "vue-router";
import { Camera, KeyRound, Link2, Link2Off, ShieldCheck, Trash2, Usb } from "lucide-vue-next";

import {
  HkAlert,
  HkAvatar,
  HkButton,
  HkConfirmDialog,
  HkIconChip,
  HkIconButton,
  HkInput,
  HkPageHeader,
  HkQrCode,
  HkSectionCard,
  HkTag,
  type HkLoginDiscovery,
} from "@celestia-island/hikari";

import {
  deletePasskey,
  listPasskeys,
  PasskeyCancelled,
  passkeySupported as passkeySupportedCheck,
  registerPasskey,
  renamePasskey,
} from "../utils/passkey";
import { avatarUrl, compressToAvatar, removeAvatar, setAvatar } from "../lib/avatar";
import { oauthErrorKey, t } from "../lib/i18n";
import { rpc } from "../lib/rpc";
import { toastError, toastSuccess, toastWarning } from "../lib/toast";

/**
 * The account page — identity, security and linked sign-ins in one
 * non-blocking surface (the header's account row lands here). The shape
 * is the family's account-settings page (chest's MyAccountView): one
 * Identity card, one Security card, one Linked card. The header's
 * avatar modal is gone; this page is the account's only surface.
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
const passkeyReady = ref(false);
/** The platform can run the ceremony: secure context + credentials API. */
const passkeyPlatformOk = passkeySupportedCheck();
const passkeyBusy = ref(false);
const passkeyError = ref("");
/** The enrolment editor: a device label, then the browser ceremony. */
const passkeyEnrolling = ref(false);
const passkeyAddName = ref("");
/** The rename editor's key: which credential is being relabelled. */
const passkeyRenaming = ref<string | null>(null);
const passkeyNewName = ref("");
/** The drop confirm is armed on this credential. */
const passkeyRemoving = ref<PasskeyEntry | null>(null);

interface PasskeyEntry {
  id: string;
  name: string;
  created_at: number;
  transports: string[];
}

async function loadPasskeys(): Promise<void> {
  try {
    passkeys.value = await listPasskeys();
    // NotConfigured never lands here: the deployment offers the card
    // only when it configured a relying party.
    passkeyReady.value = true;
  } catch (err) {
    // A deployment without the configuration says so with one path —
    // that hides the card instead of toasting a missing feature.
    const message = String(err instanceof Error ? err.message : err);
    if (!message.includes("Passkey.NotConfigured")) toastError(err);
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
    passkeyError.value = String(err instanceof Error ? err.message : err);
  } finally {
    passkeyBusy.value = false;
  }
}

async function applyRename(entry: PasskeyEntry | null): Promise<void> {
  if (!entry) return;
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
  if (!entry) return;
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
  // The passkey card's availability is its own answer; a deployment
  // without the configuration hides the card rather than erroring here.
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

onMounted(async () => {
  // The provider's redirect lands back here with the outcome in the query:
  // a linked provider, or a closed failure reason. Read, toast, strip.
  const linked = typeof route.query.linked === "string" ? route.query.linked : "";
  const failed = typeof route.query.oauth_error === "string" ? route.query.oauth_error : "";
  if (linked || failed) {
    void router.replace("/account");
    if (linked) toastSuccess(t("account.linked.linked", { provider: providerLabel(linked) }));
    // A failure also stays on the page as a notice: the toast is gone in
    // a few seconds, and the list below shows nothing changed.
    if (failed) {
      linkFailure.value = failed;
      toastWarning(t(oauthErrorKey(failed)));
    }
  }
  await load();
});
</script>

<template>
  <div class="ay-account-page">
    <HkPageHeader
      :title="t('account.pageTitle')"
      :subtitle="t('account.subtitle')"
    />
    <HkAlert
      v-if="linkFailure"
      variant="warning"
      :message="t(oauthErrorKey(linkFailure))"
      closable
      @close="linkFailure = ''"
    />
    <!-- A provider-minted session owes the mailbox password: the second
         factor for the account's ways in. The shell sends such a session
         to the verify card; the actions are disabled here regardless. -->
    <div v-if="locked === true" class="ay-linked-locked">
      <HkAlert variant="warning" :message="t('account.linked.locked')" />
      <HkButton size="sm" variant="secondary" @click="router.push('/login?unlock=1')">
        {{ t("login.unlock.title") }}
      </HkButton>
    </div>

    <!-- ── Identity ──────────────────────────────────────────────────── -->
    <HkSectionCard :title="t('account.identity')" :icon="Camera" :loading="loading" padded>
      <div class="ay-identity">
        <div class="ay-identity-avatar">
          <HkAvatar :src="avatarUrl || undefined" :name="who?.display_name || '?'" size="lg" />
          <!-- The family's icon button (secondary: the solid surface
               step, legible over any avatar) riding the avatar's corner
               through the wrapper's absolute slot — the same control the
               actions column names the upload with, in chrome form. -->
          <span class="ay-identity-camera">
            <HkIconButton
              :size="24"
              variant="secondary"
              :aria-label="t('account.uploadAvatar')"
              :disabled="avatarBusy"
              @click="avatarInput?.click()"
            >
              <Camera :size="13" />
            </HkIconButton>
          </span>
          <input
            ref="avatarInput"
            type="file"
            accept="image/*"
            style="display: none"
            @change="onAvatarFile"
          />
        </div>
        <div class="ay-identity-meta">
          <div class="ay-identity-name">
            <span class="ay-identity-display">{{ who?.display_name || "—" }}</span>
            <HkTag v-if="who?.admin" variant="primary">{{ t("account.admin") }}</HkTag>
          </div>
          <div class="ay-identity-address">{{ who?.address || "—" }}</div>
        </div>
        <div class="ay-identity-actions">
          <HkButton variant="ghost" size="sm" :disabled="avatarBusy" @click="avatarInput?.click()">
            {{ t("account.uploadAvatar") }}
          </HkButton>
          <HkButton v-if="avatarUrl" variant="ghost" size="sm" @click="removeAvatar()">
            {{ t("account.removeAvatar") }}
          </HkButton>
        </div>
      </div>
      <p class="muted ay-avatar-note">{{ t("account.avatarNote") }}</p>
    </HkSectionCard>

    <!-- ── Security ──────────────────────────────────────────────────── -->
    <HkSectionCard :title="t('account.security')" :icon="ShieldCheck" :loading="loading" padded>
      <div class="ay-security-rows">
        <div class="ay-security-row">
          <HkIconChip :icon="KeyRound" tone="primary" />
          <div class="ay-security-text">
            <div class="ay-security-title">{{ t("account.password") }}</div>
            <div class="ay-security-hint">{{ t("account.passwordHint") }}</div>
          </div>
          <HkButton
            variant="ghost"
            size="sm"
            :disabled="!canChange"
            @click="passwordOpen ? ((passwordOpen = false), (currentPassword = ''), (newPassword = ''), (confirmPassword = ''), (passwordError = '')) : openPasswordModal()"
          >
            {{ passwordOpen ? t("account.editorCollapse") : t("account.change") }}
          </HkButton>
        </div>
        <!-- The editor lives IN the card, under its row: changing the
             password never blocks the page behind a dialog. -->
        <div v-if="passwordOpen" class="ay-security-editor">
          <HkInput
            v-model="currentPassword"
            type="password"
            :label="t('account.currentPassword')"
            autocomplete="current-password"
          />
          <HkInput
            v-model="newPassword"
            type="password"
            :label="t('account.newPassword')"
            :hint="t('account.passwordShort')"
            autocomplete="new-password"
          />
          <HkInput
            v-model="confirmPassword"
            type="password"
            :label="t('account.confirmPassword')"
            :error="passwordError || undefined"
            autocomplete="new-password"
          />
          <div class="ay-security-editor-actions">
            <HkButton variant="primary" :loading="passwordBusy" @click="changePassword">
              {{ t("account.change") }}
            </HkButton>
          </div>
        </div>
        <div class="ay-security-row">
          <HkIconChip :icon="ShieldCheck" tone="primary" />
          <div class="ay-security-text">
            <div class="ay-security-title">{{ t("account.totp") }}</div>
            <div class="ay-security-hint">
              {{
                who?.totp_enabled ? t("account.totpEnabledHint") : t("account.totpHint")
              }}
            </div>
          </div>
          <HkButton
            variant="ghost"
            size="sm"
            :disabled="!canChange"
            @click="who?.totp_enabled ? openTotpDisable() : openTotpSetup()"
          >
            {{ who?.totp_enabled ? t("account.totpDisable") : t("account.totpSetup") }}
          </HkButton>
        </div>
        <!-- TOTP enrolment, inline: the QR, the secret and the code live
             in the card until the first code proves the enrolment. -->
        <div v-if="totpOpen" class="ay-security-editor">
          <p class="muted ay-totp-scan">{{ t("account.totpScanHint") }}</p>
          <div v-if="totpUri" class="ay-totp-qr">
            <HkQrCode :value="totpUri" :size="168" />
          </div>
          <div v-if="totpSecret" class="ay-totp-secret">
            <span class="ay-security-hint">{{ t("account.totpSecretLabel") }}</span>
            <code class="ay-totp-secret-code">{{ totpSecret }}</code>
          </div>
          <HkInput
            v-model="totpCode"
            inputmode="numeric"
            :label="t('account.totpCodeLabel')"
          />
          <div v-if="totpError" class="ay-security-editor-error">{{ totpError }}</div>
          <div class="ay-security-editor-actions">
            <HkButton
              variant="primary"
              :loading="totpBusy"
              :disabled="!totpSecret || totpCode.trim().length !== 6"
              @click="enableTotp"
            >
              {{ t("account.totpEnable") }}
            </HkButton>
          </div>
        </div>
        <!-- Disabling a factor re-proves the password, inline. -->
        <div v-if="totpDisableOpen" class="ay-security-editor">
          <p class="muted">{{ t("account.totpDisableHint") }}</p>
          <HkInput
            v-model="totpDisablePassword"
            type="password"
            :label="t('account.currentPassword')"
            autocomplete="current-password"
          />
          <div class="ay-security-editor-actions">
            <HkButton variant="danger" :loading="totpBusy" :disabled="!totpDisablePassword" @click="disableTotp">
              <Trash2 :size="14" /> {{ t("account.totpDisable") }}
            </HkButton>
          </div>
        </div>
      </div>
    </HkSectionCard>

    <!-- ── Passkeys ────────────────────────────────────────────────────
         Offered only where the deployment configured a relying party:
         the card hides entirely otherwise, the same posture the login
         page takes. -->
    <HkSectionCard v-if="passkeyReady && passkeyPlatformOk" :title="t('account.passkeyTitle')" :icon="Usb" padded>
      <p class="muted ay-linked-hint">{{ t("account.passkeyHint") }}</p>
      <div v-if="passkeyError" class="ay-security-editor-error">{{ passkeyError }}</div>
      <ul class="ay-passkey-list">
        <li v-for="entry in passkeys" :key="entry.id" class="ay-linked-row">
          <HkIconChip :icon="Usb" tone="primary" />
          <div class="ay-security-text">
            <div class="ay-security-title">
              {{ passkeyRenaming === entry.id ? passkeyNewName : entry.name }}
            </div>
            <div class="ay-security-hint">
              {{ t("account.passkeySince", { date: formatDateShort(entry.created_at) }) }}
            </div>
          </div>
          <HkIconButton
            :size="24"
            variant="ghost"
            :aria-label="t('account.passkeyRename')"
            @click="startRename(entry)"
          >
            <KeyRound :size="14" />
          </HkIconButton>
          <HkButton variant="ghost" size="sm" @click="passkeyRemoving = entry">
            {{ t("account.passkeyRemove") }}
          </HkButton>
        </li>
      </ul>
      <!-- The rename editor rides under the renamed row. -->
      <div v-if="passkeyRenaming" class="ay-security-editor">
        <HkInput v-model="passkeyNewName" :label="t('account.passkeyName')" />
        <div class="ay-security-editor-actions">
          <HkButton size="sm" :loading="passkeyBusy" @click="applyRename(renamingEntry)">
            {{ t("admin.save") }}
          </HkButton>
          <HkButton variant="ghost" size="sm" @click="passkeyRenaming = null">
            {{ t("account.editorCollapse") }}
          </HkButton>
        </div>
      </div>
      <!-- Enrolment: the ceremony is the browser's; the label is typed
           here, the authenticator does the rest. -->
      <div class="ay-security-editor">
        <HkInput v-model="passkeyAddName" :label="t('account.passkeyName')" :hint="t('account.passkeyNameHint')" />
        <div class="ay-security-editor-actions">
          <HkButton variant="primary" :loading="passkeyBusy" :disabled="!canChange" @click="enrollPasskey">
            {{ t("account.passkeyAdd") }}
          </HkButton>
        </div>
      </div>
      <HkConfirmDialog
        :open="passkeyRemoving !== null"
        :title="t('account.passkeyRemoveTitle', { name: passkeyRemoving?.name ?? '' })"
        :message="t('account.passkeyRemoveMessage', { name: passkeyRemoving?.name ?? '' })"
        :confirm-label="t('account.passkeyRemove')"
        :loading="passkeyBusy"
        @confirm="dropPasskey"
        @cancel="passkeyRemoving = null"
        @update:open="(v: boolean) => { if (!v) passkeyRemoving = null; }"
      />
    </HkSectionCard>

    <!-- ── Linked sign-ins ───────────────────────────────────────────── -->
    <HkSectionCard :title="t('account.linked.title')" :icon="Link2" :loading="loading" padded>
      <p class="muted ay-linked-hint">{{ t("account.linked.hint") }}</p>
      <ul v-if="identities.length || unlinkedProviders.length" class="ay-linked-list">
        <li v-for="identity in identities" :key="identity.provider" class="ay-linked-row">
          <div class="ay-linked-name">
            <HkTag variant="primary">{{ providerLabel(identity.provider) }}</HkTag>
            <span class="muted ay-linked-meta">
              {{ t("account.linked.since", { date: formatDate(identity.created_at) }) }}
            </span>
          </div>
          <HkButton
            variant="ghost"
            size="sm"
            :disabled="!canChange"
            @click="unlinkTarget = identity"
          >
            <Link2Off :size="14" /> {{ t("account.linked.unlink") }}
          </HkButton>
        </li>
        <li v-for="provider in unlinkedProviders" :key="provider" class="ay-linked-row">
          <div class="ay-linked-name">
            <HkTag>{{ providerLabel(provider) }}</HkTag>
          </div>
          <HkButton size="sm" :disabled="!canChange" @click="link(provider)">
            <Link2 :size="14" /> {{ t("account.linked.link", { provider: providerLabel(provider) }) }}
          </HkButton>
        </li>
      </ul>
      <p v-else-if="!loading" class="muted">{{ t("account.linked.none") }}</p>
    </HkSectionCard>

    <!-- Unlinking removes a way in (never the password): a destructive
         action is confirmed, the family principle. -->
    <HkConfirmDialog
      :open="unlinkTarget !== null"
      :title="t('account.linked.unlinkTitle', { provider: unlinkTarget ? providerLabel(unlinkTarget.provider) : '' })"
      :message="t('account.linked.unlinkMessage', { provider: unlinkTarget ? providerLabel(unlinkTarget.provider) : '' })"
      :confirm-label="t('account.linked.unlink')"
      :loading="busy !== null && busy === unlinkTarget?.provider"
      @confirm="confirmUnlink"
      @cancel="unlinkTarget = null"
      @update:open="(v: boolean) => { if (!v) unlinkTarget = null; }"
    />
  </div>
</template>

<style scoped>
.ay-account-page { max-width: 860px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }
.ay-linked-hint { margin: 0 0 12px; }
.ay-passkey-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 10px; }
/* The inline editors: the row above stays put and the editor unfolds
   under it, inside the same card — no dialog ever covers the page. */
.ay-security-editor {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px;
  margin-top: 10px;
  border: 1px solid rgb(var(--color-border) / 50%);
  border-radius: var(--radius-md, 8px);
  background: rgb(var(--color-surface) / 50%);
}
.ay-security-editor-actions { display: flex; gap: 8px; }
.ay-security-editor-error { color: rgb(var(--color-error)); font-size: 0.8rem; }
.ay-linked-locked { display: flex; flex-direction: column; align-items: flex-start; gap: 8px; }
.ay-linked-locked > :first-child { align-self: stretch; }
.ay-linked-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
.ay-linked-row {
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  padding: 10px 12px; border-radius: 8px;
  background: rgb(var(--color-surface));
  border: 1px solid rgb(var(--color-border) / 60%);
}
.ay-linked-name { display: flex; align-items: center; gap: 10px; min-width: 0; }
.ay-linked-meta { font-size: 0.8rem; }

.ay-identity { display: flex; align-items: center; gap: 16px; }
.ay-identity-avatar { position: relative; flex-shrink: 0; }
/* The corner slot only positions: the look is HkIconButton's (its
   secondary variant is the solid surface that keeps the glyph legible
   over any avatar); the round shape is the one avatar-affordance
   tweak, read off the theme's own radius token. */
.ay-identity-camera { position: absolute; bottom: -6px; right: -6px; display: inline-flex; }
.ay-identity-camera :deep(.hk-icon-button) { border-radius: var(--radius-full, 999px); }
.ay-identity-meta { min-width: 0; flex: 1; }
.ay-identity-name { display: flex; align-items: center; gap: 8px; }
.ay-identity-display { font-weight: 600; }
.ay-identity-address { font-size: 0.85rem; margin-top: 2px; }
.ay-identity-actions { display: flex; flex-direction: column; gap: 6px; align-items: flex-end; }
.ay-avatar-note { margin: 10px 0 0; font-size: 0.8rem; }

.ay-security-rows { display: flex; flex-direction: column; }
.ay-security-row { display: flex; align-items: center; gap: 12px; padding: 10px 0; }
.ay-security-row + .ay-security-row { border-top: 1px solid rgb(var(--color-border) / 40%); }
.ay-security-text { min-width: 0; flex: 1; }
.ay-security-title { font-weight: 600; }
.ay-security-hint { font-size: 0.8rem; }

.ay-form { display: flex; flex-direction: column; gap: 12px; }
.ay-totp-scan { margin: 0; }
.ay-totp-qr { display: flex; justify-content: center; }
.ay-totp-secret { display: flex; flex-direction: column; gap: 4px; }
.ay-totp-secret-code {
  font-size: 0.85rem; letter-spacing: 0.08em; word-break: break-all;
  padding: 8px 10px; border-radius: 8px;
  background: rgb(var(--color-surface));
  border: 1px solid rgb(var(--color-border) / 60%);
}
</style>
