<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { useRoute } from "vue-router";
import { Globe, Users } from "lucide-vue-next";

import {
  HkAdaptiveDialog,
  HkAdminTablePage,
  HkBadge,
  HkButton,
  HkCardList,
  HkInput,
  HkListRow,
  HkScrollContainer,
  HkSectionCard,
  HkSwitch,
  type BadgeVariant,
  type HkTableSection,
} from "@celestia-island/hikari";

import { rpc } from "../lib/rpc";
import { localizeError, t } from "../lib/i18n";
import { toastError, toastSuccess } from "../lib/toast";
import { usePageCreateAction } from "../lib/pageChrome";

/** The window-visible form of a rejection (the same extraction and
 *  localization the toast uses). */
function errText(e: unknown): string {
  return localizeError(e instanceof Error ? e.message : String(e));
}

/** A dead session is already redirecting to the login page — a window
 *  error line over that redirect is noise; callers close their window
 *  instead of filling it. */
function isSessionDeath(e: unknown): boolean {
  return (e instanceof Error ? e.message : String(e)).startsWith("Session.Required:");
}

/** The apply report's honest toast: partial reloads say so. */
function toastApplied(reply: unknown): void {
  const reloaded = (reply as { applied?: { reloaded?: { ok: boolean }[] } })?.applied?.reloaded;
  const allOk = !reloaded || reloaded.every((r) => r.ok);
  toastSuccess(allOk ? t("admin.applied") : t("admin.applyPartial"));
}

interface DnsCheck {
  check: string;
  status: string;
  detail: string;
}

interface AccountRow {
  id: string;
  address: string;
  display_name: string;
  quota_bytes: number;
  admin: boolean;
}

interface DomainRow {
  name: string;
  catch_all: string | null;
  enabled: boolean;
}

/** The page's three modules — the footer switcher's pills and the route
 *  segment behind each one (`/admin/<module>`). The old fourth module (the
 *  raw desired-state JSON editor) is gone: every operation it carried now
 *  has a real surface, so the "edit the server by hand" door is closed. */
const MODULES = ["accounts", "domains", "dns"] as const;
type Module = (typeof MODULES)[number];

function isModule(value: unknown): value is Module {
  return typeof value === "string" && (MODULES as readonly string[]).includes(value);
}

const adminOk = ref<boolean | null>(null);
const accounts = ref<AccountRow[]>([]);
const domains = ref<DomainRow[]>([]);
const loading = ref(true);
const busy = ref(false);
const dns = ref<DnsCheck[] | null>(null);
const dnsLoading = ref(false);
const dnsError = ref<string | undefined>(undefined);

const route = useRoute();

/** The module IS the route segment, so a refresh or a deep link lands on it
 *  directly; anything but the three known names reads as the first module
 *  (the legacy `/admin` path carries no segment at all — and the retired
 *  `advanced` segment falls here the same way). */
const activeModule = computed<Module>(() => {
  const value = route.params.module;
  return isModule(value) ? value : "accounts";
});

onMounted(async () => {
  try {
    const who = await rpc.call<{ admin: boolean }>("session.whoami");
    adminOk.value = who.admin;
    if (who.admin) await loadAll();
  } catch (e) {
    adminOk.value = false;
    toastError(e);
  } finally {
    loading.value = false;
  }
});

async function loadAll(): Promise<void> {
  try {
    // The admin read carries the whole desired state; the page slices it
    // into the two rosters it manages.
    const state = await rpc.call<{
      accounts: AccountRow[];
      domains: DomainRow[];
    }>("admin.state.get");
    accounts.value = state.accounts ?? [];
    domains.value = state.domains ?? [];
  } catch (e) {
    toastError(e);
  }
}

/** Toggle an account's administrator grant. A role change is not a
 *  credential change, so it rides its own RPC (the whole-state PUT would
 *  demand every password); the grant is read live, so it applies to
 *  sessions already open. */
async function setAdmin(row: AccountRow, next: boolean): Promise<void> {
  busy.value = true;
  try {
    await rpc.call("admin.accounts.setAdmin", { address: row.address, admin: next });
    row.admin = next;
    toastSuccess(t("users.adminSaved"));
  } catch (e) {
    toastError(e);
  } finally {
    busy.value = false;
  }
}

async function runDns(): Promise<void> {
  dnsLoading.value = true;
  dnsError.value = undefined;
  try {
    const report = await rpc.call<{ checks: DnsCheck[] }>("dns.check");
    dns.value = report.checks;
  } catch (e) {
    toastError(e);
    dnsError.value = t("err.adminFailed");
  } finally {
    dnsLoading.value = false;
  }
}

// The DNS check is a module of its own: entering it runs the check once
// (a table that waits for "re-run" would open empty — the cert page's DNS
// table loads on entry too). The header action re-runs it at will, and a
// failed check stays retryable because only a landed report counts as run.
watch([activeModule, adminOk], ([mod, ok]) => {
  if (ok && mod === "dns" && dns.value === null && !dnsLoading.value) void runDns();
}, { immediate: true });

// ── the create window (the header "+") ────────────────────────────────
// One plus, labelled by the module on stage: the accounts module mints an
// account, the domains module adds a domain, the dns module has no create
// (the plus hides). The FORM lives in the page's HkAdaptiveDialog — the
// 2026-12-01 ruling — nothing expands in the page body.

const createOpen = ref(false);
const createBusy = ref(false);
const createError = ref("");
const accountDraft = ref({ address: "", display_name: "", password: "", confirm: "", quota_mib: "", admin: false });
const domainDraft = ref({ name: "", catch_all: "", enabled: true });

/** The window-visible form of a rejection (the toast's own extraction,
 *  INCLUDING its Session.Required silence — a dead session is already
 *  redirecting to the login page; an error line over that redirect is
 *  noise. The window closes instead: the redirect owns the surface). */
usePageCreateAction({
  label: () => (activeModule.value === "domains" ? t("users.addDomain") : t("users.addAccount")),
  onCreate: () => {
    createError.value = "";
    accountDraft.value = { address: "", display_name: "", password: "", confirm: "", quota_mib: "", admin: false };
    domainDraft.value = { name: "", catch_all: "", enabled: true };
    createOpen.value = true;
  },
  disabled: busy,
  visible: () => activeModule.value !== "dns",
});

/** The create window's submit: one entity, written and applied by the
 *  server in the same RPC, then the roster re-reads the server's truth.
 *  A rejection shows IN the window (the form stays open for fixing);
 *  `createBusy` guards the double press. */
async function submitCreate(): Promise<void> {
  if (createBusy.value) return;
  createError.value = "";
  createBusy.value = true;
  try {
    let result: unknown;
    if (activeModule.value === "domains") {
      result = await rpc.call("admin.domains.put", {
        name: domainDraft.value.name.trim(),
        catch_all: domainDraft.value.catch_all.trim(),
        enabled: domainDraft.value.enabled,
      });
    } else {
      if (accountDraft.value.password !== accountDraft.value.confirm) {
        createError.value = t("account.passwordMismatch");
        return;
      }
      const mib = Number(accountDraft.value.quota_mib);
      result = await rpc.call("admin.accounts.create", {
        address: accountDraft.value.address.trim(),
        display_name: accountDraft.value.display_name.trim(),
        password: accountDraft.value.password,
        quota_bytes: Number.isFinite(mib) && mib > 0 ? Math.round(mib * 1024 * 1024) : 0,
        admin: accountDraft.value.admin,
      });
    }
    createOpen.value = false;
    toastApplied(result);
    await loadAll();
  } catch (e) {
    if (isSessionDeath(e)) {
      createOpen.value = false;
    } else {
      createError.value = errText(e);
    }
  } finally {
    createBusy.value = false;
  }
}

// ── the row windows (the tables' ⋯ manage column) ──────────────────────
// One window per table, per the row-action standard: facts in the body,
// EVERY command in the window's footerActions — never bare buttons on the
// row, never hand-pinned mid-body.

/** The per-row manage-window state machine (the family's
 *  useRowManageWindow shape): open/row/anchor for one table's rows. */
function useRowManage<Row>() {
  const open = ref(false);
  const row = ref<Row | null>(null);
  /** The ⋯ trigger that opened the window — the focus-restore anchor. */
  const anchor = ref<HTMLElement | null>(null);
  function openForRow(target: Row, opener?: HTMLElement): void {
    row.value = target;
    anchor.value = opener ?? null;
    open.value = true;
  }
  function close(): void {
    open.value = false;
    anchor.value = null;
  }
  return { open, row, anchor, openForRow, close };
}

const accountManage = useRowManage<AccountRow>();
const domainManage = useRowManage<DomainRow>();

/** The password-reset window: opened from the account window's footer
 *  (a command, not a page surface). */
const resetOpen = ref(false);
const resetDraft = ref({ password: "", confirm: "" });
const resetError = ref("");

function openReset(): void {
  resetDraft.value = { password: "", confirm: "" };
  resetError.value = "";
  resetOpen.value = true;
}

async function submitReset(): Promise<void> {
  const target = accountManage.row.value;
  if (!target || busy.value) return;
  if (resetDraft.value.password !== resetDraft.value.confirm) {
    resetError.value = t("account.passwordMismatch");
    return;
  }
  busy.value = true;
  try {
    const result = await rpc.call("admin.accounts.setPassword", { address: target.address, password: resetDraft.value.password });
    resetOpen.value = false;
    accountManage.close();
    toastApplied(result);
  } catch (e) {
    if (isSessionDeath(e)) {
      resetOpen.value = false;
      accountManage.close();
    } else {
      resetError.value = errText(e);
    }
  } finally {
    busy.value = false;
  }
}

async function submitDomainEdit(): Promise<void> {
  const target = domainManage.row.value;
  if (!target || busy.value) return;
  domainEditError.value = "";
  busy.value = true;
  try {
    const result = await rpc.call("admin.domains.put", {
      name: target.name,
      catch_all: domainEditDraft.value.catch_all.trim(),
      enabled: domainEditDraft.value.enabled,
    });
    domainManage.close();
    toastApplied(result);
    await loadAll();
  } catch (e) {
    domainEditError.value = errText(e);
  } finally {
    busy.value = false;
  }
}

async function submitDomainDelete(): Promise<void> {
  const target = domainManage.row.value;
  if (!target || busy.value) return;
  busy.value = true;
  try {
    await rpc.call("admin.domains.delete", { name: target.name });
    domainManage.close();
    toastSuccess(t("users.domainDeleted"));
    await loadAll();
  } catch (e) {
    if (isSessionDeath(e)) {
      domainManage.close();
    } else {
      domainEditError.value = errText(e);
      domainManage.open.value = true;
    }
  } finally {
    busy.value = false;
  }
}

const domainEditDraft = ref({ catch_all: "", enabled: true });
const domainEditError = ref("");

function openDomainManage(target: DomainRow, opener?: HTMLElement): void {
  domainEditDraft.value = { catch_all: target.catch_all ?? "", enabled: target.enabled };
  domainEditError.value = "";
  domainManage.openForRow(target, opener);
}

const accountColumns = computed(() => [
  { key: "address", title: t("users.col.address") },
  { key: "display_name", title: t("users.col.name") },
  { key: "quota_bytes", title: t("users.col.quota"), width: "120px", align: "right" as const, copyable: false },
  { key: "admin", title: t("users.col.role"), width: "120px", copyable: false },
]);

const domainColumns = computed(() => [
  { key: "name", title: t("users.col.domain") },
  { key: "catch_all", title: t("users.col.catchAll") },
  { key: "enabled", title: t("users.col.enabled"), width: "100px", copyable: false },
]);

const domainSections = computed<HkTableSection[]>(() => [
  { key: "domains", rows: domains.value },
]);

const dnsColumns = computed(() => [
  { key: "check", title: t("admin.col.check") },
  { key: "status", title: t("admin.col.status"), width: "120px", copyable: false },
  { key: "detail", title: t("admin.col.detail") },
]);

const dnsRows = computed(() => dns.value ?? []);

function badgeOf(status: string): BadgeVariant {
  if (status === "pass") return "success";
  if (status === "warn") return "warning";
  return "error";
}

function quotaLabel(bytes: number): string {
  if (!bytes) return t("users.unlimited");
  return `${Math.round(bytes / (1024 * 1024))} MiB`;
}
</script>

<template>
  <HkScrollContainer class="ay-page" dock-mode="pin">
    <template #default>
      <HkSectionCard v-if="adminOk === false" :title="t('admin.lockedTitle')" padded>
        <p class="muted">{{ t("admin.lockedHint") }}</p>
      </HkSectionCard>

      <template v-else-if="adminOk">
        <HkAdminTablePage
          v-if="activeModule === 'accounts'"
          :title="t('users.accounts')"
          :icon="Users"
          icon-tone="muted"
          :rows="accounts"
          :columns="accountColumns"
          row-key="address"
          :loading="loading"
          :empty-title="t('users.noAccounts')"
          manageable
          @manage="(row, opener) => accountManage.openForRow(row as unknown as AccountRow, opener as HTMLElement)"
        >
          <template #cell-admin="{ row }">
            <HkSwitch
              :model-value="row.admin"
              :label="row.admin ? t('users.roleAdmin') : t('users.roleUser')"
              :disabled="busy"
              @update:model-value="(v: boolean) => setAdmin(row, v)"
            />
          </template>
          <template #cell-quota_bytes="{ row }">
            {{ quotaLabel(Number(row.quota_bytes)) }}
          </template>
          <template #cell-display_name="{ row }">
            {{ row.display_name || "—" }}
          </template>
        </HkAdminTablePage>

        <HkAdminTablePage
          v-else-if="activeModule === 'domains'"
          :title="t('users.domains')"
          :icon="Globe"
          icon-tone="muted"
          :rows="domains"
          :columns="domainColumns"
          :sections="domainSections"
          row-key="name"
          :loading="loading"
          :empty-title="t('users.noDomains')"
          manageable
          @manage="(row, opener) => openDomainManage(row as unknown as DomainRow, opener as HTMLElement)"
        >
          <template #cell-catch_all="{ row }">
            <span class="muted">{{ row.catch_all || "—" }}</span>
          </template>
          <template #cell-enabled="{ row }">
            <HkBadge :variant="row.enabled ? 'success' : 'muted'">
              {{ row.enabled ? t("users.enabled") : t("users.disabled") }}
            </HkBadge>
          </template>
        </HkAdminTablePage>

        <HkAdminTablePage
          v-else-if="activeModule === 'dns'"
          :title="t('admin.dns')"
          :icon="Globe"
          icon-tone="muted"
          :rows="dnsRows"
          :columns="dnsColumns"
          row-key="check"
          :loading="dnsLoading"
          :error="dnsError"
          :empty-title="t('admin.dns')"
        >
          <template #actions>
            <HkButton variant="ghost" size="sm" :loading="dnsLoading" @click="runDns">
              {{ t("admin.rerun") }}
            </HkButton>
          </template>
          <template #cell-status="{ row }">
            <HkBadge :variant="badgeOf(row.status)">{{ row.status }}</HkBadge>
          </template>
          <template #cell-detail="{ row }">
            <span class="muted">{{ row.detail }}</span>
          </template>
        </HkAdminTablePage>

        <!-- The create window: the header "+" opens it; the form lives here,
         never in the page body. -->
    <HkAdaptiveDialog v-model="createOpen" :title="activeModule === 'domains' ? t('users.addDomain') : t('users.addAccount')" width="30rem">
      <div v-if="activeModule === 'domains'" class="ay-dialog-form">
        <HkInput v-model="domainDraft.name" :label="t('users.col.domain')" placeholder="example.com" />
        <HkInput
          v-model="domainDraft.catch_all"
          :label="t('users.col.catchAll')"
          :placeholder="t('users.catchAllPlaceholder')"
        />
        <div class="ay-dialog-row">
          <span>{{ t("users.col.enabled") }}</span>
          <HkSwitch v-model="domainDraft.enabled" :aria-label="t('users.col.enabled')" />
        </div>
        <p v-if="createError" class="ay-dialog-error">{{ createError }}</p>
      </div>
      <div v-else class="ay-dialog-form">
        <HkInput v-model="accountDraft.address" :label="t('users.col.address')" placeholder="you@example.com" />
        <HkInput v-model="accountDraft.display_name" :label="t('users.col.name')" />
        <HkInput v-model="accountDraft.password" type="password" :label="t('users.newPassword')" :hint="t('account.passwordShort')" />
        <HkInput v-model="accountDraft.confirm" type="password" :label="t('users.confirmPassword')" />
        <HkInput v-model="accountDraft.quota_mib" type="number" :label="t('users.quotaMib')" :hint="t('users.quotaHint')" />
        <div class="ay-dialog-row">
          <span>{{ t("users.col.role") }}</span>
          <HkSwitch v-model="accountDraft.admin" :aria-label="t('users.col.role')" />
        </div>
        <p v-if="createError" class="ay-dialog-error">{{ createError }}</p>
      </div>
      <template #footerActions>
        <HkButton variant="ghost" :disabled="createBusy" @click="createOpen = false">
          {{ t("admin.cancel") }}
        </HkButton>
        <HkButton variant="primary" :loading="createBusy" @click="submitCreate">
          {{ activeModule === "domains" ? t("users.addDomain") : t("users.addAccount") }}
        </HkButton>
      </template>
    </HkAdaptiveDialog>

    <!-- The account's manage window: identity facts in the body, the one
         command (reset password) in the footer. -->
    <HkAdaptiveDialog
      :model-value="accountManage.open.value"
      :title="t('users.manageAccount')"
      width="28rem"
      @update:model-value="(v: boolean) => { if (!v) accountManage.close(); }"
    >
      <HkCardList>
        <HkListRow :title="t('users.col.name')" :subtitle="accountManage.row.value?.display_name || '—'" />
        <HkListRow :title="t('users.col.quota')" :subtitle="quotaLabel(Number(accountManage.row.value?.quota_bytes ?? 0))" />
        <HkListRow :title="t('users.col.role')" :subtitle="accountManage.row.value?.admin ? t('users.roleAdmin') : t('users.roleUser')" />
      </HkCardList>
      <template #footerActions>
        <HkButton variant="primary" :disabled="busy" @click="openReset">
          {{ t("users.resetPassword") }}
        </HkButton>
        <HkButton variant="ghost" :disabled="busy" @click="accountManage.close()">
          {{ t("admin.cancel") }}
        </HkButton>
      </template>
    </HkAdaptiveDialog>

    <!-- The password-reset window (opened from the manage window). -->
    <HkAdaptiveDialog
      v-model="resetOpen"
      :title="t('users.resetPassword')"
      width="28rem"
    >
      <div class="ay-dialog-form">
        <p class="ay-dialog-entity">{{ accountManage.row.value?.address }}</p>
        <HkInput v-model="resetDraft.password" type="password" :label="t('users.newPassword')" :hint="t('account.passwordShort')" />
        <HkInput v-model="resetDraft.confirm" type="password" :label="t('users.confirmPassword')" />
        <p v-if="resetError" class="ay-dialog-error">{{ resetError }}</p>
      </div>
      <template #footerActions>
        <HkButton variant="ghost" :disabled="busy" @click="resetOpen = false">
          {{ t("admin.cancel") }}
        </HkButton>
        <HkButton variant="primary" :loading="busy" @click="submitReset">
          {{ t("users.resetPassword") }}
        </HkButton>
      </template>
    </HkAdaptiveDialog>

    <!-- The domain's manage window: name (the key, fixed) + the two
         editable fields in the body; delete and save in the footer. -->
    <HkAdaptiveDialog
      :model-value="domainManage.open.value"
      :title="t('users.manageDomain')"
      width="28rem"
      @update:model-value="(v: boolean) => { if (!v) domainManage.close(); }"
    >
      <div class="ay-dialog-form">
        <p class="ay-dialog-entity">{{ domainManage.row.value?.name }}</p>
        <HkInput
          v-model="domainEditDraft.catch_all"
          :label="t('users.col.catchAll')"
          :placeholder="t('users.catchAllPlaceholder')"
        />
        <div class="ay-dialog-row">
          <span>{{ t("users.col.enabled") }}</span>
          <HkSwitch v-model="domainEditDraft.enabled" :aria-label="t('users.col.enabled')" />
        </div>
        <p v-if="domainEditError" class="ay-dialog-error">{{ domainEditError }}</p>
      </div>
      <template #footerActions>
        <HkButton variant="danger" :disabled="busy" @click="submitDomainDelete">
          {{ t("users.deleteDomain") }}
        </HkButton>
        <HkButton variant="ghost" :disabled="busy" @click="domainManage.close()">
          {{ t("admin.cancel") }}
        </HkButton>
        <HkButton variant="primary" :loading="busy" @click="submitDomainEdit">
          {{ t("admin.edit") }}
        </HkButton>
      </template>
    </HkAdaptiveDialog>
    </template>
    </template>
  </HkScrollContainer>
</template>

<style scoped>
/* The secondary windows' field stack: one column; the manage windows'
   subtitles name the entity under edit. */
.ay-dialog-form {
  display: flex;
  flex-direction: column;
  gap: var(--space-12, 0.75rem);
}
.ay-dialog-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-12, 0.75rem);
}
.ay-dialog-entity {
  margin: 0;
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: var(--text-xs, 0.75rem);
  color: rgb(var(--color-muted));
}
.ay-dialog-error {
  margin: 0;
  color: rgb(var(--color-error));
  font-size: var(--text-xs, 0.75rem);
}
</style>
