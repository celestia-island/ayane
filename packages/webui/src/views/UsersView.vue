<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { FileBraces, Globe, Users } from "lucide-vue-next";

import {
  HkAdminTablePage,
  HkBadge,
  HkButton,
  HkCardList,
  HkDockBar,
  HkInput,
  HkListRow,
  HkPageHeader,
  HkPillToggleGroup,
  HkScrollContainer,
  HkSectionCard,
  HkSwitch,
  type BadgeVariant,
  type HkPillToggleGroupOption,
  type HkTableSection,
} from "@celestia-island/hikari";

import { rpc } from "../lib/rpc";
import { t } from "../lib/i18n";
import { toastError, toastSuccess } from "../lib/toast";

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

/** The page's four modules — the bottom dock's single-choice pills, and the
 *  route segment behind each one (`/admin/<module>`). */
const MODULES = ["accounts", "domains", "dns", "advanced"] as const;
type Module = (typeof MODULES)[number];

function isModule(value: unknown): value is Module {
  return typeof value === "string" && (MODULES as readonly string[]).includes(value);
}

const adminOk = ref<boolean | null>(null);
const accounts = ref<AccountRow[]>([]);
const domains = ref<DomainRow[]>([]);
const loading = ref(true);
const busy = ref(false);
const stateText = ref("");
const showAdvanced = ref(false);
const dns = ref<DnsCheck[] | null>(null);
const dnsLoading = ref(false);
const dnsError = ref<string | undefined>(undefined);

const route = useRoute();
const router = useRouter();

/** The module IS the route segment, so a refresh or a deep link lands on it
 *  directly; anything but the four known names reads as the first module
 *  (the legacy `/admin` path carries no segment at all). */
const activeModule = computed<Module>(() => {
  const value = route.params.module;
  return isModule(value) ? value : "accounts";
});

const moduleOptions = computed<HkPillToggleGroupOption[]>(() => [
  { value: "accounts", label: t("admin.modules.accounts") },
  { value: "domains", label: t("admin.modules.domains") },
  { value: "dns", label: t("admin.modules.dns") },
  { value: "advanced", label: t("admin.modules.advanced") },
]);

// HkPillToggleGroup is multi-select by contract: this host keeps exactly
// ONE module in the set and a toggle replaces it (the traffic page's
// window strip is the same usage). Re-pressing the active pill is a no-op.
const moduleSelected = computed(() => new Set<string>([activeModule.value]));

function onModuleToggle(value: string): void {
  if (value === activeModule.value) return;
  void router.replace(`/admin/${value}`).catch(() => undefined);
}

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
    stateText.value = JSON.stringify(state, null, 2);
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

async function saveState(): Promise<void> {
  busy.value = true;
  try {
    const parsed = JSON.parse(stateText.value) as Record<string, unknown>;
    await rpc.call("admin.state.put", parsed);
    toastSuccess(t("admin.saved"));
    await loadAll();
  } catch (e) {
    toastError(e);
  } finally {
    busy.value = false;
  }
}

async function apply(): Promise<void> {
  busy.value = true;
  try {
    const report = await rpc.call<{ reloaded: { service: string; ok: boolean }[] }>("admin.apply");
    const allOk = report.reloaded.every((r) => r.ok);
    if (allOk) toastSuccess(t("admin.applied"));
    else toastSuccess(t("admin.applyPartial"));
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

// The DNS check is a module of its own now: entering it runs the check once
// (a table that waits for "re-run" would open empty — the cert page's DNS
// table loads on entry too). The header action re-runs it at will, and a
// failed check stays retryable because only a landed report counts as run.
watch([activeModule, adminOk], ([mod, ok]) => {
  if (ok && mod === "dns" && dns.value === null && !dnsLoading.value) void runDns();
}, { immediate: true });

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

        <template v-else>
          <HkPageHeader class="ay-card-col" :title="t('users.advanced')" />
          <HkCardList class="ay-card-col">
            <HkListRow :icon="FileBraces" icon-tone="muted" :title="t('admin.state')" :subtitle="t('users.advancedHint')">
              <template #trailing>
                <HkSwitch
                  :model-value="showAdvanced"
                  :aria-label="t('admin.state')"
                  @update:model-value="(v: boolean) => { showAdvanced = v; if (v) void loadAll(); }"
                />
              </template>
            </HkListRow>
            <div v-if="showAdvanced" class="ay-row-editor">
              <HkInput v-model="stateText" type="textarea" :rows="18" :spellcheck="false" />
              <div class="ay-row-editor-actions">
                <HkButton :disabled="busy" @click="saveState">{{ t("admin.save") }}</HkButton>
                <HkButton variant="ghost" :disabled="busy" @click="apply">{{ t("admin.apply") }}</HkButton>
              </div>
            </div>
          </HkCardList>
        </template>
      </template>
    </template>

    <template v-if="adminOk" #dockBottom>
      <HkDockBar anchor="plane" surface="glass">
        <HkPillToggleGroup
          :label="t('admin.modules')"
          :options="moduleOptions"
          :selected="moduleSelected"
          @toggle="onModuleToggle"
        />
      </HkDockBar>
    </template>
  </HkScrollContainer>
</template>

<style scoped>
/* Card-list module: the card-list width (lists are not tables). The page
   header joins the same centered column, so the title keeps the list's
   left edge. */

/* Inline editor expanded under its list row: the row's own side inset and
   the hairline that separates list rows. */
.ay-row-editor {
  display: flex;
  flex-direction: column;
  gap: var(--space-12, 0.75rem);
  padding: var(--space-12, 0.75rem) var(--space-16, 1rem);
  border-top: 1px solid rgb(var(--color-border) / 10%);
}
.ay-row-editor-actions { display: flex; gap: 10px; }
</style>
