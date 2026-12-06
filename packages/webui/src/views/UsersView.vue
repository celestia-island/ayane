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
  HkCheckbox,
  HkInput,
  HkListRow,
  HkPopupSelect,
  HkScrollContainer,
  HkSectionCard,
  HkSwitch,
  type BadgeVariant,
  type HkPopupSelectOption,
  type HkTableSection,
} from "@celestia-island/hikari";

import { rpc } from "../lib/rpc";
import { localizeError, t } from "../lib/i18n";
import { toastError, toastSuccess } from "../lib/toast";
import { usePageCreateAction } from "../lib/pageChrome";
import {
  authorityOf,
  isGroupUplifted,
  roleOf,
  groupsOf,
  type AccountRole,
  type GroupGrant,
  type RbacGroupView,
} from "../lib/rbac";
import { useAuthority } from "../lib/authority";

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
  role: AccountRole;
  admin: boolean;
}

interface GroupRow {
  id: string;
  name: string;
  grant: GroupGrant;
  members: string[];
}

/** The role dropdown's three tiers, in ladder order. The labels ride the
 *  i18n table; the VALUES are the server's wire vocabulary verbatim. */
const ROLE_OPTIONS = (): HkPopupSelectOption[] => [
  { value: "user", label: t("users.roleUser") },
  { value: "auditor", label: t("users.roleAuditor") },
  { value: "admin", label: t("users.roleAdmin") },
];

const GRANT_OPTIONS = (): HkPopupSelectOption[] => [
  { value: "user", label: t("users.grantUser") },
  { value: "auditor", label: t("users.grantAuditor") },
];

/** The tier's display label — one source for the dropdown, the manage
 *  window's subtitle and the uplift badge's title. */
function roleLabel(role: AccountRole): string {
  return t(role === "admin" ? "users.roleAdmin" : role === "auditor" ? "users.roleAuditor" : "users.roleUser");
}

interface DomainRow {
  name: string;
  catch_all: string | null;
  enabled: boolean;
}

/** The page's four modules — the footer switcher's pills and the route
 *  segment behind each one (`/admin/<module>`). The old raw desired-state
 *  JSON editor is gone (every operation it carried has a real surface),
 *  and the 2026-12-06 RBAC wave adds the groups roster: the configured
 *  user groups the role ladder lifts members with. */
const MODULES = ["accounts", "domains", "dns", "groups"] as const;
type Module = (typeof MODULES)[number];

function isModule(value: unknown): value is Module {
  return typeof value === "string" && (MODULES as readonly string[]).includes(value);
}

const adminOk = ref<boolean | null>(null);
const accounts = ref<AccountRow[]>([]);
const domains = ref<DomainRow[]>([]);
const groups = ref<GroupRow[]>([]);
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
  // The authority itself is the composable's probe; this mount only
  // derives the page gate and loads the roster when the caller may read.
  try {
    const who = await rpc.call<{ admin: boolean; authority?: "user" | "auditor" | "admin" }>(
      "session.whoami",
    );
    const level = who.authority ?? (who.admin ? "admin" : "user");
    adminOk.value = level !== "user";
    if (adminOk.value) await loadAll();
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
      groups?: GroupRow[];
    }>("admin.state.get");
    accounts.value = state.accounts ?? [];
    domains.value = state.domains ?? [];
    groups.value = state.groups ?? [];
  } catch (e) {
    toastError(e);
  }
}

/** Set an account's role (the ladder: user / auditor / admin). A role
 *  change is not a credential change, so it rides its own RPC (the
 *  whole-state PUT would demand every password); the authority is read
 *  live, so it applies to sessions already open. Admin-only: an auditor
 *  sees the dropdown disabled (the server refuses the write anyway). */
async function setRole(row: AccountRow, next: AccountRole): Promise<void> {
  busy.value = true;
  try {
    const reply = await rpc.call<{ saved: boolean; role: AccountRole }>(
      "admin.accounts.setRole",
      { address: row.address, role: next },
    );
    row.role = reply.role;
    row.admin = next === "admin";
    toastSuccess(t("users.adminSaved"));
  } catch (e) {
    toastError(e);
  } finally {
    busy.value = false;
  }
}

/** Whether THIS caller may write anything: the session's own authority is
 *  admin (the server grades every channel; the UI mirrors it). */
const canAdmin = computed(() => authority.value === "admin");

/** The session's own authority rides the shared composable (the same
 *  helper the three net pages use); `adminOk` keeps its name as the
 *  "may open this page" gate — an auditor may open it, read-only. */
const { authority } = useAuthority();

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
const accountDraft = ref({
  address: "",
  display_name: "",
  password: "",
  confirm: "",
  quota_mib: "",
  role: "user" as AccountRole,
});
const domainDraft = ref({ name: "", catch_all: "", enabled: true });
const groupDraft = ref({ name: "", grant: "user" as GroupGrant });

usePageCreateAction({
  label: () =>
    activeModule.value === "domains"
      ? t("users.addDomain")
      : activeModule.value === "groups"
        ? t("users.addGroup")
        : t("users.addAccount"),
  onCreate: () => {
    createError.value = "";
    accountDraft.value = { address: "", display_name: "", password: "", confirm: "", quota_mib: "", role: "user" };
    domainDraft.value = { name: "", catch_all: "", enabled: true };
    groupDraft.value = { name: "", grant: "user" };
    createOpen.value = true;
  },
  disabled: busy,
  // Creating anything (an account, a domain, a GROUP) is a write: an
  // auditor gets no "+" at all — the server refuses the RPC regardless,
  // but the button must not pose.
  visible: () => activeModule.value !== "dns" && canAdmin.value,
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
    } else if (activeModule.value === "groups") {
      if (!groupDraft.value.name.trim()) {
        createError.value = t("users.groupNameRequired");
        return;
      }
      result = await rpc.call("admin.groups.put", {
        name: groupDraft.value.name.trim(),
        grant: groupDraft.value.grant,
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
        role: accountDraft.value.role,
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
    if (isSessionDeath(e)) {
      domainManage.close();
    } else {
      domainEditError.value = errText(e);
    }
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

// ── the groups module's roster + manage window ─────────────────────────
// One window per the row-action standard: facts and the member picker in
// the body, the rename / re-grant / delete commands in the footer. The
// member picker is the ACCOUNT roster as checkboxes; saving writes the
// group's member set wholesale (`admin.groups.setMembers` is the ONE
// membership channel — an account-centric editor diffs against it).
const groupManage = useRowManage<GroupRow>();
const groupEditDraft = ref({ name: "", grant: "user" as GroupGrant });
const groupMembersDraft = ref<string[]>([]);
const groupEditError = ref("");

function openGroupManage(target: GroupRow, opener?: HTMLElement): void {
  groupEditDraft.value = { name: target.name, grant: target.grant };
  groupMembersDraft.value = [...target.members];
  groupEditError.value = "";
  groupManage.openForRow(target, opener);
}

function toggleGroupMember(id: string): void {
  const list = groupMembersDraft.value;
  const at = list.indexOf(id);
  if (at >= 0) list.splice(at, 1);
  else list.push(id);
}

/** The per-account effective authority for the accounts table: the role
 *  lifted by the CURRENT group roster (the same math the server runs at
 *  gate time — here it only draws the badge). */
function effectiveOf(row: AccountRow) {
  return authorityOf(row, groups.value as RbacGroupView[]);
}

function upliftedOf(row: AccountRow): boolean {
  return isGroupUplifted(row, groups.value as RbacGroupView[]);
}

/** The groups the account belongs to (labels for the manage window). */
function groupsLabelOf(row: AccountRow): string {
  const names = groupsOf(row.id, groups.value as RbacGroupView[]).map((group) => group.name);
  return names.length ? names.join(", ") : "—";
}

async function saveGroupEdit(): Promise<void> {
  const target = groupManage.row.value;
  if (!target || busy.value) return;
  const name = groupEditDraft.value.name.trim();
  if (!name) {
    groupEditError.value = t("users.groupNameRequired");
    return;
  }
  busy.value = true;
  groupEditError.value = "";
  try {
    const changedName = name !== target.name;
    const changedGrant = groupEditDraft.value.grant !== target.grant;
    if (changedName || changedGrant) {
      await rpc.call("admin.groups.put", { id: target.id, name, grant: groupEditDraft.value.grant });
    }
    const sameSet =
      groupMembersDraft.value.length === target.members.length &&
      groupMembersDraft.value.every((id) => target.members.includes(id));
    if (!sameSet) {
      await rpc.call("admin.groups.setMembers", { id: target.id, members: [...groupMembersDraft.value] });
    }
    groupManage.close();
    toastApplied({ applied: { reloaded: [{ ok: true }] } });
    await loadAll();
  } catch (e) {
    if (isSessionDeath(e)) {
      groupManage.close();
    } else {
      groupEditError.value = errText(e);
    }
  } finally {
    busy.value = false;
  }
}

async function deleteGroup(): Promise<void> {
  const target = groupManage.row.value;
  if (!target || busy.value) return;
  busy.value = true;
  try {
    await rpc.call("admin.groups.delete", { id: target.id });
    groupManage.close();
    toastSuccess(t("users.groupDeleted"));
    await loadAll();
  } catch (e) {
    if (isSessionDeath(e)) {
      groupManage.close();
    } else {
      groupEditError.value = errText(e);
      groupManage.open.value = true;
    }
  } finally {
    busy.value = false;
  }
}

/** The account manage window's membership editor: the group checkboxes
 *  the picker starts with, saved as a diff of setMembers calls (one per
 *  changed group — the channel is group-centric by design). */
const accountGroupsDraft = ref<string[]>([]);

function openAccountManage(target: AccountRow, opener?: HTMLElement): void {
  accountGroupsDraft.value = groupsOf(target.id, groups.value as RbacGroupView[]).map((g) => g.id);
  accountManage.openForRow(target, opener);
}

function toggleAccountGroup(groupId: string): void {
  const list = accountGroupsDraft.value;
  const at = list.indexOf(groupId);
  if (at >= 0) list.splice(at, 1);
  else list.push(groupId);
}

async function saveAccountGroups(): Promise<void> {
  const target = accountManage.row.value;
  if (!target || busy.value) return;
  busy.value = true;
  try {
    for (const group of groups.value as RbacGroupView[]) {
      const had = group.members.includes(target.id);
      const want = accountGroupsDraft.value.includes(group.id);
      if (had === want) continue;
      const members = want
        ? [...group.members, target.id]
        : group.members.filter((id) => id !== target.id);
      await rpc.call("admin.groups.setMembers", { id: group.id, members });
    }
    accountManage.close();
    toastApplied({ applied: { reloaded: [{ ok: true }] } });
    await loadAll();
  } catch (e) {
    if (isSessionDeath(e)) {
      accountManage.close();
    } else {
      toastError(e);
    }
  } finally {
    busy.value = false;
  }
}

function openDomainManage(target: DomainRow, opener?: HTMLElement): void {
  domainEditDraft.value = { catch_all: target.catch_all ?? "", enabled: target.enabled };
  domainEditError.value = "";
  domainManage.openForRow(target, opener);
}

const accountColumns = computed(() => [
  { key: "address", title: t("users.col.address") },
  { key: "display_name", title: t("users.col.name") },
  { key: "quota_bytes", title: t("users.col.quota"), width: "120px", align: "right" as const, copyable: false },
  { key: "role", title: t("users.col.role"), width: "150px", copyable: false },
]);

const domainColumns = computed(() => [
  { key: "name", title: t("users.col.domain") },
  { key: "catch_all", title: t("users.col.catchAll") },
  { key: "enabled", title: t("users.col.enabled"), width: "100px", copyable: false },
]);

const domainSections = computed<HkTableSection[]>(() => [
  { key: "domains", rows: domains.value },
]);

const groupColumns = computed(() => [
  { key: "name", title: t("users.groupName") },
  { key: "grant", title: t("users.col.grant"), width: "160px" },
  { key: "members", title: t("users.col.members"), width: "120px", align: "right" as const, copyable: false },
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
          @manage="(row, opener) => openAccountManage(row as unknown as AccountRow, opener as HTMLElement)"
        >
          <template #cell-role="{ row }">
            <div class="ay-role-cell">
              <HkPopupSelect
                :model-value="roleOf(row)"
                :options="ROLE_OPTIONS()"
                :label="t('users.col.role')"
                hide-label
                :disabled="busy || !canAdmin"
                @update:model-value="(v: string) => setRole(row, v as AccountRole)"
              />
              <span
                v-if="upliftedOf(row)"
                class="ay-role-uplift"
                :title="t('users.groupBadge', { role: roleLabel(effectiveOf(row)) })"
              >
                ↑ {{ t("users.groupBadgeShort") }}
              </span>
            </div>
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

        <HkAdminTablePage
          v-else-if="activeModule === 'groups'"
          :title="t('users.groups')"
          :icon="Users"
          icon-tone="muted"
          :rows="groups"
          :columns="groupColumns"
          row-key="id"
          :loading="loading"
          :empty-title="t('users.noGroups')"
          manageable
          @manage="(row, opener) => openGroupManage(row as unknown as GroupRow, opener as HTMLElement)"
        >
          <template #cell-grant="{ row }">
            {{ row.grant === "auditor" ? t("users.grantAuditor") : t("users.grantUser") }}
          </template>
          <template #cell-members="{ row }">
            {{ row.members.length }}
          </template>
        </HkAdminTablePage>

        <!-- The create window: the header "+" opens it; the form lives here,
         never in the page body. -->
    <HkAdaptiveDialog v-model="createOpen" :title="activeModule === 'domains' ? t('users.addDomain') : activeModule === 'groups' ? t('users.addGroup') : t('users.addAccount')" width="30rem">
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
      <div v-else-if="activeModule === 'groups'" class="ay-dialog-form">
        <HkInput v-model="groupDraft.name" :label="t('users.groupName')" :maxlength="64" />
        <div class="ay-dialog-row">
          <span>{{ t("users.groupGrant") }}</span>
          <HkPopupSelect
            v-model="groupDraft.grant"
            :options="GRANT_OPTIONS()"
            :label="t('users.groupGrant')"
            hide-label
          />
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
          <HkPopupSelect
            v-model="accountDraft.role"
            :options="ROLE_OPTIONS()"
            :label="t('users.col.role')"
            hide-label
            :disabled="!canAdmin"
          />
        </div>
        <p v-if="createError" class="ay-dialog-error">{{ createError }}</p>
      </div>
      <template #footer>
        <HkButton variant="ghost" :disabled="createBusy" @click="createOpen = false">
          {{ t("admin.cancel") }}
        </HkButton>
        <HkButton variant="primary" :loading="createBusy" @click="submitCreate">
          {{ activeModule === "domains" ? t("users.addDomain") : activeModule === "groups" ? t("users.addGroup") : t("users.addAccount") }}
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
        <HkListRow
          :title="t('users.col.role')"
          :subtitle="roleLabel((accountManage.row.value?.role ?? 'user') as AccountRole)"
        />
        <HkListRow :title="t('users.memberOf')" :subtitle="groupsLabelOf(accountManage.row.value as AccountRow)" />
      </HkCardList>
      <!-- The membership editor: the account's groups, checkbox-per group.
           An admin saves the diff through the group channel; an auditor
           sees it disabled (every write the server refuses). -->
      <div class="ay-dialog-form" :class="{ 'ay-dialog-disabled': !canAdmin }">
        <p class="ay-dialog-entity">{{ t("users.memberOf") }}</p>
        <label v-for="group in (groups as GroupRow[])" :key="group.id" class="ay-dialog-row">
          <span>{{ group.name }}</span>
          <HkCheckbox
            :model-value="accountGroupsDraft.includes(group.id)"
            :disabled="!canAdmin"
            :aria-label="group.name"
            @update:model-value="() => toggleAccountGroup(group.id)"
          />
        </label>
      </div>
      <template #footer>
        <HkButton variant="primary" :disabled="busy || !canAdmin" @click="saveAccountGroups">
          {{ t("users.saveMembership") }}
        </HkButton>
        <HkButton variant="primary" :disabled="busy || !canAdmin" @click="openReset">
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
      <template #footer>
        <HkButton variant="ghost" :disabled="busy" @click="resetOpen = false">
          {{ t("admin.cancel") }}
        </HkButton>
        <HkButton variant="primary" :loading="busy" @click="submitReset">
          {{ t("users.resetPassword") }}
        </HkButton>
      </template>
    </HkAdaptiveDialog>

    <!-- The group's manage window: rename + re-grant + the member picker
         in the body; delete, cancel and save in the footer. -->
    <HkAdaptiveDialog
      :model-value="groupManage.open.value"
      :title="t('users.manageGroup')"
      width="28rem"
      @update:model-value="(v: boolean) => { if (!v) groupManage.close(); }"
    >
      <div class="ay-dialog-form">
        <p class="ay-dialog-entity">{{ groupManage.row.value?.name }}</p>
        <HkInput v-model="groupEditDraft.name" :label="t('users.groupName')" :maxlength="64" :disabled="!canAdmin" />
        <div class="ay-dialog-row">
          <span>{{ t("users.groupGrant") }}</span>
          <HkPopupSelect
            v-model="groupEditDraft.grant"
            :options="GRANT_OPTIONS()"
            :label="t('users.groupGrant')"
            hide-label
            :disabled="!canAdmin"
          />
        </div>
        <p class="ay-dialog-entity">{{ t("users.col.members") }}</p>
        <label v-for="account in accounts" :key="account.id" class="ay-dialog-row">
          <span>{{ account.display_name || account.address }} <span class="muted">{{ account.address }}</span></span>
          <HkCheckbox
            :model-value="groupMembersDraft.includes(account.id)"
            :disabled="!canAdmin"
            :aria-label="account.address"
            @update:model-value="() => toggleGroupMember(account.id)"
          />
        </label>
        <p v-if="groupEditError" class="ay-dialog-error">{{ groupEditError }}</p>
      </div>
      <template #footer>
        <HkButton variant="danger" :disabled="busy || !canAdmin" @click="deleteGroup">
          {{ t("users.deleteGroup") }}
        </HkButton>
        <HkButton variant="ghost" :disabled="busy" @click="groupManage.close()">
          {{ t("admin.cancel") }}
        </HkButton>
        <HkButton variant="primary" :loading="busy" :disabled="!canAdmin" @click="saveGroupEdit">
          {{ t("admin.edit") }}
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
          :disabled="!canAdmin"
        />
        <div class="ay-dialog-row">
          <span>{{ t("users.col.enabled") }}</span>
          <HkSwitch v-model="domainEditDraft.enabled" :disabled="!canAdmin" :aria-label="t('users.col.enabled')" />
        </div>
        <p v-if="domainEditError" class="ay-dialog-error">{{ domainEditError }}</p>
      </div>
      <template #footer>
        <HkButton variant="danger" :disabled="busy || !canAdmin" @click="submitDomainDelete">
          {{ t("users.deleteDomain") }}
        </HkButton>
        <HkButton variant="ghost" :disabled="busy" @click="domainManage.close()">
          {{ t("admin.cancel") }}
        </HkButton>
        <HkButton variant="primary" :loading="busy" :disabled="!canAdmin" @click="submitDomainEdit">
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
.ay-role-cell {
  display: inline-flex;
  align-items: center;
  gap: 0.375rem;
  min-width: 0;
}
.ay-role-uplift {
  font-size: var(--text-xs, 0.75rem);
  color: rgb(var(--color-muted));
  white-space: nowrap;
}
.ay-dialog-disabled {
  opacity: 0.55;
  pointer-events: none;
}
</style>
