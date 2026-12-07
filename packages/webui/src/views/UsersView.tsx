import { computed, defineComponent, onMounted, ref, watch } from "vue";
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
  HkPopupSelect,
  HkListRow,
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
  groupsOf,
  isGroupUplifted,
  roleOf,
  type AccountRole,
  type GroupGrant,
  type RbacGroupView,
} from "../lib/rbac";
import { useAuthority } from "../lib/authority";

import "./UsersView.scss";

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
  return t(
    role === "admin" ? "users.roleAdmin" : role === "auditor" ? "users.roleAuditor" : "users.roleUser",
  );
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

/** The password field's shape for the create/reset windows. */
interface AccountDraft {
  address: string;
  display_name: string;
  password: string;
  confirm: string;
  quota_mib: string;
  role: AccountRole;
}

interface DomainDraft {
  name: string;
  catch_all: string;
  enabled: boolean;
}

/**
 * HkAdminTablePage's header takes `icon` and nothing about its tone, so
 * `icon-tone="muted"` — the value the `.vue` SFC passed and Vue kept on
 * the component's root as a fall-through attribute — has no prop to bind
 * to. The JSX transform refuses to type it (TS2322) precisely because it
 * is a prop the component does not declare, so the attribute rides an
 * explicit passthrough type instead: the render tree keeps the attribute
 * the SFC emitted, and nothing here silently drops it.
 *
 * The cast lives in ONE place so a reader sees the whole anomaly: if
 * HkAdminTablePage grows an `iconTone` prop, this helper becomes the one
 * line to delete.
 *
 * `sections` rides the same helper for the same reason: the `.vue` SFC
 * passed `:sections="domainSections"` to build the domain table's
 * group bands, but HkAdminTablePage declares no `sections` prop — its
 * `sections` support lives one level down, on HkTable (which the page
 * renders internally with its own prop list, so the attribute never
 * reached it). That made the attribute's only observable effect the
 * grouping it does NOT do; keeping it here preserves the SFC's exact
 * argument set, and making it real is a hikari-side capability, not
 * this conversion's.
 */
type TablePageWithIconTone = { iconTone?: "muted"; sections?: HkTableSection[] };

/**
 * `maxlength` on the group-name fields. HkInput declares no such prop, but
 * it SPREADS undeclared attrs onto the DOM input (`filteredAttrs`), so the
 * SFC's `:maxlength="64"` really did cap the field — a working attribute
 * the type checker refuses only because hikari has not re-declared it.
 */
type InputWithMaxlength = { maxlength?: number };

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

/** The users (admin) page — three modules behind one route segment: the
 *  accounts roster, the domains roster and the DNS check report. The
 *  header `+` mints an account or adds a domain; every row's `⋯` opens that
 *  entity's manage window, whose footer carries the commands. */
export default defineComponent({
  name: "UsersView",
  setup() {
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

    /** The session's own authority rides the shared composable (the same
     *  helper the three net pages use); `adminOk` keeps its name as the
     *  "may open this page" gate — an auditor may open it, read-only. */
    const { authority } = useAuthority();
    /** Whether THIS caller may write anything: the session's own authority is
     *  admin (the server grades every channel; the UI mirrors it). */
    const canAdmin = computed(() => authority.value === "admin");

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
    watch(
      [activeModule, adminOk],
      ([mod, ok]) => {
        if (ok && mod === "dns" && dns.value === null && !dnsLoading.value) void runDns();
      },
      { immediate: true },
    );

    // ── the create window (the header "+") ────────────────────────────────
    // One plus, labelled by the module on stage: the accounts module mints an
    // account, the domains module adds a domain, the dns module has no create
    // (the plus hides). The FORM lives in the page's HkAdaptiveDialog — the
    // 2026-12-01 ruling — nothing expands in the page body.

    const emptyAccountDraft = (): AccountDraft => ({
      address: "",
      display_name: "",
      password: "",
      confirm: "",
      quota_mib: "",
      role: "user",
    });
    const emptyDomainDraft = (): DomainDraft => ({ name: "", catch_all: "", enabled: true });

    const createOpen = ref(false);
    const createBusy = ref(false);
    const createError = ref("");
    const accountDraft = ref<AccountDraft>(emptyAccountDraft());
    const domainDraft = ref<DomainDraft>(emptyDomainDraft());
    const groupDraft = ref<{ name: string; grant: GroupGrant }>({ name: "", grant: "user" });

    usePageCreateAction({
      label: () =>
        activeModule.value === "domains"
          ? t("users.addDomain")
          : activeModule.value === "groups"
            ? t("users.addGroup")
            : t("users.addAccount"),
      onCreate: () => {
        createError.value = "";
        accountDraft.value = emptyAccountDraft();
        domainDraft.value = emptyDomainDraft();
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
        const result = await rpc.call("admin.accounts.setPassword", {
          address: target.address,
          password: resetDraft.value.password,
        });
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

    const domainEditDraft = ref({ catch_all: "", enabled: true });
    const domainEditError = ref("");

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

    // ── the groups module's roster + manage window ─────────────────────────
    // One window per the row-action standard: facts and the member picker in
    // the body, the rename / re-grant / delete commands in the footer. The
    // member picker is the ACCOUNT roster as checkboxes; saving writes the
    // group's member set wholesale (`admin.groups.setMembers` is the ONE
    // membership channel — an account-centric editor diffs against it).
    const groupManage = useRowManage<GroupRow>();
    const groupEditDraft = ref<{ name: string; grant: GroupGrant }>({ name: "", grant: "user" });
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
    function groupsLabelOf(row: AccountRow | null): string {
      if (!row) return "—";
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
          await rpc.call("admin.groups.put", {
            id: target.id,
            name,
            grant: groupEditDraft.value.grant,
          });
        }
        const sameSet =
          groupMembersDraft.value.length === target.members.length &&
          groupMembersDraft.value.every((id) => target.members.includes(id));
        if (!sameSet) {
          await rpc.call("admin.groups.setMembers", {
            id: target.id,
            members: [...groupMembersDraft.value],
          });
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
      {
        key: "quota_bytes",
        title: t("users.col.quota"),
        width: "120px",
        align: "right" as const,
        copyable: false,
      },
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
      {
        key: "members",
        title: t("users.col.members"),
        width: "120px",
        align: "right" as const,
        copyable: false,
      },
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

    /** The manage window's body rows read a live row (it may close under
     *  them); the subtitles are the entity's facts, never a stale copy. */
    function accountRow(): AccountRow | null {
      return accountManage.row.value;
    }

    return () => (
      <HkScrollContainer class="ay-page" dockMode="pin">
        {{
          default: () =>
            adminOk.value === false ? (
              <HkSectionCard title={t("admin.lockedTitle")} padded>
                <p class="muted">{t("admin.lockedHint")}</p>
              </HkSectionCard>
            ) : adminOk.value ? (
              <>
                {activeModule.value === "accounts" ? (
                  <HkAdminTablePage
                    title={t("users.accounts")}
                    icon={Users}
                    {...({ iconTone: "muted" } satisfies TablePageWithIconTone)}
                    rows={accounts.value}
                    columns={accountColumns.value}
                    rowKey="address"
                    loading={loading.value}
                    emptyTitle={t("users.noAccounts")}
                    manageable={(row: unknown) => canAdmin.value}
                    onManage={(row: Record<string, unknown>, opener: HTMLElement) =>
                      openAccountManage(row as unknown as AccountRow, opener)
                    }
                  >
                    {{
                      "cell-role": ({ row }: { row: Record<string, unknown> }) => (
                        <div class="ay-role-cell">
                          <HkPopupSelect
                            modelValue={roleOf(row as unknown as AccountRow)}
                            options={ROLE_OPTIONS()}
                            label={t("users.col.role")}
                            hideLabel
                            disabled={busy.value || !canAdmin.value}
                            onUpdate:modelValue={(v: string) =>
                              setRole(row as unknown as AccountRow, v as AccountRole)
                            }
                          />
                          {upliftedOf(row as unknown as AccountRow) ? (
                            <span
                              class="ay-role-uplift"
                              title={t("users.groupBadge", {
                                role: roleLabel(effectiveOf(row as unknown as AccountRow)),
                              })}
                            >
                              ↑ {t("users.groupBadgeShort")}
                            </span>
                          ) : null}
                        </div>
                      ),
                      "cell-quota_bytes": ({ row }: { row: Record<string, unknown> }) => (
                        <>{quotaLabel(Number(row.quota_bytes))}</>
                      ),
                      "cell-display_name": ({ row }: { row: Record<string, unknown> }) => (
                        <>{String(row.display_name || "—")}</>
                      ),
                    }}
                  </HkAdminTablePage>
                ) : activeModule.value === "domains" ? (
                  <HkAdminTablePage
                    title={t("users.domains")}
                    icon={Globe}
                    {...({ iconTone: "muted" } satisfies TablePageWithIconTone)}
                    rows={domains.value}
                    columns={domainColumns.value}
                    {...({ sections: domainSections.value } satisfies TablePageWithIconTone)}
                    rowKey="name"
                    loading={loading.value}
                    emptyTitle={t("users.noDomains")}
                    manageable={(row: unknown) => canAdmin.value}
                    onManage={(row: Record<string, unknown>, opener: HTMLElement) =>
                      openDomainManage(row as unknown as DomainRow, opener)
                    }
                  >
                    {{
                      "cell-catch_all": ({ row }: { row: Record<string, unknown> }) => (
                        <span class="muted">{String(row.catch_all || "—")}</span>
                      ),
                      "cell-enabled": ({ row }: { row: Record<string, unknown> }) => (
                        <HkBadge variant={row.enabled ? "success" : "muted"}>
                          {row.enabled ? t("users.enabled") : t("users.disabled")}
                        </HkBadge>
                      ),
                    }}
                  </HkAdminTablePage>
                ) : activeModule.value === "dns" ? (
                  <HkAdminTablePage
                    title={t("admin.dns")}
                    icon={Globe}
                    {...({ iconTone: "muted" } satisfies TablePageWithIconTone)}
                    rows={dnsRows.value}
                    columns={dnsColumns.value}
                    rowKey="check"
                    loading={dnsLoading.value}
                    error={dnsError.value}
                    emptyTitle={t("admin.dns")}
                  >
                    {{
                      actions: () => (
                        <HkButton
                          variant="ghost"
                          size="sm"
                          loading={dnsLoading.value}
                          onClick={() => runDns()}
                        >
                          {t("admin.rerun")}
                        </HkButton>
                      ),
                      "cell-status": ({ row }: { row: Record<string, unknown> }) => (
                        <HkBadge variant={badgeOf(String(row.status))}>{String(row.status)}</HkBadge>
                      ),
                      "cell-detail": ({ row }: { row: Record<string, unknown> }) => (
                        <span class="muted">{String(row.detail)}</span>
                      ),
                    }}
                  </HkAdminTablePage>
                ) : activeModule.value === "groups" ? (
                  <HkAdminTablePage
                    title={t("users.groups")}
                    icon={Users}
                    rows={groups.value}
                    columns={groupColumns.value}
                    rowKey="id"
                    loading={loading.value}
                    emptyTitle={t("users.noGroups")}
                    manageable={(row: unknown) => canAdmin.value}
                    {...({ iconTone: "muted" } satisfies TablePageWithIconTone)}
                    onManage={(row: Record<string, unknown>, opener: HTMLElement) =>
                      openGroupManage(row as unknown as GroupRow, opener)
                    }
                  >
                    {{
                      "cell-grant": ({ row }: { row: Record<string, unknown> }) => (
                        <>
                          {row.grant === "auditor"
                            ? t("users.grantAuditor")
                            : t("users.grantUser")}
                        </>
                      ),
                      "cell-members": ({ row }: { row: Record<string, unknown> }) => (
                        <>{(row.members as unknown[] | undefined)?.length ?? 0}</>
                      ),
                    }}
                  </HkAdminTablePage>
                ) : null}

                {/* The create window: the header "+" opens it; the form lives
                    here, never in the page body. */}
                <HkAdaptiveDialog
                  modelValue={createOpen.value}
                  title={
                    activeModule.value === "domains"
                      ? t("users.addDomain")
                      : activeModule.value === "groups"
                        ? t("users.addGroup")
                        : t("users.addAccount")
                  }
                  width="30rem"
                  onUpdate:modelValue={(v: boolean) => (createOpen.value = v)}
                >
                  {{
                    default: () =>
                      activeModule.value === "domains" ? (
                        <div class="ay-dialog-form">
                          <HkInput
                            modelValue={domainDraft.value.name}
                            label={t("users.col.domain")}
                            placeholder="example.com"
                            onUpdate:modelValue={(v: string) => (domainDraft.value.name = v)}
                          />
                          <HkInput
                            modelValue={domainDraft.value.catch_all}
                            label={t("users.col.catchAll")}
                            placeholder={t("users.catchAllPlaceholder")}
                            onUpdate:modelValue={(v: string) => (domainDraft.value.catch_all = v)}
                          />
                          <div class="ay-dialog-row">
                            <span>{t("users.col.enabled")}</span>
                            <HkSwitch
                              modelValue={domainDraft.value.enabled}
                              ariaLabel={t("users.col.enabled")}
                              onUpdate:modelValue={(v: boolean) =>
                                (domainDraft.value.enabled = v)
                              }
                            />
                          </div>
                          {createError.value ? (
                            <p class="ay-dialog-error">{createError.value}</p>
                          ) : null}
                        </div>
                      ) : activeModule.value === "groups" ? (
                        <div class="ay-dialog-form">
                          <HkInput
                            modelValue={groupDraft.value.name}
                            label={t("users.groupName")}
                            {...({ maxlength: 64 } satisfies InputWithMaxlength)}
                            onUpdate:modelValue={(v: string) => (groupDraft.value.name = v)}
                          />
                          <div class="ay-dialog-row">
                            <span>{t("users.groupGrant")}</span>
                            <HkPopupSelect
                              modelValue={groupDraft.value.grant}
                              options={GRANT_OPTIONS()}
                              label={t("users.groupGrant")}
                              hideLabel
                              onUpdate:modelValue={(v: string) =>
                                (groupDraft.value.grant = v as GroupGrant)
                              }
                            />
                          </div>
                          {createError.value ? (
                            <p class="ay-dialog-error">{createError.value}</p>
                          ) : null}
                        </div>
                      ) : (
                        <div class="ay-dialog-form">
                          <HkInput
                            modelValue={accountDraft.value.address}
                            label={t("users.col.address")}
                            placeholder="you@example.com"
                            onUpdate:modelValue={(v: string) => (accountDraft.value.address = v)}
                          />
                          <HkInput
                            modelValue={accountDraft.value.display_name}
                            label={t("users.col.name")}
                            onUpdate:modelValue={(v: string) =>
                              (accountDraft.value.display_name = v)
                            }
                          />
                          <HkInput
                            modelValue={accountDraft.value.password}
                            type="password"
                            label={t("users.newPassword")}
                            hint={t("account.passwordShort")}
                            onUpdate:modelValue={(v: string) => (accountDraft.value.password = v)}
                          />
                          <HkInput
                            modelValue={accountDraft.value.confirm}
                            type="password"
                            label={t("users.confirmPassword")}
                            onUpdate:modelValue={(v: string) => (accountDraft.value.confirm = v)}
                          />
                          <HkInput
                            modelValue={accountDraft.value.quota_mib}
                            type="number"
                            label={t("users.quotaMib")}
                            hint={t("users.quotaHint")}
                            onUpdate:modelValue={(v: string) => (accountDraft.value.quota_mib = v)}
                          />
                          <div class="ay-dialog-row">
                            <span>{t("users.col.role")}</span>
                            <HkPopupSelect
                              modelValue={accountDraft.value.role}
                              options={ROLE_OPTIONS()}
                              label={t("users.col.role")}
                              hideLabel
                              disabled={!canAdmin.value}
                              onUpdate:modelValue={(v: string) =>
                                (accountDraft.value.role = v as AccountRole)
                              }
                            />
                          </div>
                          {createError.value ? (
                            <p class="ay-dialog-error">{createError.value}</p>
                          ) : null}
                        </div>
                      ),
                    footer: () => (
                      <>
                        <HkButton
                          variant="ghost"
                          disabled={createBusy.value}
                          onClick={() => (createOpen.value = false)}
                        >
                          {t("admin.cancel")}
                        </HkButton>
                        <HkButton
                          variant="primary"
                          loading={createBusy.value}
                          onClick={() => submitCreate()}
                        >
                          {activeModule.value === "domains"
                            ? t("users.addDomain")
                            : activeModule.value === "groups"
                              ? t("users.addGroup")
                              : t("users.addAccount")}
                        </HkButton>
                      </>
                    ),
                  }}
                </HkAdaptiveDialog>

                {/* The account's manage window: identity facts in the body, the
                    one command (reset password) in the footer. */}
                <HkAdaptiveDialog
                  modelValue={accountManage.open.value}
                  title={t("users.manageAccount")}
                  width="28rem"
                  onUpdate:modelValue={(v: boolean) => {
                    if (!v) accountManage.close();
                  }}
                >
                  {{
                    default: () => (
                      <>
                      <HkCardList>
                        <HkListRow
                          title={t("users.col.name")}
                          subtitle={accountRow()?.display_name || "—"}
                        />
                        <HkListRow
                          title={t("users.col.quota")}
                          subtitle={quotaLabel(Number(accountRow()?.quota_bytes ?? 0))}
                        />
                        <HkListRow
                          title={t("users.col.role")}
                          subtitle={roleLabel(accountRow()?.role ?? "user")}
                        />
                        <HkListRow
                          title={t("users.memberOf")}
                          subtitle={groupsLabelOf(accountRow())}
                        />
                      </HkCardList>
                      {/* The membership editor: the account's groups, checkbox-
                          per group. An admin saves the diff through the group
                          channel; an auditor sees it disabled (every write the
                          server refuses). */}
                      <div
                        class={["ay-dialog-form", !canAdmin.value ? "ay-dialog-disabled" : ""]}
                      >
                        <p class="ay-dialog-entity">{t("users.memberOf")}</p>
                        {groups.value.map((group) => (
                          <label class="ay-dialog-row" key={group.id}>
                            <span>{group.name}</span>
                            <HkCheckbox
                              modelValue={accountGroupsDraft.value.includes(group.id)}
                              disabled={!canAdmin.value}
                              onUpdate:modelValue={() => toggleAccountGroup(group.id)}
                            />
                          </label>
                        ))}
                      </div>
                      </>
                    ),
                    footer: () => (
                      <>
                        <HkButton
                          variant="primary"
                          disabled={busy.value || !canAdmin.value}
                          onClick={() => saveAccountGroups()}
                        >
                          {t("users.saveMembership")}
                        </HkButton>
                        <HkButton
                          variant="primary"
                          disabled={busy.value || !canAdmin.value}
                          onClick={() => openReset()}
                        >
                          {t("users.resetPassword")}
                        </HkButton>
                        <HkButton
                          variant="ghost"
                          disabled={busy.value}
                          onClick={() => accountManage.close()}
                        >
                          {t("admin.cancel")}
                        </HkButton>
                      </>
                    ),
                  }}
                </HkAdaptiveDialog>

                {/* The password-reset window (opened from the manage window). */}
                <HkAdaptiveDialog
                  modelValue={resetOpen.value}
                  title={t("users.resetPassword")}
                  width="28rem"
                  onUpdate:modelValue={(v: boolean) => (resetOpen.value = v)}
                >
                  {{
                    default: () => (
                      <div class="ay-dialog-form">
                        <p class="ay-dialog-entity">{accountRow()?.address}</p>
                        <HkInput
                          modelValue={resetDraft.value.password}
                          type="password"
                          label={t("users.newPassword")}
                          hint={t("account.passwordShort")}
                          onUpdate:modelValue={(v: string) => (resetDraft.value.password = v)}
                        />
                        <HkInput
                          modelValue={resetDraft.value.confirm}
                          type="password"
                          label={t("users.confirmPassword")}
                          onUpdate:modelValue={(v: string) => (resetDraft.value.confirm = v)}
                        />
                        {resetError.value ? (
                          <p class="ay-dialog-error">{resetError.value}</p>
                        ) : null}
                      </div>
                    ),
                    footer: () => (
                      <>
                        <HkButton
                          variant="ghost"
                          disabled={busy.value}
                          onClick={() => (resetOpen.value = false)}
                        >
                          {t("admin.cancel")}
                        </HkButton>
                        <HkButton
                          variant="primary"
                          loading={busy.value}
                          onClick={() => submitReset()}
                        >
                          {t("users.resetPassword")}
                        </HkButton>
                      </>
                    ),
                  }}
                </HkAdaptiveDialog>

                {/* The group's manage window: rename + re-grant + the member
                    picker in the body; delete, cancel and save in the footer. */}
                <HkAdaptiveDialog
                  modelValue={groupManage.open.value}
                  title={t("users.manageGroup")}
                  width="28rem"
                  onUpdate:modelValue={(v: boolean) => {
                    if (!v) groupManage.close();
                  }}
                >
                  {{
                    default: () => (
                      <div class="ay-dialog-form">
                        <p class="ay-dialog-entity">{groupManage.row.value?.name}</p>
                        <HkInput
                          modelValue={groupEditDraft.value.name}
                          label={t("users.groupName")}
                          {...({ maxlength: 64 } satisfies InputWithMaxlength)}
                          disabled={!canAdmin.value}
                          onUpdate:modelValue={(v: string) => (groupEditDraft.value.name = v)}
                        />
                        <div class="ay-dialog-row">
                          <span>{t("users.groupGrant")}</span>
                          <HkPopupSelect
                            modelValue={groupEditDraft.value.grant}
                            options={GRANT_OPTIONS()}
                            label={t("users.groupGrant")}
                            hideLabel
                            disabled={!canAdmin.value}
                            onUpdate:modelValue={(v: string) =>
                              (groupEditDraft.value.grant = v as GroupGrant)
                            }
                          />
                        </div>
                        <p class="ay-dialog-entity">{t("users.col.members")}</p>
                        {accounts.value.map((account) => (
                          <label class="ay-dialog-row" key={account.id}>
                            <span>
                              {account.display_name || account.address}{" "}
                              <span class="muted">{account.address}</span>
                            </span>
                            <HkCheckbox
                              modelValue={groupMembersDraft.value.includes(account.id)}
                              disabled={!canAdmin.value}
                              onUpdate:modelValue={() => toggleGroupMember(account.id)}
                            />
                          </label>
                        ))}
                        {groupEditError.value ? (
                          <p class="ay-dialog-error">{groupEditError.value}</p>
                        ) : null}
                      </div>
                    ),
                    footer: () => (
                      <>
                        <HkButton
                          variant="danger"
                          disabled={busy.value || !canAdmin.value}
                          onClick={() => deleteGroup()}
                        >
                          {t("users.deleteGroup")}
                        </HkButton>
                        <HkButton
                          variant="ghost"
                          disabled={busy.value}
                          onClick={() => groupManage.close()}
                        >
                          {t("admin.cancel")}
                        </HkButton>
                        <HkButton
                          variant="primary"
                          loading={busy.value}
                          disabled={!canAdmin.value}
                          onClick={() => saveGroupEdit()}
                        >
                          {t("admin.edit")}
                        </HkButton>
                      </>
                    ),
                  }}
                </HkAdaptiveDialog>

                {/* The domain's manage window: name (the key, fixed) + the two
                    editable fields in the body; delete and save in the footer. */}
                <HkAdaptiveDialog
                  modelValue={domainManage.open.value}
                  title={t("users.manageDomain")}
                  width="28rem"
                  onUpdate:modelValue={(v: boolean) => {
                    if (!v) domainManage.close();
                  }}
                >
                  {{
                    default: () => (
                      <div class="ay-dialog-form">
                        <p class="ay-dialog-entity">{domainManage.row.value?.name}</p>
                        <HkInput
                          modelValue={domainEditDraft.value.catch_all}
                          label={t("users.col.catchAll")}
                          placeholder={t("users.catchAllPlaceholder")}
                          disabled={!canAdmin.value}
                          onUpdate:modelValue={(v: string) => (domainEditDraft.value.catch_all = v)}
                        />
                        <div class="ay-dialog-row">
                          <span>{t("users.col.enabled")}</span>
                          <HkSwitch
                            modelValue={domainEditDraft.value.enabled}
                            disabled={!canAdmin.value}
                            ariaLabel={t("users.col.enabled")}
                            onUpdate:modelValue={(v: boolean) =>
                              (domainEditDraft.value.enabled = v)
                            }
                          />
                        </div>
                        {domainEditError.value ? (
                          <p class="ay-dialog-error">{domainEditError.value}</p>
                        ) : null}
                      </div>
                    ),
                    footer: () => (
                      <>
                        <HkButton
                          variant="danger"
                          disabled={busy.value || !canAdmin.value}
                          onClick={() => submitDomainDelete()}
                        >
                          {t("users.deleteDomain")}
                        </HkButton>
                        <HkButton
                          variant="ghost"
                          disabled={busy.value}
                          onClick={() => domainManage.close()}
                        >
                          {t("admin.cancel")}
                        </HkButton>
                        <HkButton
                          variant="primary"
                          loading={busy.value}
                          disabled={!canAdmin.value}
                          onClick={() => submitDomainEdit()}
                        >
                          {t("admin.edit")}
                        </HkButton>
                      </>
                    ),
                  }}
                </HkAdaptiveDialog>
              </>
            ) : null,
        }}
      </HkScrollContainer>
    );
  },
});
