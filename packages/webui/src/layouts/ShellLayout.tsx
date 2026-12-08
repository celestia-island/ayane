import {
  computed,
  defineComponent,
  h,
  onBeforeUnmount,
  onMounted,
  provide,
  ref,
  watch,
  type VNode,
} from "vue";
import { RouterView, useRoute, useRouter } from "vue-router";
import { Globe, Mail, PenLine, Plug, ScanSearch, Send, Settings, ShieldAlert, SquarePen, Star, Trash2, UserRound, Users } from "lucide-vue-next";

import {
  HkAboutBody,
  HkAdminHeader,
  HkAdminShell,
  HkConnectionStatus,
  HkHeaderPicker,
  HkIconButton,
  HkMenu,
  HkSelect,
  HkSettingsDialog,
  HkPillToggleGroup,
  HkThemePanelContent,
  HSidebar,
  HK_ENGINE_HEALTH,
  hkParseIdentity,
  scheduleInterval,
  useActionBar,
  setLocale,
  useToast,
  type EngineHealth,
  type HAboutCredit,
  type HAboutLink,
  type HkMenuItem,
  type HkSettingsSection,
  type IntervalHandle,
} from "@celestia-island/hikari";

import logoUrl from "../res/ayane.webp";
import {
  LOCALES,
  locale as appLocale,
  onLocaleChange,
  setAppLocale,
  t,
  type Locale,
} from "../lib/i18n";
import { onSessionRequired, rpc, sessionToken, setSessionToken, type ConnectionState } from "../lib/rpc";
import { MODULE_PAGES, modulePageOf, modulesOf, moduleOf } from "../lib/modules";
import { inboxUnread } from "../lib/mailbox";
import { configIssueCount, refreshConfigHealth } from "../lib/configHealth";
import { unlockRedirect } from "../lib/loginRedirect";
import { usePageChrome } from "../lib/pageChrome";
import {
  currentIdentity,
  identityList,
  loadIdentities,
  setCurrentIdentity,
} from "../lib/identity";
import { useEngineHealth } from "../lib/health";
import { avatarUrl } from "../lib/avatar";

/** Build identity baked by vite (package version + <branch>:<hash7>). */
declare const __AYANE_VERSION__: string;

const LOCALE_LABELS: Record<Locale, string> = {
  en: "English",
  "zh-Hans": "简体中文",
  "zh-Hant": "繁體中文",
  ja: "日本語",
  ko: "한국어",
  de: "Deutsch",
  fr: "Français",
  es: "Español",
  ru: "Русский",
  ar: "العربية",
  pt: "Português",
};

/** The trailing `<branch>:<hash>` token marks a development build (the
 *  family's version-line rule): the branch and commit ARE the dev marker.
 *  Trunk stamps (master / main) carry no pill — the parse is hikari's
 *  hkParseIdentity, the same one the status bar consumes. */
const TRUNK_BRANCHES = new Set(["master", "main"]);

/** The config badge's poll cadence: the audit reads the store, a couple of
 *  files and (per listener) reloads its TLS material — cheap, but not
 *  every-second cheap. */
const HEALTH_POLL_MS = 60_000;

function isDevelopmentStamp(versionLine: string): boolean {
  const stamp = versionLine.trim().split(/\s+/).pop();
  const branch = hkParseIdentity(stamp)?.branch;
  return branch !== undefined && !TRUNK_BRANCHES.has(branch);
}

/** The credits sentence: organization first, author second — the same
 *  anatomy chest's about surface renders (accent names, localized runs). */
function aboutCredits(): HAboutCredit[] {
  return [
    { text: t("about.creditsFrom") },
    { name: "Celestia Island", href: "https://celestia.world", face: "accent" },
    { text: t("about.creditsJoiner") },
    { name: t("about.author"), href: "https://github.com/langyo", face: "accent" },
    { text: t("about.creditsRole") },
  ];
}

const ABOUT_LICENSES: HAboutLink[] = [
  { label: "SySL-1.0", href: "https://sysl.celestia.world" },
];

/** The signed-in shell: HkAdminShell + family admin header (identity face:
 *  avatar menu with identity block, language cascade, account window and
 *  logout) + the 224px sidebar nav (HkMenu) + the full footer status bar.
 *  Settings ride the family HkSettingsDialog (language select / theme
 *  panel / the shared HkAboutBody about page) from the header gear. A
 *  stale session anywhere returns to the login page silently; a locked
 *  one is sent to the verify card by the mount that finds it. */
export default defineComponent({
  name: "ShellLayout",
  setup() {
    const route = useRoute();
    const router = useRouter();
    const toast = useToast();
    const connState = ref<ConnectionState>("connecting");
    /** The config badge's poll handle, live only while an ADMIN session is
     *  mounted (a plain user's panel never starts the loop). */
    let healthTick: IntervalHandle | null = null;
    const settingsOpen = ref(false);
    const settingsSection = ref("language");

    const displayName = ref(localStorage.getItem("ayane.displayName") || "");
    const address = ref(localStorage.getItem("ayane.address") || "");
    const admin = ref(false);
    /**
     * Whether this mount's `session.whoami` has settled. No page of the
     * shell renders before it has: a session that still owes the mailbox
     * password (a provider proved the identity, not the mailbox) leaves
     * for the verify card on THIS mount, so not one frame of a page — the
     * account page and its sign-in actions included — is ever shown to it
     * first. When the probe fails, the pages render and decide for
     * themselves: every privileged surface is the server's.
     */
    const sessionKnown = ref(false);

    /** The engine facts the status bar renders: the version line from
     *  `/api/health` (the same line `--version` prints) and the region
     *  the deployment declares. Until the first probe lands they are the
     *  honest unknowns (`—`, no engine row) — never an invented value. */
    const { engineVersion, region } = useEngineHealth();

    /** The page-chrome provides, claimed ONCE for this shell: the action
     *  bar the header cluster drains (the shell's own gear joins the same
     *  bar) and the connection probe the footer's status light reads — the
     *  same link verdict the shell used to hand to HkStatusBar directly,
     *  now in the shape the family's light consumes. The light's data
     *  verdict rides along for free: HkConnectionStatus reads hikari's
     *  data-freshness store itself, so a list page whose polling lane fell
     *  behind turns the dot yellow with no wiring here at all. */
    usePageChrome(connState, () => {
      // The light's own click action on a non-green dot: the client drops
      // its socket and dials again (its own retry ladder takes over).
      rpc.close();
      rpc.connect();
    });

    /** The band's CENTRE zone: the module switcher on the three module
     *  pages. It goes through the family's own channel (`setFooterCenter`),
     *  which HkFaceShell hands to the footer slot as its `centre` payload —
     *  the switcher is the band's middle zone, not a layer over it. The
     *  page is read INSIDE the renderer, so one registration covers every
     *  route (the registry is per scope, not per render). */
    const bar = useActionBar();
    const moduleSwitcher = (): VNode[] => {
      const page = modulePageOf(route.path);
      const modules = page ? modulesOf(page) : [];
      if (!page || modules.length === 0) return [];
      const picked = moduleOf(route.path);
      return [
        h(HkPillToggleGroup, {
          label: t(MODULE_PAGES[page].labelKey),
          options: modules.map((m) => ({ value: m.value, label: t(m.labelKey) })),
          selected: new Set<string>([picked]),
          onToggle: (value: string) => {
            if (value === picked) return;
            void router.replace(route.path.replace(/^(\/[^/]+\/)[^/]+/, `$1${value}`));
          },
        }),
      ];
    };
    // One registration for the shell's lifetime (the registry is per
    // scope, so a per-render call would be a no-op anyway). It is honoured
    // only while the page on stage HAS modules: a plain `usePageChrome`
    // link page would otherwise mount the HkPillToggleGroup wrapper empty.
    watch(
      () => [route.path, modulePageOf(route.path)] as const,
      () => {
        const page = modulePageOf(route.path);
        if (page && modulesOf(page).length > 0) bar.setFooterCenter(moduleSwitcher);
        else bar.clearFooterCenter();
      },
      { immediate: true },
    );

    /** The engine/network readings the light renders, handed over through
     *  the family's ONE injection point (no second fetch, no second
     *  region). */
    provide(
      HK_ENGINE_HEALTH,
      computed<EngineHealth | null>(() => ({
        engineVersion: engineVersion.value,
        engineBuildHash: null,
        network: { transport: "ws", region: region.value },
      })),
    );

    const pageTitle = computed(() => {
      if (route.path.startsWith("/compose")) return t("compose.button");
      const folderKey = String(route.params.box || "").toLowerCase();
      if (route.path.startsWith("/read") && folderKey in FOLDER_LABEL) {
        return t(FOLDER_LABEL[folderKey as keyof typeof FOLDER_LABEL]);
      }
      for (const folder of ["starred", "sent", "drafts", "trash"]) {
        if (route.path.startsWith(`/${folder}`)) return t(FOLDER_LABEL[folder as keyof typeof FOLDER_LABEL]);
      }
      if (route.path.startsWith("/net-cert")) return t("sidebar.net.cert");
      if (route.path.startsWith("/net-traffic")) return t("sidebar.net.traffic");
      if (route.path.startsWith("/net-lists")) return t("sidebar.net.lists");
      if (route.path.startsWith("/net-audit")) return t("sidebar.net.audit");
      if (route.path.startsWith("/net-mcp")) return t("sidebar.net.mcp");
      if (route.path.startsWith("/admin")) return t("sidebar.users");
      if (route.path.startsWith("/account")) return t("account.pageTitle");
      for (const folder of ["inbox", "starred", "sent", "drafts", "trash"]) {
        if (route.path.startsWith(`/${folder}`)) return t(FOLDER_LABEL[folder as keyof typeof FOLDER_LABEL]);
      }
      return t("folder.inbox");
    });

    /** Sidebar key → IMAP mailbox name the route props carry (exact server
     *  spelling: INBOX / Starred / Sent / Drafts / Trash). */
    const MAILBOX_OF_KEY: Record<string, string> = {
      inbox: "INBOX",
      starred: "Starred",
      sent: "Sent",
      drafts: "Drafts",
      trash: "Trash",
    };

    /** Folder keys are the IMAP names the list route carries (as path segments),
     *  except the two pseudo-entries (compose, admin). */
    const FOLDER_KEYS = ["inbox", "starred", "sent", "drafts", "trash"] as const;
    /** Exact IMAP names the roster route carries. */
    const FOLDERS = ["INBOX", "Starred", "Sent", "Drafts", "Trash"] as const;
    const FOLDER_LABEL: Record<(typeof FOLDER_KEYS)[number], string> = {
      inbox: "folder.inbox",
      starred: "folder.starred",
      sent: "folder.sent",
      drafts: "folder.drafts",
      trash: "folder.trash",
    };

    const navItems = computed<HkMenuItem[]>(() => [
      {
        key: "inbox",
        label: t("folder.inbox"),
        icon: Mail,
        badge: inboxUnread.value > 0 ? String(inboxUnread.value) : undefined,
      },
      { key: "starred", label: t("folder.starred"), icon: Star },
      { key: "sent", label: t("folder.sent"), icon: Send },
      { key: "drafts", label: t("folder.drafts"), icon: SquarePen },
      { key: "trash", label: t("folder.trash"), icon: Trash2 },
    ]);

    /** The chest console's grouped nav: pinned compose, then themed
     *  collapsible sections (all expanded — a table of contents). */
    const navGroups = computed(() => [
      {
        id: "mail",
        label: t("sidebar.group.mail"),
        items: navItems.value.filter((item) => FOLDER_KEYS.includes(item.key as never)),
      },
      {
        id: "account",
        label: t("sidebar.group.account"),
        items: [{ key: "account", label: t("sidebar.account"), icon: UserRound }],
      },
      {
        id: "net",
        label: t("sidebar.group.net"),
        // Domains & certs is a network concern: it opens the network group
        // (2026-12-01 user ruling — it used to sit under the account group,
        // next to the settings page).
        items: [
          {
            key: "net-cert",
            label: t("sidebar.net.cert"),
            icon: Globe,
            // The audit's problem count rides the SAME badge form the
            // inbox unread count uses — red pill when expanded, corner dot
            // on the icon rail — but a different NATURE: it counts
            // configuration problems, not mail, and nothing here clears it
            // on a click. Only the audit changing itself does.
            badge: configIssueCount() > 0 ? String(configIssueCount()) : undefined,
          },
          { key: "net-traffic", label: t("sidebar.net.traffic"), icon: Send },
          { key: "net-lists", label: t("sidebar.net.lists"), icon: ShieldAlert },
          { key: "net-audit", label: t("sidebar.net.audit"), icon: ScanSearch },
          { key: "net-mcp", label: t("sidebar.net.mcp"), icon: Plug },
        ],
      },
      {
        id: "system",
        label: t("sidebar.group.system"),
        items: [{ key: "admin", label: t("sidebar.users"), icon: Users }],
      },
    ]);

    const menuItems = computed<HkMenuItem[]>(() => [
      { key: "compose", label: t("compose.button"), icon: PenLine },
      ...navGroups.value.map((group) => ({
        key: `group:${group.id}`,
        label: group.label,
        children: group.items,
      })),
    ]);

    /** The multi-module pages — the ones with a bottom dock. The URL
     *  carries the module as a path SEGMENT under the page (`/net-cert/tls`,
     *  `/net-traffic/outbound`, `/admin/accounts`), so everything that is a
     *  property of the PAGE keys on the page and never on the segment. */
    const MODULE_PAGE_KEYS = ["net-cert", "net-traffic", "admin"] as const;

    /** Whether an address IS a page or runs under it (`/net-cert`,
     *  `/net-cert/dns` — but never `/net-certificates`). */
    function within(path: string, key: string): boolean {
      return path === `/${key}` || path.startsWith(`/${key}/`);
    }

    /** Identity of the page on stage. The crossfade swaps when the PAGE
     *  changes; a module switch (`/net-cert/tls` → `/net-cert/dns`) is the
     *  same page, so the live view re-renders instead of dissolving — the
     *  dock is the switcher and must not fade with each press — and what the
     *  view already holds (a loaded report, the chosen time window, an open
     *  JSON draft) survives the switch. */
    const contentKey = computed(() => {
      const page = MODULE_PAGE_KEYS.find((key) => within(route.path, key));
      return page ? `/${page}` : route.path;
    });

    const activeKey = computed(() => {
      if (within(route.path, "compose")) return "compose";
      if (within(route.path, "account")) return "account";
      // The module pages light their PAGE's entry (`/net-cert/dns` and
      // `/admin/accounts` are not entries of their own), like every other
      // single-page item.
      const pageKey = ["admin", "net-cert", "net-traffic", "net-lists", "net-audit", "net-mcp"].find((key) =>
        within(route.path, key),
      );
      if (pageKey) return pageKey;
      // The route path IS the folder key: every mailbox is its own page.
      for (const key of FOLDER_KEYS) {
        if (route.path.startsWith(`/${key}`)) return key;
      }
      return "inbox";
    });

    const sections = computed<HkSettingsSection[]>(() => [
      { key: "language", label: t("settings.language") },
      { key: "theme", label: t("settings.theme") },
      { key: "about", label: t("settings.about") },
    ]);

    const localeOptions = computed(() =>
      LOCALES.map((code) => ({ code, label: LOCALE_LABELS[code] })),
    );

    /** The header's centre zone carries the IDENTITY switcher: which
     *  mailbox under this account (personal or a shared one) the mail
     *  surfaces operate on. Folders stay in the sidebar — this picker is
     *  the account's own address book of mailboxes. */
    const identityOptions = computed(() =>
      identityList().map((identity) => ({
        value: identity.address,
        label: `${identity.display_name} <${identity.address}>`,
        // The address is an identifier, so the row wears it as a tag, and
        // its KIND rides a second one — both wordings localised.
        labelTag: true,
        badge: identity.kind === "shared" ? t("compose.fromShared") : t("compose.fromPersonal"),
        badgeVariant: identity.kind === "shared" ? ("info" as const) : ("primary" as const),
      })),
    );
    // The identity switcher is a header fixture, not a page feature: the
    // centre of the header ALWAYS names the mailbox in use, on every page
    // (2026-11-29 user ruling — it used to appear only on the mail
    // surfaces, which is exactly the scatter this rework removes).

    /** The inbox is a CONSOLE, not a document: its master-detail surface
     *  owns the full content box (flush columns, internal scrolls), so
     *  the shell hands it the stage host — no page scroll viewport, no
     *  padding. The composer joins it: a full-height sheet whose BODY
     *  scrolls (a long plain-text body used to push the whole page past
     *  the viewport — the editor's height chain needs the definite host
     *  height the stage provides). Every other page keeps the document
     *  host. */
    const contentMode = computed<"document" | "stage">(() =>
      FOLDER_KEYS.some((folder) => route.path.startsWith(`/${folder}`)) ||
      route.path.startsWith("/compose") ||
      // The three module pages join the stage host (2026-12-01): their
      // bottom module dock must sit on the CONTENT BOX's south edge from
      // the moment the page opens, and a document host leaves the dock
      // trailing the content instead (short page: floating mid-page; long
      // page: below the fold). Stage is what chest's docked views ride.
      MODULE_PAGE_KEYS.some((key) => within(route.path, key))
        ? "stage"
        : "document",
    );

    /** HkSelect's option model ({value,label}) — the header cascade takes
     *  the {code,label} shape, so each surface gets its own mapping. */
    const selectOptions = computed(() =>
      LOCALES.map((code) => ({ value: code, label: LOCALE_LABELS[code] })),
    );

    function navigate(key: string, close?: () => void): void {
      if (key.startsWith("net-")) {
        router.push(`/${key}`);
      } else if (key === "account") {
        router.push("/account");
      } else if (key === "compose" || key === "admin") {
        router.push(`/${key}`);
      } else if (key in MAILBOX_OF_KEY) {
        router.push(key === "inbox" ? "/inbox" : `/${key}`);
      }
      close?.();
    }

    function onLocaleSelect(code: string): void {
      setAppLocale(code as Locale);
      void setLocale(code);
    }

    function clearIdentity(): void {
      localStorage.removeItem("ayane.displayName");
      localStorage.removeItem("ayane.address");
    }

    function logout(): void {
      rpc.call("session.logout").catch(() => undefined);
      setSessionToken(null);
      clearIdentity();
      rpc.close();
      router.push("/login");
    }

    onSessionRequired.handler = () => {
      setSessionToken(null);
      clearIdentity();
      rpc.close();
      router.push("/login");
    };

    onMounted(() => {
      if (!sessionToken()) {
        router.push("/login");
        return;
      }
      void loadIdentities();
      onLocaleChange.handler = (l) => void setLocale(l);
      rpc.onChange = (state) => {
        connState.value = state;
      };
      rpc.connect();
      // Fresh identity for the header face (localStorage is only the
      // pre-connect fallback): address, display name and the admin badge.
      rpc
        .call<{ address: string; display_name: string; admin: boolean; needs_mailbox_password: boolean }>(
          "session.whoami",
        )
        .then((who) => {
          address.value = who.address;
          admin.value = who.admin;
          if (who.display_name) {
            displayName.value = who.display_name;
            localStorage.setItem("ayane.displayName", who.display_name);
          }
          localStorage.setItem("ayane.address", who.address);
          // A provider-minted session owes the mailbox password: the shell
          // cannot read mail until the verify card proves it once (the
          // token stays; only the page changes). It goes there on this
          // very mount — the content below is still withheld, and stays
          // so: `sessionKnown` is never set for a locked session. The
          // page it leaves is carried back: the unlock is a detour, and
          // the landing returns to the address that was asked for.
          if (who.needs_mailbox_password) {
            void router.replace(unlockRedirect(route.fullPath));
            return;
          }
          sessionKnown.value = true;
          // The config badge polls ONLY for an admin: the audit is an
          // auditor-tier read, and a plain user's panel would just collect
          // rejections on a loop. 60s on the visibility-aware interval bus
          // (a hidden tab parks instead of polling); the handle dies with
          // the shell.
          if (who.admin) {
            void refreshConfigHealth();
            healthTick = scheduleInterval(() => void refreshConfigHealth(), HEALTH_POLL_MS);
          }
        })
        .catch(() => {
          sessionKnown.value = true;
        });
    });

    onBeforeUnmount(() => {
      healthTick?.disconnect();
      healthTick = null;
    });

    /** Pick a local image, cover-crop to 128px and store the data URL.
     *  Client-side only (the server keeps no profile blob yet) — the
     *  note in the account window says so. */
    const aboutRows = computed(() => {
      const rows: { label: string; value: string; meta?: string }[] = [
        { label: t("settings.panel"), value: __AYANE_VERSION__ },
      ];
      // The branch word is the environment: a non-trunk stamp is a dev
      // build — the pill is the environment word, not a second value.
      if (isDevelopmentStamp(__AYANE_VERSION__)) {
        rows[0].meta = t("about.devBuild");
      }
      return rows;
    });

    /** The shell's own chrome: the settings gear trails every page
     *  registration in the header's action cluster (canonical slots
     *  first — the pages' + create buttons lead — customs after). */
    const gearAction = () => (
      <HkIconButton
        key="settings"
        variant="ghost"
        size={32}
        {...{ title: t("settings.title"), "aria-label": t("settings.title") }}
        onClick={() => {
          settingsOpen.value = true;
        }}
      >
        <Settings size={16} />
      </HkIconButton>
    );

    return () => (
      <>
        <HkAdminShell
          sidebarCollapsed={false}
          navTitle="ayane"
          contentKey={contentKey.value}
          contentMode={contentMode.value}
        >
          {{
            header: (shellParams: { actions?: VNode[] }) => (
              <HkAdminHeader
                title={pageTitle.value}
                username={displayName.value}
                userEmail={address.value}
                avatarUrl={avatarUrl.value}
                avatarAction="menu"
                avatarMenuLabel={t("menu.account")}
                logoutLabel={t("menu.logout")}
                localeOptions={localeOptions.value}
                currentLocale={appLocale()}
                onLocaleSelect={onLocaleSelect}
                onLogout={logout}
                // The action bar's registrations (the pages' + create
                // buttons and window openers) ride the shell slot
                // params; the shell's own gear trails them.
                actions={[...(shellParams.actions ?? []), gearAction()]}
                v-slots={{
                  // The page-owned header centre zone: the mailbox
                  // identity picker sits on the true viewport centre —
                  // the family's header selector (HkHeaderPicker, the
                  // same facility the chest console's hub pickers use),
                  // not a form select.
                  center: () =>
                    identityOptions.value.length > 0 ? (
                      <HkHeaderPicker
                        class="ay-identity-picker"
                        modelValue={currentIdentity()}
                        onUpdate:modelValue={(address: string) => {
                          setCurrentIdentity(address);
                        }}
                        options={identityOptions.value}
                        placeholder={t("identity.switcher")}
                        panelTitle={t("identity.switcher")}
                        ariaLabel={t("identity.switcher")}
                      />
                    ) : null,
                  "avatar-modal": ({
                    open,
                    onUpdateOpen,
                  }: {
                    open: boolean;
                    onUpdateOpen: (v: boolean) => void;
                  }) => {
                    // The account window is a PAGE, not a blocking dialog:
                    // the header's account row lands on /account (the
                    // account page owns identity, security and linked
                    // sign-ins) and the menu just closes. A render pass
                    // with `open` true navigates once — the slot renders
                    // nothing, so there is no dialog to re-open and the
                    // loop cannot form.
                    if (open) {
                      onUpdateOpen(false);
                      void router.push("/account");
                    }
                    return [];
                  },
                }}
              />
            ),
            sidebar: (shell: { onNavigate?: () => void; inDrawer?: boolean; collapsed?: boolean }) => (
              <HSidebar
                width={shell.inDrawer ? "100%" : "224px"}
                collapsed={shell.collapsed ?? false}
              >
                {{
                  default: () => (
                    <HkMenu
                      variant="sidebar"
                      open={true}
                      defaultExpandGroups
                      title="ayane"
                      items={menuItems.value}
                      activeKey={activeKey.value}
                      onSelect={(key: string) => navigate(key, shell.onNavigate)}
                    />
                  ),
                }}
              </HSidebar>
            ),
            content: () => (sessionKnown.value ? <RouterView /> : null),
            // The band's zones: HkConnectionStatus renders left + its own
            // empty centre + right itself; the module switcher joins as the
            // centre zone that carries content (see below).
            footer: ({ centre }: { centre?: () => VNode[] }) => (
              <>
                <HkConnectionStatus
                  standalone={false}
                  compact={modulePageOf(route.path) !== null}
                  inlineVersions={true}
                  version={__AYANE_VERSION__}
                />
                {/* HkConnectionStatus renders left + its own empty centre +
                    right filler itself, and that centre has no slot — so the
                    switcher cannot go INSIDE it. It rides the band as a
                    second centre zone after the light, pinned to the band's
                    midline by app.css (the light's two empty boxes stop
                    claiming width there). */}
                {centre && centre().length > 0 && (
                  <div class="s-status-bar-center">{centre()}</div>
                )}
              </>
            ),

          }}
        </HkAdminShell>
        <HkSettingsDialog
          modelValue={settingsOpen.value}
          title={t("settings.title")}
          width="46rem"
          navLabel={t("settings.title")}
          sections={sections.value}
          section={settingsSection.value}
          onUpdate:section={(key: string) => {
            settingsSection.value = key;
          }}
          onUpdate:modelValue={(v: boolean) => {
            settingsOpen.value = v;
          }}
        >
          {{
            language: () => (
              <div class="ay-settings-field">
                <label class="ay-settings-label">{t("settings.uiLanguage")}</label>
                <HkSelect
                  modelValue={appLocale()}
                  onUpdate:modelValue={(v: string) => onLocaleSelect(v)}
                  options={selectOptions.value}
                />
                <p class="ay-settings-hint">{t("settings.languageHint")}</p>
              </div>
            ),
            theme: () => (
              <div class="ay-settings-theme">
                <HkThemePanelContent />
              </div>
            ),
            about: () => (
              <div class="ay-settings-about">
                {/* THE family about body — the same one chest's settings
                 *  pane and about window mount. No decorative backdrop for
                 *  now (that pipeline artwork is chest-specific). */}
                <HkAboutBody
                  appName="ayane"
                  version={__AYANE_VERSION__}
                  logoSrc={logoUrl}
                  tagline={t("about.tagline")}
                  credits={aboutCredits()}
                  licenses={ABOUT_LICENSES}
                  componentVersions={aboutRows.value}
                  copyright="Celestia Island"
                />
              </div>
            ),
          }}
        </HkSettingsDialog>
      </>
    );
  },
});
