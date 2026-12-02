import { computed, defineComponent, onMounted, ref, type VNode } from "vue";
import { RouterView, useRoute, useRouter } from "vue-router";
import { Globe, Mail, PenLine, Plug, ScanSearch, Send, Settings, ShieldAlert, SquarePen, Star, Trash2, UserRound, Users } from "lucide-vue-next";

import {
  HkAboutBody,
  HkAdminHeader,
  HkAdminShell,
  HkAvatar,
  HkButton,
  HkHeaderPicker,
  HkIconButton,
  HkMenu,
  HkSelect,
  HkSettingsDialog,
  HkPillToggleGroup,
  HkStatusBar,
  HkThemePanelContent,
  HSidebar,
  hkParseIdentity,
  setLocale,
  useToast,
  type HAboutCredit,
  type HAboutLink,
  type HkConnectionInfo,
  type HkMenuItem,
  type HkSettingsSection,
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
import { unlockRedirect } from "../lib/loginRedirect";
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
};

/** The trailing `<branch>:<hash>` token marks a development build (the
 *  family's version-line rule): the branch and commit ARE the dev marker.
 *  Trunk stamps (master / main) carry no pill — the parse is hikari's
 *  hkParseIdentity, the same one the status bar consumes. */
const TRUNK_BRANCHES = new Set(["master", "main"]);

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

    const info: HkConnectionInfo = {
      state: "connected",
      tier: "ws",
      quality: "ok",
      latencyMs: null,
      isLocalhost: location.hostname === "127.0.0.1" || location.hostname === "localhost",
      region: "—",
      retryCount: 0,
      maxRetries: 8,
      asn: null,
      attemptNumber: 0,
      countdown: 0,
    };

    /** The engine facts the status bar renders: the version line from
     *  `/api/health` (the same line `--version` prints) and the region
     *  the deployment declares. Until the first probe lands they are the
     *  honest unknowns (`—`, no engine row) — never an invented value. */
    const { engineVersion, region } = useEngineHealth();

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
          { key: "net-cert", label: t("sidebar.net.cert"), icon: Globe },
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
        })
        .catch(() => {
          sessionKnown.value = true;
        });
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
            footer: () => {
              // The band's three zones (hikari admin-tokens): status left,
              // the module switcher CENTRE on the three module pages —
              // the user's footer-slot ruling (2026-12-01) — filler right.
              // HkStatusBar rides `standalone: false`: it renders the pill
              // only, the band element is the shell's own.
              const page = modulePageOf(route.path);
              const modules = page ? modulesOf(page) : [];
              const picked = moduleOf(route.path);
              const label = page ? MODULE_PAGES[page].labelKey : "";
              return (
                <>
                  <div class="s-status-bar-left">
                    <HkStatusBar
                      standalone={false}
                      // A module switcher shares the band on these pages:
                      // compact keeps the status light bare, but the
                      // panel/engine versions stay inline on wide screens
                      // (the sheet folds them back under 1024px, where
                      // the switcher's width wins) — the user asked for
                      // the versions to be readable at the bottom left
                      // (2026-12-01) without giving up the switcher.
                      compact={modules.length > 0}
                      inlineVersions={true}
                      version={__AYANE_VERSION__}
                      engineVersion={engineVersion.value}
                      connectionStatus={connState.value}
                      connectionInfo={{
                        ...info,
                        region: region.value,
                        state:
                          connState.value === "connected"
                            ? "connected"
                            : connState.value === "reconnecting"
                              ? "reconnecting"
                              : "disconnected",
                      }}
                    />
                  </div>
                  <div class="s-status-bar-center">
                    {page && modules.length > 0 && (
                      <HkPillToggleGroup
                        label={t(label)}
                        options={modules.map((m) => ({ value: m.value, label: t(m.labelKey) }))}
                        selected={new Set<string>([picked])}
                        onToggle={(value: string) => {
                          if (value === picked) return;
                          void router.replace(route.path.replace(/^(\/[^/]+\/)[^/]+/, `$1${value}`));
                        }}
                      />
                    )}
                  </div>
                  <div class="s-status-bar-right" />
                </>
              );
            },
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
