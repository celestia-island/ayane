import { computed, defineComponent, ref, watch } from "vue";
import { useRoute } from "vue-router";
import { CalendarDays, Globe, HeartPulse, ShieldCheck } from "lucide-vue-next";

import {
  HkAdminTablePage,
  HkBadge,
  HkButton,
  HkCardList,
  HkEmptyState,
  HkListRow,
  HkPageHeader,
  HkScrollContainer,
  HkSkeletonList,
  type BadgeVariant,
} from "@celestia-island/hikari";

import { rpc } from "../lib/rpc";
import { locale, t } from "../lib/i18n";
import { toastError } from "../lib/toast";
import { issueLabelKey, type ConfigIssue } from "../lib/configHealth";

interface DnsCheck {
  check: string;
  status: string;
  detail: string;
}

interface CertStatus {
  subject: string;
  issuer: string;
  not_after: number;
  days_left: number;
}

/** The page's modules — the URL segment (`/net-cert/<module>`) staging one. */
type NetCertModule = "tls" | "dns" | "health";

/** The certificate details are a LIST, not a table: capped and centred. */
const CERT_LIST_STYLE = { maxWidth: "960px", marginLeft: "auto", marginRight: "auto" };

/** HkCardList renders its empty slot inside the card's unpadded body, so
 *  the skeleton carries the list rows' own inset (HkListRow's padding). */
const SKELETON_INSET_STYLE = { padding: "var(--space-12) var(--space-16)" };

/** 域名与证书：一个页级宿主，底部 dock 在两个模块间切换——TLS 证书余期
 *  （admin.net.cert）与 DNS 体检（dns.check）。路由是模块的唯一真相
 *  （`/net-cert/tls` · `/net-cert/dns`），一次只拉当前模块的那一个 RPC。 */
export default defineComponent({
  name: "NetCertView",
  setup() {
    const route = useRoute();

    // ── Module: the route is the single source of truth ──
    // No local module state: an unknown segment reads as TLS (the legacy
    // `/net-cert` link included), and a toggle only rewrites the URL.
    const currentModule = computed<NetCertModule>(() => {
      if (route.params.module === "dns") return "dns";
      if (route.params.module === "health") return "health";
      return "tls";
    });

    // ── TLS certificate (admin.net.cert) ──
    const cert = ref<CertStatus | null>(null);
    const certLoading = ref(true);
    const certError = ref<string | undefined>(undefined);

    async function loadCert(ticket = fetches): Promise<void> {
      certLoading.value = true;
      certError.value = undefined;
      try {
        const status = await rpc.call<CertStatus>("admin.net.cert");
        if (ticket !== fetches) return;
        cert.value = status;
      } catch (e) {
        if (ticket !== fetches) return;
        toastError(e);
        certError.value = t("net.certUnavailable");
      } finally {
        certLoading.value = false;
      }
    }

    const certTone = computed<BadgeVariant>(() => {
      const days = cert.value?.days_left ?? -1;
      if (days > 14) return "success";
      if (days > 0) return "warning";
      return "error";
    });

    /** The expiry date follows the UI language — the panel has its own
     *  locale switcher, which the browser's locale would ignore. */
    const certDate = computed(() => {
      if (!cert.value) return "";
      return new Intl.DateTimeFormat(locale(), { dateStyle: "full" }).format(
        new Date(cert.value.not_after * 1000),
      );
    });

    // ── DNS check (dns.check) ──
    const dns = ref<DnsCheck[]>([]);
    const dnsLoading = ref(true);
    const dnsError = ref<string | undefined>(undefined);

    async function loadDns(ticket = fetches): Promise<void> {
      dnsLoading.value = true;
      dnsError.value = undefined;
      try {
        const report = await rpc.call<{ checks: DnsCheck[] }>("dns.check");
        if (ticket !== fetches) return;
        dns.value = report.checks;
      } catch (e) {
        if (ticket !== fetches) return;
        toastError(e);
        dnsError.value = t("err.adminFailed");
      } finally {
        // The loading flag clears unconditionally: an outdated attempt
        // still ENDED, and leaving its flag raised would wedge that
        // module's skeleton until the next switch re-fetched.
        dnsLoading.value = false;
      }
    }

    // ── Config health (admin.health.config) ──
    const health = ref<ConfigIssue[]>([]);
    const healthLoading = ref(true);
    const healthError = ref<string | undefined>(undefined);

    async function loadHealth(ticket = fetches): Promise<void> {
      healthLoading.value = true;
      healthError.value = undefined;
      try {
        const report = await rpc.call<{ items: ConfigIssue[] }>("admin.health.config");
        if (ticket !== fetches) return;
        health.value = report.items;
      } catch (e) {
        if (ticket !== fetches) return;
        toastError(e);
        healthError.value = t("err.adminFailed");
      } finally {
        healthLoading.value = false;
      }
    }

    // One RPC per module: only the module on stage is fetched, and every
    // switch re-pulls it (immediate = the entry into the page).
    // A fast back-and-forth across the pills can outrun the RPCs: the
    // guard stamps every fetch with the module it was launched FOR, and a
    // response whose stamp no longer matches the stage is dropped, so a
    // slow TLS answer can never land in the DNS view (or vice versa).
    let fetches = 0;
    watch(
      currentModule,
      (stage) => {
        const ticket = ++fetches;
        if (stage === "dns") void loadDns(ticket);
        else if (stage === "health") void loadHealth(ticket);
        else void loadCert(ticket);
      },
      { immediate: true },
    );

    const dnsColumns = computed(() => [
      { key: "check", title: t("admin.col.check") },
      { key: "status", title: t("admin.col.status"), width: "120px", copyable: false },
      { key: "detail", title: t("admin.col.detail") },
    ]);

    function badgeOf(status: string): BadgeVariant {
      if (status === "pass") return "success";
      if (status === "warn") return "warning";
      return "error";
    }

    function renderTls() {
      const c = cert.value;
      return (
        <>
          <HkPageHeader title={t("net.cert")} />
          <HkCardList style={CERT_LIST_STYLE}>
            {{
              // Loading and a failed check both park the rows: the list's
              // empty slot is the one place either state renders.
              default: () =>
                c && !certLoading.value && !certError.value ? (
                  <>
                    <HkListRow icon={ShieldCheck} iconTone="muted" title={t("net.certSubject")} subtitle={c.subject} />
                    <HkListRow title={t("net.certIssuer")} subtitle={c.issuer} />
                    <HkListRow icon={CalendarDays} iconTone="muted" title={t("net.certExpiry")} subtitle={certDate.value} />
                    <HkListRow title={t("net.certDays")}>
                      {{ trailing: () => (
                        <HkBadge variant={certTone.value}>
                          {t("net.certDaysLeft", { n: c.days_left })}
                        </HkBadge>
                      ) }}
                    </HkListRow>
                  </>
                ) : null,
              empty: () =>
                certLoading.value ? (
                  <div style={SKELETON_INSET_STYLE}>
                    <HkSkeletonList count={4} />
                  </div>
                ) : (
                  <HkEmptyState fit="fill" title={certError.value ?? t("net.certUnavailable")} />
                ),
            }}
          </HkCardList>
        </>
      );
    }

    function renderDns() {
      return (
        <HkAdminTablePage
          title={t("admin.dns")}
          icon={Globe}
          rows={dns.value}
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
                onClick={() => void loadDns()}
              >
                {t("admin.rerun")}
              </HkButton>
            ),
            "cell-status": ({ row }: { row: DnsCheck }) => (
              <HkBadge variant={badgeOf(row.status)}>{row.status}</HkBadge>
            ),
            "cell-detail": ({ row }: { row: DnsCheck }) => (
              <span class="muted">{row.detail}</span>
            ),
          }}
        </HkAdminTablePage>
      );
    }

    function renderHealth() {
      // The id is stable but NOT unique (the same check can fire per
      // domain), so the row key is the id scoped by its domain and index.
      const rows = health.value.map((row, index) => ({
        ...row,
        rowId: `${row.id}:${row.domain ?? "global"}:${index}`,
      }));
      return (
        <HkAdminTablePage
          title={t("net.health")}
          icon={HeartPulse}
          rows={rows}
          columns={[
            { key: "severity", title: t("health.col.severity"), width: "110px" },
            { key: "issue", title: t("health.col.issue") },
            { key: "scope", title: t("health.col.scope"), width: "160px" },
            { key: "summary", title: t("health.col.detail") },
          ]}
          rowKey="rowId"
          loading={healthLoading.value}
          error={healthError.value}
          emptyTitle={t("health.empty")}
        >
          {{
            actions: () => (
              <HkButton
                variant="ghost"
                size="sm"
                loading={healthLoading.value}
                onClick={() => void loadHealth()}
              >
                {t("admin.rerun")}
              </HkButton>
            ),
            "cell-severity": ({ row }: { row: ConfigIssue }) => (
              <HkBadge variant={row.severity === "error" ? "error" : "warning"}>
                {t(row.severity === "error" ? "health.sev.error" : "health.sev.warn")}
              </HkBadge>
            ),
            "cell-issue": ({ row }: { row: ConfigIssue }) => t(issueLabelKey(row.id)),
            "cell-scope": ({ row }: { row: ConfigIssue }) => (
              <span class="muted">{row.domain ?? t("health.scope.global")}</span>
            ),
            "cell-summary": ({ row }: { row: ConfigIssue }) => (
              <span class="muted">{row.summary}</span>
            ),
          }}
        </HkAdminTablePage>
      );
    }

    // The module switcher lives in the shell footer's centre zone
    // (2026-12-01 user ruling) — this page only renders its module.
    return () => (
      <HkScrollContainer class="ay-page" dockMode="pin">
        {{
          default: () =>
            currentModule.value === "dns"
              ? renderDns()
              : currentModule.value === "health"
                ? renderHealth()
                : renderTls(),
        }}
      </HkScrollContainer>
    );
  },
});
