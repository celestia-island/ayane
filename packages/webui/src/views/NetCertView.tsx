import { computed, defineComponent, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { CalendarDays, Globe, ShieldCheck } from "lucide-vue-next";

import {
  HkAdminTablePage,
  HkBadge,
  HkButton,
  HkCardList,
  HkDockBar,
  HkEmptyState,
  HkListRow,
  HkPageHeader,
  HkPillToggleGroup,
  HkScrollContainer,
  HkSkeletonList,
  type BadgeVariant,
} from "@celestia-island/hikari";

import { rpc } from "../lib/rpc";
import { locale, t } from "../lib/i18n";
import { toastError } from "../lib/toast";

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
type NetCertModule = "tls" | "dns";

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
    const router = useRouter();

    // ── Module: the route is the single source of truth ──
    // No local module state: anything but "dns" reads as TLS (the legacy
    // `/net-cert` link included), and a toggle only rewrites the URL.
    const currentModule = computed<NetCertModule>(() =>
      route.params.module === "dns" ? "dns" : "tls",
    );

    /** HkPillToggleGroup is multi-select by contract: this host keeps exactly
     *  ONE module in the set — a toggle replaces it (the traffic page's
     *  window strip precedent). */
    const moduleSelected = computed(() => new Set<string>([currentModule.value]));

    function onModuleToggle(value: string): void {
      if (value === currentModule.value) return;
      void router.replace(`/net-cert/${value}`);
    }

    // ── TLS certificate (admin.net.cert) ──
    const cert = ref<CertStatus | null>(null);
    const certLoading = ref(true);
    const certError = ref<string | undefined>(undefined);

    async function loadCert(): Promise<void> {
      certLoading.value = true;
      certError.value = undefined;
      try {
        cert.value = await rpc.call<CertStatus>("admin.net.cert");
      } catch (e) {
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

    async function loadDns(): Promise<void> {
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

    // One RPC per module: only the module on stage is fetched, and every
    // switch re-pulls it (immediate = the entry into the page).
    watch(
      currentModule,
      (stage) => {
        if (stage === "dns") void loadDns();
        else void loadCert();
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

    return () => (
      <HkScrollContainer class="ay-page" dockMode="pin">
        {{
          default: () => (currentModule.value === "dns" ? renderDns() : renderTls()),
          dockBottom: () => (
            <HkDockBar anchor="plane" surface="glass">
              <HkPillToggleGroup
                label={t("net.modules")}
                options={[
                  { value: "tls", label: t("net.cert") },
                  { value: "dns", label: t("admin.dns") },
                ]}
                selected={moduleSelected.value}
                onToggle={onModuleToggle}
              />
            </HkDockBar>
          ),
        }}
      </HkScrollContainer>
    );
  },
});
