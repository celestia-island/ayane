import { computed, defineComponent, onMounted, ref, type CSSProperties } from "vue";
import { ScanSearch, Sparkles, Tags } from "lucide-vue-next";

import {
  HkAdminTablePage,
  HkBadge,
  HkButton,
  HkCardList,
  HkListRow,
  HkPageHeader,
  HkScrollContainer,
  HkSectionHeader,
  HkSkeletonList,
} from "@celestia-island/hikari";

import { rpc } from "../lib/rpc";
import { t } from "../lib/i18n";
import { toastError } from "../lib/toast";

interface AuditHit {
  /** The message id (a maildir file name), absent when the reader did not
   *  name one; the table does not render it. */
  uid?: string;
  subject: string | null;
  from: string | null;
  keyword?: string;
  ai_verdict?: string;
}

interface AuditReport {
  scanned: number;
  flagged: number;
  hits: AuditHit[];
}

/** The configuration is a LIST, not a table: capped and centred, while the
 *  results table below it stays full-width (constitution §1). */
const CONFIG_LIST_STYLE: CSSProperties = { maxWidth: "960px", marginLeft: "auto", marginRight: "auto" };

/** HkCardList renders its empty slot inside the card's unpadded body, so
 *  the skeleton carries the list rows' own inset (HkListRow's padding). */
const SKELETON_INSET_STYLE: CSSProperties = { padding: "var(--space-12) var(--space-16)" };

/** Air above the results block, which follows the configuration list (the
 *  page header brings its own margin below it). */
const RESULTS_STYLE: CSSProperties = { marginTop: "var(--space-24, 1.5rem)" };

/** 审计：关键词命中 + AI（仅 arona）复判的 INBOX 扫描。 */
export default defineComponent({
  name: "NetAuditView",
  setup() {
    const keywords = ref<string[]>([]);
    const aiEnabled = ref(false);
    const aiEndpoint = ref("");
    const loading = ref(true);
    const running = ref(false);
    const report = ref<AuditReport | null>(null);
    const error = ref<string | undefined>(undefined);

    onMounted(async () => {
      try {
        const state = await rpc.call<{ audit?: { keywords?: string[]; ai?: { enabled?: boolean; endpoint?: string } } }>(
          "admin.state.get",
        );
        keywords.value = state.audit?.keywords ?? [];
        aiEnabled.value = state.audit?.ai?.enabled ?? false;
        aiEndpoint.value = state.audit?.ai?.endpoint ?? "";
      } catch (e) {
        toastError(e);
      } finally {
        loading.value = false;
      }
    });

    async function run(): Promise<void> {
      running.value = true;
      error.value = undefined;
      try {
        report.value = await rpc.call<AuditReport>("admin.audit.run", { limit: 20 });
      } catch (e) {
        toastError(e);
        error.value = t("err.adminFailed");
      } finally {
        running.value = false;
      }
    }

    const columns = computed(() => [
      { key: "from", title: t("mail.col.from") },
      { key: "subject", title: t("mail.col.subject") },
      { key: "keyword", title: t("net.audit.keyword"), width: "140px" },
      { key: "ai_verdict", title: "AI" },
    ]);

    const keywordsSubtitle = computed(() =>
      keywords.value.length ? keywords.value.join(", ") : t("net.audit.noKeywords"),
    );

    /** The endpoint names the AI leg when one is set; a leg switched on
     *  before its endpoint still reads as on. */
    const aiSubtitle = computed(() => {
      if (!aiEnabled.value) return t("net.audit.aiOff");
      return aiEndpoint.value || t("net.audit.aiOn");
    });

    /** The server answers a scan's tally on its reply and keeps no record,
     *  so "last" is the last scan run from this page. */
    const lastScanSubtitle = computed(() =>
      report.value
        ? t("net.audit.scanSummary", { n: report.value.scanned, m: report.value.flagged })
        : t("net.audit.notRun"),
    );

    return () => (
      <HkScrollContainer
        class="ay-page"
        dockMode="pin"
        keyboardScroll={false}
      >
        {{
          default: () => (
            <>
              <HkPageHeader title={t("sidebar.net.audit")}>
                {{ actions: () => (
                  <HkButton
                    loading={running.value}
                    disabled={running.value || loading.value}
                    onClick={() => void run()}
                  >
                    {t("net.audit.run")}
                  </HkButton>
                ) }}
              </HkPageHeader>
              <HkCardList style={CONFIG_LIST_STYLE}>
                {{
                  default: () =>
                    loading.value ? null : (
                      <>
                        <HkListRow
                          icon={Tags} iconTone="muted"
                          title={t("net.audit.keywords")}
                          subtitle={keywordsSubtitle.value}
                        />
                        <HkListRow
                          icon={Sparkles} iconTone="muted"
                          title={t("net.audit.ai")}
                          subtitle={aiSubtitle.value}
                        />
                        <HkListRow
                          icon={ScanSearch} iconTone="muted"
                          title={t("net.audit.lastScan")}
                          subtitle={lastScanSubtitle.value}
                        />
                      </>
                    ),
                  empty: () => (
                    <div style={SKELETON_INSET_STYLE}>
                      <HkSkeletonList count={3} />
                    </div>
                  ),
                }}
              </HkCardList>
              {report.value && (
                <div style={RESULTS_STYLE}>
                  {/* A section of THIS page, not a second one: the table
                      page carries no `title` — that would render another
                      HkPageHeader (constitution §5) — so the section
                      header names the results instead. The tally is the
                      "last scan" row's above; it is not repeated here. */}
                  <HkSectionHeader
                    level="h2"
                    title={t("net.audit.results")}
                    style={{ marginBottom: "var(--space-8, 0.5rem)" }}
                  />
                  <HkAdminTablePage
                    rows={report.value.hits}
                    columns={columns.value}
                    rowKey="uid"
                    error={error.value}
                    emptyTitle={t("net.audit.clean")}
                  >
                    {{
                      "cell-from": ({ row }: { row: AuditHit }) => row.from || "—",
                      "cell-subject": ({ row }: { row: AuditHit }) => row.subject || t("mail.noSubject"),
                      "cell-keyword": ({ row }: { row: AuditHit }) => (
                        <HkBadge variant="warning">{row.keyword ?? "—"}</HkBadge>
                      ),
                      "cell-ai_verdict": ({ row }: { row: AuditHit }) =>
                        row.ai_verdict ? (
                          <span class="muted">{row.ai_verdict}</span>
                        ) : (
                          <span class="muted">—</span>
                        ),
                    }}
                  </HkAdminTablePage>
                </div>
              )}
            </>
          ),
        }}
      </HkScrollContainer>
    );
  },
});
