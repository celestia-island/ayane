import { computed, defineComponent, onMounted, ref, type CSSProperties } from "vue";
import { ScanSearch, Sparkles, Tags } from "lucide-vue-next";

import {
  HkAdminTablePage,
  HkBadge,
  HkButton,
  HkCardList,
  HkInput,
  HkListRow,
  HkRowActions,
  HkPageHeader,
  HkScrollContainer,
  HkSectionHeader,
  HkSkeletonList,
  HkSwitch,
} from "@celestia-island/hikari";

import { rpc } from "../lib/rpc";
import { t } from "../lib/i18n";
import { toastError, toastSuccess } from "../lib/toast";

interface AuditHit {
  /** The message id (a maildir file name), absent when the reader did not
   *  name one; the table does not render it. */
  uid?: string;
  subject: string | null;
  from: string | null;
  keyword?: string;
  ai_verdict?: string;
}

/** The slice the audit surface reads and writes: the configuration, never
 *  the arona credential (the server reports only whether one is stored). */
interface AuditSlice {
  enabled: boolean;
  keywords: string[];
  ai: { enabled: boolean; endpoint: string; model: string; hasToken: boolean };
}

/** Which row's editor is unfolded under it. */
type Editor = "keywords" | "ai" | null;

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
    const enabled = ref(false);
    const aiEnabled = ref(false);
    const aiEndpoint = ref("");
    const aiModel = ref("");
    const aiHasToken = ref(false);
    /** Which row's editor is open, if any. */
    const editor = ref<Editor>(null);
    const draftKeywords = ref("");
    const draftAiEnabled = ref(false);
    const draftAiEndpoint = ref("");
    const draftAiModel = ref("");
    const draftAiToken = ref("");
    const draftError = ref("");
    const busy = ref(false);
    const loading = ref(true);
    const running = ref(false);
    const report = ref<AuditReport | null>(null);
    const error = ref<string | undefined>(undefined);

    /** The audit slice, read through its own RPC — the whole-state read
     *  would also drag every account across the wire for three rows. */
    onMounted(async () => {
      await load();
    });

    async function load(): Promise<void> {
      loading.value = true;
      try {
        const slice = await rpc.call<AuditSlice>("admin.audit.get", {});
        enabled.value = slice.enabled;
        keywords.value = slice.keywords;
        aiEnabled.value = slice.ai.enabled;
        aiEndpoint.value = slice.ai.endpoint;
        aiModel.value = slice.ai.model;
        aiHasToken.value = slice.ai.hasToken;
      } catch (e) {
        toastError(e);
      } finally {
        loading.value = false;
      }
    }

    /** One editor at a time, unfolded under its own row. */
    function toggleEditor(which: Editor): void {
      editor.value = editor.value === which ? null : which;
      draftError.value = "";
      if (editor.value === "keywords") draftKeywords.value = keywords.value.join(", ");
      if (editor.value === "ai") {
        draftAiEnabled.value = aiEnabled.value;
        draftAiEndpoint.value = aiEndpoint.value;
        draftAiModel.value = aiModel.value;
      }
    }

    async function saveKeywords(): Promise<void> {
      const parsed = draftKeywords.value
        .split(",")
        .map((part) => part.trim())
        .filter((part) => part.length > 0);
      await save({ keywords: parsed });
    }

    async function saveAi(): Promise<void> {
      await save({
        ai: {
          enabled: draftAiEnabled.value,
          endpoint: draftAiEndpoint.value.trim(),
          model: draftAiModel.value.trim(),
          // An empty box means "keep the stored token": the panel never
          // learns the value, so it cannot send it back.
          ...(draftAiToken.value.trim() ? { api_token: draftAiToken.value.trim() } : {}),
        },
      });
    }

    /** The slice write: only the fields this press names are sent, so a
     *  panel action can never clear a setting it does not show. */
    async function save(body: Record<string, unknown>): Promise<void> {
      busy.value = true;
      draftError.value = "";
      try {
        await rpc.call("admin.audit.put", body);
        await load();
        editor.value = null;
        draftAiToken.value = "";
        toastSuccess(t("admin.saved"));
      } catch (e) {
        toastError(e);
        draftError.value = t("err.adminFailed");
      } finally {
        busy.value = false;
      }
    }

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
                        >
                          {{
                            trailing: () => (
                              <>
                                {/* The master switch rides the first row:
                                    scans only run while it is on. */}
                                <HkSwitch
                                  modelValue={enabled.value}
                                  onUpdate:modelValue={(v: boolean) => void save({ enabled: v })}
                                  disabled={busy.value}
                                  label={t("net.audit.enabledRow")}
                                />
                                <HkRowActions
                                  size={28}
                                  items={[
                                    {
                                      key: "edit",
                                      label: editor.value === "keywords" ? t("account.editorCollapse") : t("admin.edit"),
                                    },
                                  ]}
                                  onSelect={() => toggleEditor("keywords")}
                                />
                              </>
                            ),
                          }}
                        </HkListRow>
                        {/* The editor unfolds under ITS row (constitution
                            §4), one at a time. */}
                        {editor.value === "keywords" && (
                          <div class="ay-row-editor">
                            <HkInput
                              modelValue={draftKeywords.value}
                              onUpdate:modelValue={(v: string) => (draftKeywords.value = v)}
                              label={t("net.audit.keywords")}
                              hint={t("net.audit.keywordsHint")}
                            />
                            {draftError.value && <div class="ay-row-editor-error">{draftError.value}</div>}
                            <div class="ay-row-editor-actions">
                              <HkButton variant="primary" size="sm" loading={busy.value} onClick={() => void saveKeywords()}>
                                {t("admin.save")}
                              </HkButton>
                              <HkButton variant="ghost" size="sm" onClick={() => toggleEditor("keywords")}>
                                {t("account.editorCollapse")}
                              </HkButton>
                            </div>
                          </div>
                        )}
                        <HkListRow
                          icon={Sparkles} iconTone="muted"
                          title={t("net.audit.ai")}
                          subtitle={aiSubtitle.value}
                        >
                          {{
                            trailing: () => (
                              <HkRowActions
                                size={28}
                                items={[
                                  {
                                    key: "edit",
                                    label: editor.value === "ai" ? t("account.editorCollapse") : t("admin.edit"),
                                  },
                                ]}
                                onSelect={() => toggleEditor("ai")}
                              />
                            ),
                          }}
                        </HkListRow>
                        {editor.value === "ai" && (
                          <div class="ay-row-editor">
                            <HkSwitch
                              modelValue={draftAiEnabled.value}
                              onUpdate:modelValue={(v: boolean) => (draftAiEnabled.value = v)}
                              label={t("net.audit.aiEnabled")}
                            />
                            <HkInput
                              modelValue={draftAiEndpoint.value}
                              onUpdate:modelValue={(v: string) => (draftAiEndpoint.value = v)}
                              label={t("net.audit.aiEndpoint")}
                            />
                            <HkInput
                              modelValue={draftAiModel.value}
                              onUpdate:modelValue={(v: string) => (draftAiModel.value = v)}
                              label={t("net.audit.aiModel")}
                            />
                            <HkInput
                              modelValue={draftAiToken.value}
                              onUpdate:modelValue={(v: string) => (draftAiToken.value = v)}
                              type="password"
                              label={t("net.audit.aiToken")}
                              hint={aiHasToken.value ? t("net.audit.aiTokenStored") : t("net.audit.aiTokenHint")}
                            />
                            {draftError.value && <div class="ay-row-editor-error">{draftError.value}</div>}
                            <div class="ay-row-editor-actions">
                              <HkButton variant="primary" size="sm" loading={busy.value} onClick={() => void saveAi()}>
                                {t("admin.save")}
                              </HkButton>
                              <HkButton variant="ghost" size="sm" onClick={() => toggleEditor("ai")}>
                                {t("account.editorCollapse")}
                              </HkButton>
                            </div>
                          </div>
                        )}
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
