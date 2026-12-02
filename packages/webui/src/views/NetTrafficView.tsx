import { computed, defineComponent, onMounted, ref } from "vue";
import { useRoute } from "vue-router";
import {
  ArrowDownLeft,
  ArrowUpRight,
  Inbox,
  Mail,
  Send,
  ShieldAlert,
} from "lucide-vue-next";

import {
  HkAdminTablePage,
  HkBarChart,
  HkPillToggleGroup,
  HkScrollContainer,
  HkSpinner,
  HkStatCard,
} from "@celestia-island/hikari";

import TrafficGlobe from "./TrafficGlobe";
import { rpc } from "../lib/rpc";
import { t } from "../lib/i18n";
import { toastError } from "../lib/toast";
import {
  CHART_WINDOWS,
  REGION_LABEL_KEYS,
  barLabel,
  chartBars,
  groupVisitors,
  type ChartBar,
  type ChartWindow,
  type TrafficReport,
} from "../lib/traffic";

/** The page's three modules — the bottom dock's single-choice pills, and
 *  the route segment behind them (`/net-traffic/dashboard` first, the IP
 *  tables behind it). The dashboard is the landing module: the tables are
 *  the drill-down, not the front page. */
type Module = "dashboard" | "inbound" | "outbound";

/** The report windows, narrowest first — the header pill's options.
 *  HkPillToggleGroup is multi-select by contract: this host keeps
 *  exactly ONE window in the set and a toggle replaces it. */
const WINDOWS = [
  { value: "24h", label: "24h" },
  { value: "72h", label: "72h" },
  { value: "168h", label: "7d" },
] as const;
const DEFAULT_WINDOW = "72h";

/** The chart's own windows (the visit chart reads the per-minute series
 *  the report carries, so it never re-fetches to move between them). */
const DEFAULT_CHART = "24h";

/** 流量统计：先仪表盘（四卡 + 世界地图 + 访问量图），后两张明细表。
 *  一页三个模块（footer 分段单选切换，模块 = 路由段）；一份报告喂所有
 *  模块，时间窗在页头，图表自己的窗口只在仪表盘里。 */
export default defineComponent({
  name: "NetTrafficView",
  setup() {
    const route = useRoute();

    const report = ref<TrafficReport>({
      inbound: [],
      outbound: [],
      requested_seconds: 0,
      window_seconds: 0,
      totals: {
        connects: 0,
        messages_in: 0,
        recipients_in: 0,
        recipients_refused: 0,
        delivered_local: 0,
        outbound_sent: 0,
        outbound_deferred: 0,
        outbound_bounced: 0,
        spam_scanned: 0,
        spam_rejected: 0,
        spam_scan_errors: 0,
        spam_scan_nanos: 0,
      },
      series: [],
    });
    const loading = ref(true);
    const error = ref<string | undefined>(undefined);
    const since = ref<string>(DEFAULT_WINDOW);
    const sinceSelected = computed(() => new Set<string>([since.value]));
    function onWindowToggle(value: string): void {
      if (since.value === value) return;
      since.value = value;
      void load();
    }

    /** The chart's own window (bars read the loaded series; no refetch).
     *  The anchor is RENDER-TIME real time (see chartBars_): the bars'
     *  buckets are absolute UTC marks, so every recomputation draws the
     *  true current window — a reload can only shift bars by real time —
     *  while an idle open page keeps its last render (nothing here
     *  self-refreshes; there is no ticker). */
    const chartWindow = ref<ChartWindow>(DEFAULT_CHART);
    const chartPills = computed(() =>
      CHART_WINDOWS.map((w) => ({ value: w.value, label: t(w.labelKey) })),
    );
    const chartSelected = computed(() => new Set<string>([chartWindow.value]));

    /** The module IS the route segment, so a refresh or a deep link lands
     *  on it directly; anything but the three known names reads as the
     *  landing module (the legacy `/net-traffic` path carries no segment
     *  at all, and the redirect table lands it on the dashboard). */
    const module = computed<Module>(() => {
      const segment = route.params.module;
      return segment === "inbound" || segment === "outbound" ? segment : "dashboard";
    });

    async function load(): Promise<void> {
      loading.value = true;
      error.value = undefined;
      try {
        report.value = await rpc.call<TrafficReport>("admin.net.traffic", {
          since: since.value,
        });
      } catch (e) {
        toastError(e);
        error.value = t("err.adminFailed");
      } finally {
        loading.value = false;
      }
    }
    onMounted(load);

    // ── dashboard ────────────────────────────────────────────────────
    /** The visitor clusters per region (pure grouping, busiest first). */
    const visitors = computed(() => groupVisitors(report.value.inbound));
    /** The regions with no geography: they never get a fake anchor. */
    const unanchored = computed(() =>
      (["private", "unknown"] as const)
        .map((region) => visitors.value.get(region))
        .filter((v): v is NonNullable<typeof v> => Boolean(v)),
    );

    const chartBars_ = computed<ChartBar[]>(() => {
      const window = CHART_WINDOWS.find((w) => w.value === chartWindow.value) ?? CHART_WINDOWS[0];
      // Render-time real time, not a load-time snapshot: the buckets are
      // absolute UTC marks, so the same window renders the same bars
      // whenever it re-renders, and an idle tail renders as zero bars.
      const anchor = Math.floor(Date.now() / 1000);
      return chartBars(
        report.value.series,
        window,
        anchor,
        // The anchor is the newest bar's day: a step on an earlier date
        // carries the day prefix so two bars never share a label (F20).
        (step, stepSeconds) => barLabel(step, stepSeconds, anchor),
        (label, connects) =>
          `${label} — ${t("net.dash.tag.connects", { n: connects.toLocaleString() })}`,
      );
    });
    const chartTotal = computed(() =>
      chartBars_.value.reduce((sum, bar) => sum + bar.value, 0),
    );
    /** The dim-pair head + the readout line: the bar under the pointer
     *  (or keyboard focus) is the one that stays lit. The hot bar is
     *  remembered by its LABEL (the bucket's time), not by index: the
     *  bar set slides with the render-time anchor, so an index held
     *  across a reload would silently re-resolve to a different minute
     *  and announce it — a label that no longer exists simply unlights. */
    const chartHotLabel = ref<string | null>(null);
    const chartHotIndex = computed<number | null>(() => {
      if (chartHotLabel.value === null) return null;
      const index = chartBars_.value.findIndex((bar) => bar.label === chartHotLabel.value);
      return index === -1 ? null : index;
    });
    const chartReadout = computed(() => {
      const hot = chartHotIndex.value;
      if (hot !== null && chartBars_.value[hot]) return chartBars_.value[hot].hint;
      return t("net.dash.chart.total", { n: chartTotal.value.toLocaleString() });
    });

    // ── the two tables (unchanged shapes, plus the region column) ────
    const inboundColumns = computed(() => [
      { key: "peer", title: t("net.traffic.peer") },
      { key: "region", title: t("net.dash.colRegion") },
      { key: "connects", title: t("net.traffic.connects"), width: "110px", align: "right" as const },
    ]);
    const outboundColumns = computed(() => [
      { key: "relay", title: t("net.traffic.relay") },
      { key: "domains", title: t("net.traffic.domains") },
      { key: "sent", title: t("net.traffic.sent"), width: "90px", align: "right" as const, copyable: false },
      { key: "deferred", title: t("net.traffic.deferred"), width: "90px", align: "right" as const, copyable: false },
      { key: "bounced", title: t("net.traffic.bounced"), width: "90px", align: "right" as const, copyable: false },
    ]);

    /** The dashboard module's body. The globe mounts only once a report
     *  is in hand: the board's starting camera faces the busiest region,
     *  and a spinner's half-second is cheaper than a re-mounted board.
     *  The window pill rides the toolbar: cards AND globe AND the two
     *  tables all answer for the same window. */
    const dashboard = () => (
      <div class="ay-dash">
        <div class="ay-dash-toolbar">
          <HkPillToggleGroup
            label={t("net.traffic.window")}
            options={[...WINDOWS]}
            selected={sinceSelected.value}
            onToggle={onWindowToggle}
          />
          {/* The counter ring reaches one day back, so a wider pill is
             answered honestly rather than silently: the note names how
             far the numbers actually reach. */}
          {report.value.requested_seconds > report.value.window_seconds &&
            report.value.window_seconds > 0 && (
              <span class="ay-dash-reach">
                {t("net.dash.reach", {
                  n: Math.round(report.value.window_seconds / 3600).toLocaleString(),
                })}
              </span>
            )}
        </div>
        {error.value && <div class="ay-dash-error">{error.value}</div>}
        <div class="ay-dash-cards">
          <HkStatCard
            variant="chip"
            icon={ArrowDownLeft}
            tone="primary"
            label={t("net.dash.card.connects")}
            value={report.value.totals.connects.toLocaleString()}
          />
          <HkStatCard
            variant="chip"
            icon={Mail}
            tone="success"
            label={t("net.dash.card.messages")}
            value={report.value.totals.messages_in.toLocaleString()}
          />
          <HkStatCard
            variant="chip"
            icon={Send}
            tone="info"
            label={t("net.dash.card.sent")}
            value={report.value.totals.outbound_sent.toLocaleString()}
          />
          <HkStatCard
            variant="chip"
            icon={ShieldAlert}
            tone="warning"
            label={t("net.dash.card.refused")}
            value={report.value.totals.recipients_refused.toLocaleString()}
          />
        </div>
        {loading.value && report.value.series.length === 0 && report.value.inbound.length === 0 ? (
          <div class="ay-dash-loading" role="status">
            <HkSpinner size="lg" />
          </div>
        ) : (
          <div class="ay-dash-row">
            <section class="ay-dash-panel" aria-label={t("net.dash.visitors")}>
              <header class="ay-dash-panel-head">
                <Inbox size={15} aria-hidden="true" />
                <h2>{t("net.dash.visitors")}</h2>
                <span class="ay-dash-panel-note">{t("net.dash.segmentsNote")}</span>
              </header>
              <TrafficGlobe visitors={visitors.value} unanchored={unanchored.value} />
            </section>
            <aside class="ay-dash-panel" aria-label={t("net.dash.chart.title")}>
              <header class="ay-dash-panel-head">
                <h2>{t("net.dash.chart.title")}</h2>
                <HkPillToggleGroup
                  label={t("net.dash.chart.title")}
                  options={chartPills.value}
                  selected={chartSelected.value}
                  onToggle={(value: string) => {
                    if (value === chartWindow.value) return;
                    chartWindow.value = value as ChartWindow;
                    chartHotLabel.value = null;
                  }}
                />
              </header>
              <HkBarChart
                class="ay-dash-chart"
                bars={chartBars_.value}
                width={460}
                height={200}
                ariaLabel={`${t("net.dash.chart.title")} · ${chartReadout.value}`}
                emptyText={t("net.dash.chart.empty")}
                activeIndex={chartHotIndex.value}
                onHover={(index: number | null) => {
                  chartHotLabel.value = index === null ? null : chartBars_.value[index]?.label ?? null;
                }}
              />
              <p class="ay-dash-readout" aria-live="polite">
                {chartReadout.value}
              </p>
            </aside>
          </div>
        )}
      </div>
    );

    return () => {
      const outbound = module.value === "outbound";
      const table = module.value !== "dashboard";
      return (
        <HkScrollContainer class="ay-page" dockMode="pin">
          {{
            default: () =>
              table ? (
                <HkAdminTablePage
                  title={outbound ? t("net.traffic.out") : t("net.traffic.in")}
                  icon={outbound ? ArrowUpRight : ArrowDownLeft}
                  rows={outbound ? report.value.outbound : report.value.inbound}
                  columns={outbound ? outboundColumns.value : inboundColumns.value}
                  rowKey={outbound ? "relay" : "peer"}
                  loading={loading.value}
                  error={error.value}
                  emptyTitle={outbound ? t("net.traffic.emptyOut") : t("net.traffic.emptyIn")}
                >
                  {{
                    actions: () => (
                      <HkPillToggleGroup
                        label={t("net.traffic.window")}
                        options={[...WINDOWS]}
                        selected={sinceSelected.value}
                        onToggle={onWindowToggle}
                      />
                    ),
                    "cell-domains": ({ row }: { row: TrafficReport["outbound"][number] }) => (
                      <span class="muted">{row.domains.join(", ")}</span>
                    ),
                    "cell-region": ({ row }: { row: TrafficReport["inbound"][number] }) => (
                      <span class="muted">{t(REGION_LABEL_KEYS[row.region])}</span>
                    ),
                  }}
                </HkAdminTablePage>
              ) : (
                dashboard()
              ),
          }}
        </HkScrollContainer>
      );
    };
  },
});
