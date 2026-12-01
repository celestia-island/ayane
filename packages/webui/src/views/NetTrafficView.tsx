import { computed, defineComponent, onMounted, ref } from "vue";
import { useRoute, useRouter } from "vue-router";
import { ArrowDownLeft, ArrowUpRight } from "lucide-vue-next";

import {
  HkAdminTablePage,
  HkDockBar,
  HkPillToggleGroup,
  HkScrollContainer,
} from "@celestia-island/hikari";

import { rpc } from "../lib/rpc";
import { t } from "../lib/i18n";
import { toastError } from "../lib/toast";

interface InboundPeer {
  peer: string;
  connects: number;
}

interface OutboundPeer {
  relay: string;
  domains: string[];
  sent: number;
  deferred: number;
  bounced: number;
}

interface TrafficReport {
  inbound: InboundPeer[];
  outbound: OutboundPeer[];
}

/** The page's two modules — the bottom dock's single-choice pills, and the
 *  route segment behind them (`/net-traffic/inbound` · `/net-traffic/outbound`). */
type Module = "inbound" | "outbound";

/** The report windows, narrowest first — the single-choice pill strip's
 *  options. HkPillToggleGroup is multi-select by contract: this host
 *  keeps exactly ONE window in the set and a toggle replaces it. */
const WINDOWS = [
  { value: "24h", label: "24h" },
  { value: "72h", label: "72h" },
  { value: "168h", label: "7d" },
] as const;
const DEFAULT_WINDOW = "72h";

function isModule(value: unknown): value is Module {
  return value === "inbound" || value === "outbound";
}

/** 流量统计：谁来访问过我们（inbound connect），我们往谁发（outbound relay）。
 *  一页一个模块（底部 dock 单选切换，模块 = 路由段）；一份报告喂两个模块，
 *  时间窗在页头 actions。 */
export default defineComponent({
  name: "NetTrafficView",
  setup() {
    const route = useRoute();
    const router = useRouter();

    const report = ref<TrafficReport>({ inbound: [], outbound: [] });
    const loading = ref(true);
    const error = ref<string | undefined>(undefined);
    const since = ref<string>(DEFAULT_WINDOW);
    const sinceSelected = computed(() => new Set<string>([since.value]));
    function onWindowToggle(value: string): void {
      if (since.value === value) return;
      since.value = value;
      void load();
    }

    /** The module IS the route segment, so a refresh or a deep link lands
     *  on it directly; anything but the two known names reads as inbound
     *  (the legacy `/net-traffic` path carries no segment at all). */
    const module = computed<Module>(() => (route.params.module === "outbound" ? "outbound" : "inbound"));
    const moduleSelected = computed(() => new Set<string>([module.value]));
    function onModuleToggle(value: string): void {
      // Single choice, the window strip's contract: re-pressing the active
      // pill keeps the module — the set always holds exactly one value.
      if (!isModule(value) || value === module.value) return;
      void router.replace(`/net-traffic/${value}`).catch(() => undefined);
    }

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

    const inboundColumns = computed(() => [
      { key: "peer", title: t("net.traffic.peer") },
      { key: "connects", title: t("net.traffic.connects"), width: "120px", align: "right" as const },
    ]);
    const outboundColumns = computed(() => [
      { key: "relay", title: t("net.traffic.relay") },
      { key: "domains", title: t("net.traffic.domains") },
      { key: "sent", title: t("net.traffic.sent"), width: "90px", align: "right" as const, copyable: false },
      { key: "deferred", title: t("net.traffic.deferred"), width: "90px", align: "right" as const, copyable: false },
      { key: "bounced", title: t("net.traffic.bounced"), width: "90px", align: "right" as const, copyable: false },
    ]);

    return () => {
      const outbound = module.value === "outbound";
      return (
        <HkScrollContainer class="ay-page" dockMode="pin">
          {{
            default: () => (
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
                  "cell-domains": ({ row }: { row: OutboundPeer }) => (
                    <span class="muted">{row.domains.join(", ")}</span>
                  ),
                }}
              </HkAdminTablePage>
            ),
            // `anchor="plane"` — the in-flow anchor, the one hikari's dock
            // slot is documented for (chest DockBar.tsx: "plane: … hikari's
            // container dock slot"). The pin slot measures THIS wrapper and
            // shrinks the viewport by its full box, so the table never runs
            // under the dock. The compass `bottom` anchor is position:
            // absolute: inside the slot it yields a zero-height wrapper and
            // floats the surface over the last rows with nothing reserved.
            dockBottom: () => (
              <HkDockBar anchor="plane" surface="glass">
                <HkPillToggleGroup
                  label={t("net.modules")}
                  options={[
                    { value: "inbound", label: t("net.traffic.in") },
                    { value: "outbound", label: t("net.traffic.out") },
                  ]}
                  selected={moduleSelected.value}
                  onToggle={onModuleToggle}
                />
              </HkDockBar>
            ),
          }}
        </HkScrollContainer>
      );
    };
  },
});
