import { defineComponent, onMounted, ref } from "vue";
import { KeyRound, Plug } from "lucide-vue-next";

import {
  HkAdaptiveDialog,
  HkButton,
  HkCardList,
  HkConfirmDialog,
  HkCopyBadge,
  HkEmptyState,
  HkListRow,
  HkPageHeader,
  HkScrollContainer,
  HkSkeletonList,
  HkSwitch,
} from "@celestia-island/hikari";

import { rpc } from "../lib/rpc";
import { t } from "../lib/i18n";
import { toastError, toastSuccess } from "../lib/toast";
import { usePageWindowAction } from "../lib/pageChrome";
import { useAuthority } from "../lib/authority";

import "./NetMcpView.scss";

interface McpGet {
  tools: string[];
  hasToken: boolean;
}

/** MCP 工具目录 + 专用 token（旋转后单次展示）。 */
const CATALOG = [
  { name: "state.get", descKey: "net.mcp.desc.stateGet" },
  { name: "state.put", descKey: "net.mcp.desc.statePut" },
  { name: "apply", descKey: "net.mcp.desc.apply" },
  { name: "dns.check", descKey: "net.mcp.desc.dnsCheck" },
] as const;

/** The MCP page — one card of toggle rows over the static tool catalog, a
 *  header-window rotate/mint action, and the minted token in its own
 *  dismiss-on-purpose window. A toggle writes immediately; there is no
 *  page-level Save. */
export default defineComponent({
  name: "NetMcpView",
  setup() {
    const enabled = ref<string[]>([]);
    const hasToken = ref(false);
    const busy = ref(false);
    // The write posture (the UsersView standard): an auditor reads the
    // roster but faces no live write control.
    const { canAdmin } = useAuthority();
    const loading = ref(true);
    /** The slice never loaded: saving here would overwrite the server's tool
     *  list with THIS page's (empty) default, so save and rotate rest until a
     *  successful read. */
    const loadFailed = ref(false);
    const rotateConfirm = ref(false);
    /** The rotation's answer lives in its own window (the token shows once —
     *  a window the operator closes on purpose, not a section that appears
     *  on the page). */
    const mintedOpen = ref(false);
    const minted = ref<string | null>(null);

    /** The rotate/mint action is header chrome (the Window slot): it opens
     *  the named confirm, and the answer lands in its own window. */
    usePageWindowAction({
      label: () => (hasToken.value ? t("net.mcp.rotate") : t("net.mcp.mint")),
      icon: KeyRound,
      onOpen: () => (rotateConfirm.value = true),
      disabled: busy,
      visible: () => !loadFailed.value && !loading.value && canAdmin.value,
    });

    async function load(): Promise<void> {
      loadFailed.value = false;
      try {
        const result = await rpc.call<McpGet>("admin.mcp.get");
        enabled.value = result.tools;
        hasToken.value = result.hasToken;
      } catch (e) {
        loadFailed.value = true;
        toastError(e);
      } finally {
        loading.value = false;
      }
    }
    onMounted(load);

    /** A toggle writes immediately — what the row shows is what the server
     *  holds; there is no page-level Save any more. */
    async function toggle(name: string, on: boolean): Promise<void> {
      const next = on ? [...enabled.value, name] : enabled.value.filter((n) => n !== name);
      busy.value = true;
      try {
        await rpc.call("admin.mcp.put", { tools: next });
        enabled.value = next;
        toastSuccess(t("admin.saved"));
      } catch (e) {
        toastError(e);
      } finally {
        busy.value = false;
      }
    }

    async function confirmRotate(): Promise<void> {
      rotateConfirm.value = false;
      busy.value = true;
      try {
        const result = await rpc.call<{ token: string | null }>("admin.mcp.put", {
          tools: enabled.value,
          rotateToken: true,
        });
        minted.value = result.token;
        await load();
        // The token shows ONCE — in a window, not as a new page section.
        mintedOpen.value = true;
      } catch (e) {
        toastError(e);
      } finally {
        busy.value = false;
      }
    }

    return () => (
      <HkScrollContainer class="ay-page" dockMode="pin" keyboardScroll={false}>
        <HkPageHeader title={t("sidebar.net.mcp")} subtitle={t("net.mcp.note")} />

        <section class="ay-section">
          <HkCardList>
            {{
              default: () =>
                !loading.value && !loadFailed.value ? (
                  <>
                    {CATALOG.map((tool) => (
                      <HkListRow
                        key={tool.name}
                        icon={Plug}
                        iconTone="muted"
                        title={tool.name}
                        subtitle={t(tool.descKey)}
                      >
                        {{
                          trailing: () => (
                            <HkSwitch
                              modelValue={enabled.value.includes(tool.name)}
                              ariaLabel={tool.name}
                              disabled={busy.value || !canAdmin.value}
                              onUpdate:modelValue={(v: boolean) => toggle(tool.name, v)}
                            />
                          ),
                        }}
                      </HkListRow>
                    ))}
                  </>
                ) : null,
              empty: () => (
                <div class="ay-card-loading">
                  {loading.value ? (
                    <HkSkeletonList count={CATALOG.length} />
                  ) : loadFailed.value ? (
                    /* A refused read leaves every tool's state unknown: the
                       catalog rendering as switched-off facts would be the
                       same lie the rules list's refusal would be (R9/R17) —
                       the failure arm is the answer, never the rows. */
                    <HkEmptyState
                      title={t("net.mcp.loadFailedTitle")}
                      description={t("net.mcp.loadFailedHint")}
                    />
                  ) : null}
                  {/* No settled arm, on purpose: a settled read always renders
                      the static CATALOG rows (four entries, unconditionally),
                      so this slot fires only while loading or refused — the
                      two arms above are exhaustive for every state the slot
                      can ever see. A healthy read of zero ENABLED tools still
                      shows all four rows, switches off — the server's own
                      fact, not a blank card. */}
                </div>
              ),
            }}
          </HkCardList>
        </section>

        {/* The rotation confirm: named, not silent (the family's
            destructive-action principle). */}
        <HkConfirmDialog
          open={rotateConfirm.value}
          title={t("net.mcp.rotateConfirmTitle")}
          message={t("net.mcp.rotateConfirmMessage")}
          confirmLabel={hasToken.value ? t("net.mcp.rotate") : t("net.mcp.mint")}
          loading={busy.value}
          onConfirm={() => confirmRotate()}
          onCancel={() => (rotateConfirm.value = false)}
          onUpdate:open={(v: boolean) => {
            if (!v) rotateConfirm.value = false;
          }}
        />

        {/* The minted token's own window: shown once, dismissed on purpose. */}
        <HkAdaptiveDialog
          modelValue={mintedOpen.value}
          title={t("net.mcp.tokenTitle")}
          width="30rem"
          onUpdate:modelValue={(v: boolean) => (mintedOpen.value = v)}
        >
          {{
            default: () => (
              <div class="ay-mcp-minted">
                <code class="ay-mcp-token">{minted.value}</code>
                <p class="muted">{t("net.mcp.tokenOnce")}</p>
                <HkCopyBadge value={minted.value ?? undefined}>{t("net.mcp.copy")}</HkCopyBadge>
              </div>
            ),
            footer: () => (
              <HkButton variant="primary" onClick={() => (mintedOpen.value = false)}>
                {t("admin.cancel")}
              </HkButton>
            ),
          }}
        </HkAdaptiveDialog>
      </HkScrollContainer>
    );
  },
});
