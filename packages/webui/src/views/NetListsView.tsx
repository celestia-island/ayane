import { computed, defineComponent, onMounted, reactive, ref } from "vue";
import { Ban, Check, Trash2, type LucideIcon } from "lucide-vue-next";

import {
  HkAdaptiveDialog,
  HkButton,
  HkCardList,
  HkEmptyState,
  HkInput,
  HkListRow,
  HkPageHeader,
  HkRowActions,
  HkScrollContainer,
  HkSectionHeader,
  HkSelect,
  HkSkeletonList,
  HkSwitch,
  type HkMenuItem,
} from "@celestia-island/hikari";

import { rpc } from "../lib/rpc";
import { t } from "../lib/i18n";
import { toastError, toastSuccess } from "../lib/toast";
import { usePageCreateAction } from "../lib/pageChrome";
import { useAuthority } from "../lib/authority";

import "./NetListsView.scss";

/** The four independent switches the backend stores under `policy.variants`. */
interface AddressVariants {
  inbound_dots: boolean;
  inbound_plus: boolean;
  outbound_dots: boolean;
  outbound_plus: boolean;
}

/** The two rule lists — one card list each. */
type ListKey = "denylist" | "allowlist";

/** The net lists page — the deny/allow rule cards and the four address
 *  variants, each an `HkCardList` whose loading lane lives in the `empty`
 *  slot. The page's add affordance is the header `+` (the family's Create
 *  slot); its form lives in the page's own HkAdaptiveDialog window. */
export default defineComponent({
  name: "NetListsView",
  setup() {
    const rules = reactive<Record<ListKey, string[]>>({
      denylist: [],
      allowlist: [],
    });
    // Every switch starts off: an old policy that never carried variants renders
    // exactly as it did before, and a read that comes back without them keeps it
    // that way.
    const variants = reactive<AddressVariants>({
      inbound_dots: false,
      inbound_plus: false,
      outbound_dots: false,
      outbound_plus: false,
    });
    const loading = ref(true);
    /** The load was REFUSED or failed: an unknown answer is not a fact, and
     *  "no rules yet" would state the list's most security-relevant fact
     *  (an empty deny list) about data the page never saw (R9). */
    const loadFailed = ref(false);
    const busy = ref(false);
    // The write posture: an auditor (read-only tier) reads everything but
    // faces no live write control — the server refuses the writes anyway;
    // the button must not pose (the UsersView standard, 2026-12-06 RBAC).
    const { canAdmin } = useAuthority();

    /** The two editable lists, in the reading order the page shows them. */
    const LISTS: { key: ListKey; icon: LucideIcon; title: string; note: string }[] = [
      { key: "denylist", icon: Ban, title: "net.lists.deny", note: "net.lists.denyNote" },
      { key: "allowlist", icon: Check, title: "net.lists.allow", note: "net.lists.allowNote" },
    ];

    /** The four switches, in the reading order the page shows them. */
    const SWITCHES: {
      key: keyof AddressVariants;
      label: string;
      note: string;
    }[] = [
      { key: "inbound_dots", label: "net.lists.inboundDots", note: "net.lists.inboundDotsNote" },
      { key: "inbound_plus", label: "net.lists.inboundPlus", note: "net.lists.inboundPlusNote" },
      { key: "outbound_dots", label: "net.lists.outboundDots", note: "net.lists.outboundDotsNote" },
      { key: "outbound_plus", label: "net.lists.outboundPlus", note: "net.lists.outboundPlusNote" },
    ];

    /** What a rule matches, by the shape the hint documents: a bare address is
     *  one sender, a leading `@` is the whole domain. */
    function ruleNote(rule: string): string {
      return t(rule.startsWith("@") ? "net.lists.ruleDomain" : "net.lists.ruleAddress");
    }

    /** The rows' one action — the ⋯ menu, where the remove lives. */
    const removeItems = computed<HkMenuItem[]>(() => [
      { key: "remove", label: t("net.lists.remove"), icon: Trash2, danger: true },
    ]);

    async function load(): Promise<void> {
      try {
        const result = await rpc.call<{
          allowlist: string[];
          denylist: string[];
          variants?: Partial<AddressVariants>;
        }>("admin.policy.get");
        rules.allowlist = result.allowlist;
        rules.denylist = result.denylist;
        for (const key of Object.keys(variants) as (keyof AddressVariants)[]) {
          variants[key] = result.variants?.[key] === true;
        }
        loadFailed.value = false;
      } catch (e) {
        // An unknown answer renders as unknown (the failure state), never
        // as the settled-empty copy — and never as stale rows posing as a
        // fresh answer: the roster clears its rows on every non-success
        // (R8) and this page does the same (R17). Otherwise a failed
        // reload keeps the old deny list on screen, unlabelled — the
        // deployment's most security-relevant fact, stated without having
        // seen it.
        loadFailed.value = true;
        rules.allowlist = [];
        rules.denylist = [];
        for (const key of Object.keys(variants) as (keyof AddressVariants)[]) {
          variants[key] = false;
        }
        toastError(e);
      } finally {
        loading.value = false;
      }
    }
    onMounted(load);

    /** Submit means EFFECT: the NEXT state is computed from the caller's
     *  delta, written, applied, and only then lands in the page — what a row
     *  shows is what the server answered. A refused write leaves the page
     *  exactly as the server holds it (the local arrays never moved). */
    async function persistWith(next: {
      allowlist: string[];
      denylist: string[];
      variants: AddressVariants;
    }): Promise<void> {
      busy.value = true;
      try {
        await rpc.call("admin.policy.put", {
          allowlist: next.allowlist,
          denylist: next.denylist,
          variants: { ...next.variants },
        });
        const report = await rpc.call<{ reloaded: { service: string; ok: boolean }[] }>(
          "admin.apply",
        );
        const allOk = report.reloaded.length > 0 && report.reloaded.every((r) => r.ok);
        toastSuccess(allOk ? t("admin.applied") : t("admin.applyPartial"));
        await load();
        return;
      } catch (e) {
        toastError(e);
        await load();
      } finally {
        busy.value = false;
      }
    }

    // ── the create window (the header "+") ────────────────────────────────

    const createOpen = ref(false);
    const createKind = ref<ListKey>("denylist");
    const createDraft = ref("");

    /** The header "+": the page's only add affordance. The form lives in the
     *  secondary window; nothing expands in the page body. */
    usePageCreateAction({
      label: () => t("net.lists.addRule"),
      onCreate: () => {
        createKind.value = "denylist";
        createDraft.value = "";
        createOpen.value = true;
      },
      disabled: busy,
      visible: () => canAdmin.value,
    });

    async function submitCreate(): Promise<void> {
      const rule = createDraft.value.trim();
      if (!rule || busy.value) return;
      const key = createKind.value;
      if (rules[key].some((r) => r.toLowerCase() === rule.toLowerCase())) {
        createOpen.value = false;
        createDraft.value = "";
        return;
      }
      const next = { ...rules, [key]: [...rules[key], rule], variants: { ...variants } };
      createOpen.value = false;
      createDraft.value = "";
      await persistWith(next);
    }

    /** The rows' one row action: drop the rule. Immediate write, no confirm —
     *  a rule re-add is one "+" away. */
    async function removeRule(key: ListKey, rule: string): Promise<void> {
      if (busy.value) return;
      await persistWith({
        ...rules,
        [key]: rules[key].filter((r) => r !== rule),
        variants: { ...variants },
      });
    }

    async function toggleVariant(key: keyof AddressVariants, on: boolean): Promise<void> {
      if (busy.value) return;
      await persistWith({ ...rules, variants: { ...variants, [key]: on } });
    }

    return () => (
      <HkScrollContainer class="ay-page" dockMode="pin" keyboardScroll={false}>
        <HkPageHeader title={t("sidebar.net.lists")} subtitle={t("net.lists.hint")} />

        {LISTS.map((list) => (
          <section class="ay-section" key={list.key}>
            <HkSectionHeader level="h2" title={t(list.title)} description={t(list.note)} />
            <HkCardList>
              {{
                default: () =>
                  !loading.value ? (
                    <>
                      {rules[list.key].map((rule) => (
                        <HkListRow
                          key={rule}
                          icon={list.icon}
                          iconTone="muted"
                          title={rule}
                          subtitle={ruleNote(rule)}
                        >
                          {{
                            trailing: () =>
                              canAdmin.value ? (
                                <HkRowActions
                                  items={removeItems.value}
                                  onSelect={() => removeRule(list.key, rule)}
                                />
                              ) : null,
                          }}
                        </HkListRow>
                      ))}
                    </>
                  ) : null,
                empty: () => (
                  <div class="ay-card-loading">
                    {loading.value ? (
                      <HkSkeletonList count={2} />
                    ) : loadFailed.value ? (
                      /* An unknown answer is not a fact: the failure state
                         says so instead of "no rules" (a false statement
                         about the deployment's deny list — R9). */
                      <HkEmptyState
                        title={t("net.lists.loadFailedTitle")}
                        description={t("net.lists.loadFailedHint")}
                      />
                    ) : (
                      /* The settled-empty arm rides the family's empty-state
                         panel (hikari's universal placeholder), never a bare
                         text line. */
                      <HkEmptyState title={t("net.lists.empty")} />
                    )}
                  </div>
                ),
              }}
            </HkCardList>
          </section>
        ))}

        <section class="ay-section">
          <HkSectionHeader
            level="h2"
            title={t("net.lists.variants")}
            description={t("net.lists.variantsHint")}
          />
          <HkCardList>
            {{
              default: () =>
                !loading.value && !loadFailed.value ? (
                  <>
                    {SWITCHES.map((row) => (
                      <HkListRow key={row.key} title={t(row.label)} subtitle={t(row.note)}>
                        {{
                          trailing: () => (
                            <HkSwitch
                              modelValue={variants[row.key]}
                              ariaLabel={t(row.label)}
                              disabled={busy.value || !canAdmin.value}
                              onUpdate:modelValue={(v: boolean) => toggleVariant(row.key, v)}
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
                    <HkSkeletonList count={SWITCHES.length} />
                  ) : loadFailed.value ? (
                    /* A refused read leaves the switch positions unknown:
                       rendering them as facts would be the same lie the rules
                       list's emptiness would be (R17). */
                    <HkEmptyState
                      title={t("net.lists.loadFailedTitle")}
                      description={t("net.lists.loadFailedHint")}
                    />
                  ) : null}
                </div>
              ),
            }}
          </HkCardList>
        </section>

        {/* The add-rule window: the fill-in form the header "+" opens. */}
        <HkAdaptiveDialog
          modelValue={createOpen.value}
          title={t("net.lists.addRule")}
          width="28rem"
          onUpdate:modelValue={(v: boolean) => (createOpen.value = v)}
        >
          {{
            default: () => (
              <div class="ay-dialog-form">
                <HkSelect
                  modelValue={createKind.value}
                  label={t("net.lists.kind")}
                  options={[
                    { value: "denylist", label: t("net.lists.deny") },
                    { value: "allowlist", label: t("net.lists.allow") },
                  ]}
                  onUpdate:modelValue={(v: string) => (createKind.value = v as ListKey)}
                />
                <HkInput
                  modelValue={createDraft.value}
                  label={t("net.lists.rule")}
                  placeholder={t("net.lists.placeholder")}
                  submitOnEnter={() => submitCreate()}
                  onUpdate:modelValue={(v: string) => (createDraft.value = v)}
                />
                <p class="muted ay-dialog-note">{t("net.lists.ruleHint")}</p>
              </div>
            ),
            footer: () => (
              <HkButton
                variant="primary"
                loading={busy.value}
                disabled={!createDraft.value.trim() || !canAdmin.value}
                onClick={() => submitCreate()}
              >
                {t("admin.create")}
              </HkButton>
            ),
          }}
        </HkAdaptiveDialog>
      </HkScrollContainer>
    );
  },
});
