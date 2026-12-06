<script setup lang="ts">
import { computed, onMounted, reactive, ref } from "vue";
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

/** The four independent switches the backend stores under `policy.variants`. */
interface AddressVariants {
  inbound_dots: boolean;
  inbound_plus: boolean;
  outbound_dots: boolean;
  outbound_plus: boolean;
}

/** The two rule lists — one card list each. */
type ListKey = "denylist" | "allowlist";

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
    const report = await rpc.call<{ reloaded: { service: string; ok: boolean }[] }>("admin.apply");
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
  await persistWith({ ...rules, [key]: rules[key].filter((r) => r !== rule), variants: { ...variants } });
}

async function toggleVariant(key: keyof AddressVariants, on: boolean): Promise<void> {
  if (busy.value) return;
  await persistWith({ ...rules, variants: { ...variants, [key]: on } });
}
</script>

<template>
  <HkScrollContainer class="ay-page" dock-mode="pin" :keyboard-scroll="false">
    <HkPageHeader :title="t('sidebar.net.lists')" :subtitle="t('net.lists.hint')" />

    <section v-for="list in LISTS" :key="list.key" class="ay-section">
      <HkSectionHeader level="h2" :title="t(list.title)" :description="t(list.note)" />
      <HkCardList>
        <template v-if="!loading">
          <HkListRow
            v-for="rule in rules[list.key]"
            :key="rule"
            :icon="list.icon"
            icon-tone="muted"
            :title="rule"
            :subtitle="ruleNote(rule)"
          >
            <template #trailing>
              <HkRowActions
                v-if="canAdmin"
                :items="removeItems"
                @select="removeRule(list.key, rule)"
              />
            </template>
          </HkListRow>
        </template>
        <template #empty>
          <div class="ay-card-loading">
            <HkSkeletonList v-if="loading" :count="2" />
            <!-- An unknown answer is not a fact: the failure state says
                 so instead of "no rules" (a false statement about the
                 deployment's deny list — R9). -->
            <HkEmptyState
              v-else-if="loadFailed"
              :title="t('net.lists.loadFailedTitle')"
              :description="t('net.lists.loadFailedHint')"
            />
            <!-- The settled-empty arm rides the family's empty-state panel
                 (hikari's universal placeholder), never a bare text line. -->
            <HkEmptyState v-else :title="t('net.lists.empty')" />
          </div>
        </template>
      </HkCardList>
    </section>

    <section class="ay-section">
      <HkSectionHeader
        level="h2"
        :title="t('net.lists.variants')"
        :description="t('net.lists.variantsHint')"
      />
      <HkCardList>
        <template v-if="!loading && !loadFailed">
          <HkListRow
            v-for="row in SWITCHES"
            :key="row.key"
            :title="t(row.label)"
            :subtitle="t(row.note)"
          >
            <template #trailing>
              <HkSwitch
                :model-value="variants[row.key]"
                :aria-label="t(row.label)"
                :disabled="busy || !canAdmin"
                @update:model-value="(v: boolean) => toggleVariant(row.key, v)"
              />
            </template>
          </HkListRow>
        </template>
        <template #empty>
          <div class="ay-card-loading">
            <HkSkeletonList v-if="loading" :count="SWITCHES.length" />
            <!-- A refused read leaves the switch positions unknown:
                 rendering them as facts would be the same lie the rules
                 list's emptiness would be (R17). -->
            <HkEmptyState
              v-else-if="loadFailed"
              :title="t('net.lists.loadFailedTitle')"
              :description="t('net.lists.loadFailedHint')"
            />
          </div>
        </template>
      </HkCardList>
    </section>

    <!-- The add-rule window: the fill-in form the header "+" opens. -->
    <HkAdaptiveDialog
      v-model="createOpen"
      :title="t('net.lists.addRule')"
      width="28rem"
    >
      <div class="ay-dialog-form">
        <HkSelect
          v-model="createKind"
          :label="t('net.lists.kind')"
          :options="[
            { value: 'denylist', label: t('net.lists.deny') },
            { value: 'allowlist', label: t('net.lists.allow') },
          ]"
        />
        <HkInput
          v-model="createDraft"
          :label="t('net.lists.rule')"
          :placeholder="t('net.lists.placeholder')"
          :submit-on-enter="() => submitCreate()"
        />
        <p class="muted ay-dialog-note">{{ t("net.lists.ruleHint") }}</p>
      </div>
      <template #footer>
        <HkButton
          variant="primary"
          :loading="busy"
          :disabled="!createDraft.trim() || !canAdmin"
          @click="submitCreate"
        >
          {{ t("admin.create") }}
        </HkButton>
      </template>
    </HkAdaptiveDialog>
  </HkScrollContainer>
</template>

<style scoped>
/* An in-card loading lane (the skeletons): the card is unpadded by
   contract, so the lane carries the rows' own inset — full-bleed bars
   would be cut through by the card's rounded corners. */
.ay-card-loading {
  padding: var(--space-12, 0.75rem) var(--space-16, 1rem);
}

/* The secondary window's field stack: one column, the note under the
   input, mirroring the family's dialog forms. */
.ay-dialog-form {
  display: flex;
  flex-direction: column;
  gap: var(--space-12, 0.75rem);
}
.ay-dialog-note {
  margin: 0;
  font-size: var(--text-xs, 0.75rem);
}
</style>
