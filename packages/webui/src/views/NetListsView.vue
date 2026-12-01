<script setup lang="ts">
import { computed, onMounted, reactive, ref, type Directive } from "vue";
import { Ban, Check, Trash2, type LucideIcon } from "lucide-vue-next";

import {
  HkAddTile,
  HkButton,
  HkCardList,
  HkInput,
  HkListRow,
  HkPageHeader,
  HkRowActions,
  HkScrollContainer,
  HkSectionHeader,
  HkSkeletonList,
  HkSwitch,
  type HkMenuItem,
} from "@celestia-island/hikari";

import { rpc } from "../lib/rpc";
import { t } from "../lib/i18n";
import { toastError, toastSuccess } from "../lib/toast";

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
const busy = ref(false);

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

/** The rows' one action — the ⋯ menu, where a destructive step lives. */
const removeItems = computed<HkMenuItem[]>(() => [
  { key: "remove", label: t("net.lists.remove"), icon: Trash2, danger: true },
]);

onMounted(async () => {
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
  } catch (e) {
    toastError(e);
  } finally {
    loading.value = false;
  }
});

function payload(): Record<string, unknown> {
  return {
    allowlist: rules.allowlist,
    denylist: rules.denylist,
    variants: { ...variants },
  };
}

async function save(): Promise<void> {
  busy.value = true;
  try {
    await rpc.call("admin.policy.put", payload());
    toastSuccess(t("admin.saved"));
  } catch (e) {
    toastError(e);
  } finally {
    busy.value = false;
  }
}

async function apply(): Promise<void> {
  busy.value = true;
  try {
    await rpc.call("admin.policy.put", payload());
    const report = await rpc.call<{ reloaded: { service: string; ok: boolean }[] }>("admin.apply");
    const allOk = report.reloaded.every((r) => r.ok);
    if (allOk) toastSuccess(t("admin.applied"));
    else toastSuccess(t("admin.applyPartial"));
  } catch (e) {
    toastError(e);
  } finally {
    busy.value = false;
  }
}

/** The list whose inline add field is open — one at a time. */
const adding = ref<ListKey | null>(null);
const draft = ref("");

/** Focus the field of an inline editor the moment it mounts (the native
 *  `autofocus` attribute only fires on a document's first load). */
const vFocus: Directive<HTMLElement> = {
  mounted: (el) => el.querySelector("input")?.focus(),
};

function openAdd(key: ListKey): void {
  draft.value = "";
  adding.value = key;
}

/** Enter in the inline field: the rule joins its list, where the page's
 *  Save picks it up. A repeat is dropped, as HkTagInput never duplicated a
 *  tag; the server validates the syntax on Save. */
function commitAdd(key: ListKey): void {
  const rule = draft.value.trim();
  draft.value = "";
  if (!rule) return;
  if (rules[key].some((r) => r.toLowerCase() === rule.toLowerCase())) return;
  rules[key].push(rule);
}

/** The rows' one action: drop the rule from its list. A local edit like the
 *  add — the page's Save is the write, so nothing is confirmed here. */
function removeRule(key: ListKey, rule: string): void {
  rules[key] = rules[key].filter((r) => r !== rule);
}
</script>

<template>
  <HkScrollContainer class="ay-page" dock-mode="pin" :keyboard-scroll="false">
    <HkPageHeader :title="t('sidebar.net.lists')" :subtitle="t('net.lists.hint')">
      <template #actions>
        <HkButton :disabled="busy || loading" @click="save">{{ t("admin.save") }}</HkButton>
        <HkButton variant="ghost" :disabled="busy || loading" @click="apply">
          {{ t("admin.apply") }}
        </HkButton>
      </template>
    </HkPageHeader>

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
              <HkRowActions :items="removeItems" @select="removeRule(list.key, rule)" />
            </template>
          </HkListRow>
          <!-- The list-end seat: the add tile at rest, the inline field once
               it opens — on the rows' own inset, so the field lines up. -->
          <div class="ay-row-editor" role="listitem">
            <HkAddTile v-if="adding !== list.key" compact @click="openAdd(list.key)">
              {{ t("net.lists.placeholder") }}
            </HkAddTile>
            <HkInput
              v-else
              v-focus
              v-model="draft"
              :placeholder="t('net.lists.placeholder')"
              :submit-on-enter="() => commitAdd(list.key)"
              @keydown.esc="adding = null"
            />
          </div>
        </template>
        <template #empty>
          <div class="ay-row-editor">
            <HkSkeletonList :count="2" />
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
        <template v-if="!loading">
          <HkListRow
            v-for="row in SWITCHES"
            :key="row.key"
            :title="t(row.label)"
            :subtitle="t(row.note)"
          >
            <template #trailing>
              <HkSwitch v-model="variants[row.key]" :aria-label="t(row.label)" />
            </template>
          </HkListRow>
        </template>
        <template #empty>
          <div class="ay-row-editor">
            <HkSkeletonList :count="SWITCHES.length" />
          </div>
        </template>
      </HkCardList>
    </section>
  </HkScrollContainer>
</template>
