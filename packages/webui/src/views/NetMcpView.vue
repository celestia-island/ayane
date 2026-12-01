<script setup lang="ts">
import { onMounted, ref } from "vue";
import { KeyRound, Plug } from "lucide-vue-next";

import {
  HkButton,
  HkCardList,
  HkConfirmDialog,
  HkCopyBadge,
  HkListRow,
  HkPageHeader,
  HkScrollContainer,
  HkSkeletonList,
  HkSwitch,
} from "@celestia-island/hikari";

import { rpc } from "../lib/rpc";
import { t } from "../lib/i18n";
import { toastError, toastSuccess } from "../lib/toast";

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

const enabled = ref<string[]>([]);
const hasToken = ref(false);
const busy = ref(false);
const loading = ref(true);
const minted = ref<string | null>(null);
/** The slice never loaded: saving here would overwrite the server's tool
 *  list with THIS page's (empty) default, so save and rotate rest until a
 *  successful read. */
const loadFailed = ref(false);
const rotateConfirm = ref(false);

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

function toggle(name: string, on: boolean): void {
  enabled.value = on
    ? [...enabled.value, name]
    : enabled.value.filter((n) => n !== name);
}

async function save(): Promise<void> {
  busy.value = true;
  try {
    await rpc.call("admin.mcp.put", { tools: enabled.value });
    toastSuccess(t("admin.saved"));
    await load();
  } catch (e) {
    toastError(e);
  } finally {
    busy.value = false;
  }
}

async function confirmRotate(): Promise<void> {
  rotateConfirm.value = false;
  await rotate();
}

async function rotate(): Promise<void> {
  busy.value = true;
  try {
    const result = await rpc.call<{ token: string | null }>("admin.mcp.put", {
      tools: enabled.value,
      rotateToken: true,
    });
    minted.value = result.token;
    await load();
  } catch (e) {
    toastError(e);
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <HkScrollContainer class="ay-page" dock-mode="pin" :keyboard-scroll="false">
    <HkPageHeader :title="t('sidebar.net.mcp')" :subtitle="t('net.mcp.note')">
      <template #actions>
        <!-- Both actions rest until the slice has READ successfully:
             saving the page's own empty list over the server's would
             retire every enabled tool, and rotation needs the same
             ground truth. -->
        <HkButton :disabled="busy || loadFailed" @click="save">{{ t("admin.save") }}</HkButton>
        <!-- A labelled ghost, not an icon button: rotating retires the
             token every MCP caller holds, so the action names itself —
             and confirms, for the same reach. -->
        <HkButton variant="ghost" :disabled="busy || loadFailed" @click="rotateConfirm = true">
          <KeyRound :size="14" /> {{ hasToken ? t("net.mcp.rotate") : t("net.mcp.mint") }}
        </HkButton>
      </template>
    </HkPageHeader>

    <section class="ay-section">
      <HkCardList>
        <template v-if="!loading">
          <HkListRow
            v-for="tool in CATALOG"
            :key="tool.name"
            :icon="Plug"
            icon-tone="muted"
            :title="tool.name"
            :subtitle="t(tool.descKey)"
          >
            <template #trailing>
              <HkSwitch
                :model-value="enabled.includes(tool.name)"
                :aria-label="tool.name"
                @update:model-value="(v: boolean) => toggle(tool.name, v)"
              />
            </template>
          </HkListRow>
        </template>
        <template #empty>
          <div class="ay-row-editor">
            <HkSkeletonList :count="CATALOG.length" />
          </div>
        </template>
      </HkCardList>
    </section>

    <!-- The minted token stays on the page until it is left — the server
         answers it once, on the rotation reply. -->
    <section v-if="minted" class="ay-section">
      <HkCardList>
        <HkListRow :icon="KeyRound" icon-tone="muted" :title="t('net.mcp.tokenTitle')" :subtitle="t('net.mcp.tokenOnce')">
          <code class="ay-mcp-token">{{ minted }}</code>
          <template #trailing>
            <HkCopyBadge :value="minted ?? undefined">{{ t("net.mcp.copy") }}</HkCopyBadge>
          </template>
        </HkListRow>
      </HkCardList>
    </section>

    <!-- Rotation retires the token every MCP caller holds: named, not
         silent (the family's destructive-action principle). -->
    <HkConfirmDialog
      :open="rotateConfirm"
      :title="t('net.mcp.rotateConfirmTitle')"
      :message="t('net.mcp.rotateConfirmMessage')"
      :confirm-label="hasToken ? t('net.mcp.rotate') : t('net.mcp.mint')"
      :loading="busy"
      @confirm="confirmRotate"
      @cancel="rotateConfirm = false"
      @update:open="(v: boolean) => { if (!v) rotateConfirm = false; }"
    />
  </HkScrollContainer>
</template>

<style scoped>

/* One box that wraps a long token inside itself — an inline box would be
   sliced into a fragment per line on a narrow screen. */
.ay-mcp-token {
  display: inline-block;
  max-width: 100%;
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 0.8rem;
  word-break: break-all;
  padding: 8px 10px;
  border-radius: 8px;
  background: rgb(var(--color-surface));
  border: 1px solid rgb(var(--color-border) / 60%);
}
</style>
