<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { FileDown, Files, Paperclip, Send } from "lucide-vue-next";
import { useRoute, useRouter } from "vue-router";

import {
  HkButton,
  HkInput,
  HkMarkdownEditor,
  HkMenu,
  HkModal,
  HkSectionCard,
  HkTag,
  HkTagInput,
  type HkMarkdownEditorView,
  type HkMenuItem,
  type HkTagOption,
} from "@celestia-island/hikari";

import { rpc } from "../lib/rpc";
import { t } from "../lib/i18n";
import { toastError, toastSuccess } from "../lib/toast";
import { currentIdentity, identityParams } from "../lib/identity";

interface Identity {
  address: string;
  display_name: string;
  kind: "personal" | "shared";
}

interface Template {
  id: string;
  owner: string;
  name: string;
  subject: string;
  body: string;
}

interface DraftAttachment {
  filename: string;
  content_type: string;
  /** Raw File held client-side until the send. */
  file: File;
}

const route = useRoute();
const router = useRouter();
/** The From address follows the GLOBAL identity switcher (the header
 *  centre names the mailbox in use on every page) — the composer no
 *  longer carries a second, competing selector. */
const from = computed(() => currentIdentity());
/**
 * The chip field emits one key per entry — but a PASTE of
 * `a@x, b@y; c@z` arrives as a single key, and one chip holding three
 * addresses cannot be parsed by the server (it refuses the whole send).
 * Splitting here keeps the field's contract honest: one address, one chip.
 */
function onRecipientsChange(next: string[]): void {
  const split = next
    .flatMap((entry) => entry.split(/[,;]/))
    .map((entry) => entry.trim())
    .filter(Boolean);
  // Only write back when the split actually changed the shape — an
  // ordinary single-address add keeps the reference and the field's own
  // chips.
  const same = split.length === next.length && split.every((entry, i) => entry === next[i]);
  if (!same) to.value = split;
}

/** The panel's rows: label = the display name (falling back to the
 *  address), meta = the address when a name exists. */
const contactOptions = computed<HkTagOption[]>(() =>
  contacts.value.map((contact) =>
    contact.name
      ? { key: contact.address, label: contact.name, meta: contact.address }
      : { key: contact.address, label: contact.address },
  ),
);
/** The recipient SET, one chip each — the family's tag editor (chips
 *  in the bordered field, a chevron opening the searchable panel, free
 *  text allowed: an address the catalog has never seen is still a valid
 *  recipient). */
const to = ref<string[]>([]);
/** The correspondent catalog (mail.contacts): everyone who has ever sent
 *  this mailbox mail, newest first — the panel filters it locally, so the
 *  search itself never waits on the network. */
const contacts = ref<{ address: string; name?: string }[]>([]);
const subject = ref("");
const body = ref("");
/** Which panes the editor shows — the editor's own segmented control
 *  flips this. The mail itself is always sent rendered: the raw text is
 *  the plain alternative, its rendering the HTML part. */
const bodyView = ref<HkMarkdownEditorView>("both");
const busy = ref(false);
const savingDraft = ref(false);
/** The draft being edited (send retires it; a plain send passes nothing). */
const draftUid = ref<string | null>(null);

const identities = ref<Identity[]>([]);
const templates = ref<Template[]>([]);
const attachments = ref<DraftAttachment[]>([]);
const templateMenuOpen = ref(false);
const templateMenuAnchor = ref<HTMLElement | null>(null);
const saveTemplateOpen = ref(false);
const templateName = ref("");

/** The address-variant switches the administrator enabled: the composer only
 *  *mentions* them (the variant itself is typed, never listed as an
 *  identity). */
const variants = ref<{ outbound_dots: boolean; outbound_plus: boolean }>({
  outbound_dots: false,
  outbound_plus: false,
});

async function loadIdentities(): Promise<void> {
  try {
    const result = await rpc.call<{
      identities: Identity[];
      variants?: { outbound_dots?: boolean; outbound_plus?: boolean };
    }>("mail.fromAddresses");
    identities.value = result.identities;
    variants.value = {
      outbound_dots: result.variants?.outbound_dots === true,
      outbound_plus: result.variants?.outbound_plus === true,
    };
  } catch (e) {
    toastError(e);
  }
}

async function loadTemplates(): Promise<void> {
  try {
    const result = await rpc.call<{ templates: Template[] }>("mail.templates.list");
    templates.value = result.templates;
  } catch {
    // The template menu simply stays empty — composing must not block.
  }
}

function addFiles(files: FileList | File[]): void {
  for (const file of Array.from(files)) {
    attachments.value.push({
      filename: file.name,
      content_type: file.type || "application/octet-stream",
      file,
    });
  }
}

function onAttachPick(e: Event): void {
  const input = e.target as HTMLInputElement;
  if (input.files) addFiles(input.files);
  input.value = "";
}

function onDrop(e: DragEvent): void {
  if (e.dataTransfer?.files.length) {
    addFiles(e.dataTransfer.files);
    e.preventDefault();
  }
}

function removeAttachment(index: number): void {
  attachments.value.splice(index, 1);
}

/** An image dropped/pasted in the editor: it becomes an attachment and a
 *  reference marker lands at the cursor so the reader sees the image. */
function onEditorImage(file: File): void {
  addFiles([file]);
  // Parentheses/brackets would terminate the markdown link early — the
  // marker uses a slug-safe stand-in while the attachment keeps the name.
  const safeName = file.name.replace(/[()\[\]]/g, "_");
  body.value = `${body.value}\n\n![${safeName}](attachment:${encodeURIComponent(file.name)})`;
}

function applyTemplate(id: string): void {
  const template = templates.value.find((tpl) => tpl.id === id);
  templateMenuOpen.value = false;
  if (!template) return;
  if (!subject.value) subject.value = template.subject;
  body.value = template.body;
}

async function saveAsTemplate(): Promise<void> {
  if (!templateName.value.trim()) return;
  try {
    await rpc.call("mail.templates.save", {
      name: templateName.value.trim(),
      subject: subject.value,
      body: body.value,
    });
    toastSuccess(t("compose.templateSaved"));
    saveTemplateOpen.value = false;
    templateName.value = "";
    await loadTemplates();
  } catch (e) {
    toastError(e);
  }
}

onMounted(async () => {
  // The catalog is read once, when the composer opens: the panel filters
  // it locally, so every keystroke of a search is instant and the panel
  // never sits on a spinner.
  try {
    const result = await rpc.call<{ contacts: { address: string; name?: string }[] }>(
      "mail.contacts",
      {},
    );
    contacts.value = result.contacts;
  } catch {
    // The catalog is an enhancement: an empty list still leaves the
    // free-text field fully usable.
  }
  void loadIdentities();
  void loadTemplates();

  // The draft id is the maildir file name, not a number: it is carried
  // verbatim and only its emptiness is judged.
  const draftParam = String(route.query.draft ?? "").trim();
  if (!draftParam) return;
  // Continue a draft: the composer fields come back from the parsed draft
  // (X-Ayane-Draft-To carries the recipient exactly as it was typed).
  try {
    const result = await rpc.call<{
      message: {
        to: string[];
        draft_to?: string[] | null;
        subject: string | null;
        text: string | null;
      };
    }>("mail.read", { uid: draftParam, mailbox: "Drafts", markSeen: false });
    // Half-typed entries ride their own `X-Ayane-Draft-To` headers (one
    // per entry, in field order) — a joined string could not be split
    // back without corrupting a quoted display name that contains a
    // comma. The list IS the field's order.
    to.value = (result.message.draft_to ?? []).length
      ? result.message.draft_to!
      : result.message.to.filter(Boolean);
    subject.value = result.message.subject ?? "";
    body.value = result.message.text ?? "";
    draftUid.value = draftParam;
  } catch (e) {
    toastError(e);
  }
});

async function send(): Promise<void> {
  if (!to.value.length) {
    toastError(new Error("Mail.BadRecipient: " + t("compose.toRequired")));
    return;
  }
  busy.value = true;
  try {
    const payload: Record<string, unknown> = {
      to: to.value,
      subject: subject.value,
      body: body.value,
      format: "markdown",
      ...(from.value ? { from: from.value } : {}),
      ...identityParams(),
      ...(draftUid.value ? { draftUid: draftUid.value } : {}),
    };
    // Attachments ride base64; each file is read once before the call.
    if (attachments.value.length) {
      const encoded = await Promise.all(
        attachments.value.map(async (attachment) => ({
          filename: attachment.filename,
          content_type: attachment.content_type,
          data: await fileToBase64(attachment.file),
        })),
      );
      payload.attachments = encoded;
    }
    await rpc.call("mail.send", payload);
    toastSuccess(t("compose.sent"));
    draftUid.value = null;
    window.setTimeout(() => router.push("/inbox"), 700);
  } catch (e) {
    toastError(e);
  } finally {
    busy.value = false;
  }
}

function fileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result);
      resolve(result.slice(result.indexOf(",") + 1));
    };
    reader.onerror = () => reject(new Error("read failed"));
    reader.readAsDataURL(file);
  });
}

async function saveDraft(): Promise<void> {
  savingDraft.value = true;
  try {
    // Re-saving a draft the composer was opened on replaces it: the id rides
    // along so the server retires the previous copy instead of appending a
    // second one, and the answer's id becomes the one the next save (and a
    // later send) names.
    const answer = await rpc.call<{ uid?: string }>("mail.saveDraft", {
      to: to.value,
      subject: subject.value,
      body: body.value,
      ...(draftUid.value ? { draftUid: draftUid.value } : {}),
      ...identityParams(),
    });
    if (answer?.uid) draftUid.value = answer.uid;
    toastSuccess(t("compose.draftSaved"));
  } catch (e) {
    toastError(e);
  } finally {
    savingDraft.value = false;
  }
}

</script>

<template>
  <div class="compose" @dragover.prevent @drop="onDrop">
    <HkSectionCard :title="t('compose.button')" padded>
      <div class="compose-fields">
        <p v-if="variants.outbound_dots || variants.outbound_plus" class="muted compose-variant-hint">
          {{
            variants.outbound_dots && variants.outbound_plus
              ? t("compose.variantsBoth")
              : variants.outbound_dots
                ? t("compose.variantsDots")
                : t("compose.variantsPlus")
          }}
        </p>
        <HkTagInput
          v-model="to"
          :options="contactOptions"
          allow-custom
          :label="t('compose.to')"
          :placeholder="t('compose.toPlaceholder')"
          @update:model-value="onRecipientsChange"
        />
        <HkInput v-model="subject" :label="t('compose.subject')" />
        <div class="compose-editor">
          <span class="compose-editor-label">{{ t("compose.body") }}</span>
          <HkMarkdownEditor
            v-model="body"
            v-model:view="bodyView"
            @image-drop="onEditorImage"
          />
        </div>
      </div>

      <div v-if="attachments.length" class="compose-attachments">
        <span class="muted">{{ t("compose.attachments") }}:</span>
        <HkTag
          v-for="(att, i) in attachments"
          :key="att.filename + i"
          closable
          :close-label="`${t('compose.removeAttachment')} — ${att.filename}`"
          @close="removeAttachment(i)"
        >
          <template #icon><Paperclip :size="12" /></template>
          {{ att.filename }}
        </HkTag>
      </div>

      <div class="compose-actions">
        <HkButton type="submit" :disabled="busy || !to" @click="send">
          <Send :size="14" /> {{ t("compose.send") }}
        </HkButton>
        <HkButton variant="ghost" :disabled="savingDraft || busy" @click="saveDraft">
          <FileDown :size="14" /> {{ t("compose.saveDraft") }}
        </HkButton>
        <HkButton
          variant="ghost"
          :ref="(el: unknown) => { if (el && '$el' in (el as object)) templateMenuAnchor = ((el as { $el: HTMLElement }).$el); }"
          @click="templateMenuOpen = !templateMenuOpen"
        >
          <Files :size="14" /> {{ t("compose.templates") }}
        </HkButton>
        <HkButton variant="ghost" @click="saveTemplateOpen = true">
          {{ t("compose.saveAsTemplate") }}
        </HkButton>
        <label class="compose-attach">
          <input type="file" multiple @change="onAttachPick" />
          <HkButton variant="ghost" type="button" tabindex="-1" tag="span">
            <Paperclip :size="14" /> {{ t("compose.attachments") }}
          </HkButton>
        </label>
      </div>
    </HkSectionCard>

    <HkMenu
      :open="templateMenuOpen"
      :anchor-ref="templateMenuAnchor"
      placement="bottom-start"
      :title="t('compose.templates')"
      :items="templates.map((tpl): HkMenuItem => ({ key: tpl.id, label: tpl.name }))"
      @update:open="(v: boolean) => { if (!v) templateMenuOpen = false; }"
      @select="(key: string) => applyTemplate(key)"
    />

    <HkModal
      :model-value="saveTemplateOpen"
      :title="t('compose.saveAsTemplate')"
      width="22rem"
      @update:model-value="(v: boolean) => { saveTemplateOpen = v; }"
    >
      <div class="compose-tpl-form">
        <HkInput v-model="templateName" :label="t('compose.templateName')" />
        <div class="compose-tpl-actions">
          <HkButton size="sm" :disabled="!templateName.trim()" @click="saveAsTemplate">
            {{ t("admin.save") }}
          </HkButton>
        </div>
      </div>
    </HkModal>
  </div>
</template>

<style scoped>
.compose {
  width: 100%;
  /* Stage host gives a definite height; the composer fills it and owns
     its own internal scroll — nothing in it may push the page. */
  height: 100%;
  min-height: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
/* The composer owns the page: a shipped sheet fills the viewport rather
   than floating as a centred card with dead space under it — and EVERY
   column-flex link in the chain carries `min-height: 0`. A flex item's
   automatic minimum is its content height, and the one content that
   grows without bound is the editor's rendered preview: left automatic
   anywhere from the section down, that height propagates up the whole
   chain, the editor grows past the stage, and the card (an
   `overflow: hidden` box) scrolls silently to the caret with no bar and
   no way back. With the chain closed, the editor gets exactly the space
   left over and both its panes scroll inside themselves. The floor below
   is the editor's own body floor plus its toolbar; a stage too short for
   fields + floor + actions would push the actions row under the card's
   clip, so short viewports get a smaller floor instead. */
.compose :deep(.hk-section-card),
.compose :deep(.hk-card) { flex: 1; display: flex; flex-direction: column; min-height: 0; }
.compose :deep(.hk-card-body) { flex: 1; display: flex; flex-direction: column; min-height: 0; overflow: hidden; }
.compose-fields { display: flex; flex-direction: column; gap: 10px; flex: 1; min-height: 0; }
.compose-editor { display: flex; flex-direction: column; gap: 4px; flex: 1; min-height: 0; }
.compose-editor :deep(.hk-md-editor) { flex: 1; min-height: 16rem; }
/* Short stages (landscape phones, squashed windows): a smaller editor
   floor keeps Send and its row inside the card instead of clipped. */
@media (max-height: 700px) {
  .compose-editor :deep(.hk-md-editor) { min-height: 7rem; }
}
.compose-editor-label { font-size: 0.8125rem; opacity: 0.85; }
.compose-variant-hint { margin: -4px 0 0; font-size: 0.8125rem; }
.compose-attachments { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-top: 12px; }
.compose-actions { display: flex; gap: 10px; align-items: center; margin-top: 12px; flex-wrap: wrap; }
.compose-attach input { display: none; }
.compose-tpl-form { display: flex; flex-direction: column; gap: 12px; }
.compose-tpl-actions { display: flex; justify-content: flex-end; }
</style>
