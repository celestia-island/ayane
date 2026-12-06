import { computed, defineComponent, onMounted, ref } from "vue";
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

import "./ComposeView.scss";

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

/** The composer — one full-height sheet that owns the viewport (nothing in
 *  it pushes the page): recipients, subject and the markdown editor over a
 *  send / save-draft / templates action row, with the contact catalog and
 *  the templates as enhancements (an empty one leaves free text usable). */
export default defineComponent({
  name: "ComposeView",
  setup() {
    const route = useRoute();
    const router = useRouter();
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

    /** The address-variant switches the administrator enabled: the composer
     *  only *mentions* them (the variant itself is typed, never listed as an
     *  identity). */
    const variants = ref<{ outbound_dots: boolean; outbound_plus: boolean }>({
      outbound_dots: false,
      outbound_plus: false,
    });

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

    /** The variant hint's copy, by which switches the administrator enabled. */
    const variantHint = computed<string>(() =>
      variants.value.outbound_dots && variants.value.outbound_plus
        ? t("compose.variantsBoth")
        : variants.value.outbound_dots
          ? t("compose.variantsDots")
          : t("compose.variantsPlus"),
    );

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

    return () => (
      <div
        class="compose"
        onDragover={(e: DragEvent) => e.preventDefault()}
        onDrop={onDrop}
      >
        <HkSectionCard title={t("compose.button")} padded>
          <div class="compose-fields">
            {variants.value.outbound_dots || variants.value.outbound_plus ? (
              <p class="muted compose-variant-hint">{variantHint.value}</p>
            ) : null}
            <HkTagInput
              modelValue={to.value}
              options={contactOptions.value}
              allowCustom
              label={t("compose.to")}
              placeholder={t("compose.toPlaceholder")}
              onUpdate:modelValue={(v: string[]) => {
                to.value = v;
                onRecipientsChange(v);
              }}
            />
            <HkInput
              modelValue={subject.value}
              label={t("compose.subject")}
              onUpdate:modelValue={(v: string) => (subject.value = v)}
            />
            <div class="compose-editor">
              <span class="compose-editor-label">{t("compose.body")}</span>
              <HkMarkdownEditor
                modelValue={body.value}
                view={bodyView.value}
                onUpdate:modelValue={(v: string) => (body.value = v)}
                onUpdate:view={(v: HkMarkdownEditorView) => (bodyView.value = v)}
                onImage-drop={(file: File) => onEditorImage(file)}
              />
            </div>
          </div>

          {attachments.value.length ? (
            <div class="compose-attachments">
              <span class="muted">{t("compose.attachments")}:</span>
              {attachments.value.map((att, i) => (
                <HkTag
                  key={att.filename + i}
                  closable
                  closeLabel={`${t("compose.removeAttachment")} — ${att.filename}`}
                  onClose={() => removeAttachment(i)}
                >
                  {{
                    icon: () => <Paperclip size={12} />,
                    default: () => att.filename,
                  }}
                </HkTag>
              ))}
            </div>
          ) : null}

          <div class="compose-actions">
            {/* VERBATIM parity, on purpose: the SFC wrote `:disabled="busy || !to"`,
                where `to` is an ARRAY — `!to` is always false, so Send was
                never disabled by an empty recipient list. Selecting an empty
                `to` here would be a behaviour change the conversion slice does
                not own; the always-false conjunct is kept as the SFC had it
                (and the server validates recipients anyway). Changing this is
                an intentional UX fix for its own slice. */}
            <HkButton disabled={busy.value || !to.value} onClick={() => send()}>
              <Send size={14} /> {t("compose.send")}
            </HkButton>
            <HkButton
              variant="ghost"
              disabled={savingDraft.value || busy.value}
              onClick={() => saveDraft()}
            >
              <FileDown size={14} /> {t("compose.saveDraft")}
            </HkButton>
            <HkButton
              variant="ghost"
              ref={(el: unknown) => {
                // HkButton renders a native <button>, so the anchor for the
                // templates menu is the element itself (the SFC's `$el`
                // reflex existed for component wrappers).
                if (el instanceof HTMLElement) templateMenuAnchor.value = el;
              }}
              onClick={() => (templateMenuOpen.value = !templateMenuOpen.value)}
            >
              <Files size={14} /> {t("compose.templates")}
            </HkButton>
            <HkButton variant="ghost" onClick={() => (saveTemplateOpen.value = true)}>
              {t("compose.saveAsTemplate")}
            </HkButton>
            <label class="compose-attach">
              {/* The sheet hides this input (`.compose-attach input {
                  display: none; }`): the label is the affordance, and a
                  click on it raises the OS picker. The SFC drew the visible
                  half with a decorative HkButton (`tag="span"` +
                  `tabIndex={-1}` + `aria-hidden`), but HkButton declares
                  neither `tag` nor `tabIndex` — the decoration was
                  unreachable to the type checker, and its `aria-hidden`
                  hid the control's ONLY text from assistive tech. Here the
                  label's own text IS the control's name (an input inside a
                  label is labelled by it), so the picture and the name
                  come from one element instead of two disagreeing ones. */}
              <input type="file" multiple onChange={onAttachPick} />
              <span class="compose-attach-face" aria-hidden="true">
                <Paperclip size={14} /> {t("compose.attachments")}
              </span>
            </label>
          </div>
        </HkSectionCard>

        <HkMenu
          open={templateMenuOpen.value}
          anchorRef={templateMenuAnchor.value}
          placement="bottom-start"
          title={t("compose.templates")}
          items={templates.value.map((tpl): HkMenuItem => ({ key: tpl.id, label: tpl.name }))}
          onUpdate:open={(v: boolean) => {
            if (!v) templateMenuOpen.value = false;
          }}
          onSelect={(key: string) => applyTemplate(key)}
        />

        <HkModal
          modelValue={saveTemplateOpen.value}
          title={t("compose.saveAsTemplate")}
          width="22rem"
          onUpdate:modelValue={(v: boolean) => {
            saveTemplateOpen.value = v;
          }}
        >
          <div class="compose-tpl-form">
            <HkInput
              modelValue={templateName.value}
              label={t("compose.templateName")}
              onUpdate:modelValue={(v: string) => (templateName.value = v)}
            />
            <div class="compose-tpl-actions">
              <HkButton disabled={!templateName.value.trim()} onClick={() => saveAsTemplate()}>
                {t("admin.save")}
              </HkButton>
            </div>
          </div>
        </HkModal>
      </div>
    );
  },
});
