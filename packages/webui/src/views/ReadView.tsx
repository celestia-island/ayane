import { computed, defineComponent, onMounted, ref } from "vue";
import { useRouter } from "vue-router";
import { ArrowLeft, ShieldAlert, FileLock2, SquarePen } from "lucide-vue-next";

import {
  HkButton,
  HkCardList,
  HkDateTag,
  HkEmptyState,
  HkListRow,
  HkSectionCard,
  HkSkeleton,
  HkSpinner,
  HkTable,
  HkTag,
} from "@celestia-island/hikari";

import { rpc } from "../lib/rpc";
import { t } from "../lib/i18n";
import { toastError } from "../lib/toast";
import { identityParams } from "../lib/identity";

import "./ReadView.scss";

interface AttachmentMeta {
  filename: string;
  content_type: string;
  size: number;
  sha256: string;
}

interface LinkVerdict {
  url: string;
  reasons: string[];
  verdict: string;
}

interface ParsedMessage {
  from: string | null;
  to: string[];
  cc: string[];
  bcc: string[];
  date: string | null;
  subject: string | null;
  text: string | null;
  html: string | null;
  attachments: AttachmentMeta[];
}

/** The reading pane — one message's envelope, its suspicious-link findings
 *  and its body. Two hosts: the /read/:box/:uid route (the back bar and the
 *  continue-draft affordance) and the inbox's embedded detail slot (no bar,
 *  the pane is the whole column). */
/** HkTable reads ONE field for the row identity, but a message can carry two
 *  byte-identical parts (the server hashes each part without deduping), so two
 *  digests can collide — the hand-rolled `<tr key>` had the same defect. The
 *  composite digest+index is unique by construction. Module-scope exports so
 *  the identity is testable without reaching into the component: the FIELD
 *  is a shared constant the builder mints under and the table reads from, so
 *  the two cannot drift (a `rowKey` pointed elsewhere silently falls back to
 *  the row index, which the DOM cannot show). */
export const ATTACHMENT_ROW_KEY = "rowKey";

export function attachmentRows(attachments: ParsedMessage["attachments"]) {
  return attachments.map((att, index) => ({ ...att, [ATTACHMENT_ROW_KEY]: `${att.sha256}-${index}` }));
}

export default defineComponent({
  name: "ReadView",
  props: {
    uid: { type: String, required: true },
    mailbox: { type: String, required: true },
    /** The SFC declared it OPTIONAL with no runtime default; `Boolean` as
     *  a type also coerces an absent value to `false`, which is the same
     *  answer both branches gave (`undefined` and `false` are both falsy),
     *  so the conversion changes no rendering. */
    embedded: { type: Boolean, default: undefined },
  },
  setup(props) {
    const router = useRouter();
    const message = ref<ParsedMessage | null>(null);
    /* Standard HkTable column set for the attachment manifest
     * (2026-12-19 sweep). The digest keeps its code face via the slot. */
    const attachmentColumns = computed(() => [
      { key: "filename", title: t("read.att.file") },
      { key: "content_type", title: t("read.att.type") },
      { key: "size", title: t("mail.col.size"), align: "right" as const },
      { key: "sha256", title: "SHA-256" },
    ]);
    const links = ref<LinkVerdict[]>([]);
    const loading = ref(true);
    /** The read failed outright (a renamed maildir file, a vanished uid): the
     *  panel names the failure instead of showing an empty back bar. */
    const failed = ref(false);

    const suspicious = computed(() => links.value.filter((l) => l.verdict !== "ok"));

    /** The id the file has now: opening a message marks it read, and marking
     *  read renames the maildir file. The continue-draft link must carry this
     *  one, or it points at a name that no longer exists. */
    const currentId = ref<string>(props.uid);

    onMounted(async () => {
      try {
        const result = await rpc.call<{
          uid?: string;
          message: ParsedMessage;
          links: LinkVerdict[];
        }>("mail.read", {
          uid: props.uid,
          mailbox: props.mailbox,
          ...identityParams(),
        });
        message.value = result.message;
        links.value = result.links;
        if (result.uid) currentId.value = result.uid;
      } catch (e) {
        failed.value = true;
        toastError(e);
      } finally {
        loading.value = false;
      }
    });

    return () => (
      <div class={["read", props.embedded ? "read-embedded" : ""]}>
        {!props.embedded ? (
          <div class="read-top">
            <HkButton
              variant="ghost"
              size="sm"
              onClick={() => router.push(`/${props.mailbox.toLowerCase()}`)}
            >
              <ArrowLeft size={14} /> {t("read.back")}
            </HkButton>
            {props.mailbox === "Drafts" ? (
              <HkButton
                size="sm"
                onClick={() => router.push(`/compose?draft=${encodeURIComponent(currentId.value)}`)}
              >
                <SquarePen size={14} /> {t("read.continueDraft")}
              </HkButton>
            ) : null}
          </div>
        ) : null}
        {/* The wait is a SHAPE, not a sentence: a skeleton of the reader
            itself (subject, two header rows, one body paragraph's worth of
            lines) while the house spinner centres in the space below. The
            localized "loading" survives as the status announcement only —
            a bare text line was the whole bug. */}
        {loading.value ? (
          <div class="read-loading" role="status" aria-busy="true">
            <span class="read-loading-label">{t("inbox.loading")}</span>
            <div class="read-loading-skeleton" aria-hidden="true">
              <HkSkeleton width="56%" height="24px" radius="6px" />
              <HkSkeleton width="10rem" height="13px" tone="muted" />
              <HkSkeleton width="16rem" height="13px" tone="muted" />
              <HkSkeleton width="100%" height="1px" radius="0" tone="muted" />
              <HkSkeleton width="100%" height="12px" tone="muted" />
              <HkSkeleton width="94%" height="12px" tone="muted" />
              <HkSkeleton width="88%" height="12px" tone="muted" />
              <HkSkeleton width="62%" height="12px" tone="muted" />
            </div>
            <div class="read-loading-spin" aria-hidden="true">
              <HkSpinner size="lg" />
            </div>
          </div>
        ) : failed.value ? (
          /* The failure face: the family's empty-state card names the failure
           * and offers the way back, so a dead uid is never an empty back bar. */
          <HkEmptyState
            class="read-failed"
            title={t("read.failedTitle")}
            description={t("read.failedHint", { mailbox: props.mailbox })}
          >
            <HkButton
              variant="secondary"
              size="sm"
              onClick={() => router.push(`/${props.mailbox.toLowerCase()}`)}
            >
              <ArrowLeft size={14} /> {t("read.back")}
            </HkButton>
          </HkEmptyState>
        ) : message.value ? (
          <>
            <h2>{message.value.subject || t("mail.noSubject")}</h2>
            <div class="read-headers">
              <div class="read-header-row">
                <span class="read-header-label">{t("read.from")}</span>
                <span class="read-header-value">
                  <HkTag size="sm">{message.value.from || t("mail.unknownSender")}</HkTag>
                </span>
              </div>
              <div class="read-header-row">
                <span class="read-header-label">{t("read.to")}</span>
                <span class="read-header-value">
                  {message.value.to.map((addr) => (
                    <HkTag key={addr} size="sm">
                      {addr}
                    </HkTag>
                  ))}
                  {!message.value.to.length ? <span>—</span> : null}
                </span>
              </div>
              {message.value.cc.length ? (
                <div class="read-header-row">
                  <span class="read-header-label">{t("read.cc")}</span>
                  <span class="read-header-value">
                    {message.value.cc.map((addr) => (
                      <HkTag key={addr} size="sm" variant="info">
                        {addr}
                      </HkTag>
                    ))}
                  </span>
                </div>
              ) : null}
              {message.value.bcc.length ? (
                <div class="read-header-row">
                  <span class="read-header-label">{t("read.bcc")}</span>
                  <span class="read-header-value">
                    {message.value.bcc.map((addr) => (
                      <HkTag key={addr} size="sm" variant="info">
                        {addr}
                      </HkTag>
                    ))}
                  </span>
                </div>
              ) : null}
              {message.value.date ? (
                <div class="read-header-row">
                  <span class="read-header-label">{t("read.date")}</span>
                  <span class="read-header-value">
                    <HkDateTag value={message.value.date} time />
                  </span>
                </div>
              ) : null}
            </div>
            <hr class="read-divider" />

            {/* The findings are records in the standard thin-line list (the
                section card frames it unpadded — the list carries its own
                surface), with the evidence affordances kept: the URL rides a
                free-form default slot as <code> (fixed width defends against
                homoglyph look-alikes on attacker-controlled strings), the
                reasons stay a de-emphasised line. */}
            {suspicious.value.length ? (
              <HkSectionCard
                title={t("read.suspicious", { n: suspicious.value.length })}
                icon={ShieldAlert}
                level="h3"
              >
                <HkCardList>
                  {suspicious.value.map((link) => (
                    <HkListRow key={link.url}>
                      <code>{link.url}</code>
                      <small class="muted"> — {link.reasons.join("；")}</small>
                    </HkListRow>
                  ))}
                </HkCardList>
              </HkSectionCard>
            ) : null}

            {/* Only ammonia-sanitised HTML from the server, remote references
              * stripped. */}
            {message.value.html ? (
              <div class="read-body html" innerHTML={message.value.html} />
            ) : message.value.text ? (
              <pre class="read-body">{message.value.text}</pre>
            ) : (
              /* An absent body is the family's empty-state panel, not a bare
               * line. */
              <HkEmptyState title={t("read.noBody")} />
            )}

            {message.value.attachments.length ? (
              <HkSectionCard
                title={t("read.attachments", { n: message.value.attachments.length })}
                icon={FileLock2}
                level="h3"
              >
                {/* The attachment manifest is ordinary tabular data,
                    so it rides the standard HkTable (2026-12-19 sweep).
                    The digest column keeps its code face. */}
                <HkTable
                  class="read-attachments"
                  size="sm"
                  columns={attachmentColumns.value}
                  rows={attachmentRows(message.value.attachments)}
                  rowKey={ATTACHMENT_ROW_KEY}
                  total={message.value.attachments.length}
                >
                  {{
                    "cell-size": ({ row }: { row: { size: number } }) => (
                      <span>{row.size} B</span>
                    ),
                    "cell-sha256": ({ row }: { row: { sha256: string } }) => (
                      <code class="muted read-attachments-code">{row.sha256}</code>
                    ),
                  }}
                </HkTable>
              </HkSectionCard>
            ) : null}
          </>
        ) : null}
      </div>
    );
  },
});
