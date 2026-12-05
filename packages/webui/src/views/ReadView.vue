<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { useRouter } from "vue-router";
import { ArrowLeft, ShieldAlert, FileLock2, SquarePen } from "lucide-vue-next";

import { HkButton, HkCardList, HkDateTag, HkEmptyState, HkListRow, HkSectionCard, HkSkeleton, HkSpinner, HkTag } from "@celestia-island/hikari";

import { rpc } from "../lib/rpc";
import { t } from "../lib/i18n";
import { toastError } from "../lib/toast";
import { identityParams } from "../lib/identity";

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

const props = defineProps<{ uid: string; mailbox: string; embedded?: boolean }>();
const router = useRouter();
const message = ref<ParsedMessage | null>(null);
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
</script>

<template>
  <div :class="{ read: true, 'read-embedded': props.embedded }">
    <div v-if="!props.embedded" class="read-top">
      <HkButton variant="ghost" size="sm" @click="router.push(`/${props.mailbox.toLowerCase()}`)">
        <ArrowLeft :size="14" /> {{ t("read.back") }}
      </HkButton>
      <HkButton
        v-if="props.mailbox === 'Drafts'"
        size="sm"
        @click="router.push(`/compose?draft=${encodeURIComponent(currentId)}`)"
      >
        <SquarePen :size="14" /> {{ t("read.continueDraft") }}
      </HkButton>
    </div>
    <!-- The wait is a SHAPE, not a sentence: a skeleton of the reader
        itself (subject, two header rows, one body paragraph's worth of
        lines) while the house spinner centres in the space below. The
        localized "loading" survives as the status announcement only —
        a bare text line was the whole bug. -->
    <div v-if="loading" class="read-loading" role="status" aria-busy="true">
      <span class="read-loading-label">{{ t("inbox.loading") }}</span>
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
    <!-- The failure face: the family's empty-state card names the failure
         and offers the way back, so a dead uid is never an empty back bar. -->
    <HkEmptyState
      v-else-if="failed"
      class="read-failed"
      :title="t('read.failedTitle')"
      :description="t('read.failedHint', { mailbox: props.mailbox })"
    >
      <HkButton variant="secondary" size="sm" @click="router.push(`/${props.mailbox.toLowerCase()}`)">
        <ArrowLeft :size="14" /> {{ t("read.back") }}
      </HkButton>
    </HkEmptyState>
    <template v-else-if="message">
      <h2>{{ message.subject || t("mail.noSubject") }}</h2>
      <div class="read-headers">
        <div class="read-header-row">
          <span class="read-header-label">{{ t("read.from") }}</span>
          <span class="read-header-value">
            <HkTag size="sm">{{ message.from || t("mail.unknownSender") }}</HkTag>
          </span>
        </div>
        <div class="read-header-row">
          <span class="read-header-label">{{ t("read.to") }}</span>
          <span class="read-header-value">
            <HkTag v-for="addr in message.to" :key="addr" size="sm">{{ addr }}</HkTag>
            <span v-if="!message.to.length">—</span>
          </span>
        </div>
        <div v-if="message.cc.length" class="read-header-row">
          <span class="read-header-label">{{ t("read.cc") }}</span>
          <span class="read-header-value">
            <HkTag v-for="addr in message.cc" :key="addr" size="sm" variant="info">{{ addr }}</HkTag>
          </span>
        </div>
        <div v-if="message.bcc.length" class="read-header-row">
          <span class="read-header-label">{{ t("read.bcc") }}</span>
          <span class="read-header-value">
            <HkTag v-for="addr in message.bcc" :key="addr" size="sm" variant="info">{{ addr }}</HkTag>
          </span>
        </div>
        <div v-if="message.date" class="read-header-row">
          <span class="read-header-label">{{ t("read.date") }}</span>
          <span class="read-header-value">
            <HkDateTag :value="message.date" time />
          </span>
        </div>
      </div>
      <hr class="read-divider" />

      <!-- The findings are records in the standard thin-line list (the
           section card frames it unpadded — the list carries its own
           surface), with the evidence affordances kept: the URL rides a
           free-form default slot as <code> (fixed width defends against
           homoglyph look-alikes on attacker-controlled strings), the
           reasons stay a de-emphasised line. -->
      <HkSectionCard
        v-if="suspicious.length"
        :title="t('read.suspicious', { n: suspicious.length })"
        :icon="ShieldAlert"
        level="h3"
      >
        <HkCardList>
          <HkListRow v-for="link in suspicious" :key="link.url">
            <code>{{ link.url }}</code>
            <small class="muted"> — {{ link.reasons.join("；") }}</small>
          </HkListRow>
        </HkCardList>
      </HkSectionCard>

      <!-- Only ammonia-sanitised HTML from the server, remote references stripped. -->
      <div v-if="message.html" class="read-body html" v-html="message.html" />
      <pre v-else-if="message.text" class="read-body">{{ message.text }}</pre>
      <!-- An absent body is the family's empty-state panel, not a bare line. -->
      <HkEmptyState v-else :title="t('read.noBody')" />

      <HkSectionCard
        v-if="message.attachments.length"
        :title="t('read.attachments', { n: message.attachments.length })"
        :icon="FileLock2"
        level="h3"
      >
        <table class="read-attachments">
          <thead>
            <tr><th>{{ t("read.att.file") }}</th><th>{{ t("read.att.type") }}</th><th>{{ t("mail.col.size") }}</th><th>SHA-256</th></tr>
          </thead>
          <tbody>
            <tr v-for="att in message.attachments" :key="att.sha256">
              <td>{{ att.filename }}</td>
              <td>{{ att.content_type }}</td>
              <td>{{ att.size }} B</td>
              <td><code class="muted">{{ att.sha256 }}</code></td>
            </tr>
          </tbody>
        </table>
      </HkSectionCard>
    </template>
  </div>
</template>

<style scoped>
.read { display: flex; flex-direction: column; gap: 14px; width: 100%; max-width: 860px; margin: 0 auto; }

/* The wait state: skeleton at the top (the reader's own shape), the
 * spinner centred in the space below — centred, not parked under the
 * skeleton, so a slow read doesn't look like a broken empty pane. The
 * localized label is visually hidden: it is the live-region
 * announcement, never the picture. */
.read-loading {
  display: flex;
  flex-direction: column;
  /* The box claims a reasonable slice of the pane itself: the hosts
     differ (the embed's detail body is a scroll box, the route page
     scrolls too), so rather than depend on a definite ancestor height
     the wait declares the floor and centres within it. */
  min-height: clamp(16rem, 55vh, 30rem);
}

.read-loading-label {
  position: absolute;
  width: 1px; height: 1px;
  margin: -1px; padding: 0;
  border: 0;
  overflow: hidden;
  clip: rect(0 0 0 0);
  white-space: nowrap;
}

.read-loading-skeleton {
  display: flex;
  flex-direction: column;
  gap: 10px;
  flex: none;
  padding: 2px 0 18px;
}

.read-loading-spin {
  margin-block: auto;
  display: flex;
  justify-content: center;
}
.read-embedded { max-width: none; }
.read-top { display: flex; gap: 8px; align-items: center; }
.read h2 { margin: 0; font-size: 1.3rem; }
/* The envelope header is a LABEL BLOCK, not a card: the reader already
 * frames the body, and a second outline directly above it reads as one
 * frame too many (field report). No border, no fill — the rows align with
 * the subject above and the body below. */
.read-headers {
  display: flex;
  flex-direction: column;
  gap: 3px;
  padding: 0;
}

.read-header-row {
  display: flex;
  gap: 10px;
  align-items: baseline;
  min-width: 0;
}

.read-header-label {
  flex: none;
  width: 4rem;
  font-size: 0.72rem;
  color: rgb(var(--color-muted));
  text-transform: uppercase;
  letter-spacing: 0.05em;
}

.read-header-value {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
  min-width: 0;
  font-size: 0.85rem;
  color: rgb(var(--color-text));
  overflow-wrap: anywhere;
}
/* A message body is text, not a panel: no frame, no fill. The envelope
 * above it is separated by a divider instead, so a plain-text mail reads
 * as one column instead of a box inside a box. */
.read-body {
  white-space: pre-wrap;
  padding: 0;
  background: none;
  border: 0;
}

/* The envelope/body divider: one faint rule, the full measure. */
.read-divider {
  margin: 2px 0 4px;
  border: 0;
  border-top: 1px solid var(--border-faint, rgb(var(--color-border) / 12%));
}
.read-body.html { white-space: normal; }
.read-body.html :deep(a) { color: rgb(var(--color-primary, 108 178 255)); }
.read-body.html :deep(img),
.read-body.html :deep(video),
.read-body.html :deep(iframe) { display: none; }
.read-attachments { width: 100%; border-collapse: collapse; font-size: 13px; }
.read-attachments th,
.read-attachments td { text-align: left; padding: 6px 8px; border-bottom: 1px solid rgb(var(--color-border, 35 42 55)); }
.read-attachments code { font-size: 11px; word-break: break-all; }

/* The failure card centres in the same band the loading skeleton uses. */
.read-failed {
  margin: clamp(4rem, 20vh, 10rem) auto 0;
  max-width: 32rem;
}
</style>
