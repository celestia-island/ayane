import { computed, onMounted, ref } from "vue";

import { rpc } from "./rpc";

/**
 * The session's own panel authority, read once per mount
 * (`session.whoami` answers the ladder directly). The SERVER grades
 * every admin channel live — this only shapes the UI: write controls
 * hide or disable for a non-admin caller the same way the server will
 * refuse them, so a read-only session never faces a button that can
 * only produce an error.
 */
export function useAuthority() {
  const authority = ref<"user" | "auditor" | "admin">("user");
  onMounted(async () => {
    try {
      const who = await rpc.call<{
        admin: boolean;
        authority?: "user" | "auditor" | "admin";
      }>("session.whoami");
      authority.value = who.authority ?? (who.admin ? "admin" : "user");
    } catch {
      // The probe failing keeps the least-authority posture: every
      // privileged surface is the server's (the shell's own contract).
      authority.value = "user";
    }
  });
  const canAdmin = computed(() => authority.value === "admin");
  return { authority, canAdmin };
}

