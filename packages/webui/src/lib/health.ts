import { onMounted, onUnmounted, ref, type Ref } from "vue";

import { scheduleInterval, type IntervalHandle } from "@celestia-island/hikari";

/**
 * The `/api/health` subset the status bar consumes — the family's
 * envelope shape (plana's `NetworkInfo` inlined, keeping this package
 * dependency-free of protocol packages): the engine's version line and
 * the network placement the deployment declares.
 */
interface HealthResponse {
  engine_version?: string;
  network?: {
    transport?: string;
    region?: string;
    asn?: number | null;
  };
}

/** Mounted refresh cadence (visibility-aware via the interval bus — a
 *  hidden tab parks instead of burning radio). 30s: engine identity is
 *  not latency-critical, but a transient mount-time failure must not
 *  blank the engine row for the page's whole life. */
const REFRESH_MS = 30_000;

/**
 * Fetch `/api/health` on mount and keep it fresh on a visibility-aware
 * 30s loop; expose the engine version line and the declared network
 * region the status bar renders. The defaults are the honest unknowns
 * the family renders (`—` region, no engine row) — a fetch that never
 * succeeds shows those, never a invented value.
 */
export function useEngineHealth(baseUrl?: string): {
  engineVersion: Ref<string | null>;
  region: Ref<string>;
  refresh: () => Promise<void>;
} {
  const engineVersion = ref<string | null>(null);
  const region = ref("—");
  let tickHandle: IntervalHandle | null = null;
  let loading = false;

  async function refresh(): Promise<void> {
    if (loading) return;
    loading = true;
    try {
      const base = (baseUrl ?? "").replace(/\/+$/, "");
      const resp = await fetch(`${base}/api/health`, {
        method: "GET",
        credentials: "include",
        // A hung connection (a stalled cutover, a black-holed TCP peer)
        // must not wedge the probe loop for the session: settle within
        // five seconds or treat the beat as failed and try again later.
        signal: AbortSignal.timeout(5_000),
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const body = (await resp.json()) as HealthResponse;
      if (body.engine_version) engineVersion.value = body.engine_version;
      // A GOOD answer is the truth, including the truth that the
      // deployment declares no region: the value falls back to the
      // honest unknown rather than pinning whatever an earlier probe
      // once said. Last-good semantics belong to the failure path only.
      const netRegion = body.network?.region?.trim();
      region.value = netRegion && netRegion !== "XX" ? netRegion : "—";
    } catch {
      // Keep the previous facts (or the honest unknowns) — a failed
      // probe must not blank what the last good one filled in.
    } finally {
      loading = false;
    }
  }

  onMounted(() => {
    void refresh();
    tickHandle = scheduleInterval(() => void refresh(), REFRESH_MS);
  });
  onUnmounted(() => {
    tickHandle?.disconnect();
    tickHandle = null;
  });

  return { engineVersion, region, refresh };
}
