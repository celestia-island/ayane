/**
 * The traffic report's client side: the wire types (the Rust side is the
 * declaration home — `crates/smtpd/src/metrics.rs` + `crates/core/src/net.rs`
 * serialize exactly these shapes), and the pure aggregations the dashboard
 * draws from — region grouping for the globe, bucket aggregation for the
 * visit chart. No RPC, no DOM, no clock: everything takes its inputs in.
 */

/** The RIR network region a peer is administered by (the server's offline
 *  attribution — `crates/smtpd/src/region.rs`). The globe anchors the five
 *  registries; `private` / `unknown` peers are listed, never fake-placed. */
export type NetRegion =
  | "apnic"
  | "arin"
  | "ripe"
  | "lacnic"
  | "afrinic"
  | "private"
  | "unknown";

/** One inbound peer row (the traffic tables' shape, plus the dashboard's
 *  additive region/segment fields). */
export interface InboundPeer {
  peer: string;
  connects: number;
  messages: number;
  recipients: number;
  refused: number;
  region: NetRegion;
  segment: string;
}

/** One outbound destination row. */
export interface OutboundPeer {
  relay: string;
  domains: string[];
  sent: number;
  deferred: number;
  bounced: number;
}

/** The totals row the reply carries for the selected window. */
export interface TrafficTotals {
  connects: number;
  messages_in: number;
  recipients_in: number;
  recipients_refused: number;
  delivered_local: number;
  outbound_sent: number;
  outbound_deferred: number;
  outbound_bounced: number;
  spam_scanned: number;
  spam_rejected: number;
  spam_scan_errors: number;
  spam_scan_nanos: number;
}

/** One per-minute point of the service-wide series (the visit chart's
 *  raw material). Sparse: only buckets with events arrive. */
export interface TrafficPoint {
  epoch: number;
  connects: number;
  messages_in: number;
  recipients_in: number;
  recipients_refused: number;
  outbound_sent: number;
  outbound_deferred: number;
  outbound_bounced: number;
  spam_scanned: number;
  spam_rejected: number;
}

/** The whole `admin.net.traffic` reply. */
export interface TrafficReport {
  inbound: InboundPeer[];
  outbound: OutboundPeer[];
  requested_seconds: number;
  window_seconds: number;
  totals: TrafficTotals;
  series: TrafficPoint[];
}

/** Where a region's tag cluster sits on the globe: the RIR office each
 *  registry administers from. `private` / `unknown` have none on purpose —
 *  a network with no geography must not be invented one. */
export const REGION_ANCHORS: Record<Exclude<NetRegion, "private" | "unknown">, { lat: number; lng: number }> = {
  apnic: { lat: -27.47, lng: 153.03 }, // Brisbane
  arin: { lat: 38.9, lng: -77.45 }, // Chantilly VA
  ripe: { lat: 52.37, lng: 4.9 }, // Amsterdam
  lacnic: { lat: -34.9, lng: -56.19 }, // Montevideo
  afrinic: { lat: -20.19, lng: 57.5 }, // Ebene, Mauritius
};

/** The i18n key of each region's display name. */
export const REGION_LABEL_KEYS: Record<NetRegion, string> = {
  apnic: "net.dash.region.apnic",
  arin: "net.dash.region.arin",
  ripe: "net.dash.region.ripe",
  lacnic: "net.dash.region.lacnic",
  afrinic: "net.dash.region.afrinic",
  private: "net.dash.region.private",
  unknown: "net.dash.region.unknown",
};

/** One region's visitors: the segments seen in it, busiest first, with
 *  the window's sums folded per segment (peers that share a masked
 *  segment share a tag — that is the tag's unit). */
export interface RegionVisitors {
  region: NetRegion;
  connects: number;
  messages: number;
  refused: number;
  /** The segment tags, busiest first, at most the cap passed in. */
  segments: SegmentVisitors[];
  /** Segments dropped past the cap (they still count in the sums). */
  overflow: number;
}

/** One IP-segment tag: the masked label plus what the window saw. */
export interface SegmentVisitors {
  segment: string;
  connects: number;
  messages: number;
  recipients: number;
  refused: number;
}

/** How many segment tags one region's cluster shows before the rest fold
 *  into the region's own sums (the tables hold the full list). */
export const SEGMENT_TAG_CAP = 8;

/** Groups the inbound rows per region and per masked segment, busiest
 *  first. Pure: the globe and the fallback list both render from this.
 *  The segment map keys on the (region, segment) PAIR — today a segment
 *  string cannot straddle two regions (the region is decided by bits the
 *  mask keeps), and keying by the pair keeps that invariant local instead
 *  of trusting it. */
export function groupVisitors(
  inbound: InboundPeer[],
  cap: number = SEGMENT_TAG_CAP,
): Map<NetRegion, RegionVisitors> {
  const regions = new Map<NetRegion, RegionVisitors>();
  const perSegment = new Map<string, SegmentVisitors>();
  for (const row of inbound) {
    let region = regions.get(row.region);
    if (!region) {
      region = {
        region: row.region,
        connects: 0,
        messages: 0,
        refused: 0,
        segments: [],
        overflow: 0,
      };
      regions.set(row.region, region);
    }
    region.connects += row.connects;
    region.messages += row.messages;
    region.refused += row.refused;
    const segmentKey = `${row.region}\u0000${row.segment}`;
    let seg = perSegment.get(segmentKey);
    if (!seg) {
      seg = {
        segment: row.segment,
        connects: 0,
        messages: 0,
        recipients: 0,
        refused: 0,
      };
      perSegment.set(segmentKey, seg);
      region.segments.push(seg);
    }
    seg.connects += row.connects;
    seg.messages += row.messages;
    seg.recipients += row.recipients;
    seg.refused += row.refused;
  }
  for (const region of regions.values()) {
    region.segments.sort(
      (a, b) =>
        b.connects - a.connects ||
        b.messages - a.messages ||
        a.segment.localeCompare(b.segment),
    );
    region.overflow = Math.max(0, region.segments.length - cap);
    region.segments = region.segments.slice(0, cap);
  }
  return regions;
}

/** The chart windows, narrowest first: the bar width each one implies
 *  (one point per `stepSeconds`), and its i18n label key. The 10-minute
 *  and hour windows read the per-minute series as it is; the day window
 *  aggregates into hourly bars (24 bars, not 1440). */
export const CHART_WINDOWS = [
  { value: "10m", seconds: 10 * 60, stepSeconds: 60, labelKey: "net.dash.chart.10m" },
  { value: "1h", seconds: 60 * 60, stepSeconds: 60 * 5, labelKey: "net.dash.chart.1h" },
  { value: "24h", seconds: 24 * 60 * 60, stepSeconds: 60 * 60, labelKey: "net.dash.chart.24h" },
] as const;

export type ChartWindow = (typeof CHART_WINDOWS)[number]["value"];

export interface ChartBar {
  /** Bar label under the axis (HH:MM for minute steps, HH:00 for hours). */
  label: string;
  /** The window's connection count. */
  value: number;
  /** The full hover line the host repeats in its readout row. */
  hint: string;
}

/** Two-digit zero pad for the axis labels. */
const pad2 = (n: number): string => String(n).padStart(2, "0");

/** Aggregates the series into the bars one window draws, oldest → newest,
 *  zero-filling the quiet steps so the bars sit at their true times. The
 *  `now` anchor is passed in (the caller's view of the current time), the
 *  `format` helpers localize the labels and hints at the call site. Pure
 *  and deterministic: the same inputs render the same bars. */
export function chartBars(
  series: TrafficPoint[],
  window: (typeof CHART_WINDOWS)[number],
  now: number,
  labelOf: (stepStart: number, stepSeconds: number) => string,
  hintOf: (label: string, connects: number) => string,
): ChartBar[] {
  const newest = Math.floor(now / window.stepSeconds) * window.stepSeconds;
  const counts = new Map<number, number>();
  for (const point of series) {
    const step = Math.floor(point.epoch / window.stepSeconds) * window.stepSeconds;
    if (step > newest - window.seconds) {
      counts.set(step, (counts.get(step) ?? 0) + point.connects);
    }
  }
  const bars: ChartBar[] = [];
  for (let step = newest - window.seconds + window.stepSeconds; step <= newest; step += window.stepSeconds) {
    const label = labelOf(step, window.stepSeconds);
    const value = counts.get(step) ?? 0;
    bars.push({ label, value, hint: hintOf(label, value) });
  }
  return bars;
}

/** The bar label: minute steps read HH:MM, hour steps read HH:00 — UTC,
 *  the clock the server's buckets live on.
 *
 *  A step that falls on a DIFFERENT calendar day than `dayOf` carries the
 *  day as a prefix (`14 09:00`): the 24-hour window always spans two
 *  dates, so a bare `HH:00` would name two bars identically — and the hot
 *  bar is remembered by its label (registered review note F20). The
 *  prefix appears only where it disambiguates, so the other windows keep
 *  their short labels. */
export function barLabel(stepStart: number, stepSeconds: number, dayOf = stepStart): string {
  const d = new Date(stepStart * 1000);
  const hhmm = stepSeconds >= 3600
    ? `${pad2(d.getUTCHours())}:00`
    : `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}`;
  const anchor = new Date(dayOf * 1000);
  if (d.getUTCDate() === anchor.getUTCDate() && d.getUTCMonth() === anchor.getUTCMonth()) {
    return hhmm;
  }
  return `${d.getUTCDate()} ${hhmm}`;
}
