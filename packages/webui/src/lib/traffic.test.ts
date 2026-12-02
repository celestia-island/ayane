import { describe, expect, it } from "vitest";

import {
  CHART_WINDOWS,
  SEGMENT_TAG_CAP,
  barLabel,
  chartBars,
  groupVisitors,
  type InboundPeer,
  type TrafficPoint,
} from "./traffic";

/** A peer row with everything but the fields under test zeroed. */
function peer(over: Partial<InboundPeer> & Pick<InboundPeer, "segment">): InboundPeer {
  return {
    peer: over.peer ?? "203.0.113.9",
    connects: 0,
    messages: 0,
    recipients: 0,
    refused: 0,
    region: "apnic",
    ...over,
  };
}

const identity = (step: number) => String(step);
const plainHint = (label: string, n: number) => `${label}:${n}`;

describe("groupVisitors", () => {
  it("folds rows sharing a region AND segment into one tag, busiest first", () => {
    const grouped = groupVisitors([
      peer({ segment: "62.60.134.*", region: "ripe", connects: 2, messages: 1 }),
      peer({ segment: "62.60.134.*", region: "ripe", connects: 3, refused: 1 }),
      peer({ segment: "62.60.130.*", region: "ripe", connects: 5 }),
    ]);
    const ripe = grouped.get("ripe");
    expect(ripe).toBeDefined();
    expect(ripe!.connects).toBe(10);
    expect(ripe!.messages).toBe(1);
    expect(ripe!.refused).toBe(1);
    // Busiest segment first: .130 (5) and .134 (2+3 = 5) tie on connects,
    // and the tie breaks on messages (.134 carries 1) — the SUM is what
    // ranks, not the row count.
    expect(ripe!.segments.map((s) => s.segment)).toEqual(["62.60.134.*", "62.60.130.*"]);
    expect(ripe!.segments.find((s) => s.segment === "62.60.134.*")!.connects).toBe(5);
  });

  it("keys segments by the (region, segment) PAIR — a shared label never merges across regions", () => {
    // Regression pin for review round R3's F17: a bare-segment key pushed
    // one region's counts under another's tag when two regions happened to
    // share a masked label.
    const grouped = groupVisitors([
      peer({ segment: "10.0.0.*", region: "private", connects: 4 }),
      peer({ segment: "10.0.0.*", region: "unknown", connects: 7 }),
    ]);
    expect(grouped.get("private")!.segments).toHaveLength(1);
    expect(grouped.get("unknown")!.segments).toHaveLength(1);
    expect(grouped.get("private")!.connects).toBe(4);
    expect(grouped.get("unknown")!.connects).toBe(7);
  });

  it("caps the tags and reports the overflow without losing the sums", () => {
    const rows = Array.from({ length: SEGMENT_TAG_CAP + 3 }, (_, i) =>
      peer({ segment: `198.51.${i}.*`, connects: SEGMENT_TAG_CAP + 3 - i }),
    );
    const region = groupVisitors(rows).get("apnic")!;
    expect(region.segments).toHaveLength(SEGMENT_TAG_CAP);
    expect(region.overflow).toBe(3);
    // The overflow count is a disclosure, never a subtraction from totals.
    expect(region.connects).toBe(rows.reduce((sum, r) => sum + r.connects, 0));
  });

  it("honours an explicit cap", () => {
    const rows = Array.from({ length: 3 }, (_, i) => peer({ segment: `a${i}`, connects: 3 - i }));
    const region = groupVisitors(rows, 1).get("apnic")!;
    expect(region.segments).toHaveLength(1);
    expect(region.overflow).toBe(2);
  });

  it("returns no entry for a region with no rows (the globe invents nothing)", () => {
    const grouped = groupVisitors([peer({ segment: "62.60.134.*", region: "ripe", connects: 1 })]);
    expect(grouped.has("apnic")).toBe(false);
    expect(grouped.has("private")).toBe(false);
    expect([...grouped.keys()]).toEqual(["ripe"]);
  });
});

describe("chartBars", () => {
  const day = CHART_WINDOWS.find((w) => w.value === "24h")!;
  const hour = CHART_WINDOWS.find((w) => w.value === "1h")!;
  const tenMinutes = CHART_WINDOWS.find((w) => w.value === "10m")!;

  /** A series point with only the counter under test set. */
  function point(epoch: number, connects: number): TrafficPoint {
    return {
      epoch,
      connects,
      messages_in: 0,
      recipients_in: 0,
      recipients_refused: 0,
      outbound_sent: 0,
      outbound_deferred: 0,
      outbound_bounced: 0,
      spam_scanned: 0,
      spam_rejected: 0,
    };
  }

  it("yields exactly one bar per step of the window", () => {
    const anchor = 1_700_000_000;
    expect(chartBars([], day, anchor, identity, plainHint)).toHaveLength(24);
    expect(chartBars([], hour, anchor, identity, plainHint)).toHaveLength(12);
    expect(chartBars([], tenMinutes, anchor, identity, plainHint)).toHaveLength(10);
  });

  it("zero-fills quiet steps so every bar sits at its true time", () => {
    const anchor = 1_700_000_000;
    const newest = Math.floor(anchor / day.stepSeconds) * day.stepSeconds;
    const bars = chartBars([point(newest, 5)], day, anchor, identity, plainHint);
    expect(bars.at(-1)!.value).toBe(5);
    expect(bars.slice(0, -1).every((b) => b.value === 0)).toBe(true);
  });

  it("sums several minute points inside one hourly bar", () => {
    const anchor = 1_700_000_000;
    const newest = Math.floor(anchor / day.stepSeconds) * day.stepSeconds;
    const bars = chartBars(
      [point(newest, 2), point(newest + 60, 3), point(newest + 600, 4)],
      day,
      anchor,
      identity,
      plainHint,
    );
    expect(bars.at(-1)!.value).toBe(9);
  });

  it("excludes a point exactly one step past the window's far edge", () => {
    // The boundary is `step > newest - seconds` (strict): the oldest bar's
    // own step is inside, the step before it is out. `>=` would admit one
    // extra column and silently widen the window by a bar.
    const anchor = 1_700_000_000;
    const newest = Math.floor(anchor / day.stepSeconds) * day.stepSeconds;
    const oldest = newest - day.seconds + day.stepSeconds;
    const bars = chartBars(
      [point(oldest, 7), point(oldest - day.stepSeconds, 99)],
      day,
      anchor,
      identity,
      plainHint,
    );
    expect(bars[0].value).toBe(7);
    expect(bars.reduce((sum, b) => sum + b.value, 0)).toBe(7);
  });

  it("renders an idle tail as zero bars rather than shifting the window", () => {
    // The anchor is render-time real time: a series that stopped two hours
    // ago leaves the newest two bars empty instead of sliding the whole
    // chart backwards.
    const anchor = 1_700_000_000;
    const newest = Math.floor(anchor / day.stepSeconds) * day.stepSeconds;
    const bars = chartBars([point(newest - 2 * day.stepSeconds, 6)], day, anchor, identity, plainHint);
    expect(bars.at(-1)!.value).toBe(0);
    expect(bars.at(-2)!.value).toBe(0);
    expect(bars.at(-3)!.value).toBe(6);
  });
});

describe("barLabel", () => {
  it("reads HH:MM for minute steps and HH:00 for hour steps (UTC)", () => {
    // 2023-11-14T22:13:20Z
    expect(barLabel(1_700_000_000 - (1_700_000_000 % 60), 60)).toBe("22:13");
    expect(barLabel(1_700_000_000 - (1_700_000_000 % 3600), 3600)).toBe("22:00");
  });

  it("pads both halves to two digits", () => {
    // 2023-11-14T05:04:00Z — both halves below ten.
    const epoch = Date.UTC(2023, 10, 14, 5, 4, 0) / 1000;
    expect(barLabel(epoch, 60)).toBe("05:04");
    expect(barLabel(epoch, 3600)).toBe("05:00");
  });

  it("prefixes the day where a 24h window's bars would otherwise collide (F20)", () => {
    // The 24h window always spans two dates, so the OLDEST bars and the
    // newest share their HH:00 text — and the hot bar is remembered by
    // its label, so a collision re-binds the readout across days.
    // barLabel takes the anchor (the newest bar's step) and prefixes the
    // day exactly where it disambiguates.
    const anchor = Date.UTC(2023, 10, 14, 9, 0, 0) / 1000;
    const sameDay = Date.UTC(2023, 10, 14, 3, 0, 0) / 1000;
    const previousDay = Date.UTC(2023, 10, 13, 21, 0, 0) / 1000;
    expect(barLabel(sameDay, 3600, anchor)).toBe("03:00");
    expect(barLabel(previousDay, 3600, anchor)).toBe("13 21:00");
    // The collision the note described is now impossible: no two steps of
    // one 24h window render the same label.
    const day = CHART_WINDOWS.find((w) => w.value === "24h")!;
    const bars = chartBars([], day, anchor, (step, secs) => barLabel(step, secs, anchor), plainHint);
    expect(new Set(bars.map((b) => b.label)).size).toBe(bars.length);
  });

  it("keeps the short labels inside ONE day (no prefix unless it disambiguates)", () => {
    const anchor = Date.UTC(2023, 10, 14, 9, 0, 0) / 1000;
    const bars = chartBars(
      [],
      CHART_WINDOWS.find((w) => w.value === "1h")!,
      anchor,
      (step, secs) => barLabel(step, secs, anchor),
      plainHint,
    );
    expect(bars.every((b) => /^\d{2}:\d{2}$/.test(b.label))).toBe(true);
  });
});
