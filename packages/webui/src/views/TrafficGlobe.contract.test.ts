/**
 * The globe view's rendering contracts that cannot be observed without a
 * WebGL context (registered review notes F16/F19).
 *
 * happy-dom has no board, so mounting TrafficGlobe exercises only the
 * fallback slot — it can never show the CANVAS path, and it cannot show
 * the two paths disagreeing. These are source-level pins in the house
 * shape (statusBarSheet.contract.test.ts upstream): each asserts a
 * STRUCTURAL fact a regression would break, and each is mutation-checked.
 */
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(here, "TrafficGlobe.tsx"), "utf-8");

describe("TrafficGlobe's unanchored-region contract", () => {
  it("renders the unanchored regions in the fallback list (F16)", () => {
    // The degraded view must not lose private/unknown peers: the board is
    // gone, so the LIST is the whole interface.
    const fallback = source.slice(source.indexOf("const fallbackList"), source.indexOf("return () => {"));
    expect(fallback).toContain("props.unanchored.map(");
    expect(fallback).toContain('class="ay-globe-fallback-tags"');
  });

  it("shows them ONCE — the canvas strip stands down when the board failed (F19)", () => {
    // Both surfaces render the same tags, so an ungated strip doubled
    // every private/unknown row in the degraded state. The strip now
    // renders only while the canvas is alive.
    const strip = source.indexOf('class="ay-globe-unanchored"');
    expect(strip, "the canvas-mode strip must exist").toBeGreaterThan(-1);
    // The guard sits in the same JSX conditional as the strip.
    const guard = source.lastIndexOf("props.unanchored.length > 0", strip);
    expect(guard).toBeGreaterThan(-1);
    const condition = source.slice(guard, strip);
    expect(condition).toContain("!webglFailed.value");
  });

  it("keeps the unanchored map to exactly one per surface", () => {
    // A third render site (or a dropped one) is the regression this class
    // produces; counting makes it visible.
    const occurrences = source.split("props.unanchored.map(").length - 1;
    expect(occurrences).toBe(2);
  });
});