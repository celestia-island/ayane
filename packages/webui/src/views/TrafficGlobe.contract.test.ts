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
const raw = readFileSync(join(here, "TrafficGlobe.tsx"), "utf-8");

/** The source with every comment removed.
 *
 *  Every assertion here is a structural claim about CODE, so the text has
 *  to be comment-free first: an anchored regex still accepted a block
 *  comment carrying the shape (review round R3 demonstrated it end to
 *  end), and a count satisfied by prose is not a pin at all. Stripping
 *  once, at module scope, is what makes the three assertions read code. */
const source = raw
  .replace(/\/\*[\s\S]*?\*\//g, "")
  .split("\n")
  .filter((line) => !line.trim().startsWith("//"))
  .join("\n");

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
    //
    // The assertion is the FULL conditional expression immediately before
    // the element, not a "contains" search: review round R1 showed the
    // loose form passes for `v-show={!webglFailed.value}` — a real
    // regression, since v-show still RUNS props.unanchored.map — and for
    // a stray sibling `&& null`. Requiring the conjunction to close
    // straight into the div leaves both of those red.
    const guarded =
      /^\s*\{props\.unanchored\.length > 0 && !webglFailed\.value && \(\s*<div\s+class="ay-globe-unanchored"/m;
    expect(source).toMatch(guarded);
  });

  it("renders the tags from exactly two maps per surface, in code (not comments)", () => {
    // A third render site is the regression this class produces, and
    // deleting either surface's tag map is the other. Both counts read
    // the comment-stripped source, so prose cannot satisfy them.
    expect(source.split("props.unanchored.map(").length - 1).toBe(2);
    expect(source.split("region.segments.map(").length - 1).toBe(2);
  });
});
