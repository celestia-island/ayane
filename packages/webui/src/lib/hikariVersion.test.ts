/**
 * The install gate's ARITHMETIC, and the guarantee that it stays out of the
 * shipped bundle.
 *
 * Two defects this file exists for (both caught in 2026-12-04 review R4):
 *
 *  1. **The gate compared two constants.** `assertInstalledHikari` took the
 *     INSTALLED version's minor and compared it against `REQUIRED_MINOR =
 *     "0.55"` — so 0.55.524, 0.55.537 and 0.55.540 all passed, only a 0.54.x
 *     could trip it, and all three module-scope call sites were inert. The
 *     real comparison is against `MIN_REQUIRED` with full semver precedence.
 *  2. **The probe was on the production import chain** — `signInRecovery.ts`
 *     called it, which pulled `node:fs`, `createRequire` and a whole throw
 *     block into the app bundle. It is test-only now, and this file pins it.
 *
 * MUT:version-gate-compares-constants — the vacuous major/minor comparison
 * back in place reddens "rejects every version below the floor".
 * MUT:probe-on-production-chain — re-importing the probe from a view or from
 * `signInRecovery.ts` reddens "no production module imports the probe".
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import {
  MIN_REQUIRED,
  assertInstalledHikari,
  compareVersions,
  installedHikari,
  parseVersion,
} from "./hikariVersion";

// Module scope, deliberately: a re-pointed symlink must fail THIS FILE,
// whatever the (possibly stale) module graph would let the tests see.
assertInstalledHikari("hikariVersion.test");

describe("semver precedence", () => {
  it("orders a plain triple by major, minor, patch", () => {
    expect(compareVersions("0.55.540", "0.55.540")).toBe(0);
    expect(compareVersions("0.55.537", "0.55.540")).toBeLessThan(0);
    expect(compareVersions("0.55.541", "0.55.540")).toBeGreaterThan(0);
    expect(compareVersions("0.56.0", "0.55.540")).toBeGreaterThan(0);
    expect(compareVersions("0.54.99", "0.55.540")).toBeLessThan(0);
    expect(compareVersions("1.0.0", "0.55.540")).toBeGreaterThan(0);
  });

  it("puts a prerelease BEFORE its release, and does not NaN it", () => {
    // MUT:prerelease-nan-passes — `Number("0-rc")` is NaN and every
    // comparison against NaN is false, so a naive parse silently approves a
    // prerelease. These must be real orderings.
    expect(compareVersions("0.56.0-rc.1", "0.56.0")).toBeLessThan(0);
    expect(compareVersions("0.55.540-rc.1", "0.55.540")).toBeLessThan(0);
    // ...and therefore below the floor, not "not older".
    expect(compareVersions("0.55.540-rc.1", MIN_REQUIRED)).toBeLessThan(0);
    // A prerelease of a HIGHER triple still beats the floor.
    expect(compareVersions("0.56.0-rc.1", MIN_REQUIRED)).toBeGreaterThan(0);
    // Prerelease identifiers: numeric before alphanumeric, numeric by value.
    expect(compareVersions("0.56.0-rc.2", "0.56.0-rc.10")).toBeLessThan(0);
    expect(compareVersions("0.56.0-rc", "0.56.0-rc.1")).toBeLessThan(0);
  });

  it("ignores build metadata and a leading v", () => {
    expect(compareVersions("v0.55.540", "0.55.540")).toBe(0);
    expect(compareVersions("0.55.540+build.7", "0.55.540")).toBe(0);
  });

  it("refuses a string that is not a version at all", () => {
    expect(() => parseVersion("latest")).toThrow(/not a semver version/);
    expect(() => parseVersion("0.55")).toThrow(/not a semver version/);
  });
});

describe("the gate rejects every version below the floor", () => {
  it("the floor is the release that lifted the table", () => {
    expect(MIN_REQUIRED).toBe("0.55.540");
  });

  it("every plausible stale install is BELOW the floor", () => {
    // This is the assertion the vacuous gate passed while comparing two
    // constants. MUT:version-gate-compares-constants
    for (const stale of ["0.55.524", "0.55.530", "0.55.536", "0.55.537", "0.55.539"]) {
      expect(compareVersions(stale, MIN_REQUIRED), stale).toBeLessThan(0);
    }
    // ...and the floor itself, and anything above, is accepted.
    expect(compareVersions("0.55.540", MIN_REQUIRED)).toBe(0);
    expect(compareVersions("0.55.541", MIN_REQUIRED)).toBeGreaterThan(0);
  });

  it("the installed package really clears it", () => {
    const installed = assertInstalledHikari("hikariVersion.test");
    expect(installed.version).toMatch(/^\d+\.\d+\.\d+/);
    expect(compareVersions(installed.version, MIN_REQUIRED)).toBeGreaterThanOrEqual(0);
    expect(installed.resolvedPath).toContain("hikari");
    expect(installedHikari().version).toBe(installed.version);
  });
});

describe("the probe stays out of the shipped bundle", () => {
  const PROBE = "hikariVersion";

  it("no production module imports the probe", () => {
    // MUT:probe-on-production-chain — it reads `node:fs`, so an import from
    // a view (or from `signInRecovery.ts`, where it started) drags
    // filesystem code into the app bundle. `signInRecovery.ts` is the case
    // that actually shipped this way once.
    const production = walk(join(process.cwd(), "src")).filter(
      (file) => !file.endsWith(".test.ts") && !file.endsWith(".test.tsx"),
    );
    const offenders: string[] = [];
    for (const file of production) {
      if (file.includes(`${PROBE}.ts`)) continue;
      const source = readFileSync(file, "utf8");
      // Any import of the probe module, by either spelling.
      if (/from\s+["'][^"']*\/hikariVersion["']/.test(source)) offenders.push(file);
    }
    expect(offenders).toEqual([]);
  });

  it("the probe itself never imports hikari through the bundler", () => {
    // The whole design: `node:fs` only. An `import … from
    // "@celestia-island/hikari"` here would reintroduce the cache
    // dependency this file exists to escape.
    const probe = readFileSync(join(process.cwd(), "src/lib/hikariVersion.ts"), "utf8");
    const code = probe.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    expect(code).not.toContain('from "@celestia-island/hikari"');
    expect(code).toContain("node:fs");
    expect(code).toContain("package.json");
  });
});

/** Every `.ts` / `.tsx` under `dir`, recursively. */
function walk(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) out.push(...walk(full));
    else if (full.endsWith(".ts") || full.endsWith(".tsx") || full.endsWith(".vue")) out.push(full);
  }
  return out;
}
