/**
 * Which hikari is actually installed — answered WITHOUT the module graph.
 *
 * The suite's behavioural pins (the fifteen-code table, the remedies) are
 * only meaningful if they ran against the version the lockfile names. That
 * is not something a test can assume in this family's worktrees: the lane
 * resolves `@celestia-island/hikari` through `packages/webui/node_modules`,
 * which is a symlink into the main checkout, so re-pointing it is a one-line
 * environment change that no source diff shows.
 *
 * Three attempts at proving this from inside the test process all failed the
 * same way (2026-12-04 review, R2/R3):
 *
 *  - asserting the named exports — vitest's fsModuleCache keeps serving the
 *    PREVIOUS version's module after a re-point, so the lane stayed green
 *    while `vue-tsc` reported six TS2305s;
 *  - the same assertion at module scope — the stale transform is reused for
 *    the whole graph, so nothing in this file's dependency chain re-evaluates
 *    against the new symlink;
 *  - deleting the cache in `afterAll` — the cache lives at the WORKSPACE
 *    root, the delete raced vitest's own `_update`, and the directory is
 *    shared with every other worktree.
 *
 * So the question is answered OUTSIDE the module graph entirely: this module
 * reads `package.json` from disk with `node:fs`, at the path the resolver
 * would walk. No import of hikari, no transform, no cache — the answer is
 * true in every cache state, hot or cold.
 *
 * TEST-ONLY: nothing under `src/views` or any other production module may
 * import this file (2026-12-04 review, R4 — the first draft had
 * `signInRecovery.ts` call the gate, which pulled `node:fs` into the app
 * bundle). `hikariVersion.contract.test.ts` pins that.
 *
 * MUT:hikari-link-stale-537 — re-point the symlink at 0.55.537 with a warm
 * cache: every module-scope caller of {@link assertInstalledHikari} goes red
 * before its file collects a test.
 */
import { readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

/** The exact release that lifted the OAuth error-code table
 *  (`oauthErrorCodes` / `oauthErrorText`) and the `forbidden` hand-off
 *  state. The comparison is a FULL semver compare against this triple, not
 *  a major/minor line check — see {@link compareVersions}. */
export const MIN_REQUIRED = "0.55.540";

const require_ = createRequire(import.meta.url);

export interface InstalledHikari {
  /** `version` from the INSTALLED package's package.json. */
  version: string;
  /** The real directory the symlink resolves to (for the failure message). */
  resolvedPath: string;
}

/** Split a semver string into comparable parts.
 *
 *  Handles the shapes npm publishes: `1.2.3`, `1.2.3-rc.1`, `1.2.3+build`.
 *  Build metadata is ignored (semver: it does not affect precedence) and a
 *  prerelease sorts BEFORE its release, so `0.56.0-rc.1 < 0.56.0`. */
export function parseVersion(raw: string): {
  major: number;
  minor: number;
  patch: number;
  prerelease: string | null;
} {
  const cleaned = raw.trim().replace(/^v/, "").split("+")[0];
  const dash = cleaned.indexOf("-");
  const core = dash === -1 ? cleaned : cleaned.slice(0, dash);
  const prerelease = dash === -1 ? null : cleaned.slice(dash + 1);
  const parts = core.split(".");
  if (parts.length !== 3) throw new Error(`not a semver version: ${JSON.stringify(raw)}`);
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0)) {
    throw new Error(`not a semver version: ${JSON.stringify(raw)}`);
  }
  return { major: nums[0], minor: nums[1], patch: nums[2], prerelease };
}

/** Semver precedence: negative when `a < b`, 0 when equal, positive when
 *  `a > b`. A prerelease is lower than the same triple's release; two
 *  prereleases compare by their dot-separated identifiers (numeric ones
 *  numerically, per semver §11). */
export function compareVersions(a: string, b: string): number {
  const left = parseVersion(a);
  const right = parseVersion(b);
  for (const key of ["major", "minor", "patch"] as const) {
    if (left[key] !== right[key]) return left[key] - right[key];
  }
  if (left.prerelease === right.prerelease) return 0;
  if (left.prerelease === null) return 1;
  if (right.prerelease === null) return -1;
  const la = left.prerelease.split(".");
  const lb = right.prerelease.split(".");
  for (let i = 0; i < Math.max(la.length, lb.length); i += 1) {
    const x = la[i];
    const y = lb[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const nx = /^\d+$/.test(x) ? Number(x) : null;
    const ny = /^\d+$/.test(y) ? Number(y) : null;
    if (nx !== null && ny !== null) {
      if (nx !== ny) return nx - ny;
    } else if (nx !== null) {
      return -1; // numeric identifiers sort before alphanumeric
    } else if (ny !== null) {
      return 1;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

/** Resolve the installed package DIRECTORY without the bundler.
 *
 *  `require.resolve("…/package.json")` is refused — the package's `exports`
 *  map lists no `./package.json` subpath — so the walk is done by hand: step
 *  up through the real `node_modules` chain and read the manifest.
 *
 *  NOTE (R4): this deliberately mirrors what the package MANAGER put there.
 *  In a `wt_new.py` worktree `packages/webui/node_modules` is a symlink into
 *  the main checkout, so `realpathSync` lands on the main checkout's store —
 *  that is the install, not a pin this module chooses. `vitest.config.ts`
 *  aliases the specifier to exactly this path so the lane and the probe
 *  cannot disagree about which hikari is installed.
 *
 *  Nothing in this path goes through `vite`/`vitest`: `node:fs`,
 *  `node:module` and `node:path` only. */
function packageDir(name: string): string {
  let dir = dirname(fileURLToPath(import.meta.url));
  for (;;) {
    const candidate = join(dir, "node_modules", name);
    try {
      require_.resolve(`${candidate}/package.json`);
      return realpathSync(candidate);
    } catch {
      // `exports` may hide ./package.json; fall back to a direct read.
      try {
        readFileSync(join(candidate, "package.json"), "utf8");
        return realpathSync(candidate);
      } catch {
        // keep walking up
      }
    }
    const parent = dirname(dir);
    if (parent === dir) throw new Error(`${name} is not installed above ${dir}`);
    dir = parent;
  }
}

/** Read the installed hikari's `version` straight off disk.
 *
 *  Deliberately avoids `import`, `require("@celestia-island/hikari")` and
 *  anything the bundler can cache: `node:fs` + `node:module` only. */
export function installedHikari(): InstalledHikari {
  const resolvedPath = packageDir("@celestia-island/hikari");
  const manifest = JSON.parse(readFileSync(join(resolvedPath, "package.json"), "utf8")) as {
    version?: unknown;
  };
  if (typeof manifest.version !== "string") {
    throw new Error(`no version field in ${join(resolvedPath, "package.json")}`);
  }
  return { version: manifest.version, resolvedPath };
}

/** Throw unless the installed hikari is at least {@link MIN_REQUIRED}.
 *
 *  This is a FULL three-part compare (with prerelease ordering), not a
 *  major/minor line check. The earlier version compared the INSTALLED
 *  version's minor against `"0.55"` — two constants — so 0.55.524, 0.55.537
 *  and 0.55.540 all passed and only a 0.54.x could trip it. Every
 *  module-scope caller was therefore inert (2026-12-04 review, R4). */
export function assertInstalledHikari(where: string): InstalledHikari {
  const installed = installedHikari();
  const order = compareVersions(installed.version, MIN_REQUIRED);
  if (order < 0) {
    throw new Error(
      `${where}: the installed @celestia-island/hikari is ${installed.version}, ` +
        `but this slice needs >= ${MIN_REQUIRED} (the release that lifted the ` +
        "OAuth error-code table and the `forbidden` hand-off state).\n" +
        `  resolved: ${installed.resolvedPath}\n` +
        "  Point packages/webui/node_modules/@celestia-island/hikari at the lock's " +
        "version (see pnpm-lock.yaml) and re-run. Nothing else is stale: this check " +
        "reads package.json from disk, so the module graph cannot mask it.",
    );
  }
  return installed;
}
