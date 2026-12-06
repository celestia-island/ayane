import { readFileSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { defineConfig } from "vitest/config";

/** Resolve the INSTALLED @celestia-island/hikari by walking the real
 *  `node_modules` chain — the same two steps Node takes, without going
 *  through a bundler or a cache. */
function installedPackageDir(name: string, from: string): string {
  let dir = from;
  for (;;) {
    const candidate = join(dir, "node_modules", name);
    try {
      readFileSync(join(candidate, "package.json"), "utf8");
      return realpathSync(candidate);
    } catch {
      // keep walking up
    }
    const parent = dirname(dir);
    if (parent === dir) throw new Error(`${name} is not installed above ${from}`);
    dir = parent;
  }
}
import vueJsx from "@vitejs/plugin-vue-jsx";

/**
 * The webui's test lane (F18): the package had NO runner, so the pure
 * modules behind the dashboard and the settings surfaces had no executable
 * pin at all — an isSessionDeath guard could be deleted with every gate
 * still green (measured in review round R5 of #64).
 *
 * The lane is deliberately small and dependency-light: happy-dom for the
 * DOM, the same JSX plugin the build uses (so a .tsx view can be mounted
 * when a test needs it), and no coverage threshold — a runner that is
 * cheap to run is a runner that actually runs on every change.
 *
 * The SFC plugin is gone with the last `.vue` view: no source in this
 * package is a single-file component, so the lane has nothing to compile
 * with it. The build config and the no-vue gate
 * (src/noVueFiles.contract.test.ts) pin the same retirement.
 */
export default defineConfig({
  plugins: [vueJsx()],
  resolve: {
    // The lane resolves `@celestia-island/hikari` to the REAL PATH of the
    // installed package (2026-12-04 review, R3/R4).
    //
    // Not a version pin, and not a move of the install: `installedPackageDir`
    // walks `node_modules` exactly as Node would and then `realpath`s it, so
    // it FOLLOWS the symlink wherever pnpm pointed it — in a `wt_new.py`
    // worktree that is usually the main checkout's store, and that is the
    // install, faithfully.
    //
    // What it buys is cache correctness. vitest's transform cache is keyed
    // by import specifier; re-pointing the symlink used to leave the lane
    // running the PREVIOUS version's module (measured: 0.55.537 installed,
    // 111 tests green, `vue-tsc` six TS2305s). Resolving to the real path
    // means the key follows the install, so what runs is what is on disk.
    // Enforcing a MINIMUM version is `hikariVersion.ts`'s job, not this
    // file's.
    alias: {
      "@celestia-island/hikari": installedPackageDir(
        "@celestia-island/hikari",
        fileURLToPath(new URL(".", import.meta.url)),
      ),
    },
  },
  test: {
    environment: "happy-dom",
    include: ["src/**/*.test.ts", "src/**/*.test.tsx"],
    // The committed dist is a build artifact; a test that globs src must
    // never be satisfied by (or slowed down by) it.
    exclude: ["dist/**", "node_modules/**"],
  },
});
