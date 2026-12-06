import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
import vueJsx from "@vitejs/plugin-vue-jsx";
import { defineConfig } from "vite";

const pkg = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")) as {
  version?: string;
};

/** Build identity: `<version> <branch>:<hash7>` — the family version-line
 *  shape the About card and the status bar render. `unknown` when git is
 *  unavailable; a build must not break over a missing stamp.
 *
 *  `AYANE_BUILD_COMMIT` pins the stamp for a build whose output is
 *  COMMITTED: the tree that produces `dist` cannot know the hash of the
 *  commit that will contain it (baking HEAD in would make every dist carry
 *  its parent's hash — the 6df8ba8/a0d77ae drift), so such a build names
 *  the revision it was made FROM explicitly. An unpinned build (a
 *  developer's local run) keeps stamping HEAD, which is right for output
 *  that is never committed. */
/** True when HEAD is an ancestor of origin/master — i.e. the commit being
 *  built IS trunk code. `git rev-parse --abbrev-ref HEAD` answers the
 *  WORKTREE's branch name, so a build from a `wt_new.py` worktree checked
 *  out on master would stamp the worktree branch (`hk520-release:`) into
 *  output whose commit is master's tip. Trunk commits always stamp
 *  `master`; a feature-branch tip is not on trunk yet and keeps its own
 *  (honest) branch name. False when git is unavailable or refuses. */
function onTrunk(): boolean {
  try {
    execSync("git merge-base --is-ancestor HEAD origin/master", { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function buildVersion(): string {
  const version = pkg.version ?? "0.0.0";
  const pinned = process.env.AYANE_BUILD_COMMIT?.trim();
  if (pinned) {
    return `${version} ${process.env.AYANE_BUILD_BRANCH?.trim() ?? "master"}:${pinned}`;
  }
  try {
    const branch = onTrunk() ? "master" : execSync("git rev-parse --abbrev-ref HEAD", { encoding: "utf8" }).trim();
    const hash = execSync("git rev-parse --short=7 HEAD", { encoding: "utf8" }).trim();
    return `${version} ${branch}:${hash}`;
  } catch {
    return `${version} unknown`;
  }
}

// Build-only config (family convention: no dev server, no HMR, no proxy —
// rebuilds are driven externally and the dist is embedded into the binary).
//
// Plugins: the JSX transform only. The SFC lane (@vitejs/plugin-vue) was
// retired with the last `.vue` view — every view is a render-function
// component now, so the SFC compiler has nothing to compile. The no-vue
// gate (src/noVueFiles.contract.test.ts) fails if either half comes back.
export default defineConfig({
  plugins: [vueJsx()],
  define: {
    __AYANE_VERSION__: JSON.stringify(buildVersion()),
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2022",
  },
  server: { hmr: false },
});
