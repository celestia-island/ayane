/**
 * The app shell's stylesheet contract.
 *
 * Round-1 finding (vue→tsx conversion): the old `App.vue` loaded the
 * app-wide stylesheet through `<style src="./app.css">` — the ONLY
 * importer in the tree — and the `.tsx` conversion silently dropped it.
 * Both gates stayed green (nothing reads CSS), while the committed dist
 * lost 66 live classes (`.ay-*`, `.muted`, `.s-status-bar`, …) that
 * every view resolves against, shipped through rust_embed. Two pins now
 * guard the two halves:
 *
 * - the LOAD (source): App.tsx must import ./app.css — the `<style src>`
 *   counterpart (MUT:app-css-import-dropped);
 * - the ARRIVAL (artifact): the committed dist bundle must still carry a
 *   known app.css selector AT ITS BRACE (a substring would survive a
 *   rename like `.ay-page-dead{`, which keeps the prefix but kills the
 *   rule — the exact stray-rename class) — the dist is tracked
 *   (rust_embed embeds it), so a rebuild that rides a broken stylesheet
 *   reddens here (MUT:app-css-selector-lost).
 * - the SHELL's render: HkToast stays mounted on the root (nothing else
 *   observed its deletion) (MUT:app-shell-toast-dropped).
 */
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";

import appSource from "./App.tsx?raw";

describe("the app shell loads the shared stylesheet", () => {
  it("App.tsx imports app.css (the old <style src> counterpart)", () => {
    // MUT:app-css-import-dropped — deleting the import reddens this.
    expect(appSource).toContain('import "./app.css";');
  });

  it("the committed dist bundle still carries app.css selectors", () => {
    // MUT:app-css-selector-lost — a dist rebuild whose CSS lost the
    // app-wide layer reddens this. `.ay-page` is used by eight views;
    // `.muted` by dozens of call sites.
    // Vitest runs with the package root as cwd (the `just web` lane);
    // the tracked dist is that root's ./dist.
    const distDir = "dist";
    const distIndex = readFileSync(`${distDir}/index.html`, "utf8");
    const cssFiles = [...distIndex.matchAll(/assets\/index-[^"]*\.css/g)].map((m) => m[0]);
    expect(cssFiles.length).toBeGreaterThan(0);
    const css = cssFiles
      .map((file) => readFileSync(`${distDir}/${file}`, "utf8"))
      .join("\n");
    expect(css).toContain(".ay-page{");
    expect(css).toContain(".muted{");
  });

  it("App.tsx keeps the family toast outlet mounted", () => {
    // MUT:app-shell-toast-dropped — deleting <HkToast /> passed the whole
    // suite (nothing else observes the shell's render output).
    expect(appSource).toContain("<HkToast />");
  });
});
