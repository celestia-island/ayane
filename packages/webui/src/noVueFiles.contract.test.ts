/**
 * The package-level no-Vue gate: the SFC lane is retired, and nothing
 * reopens it.
 *
 * This is the LAST conversion slice of the `.vue` → `.tsx` wave (eight
 * views, four merged PRs). With it, `src/` holds no single-file
 * component: every view is a TypeScript render-function component, the
 * build no longer loads `@vitejs/plugin-vue`, and `env.d.ts` no longer
 * shims `*.vue`. The wave's acceptance criterion was exactly "no `.vue`
 * sources", so this file makes that criterion EXECUTABLE rather than a
 * one-time reading of `git ls-files`:
 *
 * MUT:no-vue-gate — dropping a `.vue` file (even an empty one) anywhere
 * under `src/` reddens this, in the same run that would otherwise pass.
 *
 * Why a source scan and not a build assertion: a `.vue` that nothing
 * imports still compiles to nothing, so a build would stay green while
 * the tree quietly carried two component dialects again — and the next
 * view would be written in whichever one the author found first.
 *
 * The three other pins ride the same event: the plugin is out of the
 * build config, the dependency is out of `package.json`, and the module
 * shim is out of `env.d.ts`. Each is the exact step that, left behind,
 * lets a `.vue` import resolve just far enough to look intentional.
 *
 * Scope note: `dist/` is a committed build artifact (excluded from the
 * scan by construction — the walk starts at `src/`), and this test reads
 * the PACKAGE files (`package.json`, `vite.config.ts`, `env.d.ts`) off
 * disk, not through `?raw`, because a JSON file has no `?raw` lane here
 * and the honest read is the bytes the toolchain consumes.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";

import { describe, expect, it } from "vitest";

/** The package root — the lane's cwd (cf. AppShell.contract's `dist`
 *  read and AccountView.style's sheet read). */
const ROOT = process.cwd();

/** Every file under `dir`, recursively, as package-relative POSIX paths. */
function walk(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(path.relative(ROOT, full).split(path.sep).join("/"));
  }
  return out;
}

const SOURCES = walk(path.join(ROOT, "src"));

describe("the SFC lane is retired", () => {
  it("no .vue file exists under src/", () => {
    // MUT:no-vue-gate — any single-file component reappearing reddens this.
    const vueFiles = SOURCES.filter((file) => file.endsWith(".vue"));
    expect(vueFiles, `single-file components found: ${vueFiles.join(", ")}`).toEqual([]);
  });

  it("no source imports a .vue module", () => {
    // A dangling import of a deleted SFC would still typecheck only while
    // the `*.vue` shim exists; with the shim gone this is the second net.
    // The walk above is the file list, so no second glob is needed.
    const offenders = SOURCES.filter(
      (file) => file.endsWith(".ts") || file.endsWith(".tsx"),
    ).filter((file) => {
      const text = readFileSync(path.join(ROOT, file), "utf8");
      return /from\s+["'][^"']*\.vue["']/.test(text) || /import\(\s*["'][^"']*\.vue["']\s*\)/.test(text);
    });
    expect(offenders, `imports of .vue modules: ${offenders.join(", ")}`).toEqual([]);
  });
});

describe("the SFC toolchain is out of the package", () => {
  it("neither vite.config.ts nor vitest.config.ts loads @vitejs/plugin-vue", () => {
    // MUT:no-vue-gate — re-adding the plugin is the first step back.
    // A SPECIFIER check, not a quote-suffixed substring: `'@vitejs/plugin-vue'`
    // (single-quoted), a bare `import x from "@vitejs/plugin-vue"` and any
    // require form all match; `-jsx` is a different specifier and does not.
    const SFC_PLUGIN = /["']@vitejs\/plugin-vue["']/;
    for (const file of ["vite.config.ts", "vitest.config.ts"]) {
      const config = readFileSync(path.join(ROOT, file), "utf8");
      expect(config, `${file} must not load the SFC plugin`).not.toMatch(SFC_PLUGIN);
      // The JSX plugin STAYS: every view is a render-function component.
      expect(config, `${file} keeps the JSX plugin`).toContain("@vitejs/plugin-vue-jsx");
    }
    const viteConfig = readFileSync(path.join(ROOT, "vite.config.ts"), "utf8");
    expect(viteConfig).toContain("vueJsx()");
  });

  it("package.json declares no @vitejs/plugin-vue", () => {
    const pkg = JSON.parse(readFileSync(path.join(ROOT, "package.json"), "utf8")) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    expect(pkg.devDependencies?.["@vitejs/plugin-vue"]).toBeUndefined();
    expect(pkg.dependencies?.["@vitejs/plugin-vue"]).toBeUndefined();
    // …while the JSX lane is still declared: the views need it.
    expect(pkg.devDependencies?.["@vitejs/plugin-vue-jsx"]).toBeDefined();
  });

  it("env.d.ts carries no *.vue module shim", () => {
    // The shim is what keeps a dangling `.vue` import typechecking; with
    // it gone, TypeScript itself names any reintroduced SFC.
    const env = readFileSync(path.join(ROOT, "src/env.d.ts"), "utf8");
    expect(env).not.toContain('"*.vue"');
    expect(env).not.toContain("'*.vue'");
  });
});
