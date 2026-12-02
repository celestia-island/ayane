import { defineConfig } from "vitest/config";
import vueJsx from "@vitejs/plugin-vue-jsx";
import vue from "@vitejs/plugin-vue";

/**
 * The webui's test lane (F18): the package had NO runner, so the pure
 * modules behind the dashboard and the settings surfaces had no executable
 * pin at all — an isSessionDeath guard could be deleted with every gate
 * still green (measured in review round R5 of #64).
 *
 * The lane is deliberately small and dependency-light: happy-dom for the
 * DOM, the same vue/vue-jsx plugins the build uses (so a .tsx view can be
 * mounted when a test needs it), and no coverage threshold — a runner that
 * is cheap to run is a runner that actually runs on every change.
 */
export default defineConfig({
  plugins: [vue(), vueJsx()],
  test: {
    environment: "happy-dom",
    include: ["src/**/*.test.ts", "src/**/*.test.tsx"],
    // The committed dist is a build artifact; a test that globs src must
    // never be satisfied by (or slowed down by) it.
    exclude: ["dist/**", "node_modules/**"],
  },
});
