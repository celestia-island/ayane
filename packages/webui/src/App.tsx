import { defineComponent } from "vue";
import { RouterView } from "vue-router";

import { HkToast } from "@celestia-island/hikari";

import "./app.css";

/** The root shell: the routed view plus the family toast outlet. The
 *  stylesheet load must live HERE (the old SFC's `<style src>` rode on
 *  this exact file): app.css is the app-wide `.ay-*` / `.muted` layer
 *  every view's classes resolve against — dropping the import silently
 *  strips 66 live classes from the whole app (round-1 finding). */
export default defineComponent({
  name: "App",
  setup() {
    return () => (
      <>
        <RouterView />
        <HkToast />
      </>
    );
  },
});
