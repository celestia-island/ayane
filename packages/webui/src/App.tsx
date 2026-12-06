import { defineComponent } from "vue";
import { RouterView } from "vue-router";

import { HkToast } from "@celestia-island/hikari";

/** The root shell: the routed view plus the family toast outlet. */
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
