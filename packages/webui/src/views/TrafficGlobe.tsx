/**
 * TrafficGlobe — the dashboard's world map: the inbound visitors grouped
 * by their RIR network region and pinned onto hikari's globe.
 *
 * Built ON HkBoard3D the same way the solar zone picker is: the base
 * sphere carries THE shared world-plate map (solarGlobeMapDataUrl,
 * rasterized once, tinted by the live theme), the eye rides the locked
 * 18° turntable ring (equal polar bounds — the globe spins about its
 * vertical axis and never tips), and all page content rides the board's
 * CSS2D label channel. The markers are the globePointAt conversions —
 * the same azimuth convention the picker's wedges pin against.
 *
 * The page's own content model:
 *  - one cluster per RIR region (each registry administers from a real
 *    office; the anchor IS that city — no invented geography);
 *  - the cluster chip is the region tag (name + window connects) and
 *    under it the visitor tags: one per masked IP segment, busiest
 *    first, capped (the tables hold the full list); a hover title on
 *    every tag carries the counts, and the hikari tooltip bridge
 *    upgrades those titles to the house tooltip — no native bubbles;
 *  - `private` / `unknown` peers have no anchor ON PURPOSE: a network
 *    with no geography must not be invented one, so they render in the
 *    list under the globe instead;
 *  - a slow idle spin (autoRotate) until the user grabs the globe — a
 *    grab hands the eye over for good, the way the picker's drag does.
 *
 * No WebGL (old webviews, test DOM): the board renders the fallback
 * slot — the same clusters as a flat, translated list, every tag still
 * carrying its title. Nothing about the data needs WebGL to be read.
 */

import {
  defineComponent,
  onBeforeUnmount,
  ref,
  shallowRef,
  watch,
  type PropType,
} from "vue";
import { h, render as vueRender } from "vue";
import * as THREE from "three";
import { CSS2DObject } from "three/examples/jsm/renderers/CSS2DRenderer.js";

import { HkTag, HkBoard3D, globePointAt, solarGlobeMapDataUrl } from "@celestia-island/hikari";
import type { Board3DEngine } from "@celestia-island/hikari";

import { t } from "../lib/i18n";
import {
  REGION_ANCHORS,
  REGION_LABEL_KEYS,
  type NetRegion,
  type RegionVisitors,
} from "../lib/traffic";

const DEG = Math.PI / 180;
/** The locked turntable tilt (the picker's EYE_TILT): polar angle from +Y. */
const ORBIT_POLAR_DEG = 90 - 18;
const EYE_DISTANCE = 2.9;
const GLOBE_RADIUS = 1;
/** Chips ride slightly above the map sphere, like the picker's wedges. */
const ANCHOR_RADIUS = 1.02;
/** The idle spin, in orbit degrees per frame-count unit (OrbitControls'
 *  own scale: 60 = one lap per two seconds at 60fps; 0.6 is a slow drift). */
const IDLE_SPIN_SPEED = 0.6;

/** The regions the globe anchors, west→east — stable cluster order. */
const ANCHORED_REGIONS = ["arin", "lacnic", "ripe", "afrinic", "apnic"] as const;

/** Camera position on the tilt ring facing longitude [lngDeg]. */
function ringPosition(lngDeg: number): [number, number, number] {
  const a = (lngDeg + 90) * DEG;
  const tilt = (90 - ORBIT_POLAR_DEG) * DEG;
  return [
    EYE_DISTANCE * Math.cos(tilt) * Math.sin(a),
    EYE_DISTANCE * Math.sin(tilt),
    EYE_DISTANCE * Math.cos(tilt) * Math.cos(a),
  ];
}

/** The localized tag label: the masked segment, then the window's count. */
function tagLabel(segment: string, connects: number): string {
  return `${segment} · ${connects.toLocaleString()}`;
}

/** The hover title of a visitor tag: the window's full per-segment counts
 *  (the pre-localized strings the tooltip bridge reads off `title`). */
function tagTitle(segment: RegionVisitors["segments"][number]): string {
  const parts = [t("net.dash.tag.connects", { n: segment.connects.toLocaleString() })];
  if (segment.messages > 0) parts.push(t("net.dash.tag.messages", { n: segment.messages.toLocaleString() }));
  if (segment.refused > 0) parts.push(t("net.dash.tag.refused", { n: segment.refused.toLocaleString() }));
  return `${segment.segment} — ${parts.join(" · ")}`;
}

export default defineComponent({
  name: "TrafficGlobe",
  props: {
    /** The visitors per region (the pure grouping in lib/traffic). */
    visitors: {
      type: Object as PropType<Map<NetRegion, RegionVisitors>>,
      required: true,
    },
    /** The private/unknown rows for the list under the globe (regions
     *  with no anchor). Rendered by the HOST, not the board. */
    unanchored: {
      type: Array as PropType<RegionVisitors[]>,
      default: () => [],
    },
  },
  setup(props) {
    const engine = shallowRef<Board3DEngine | null>(null);
    // Per-mount three handles the board does NOT own (we created them,
    // we dispose them — the board never disposes consumer objects).
    const owned: Array<{ dispose(): void }> = [];
    let baseMaterial: THREE.MeshBasicMaterial | null = null;
    let texture: THREE.CanvasTexture | null = null;
    let onThemeDisposer: (() => void) | null = null;
    let onGrab: (() => void) | null = null;
    /** The cluster anchors registered with the board, one per region. */
    const clusters = new Map<NetRegion, THREE.Object3D>();
    /** Every mounted chip element, for unmount renders + detach. */
    const chips: { obj: CSS2DObject; el: HTMLElement }[] = [];

    const webglFailed = ref(false);

    /** Which region the eye should start on: the busiest anchored one. */
    function busiestRegion(): { lat: number; lng: number } | null {
      let best: RegionVisitors | null = null;
      for (const key of ANCHORED_REGIONS) {
        const region = props.visitors.get(key);
        if (region && (!best || region.connects > best.connects)) best = region;
      }
      return best ? (REGION_ANCHORS[best.region as keyof typeof REGION_ANCHORS] ?? null) : null;
    }

    /** The starting eye: face the busiest region (a static prop of the
     *  board — computed at mount from the visitors already in hand). */
    const initialPosition = (): [number, number, number] => {
      const anchor = busiestRegion();
      return ringPosition(anchor?.lng ?? 10);
    };

    /** Builds one region's cluster chip: the region tag header and the
     *  capped segment tags under it. The tags are HkTag vnodes mounted
     *  into the CSS2D container; each carries its `title` on its wrapper
     *  row (HkTag's typed props take no title — the wrapper keeps the
     *  fallthrough type-safe), and the hikari tooltip bridge upgrades
     *  those titles to the house tooltip. */
    function buildChip(region: RegionVisitors): { obj: CSS2DObject; el: HTMLElement } {
      const el = document.createElement("div");
      el.className = "ay-globe-cluster";

      const header = document.createElement("div");
      header.className = "ay-globe-cluster-region";
      header.title = t(REGION_LABEL_KEYS[region.region]);
      vueRender(
        h(
          HkTag,
          { variant: "primary", size: "sm" },
          () => `${t(REGION_LABEL_KEYS[region.region])} · ${region.connects.toLocaleString()}`,
        ),
        header,
      );
      el.appendChild(header);

      const rows = document.createElement("div");
      rows.className = "ay-globe-cluster-tags";
      for (const segment of region.segments) {
        const row = document.createElement("div");
        row.className = "ay-globe-cluster-tag";
        row.title = tagTitle(segment);
        vueRender(
          h(HkTag, { variant: "default", size: "sm" }, () =>
            tagLabel(segment.segment, segment.connects),
          ),
          row,
        );
        rows.appendChild(row);
      }
      if (region.overflow > 0) {
        const more = document.createElement("div");
        more.className = "ay-globe-cluster-more";
        more.textContent = t("net.dash.tag.more", { n: region.overflow.toLocaleString() });
        rows.appendChild(more);
      }
      el.appendChild(rows);

      const obj = new CSS2DObject(el);
      return { obj, el };
    }

    /** (Re)builds the region clusters from the current visitors. Safe to
     *  call repeatedly: the previous chips detach and unmount first. */
    function rebuildClusters(): void {
      detachChips();
      const eng = engine.value;
      if (!eng) return;
      for (const key of ANCHORED_REGIONS) {
        const region = props.visitors.get(key);
        const anchor = REGION_ANCHORS[key];
        if (!region || !anchor) continue;
        const holder = clusters.get(key) ?? new THREE.Object3D();
        const [x, y, z] = globePointAt(anchor.lat, anchor.lng, ANCHOR_RADIUS);
        holder.position.set(x, y, z);
        const chip = buildChip(region);
        holder.add(chip.obj);
        chips.push(chip);
        if (!clusters.has(key)) {
          clusters.set(key, holder);
          eng.setObject(`region-${key}`, {
            object: holder,
            pickable: false,
            content: false,
            marker: "none",
          });
        }
      }
    }

    /** Detaches every chip: off the scene graph and unmounted (the
     *  HkTag vnodes rendered into them belong to us). */
    function detachChips(): void {
      for (const { obj, el } of chips.splice(0)) {
        obj.removeFromParent();
        vueRender(null, el);
      }
    }

    function buildScene(eng: Board3DEngine): void {
      // Base sphere — the board-tinted shared world map (the picker's
      // own recipe: transparent material so the map's white-alpha reads
      // as continents over the theme surface, nothing solid behind).
      const geometry = new THREE.SphereGeometry(GLOBE_RADIUS, 96, 64);
      baseMaterial = new THREE.MeshBasicMaterial({ color: 0x8899aa, transparent: true });
      const sphere = new THREE.Mesh(geometry, baseMaterial);
      eng.setObject("globe-base", {
        object: sphere,
        pickable: false,
        content: true,
        marker: "none",
      });
      owned.push(geometry, baseMaterial);

      // Rasterize the embedded SVG once (data URL → canvas → texture).
      const img = new Image();
      img.decoding = "async";
      img.onload = () => {
        if (!baseMaterial) return;
        const canvas = document.createElement("canvas");
        canvas.width = 2048;
        canvas.height = 1024;
        const ctx = canvas.getContext("2d");
        if (!ctx) return;
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        texture = new THREE.CanvasTexture(canvas);
        texture.colorSpace = THREE.SRGBColorSpace;
        texture.anisotropy = Math.min(8, eng.renderer.capabilities.getMaxAnisotropy());
        baseMaterial.map = texture;
        baseMaterial.needsUpdate = true;
      };
      img.src = solarGlobeMapDataUrl();

      // Theme re-tone: the board fires once immediately, then on every
      // data-theme/style mutation (the picker's exact contract).
      onThemeDisposer = eng.onTheme((_bg, primary) => {
        baseMaterial?.color.set(primary);
      });

      // The idle spin: on until the user grabs the globe — then it is
      // theirs (a grab hands the eye over for good).
      eng.controls.autoRotate = true;
      eng.controls.autoRotateSpeed = IDLE_SPIN_SPEED;
      onGrab = () => {
        eng.controls.autoRotate = false;
      };
      eng.controls.addEventListener("start", onGrab);
    }

    function onReady(eng: Board3DEngine): void {
      engine.value = eng;
      buildScene(eng);
      rebuildClusters();
    }

    function onBoardError(): void {
      webglFailed.value = true;
    }

    watch(
      () => props.visitors,
      () => rebuildClusters(),
    );

    onBeforeUnmount(() => {
      if (engine.value && onGrab) {
        engine.value.controls.removeEventListener("start", onGrab);
        engine.value.controls.autoRotate = false;
      }
      detachChips();
      for (const key of ANCHORED_REGIONS) engine.value?.setObject(`region-${key}`, null);
      clusters.clear();
      onThemeDisposer?.();
      onThemeDisposer = null;
      texture?.dispose();
      texture = null;
      for (const o of owned.splice(0)) o.dispose();
      baseMaterial = null;
      engine.value = null;
    });

    /** The flat fallback list (no WebGL): every cluster with visitors —
     *  the anchored regions in globe order, then the unanchored ones
     *  (private/unknown never vanish from the degraded view; the globe
     *  only declines to INVENT coordinates for them on the canvas). */
    const fallbackList = () => (
      <div class="ay-globe-fallback" role="list">
        {ANCHORED_REGIONS.map((key) => {
          const region = props.visitors.get(key);
          if (!region) return null;
          return (
            <div class="ay-globe-fallback-region" role="listitem" key={key}>
              <span class="ay-globe-fallback-name">{t(REGION_LABEL_KEYS[region.region])}</span>
              <span class="ay-globe-fallback-count">{region.connects.toLocaleString()}</span>
              <div class="ay-globe-fallback-tags">
                {region.segments.map((segment) => (
                  <span key={segment.segment} title={tagTitle(segment)}>
                    <HkTag variant="default" size="sm">
                      {tagLabel(segment.segment, segment.connects)}
                    </HkTag>
                  </span>
                ))}
                {region.overflow > 0 && (
                  <span class="ay-globe-cluster-more">
                    {t("net.dash.tag.more", { n: region.overflow.toLocaleString() })}
                  </span>
                )}
              </div>
            </div>
          );
        })}
        {props.unanchored.map((region) => (
          <div class="ay-globe-fallback-region" role="listitem" key={region.region}>
            <span class="ay-globe-fallback-name">{t(REGION_LABEL_KEYS[region.region])}</span>
            <span class="ay-globe-fallback-count">{region.connects.toLocaleString()}</span>
            <div class="ay-globe-fallback-tags">
              {region.segments.map((segment) => (
                <span key={segment.segment} title={tagTitle(segment)}>
                  <HkTag variant="default" size="sm">
                    {tagLabel(segment.segment, segment.connects)}
                  </HkTag>
                </span>
              ))}
              {region.overflow > 0 && (
                <span class="ay-globe-cluster-more">
                  {t("net.dash.tag.more", { n: region.overflow.toLocaleString() })}
                </span>
              )}
            </div>
          </div>
        ))}
      </div>
    );

    return () => {
      const start = initialPosition();
      return (
        <div class="ay-globe">
          <div class="ay-globe-stage">
            <HkBoard3D
              class="ay-globe-board"
              interactive={true}
              minimap={false}
              hoverBox={false}
              fov={45}
              minPolarAngle={ORBIT_POLAR_DEG}
              maxPolarAngle={ORBIT_POLAR_DEG}
              minDistance={1.6}
              maxDistance={5}
              enablePan={false}
              // The panel card is the backdrop: the canvas clears to
              // transparent so the globe floats on the card surface. The
              // map itself stays the picker's white-alpha tint trick —
              // this flag only stops the board painting a SECOND
              // background over the card's.
              transparentBackground={true}
              initialPosition={start}
              onReady={onReady}
              onError={onBoardError}
            >
              {{
                fallback: () => (webglFailed.value ? fallbackList() : null),
              }}
            </HkBoard3D>
          </div>
          {/* The strip is the CANVAS-mode companion: when the board fell
              back to its list, that list already carries the unanchored
              regions (registered review note F19 — the two rendered the
              same tags twice in the degraded state). */}
          {props.unanchored.length > 0 && !webglFailed.value && (
            <div class="ay-globe-unanchored">
              {props.unanchored.map((region) => (
                <span
                  key={region.region}
                  title={`${t(REGION_LABEL_KEYS[region.region])} — ${t("net.dash.tag.connects", { n: region.connects.toLocaleString() })}`}
                >
                  <HkTag variant="default" size="sm">
                    {`${t(REGION_LABEL_KEYS[region.region])} · ${region.connects.toLocaleString()}`}
                  </HkTag>
                </span>
              ))}
            </div>
          )}
        </div>
      );
    };
  },
});
