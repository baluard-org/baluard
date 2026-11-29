// Favicon contrast handling: a dark favicon on the dark sidebar (or a light
// one in light mode) is invisible to the eye. Chrome solves the same problem
// by placing such icons on an opposite-tone plate. The decision here is the
// same heuristic on both clients: sample the icon's mean luminance and put a
// neutral plate behind it only when it cannot separate from the surface.

/** Rec. 709 luminance of an sRGB hex string like "#0f2022", 0..1. Null when
 *  the value is not parseable (caller supplies its own fallback). */
export function hexLuma(hex) {
  const m = /^#([0-9a-f]{6})$/i.exec((hex || "").trim());
  if (!m) return null;
  const n = parseInt(m[1], 16);
  return (
    (0.2126 * ((n >> 16) & 0xff) + 0.7152 * ((n >> 8) & 0xff) + 0.0722 * (n & 0xff)) /
    255
  );
}

/**
 * Decide whether an icon needs a contrast plate on a surface.
 * pixels: RGBA bytes (canvas getImageData().data). bgLuma: surface luminance 0..1.
 * Returns "light" (dark icon needs a light plate), "dark" (light icon needs a
 * dark plate), or null when the icon already separates from the surface (or
 * has no visible pixels at all).
 */
export function faviconPlateDecision(pixels, bgLuma) {
  let sum = 0;
  let weight = 0;
  for (let i = 0; i + 3 < pixels.length; i += 4) {
    const a = pixels[i + 3];
    if (a < 64) continue;
    const luma = (0.2126 * pixels[i] + 0.7152 * pixels[i + 1] + 0.0722 * pixels[i + 2]) / 255;
    sum += luma * a;
    weight += a;
  }
  if (weight === 0) return null;
  const iconLuma = sum / weight;
  if (Math.abs(iconLuma - bgLuma) >= 0.3) return null;
  // A plate only fires when the icon hugs the surface extreme, so the plate
  // tone follows the icon's own tone, not the surface: comparing against the
  // surface flips wrong when a light antialiasing fringe drags the mean.
  return iconLuma < 0.5 ? "light" : "dark";
}

const PLATE_CACHE_LIMIT = 512;
const plateCache = new Map();

/** Cache the decision per (surface, source) pair; loaders differ per client,
 *  tests inject a stub. Caches null too: a "no plate" answer stays decided. */
export async function plateForSource(src, bgLuma, decode) {
  const key = `${Math.round(bgLuma * 100)}|${src}`;
  if (plateCache.has(key)) return plateCache.get(key);
  let plate = null;
  try {
    const pixels = await decode(src);
    if (pixels) plate = faviconPlateDecision(pixels, bgLuma);
  } catch {
    plate = null;
  }
  if (plateCache.size >= PLATE_CACHE_LIMIT) plateCache.clear();
  plateCache.set(key, plate);
  return plate;
}

/** Draw an image element into a small sampling canvas and return RGBA bytes.
 *  Favicon sources are data: URIs (no cross-origin taint), so getImageData
 *  cannot throw a SecurityError. */
export function decodeViaCanvas(src, imgEl) {
  const canvas = document.createElement("canvas");
  canvas.width = 16;
  canvas.height = 16;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) return null;
  ctx.drawImage(imgEl, 0, 0, 16, 16);
  return ctx.getImageData(0, 0, 16, 16).data;
}
