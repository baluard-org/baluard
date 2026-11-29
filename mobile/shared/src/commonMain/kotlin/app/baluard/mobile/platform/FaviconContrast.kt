package app.baluard.mobile.platform

import kotlin.math.abs

/** Contrast handling for favicons: a dark icon on the dark surface (or a
 *  light one in light mode) is invisible to the eye, so it gets an
 *  opposite-tone plate. Same heuristic as the desktop client: mean sRGB
 *  luminance of the visible pixels against the surface's luminance. */
enum class FaviconPlate { LIGHT, DARK }

object FaviconContrast {

    /** Rec. 709 luminance of an ARGB int, 0..1. */
    fun argbLuma(argb: Int): Float {
        val r = (argb shr 16) and 0xff
        val g = (argb shr 8) and 0xff
        val b = argb and 0xff
        return (0.2126f * r + 0.7152f * g + 0.0722f * b) / 255f
    }

    /**
     * Decide whether an icon needs a contrast plate on a surface.
     * pixels: ARGB ints (any size). bgLuma: surface luminance 0..1.
     * Returns the plate tone, or null when the icon already separates from
     * the surface or has no visible pixels.
     */
    fun plateDecision(pixels: IntArray, bgLuma: Float): FaviconPlate? {
        var sum = 0f
        var weight = 0f
        for (p in pixels) {
            val a = (p ushr 24) and 0xff
            if (a < 64) continue
            sum += argbLuma(p) * a
            weight += a
        }
        if (weight == 0f) return null
        val iconLuma = sum / weight
        if (abs(iconLuma - bgLuma) >= 0.3f) return null
        // A plate only fires when the icon hugs the surface extreme, so the
        // plate tone follows the icon's own tone, not the surface: comparing
        // against the surface flips wrong when a light antialiasing fringe
        // drags the mean.
        return if (iconLuma < 0.5f) FaviconPlate.LIGHT else FaviconPlate.DARK
    }

    /** Plate backing colors, picked once so both themes read them as neutral
     *  slots rather than theme tokens. */
    fun plateColor(plate: FaviconPlate): Long =
        if (plate == FaviconPlate.LIGHT) 0xFFEDEDEE else 0xFF17191D
}
