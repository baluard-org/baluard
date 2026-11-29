package app.baluard.mobile.platform

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Favicon contrast: icons whose mean luminance hugs the surface get an
 *  opposite-tone plate; anything that already separates stays untouched. */
class FaviconContrastTest {

    private val darkBg = FaviconContrast.argbLuma(0xFF0F2022.toInt()) // sidebar dark
    private val lightBg = FaviconContrast.argbLuma(0xFFE6E9EF.toInt())

    private fun pixels(vararg argbs: Int): IntArray = intArrayOf(*argbs)

    @Test
    fun argbLumaMatchesRec709() {
        assertEquals(0f, FaviconContrast.argbLuma(0xFF000000.toInt()))
        assertEquals(1f, FaviconContrast.argbLuma(0xFFFFFFFF.toInt()), 0.001f)
        val v = FaviconContrast.argbLuma(0xFF0F2022.toInt())
        assertTrue("dark surface luma out of range: $v") { v > 0f && v < 0.2f }
    }

    @Test
    fun platesDarkIconLightOnDarkSurface() {
        val dark = pixels(0xFF10181A.toInt(), 0xFF141E20.toInt())
        assertEquals(FaviconPlate.LIGHT, FaviconContrast.plateDecision(dark, darkBg))
    }

    @Test
    fun platesLightIconDarkOnLightSurface() {
        val light = pixels(0xFFFAFAFA.toInt(), 0xFFF5F5F5.toInt())
        assertEquals(FaviconPlate.DARK, FaviconContrast.plateDecision(light, lightBg))
    }

    @Test
    fun leavesSeparatingIconsAlone() {
        val spotifyGreen = pixels(0xFF1DB954.toInt())
        assertNull(FaviconContrast.plateDecision(spotifyGreen, darkBg))

        val darkOnLight = pixels(0xFF0A0A0A.toInt())
        assertNull(FaviconContrast.plateDecision(darkOnLight, lightBg))

        val mid = pixels(0xFF808080.toInt())
        assertNull(FaviconContrast.plateDecision(mid, darkBg))
        assertNull(FaviconContrast.plateDecision(mid, lightBg))
    }

    @Test
    fun platesExactlyAtThresholdAndSkipsJustAbove() {
        // luma 0.302: |0.302 - 0.107| < 0.3 -> plate fires
        val edge = pixels(0xFF4D4D4D.toInt())
        assertEquals(FaviconPlate.LIGHT, FaviconContrast.plateDecision(edge, darkBg))
        // luma 0.451: |0.451 - 0.107| >= 0.3 -> no plate
        val above = pixels(0xFF737373.toInt())
        assertNull(FaviconContrast.plateDecision(above, darkBg))
    }

    @Test
    fun ignoresFullyTransparentIcons() {
        val transparent = pixels(0x00000000, 0x20FFFFFF)
        assertNull(FaviconContrast.plateDecision(transparent, darkBg))
    }

    @Test
    fun weightsAntialiasedEdgesByAlpha() {
        // Mostly dark icon with a faint light fringe must still read as dark
        // and get a light plate, not follow the fringe.
        val mostlyDark = pixels(0xFF0F191B.toInt(), 0xFF0F191B.toInt(), 0xFF0F191B.toInt(), 0xFF0F191B.toInt(), 0x50FFFFFF)
        assertEquals(FaviconPlate.LIGHT, FaviconContrast.plateDecision(mostlyDark, darkBg))
    }

    @Test
    fun plateColorsMatchTheDesktopBackings() {
        assertEquals(0xFFEDEDEE, FaviconContrast.plateColor(FaviconPlate.LIGHT))
        assertEquals(0xFF17191D, FaviconContrast.plateColor(FaviconPlate.DARK))
    }
}
