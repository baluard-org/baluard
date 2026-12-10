package app.baluard.mobile.tether

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class TetherPairingTest {
    @Test
    fun echoPongMirrorsTheExtensionTimestamp() {
        val pong = echoPong("{\"t\":\"ping\",\"ts\":1796904353947}")
        assertEquals("{\"t\":\"pong\",\"ts\":1796904353947}", pong)
    }

    @Test
    fun echoPongFallsBackToZeroOnGarbage() {
        assertEquals("{\"t\":\"pong\",\"ts\":0}", echoPong("not json"))
    }

    @Test
    fun relayUrlJoinsTheRidAsBase64urlWithoutPadding() {
        // 16 zero bytes -> standard base64 "AAAAAAAAAAAAAAAAAAAAAA==",
        // url-safe unpadded "AAAAAAAAAAAAAAAAAAAAAA".
        val rid = ByteArray(16)
        val url = relayUrlFor("ws://127.0.0.1:6099", b64(rid))
        assertEquals("ws://127.0.0.1:6099/p/AAAAAAAAAAAAAAAAAAAAAA", url)
    }

    @Test
    fun relayUrlAlwaysYieldsTwentyTwoUrlSafeChars() {
        val rid = ByteArray(16) { it.toByte() }
        val segment = relayUrlFor("wss://relay.example.invalid", b64(rid))
            .substringAfterLast('/')
        assertEquals(22, segment.length)
        assertTrue(segment.none { it == '+' || it == '/' || it == '=' }, segment)
    }
}
