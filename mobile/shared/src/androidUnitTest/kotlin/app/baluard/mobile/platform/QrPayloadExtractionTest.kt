package app.baluard.mobile.platform

import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.Result
import com.google.zxing.qrcode.encoder.Encoder
import com.google.zxing.common.HybridBinarizer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/**
 * Regression lock for the scanner decode path (review blocker B1):
 * zxing's Result.rawBytes is the raw data-codeword stream (mode
 * nibble, length, pads), not the payload; the payload lives in
 * BYTE_SEGMENTS. The production analyzer must read the segments.
 */
class QrPayloadExtractionTest {
    private fun decodeMatrix(bytes: ByteArray): com.google.zxing.Result {
        // ISO-8859-1 maps every byte 1:1, forcing zxing into byte mode
        // - the same mode the Rust QR codec writes.
        val hints = mapOf(
            com.google.zxing.EncodeHintType.CHARACTER_SET to "ISO-8859-1",
            com.google.zxing.EncodeHintType.ERROR_CORRECTION to com.google.zxing.qrcode.decoder.ErrorCorrectionLevel.M,
        )
        val qr = Encoder.encode(String(bytes, Charsets.ISO_8859_1), com.google.zxing.qrcode.decoder.ErrorCorrectionLevel.M, hints)
        val matrix = qr.matrix
        val width = matrix.width
        val height = matrix.height
        val pixels = IntArray(width * height) { i ->
            if (matrix.get(i % width, i / width) != 0.toByte()) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
        }
        val source = com.google.zxing.RGBLuminanceSource(width, height, pixels)
        val reader = MultiFormatReader()
        reader.setHints(mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(com.google.zxing.BarcodeFormat.QR_CODE)))
        return reader.decodeWithState(BinaryBitmap(HybridBinarizer(source)))
    }

    @Test
    fun rawBytesIsNotThePayloadButSegmentsAre() {
        // CBOR-shaped bytes: map head 0xA7 + ascii tail, 40 bytes.
        val payload = ByteArray(40) { if (it == 0) 0xA7.toByte() else ('a' + (it % 26)).code.toByte() }
        val result = decodeMatrix(payload)

        // The trap: rawBytes carries mode/length/pad framing.
        val raw = result.rawBytes
        val segments = qrPayloadBytes(result)
        assertEquals(payload.toList(), segments!!.toList(), "BYTE_SEGMENTS must round-trip the payload")

        // Document the trap itself: for this payload shape rawBytes
        // diverges (nibble-shifted framing) or pads beyond the payload.
        val diverges = raw.size != payload.size || !raw.contentEquals(payload)
        kotlin.test.assertTrue(diverges, "rawBytes should not equal the payload for this shape")
    }

    @Test
    fun minAndMaxShapedPayloadsRoundTrip() {
        for (size in intArrayOf(131, 538)) {
            val payload = ByteArray(size) { if (it == 0) 0xA7.toByte() else ('a' + (it % 26)).code.toByte() }
            assertEquals(payload.toList(), qrPayloadBytes(decodeMatrix(payload))!!.toList(), "size $size")
        }
    }

    @Test
    fun missingSegmentsIsNull() {
        // A Result without BYTE_SEGMENTS metadata (never ours, but the
        // analyzer must fail closed rather than hand rawBytes up).
        assertNull(
            qrPayloadBytes(
                com.google.zxing.Result(
                    "irrelevant",
                    null,
                    null,
                    com.google.zxing.BarcodeFormat.QR_CODE,
                ),
            ),
        )
    }
}
