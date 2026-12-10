package app.baluard.mobile.platform

import androidx.compose.runtime.Composable

/**
 * Binary-safe relay socket for the tether ceremony (ADR 0114). The
 * relay is an opaque byte pipe: connect to wss://relay/p/<rid>, then
 * frames flow verbatim. [receive] suspends until a frame arrives or
 * [timeoutMs] elapses (TtlTimeout is the caller's poll tick) and
 * throws on close.
 */
interface TetherSocket {
    suspend fun connect(url: String)

    /** Returns the next binary frame, or null on [timeoutMs] expiry. */
    suspend fun receive(timeoutMs: Long): ByteArray?

    suspend fun send(bytes: ByteArray)

    fun close()
}

/** The relay socket closed (peer left, relay idle, or send refused). */
class TetherSocketClosed : Exception("tether socket closed")

expect fun tetherSocket(): TetherSocket

/**
 * Small key/value store for the phone-side pairing record. The
 * per-pairing Noise static is the phone's private session identity;
 * it lives here, never in vault data.
 */
expect class TetherPrefs() {
    fun get(key: String): String?

    fun put(key: String, value: String)

    fun remove(key: String)
}

/**
 * Full-screen camera scanner for the extension's pairing QR. The QR
 * carries raw CBOR bytes, so the decoder must surface raw payload
 * bytes, not a re-decoded string. [onResult] receives the bytes (null
 * = cancelled or unreadable); [onDismiss] tears the scanner down.
 */
/** UI strings for the scanner dialog (kept out of the platform layer). */
data class TetherScanStrings(
    val title: String,
    val cancel: String,
    val permissionNeeded: String,
    val retry: String,
)

@Composable
expect fun TetherQrScannerDialog(
    onResult: (ByteArray?) -> Unit,
    onDismiss: () -> Unit,
    strings: TetherScanStrings,
)
