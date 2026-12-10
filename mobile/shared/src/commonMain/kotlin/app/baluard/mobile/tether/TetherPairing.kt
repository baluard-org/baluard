package app.baluard.mobile.tether

import app.baluard.mobile.MobileTether
import app.baluard.mobile.mobileTetherNew
import app.baluard.mobile.platform.Clock
import app.baluard.mobile.platform.TetherPrefs
import app.baluard.mobile.platform.TetherSocket
import app.baluard.mobile.platform.tetherSocket
import kotlin.io.encoding.Base64

/** Per-message read budget; the ceremony TTL bounds the whole flow. */
private const val FRAME_TIMEOUT_MS = 10_000L
private const val CEREMONY_TTL_MS = 120_000L
/** The paired session echo loop idles between pings. */
private const val SESSION_IDLE_MS = 60_000L

fun b64(bytes: ByteArray): String = Base64.encode(bytes)

fun unb64(text: String): ByteArray = Base64.decode(text)

/** wss://relay/p/<rid base64url-nopad> from the QR's relay base. */
fun relayUrlFor(base: String, ridB64Standard: String): String {
    val clean = base.trim().trimEnd('/')
    val urlSafe =
        b64(unb64(ridB64Standard)).replace('+', '-').replace('/', '_').trimEnd('=')
    return "$clean/p/$urlSafe"
}

/** The committed pairing (the extension's identity + session ids). */
data class TetherPairRecord(
    val label: String,
    val extAlg: UByte,
    val extKey: ByteArray,
    val pairingIdB64: String,
    val sessionRidB64: String,
)

/** SAS data the confirmation UI renders. */
data class TetherSasPrompt(val digits: String, val fingerprint: String)

class TetherFailed(reason: String) : Exception(reason)

/**
 * Phone-side ceremony driver. The protocol runs inside
 * [MobileTether] (Rust); this only shuttles relay frames and renders
 * prompts. The phone speaks positionally: msg1, msg3, frame1,
 * approval, then answers the session handshake. [onSas] returns the
 * user's decision; false denies by silence (never ack), which expires
 * both sides at the TTL.
 */
class TetherPairingFlow(
    private val socket: TetherSocket = tetherSocket(),
    private val now: () -> Long = { Clock.currentTimeMillis() },
) {
    private val deadline: Long = now() + CEREMONY_TTL_MS
    private var sessionFfi: MobileTether? = null

    private fun ensureAlive() {
        if (now() >= deadline) throw TetherFailed("expired")
    }

    private suspend fun expectFrame(): ByteArray {
        ensureAlive()
        return socket.receive(FRAME_TIMEOUT_MS) ?: throw TetherFailed("timeout")
    }

    /**
     * Pairs against the scanned QR. Completes once the pin commits
     * and the first NK session handshake is answered; call
     * [serveSessions] afterwards to park on the echo loop.
     */
    suspend fun pair(
        qrBytes: ByteArray,
        onSas: suspend (TetherSasPrompt) -> Boolean,
    ): TetherPairRecord {
        val ffi = mobileTetherNew()
        sessionFfi = ffi
        val begin = ffi.begin(qrBytes, now().toULong())
        val relayBase = begin.relays.firstOrNull() ?: throw TetherFailed("no relay")
        socket.connect(relayUrlFor(relayBase, begin.ridB64))

        socket.send(begin.msg1)
        val sas = ffi.onMsg2(expectFrame(), now().toULong())
        socket.send(sas.msg3)
        socket.send(ffi.frame1(now().toULong()))

        val approved = onSas(TetherSasPrompt(sas.sas, sas.fingerprint))
        if (!approved) throw TetherFailed("denied")
        socket.send(ffi.confirm(now().toULong()))
        val pin = ffi.onAck(expectFrame(), now().toULong())
        ffi.poll(now().toULong())
        val record =
            TetherPairRecord(
                label = relayBase.removePrefix("wss://").removePrefix("ws://").substringBefore('/'),
                extAlg = pin.extAlg,
                extKey = pin.extKey,
                pairingIdB64 = pin.pairingIdB64,
                sessionRidB64 = pin.sessionRidB64,
            )

        // Session phase: answer the extension's NK initiator. The
        // extension pings right after msg2, so frames already queued
        // on the socket are picked up by serveSessions.
        socket.send(ffi.sessionAnswer(expectFrame()))
        return record
    }

    /**
     * Echo loop for the established session (the extension's Test
     * connection meets the phone here). Runs until the socket dies;
     * the caller owns cancellation via [close].
     */
    suspend fun serveSessions() {
        val ffi = sessionFfi ?: throw TetherFailed("phase")
        while (true) {
            val frame = socket.receive(SESSION_IDLE_MS) ?: continue
            val plaintext = ffi.sessionOpen(frame)
            socket.send(ffi.sessionSeal(echoPong(plaintext.decodeToString()).encodeToByteArray()))
        }
    }

    fun close() {
        runCatching { socket.close() }
    }
}

/** The extension pings {"t":"ping","ts":<n>}; echo the same ts back. */
fun echoPong(receivedJson: String): String {
    val ts = receivedJson.substringAfter("\"ts\":", "").takeWhile { it.isDigit() }
    return "{\"t\":\"pong\",\"ts\":${ts.ifEmpty { "0" }}}"
}

/**
 * Process-wide tether state: the active flow plus the committed
 * record. The session echo lives inside the flow's coroutine, so a
 * paired browser stays reachable while the app is foregrounded. The
 * per-pairing Noise static is the phone's private session identity
 * and lives only in the in-memory flow plus these private prefs.
 */
object TetherStore {
    private val prefs = TetherPrefs()
    private const val KEY = "pairedBrowser"

    private var flow: TetherPairingFlow? = null
    private var lastRecord: TetherPairRecord? = null

    val record: TetherPairRecord?
        get() = lastRecord ?: prefs.get(KEY)?.let(::parseRecord)

    val listening: Boolean
        get() = flow != null

    fun attach(flow: TetherPairingFlow, record: TetherPairRecord) {
        this.flow = flow
        this.lastRecord = record
        prefs.put(KEY, encodeRecord(record))
    }

    fun detach() {
        flow?.close()
        flow = null
    }

    fun remove() {
        detach()
        lastRecord = null
        prefs.remove(KEY)
    }

    private fun encodeRecord(r: TetherPairRecord): String =
        listOf(
            r.label,
            r.extAlg.toString(),
            b64(r.extKey),
            r.pairingIdB64,
            r.sessionRidB64,
        ).joinToString("|")

    private fun parseRecord(text: String): TetherPairRecord? =
        runCatching {
            val parts = text.split("|")
            TetherPairRecord(
                label = parts[0],
                extAlg = parts[1].toUByte(),
                extKey = unb64(parts[2]),
                pairingIdB64 = parts[3],
                sessionRidB64 = parts[4],
            )
        }.getOrNull()
}
