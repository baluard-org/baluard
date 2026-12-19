package app.baluard.mobile.tether

import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import app.baluard.mobile.MobileConsentPrompt
import app.baluard.mobile.MobileTether
import app.baluard.mobile.MobileVault
import app.baluard.mobile.mobileTetherNew
import app.baluard.mobile.mobileTetherResume
import app.baluard.mobile.platform.Clock
import app.baluard.mobile.platform.TetherSocket
import app.baluard.mobile.platform.platformLogE
import app.baluard.mobile.platform.TetherSocketClosed
import app.baluard.mobile.platform.tetherSocket
import kotlin.io.encoding.Base64
import kotlin.random.Random
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/** Per-message read budget; the ceremony TTL bounds the whole flow. */
private const val FRAME_TIMEOUT_MS = 10_000L
private const val CEREMONY_TTL_MS = 120_000L
/** How long the phone parks in the session room waiting for a ping. */
private const val SESSION_IDLE_MS = 30_000L

/** Slightly past the phone's 10 s frame-1 deadline (ADR item 3). */
private const val AUTH_FRAME_IDLE_MS = 12_000L

fun b64(bytes: ByteArray): String = Base64.encode(bytes)

fun unb64(text: String): ByteArray = Base64.decode(text)

/** wss://relay/p/<rid base64url-nopad> from the QR's relay base. */
fun relayUrlFor(base: String, ridB64Standard: String): String {
    val clean = base.trim().trimEnd('/')
    val urlSafe =
        b64(unb64(ridB64Standard)).replace('+', '-').replace('/', '_').trimEnd('=')
    return "$clean/p/$urlSafe"
}

/**
 * The committed pairing: the extension's identity, the session ids,
 * and the phone's per-pairing Noise static (the phone's private
 * session identity - persisted only in app-internal prefs).
 */
data class TetherPairRecord(
    val label: String,
    val relayBase: String,
    val extAlg: UByte,
    val extKey: ByteArray,
    val pairingIdB64: String,
    val sessionRidB64: String,
    val sessionStaticB64: String,
) {
    // The per-pairing static is the phone's private session identity;
    // never let a stray log line print it.
    override fun toString(): String =
        "TetherPairRecord(label=$label, pairingIdB64=$pairingIdB64)"
}

/** SAS data the confirmation UI renders. */
data class TetherSasPrompt(val digits: String, val fingerprint: String)

class TetherFailed(reason: String) : Exception(reason)

/**
 * Phone-side ceremony driver. The protocol runs inside
 * [MobileTether] (Rust); this only shuttles relay frames and renders
 * prompts. The ceremony speaks positionally on the rid room: msg1,
 * msg3, frame1, approval, ack. After the pin commits the ceremony
 * socket is done - sessions live on the session-rid room, answered
 * by [serveSessions]. [onSas] returns the user's decision; false
 * denies by silence (never ack), which expires both sides at the TTL.
 */
class TetherPairingFlow(
    private val socket: TetherSocket = tetherSocket(),
    private val now: () -> Long = { Clock.currentTimeMillis() },
    /**
     * An already-paired object rebuilt from prefs (process-restart
     * path): the ceremony is skipped, [serveSessions] works at once.
     */
    private val prePaired: Pair<MobileTether, TetherPairRecord>? = null,
) {
    private val deadline: Long = now() + CEREMONY_TTL_MS
    private var ffi: MobileTether? = prePaired?.first
    private var record: TetherPairRecord? = prePaired?.second
    @kotlin.concurrent.Volatile
    private var closed = false

    private fun ensureAlive() {
        if (now() >= deadline) throw TetherFailed("expired")
    }

    private suspend fun expectFrame(): ByteArray {
        ensureAlive()
        return socket.receive(FRAME_TIMEOUT_MS) ?: throw TetherFailed("timeout")
    }

    /**
     * Pairs against the scanned QR. Completes once the pin commits;
     * the ceremony socket closes and [serveSessions] takes over on
     * the session-rid room.
     */
    suspend fun pair(
        qrBytes: ByteArray,
        onSas: suspend (TetherSasPrompt) -> Boolean,
    ): TetherPairRecord {
        val ffi = mobileTetherNew()
        this.ffi = ffi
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
                relayBase = relayBase,
                extAlg = pin.extAlg,
                extKey = pin.extKey,
                pairingIdB64 = pin.pairingIdB64,
                sessionRidB64 = pin.sessionRidB64,
                // The static rides the object accessor, not the pin
                // record, so a generated toString can never print it.
                sessionStaticB64 = ffi.sessionStaticB64(),
            )
        this.record = record
        runCatching { socket.close() }
        return record
    }

    /**
     * Parks on the session-rid room and answers the extension's NK
     * handshakes, echoing sealed pings, until [close]. The relay
     * drops frames for a room without both peers and idles single
     * rooms out after ~2 min, so each dead or expired room is
     * redialled in a loop - the phone is reachable whenever this
     * coroutine runs.
     */
    /**
     * [onFaults] reports the consecutive-fault count so the UI can
     * flag the browser as unreachable; 0 means serving recovered.
     */
    data class ConsentDecision(
        val approved: Boolean,
        val grantSite: Boolean = false,
        val uvVerified: Boolean = false,
    )

    suspend fun serveSessions(
        onFaults: (Int) -> Unit = {},
        onCountersChanged: () -> Unit = {},
        onConsentPrompt: suspend (MobileConsentPrompt) -> ConsentDecision = { ConsentDecision(false) },
    ) {
        val ffi = ffi ?: throw TetherFailed("phase")
        val record = record ?: throw TetherFailed("phase")
        // Exponential backoff so a refusing relay or an offline
        // network cannot hot-loop on a process-lifetime scope.
        var backoffMs = 1_000L
        var faults = 0
        while (!closed) {
            val sock = tetherSocket()
            val connectedAt = now()
            try {
                sock.connect(relayUrlFor(record.relayBase, record.sessionRidB64))
                while (true) {
                    // A room that survives an idle wait proves the
                    // relay is healthy: a later failure is not a
                    // connect storm, so restart the climb from the
                    // floor instead of parking the phone at the cap.
                    if (now() - connectedAt > SESSION_IDLE_MS) backoffMs = 1_000L
                    val msg1 = sock.receive(SESSION_IDLE_MS) ?: continue
                    sock.send(ffi.sessionAnswer(msg1, now().toULong()))
                    // The extension's signed device-auth frame must
                    // arrive before any application frame (ADR 0114
                    // item 3); a junk or missing frame faults the room
                    // and the next dial arms a fresh responder.
                    // The phone's own frame-1 deadline is 10 s; a
                    // peer that stalls past ~12 s would poison the
                    // session anyway, so do not hold the room for the
                    // full idle window.
                    val authFrame = sock.receive(AUTH_FRAME_IDLE_MS) ?: break
                    ffi.sessionFrame1(authFrame, now().toULong())
                    if (faults > 0) {
                        faults = 0
                        onFaults(0)
                    }
                    backoffMs = 1_000L
                    while (true) {
                        val frame = sock.receive(SESSION_IDLE_MS) ?: break
                        val inbound = ffi.sessionInbound(frame, now().toULong())
                        sock.send(inbound.sealed)
                        val prompt = inbound.prompt
                        if (inbound.needConsent && prompt != null) {
                            val decision = onConsentPrompt(prompt)
                            val resolved = ffi.consentResolve(
                                prompt.reqId,
                                decision.approved,
                                decision.grantSite,
                                decision.uvVerified,
                                now().toULong(),
                            )
                            sock.send(resolved)
                        }
                        onCountersChanged()
                    }
                    break
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: TetherSocketClosed) {
                faults += 1
                onFaults(faults)
                platformLogE(LOG_TAG, "session room closed (fault $faults)")
            } catch (e: TetherFailed) {
                // Junk handshake frame: the next dial arms a fresh responder.
                faults += 1
                onFaults(faults)
                platformLogE(LOG_TAG, "bad handshake frame (fault $faults): ${e.message}")
            } catch (e: Exception) {
                // Uniffi faults surface as generated exceptions the
                // common source set cannot name; any of them means
                // this handshake failed - the next dial arms a fresh
                // responder.
                faults += 1
                onFaults(faults)
                platformLogE(LOG_TAG, "serve fault $faults: ${e.message ?: "unknown"}")
            } finally {
                runCatching { ffi.clearSiteGrants() }
                runCatching { sock.close() }
            }
            if (closed) break
            delay(backoffMs + Random.nextLong(1_000))
            backoffMs = (backoffMs * 2).coerceAtMost(60_000L)
        }
    }

    fun setActiveVault(vault: MobileVault?) {
        ffi?.setActiveVault(vault)
    }

    fun exportCounters(): ByteArray? = ffi?.exportCounters()

    fun close() {
        closed = true
        runCatching { socket.close() }
    }
}

private const val LOG_TAG = "tether"

/** The extension pings {"t":"ping","ts":<n>}; echo the same ts back. */
fun echoPong(receivedJson: String): String {
    val ts = receivedJson.substringAfter("\"ts\":", "").takeWhile { it.isDigit() }
    return "{\"t\":\"pong\",\"ts\":${ts.ifEmpty { "0" }}}"
}

/**
 * Process-wide tether state: the serving flow plus the committed
 * record. Once attached, the store owns the serve loop on its own
 * scope, so pairing survives leaving the settings screen; the phone
 * answers Test-connection pings whenever the app process is alive.
 * [resumeIfNeeded] rebuilds the serving object from prefs after a
 * process restart.
 */
object TetherStore {
    private val prefs = app.baluard.mobile.platform.TetherPrefs()
    private const val KEY = "pairedBrowser"
    private const val COUNTERS_KEY_PREFIX = "tether.counters."

    private fun countersKey(pairingIdB64: String): String = "$COUNTERS_KEY_PREFIX$pairingIdB64"

    /** Serve faults in a row before the UI flags the browser unreachable. */
    private const val UNREACHABLE_FAULTS = 3

    /**
     * Compose-observed: true after [UNREACHABLE_FAULTS] consecutive
     * serve faults, false again on a served handshake. The settings
     * card reads it to tell the user the browser cannot be reached.
     */
    var unreachable by androidx.compose.runtime.mutableStateOf(false)
        private set

    @kotlin.concurrent.Volatile
    private var flow: TetherPairingFlow? = null
    @kotlin.concurrent.Volatile
    private var serveJob: kotlinx.coroutines.Job? = null
    private var lastRecord: TetherPairRecord? = null
    private val scope = kotlinx.coroutines.CoroutineScope(
        kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default,
    )

    val record: TetherPairRecord?
        get() = lastRecord ?: prefs.get(KEY)?.let(::parseRecord)

    val listening: Boolean
        get() = flow != null

    data class PendingConsent(
        val prompt: MobileConsentPrompt,
        val browserLabel: String,
        val deferred: CompletableDeferred<TetherPairingFlow.ConsentDecision>,
    )

    var pendingConsent by androidx.compose.runtime.mutableStateOf<PendingConsent?>(null)
        private set

    @kotlin.concurrent.Volatile
    private var activeVault: MobileVault? = null

    fun setActiveVault(vault: MobileVault?) {
        activeVault = vault
        flow?.setActiveVault(vault)
    }

    fun answerConsent(
        reqId: ByteArray,
        approved: Boolean,
        grantSite: Boolean = false,
        uvVerified: Boolean = false,
    ) {
        val current = pendingConsent ?: return
        if (!current.prompt.reqId.contentEquals(reqId)) return
        current.deferred.complete(
            TetherPairingFlow.ConsentDecision(approved, grantSite, uvVerified),
        )
    }

    private suspend fun requestConsent(
        prompt: MobileConsentPrompt,
        browserLabel: String,
    ): TetherPairingFlow.ConsentDecision {
        val deferred = CompletableDeferred<TetherPairingFlow.ConsentDecision>()
        pendingConsent = PendingConsent(prompt, browserLabel, deferred)
        return try {
            withTimeoutOrNull(60_000L) { deferred.await() }
                ?: TetherPairingFlow.ConsentDecision(false)
        } finally {
            if (pendingConsent?.deferred === deferred) {
                pendingConsent = null
            }
        }
    }

    /**
     * Hands the flow to the store; its serve loop outlives the
     * screen (a leave-and-return must not strand the extension).
     */
    fun attach(flow: TetherPairingFlow, record: TetherPairRecord) {
        detach()
        this.flow = flow
        this.lastRecord = record
        flow.setActiveVault(activeVault)
        prefs.put(KEY, encodeRecord(record))
        unreachable = false
        serveJob = scope.launch {
            try {
                flow.serveSessions(
                    onFaults = { faults -> unreachable = faults >= UNREACHABLE_FAULTS },
                    onCountersChanged = { persistCounters() },
                    onConsentPrompt = { prompt -> requestConsent(prompt, record.label) },
                )
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Throwable) {
                // A dead loop must not pin [flow]: clearing it lets
                // the next ON_START resume re-arm serving. Throwable,
                // not Exception: an Error escaping into an uncaught
                // handler would kill the whole app process.
            } finally {
                if (this@TetherStore.flow === flow) {
                    this@TetherStore.flow = null
                    serveJob = null
                }
            }
        }
    }

    /**
     * Rebuilds serving from the persisted record (process restart).
     * No-op when already serving or unpaired.
     */
    fun resumeIfNeeded() {
        if (flow != null) return
        val rec = record ?: return
        val ffi = runCatching {
            mobileTetherResume(
                rec.sessionStaticB64,
                rec.pairingIdB64,
                rec.sessionRidB64,
                rec.extAlg,
                rec.extKey,
            )
        }.getOrNull() ?: return
        val savedCounters = prefs.get(countersKey(rec.pairingIdB64))
        if (savedCounters != null) {
            val bytes = runCatching { unb64(savedCounters) }.getOrNull()
            if (bytes == null || runCatching { ffi.importCounters(bytes) }.isFailure) {
                platformLogE(LOG_TAG, "failed to import persisted tether counters; refusing to resume")
                return
            }
        }
        attach(TetherPairingFlow(prePaired = ffi to rec), rec)
    }

    fun persistCounters() {
        val rec = record ?: return
        val bytes = runCatching { flow?.exportCounters() }.getOrNull() ?: return
        prefs.put(countersKey(rec.pairingIdB64), b64(bytes))
    }

    fun detach() {
        pendingConsent?.deferred?.complete(TetherPairingFlow.ConsentDecision(false))
        pendingConsent = null
        flow?.close()
        serveJob?.cancel()
        serveJob = null
        flow = null
    }

    fun remove() {
        val pairingId = record?.pairingIdB64
        detach()
        lastRecord = null
        prefs.remove(KEY)
        if (pairingId != null) {
            prefs.remove(countersKey(pairingId))
        }
    }

    private fun encodeRecord(r: TetherPairRecord): String =
        listOf(
            r.label,
            r.relayBase,
            r.extAlg.toString(),
            b64(r.extKey),
            r.pairingIdB64,
            r.sessionRidB64,
            r.sessionStaticB64,
        ).joinToString("|")

    private fun parseRecord(text: String): TetherPairRecord? =
        runCatching {
            val parts = text.split("|")
            if (parts.size != 7) return null
            TetherPairRecord(
                label = parts[0],
                relayBase = parts[1],
                extAlg = parts[2].toUByte(),
                extKey = unb64(parts[3]),
                pairingIdB64 = parts[4],
                sessionRidB64 = parts[5],
                sessionStaticB64 = parts[6],
            )
        }.getOrNull()
}
