package app.baluard.mobile.platform

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.trySendBlocking
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import platform.Foundation.NSData
import platform.Foundation.NSURL
import platform.Foundation.NSURLSession
import platform.Foundation.NSURLSessionConfiguration
import platform.Foundation.NSURLSessionWebSocketCloseCodeGoingAway
import platform.Foundation.NSURLSessionWebSocketMessage
import platform.Foundation.NSURLSessionWebSocketTask
import platform.Foundation.NSError
import platform.Foundation.create
import platform.posix.memcpy

/**
 * iOS actuals for the tether phone-side surface. The socket rides
 * NSURLSession's WebSocket task so no extra dependency enters the
 * KMP graph. The scanner keeps camera capture out of scope for now:
 * the phone in the pairing ceremony is the Android app, and the
 * dialog degrades to an explanation until an iOS capture path lands.
 */
@OptIn(ExperimentalForeignApi::class)
actual fun tetherSocket(): TetherSocket = IosTetherSocket()

private class IosTetherSocket : TetherSocket {
    private val session = NSURLSession.sessionWithConfiguration(
        NSURLSessionConfiguration.defaultSessionConfiguration(),
        delegate = null,
        delegateQueue = null,
    )
    private var task: NSURLSessionWebSocketTask? = null
    private val frames = Channel<ByteArray>(Channel.UNLIMITED)
    private var closed = false

    override suspend fun connect(url: String) {
        val wsUrl = NSURL.URLWithString(url) ?: throw TetherSocketClosed()
        val newTask = session.webSocketTaskWithURL(wsUrl)
        task = newTask
        pump(newTask)
        newTask.resume()
    }

    private fun pump(t: NSURLSessionWebSocketTask) {
        t.receiveMessageWithCompletionHandler { message, error ->
            if (closed) return@receiveMessageWithCompletionHandler
            when {
                error != null -> frames.close()
                message != null -> {
                    val bytes = message.data
                    if (bytes != null && bytes.length > 0UL) {
                        frames.trySendBlocking(bytes.toByteArray()).getOrNull()
                    }
                    pump(t)
                }
                else -> frames.close()
            }
        }
    }

    override suspend fun receive(timeoutMs: Long): ByteArray? {
        if (closed) throw TetherSocketClosed()
        val bytes = withTimeoutOrNull(timeoutMs) { frames.receive() }
        return bytes ?: run { if (frames.isClosedForReceive) throw TetherSocketClosed() else null }
    }

    override suspend fun send(bytes: ByteArray) {
        val t = task ?: throw TetherSocketClosed()
        val message = NSURLSessionWebSocketMessage(bytes.toNSData())
        suspendCancellableCoroutine { cont ->
            t.sendMessage(message) { error: NSError? ->
                if (error != null) cont.resumeWithException(TetherSocketClosed())
                else cont.resume(Unit)
            }
        }
    }

    override fun close() {
        if (closed) return
        closed = true
        frames.close()
        task?.cancelWithCloseCode(NSURLSessionWebSocketCloseCodeGoingAway, null)
        task = null
    }
}

actual class TetherPrefs actual constructor() {
    private val d = sharedUserDefaults()

    actual fun get(key: String): String? = d.stringForKey(key)

    actual fun put(key: String, value: String) {
        d.setObject(value, forKey = key)
    }

    actual fun remove(key: String) {
        d.removeObjectForKey(key)
    }
}

@Composable
actual fun TetherQrScannerDialog(
    onResult: (ByteArray?) -> Unit,
    onDismiss: () -> Unit,
    strings: TetherScanStrings,
) {
    AlertDialog(
        onDismissRequest = {
            onResult(null)
            onDismiss()
        },
        title = { Text(strings.title) },
        text = {
            Column {
                Text(strings.permissionNeeded, style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(8.dp))
            }
        },
        confirmButton = {
            TextButton(onClick = {
                onResult(null)
                onDismiss()
            }) { Text(strings.cancel) }
        },
    )
}

// Relay frames land on session threads, so the channel is the
// thread-safe hop into the caller's coroutine context.
@OptIn(ExperimentalForeignApi::class)
private fun NSData.toByteArray(): ByteArray = ByteArray(length.toInt()).also { out ->
    if (length > 0UL) {
        out.usePinned { pinned ->
            memcpy(pinned.addressOf(0), bytes, length)
        }
    }
}

@OptIn(ExperimentalForeignApi::class)
private fun ByteArray.toNSData(): NSData {
    if (isEmpty()) return NSData()
    return usePinned { pinned ->
        NSData.create(bytes = pinned.addressOf(0), length = size.toULong())
    }
}
