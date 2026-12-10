package app.baluard.mobile.platform

import android.content.Context
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.Executors
import kotlinx.coroutines.channels.Channel
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener

/** Frames buffered while the ceremony pump is busy. */
internal const val FRAME_CHANNEL_CAP = 16

actual fun tetherSocket(): TetherSocket = OkHttpTetherSocket()

/** One pooled client for every relay connection. */
private val relayHttpClient: OkHttpClient by lazy { OkHttpClient() }

/** OkHttp-backed binary relay pipe: frames land on a channel. */
private class OkHttpTetherSocket : TetherSocket {
    private val client = relayHttpClient
    private var ws: WebSocket? = null
    private var frames: Channel<ByteArray>? = null
    @Volatile
    private var closed = false

    override suspend fun connect(url: String) {
        val channel = Channel<ByteArray>(FRAME_CHANNEL_CAP)
        frames = channel
        val request = Request.Builder().url(url).build()
        ws = client.newWebSocket(
            request,
            object : WebSocketListener() {
                override fun onMessage(webSocket: WebSocket, bytes: okio.ByteString) {
                    // A full channel means the peer is flooding: kill
                    // the socket rather than buffer unbounded.
                    if (closed || channel.trySend(bytes.toByteArray()).isFailure) {
                        webSocket.close(1008, "relay frame flood")
                    }
                }

                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    if (!closed) channel.close()
                }

                override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                    if (!closed) channel.close()
                }
            },
        )
    }

    override suspend fun receive(timeoutMs: Long): ByteArray? {
        val channel = frames ?: throw TetherSocketClosed()
        return kotlinx.coroutines.withTimeoutOrNull(timeoutMs) {
            try {
                channel.receive()
            } catch (e: kotlinx.coroutines.channels.ClosedReceiveChannelException) {
                throw TetherSocketClosed()
            }
        }
    }

    override suspend fun send(bytes: ByteArray) {
        val socket = ws ?: throw TetherSocketClosed()
        if (!socket.send(okio.ByteString.of(*bytes))) {
            throw TetherSocketClosed()
        }
    }

    override fun close() {
        closed = true
        frames?.close()
        ws?.close(1000, "bye")
        ws = null
    }
}


actual class TetherPrefs actual constructor() {
    private val prefs: android.content.SharedPreferences =
        AppContextHolder.get()
            ?.getSharedPreferences("tether_pairing", Context.MODE_PRIVATE)
            ?: error("app context not initialised")

    actual fun get(key: String): String? = prefs.getString(key, null)

    actual fun put(key: String, value: String) {
        prefs.edit().putString(key, value).apply()
    }

    actual fun remove(key: String) {
        prefs.edit().remove(key).apply()
    }
}

/**
 * CameraX + zxing-core scanner. The analyzer decodes with
 * MultiFormatReader and returns Result.rawBytes, which for QR byte
 * mode is the exact payload the extension encoded (journeyapps'
 * activity-based wrapper only exposes a re-decoded string).
 */
@Composable
actual fun TetherQrScannerDialog(
    onResult: (ByteArray?) -> Unit,
    onDismiss: () -> Unit,
    strings: TetherScanStrings,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var granted by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, android.Manifest.permission.CAMERA) ==
                android.content.pm.PackageManager.PERMISSION_GRANTED,
        )
    }
    val permissionLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
            granted = it
        }
    LaunchedEffect(Unit) {
        if (!granted) permissionLauncher.launch(android.Manifest.permission.CAMERA)
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = {
            TextButton(onClick = onDismiss) { Text(strings.cancel) }
        },
        title = { Text(strings.title) },
        text = {
            if (!granted) {
                androidx.compose.foundation.layout.Column {
                    Text(strings.permissionNeeded)
                    TextButton(onClick = {
                        permissionLauncher.launch(android.Manifest.permission.CAMERA)
                    }) { Text(strings.retry) }
                }
            } else {
                val reader = remember { MultiFormatReader() }
                val executor = remember { Executors.newSingleThreadExecutor() }
                // One decode wins; the analyzer stops after it and the
                // camera unbinds on dispose (B4).
                val done = remember { java.util.concurrent.atomic.AtomicBoolean(false) }
                val cameraProvider = remember {
                    mutableStateOf<ProcessCameraProvider?>(null)
                }
                DisposableEffect(Unit) {
                    onDispose {
                        done.set(true)
                        cameraProvider.value?.unbindAll()
                        reader.reset()
                        executor.shutdown()
                    }
                }
                Box(Modifier.fillMaxWidth().padding(4.dp)) {
                    AndroidView(
                        modifier = Modifier.fillMaxWidth().padding(0.dp),
                        factory = { ctx ->
                            val previewView = PreviewView(ctx)
                            val providerFuture =
                                ProcessCameraProvider.getInstance(ctx)
                            providerFuture.addListener(
                                {
                                    if (done.get()) return@addListener
                                    val provider = providerFuture.get()
                                    cameraProvider.value = provider
                                    val preview =
                                        Preview.Builder().build().also {
                                            it.setSurfaceProvider(previewView.surfaceProvider)
                                        }
                                    val analysis =
                                        ImageAnalysis.Builder()
                                            .setBackpressureStrategy(
                                                ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST,
                                            )
                                            .build()
                                    analysis.setAnalyzer(
                                        executor,
                                        ImageAnalysis.Analyzer { image: ImageProxy ->
                                            val bytes =
                                                if (done.get()) null else decodeQrRaw(reader, image)
                                            image.close()
                                            if (bytes != null && done.compareAndSet(false, true)) {
                                                previewView.post { onResult(bytes) }
                                            }
                                        },
                                    )
                                    provider.unbindAll()
                                    provider.bindToLifecycle(
                                        lifecycleOwner,
                                        CameraSelector.DEFAULT_BACK_CAMERA,
                                        preview,
                                        analysis,
                                    )
                                },
                                ContextCompat.getMainExecutor(ctx),
                            )
                            previewView
                        },
                    )
                }
            }
        },
    )
}

/** Raw QR payload bytes, or null when this frame holds no code. */
private fun decodeQrRaw(reader: MultiFormatReader, image: ImageProxy): ByteArray? {
    val plane = image.planes[0]
    val buffer = plane.buffer
    val data = ByteArray(buffer.remaining())
    buffer.get(data)
    val width = image.width
    val height = image.height
    // Camera rows are padded; zxing wants the unpadded row stride.
    val stride = plane.rowStride
    val source =
        if (stride == width) {
            PlanarYUVLuminanceSource(data, width, height, 0, 0, width, height, false)
        } else {
            val trimmed = ByteArray(height * width)
            for (row in 0 until height) {
                System.arraycopy(data, row * stride, trimmed, row * width, width)
            }
            PlanarYUVLuminanceSource(trimmed, width, height, 0, 0, width, height, false)
        }
    return try {
        reader.setHints(
            mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE)),
        )
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        qrPayloadBytes(reader.decodeWithState(bitmap))
    } catch (e: Exception) {
        null
    } finally {
        reader.reset()
    }
}

/**
 * The QR payload from a decode result. Result.rawBytes is the raw
 * data-codeword stream (mode nibble, length, ECC pads), not the
 * payload; the encoded bytes live in the BYTE_SEGMENTS metadata.
 */
internal fun qrPayloadBytes(result: com.google.zxing.Result): ByteArray? {
    @Suppress("UNCHECKED_CAST")
    val segments =
        result.resultMetadata?.get(com.google.zxing.ResultMetadataType.BYTE_SEGMENTS)
            as? List<ByteArray> ?: return null
    val total = segments.sumOf { it.size }
    if (total == 0) return null
    val out = ByteArray(total)
    var offset = 0
    for (segment in segments) {
        segment.copyInto(out, offset)
        offset += segment.size
    }
    return out
}
