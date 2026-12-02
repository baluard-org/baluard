package app.baluard.mobile.platform

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import platform.Foundation.NSData
import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSURL
import platform.Foundation.create
import platform.Foundation.writeToURL
import platform.UIKit.UIDocumentPickerDelegateProtocol
import platform.UIKit.UIDocumentPickerViewController
import platform.darwin.NSObject

/**
 * iOS `actual` for [rememberRecoverySheetSaver] using `UIDocumentPickerViewController`
 * in export mode (`forExportingURLs`).
 */
@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
@Composable
actual fun rememberRecoverySheetSaver(): RecoverySheetSaver = remember {
    var activeDelegate: NSObject? = null
    RecoverySheetSaver { bytes, _, suggestedName, onResult ->
        val vc = topViewController()
        if (vc == null) {
            onResult(false)
            return@RecoverySheetSaver
        }
        val safeName = suggestedName.substringAfterLast('/').ifEmpty { "baluard-export" }
        val tmpPath = "${NSTemporaryDirectory().trimEnd('/')}/$safeName"
        val tmpUrl = NSURL.fileURLWithPath(tmpPath)
        val data = if (bytes.isEmpty()) {
            NSData()
        } else {
            bytes.usePinned { pinned ->
                NSData.create(bytes = pinned.addressOf(0), length = bytes.size.toULong())
            }
        }
        if (!data.writeToURL(tmpUrl, atomically = true)) {
            onResult(false)
            return@RecoverySheetSaver
        }

        val picker = UIDocumentPickerViewController(forExportingURLs = listOf(tmpUrl), asCopy = true)
        val delegate = object : NSObject(), UIDocumentPickerDelegateProtocol {
            override fun documentPicker(
                controller: UIDocumentPickerViewController,
                didPickDocumentsAtURLs: List<*>,
            ) {
                activeDelegate = null
                NSFileManager.defaultManager.removeItemAtPath(tmpPath, error = null)
                onResult(didPickDocumentsAtURLs.isNotEmpty())
            }

            override fun documentPickerWasCancelled(controller: UIDocumentPickerViewController) {
                activeDelegate = null
                NSFileManager.defaultManager.removeItemAtPath(tmpPath, error = null)
                onResult(false)
            }
        }
        activeDelegate = delegate
        picker.delegate = delegate
        vc.presentViewController(picker, animated = true, completion = null)
    }
}
