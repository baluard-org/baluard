package app.baluard.mobile.platform

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import kotlinx.cinterop.COpaquePointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import platform.Foundation.NSData
import platform.Foundation.NSURL
import platform.Foundation.dataWithContentsOfURL
import platform.UIKit.UIDocumentPickerDelegateProtocol
import platform.UIKit.UIDocumentPickerViewController
import platform.UniformTypeIdentifiers.UTType
import platform.UniformTypeIdentifiers.UTTypeData
import platform.UniformTypeIdentifiers.UTTypeImage
import platform.UniformTypeIdentifiers.UTTypeItem
import platform.darwin.NSObject
import platform.posix.memcpy

/**
 * iOS `actual` for [rememberImportFilePicker] using `UIDocumentPickerViewController`.
 */
@OptIn(ExperimentalForeignApi::class)
@Composable
actual fun rememberImportFilePicker(): ImportFilePicker = remember {
    var activeDelegate: NSObject? = null
    ImportFilePicker { mimeTypes, maxBytes, onResult ->
        val vc = topViewController()
        if (vc == null) {
            onResult(null)
            return@ImportFilePicker
        }
        val types = resolveUtTypes(mimeTypes)
        val picker = UIDocumentPickerViewController(forOpeningContentTypes = types, asCopy = true)
        val delegate = object : NSObject(), UIDocumentPickerDelegateProtocol {
            override fun documentPicker(
                controller: UIDocumentPickerViewController,
                didPickDocumentsAtURLs: List<*>,
            ) {
                activeDelegate = null
                val url = didPickDocumentsAtURLs.firstOrNull() as? NSURL
                if (url == null) {
                    onResult(null)
                    return
                }
                val picked = readPickedFile(url, maxBytes)
                onResult(picked)
            }

            override fun documentPickerWasCancelled(controller: UIDocumentPickerViewController) {
                activeDelegate = null
                onResult(null)
            }
        }
        activeDelegate = delegate
        picker.delegate = delegate
        picker.allowsMultipleSelection = false
        vc.presentViewController(picker, animated = true, completion = null)
    }
}

private fun resolveUtTypes(mimeTypes: List<String>): List<UTType> {
    if (mimeTypes.isEmpty()) return listOf(UTTypeItem)
    val mapped = mimeTypes.mapNotNull { mime ->
        when {
            mime == "*/*" -> UTTypeItem
            mime == "image/*" -> UTTypeImage
            else -> UTType.typeWithMIMEType(mime)
        }
    }
    return mapped.ifEmpty { listOf(UTTypeData) }
}

@OptIn(ExperimentalForeignApi::class)
private fun readPickedFile(url: NSURL, maxBytes: Long): PickedFile? {
    val accessed = url.startAccessingSecurityScopedResource()
    try {
        val data = NSData.dataWithContentsOfURL(url) ?: return null
        val len = data.length.toLong()
        if (len > maxBytes) return null
        val bytes = nsDataToBytes(data)
        val name = url.lastPathComponent ?: "import"
        return PickedFile(name, bytes)
    } finally {
        if (accessed) url.stopAccessingSecurityScopedResource()
    }
}

@OptIn(ExperimentalForeignApi::class)
private fun nsDataToBytes(data: NSData): ByteArray {
    val len = data.length.toInt()
    if (len == 0) return ByteArray(0)
    val out = ByteArray(len)
    val src: COpaquePointer = data.bytes ?: return ByteArray(0)
    out.usePinned { pinned ->
        memcpy(pinned.addressOf(0), src, data.length)
    }
    return out
}
