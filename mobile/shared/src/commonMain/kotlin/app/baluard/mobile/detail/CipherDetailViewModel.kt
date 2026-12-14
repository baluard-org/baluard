package app.baluard.mobile.detail

import androidx.compose.runtime.getValue
import app.baluard.mobile.platform.SiteIcon
import app.baluard.mobile.platform.platformLogE
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import app.baluard.mobile.MobileVault
import app.baluard.mobile.MobileVaultInterface
import app.baluard.mobile.data.VaultRepository
import app.baluard.mobile.i18n.t

/**
 * Loads one decrypted cipher into a render-ready [DetailState]. Parses the
 * daemon-wire JSON ({name, favorite, notes, kind: {type, data}}) once and
 * maps `data` through [fieldsFor]; unknown types degrade to name + notes
 * (never a crash on a future type).
 */
class CipherDetailViewModel(private val repo: VaultRepository) {

    var state: DetailState? by mutableStateOf(null)
        private set
    var error: String? by mutableStateOf(null)
        private set
    private var loadedId: String? = null

    suspend fun load(vault: MobileVault, id: String) {
        error = null
        // Never show the previous entry while this one loads — but an
        // in-place revision bump (favorite, attachment) keeps the screen.
        if (state != null && loadedId != id) state = null
        loadedId = id
        try {
            val raw = repo.getCipher(vault, id, decrypt = true)
            val obj = Json.parseToJsonElement(raw) as JsonObject
            val kind = obj["kind"] as? JsonObject
            val tag = (kind?.get("type") as? JsonPrimitive)?.content ?: "login"
            val data = kind?.get("data") as? JsonObject

            val rows = fieldsFor(tag).mapNotNull { spec ->
                val v = data.str(spec.wireKey)
                if (v.isNullOrBlank()) null else FieldRow(spec, v)
            }

            state = DetailState(
                id = id,
                name = (obj["name"] as? JsonPrimitive)?.content ?: "",
                favorite = (obj["favorite"] as? JsonPrimitive)?.content == "true",
                typeTag = tag,
                fields = rows,
                uris = parseUris(data),
                notes = obj.str("notes")?.takeIf { it.isNotBlank() },
                hasTotp = !data.str("totp_uri").isNullOrBlank(),
                customFields = parseCustomFields(obj), // wire root, not kind.data
                passkeys = parsePasskeys(data),
                attachments = parseAttachments(data),
                // password_history sits on the wire root, not inside kind.data
                passwordHistory = parsePasswordHistory(obj),
                // G18: re-prompt flag also lives on the wire root.
                reprompt = (obj["reprompt"] as? JsonPrimitive)?.content == "true",
                archived = (obj["archived"] as? JsonPrimitive)?.content == "true",
                faviconBytes = SiteIcon.fromCipherJson(raw),
            )
        } catch (e: kotlin.coroutines.cancellation.CancellationException) {
            throw e
        } catch (e: Exception) {
            platformLogE("CipherDetail", "load failed for $id", e)
            error = e.message
        }
    }

    /** Consume the error after the screen surfaces it (toasts are one-shot). */
    fun ackError() {
        error = null
    }

    /** Wipe decrypted entry state (lock / vault switch). */
    fun clear() {
        state = null
        error = null
    }

    var convertMessage: String? by mutableStateOf(null)
        private set

    /**
     * ADR 0125 type conversion. [target] is the camelCase wire token; the
     * reply is a labels-only move report whose `moves` count feeds the
     * success toast. Reloads the entry and acks the message after display.
     * Takes the FFI interface (not the concrete vault) so stubs can test it.
     */
    suspend fun convert(vault: MobileVaultInterface, id: String, target: String) {
        try {
            val report = vault.convertCipher(
                "{\"id\":\"$id\",\"target\":\"$target\"}",
            )
            val moves = (Json.parseToJsonElement(report) as? JsonObject)
                ?.get("moves") as? kotlinx.serialization.json.JsonArray
            convertMessage = t("convert.success", moves?.size ?: 0)
        } catch (e: kotlin.coroutines.cancellation.CancellationException) {
            throw e
        } catch (e: Exception) {
            error = e.message
        }
    }

    /** Consume the conversion toast after the screen surfaces it. */
    fun ackConvertMessage() {
        convertMessage = null
    }

    /** Overflow-menu mutations, mirroring EditCipherViewModel.delete. */
    suspend fun archive(vault: MobileVault, id: String): Result<Unit> = try {
        repo.archiveCipher(vault, id)
        Result.success(Unit)
    } catch (e: kotlin.coroutines.cancellation.CancellationException) {
        throw e
    } catch (e: Exception) {
        platformLogE("CipherDetail", "archive failed for $id", e)
        Result.failure(e)
    }

    suspend fun unarchive(vault: MobileVault, id: String): Result<Unit> = try {
        repo.unarchiveCipher(vault, id)
        Result.success(Unit)
    } catch (e: kotlin.coroutines.cancellation.CancellationException) {
        throw e
    } catch (e: Exception) {
        platformLogE("CipherDetail", "unarchive failed for $id", e)
        Result.failure(e)
    }

    suspend fun delete(vault: MobileVault, id: String): Result<Unit> = try {
        repo.deleteCipher(vault, id)
        Result.success(Unit)
    } catch (e: kotlin.coroutines.cancellation.CancellationException) {
        throw e
    } catch (e: Exception) {
        platformLogE("CipherDetail", "delete failed for $id", e)
        Result.failure(e)
    }

    /** Login URIs live under uris: [{uri, matchStrategy}]. */
    private fun parseUris(data: JsonObject?): List<String> =
        (data?.get("uris") as? kotlinx.serialization.json.JsonArray)
            ?.mapNotNull { (it as? JsonObject)?.get("uri") as? JsonPrimitive }
            ?.map { it.content }
            ?.filter { it.isNotBlank() }
            .orEmpty()

    /**
     * Custom fields under custom_fields: [{name, value, field_type}].
     * field_type wire values: unit variants are plain strings
     * ("Text"/"Hidden"/"Boolean"); Linked serializes as an object
     * {"Linked":"..."} and renders as plain text (desktop parity).
     */
    private fun parseCustomFields(data: JsonObject?): List<CustomFieldRow> =
        (data?.get("custom_fields") as? kotlinx.serialization.json.JsonArray)
            ?.mapNotNull { el ->
                val o = el as? JsonObject ?: return@mapNotNull null
                val name = o.str("name") ?: return@mapNotNull null
                val value = o.str("value") ?: ""
                val ft = (o["field_type"] as? JsonPrimitive)?.content
                CustomFieldRow(
                    name = name,
                    value = value,
                    hidden = ft == "Hidden",
                    boolean = ft == "Boolean",
                )
            }
            .orEmpty()

    /** Passkeys under fido2_credentials (embedded in Login, desktop parity). */
    private fun parsePasskeys(data: JsonObject?): List<PasskeyRow> =
        (data?.get("fido2_credentials") as? kotlinx.serialization.json.JsonArray)
            ?.mapNotNull { el ->
                val o = el as? JsonObject ?: return@mapNotNull null
                val rpId = (o["rp_id"] as? JsonPrimitive)?.content ?: return@mapNotNull null
                PasskeyRow(
                    name = (o["name"] as? JsonPrimitive)?.content
                        ?: (o["rp_name"] as? JsonPrimitive)?.content
                        ?: rpId,
                    rpId = rpId,
                    user = (o["user_display_name"] as? JsonPrimitive)?.content
                        ?: (o["user_name"] as? JsonPrimitive)?.content
                        ?: "",
                    created = (o["creation_date"] as? JsonPrimitive)?.content
                        ?.toLongOrNull()?.let(::formatEpochDate),
                    missingKey = (o["private_key_missing"] as? JsonPrimitive)?.content == "true",
                )
            }
            .orEmpty()

    /** Password history under password_history: [{password, last_used_date}].
     * Desktop parity: past values, masked until revealed. */
    private fun parsePasswordHistory(data: JsonObject?): List<PasswordHistoryRow> =
        (data?.get("password_history") as? kotlinx.serialization.json.JsonArray)
            ?.mapNotNull { el ->
                val o = el as? JsonObject ?: return@mapNotNull null
                val pw = o.str("password") ?: return@mapNotNull null
                PasswordHistoryRow(
                    password = pw,
                    usedOn = (o["last_used_date"] as? JsonPrimitive)?.content?.toLongOrNull()?.let(::formatEpochDate),
                )
            }
            .orEmpty()

    /** Attachment metadata under attachments: [{id, filename, size, ...}]. */
    private fun parseAttachments(data: JsonObject?): List<AttachmentRow> =
        (data?.get("attachments") as? kotlinx.serialization.json.JsonArray)
            ?.mapNotNull { el ->
                val o = el as? JsonObject ?: return@mapNotNull null
                val filename = (o["filename"] as? JsonPrimitive)?.content
                    ?: return@mapNotNull null
                AttachmentRow(
                    id = (o["id"] as? JsonPrimitive)?.content.orEmpty(),
                    filename = filename,
                    sizeLabel = formatBytes((o["size"] as? JsonPrimitive)?.content?.toLongOrNull() ?: 0L),
                )
            }
            .orEmpty()

    suspend fun downloadAttachment(
        vault: MobileVault,
        cipherId: String,
        attachmentId: String,
    ): Result<app.baluard.mobile.data.AttachmentDownloadResult> = runCatching {
        repo.attachDownload(vault, cipherId, attachmentId)
    }
}

data class DetailState(
    val id: String,
    val name: String,
    val favorite: Boolean,
    val typeTag: String,
    val fields: List<FieldRow>,
    val uris: List<String>,
    val notes: String?,
    val hasTotp: Boolean,
    val customFields: List<CustomFieldRow> = emptyList(),
    val passkeys: List<PasskeyRow> = emptyList(),
    val attachments: List<AttachmentRow> = emptyList(),
    val passwordHistory: List<PasswordHistoryRow> = emptyList(),
    /** Per-cipher master-password re-prompt flag (wire root). When set,
     * sensitive rows stay behind a password grant (G18). */
    val reprompt: Boolean = false,
    /** Wire-root archived flag; flips the overflow item to Unarchive. */
    val archived: Boolean = false,
    /** Stored site icon, decoded-decoder-ready bytes; null renders initials. */
    val faviconBytes: ByteArray? = null,
)

data class FieldRow(
    val spec: FieldSpec,
    val value: String,
)

/** A user-defined custom field (desktop parity). */
data class CustomFieldRow(
    val name: String,
    val value: String,
    /** Hidden fields render masked with a reveal toggle (like a password). */
    val hidden: Boolean,
    /** Boolean fields render a yes/no chip instead of a copyable value. */
    val boolean: Boolean,
)

/** A stored passkey, display-only (delete stays desktop-only for now). */
data class PasskeyRow(
    val name: String,
    val rpId: String,
    val user: String,
    val created: String?,
    /** true for BW imports without the private key (re-register needed). */
    val missingKey: Boolean,
)

/** Attachment metadata row. */
data class AttachmentRow(
    val id: String = "",
    val filename: String,
    val sizeLabel: String,
)

/** One past password (desktop parity: masked, reveal + copy per row). */
data class PasswordHistoryRow(
    val password: String,
    /** "YYYY-MM-DD" of last use, or null when the timestamp is absent. */
    val usedOn: String?,
)

/**
 * Epoch seconds -> "YYYY-MM-DD" without a datetime dependency
 * (civil-from-days, Howard Hinnant's algorithm).
 */
internal fun formatEpochDate(epochSeconds: Long): String {
    val days = epochSeconds / 86_400
    val z0 = days + 719_468
    val era = (if (z0 >= 0) z0 else z0 - 146_096) / 146_097
    val doe = z0 - era * 146_097
    val yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365
    val y = yoe + era * 400
    val doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
    val mp = (5 * doy + 2) / 153
    val d = doy - (153 * mp + 2) / 5 + 1
    val m = if (mp < 10) mp + 3 else mp - 9
    val year = if (m <= 2) y + 1 else y
    val yStr = year.toString().padStart(4, '0')
    val mStr = m.toString().padStart(2, '0')
    val dStr = d.toString().padStart(2, '0')
    return "$yStr-$mStr-$dStr"
}

/** Human byte size (B / KB / MB), one decimal below 10. */
internal fun formatBytes(bytes: Long): String = when {
    bytes >= 1_048_576 -> {
        val mb10 = bytes * 10 / 1_048_576
        "${mb10 / 10}.${mb10 % 10} MB"
    }
    bytes >= 1024 -> {
        val kb10 = bytes * 10 / 1024
        "${kb10 / 10}.${kb10 % 10} KB"
    }
    else -> "$bytes B"
}

/** String content of [key], treating JSON null as absent. kotlinx JsonNull
 * IS a JsonPrimitive whose content is the literal "null", so a plain cast
 * turns every null field into the string "null" (the hasTotp bug: non-TOTP
 * entries rendered a TOTP card whose fetch then failed). */
internal fun JsonObject?.str(key: String): String? =
    (this?.get(key) as? JsonPrimitive)?.takeUnless { it is JsonNull }?.content
