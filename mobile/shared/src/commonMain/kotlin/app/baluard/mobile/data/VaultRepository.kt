package app.baluard.mobile.data

import app.baluard.mobile.MobileCipherMeta
import app.baluard.mobile.MobileCatalogInput
import app.baluard.mobile.MobileSyncStatus
import app.baluard.mobile.MobileCreateResult
import app.baluard.mobile.MobileVault
import app.baluard.mobile.MobileVaultInterface
import app.baluard.mobile.detail.str
import kotlin.io.encoding.Base64
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import app.baluard.mobile.MobileRecoveryPhrase
import app.baluard.mobile.openVault as uniffiOpenVault
import app.baluard.mobile.openVaultForRemoteEnroll as uniffiOpenVaultForRemoteEnroll
import app.baluard.mobile.createVaultWithRecovery as uniffiCreateVaultWithRecovery
import app.baluard.mobile.MobileCloneJob
import app.baluard.mobile.MobileDeviceFlow
import app.baluard.mobile.MobileProvider
import app.baluard.mobile.MobileProviderConfig
import app.baluard.mobile.MobileRepo
import app.baluard.mobile.cloneVaultStart as uniffiCloneVaultStart
import app.baluard.mobile.cloneVaultStartCustom as uniffiCloneVaultStartCustom
import app.baluard.mobile.connectPat as uniffiConnectPat
import app.baluard.mobile.deriveKekForVault as uniffiDeriveKekForVault
import app.baluard.mobile.enrollDeviceWithPhrase as uniffiEnrollDeviceWithPhrase
import app.baluard.mobile.listVaultRepos as uniffiListVaultRepos
import app.baluard.mobile.startDeviceFlow as uniffiStartDeviceFlow
import app.baluard.mobile.webOauthStart as uniffiWebOauthStart
import app.baluard.mobile.gitProbe as uniffiGitProbe
import app.baluard.mobile.gitHostkeyTrust as uniffiGitHostkeyTrust
import app.baluard.mobile.webOauthStatus as uniffiWebOauthStatus

/**
 * Thin wrapper over the UniFFI-generated Kotlin bindings.
 *
 * Exposes the vault lifecycle (Phase 2) + cipher CRUD (Phase 3-4) + generator
 * (Phase 4 prereq). The generated binding functions are top-level Kotlin fns
 * produced by uniffi-bindgen from the Rust `#[uniffi::export]` decls; they land
 * in package `app.baluard.mobile` (set in uniffi.toml). Aliased on import to
 * avoid clashing with the repository method names.
 *
 * All vault/cipher ops are `suspend` (UniFFI async -> Kotlin suspend); the
 * Argon2id KDF and git ops run on the parked shared tokio Runtime off the UI
 * thread (plan §3.3).
 */
/** Minimal folder projection for the list filter (from `vault.list_folders` JSON). */
data class MobileFolderInfo(
    val id: String,
    val name: String,
    /** Parent folder id for hierarchy indentation; null = root. */
    val parentId: String? = null,
)

/** Shared-collection row for the home hub (from the role-aware
 * `collections_list` JSON: members see only rows they can open). */
data class MobileCollectionInfo(
    val id: String,
    val name: String,
    /** "read" | "write" | "manage" for members; "admin" on managing devices. */
    val access: String = "read",
)

/** The caller's own pending access ask (from `requests_mine` JSON). */
data class MobileAskInfo(
    val id: String,
    val collectionId: String,
    val access: String = "read",
)

/** Catalog row for the ask-dialog picker (admin-curated names). */
data class MobileCatalogEntry(
    val id: String,
    val name: String,
)

/** Member row for the People screen (from `members_list` JSON). */
data class MobileMemberInfo(
    val id: String,
    val name: String,
    val email: String? = null,
    val role: String = "editor",
    val trust: String = "",
    val reset: Boolean = false,
    val removed: Boolean = false,
    val isSelf: Boolean = false,
    val identityPub: String = "",
)

/** A user group (G13): id, name, and the member ids in it. */
data class MobileGroupInfo(
    val id: String,
    val name: String,
    val memberIds: List<String> = emptyList(),
)

/** One password-health finding (G19). [kind]/[n] are the machine fields
 * core adds beside the English [reason]; GUIs localize by kind. */
data class MobileHealthFinding(
    val cipherId: String,
    val name: String,
    val reason: String,
    val kind: String = "",
    val n: Long? = null,
)

/** Password-health report (vault.health wire shape). */
data class MobileHealthReport(
    val weak: List<MobileHealthFinding> = emptyList(),
    val reused: List<MobileHealthFinding> = emptyList(),
    val old: List<MobileHealthFinding> = emptyList(),
) {
    val isEmpty: Boolean get() = weak.isEmpty() && reused.isEmpty() && old.isEmpty()
}

/** Queued join introduction (from `requests_list` JSON). */
data class MobileJoinRequest(
    val reqId: String,
    val displayName: String,
    val email: String? = null,
    val secretOk: Boolean = true,
)

/** Member access ask for the admin inbox (from `collections.requests_list`). */
data class MobileAccessAsk(
    val requestId: String,
    val requesterMemberId: String,
    val requesterName: String,
    val collectionId: String,
    val collectionName: String,
    val access: String = "read",
    val note: String = "",
)

/** Existing grant row inside an admin collection row. */
data class MobileGrantInfo(
    val memberId: String,
    val access: String = "read",
    val expiresAt: Long? = null,
)

/** Admin collection row with its grants inline (one parse per refresh). */
data class MobileCollectionFull(
    val info: MobileCollectionInfo,
    val grants: List<MobileGrantInfo> = emptyList(),
)

/** §6.5 Space policy knobs as read from the daemon. */
data class MobileSpaceSettings(
    val inviteAuthority: String,
    val allowViewerExport: Boolean,
    val guestEnabled: Boolean,
    val trashPolicy: String,
    val joinApproval: String,
    val quorumAdminOps: Int,
    val collectionCreateAuthority: String,
)

/** A pending sensitive-op ask (§6.5 quorum_admin_ops). */
data class MobilePendingOp(
    val kind: String,
    val required: Int,
    val approvals: Int,
    val claimantId: String? = null,
    val transferTarget: String? = null,
)

/** Address-book row (from `contacts_list` JSON). */
data class MobileContactRow(
    val displayName: String,
    val identitySigningPubkey: String,
    val hasWrapKey: Boolean,
    val trust: String,
    val verificationCode: String,
)

/** Owner-side mirrored outbox (from `outbox_list` JSON; key stripped core-side). */
data class MobileOwnerOutbox(
    val outboxId: String,
    val path: String,
    val recipientSigningPub: String,
    val publishedCipherIds: List<String> = emptyList(),
)

/** Recipient-side linked outbox (from `outbox_links` JSON; key stripped core-side). */
data class MobileOutboxLink(
    val outboxId: String,
    val path: String,
    val ownerName: String,
    val ownerVaultId: String,
)

/** View-only entry read from a linked outbox (`outbox_entries` / `outbox_read`). */
data class MobileOutboxEntry(
    val cipherId: String,
    val senderName: String,
    val updatedAt: Long = 0L,
    val name: String,
    val username: String? = null,
    val password: String? = null,
    val notes: String? = null,
)

/** Team-shape readiness + state (S3-7b). */
data class MobileSpaceStatus(
    val prepared: Boolean,
    val wrapped: Int,
    val missingWrapPubkey: Int,
    val flipped: Boolean,
    val purpose: String = "",
    val isPair: Boolean = false,
    val needsRotation: Boolean = false,
)

/** Family conversion report. */
data class MobileFamilyConvert(
    val alreadyFamily: Boolean,
    val sharedCollectionId: String,
    val kitPhrase: String?,
)

/** Prepare report: wraps minted, members still to sign in. */
data class MobileSpacePrepare(
    val smkFresh: Boolean,
    val wrapped: Int,
    val missing: Int,
)

/** Flip report. */
data class MobileSpaceFlip(
    val alreadyFlipped: Boolean,
    val filesReencrypted: Int,
    val keywrapsRemoved: Int,
)

/** A needs-attention notice: name-carrying (reset_pending) or
 * count-carrying (stale_invite, malformed_requests, grant_*). */
data class MobileNotice(
    val kind: String,
    val name: String?,
    val count: Long?,
)

/** One local share-event row: {seq, at, kind, detail}. */
data class MobileActivityRow(
    val seq: Long,
    val at: Long,
    val kind: String,
    val detail: String,
)

class VaultRepository {
    suspend fun generatePassword(config: app.baluard.mobile.PasswordConfig): Result<String> =
        runCatching { app.baluard.mobile.generatePassword(config) }

    suspend fun generatePassphrase(config: app.baluard.mobile.PassphraseConfig): Result<String> =
        runCatching { app.baluard.mobile.generatePassphrase(config) }

    /** Generator history (display-capped, newest first). JSON array of
     * {value, kind, params, created_at}. */
    suspend fun generatorHistoryList(vault: MobileVaultInterface): String = vault.generatorHistoryList()

    /** Persist one generated value. Payload {value, kind, params}; returns
     * the updated history list JSON. */
    suspend fun generatorHistoryAdd(vault: MobileVaultInterface, payload: String): String =
        vault.generatorHistoryAdd(payload)

    suspend fun generatorHistoryClear(vault: MobileVaultInterface): Unit = vault.generatorHistoryClear()

    suspend fun openVault(path: String): MobileVault = uniffiOpenVault(path)

    /**
     * Argon2id KEK over [password] for the vault at [path] (B5 biometric
     * enroll). Runs the FULL KDF — main-app enroll flow only, never the
     * quick-unlock path (plan §3.7 OOM guard).
     */
    suspend fun deriveKek(path: String, password: String): ByteArray =
        uniffiDeriveKekForVault(path, password)

    /**
     * Create a vault AND surface its 24-word recovery phrase (plan §3.5). The
     * phrase is HPKE-wrapped to meta/recovery.json by the ceremony and shown
     * exactly once here; [MobileCreateResult.vault] is already unlocked.
     */
    suspend fun createVaultWithRecovery(
        path: String,
        displayName: String,
        password: String,
        deviceName: String,
        family: Boolean,
    ): MobileCreateResult = uniffiCreateVaultWithRecovery(path, displayName, password, deviceName, family)

    suspend fun listCiphers(vault: MobileVaultInterface): List<MobileCipherMeta> = vault.listCiphers()
    suspend fun getCipher(vault: MobileVaultInterface, id: String, decrypt: Boolean): String =
        vault.getCipher(id, decrypt)
    suspend fun addCipher(vault: MobileVaultInterface, payload: String): String = vault.addCipher(payload)
    suspend fun updateCipher(vault: MobileVaultInterface, payload: String): Unit = vault.updateCipher(payload)
    suspend fun convertCipher(vault: MobileVaultInterface, payload: String): String = vault.convertCipher(payload)
    suspend fun deleteCipher(vault: MobileVaultInterface, id: String): Unit = vault.deleteCipher(id)
    suspend fun totpCode(vault: MobileVaultInterface, id: String): String = vault.totpCode(id)

    suspend fun attachUpload(
        vault: MobileVaultInterface,
        cipherId: String,
        filename: String,
        bytes: ByteArray,
    ): String {
        val payload = buildJsonObject {
            put("cipher_id", cipherId)
            put("filename", filename)
            put("data_base64", Base64.encode(bytes))
        }.toString()
        return vault.attachUpload(payload)
    }

    suspend fun attachDownload(
        vault: MobileVaultInterface,
        cipherId: String,
        attachmentId: String,
    ): AttachmentDownloadResult {
        val payload = buildJsonObject {
            put("cipher_id", cipherId)
            put("attachment_id", attachmentId)
        }.toString()
        val raw = vault.attachDownload(payload)
        val obj = Json.parseToJsonElement(raw).jsonObject
        val filename = obj["filename"]?.jsonPrimitive?.content ?: "attachment"
        val mimeType = obj["mime_type"]?.jsonPrimitive?.content ?: "application/octet-stream"
        val b64 = obj["data_base64"]?.jsonPrimitive?.content.orEmpty()
        return AttachmentDownloadResult(
            filename = filename,
            mimeType = mimeType,
            bytes = Base64.decode(b64),
        )
    }

    suspend fun attachDelete(
        vault: MobileVaultInterface,
        cipherId: String,
        attachmentId: String,
    ) {
        val payload = buildJsonObject {
            put("cipher_id", cipherId)
            put("attachment_id", attachmentId)
        }.toString()
        vault.attachDelete(payload)
    }

    /** Read the shared attachments-line status for the cleanup
     * notice. Works on a locked vault (classification needs no keys).
     * Null fields mean the line carries nothing to show. */
    suspend fun attachStatus(vault: MobileVaultInterface): AttachmentLineStatus {
        val raw = vault.attachStatus()
        val obj = Json.parseToJsonElement(raw).jsonObject
        val compaction = obj["compaction"]?.jsonObject
        return AttachmentLineStatus(
            tip = obj["tip"]?.jsonPrimitive?.contentOrNull,
            rewritten = obj["rewritten"]?.jsonPrimitive?.booleanOrNull ?: false,
            foreign = obj["foreign"]?.jsonPrimitive?.booleanOrNull ?: false,
            rewriteSigned = obj["rewrite_signed"]?.jsonPrimitive?.booleanOrNull,
            compactionDevice = compaction?.get("device_id")?.jsonPrimitive?.contentOrNull,
            compactionReclaimed = compaction?.get("reclaimed")?.jsonPrimitive?.longOrNull,
            compactionBytes = compaction?.get("reclaimed_bytes")?.jsonPrimitive?.longOrNull,
        )
    }

    /** Acknowledge the offered line tip after the cleanup notice,
     * silencing it until the line is rewritten again. */
    suspend fun attachAck(vault: MobileVaultInterface, tip: String) {
        vault.attachAck(tip)
    }

    /** The guided resolution for a pending line rewrite: pull the
     * rewritten history, delete this device's stale local copies of the
     * reclaimed envelopes, acknowledge the new tip, and release the
     * write lock. Entries are untouched. */
    suspend fun attachResolve(vault: MobileVaultInterface): AttachmentResolveReport {
        val raw = vault.attachResolve()
        val obj = Json.parseToJsonElement(raw).jsonObject
        return AttachmentResolveReport(
            discarded = obj["discarded"]?.jsonPrimitive?.longOrNull ?: 0L,
        )
    }

    /** Read the shared advisory message board status for the cleanup
     * notice. Works on a locked vault (classification needs no keys).
     * Null fields mean the board carries nothing to show. */
    suspend fun msgBoardStatus(vault: MobileVaultInterface): MsgBoardStatus {
        val raw = vault.msgBoardStatus()
        val obj = Json.parseToJsonElement(raw).jsonObject
        val compaction = obj["compaction"]?.jsonObject
        return MsgBoardStatus(
            tip = obj["tip"]?.jsonPrimitive?.contentOrNull,
            rewritten = obj["rewritten"]?.jsonPrimitive?.booleanOrNull ?: false,
            foreign = obj["foreign"]?.jsonPrimitive?.booleanOrNull ?: false,
            rewriteSigned = obj["rewrite_signed"]?.jsonPrimitive?.booleanOrNull,
            compactionDevice = compaction?.get("device_id")?.jsonPrimitive?.contentOrNull,
            compactionEntries = compaction?.get("compacted_entries")?.jsonPrimitive?.longOrNull,
        )
    }

    /** Acknowledge the offered board tip after the cleanup notice,
     * silencing it until the board is rewritten again. */
    suspend fun msgBoardAck(vault: MobileVaultInterface, tip: String) {
        vault.msgBoardAck(tip)
    }

    /** Reclaim encrypted attachment files no entry references anymore.
     * The daemon-side contract refuses when any entry is unreadable on
     * this device (shared vaults: owner/admin action) or when an upload
     * is still syncing. */
    suspend fun attachCompact(vault: MobileVaultInterface): AttachmentCompactReport {
        val raw = vault.attachCompact("{}")
        val obj = Json.parseToJsonElement(raw).jsonObject
        return AttachmentCompactReport(
            reclaimed = obj["reclaimed"]?.jsonPrimitive?.longOrNull ?: 0L,
            reclaimedBytes = obj["reclaimed_bytes"]?.jsonPrimitive?.longOrNull ?: 0L,
            kept = obj["kept"]?.jsonPrimitive?.longOrNull ?: 0L,
        )
    }

    /** Generate an SSH keypair (ed25519 | ecdsa256). JSON {public_key,
     * fingerprint, private_key}. Formatted strings only. */
    suspend fun sshGenerateKey(vault: MobileVaultInterface, keyType: String): String =
        vault.sshGenerateKey(keyType)

    /** Fetch a favicon for a URI or domain. Returns JSON {data, mime}, or ""
     * when the fetch_favicons setting is off or the fetch failed. */
    suspend fun fetchFavicon(vault: MobileVaultInterface, domainOrUri: String): String =
        vault.fetchFavicon(domainOrUri)

    /** Vault diagnostics snapshot JSON (verdict, sync state, git position,
     * counts, and the shareable report text). Desktop sync.diagnostics
     * parity. */
    suspend fun vaultDiagnostics(vault: MobileVaultInterface): Result<String> {
        return runCatching { vault.vaultDiagnostics() }
            .onFailure { if (it is kotlinx.coroutines.CancellationException) throw it }
    }

    /** Start the batch site-icon backfill (desktop parity). Returns the
     * initial status JSON; fails when the setting is off or one is running. */
    suspend fun faviconBackfillStart(vault: MobileVaultInterface): Result<String> {
        return runCatching { vault.faviconBackfillStart() }
    }

    /** Backfill progress snapshot JSON (same shape start returns). */
    fun faviconBackfillStatus(vault: MobileVaultInterface): String =
        runCatching { vault.faviconBackfillStatus() }.getOrDefault("")

    /** Stop a running backfill; what completed before the stop keeps. */
    fun faviconBackfillCancel(vault: MobileVaultInterface) {
        runCatching { vault.faviconBackfillCancel() }
    }

    /** All known tags (tag index) for autocomplete. */
    suspend fun listTags(vault: MobileVaultInterface): List<String> {
        val raw = runCatching { vault.listTags() }.getOrNull() ?: return emptyList()
        val arr = runCatching {
            kotlinx.serialization.json.Json.parseToJsonElement(raw) as? kotlinx.serialization.json.JsonArray
        }.getOrNull() ?: return emptyList()
        return arr.mapNotNull { (it as? kotlinx.serialization.json.JsonPrimitive)?.content }
    }

    /** Raw decrypted settings JSON (theme, lang, fetch_favicons, ...). */
    suspend fun getSettings(vault: MobileVaultInterface): String? =
        runCatching { vault.getSettings() }.getOrNull()

    /** Partial settings merge (daemon semantics: only provided keys change).
     * Returns false on FFI failure. */
    suspend fun saveSettings(vault: MobileVaultInterface, payload: String): Boolean =
        runCatching { vault.setSettings(payload) }.isSuccess

    /** Live auto-sync status (pending changes / state) for the
     * remove-from-device guard: removal requires idle + zero pending. */
    suspend fun syncStatus(vault: MobileVaultInterface): MobileSyncStatus = vault.syncStatus()

    /** Configured Git remote URL for the vault, if any. */
    suspend fun gitRemoteUrl(vault: MobileVaultInterface): String = vault.gitRemoteUrl()

    /** Entries with a TOTP seed (hub Authenticator card). */
    suspend fun listTotp(vault: MobileVaultInterface): List<MobileCipherMeta> = vault.listTotpCiphers()

    /** Archived entries (Archive card). */
    suspend fun listArchived(vault: MobileVaultInterface): List<MobileCipherMeta> = vault.listArchivedCiphers()

    /** Trashed entries (Trash card). */
    suspend fun listTrash(vault: MobileVaultInterface): List<MobileCipherMeta> = vault.listTrashCiphers()

    /** Archive a cipher: hide from main list, search, and suggestions. */
    suspend fun archiveCipher(vault: MobileVaultInterface, id: String) = vault.archiveCipher(id)

    /** Unarchive a cipher: return it to the main list. */
    suspend fun unarchiveCipher(vault: MobileVaultInterface, id: String) = vault.unarchiveCipher(id)

    /** Restore a trashed cipher back to the active vault. */
    suspend fun restoreCipher(vault: MobileVaultInterface, id: String) = vault.restoreCipher(id)

    /** Folders as [{id, name, parent_id}] for the list filter. Empty when the vault has none. */
    suspend fun listFolders(vault: MobileVaultInterface): List<MobileFolderInfo> {
        val raw = vault.listFolders()
        val arr = kotlinx.serialization.json.Json.parseToJsonElement(raw)
            as? kotlinx.serialization.json.JsonArray ?: return emptyList()
        return arr.mapNotNull { el ->
            val o = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
            val id = (o["id"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            val name = (o["name"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            if (id != null && name != null) MobileFolderInfo(
                id = id,
                name = name,
                parentId = o.str("parent_id"),
            ) else null
        }
    }

    /** Create a new root folder and return its id. */
    suspend fun createFolder(vault: MobileVaultInterface, name: String): String {
        val payload = buildJsonObject { put("name", name) }.toString()
        return vault.createFolder(payload)
    }

    suspend fun renameFolder(vault: MobileVaultInterface, id: String, name: String) {
        val payload = buildJsonObject { put("id", id); put("name", name) }.toString()
        vault.renameFolder(payload)
    }

    /** Delete a folder; the runtime unassigns its ciphers first. */
    suspend fun deleteFolder(vault: MobileVaultInterface, id: String) = vault.deleteFolder(id)

    // ── Sharing surfaces (§4.8-6): thin wrappers over the uniffi
    // methods, which delegate to the same runtime wrappers the desktop
    // daemon routes through. JSON in / JSON out — the payload contracts
    // live in baluard-runtime state.rs, never re-implemented here.

    /** Role-aware shared-collections list (raw JSON: managing devices
     * get grants arrays, members get openable rows only). */
    suspend fun collectionsList(vault: MobileVaultInterface): String =
        vault.collectionsList()

    /** Ask for access: {collection_id, access, note?} → {request_id}. */
    suspend fun collectionRequestAccess(vault: MobileVaultInterface, payload: String): String =
        vault.collectionRequestAccess(payload)

    /** The caller's own pending asks (raw JSON). */
    suspend fun collectionRequestsMine(vault: MobileVaultInterface): String =
        vault.collectionRequestsMine()
    suspend fun collectionRequestsList(vault: MobileVaultInterface): String =
        vault.collectionRequestsList()

    /** Withdraw a pending ask: {request_id}. */
    suspend fun collectionRequestsWithdraw(vault: MobileVaultInterface, payload: String): String =
        vault.collectionRequestsWithdraw(payload)

    /** Optional plaintext catalog (raw JSON). */
    suspend fun collectionCatalogList(vault: MobileVaultInterface): String =
        vault.collectionCatalogList()

    /** Member-side join: {code, password, device_name} → {intro_code}. */
    suspend fun joinIntroduce(
        vault: MobileVaultInterface,
        code: String,
        password: String,
        deviceName: String,
        email: String? = null,
    ): String = vault.joinIntroduce(code, password, deviceName, email)

    /** Join status poll: {introduced, approved}. */
    suspend fun joinPoll(vault: MobileVaultInterface): String = vault.joinPoll()

    /** Parsed shared-collection rows for the home hub: members see only
     * rows they can open; names arrive decrypted. */
    suspend fun listCollections(vault: MobileVaultInterface): List<MobileCollectionInfo> {
        val raw = runCatching { collectionsList(vault) }.getOrNull() ?: return emptyList()
        val obj = runCatching {
            kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
        }.getOrNull() ?: return emptyList()
        val arr = obj["collections"] as? kotlinx.serialization.json.JsonArray
            ?: return emptyList()
        return arr.mapNotNull { el ->
            val o = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
            val id = (o["id"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            val name = (o["name"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            if (id != null && name != null) MobileCollectionInfo(
                id = id,
                name = name,
                access = (o["access"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "read",
            ) else null
        }
    }

    /** Assign an entry to a shared collection (null unassigns). Same
     * grant and rank gates as the desktop move control. */
    suspend fun setCollection(vault: MobileVaultInterface, cipherId: String, collectionId: String?): Unit =
        vault.setCollection(cipherId, collectionId)

    /** Parsed own pending asks for the ask dialog: [{id, collection_id,
    * access, created_at}]. */
    suspend fun listMyAsks(vault: MobileVaultInterface): List<MobileAskInfo> {
        val raw = runCatching { collectionRequestsMine(vault) }.getOrNull() ?: return emptyList()
        val obj = runCatching {
            kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
        }.getOrNull() ?: return emptyList()
        val arr = obj["requests"] as? kotlinx.serialization.json.JsonArray
            ?: return emptyList()
        return arr.mapNotNull { el ->
            val o = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
            val id = (o["id"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            val cid = (o["collection_id"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            if (id != null && cid != null) MobileAskInfo(
                id = id,
                collectionId = cid,
                access = (o["access"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "read",
            ) else null
        }
    }

    /** Parsed catalog rows for the ask dialog picker. */
    suspend fun listCatalog(vault: MobileVaultInterface): List<MobileCatalogEntry> {
        val raw = runCatching { collectionCatalogList(vault) }.getOrNull() ?: return emptyList()
        val obj = runCatching {
            kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
        }.getOrNull() ?: return emptyList()
        val arr = obj["catalog"] as? kotlinx.serialization.json.JsonArray
            ?: return emptyList()
        return arr.mapNotNull { el ->
            val o = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
            val id = (o["collection_id"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            val name = (o["name"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            if (id != null && name != null) MobileCatalogEntry(id = id, name = name) else null
        }
    }

    // ── §4.8-7 admin surfaces: same wrappers the desktop daemon routes.

    suspend fun membersList(vault: MobileVaultInterface): String = vault.membersList()
    suspend fun memberInvite(vault: MobileVaultInterface, payload: String): String =
        vault.memberInvite(payload)
    /** Change a member's role (admin surface; keywraps follow core-side). */
    suspend fun memberSetRole(vault: MobileVaultInterface, memberId: String, role: String): String =
        vault.memberSetRole(memberId, role)

    // Level 2 contact check: rows carry the verification code both
    // sides compare out-of-band; verify records the match.
    suspend fun contactsList(vault: MobileVaultInterface): String =
        vault.contactsList()

    suspend fun myContactCard(vault: MobileVaultInterface): String =
        vault.myContactCard()

    suspend fun contactImportCard(vault: MobileVaultInterface, card: String): String =
        vault.contactImportCard(card)

    suspend fun contactMarkVerified(vault: MobileVaultInterface, pubkey: String): String =
        vault.contactMarkVerified(pubkey)

    suspend fun contactRemove(vault: MobileVaultInterface, pubkey: String): String =
        vault.contactRemove(pubkey)

    suspend fun myContactCardParsed(vault: MobileVaultInterface): Pair<String, String>? =
        runCatching { parseMyContactCard(vault.myContactCard()) }.getOrNull()

    suspend fun contactsParsed(vault: MobileVaultInterface): List<MobileContactRow> =
        runCatching { parseContacts(vault.contactsList()) }.getOrDefault(emptyList())

    // ── S2 IS-4b: outboxes (owner mirrors + recipient view-only links) ──

    suspend fun outboxPublish(
        vault: MobileVaultInterface,
        outboxPath: String,
        cipherId: String,
        contactPubkey: String,
    ): String = vault.outboxPublish(outboxPath, cipherId, contactPubkey)

    suspend fun outboxUnpublish(vault: MobileVaultInterface, outboxPath: String, cipherId: String): String =
        vault.outboxUnpublish(outboxPath, cipherId)

    suspend fun outboxRevoke(vault: MobileVaultInterface, outboxPath: String) =
        vault.outboxRevoke(outboxPath)

    suspend fun outboxList(vault: MobileVaultInterface): List<MobileOwnerOutbox> =
        parseOwnerOutboxes(vault.outboxList())

    suspend fun outboxLink(vault: MobileVaultInterface, outboxPath: String): MobileOutboxLink? =
        runCatching {
            parseOutboxLinkObj(Json.parseToJsonElement(vault.outboxLink(outboxPath)).jsonObject)
        }.getOrNull()

    suspend fun outboxLinks(vault: MobileVaultInterface): List<MobileOutboxLink> =
        parseOutboxLinks(vault.outboxLinks())

    suspend fun outboxForget(vault: MobileVaultInterface, outboxId: String) =
        vault.outboxForget(outboxId)

    suspend fun outboxEntries(vault: MobileVaultInterface, outboxId: String): List<MobileOutboxEntry> =
        parseOutboxEntries(vault.outboxEntries(outboxId))

    suspend fun outboxRead(vault: MobileVaultInterface, outboxId: String, cipherId: String): MobileOutboxEntry? =
        runCatching {
            parseOutboxEntryObj(Json.parseToJsonElement(vault.outboxRead(outboxId, cipherId)).jsonObject)
        }.getOrNull()

    suspend fun outboxResync(vault: MobileVaultInterface): Int =
        parseOutboxResyncCommittedCount(vault.outboxResync())

    /** Stage an out-of-band intro code into the join queue. */
    suspend fun joinRequestsStage(vault: MobileVaultInterface, introCode: String): String =
        vault.joinRequestsStage(
            kotlinx.serialization.json.buildJsonObject {
                put("intro_code", kotlinx.serialization.json.JsonPrimitive(introCode.trim()))
            }.toString(),
        )
    suspend fun joinRequestsList(vault: MobileVaultInterface): String = vault.joinRequestsList()
    suspend fun joinRequestsApprove(vault: MobileVaultInterface, reqId: String): String =
        vault.joinRequestsApprove("{\"req_id\":\"$reqId\"}")
    suspend fun joinRequestsDeny(vault: MobileVaultInterface, reqId: String): String =
        vault.joinRequestsDeny("{\"req_id\":\"$reqId\"}")

    /** Pending standalone browser access requests (ADR 0119). */
    suspend fun standaloneRequests(vault: MobileVaultInterface): MobileStandaloneRequestsState {
        val raw = runCatching { vault.standaloneRequests() }.getOrNull()
            ?: return MobileStandaloneRequestsState(canApprove = false, requests = emptyList())
        val obj = runCatching {
            kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
        }.getOrNull() ?: return MobileStandaloneRequestsState(canApprove = false, requests = emptyList())
        val canApprove = (obj["can_approve"] as? kotlinx.serialization.json.JsonPrimitive)?.content == "true"
        val arr = obj["requests"] as? kotlinx.serialization.json.JsonArray ?: return MobileStandaloneRequestsState(
            canApprove = canApprove,
            requests = emptyList(),
        )
        val reqs = arr.mapNotNull { el ->
            val o = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
            val reqId = (o["req_id"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: return@mapNotNull null
            val epoch = (o["epoch"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull() ?: return@mapNotNull null
            val expiresInSecs = (o["expires_in_secs"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull() ?: 0L
            MobileStandaloneRequest(reqId = reqId, epoch = epoch, expiresInSecs = expiresInSecs)
        }
        return MobileStandaloneRequestsState(canApprove = canApprove, requests = reqs)
    }

    suspend fun approveStandalone(vault: MobileVaultInterface, code: String, password: String): String =
        vault.approveStandalone(code.trim(), password)

    suspend fun denyStandalone(vault: MobileVaultInterface, reqId: String, epoch: Long): String =
        vault.denyStandalone(reqId, epoch.toULong())

    /** Pending persistent device enrollment requests (ADR 0120). */
    suspend fun enrollRequests(vault: MobileVaultInterface): MobileStandaloneRequestsState {
        val raw = runCatching { vault.enrollRequests() }.getOrNull()
            ?: return MobileStandaloneRequestsState(canApprove = false, requests = emptyList())
        val obj = runCatching {
            kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
        }.getOrNull() ?: return MobileStandaloneRequestsState(canApprove = false, requests = emptyList())
        val canApprove = (obj["can_approve"] as? kotlinx.serialization.json.JsonPrimitive)?.content == "true"
        val arr = obj["requests"] as? kotlinx.serialization.json.JsonArray ?: return MobileStandaloneRequestsState(
            canApprove = canApprove,
            requests = emptyList(),
        )
        val reqs = arr.mapNotNull { el ->
            val o = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
            val reqId = (o["req_id"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: return@mapNotNull null
            val epoch = (o["epoch"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull() ?: return@mapNotNull null
            val expiresInSecs = (o["expires_in_secs"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull() ?: 0L
            MobileStandaloneRequest(reqId = reqId, epoch = epoch, expiresInSecs = expiresInSecs)
        }
        return MobileStandaloneRequestsState(canApprove = canApprove, requests = reqs)
    }

    suspend fun approveEnroll(vault: MobileVaultInterface, code: String, password: String): String =
        vault.approveEnroll(code.trim(), password)

    suspend fun denyEnroll(vault: MobileVaultInterface, reqId: String, epoch: Long): String =
        vault.denyEnroll(reqId, epoch.toULong())

    suspend fun beginRemoteEnroll(vaultPath: String, password: String, deviceName: String): Pair<MobileVault, String> {
        // An un-enrolled clone carries no local device identity, so the full
        // open fails on vaults with two or more keywraps; enroll only needs
        // the path.
        val vault = uniffiOpenVaultForRemoteEnroll(vaultPath)
        return try {
            val raw = vault.beginRemoteEnroll(password, deviceName)
            val obj = kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
            val code = (obj["code"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: ""
            vault to code
        } catch (e: Throwable) {
            runCatching { vault.close() }
            throw e
        }
    }

    suspend fun pollRemoteEnroll(vault: MobileVaultInterface): String {
        val raw = vault.pollRemoteEnroll()
        val obj = kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
        return (obj["status"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "pending"
    }

    suspend fun cancelRemoteEnroll(vault: MobileVault) {
        runCatching { vault.cancelRemoteEnroll() }
        runCatching { vault.close() }
    }
    /** Grant collection access: {id, member_id, access, expires_at?}.
     * expires_at is an absolute epoch second (client clock conversion,
     * desktop F4 parity); absent = never. */
    suspend fun collectionGrant(vault: MobileVaultInterface, payload: String): String =
        vault.collectionGrant(payload)

    /** Revoke a member's collection access: {id, member_id}. */
    suspend fun collectionRevoke(vault: MobileVaultInterface, payload: String): String =
        vault.collectionRevoke(payload)

    // ── §4.8-9 collection CRUD (admin): typed args at the FFI, the
    // bridge builds the payload JSON, the app never hand-escapes ids.

    /** The precise admin marker: this device holds the Root Key. True
     * even for zero-collection vaults where counting admin rows fails. */
    suspend fun isAdminDevice(vault: MobileVaultInterface): Boolean =
        runCatching { vault.isAdminDevice() }.getOrDefault(false)

    /** This device's member role ("owner"|"admin"|"editor"|"viewer").
     * Role-gated UI gates on this: on a flipped Space an admin holds no
     * Root Key, so isAdminDevice is the wrong signal there. */
    suspend fun myRole(vault: MobileVaultInterface): String =
        runCatching { vault.myRole() }.getOrDefault("viewer")

    /** §6.5 Space policy: {space_invite_authority, allow_viewer_export,
     * guest_enabled, trash_policy, restore_policy}. Null on failure —
     * the caller toasts. */
    suspend fun spaceSettingsGet(vault: MobileVaultInterface): MobileSpaceSettings? =
        runCatching {
            val o = Json.parseToJsonElement(vault.spaceSettingsGet()).jsonObject
            MobileSpaceSettings(
                inviteAuthority =
                    (o["space_invite_authority"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "admins",
                allowViewerExport = (o["allow_viewer_export"] as? kotlinx.serialization.json.JsonPrimitive)?.content == "true",
                guestEnabled = (o["guest_enabled"] as? kotlinx.serialization.json.JsonPrimitive)?.content == "true",
                trashPolicy =
                    (o["trash_policy"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "write_scope_can_trash",
                joinApproval =
                    (o["join_approval"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "manual",
                quorumAdminOps =
                    (o["quorum_admin_ops"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toIntOrNull() ?: 1,
                collectionCreateAuthority =
                    (o["collection_create_authority"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "admins",
            )
        }.getOrNull()

    /** Set Space policy knobs (partial). One call per changed knob; the
     * typed args reach the bridge, which builds the JSON payload.
     * restore_policy has no setter — v1 is single-valued (admins only). */
    suspend fun spaceSettingsSet(
        vault: MobileVaultInterface,
        inviteAuthority: String? = null,
        allowViewerExport: Boolean? = null,
        guestEnabled: Boolean? = null,
        trashPolicy: String? = null,
        joinApproval: String? = null,
        quorumAdminOps: ULong? = null,
        collectionCreateAuthority: String? = null,
    ) {
        vault.spaceSettingsSet(
            inviteAuthority, allowViewerExport, guestEnabled,
            trashPolicy, joinApproval, quorumAdminOps, collectionCreateAuthority,
        )
    }

    /** Pending sensitive-op asks (quorum knob). Fail toward empty:
     * a malformed read degrades to an empty list. */
    /** Published advisory org policies (S4-6): knob -> recommended
     * value, empty map when nothing is published. Read-only hints
     * input; fail toward empty. */
    suspend fun policiesList(vault: MobileVaultInterface): Map<String, String> =
        runCatching {
            val o = Json.parseToJsonElement(vault.policiesList()).jsonObject
            val policies = o["policies"]?.jsonObject ?: return@runCatching emptyMap()
            policies.entries
                .mapNotNull { (k, v) ->
                    when (v) {
                        is kotlinx.serialization.json.JsonPrimitive -> k to v.content
                        else -> null
                    }
                }
                .toMap()
        }.getOrDefault(emptyMap())

    suspend fun approvalsPending(vault: MobileVaultInterface): List<MobilePendingOp> =
        runCatching {
            val o = Json.parseToJsonElement(vault.approvalsList()).jsonObject
            (o["pending"]?.jsonArray ?: return@runCatching emptyList())
                .mapNotNull { el ->
                    val row = runCatching { el.jsonObject }.getOrNull() ?: return@mapNotNull null
                    val kind = row.str("kind") ?: return@mapNotNull null
                    // §13 review F1: confirming a claim means repeating
                    // the SAME ask — the claimant id travels in the
                    // ask's params (initiated_by as the pre-params
                    // fallback, since the asker claims for self).
                    val claimant = row["params"]
                        ?.takeUnless { it is kotlinx.serialization.json.JsonNull }
                        ?.jsonObject?.str("new_owner_id")
                        ?: row.str("initiated_by")
                    // A pending transfer names its successor (the owner
                    // initiates, an admin confirms the same ask).
                    val transferTarget = row["params"]
                        ?.takeUnless { it is kotlinx.serialization.json.JsonNull }
                        ?.jsonObject?.str("new_member_id")
                    MobilePendingOp(
                        kind = kind,
                        required = row.str("required")?.toIntOrNull() ?: 1,
                        approvals = row["approvals"]?.jsonArray?.size ?: 0,
                        claimantId = claimant,
                        transferTarget = transferTarget,
                    )
                }
        }.getOrDefault(emptyList())

    /** Team-shape readiness + state (S3-7b). Null on failure — the
     * caller toasts rather than rendering a half-card. */
    suspend fun spaceStatus(vault: MobileVaultInterface): MobileSpaceStatus? =
        runCatching {
            val o = Json.parseToJsonElement(vault.spaceStatus()).jsonObject
            MobileSpaceStatus(
                prepared = (o["prepared"] as? kotlinx.serialization.json.JsonPrimitive)?.content == "true",
                wrapped = ((o["wrapped"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "0").toIntOrNull() ?: 0,
                // SpaceStatus.missing_wrap_pubkey is a COUNT (usize);
                // only the prepare report carries the id array.
                missingWrapPubkey =
                    ((o["missing_wrap_pubkey"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "0").toIntOrNull() ?: 0,
                flipped = (o["flipped"] as? kotlinx.serialization.json.JsonPrimitive)?.content == "true",
                purpose = (o["purpose"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "",
                isPair = (o["is_pair"] as? kotlinx.serialization.json.JsonPrimitive)?.content == "true",
                needsRotation = (o["needs_rotation"] as? kotlinx.serialization.json.JsonPrimitive)?.content == "true",
            )
        }.getOrNull()

    /** Mint/refresh member key wraps ahead of the flip. Null on
     * failure; the report lists members that still must sign in. */
    suspend fun spacePrepare(vault: MobileVaultInterface): MobileSpacePrepare? =
        runCatching {
            val o = Json.parseToJsonElement(vault.spacePrepare()).jsonObject
            MobileSpacePrepare(
                smkFresh = (o["smk_fresh"] as? kotlinx.serialization.json.JsonPrimitive)?.content == "true",
                wrapped = ((o["wrapped"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "0").toIntOrNull() ?: 0,
                missing = (o["missing_wrap_pubkey"] as? kotlinx.serialization.json.JsonArray)?.size ?: 0,
            )
        }.getOrNull()

    /** One-way flip to team shape. Throws on refusal — the caller
     * shows the daemon's plain-language error. */
    suspend fun spaceFlip(vault: MobileVaultInterface): MobileSpaceFlip {
        val o = Json.parseToJsonElement(vault.spaceFlip()).jsonObject
        return MobileSpaceFlip(
            alreadyFlipped = (o["already_flipped"] as? kotlinx.serialization.json.JsonPrimitive)?.content == "true",
            filesReencrypted =
                ((o["files_reencrypted"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "0").toIntOrNull() ?: 0,
            keywrapsRemoved =
                ((o["keywraps_removed"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "0").toIntOrNull() ?: 0,
        )
    }

    /** Convert an existing personal vault into a Family Space. */
    suspend fun spaceConvertFamily(vault: MobileVaultInterface): MobileFamilyConvert {
        val o = Json.parseToJsonElement(vault.spaceConvertFamily()).jsonObject
        val kitEl = o["kit_phrase"]
        val kit = if (kitEl is kotlinx.serialization.json.JsonNull) null else (kitEl as? kotlinx.serialization.json.JsonPrimitive)?.content
        return MobileFamilyConvert(
            alreadyFamily = (o["already_family"] as? kotlinx.serialization.json.JsonPrimitive)?.content == "true",
            sharedCollectionId = o.str("shared_collection_id") ?: "",
            kitPhrase = kit,
        )
    }

    // ── S1b: notices + activity (this device's local data; the phone
    // passes refresh_transport=false so no forge network runs).

    /** Needs-attention notices. Null on failure — the caller toasts. */
    suspend fun noticesList(vault: MobileVaultInterface): List<MobileNotice> =
        runCatching {
            val o = Json.parseToJsonElement(vault.noticesList(false)).jsonObject
            val arr = o["notices"]?.jsonArray ?: emptyList()
            arr.mapNotNull { el ->
                val n = el.jsonObject
                MobileNotice(
                    kind = n.str("kind") ?: return@mapNotNull null,
                    name = n.str("name"),
                    count = n.str("count")?.toLongOrNull(),
                )
            }
        }.getOrDefault(emptyList())

    /** This device's share events. The core emits chronological
     * (oldest-first); reversed here so the UI contract is newest-first.
     * Empty on failure. */
    suspend fun activityEvents(vault: MobileVaultInterface, limit: ULong = 100u): List<MobileActivityRow> =
        runCatching {
            Json.parseToJsonElement(vault.activityEvents(limit)).jsonArray.mapNotNull { el ->
                val r = el.jsonObject
                MobileActivityRow(
                    seq = (r["seq"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull()
                        ?: return@mapNotNull null,
                    at = (r["at"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull() ?: 0,
                    kind = r.str("kind").orEmpty(),
                    detail = r.str("detail").orEmpty(),
                )
            }
        }.getOrDefault(emptyList()).reversed()

    /** This device's refusal log lines. Empty on failure. */
    suspend fun activityRefusals(vault: MobileVaultInterface, limit: ULong = 50u): List<String> =
        runCatching {
            Json.parseToJsonElement(vault.activityRefusals(limit)).jsonArray.mapNotNull { el ->
                (el as? kotlinx.serialization.json.JsonPrimitive)?.content
            }
        }.getOrDefault(emptyList())

    /** Mint a collection → {id}. */
    suspend fun collectionCreate(vault: MobileVaultInterface, name: String): String =
        vault.collectionCreate(name)

    /** Rename a collection → {ok: true}. */
    suspend fun collectionRename(vault: MobileVaultInterface, id: String, name: String): String =
        vault.collectionRename(id, name)

    /** Delete a collection (grants die with it; entries preserved). */
    suspend fun collectionDelete(vault: MobileVaultInterface, id: String): String =
        vault.collectionDelete(id)

    /** Publish the request catalog: the given rows become askable by
     * name. An empty list clears the catalog (opt-out). */
    suspend fun collectionCatalogSet(vault: MobileVaultInterface, entries: List<MobileCatalogInput>): String =
        vault.collectionCatalogSet(entries)
    // §4.8-8 offboarding: the bridge builds the JSON payloads from typed
    // args, so the app never hand-escapes member ids.
    suspend fun memberReset(vault: MobileVaultInterface, memberId: String): String =
        vault.memberReset(memberId)

    /** Stolen-device journey in one op; returns the report JSON whose
     * `invite_code` is one-time. */
    suspend fun memberReplaceDevice(
        vault: MobileVaultInterface,
        memberId: String,
        revokeDevice: Boolean = true,
    ): String = vault.memberReplaceDevice(memberId, revokeDevice)
    suspend fun memberTransfer(vault: MobileVaultInterface, memberId: String): String =
        vault.memberTransfer(memberId)
    suspend fun memberClaim(vault: MobileVaultInterface, memberId: String): String =
        vault.memberClaim(memberId)
    suspend fun memberRemove(
        vault: MobileVaultInterface,
        memberIds: List<String>,
        offlineOverride: Boolean,
    ): String = vault.memberRemove(memberIds, offlineOverride)

    /** Approve an access ask; access is the admin's final say (read or
     * write preset). Payload contract per the runtime wrapper. */
    suspend fun collectionRequestApprove(
        vault: MobileVaultInterface,
        requestId: String,
        requesterMemberId: String,
        access: String,
    ): String = vault.collectionRequestsApprove(
        "{\"request_id\":\"$requestId\",\"requester_member_id\":\"$requesterMemberId\",\"access\":\"$access\"}",
    )

    /** Deny an access ask; the payload contract requires the requester id. */
    suspend fun collectionRequestDeny(
        vault: MobileVaultInterface,
        requestId: String,
        requesterMemberId: String,
    ): String = vault.collectionRequestsDeny(
        "{\"request_id\":\"$requestId\",\"requester_member_id\":\"$requesterMemberId\"}",
    )

    /** Parsed member rows for the People screen; tombstoned rows kept so
     * the UI can grey them out. */
    suspend fun listMembers(vault: MobileVaultInterface): List<MobileMemberInfo> {
        val raw = runCatching { membersList(vault) }.getOrNull() ?: return emptyList()
        val obj = runCatching {
            kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
        }.getOrNull() ?: return emptyList()
        val arr = obj["members"] as? kotlinx.serialization.json.JsonArray
            ?: return emptyList()
        return arr.mapNotNull { el ->
            val o = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
            val id = (o["id"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            val name = (o["display_name"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            if (id != null && name != null) MobileMemberInfo(
                id = id,
                name = name,
                email = o.str("email"),
                role = (o["role"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "editor",
                trust = (o["trust"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "",
                reset = (o["reset"] as? kotlinx.serialization.json.JsonPrimitive)?.content == "true",
                removed = (o["removed"] as? kotlinx.serialization.json.JsonPrimitive)?.content == "true",
                isSelf = (o["is_self"] as? kotlinx.serialization.json.JsonPrimitive)?.content == "true",
                identityPub = (o["identity_signing_pubkey"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "",
            ) else null
        }
    }

    /** One-time reset code handed back to the member (members.reset). */
    data class MobileResetResult(val successorId: String, val resetCode: String)

    /** Stolen-device report (members.replace_device): the one-time
     *  replacement invite plus the cleanup outcome. */
    data class MobileReplaceReport(
        val successor: String,
        val inviteCode: String,
        val collectionsRotated: Int,
        val revokeError: String?,
        val rotationFailed: List<String>,
    )

    /** Offboarding report (members.remove): what was struck and what
     *  could not be — the UI surfaces unstruck seats prominently. */
    data class MobileRemoveReport(
        val removedCount: Int,
        val newEpoch: Long,
        val seatsStruck: List<String>,
        val unstruckSeats: List<String>,
        val newKitPhrase: String? = null,
        val kitReissueFailed: String? = null,
    )

    /** Parse the members.reset response; null on malformed input. */
    fun parseResetResult(raw: String): MobileResetResult? = runCatching {
        val o = kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
        MobileResetResult(
            successorId = (o["successor_id"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "",
            resetCode = (o["reset_code"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "",
        )
    }.getOrNull()

    /** Parse the members.replace_device report; null on malformed input. */
    fun parseReplaceReport(raw: String): MobileReplaceReport? = runCatching {
        val o = kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
        MobileReplaceReport(
            successor = (o["successor"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "",
            inviteCode = (o["invite_code"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "",
            collectionsRotated = (o["collections_rotated"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toIntOrNull() ?: 0,
            revokeError = (o["revoke_error"] as? kotlinx.serialization.json.JsonPrimitive)?.content,
            rotationFailed = (o["rotation_failed"] as? kotlinx.serialization.json.JsonArray)
                ?.mapNotNull { (it as? kotlinx.serialization.json.JsonPrimitive)?.content }
                .orEmpty(),
        )
    }.getOrNull()

    /** Parse the members.remove report; null on malformed input. */
    /** A JSON string field that is absent or JsonNull maps to null. */
    private fun primitiveString(v: kotlinx.serialization.json.JsonElement?): String? =
        (v as? kotlinx.serialization.json.JsonPrimitive)
            ?.takeIf { it !is kotlinx.serialization.json.JsonNull }
            ?.content

    fun parseRemoveReport(raw: String): MobileRemoveReport? = runCatching {
        val o = kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
        fun strList(key: String): List<String> =
            (o[key] as? kotlinx.serialization.json.JsonArray)
                ?.mapNotNull { (it as? kotlinx.serialization.json.JsonPrimitive)?.content }
                .orEmpty()
        MobileRemoveReport(
            removedCount = (o["removed"] as? kotlinx.serialization.json.JsonArray)?.size
                ?: (o["removed"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toIntOrNull()
                ?: 0,
            newEpoch = (o["new_epoch"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull() ?: 0L,
            seatsStruck = strList("seats_struck"),
            unstruckSeats = strList("unstruck_seats"),
            // JsonNull is a JsonPrimitive whose content is "null"; only a
            // real string may reach the kit dialog.
            newKitPhrase = primitiveString(o["new_kit_phrase"]),
            kitReissueFailed = primitiveString(o["kit_reissue_failed"]),
        )
    }.getOrNull()

    /** Parsed queued join introductions for the People screen. */
    suspend fun listJoinRequests(vault: MobileVaultInterface): List<MobileJoinRequest> {
        val raw = runCatching { joinRequestsList(vault) }.getOrNull() ?: return emptyList()
        val obj = runCatching {
            kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
        }.getOrNull() ?: return emptyList()
        val arr = obj["requests"] as? kotlinx.serialization.json.JsonArray
            ?: return emptyList()
        return arr.mapNotNull { el ->
            val o = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
            val reqId = (o["req_id"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            val name = (o["display_name"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            if (reqId != null && name != null) MobileJoinRequest(
                reqId = reqId,
                displayName = name,
                email = o.str("email"),
                secretOk = (o["secret_ok"] as? kotlinx.serialization.json.JsonPrimitive)?.content != "false",
            ) else null
        }
    }

    /** Parsed access asks for the admin inbox; malformed count dropped —
     * the desktop inbox surfaces it, mobile keeps the rows. */
    suspend fun listAccessAsks(vault: MobileVaultInterface): List<MobileAccessAsk> {
        val raw = runCatching { collectionRequestsList(vault) }.getOrNull() ?: return emptyList()
        val obj = runCatching {
            kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
        }.getOrNull() ?: return emptyList()
        val arr = obj["requests"] as? kotlinx.serialization.json.JsonArray
            ?: return emptyList()
        return arr.mapNotNull { el ->
            val o = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
            val rid = (o["request_id"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            val mid = (o["requester_member_id"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            val cid = (o["collection_id"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            if (rid != null && mid != null && cid != null) MobileAccessAsk(
                requestId = rid,
                requesterMemberId = mid,
                requesterName = (o["requester_name"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "",
                collectionId = cid,
                collectionName = (o["collection_name"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "",
                access = (o["access"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "read",
                note = (o["note"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "",
            ) else null
        }
    }

    /** Admin rows with grants inline — ONE bridge call serves both the
     * collection list and every grants editor (review F2: the grants
     * array rides the same admin rows; re-fetching per collection was
     * an N+1 bridge round-trip pattern). */
    suspend fun listCollectionsFull(vault: MobileVaultInterface): List<MobileCollectionFull> {
        val raw = runCatching { collectionsList(vault) }.getOrNull() ?: return emptyList()
        val obj = runCatching {
            kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
        }.getOrNull() ?: return emptyList()
        val arr = obj["collections"] as? kotlinx.serialization.json.JsonArray
            ?: return emptyList()
        return arr.mapNotNull { el ->
            val o = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
            val id = (o["id"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: return@mapNotNull null
            val name = (o["name"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: return@mapNotNull null
            val grants = (o["grants"] as? kotlinx.serialization.json.JsonArray)?.mapNotNull { g ->
                val go = g as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
                val mid = (go["member_id"] as? kotlinx.serialization.json.JsonPrimitive)?.content
                    ?: return@mapNotNull null
                MobileGrantInfo(
                    memberId = mid,
                    access = (go["access"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "read",
                    expiresAt = (go["expires_at"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull(),
                )
            }.orEmpty()
            MobileCollectionFull(
                info = MobileCollectionInfo(
                    id = id,
                    name = name,
                    access = (o["access"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "read",
                ),
                grants = grants,
            )
        }
    }
// ── Slice B: provider onboarding (plan §4) ──

    /** Start an RFC 8628 device-flow session; poll via [MobileDeviceFlow.poll]. */
    suspend fun startDeviceFlow(
        provider: MobileProvider,
        config: MobileProviderConfig = MobileProviderConfig(null, null),
    ): MobileDeviceFlow = uniffiStartDeviceFlow(provider, config)

    /** Start a web-OAuth sign-in (GitHub): returns the URL to open in the
     * phone's browser; the redirect lands on the in-process listener. */
    suspend fun webOauthStart(
        provider: MobileProvider,
        config: MobileProviderConfig = MobileProviderConfig(null, null),
    ): String = uniffiWebOauthStart(provider, config)

    /** Poll a web-OAuth session: raw status JSON
     * `{"status":"pending"|"success"|"error", ...}`. */
    suspend fun webOauthStatus(provider: MobileProvider): String =
        uniffiWebOauthStatus(provider)

    /** Connect with a personal access token (Codeberg default; works for all). */
    suspend fun connectPat(
        provider: MobileProvider,
        token: String,
        config: MobileProviderConfig = MobileProviderConfig(null, null),
    ) = uniffiConnectPat(provider, token, config)

    /** G16: create-or-reuse this vault's private repo on the connected
     * provider and wire it as the sync remote (first push included).
     * Returns {status, repo, provider}. Vault must be unlocked; a blank
     * [cloneUrl] lets the core create or reuse the repo by name. */
    suspend fun setupSync(
        vault: MobileVaultInterface,
        provider: MobileProvider,
        repoName: String,
        cloneUrl: String? = null,
    ): String = vault.setupSync(provider, repoName, cloneUrl)

    /** Custom remote: wire a user-supplied URL; credentials ride the
     *  device-local files stored via gitCredentialsSet. */
    suspend fun setupSyncCustom(vault: MobileVaultInterface, cloneUrl: String): String =
        vault.setupSyncCustom(cloneUrl)

    /** Local folder sync (ADR 0112): bare repo inside a SAF/iCloud mirror. */
    suspend fun setupSyncFolder(vault: MobileVaultInterface, folderPath: String): String =
        vault.setupSyncFolder(folderPath)

    /** P2P sync (ADR 0113): status, enable, disable, and peer sync. */
    suspend fun p2pStatus(vault: MobileVaultInterface): String = vault.p2pStatus()
    suspend fun p2pEnable(vault: MobileVaultInterface): String = vault.p2pEnable()
    suspend fun p2pDisable(vault: MobileVaultInterface) = vault.p2pDisable()
    suspend fun p2pSync(vault: MobileVaultInterface, peerNodeId: String): String = vault.p2pSync(peerNodeId)

    /** Store the custom remote's credentials (device-local, 0600). */
    suspend fun gitCredentialsSet(vault: MobileVaultInterface, payload: String): String =
        vault.gitCredentialsSet(payload)

    /** Test a remote URL with optional credentials; structured result. */
    suspend fun gitProbe(url: String, credentialsJson: String?): String =
        uniffiGitProbe(url, credentialsJson ?: "")

    /** Bless a daemon-observed SSH host key by attempt id. */
    suspend fun gitHostkeyTrust(attemptId: String): String =
        uniffiGitHostkeyTrust(attemptId)

    /** Repos that look like Baluard vaults on the connected account. */
    suspend fun listVaultRepos(provider: MobileProvider): List<MobileRepo> =
        uniffiListVaultRepos(provider)

    /** Clone a vault repo to [localPath]. Cancel via the returned job. */
    suspend fun cloneVaultStart(
        provider: MobileProvider,
        cloneUrl: String,
        localPath: String,
    ): MobileCloneJob = uniffiCloneVaultStart(provider, cloneUrl, localPath)

    /** Clone a custom Git remote to [localPath] with optional request-time credentials. */
    suspend fun cloneVaultStartCustom(
        cloneUrl: String,
        localPath: String,
        credentialsJson: String?,
    ): MobileCloneJob = uniffiCloneVaultStartCustom(cloneUrl, localPath, credentialsJson)

    /**
     * Enroll this device into an existing vault clone with the 24-word
     * recovery phrase (plan §2.4: clone -> enroll -> unlock). Returns the
     * vault already unlocked.
     */
    suspend fun enrollDeviceWithPhrase(
        vaultPath: String,
        masterPassword: String,
        recoveryPhrase: String,
        deviceName: String,
    ): MobileVault = uniffiEnrollDeviceWithPhrase(vaultPath, masterPassword, recoveryPhrase, deviceName)

    /** Persist the vault auto-lock timeout token. */
    suspend fun setVaultTimeout(vault: MobileVaultInterface, token: String) {
        vault.setSettings("""{"vault_timeout": "$token"}""")
    }

    /** Import entries from an external password manager (G2). Returns the
     * daemon-shaped summary JSON {imported, skipped, folders_created, errors}. */
    suspend fun importData(vault: MobileVaultInterface, format: String, data: ByteArray): String =
        vault.importData(format, data)

    /** Export every entry as UNENCRYPTED Bitwarden JSON/CSV (G2). */
    suspend fun exportData(vault: MobileVaultInterface, format: String): String =
        vault.exportData(format)

    /** Master-password re-prompt verification (G18): opens a temporary
     * handle and actually checks the password (unlock() short-circuits Ok
     * on an already-unlocked vault and would accept anything). Throws on
     * wrong password; returns the daemon's grant expiry (unix seconds). */
    suspend fun repromptVerify(vault: MobileVaultInterface, masterPassword: String): ULong =
        vault.repromptVerify(masterPassword)

    // ── Security lifecycle (G3/G5/G6) ──

    /** Rotate the recovery phrase (D74). New 24-word JSON {phrase} out;
     * flipped Spaces refuse (use the kit). */
    suspend fun rotateRecoveryPhrase(vault: MobileVaultInterface, oldPassword: String): String =
        vault.rotateRecoveryPhrase(oldPassword)

    /** Fleet snapshot JSON: {devices: [...], total}. */
    suspend fun devicesList(vault: MobileVaultInterface): String =
        vault.devicesList()

    /** Revoke another device and rekey (heavy; busy-state the caller). */
    suspend fun deviceRevoke(vault: MobileVaultInterface, deviceId: String): String =
        vault.deviceRevoke(deviceId)

    /** Kit status JSON {enabled}. */
    suspend fun spaceKitStatus(vault: MobileVaultInterface): String =
        vault.spaceKitStatus()

    /** Enable the kit; {phrase} out, shown exactly once. May arm the
     * fixed-threshold approval (surfaces in the pending asks list). */
    suspend fun spaceKitEnable(vault: MobileVaultInterface): String =
        vault.spaceKitEnable()

    /** Disable the kit; {removed} out. May arm the approval. */
    suspend fun spaceKitDisable(vault: MobileVaultInterface): String =
        vault.spaceKitDisable()

    // ── G13: user groups ──

    /** Groups with member ids. */
    suspend fun listGroups(vault: MobileVaultInterface): List<MobileGroupInfo> {
        val raw = runCatching { vault.groupsList() }.getOrNull() ?: return emptyList()
        val obj = runCatching {
            kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
        }.getOrNull() ?: return emptyList()
        val arr = obj["groups"] as? kotlinx.serialization.json.JsonArray ?: return emptyList()
        return arr.mapNotNull { el ->
            val o = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
            val id = (o["id"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            val name = (o["name"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            if (id != null && name != null) MobileGroupInfo(
                id = id,
                name = name,
                memberIds = ((o["members"] ?: kotlinx.serialization.json.JsonArray(emptyList())) as? kotlinx.serialization.json.JsonArray).orEmpty()
                    .mapNotNull { m -> (m as? kotlinx.serialization.json.JsonPrimitive)?.content },
            ) else null
        }
    }

    /** Create a group; returns the new id ("" on failure). */
    suspend fun groupCreate(vault: MobileVaultInterface, name: String): String {
        val raw = vault.groupCreate("""{"name":${kotlinx.serialization.json.JsonPrimitive(name)}}""")
        return runCatching {
            (kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject["id"]
                as? kotlinx.serialization.json.JsonPrimitive)?.content ?: ""
        }.getOrDefault("")
    }

    suspend fun groupRename(vault: MobileVaultInterface, id: String, name: String) =
        vault.groupRename("""{"id":"$id","name":${kotlinx.serialization.json.JsonPrimitive(name)}}""")

    suspend fun groupDelete(vault: MobileVaultInterface, id: String) =
        vault.groupDelete("""{"id":"$id"}""")

    suspend fun groupMemberAdd(vault: MobileVaultInterface, id: String, memberId: String) =
        vault.groupMemberAdd("""{"id":"$id","member_id":"$memberId"}""")

    suspend fun groupMemberRemove(vault: MobileVaultInterface, id: String, memberId: String) =
        vault.groupMemberRemove("""{"id":"$id","member_id":"$memberId"}""")

    // ── G19: password health ──

    /** Decrypting pass over the whole vault; busy-state the caller. */
    suspend fun healthReport(vault: MobileVaultInterface): MobileHealthReport {
        val raw = vault.healthReport()
        val obj = kotlinx.serialization.json.Json.parseToJsonElement(raw).jsonObject
        val pick: (String) -> List<MobileHealthFinding> = { key ->
            (obj[key] as? kotlinx.serialization.json.JsonArray).orEmpty().mapNotNull { el ->
                val e = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
                MobileHealthFinding(
                    cipherId = (e["cipher_id"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "",
                    name = (e["name"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "",
                    reason = (e["reason"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "",
                    kind = (e["kind"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "",
                    n = (e["n"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull(),
                )
            }
        }
        return MobileHealthReport(weak = pick("weak"), reused = pick("reused"), old = pick("old"))
    }

    // ── G21: vault avatar ──

    /** Base64 avatar ("" when none). */
    suspend fun avatarGet(vault: MobileVaultInterface): String = vault.avatarGet()

    /** Set (b64 + ext from the whitelist) or remove (b64 empty). */
    suspend fun avatarSet(vault: MobileVaultInterface, b64: String, ext: String) {
        if (b64.isEmpty()) {
            vault.avatarSet("""{"data":"","ext":"png"}""")
        } else {
            vault.avatarSet("""{"data":"$b64","ext":"$ext"}""")
        }
    }

    /** Pre-unlock kit recovery on a fresh device. Returns the device id.
     * Calls the top-level FFI free function by qualified name (same-name
     * member would recurse). */
    suspend fun recoverKitForPath(vaultPath: String, phrase: String, newPassword: String, deviceName: String): String =
        app.baluard.mobile.recoverKitForPath(vaultPath, phrase, newPassword, deviceName)

    /** One-shot shared package (S2 IS-3): imports the entry. b64 in,
     * import-summary JSON out. */
    suspend fun importSharedPackage(vault: MobileVaultInterface, packageB64: String): String =
        vault.importSharedPackage(packageB64)

    /** Contact-key reveal (S2 IS-6): view-only, nothing added.
     * b64 in, OpenedReveal JSON out. */
    suspend fun openSharedContact(vault: MobileVaultInterface, revealB64: String): String =
        vault.openSharedContact(revealB64)

    /** Export half of the share round trip: seal one of this vault's
     * logins into a passphrase-guest .baluard-share file. Returns the
     * file's base64 and the passphrase that opens it (voice only). */
    suspend fun exportGuestReveal(
        vault: MobileVaultInterface,
        cipherId: String,
        expiresAt: Long,
        includeTotp: Boolean,
    ): Pair<String, String> {
        val res = vault.exportGuestReveal(cipherId, expiresAt.toULong(), includeTotp)
        val obj = Json.parseToJsonElement(res).jsonObject
        return Pair(
            obj["reveal"]!!.jsonPrimitive.content,
            obj["passphrase"]!!.jsonPrimitive.content,
        )
    }

    companion object {
        const val DEFAULT_VAULT_TIMEOUT = "15m"

        fun parseMyContactCard(raw: String): Pair<String, String>? {
            val obj = runCatching { Json.parseToJsonElement(raw).jsonObject }.getOrNull() ?: return null
            val card = obj.str("card")?.takeIf { it.isNotEmpty() } ?: return null
            val code = obj.str("verification_code").orEmpty()
            return card to code
        }

        fun parseContacts(raw: String): List<MobileContactRow> {
            val obj = runCatching { Json.parseToJsonElement(raw).jsonObject }.getOrNull() ?: return emptyList()
            val arr = obj["contacts"] as? kotlinx.serialization.json.JsonArray ?: return emptyList()
            return arr.mapNotNull { el ->
                val row = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
                val pub = row.str("identity_signing_pubkey") ?: return@mapNotNull null
                MobileContactRow(
                    displayName = row.str("display_name") ?: pub.take(12),
                    identitySigningPubkey = pub,
                    hasWrapKey = row["has_wrap_key"]?.jsonPrimitive?.booleanOrNull == true,
                    trust = row.str("trust") ?: "channel",
                    verificationCode = row.str("verification_code").orEmpty(),
                )
            }
        }

        fun parseOwnerOutboxes(raw: String): List<MobileOwnerOutbox> {
            val arr = runCatching { Json.parseToJsonElement(raw).jsonArray }.getOrNull() ?: return emptyList()
            return arr.mapNotNull { el ->
                val obj = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
                val id = obj.str("outbox_id") ?: return@mapNotNull null
                val path = obj.str("path") ?: return@mapNotNull null
                val recipient = obj.str("recipient_signing_pub").orEmpty()
                val published = (obj["published"] as? kotlinx.serialization.json.JsonArray)
                    .orEmpty()
                    .mapNotNull { p -> (p as? kotlinx.serialization.json.JsonObject)?.str("cipher_id") }
                MobileOwnerOutbox(
                    outboxId = id,
                    path = path,
                    recipientSigningPub = recipient,
                    publishedCipherIds = published,
                )
            }
        }

        private fun parseOutboxLinkObj(obj: kotlinx.serialization.json.JsonObject): MobileOutboxLink? {
            val id = obj.str("outbox_id") ?: return null
            val path = obj.str("path") ?: return null
            return MobileOutboxLink(
                outboxId = id,
                path = path,
                ownerName = obj.str("owner_name").orEmpty(),
                ownerVaultId = obj.str("owner_vault_id").orEmpty(),
            )
        }

        fun parseOutboxLinks(raw: String): List<MobileOutboxLink> {
            val arr = runCatching { Json.parseToJsonElement(raw).jsonArray }.getOrNull() ?: return emptyList()
            return arr.mapNotNull { el ->
                (el as? kotlinx.serialization.json.JsonObject)?.let(::parseOutboxLinkObj)
            }
        }

        private fun parseOutboxEntryObj(obj: kotlinx.serialization.json.JsonObject): MobileOutboxEntry? {
            val cipherId = obj.str("cipher_id") ?: return null
            val item = obj["item"] as? kotlinx.serialization.json.JsonObject
            val kind = item?.get("kind") as? kotlinx.serialization.json.JsonObject
            val kindType = kind?.str("type")
            val data = kind?.get("data") as? kotlinx.serialization.json.JsonObject
            val name = obj.str("name") ?: item?.str("name") ?: data?.str("name") ?: ""
            val loginData = if (kindType == "login") data else null
            return MobileOutboxEntry(
                cipherId = cipherId,
                senderName = obj.str("sender_name").orEmpty(),
                updatedAt = obj["updated_at"]?.jsonPrimitive?.longOrNull ?: 0L,
                name = name,
                username = loginData?.str("username")?.takeIf { it.isNotEmpty() },
                password = loginData?.str("password")?.takeIf { it.isNotEmpty() },
                notes = item?.str("notes")?.takeIf { it.isNotEmpty() },
            )
        }

        fun parseOutboxEntries(raw: String): List<MobileOutboxEntry> {
            val arr = runCatching { Json.parseToJsonElement(raw).jsonArray }.getOrNull() ?: return emptyList()
            return arr.mapNotNull { el ->
                (el as? kotlinx.serialization.json.JsonObject)?.let(::parseOutboxEntryObj)
            }
        }

        fun parseOutboxResyncCommittedCount(raw: String): Int {
            val arr = runCatching { Json.parseToJsonElement(raw).jsonArray }.getOrNull() ?: return 0
            return arr.count { el ->
                (el as? kotlinx.serialization.json.JsonObject)
                    ?.get("committed")?.jsonPrimitive?.booleanOrNull == true
            }
        }

        /** Auto-lock presets (mirrors baluard-core VaultTimeout wire tokens). */
        val vaultTimeoutPresets = listOf(
            VaultTimeoutPreset("immediately", 0L, "settings.autoLock.immediately"),
            VaultTimeoutPreset("1m", 1L, "settings.autoLock.1m"),
            VaultTimeoutPreset("5m", 5L, "settings.autoLock.5m"),
            VaultTimeoutPreset("10m", 10L, "settings.autoLock.10m"),
            VaultTimeoutPreset("15m", 15L, "settings.autoLock.15m"),
            VaultTimeoutPreset("30m", 30L, "settings.autoLock.30m"),
            VaultTimeoutPreset("1h", 60L, "settings.autoLock.1h"),
            VaultTimeoutPreset("4h", 240L, "settings.autoLock.4h"),
            VaultTimeoutPreset("on_app_exit", null, "settings.autoLock.onAppExit"),
        )
    }
}

/** Vault auto-lock preset (wire token + minutes + i18n label key). */
data class VaultTimeoutPreset(
    val token: String,
    val minutes: Long?,
    val labelKey: String,
)

/** Minutes for a token; null = never auto-lock (on_app_exit). */
fun vaultTimeoutMinutes(token: String): Long? =
    VaultRepository.vaultTimeoutPresets.firstOrNull { it.token == token }?.minutes

/** Helper: read + normalize the vault auto-lock timeout token. */
suspend fun vaultTimeoutToken(vault: MobileVaultInterface): String {
    val json = runCatching { vault.getSettings() }.getOrNull()
        ?: return VaultRepository.DEFAULT_VAULT_TIMEOUT
    val raw = runCatching {
        kotlinx.serialization.json.Json.parseToJsonElement(json)
            .jsonObject["vault_timeout"]?.jsonPrimitive?.content
    }.getOrNull()
    return VaultRepository.vaultTimeoutPresets
        .firstOrNull { it.token == raw?.trim()?.lowercase() }?.token
        ?: VaultRepository.DEFAULT_VAULT_TIMEOUT
}


/** i18n label key for a timeout token. */
fun vaultTimeoutLabel(token: String): String =
    VaultRepository.vaultTimeoutPresets.firstOrNull { it.token == token }?.labelKey
        ?: "settings.autoLock.15m"

data class AttachmentDownloadResult(
    val filename: String,
    val mimeType: String,
    val bytes: ByteArray,
)

data class AttachmentLineStatus(
    val tip: String?,
    val rewritten: Boolean,
    val foreign: Boolean,
    val rewriteSigned: Boolean?,
    val compactionDevice: String?,
    val compactionReclaimed: Long?,
    val compactionBytes: Long?,
)

data class AttachmentCompactReport(
    val reclaimed: Long,
    val reclaimedBytes: Long,
    val kept: Long,
)

data class MsgBoardStatus(
    val tip: String?,
    val rewritten: Boolean,
    val foreign: Boolean,
    val rewriteSigned: Boolean?,
    val compactionDevice: String?,
    val compactionEntries: Long?,
)

data class AttachmentResolveReport(
    val discarded: Long,
)

data class MobileStandaloneRequest(
    val reqId: String,
    val epoch: Long,
    val expiresInSecs: Long,
)

data class MobileStandaloneRequestsState(
    val canApprove: Boolean,
    val requests: List<MobileStandaloneRequest>,
)
