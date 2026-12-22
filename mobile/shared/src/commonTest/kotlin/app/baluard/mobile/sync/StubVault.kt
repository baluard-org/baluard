package app.baluard.mobile.sync

import app.baluard.mobile.MobileCipherMeta
import app.baluard.mobile.MobileCatalogInput
import app.baluard.mobile.MobileSyncStatus
import app.baluard.mobile.MobileProvider
import app.baluard.mobile.MobileVaultInterface
import app.baluard.mobile.SyncPullOutcome
import app.baluard.mobile.MobileHardwareTransport

/**
 * In-memory [MobileVaultInterface] stub for commonTest. Every method records
 * the call; bodies error only if a test accidentally touches an unset field.
 */
open class StubVault(
    var pendingConflictJson: String = """{"pending":false}""",
    var resolveResultJson: String = """{"resolved":true,"remaining":0}""",
    var shouldLock: Boolean = false,
) : MobileVaultInterface {
    val calls = mutableListOf<String>()

    open override suspend fun getPendingConflictDetails(): String {
        calls += "getPendingConflictDetails"
        return pendingConflictJson
    }

    open override suspend fun resolveConflict(verdict: String): String {
        calls += "resolveConflict:$verdict"
        return resolveResultJson
    }

    // ADR 0125 conversion: records the payload, replays the configured
    // report; null (the default) raises the daemon's key-target refusal so
    // error-path tests see a plain-language message.
    var lastConvertPayload: String? = null
    open var convertReport: String? = null
    override suspend fun `convertCipher`(payload: String): String {
        calls += "convertCipher"
        lastConvertPayload = payload
        return convertReport ?: error("cannot convert into SSH key: an empty key is useless")
    }

    override suspend fun nudgeAfterTrackedMutation() {
        calls += "nudgeAfterTrackedMutation"
    }

    override suspend fun resolveConflictKeepBoth(): String {
        calls += "resolveConflictKeepBoth"
        return resolveResultJson
    }

    override suspend fun autofillQuery(target: String): String {
        calls += "autofillQuery"
        return "[]"
    }

    override suspend fun attachUpload(payload: String): String {
        calls += "attachUpload"
        return "{}"
    }

    override suspend fun attachDownload(payload: String): String {
        calls += "attachDownload"
        return "{}"
    }

    override suspend fun attachDelete(payload: String): String {
        calls += "attachDelete"
        return "{}"
    }

    override suspend fun attachCompact(payload: String): String {
        calls += "attachCompact"
        return "{}"
    }

    override suspend fun attachStatus(): String {
        calls += "attachStatus"
        return "{}"
    }

    override suspend fun attachResolve(): String {
        calls += "attachResolve"
        return "{}"
    }

    override suspend fun attachAck(tip: String): String {
        calls += "attachAck"
        return "{}"
    }

    override suspend fun msgBoardStatus(): String {
        calls += "msgBoardStatus"
        return "{}"
    }

    override suspend fun msgBoardAck(tip: String): String {
        calls += "msgBoardAck"
        return "{}"
    }

    override suspend fun autofillAppTrust(packageName: String, domain: String) {
        calls += "autofillAppTrust"
    }

    override suspend fun autofillAppReject(packageName: String, domain: String) {
        calls += "autofillAppReject"
    }

    override suspend fun autofillAddUri(id: String, uri: String): Boolean {
        calls += "autofillAddUri"
        return true
    }

    override suspend fun shouldAutoLock(): Boolean {
        calls += "shouldAutoLock"
        return shouldLock
    }

    override suspend fun syncOnUnlock() { calls += "syncOnUnlock" }
    override suspend fun syncOnMutation() { calls += "syncOnMutation" }
    override suspend fun syncOnForeground() { calls += "syncOnForeground" }

    override suspend fun sshGenerateKey(keyType: String): String {
        calls += "sshGenerateKey:$keyType"
        return """{"public_key":"ssh-ed25519 AAAA","fingerprint":"SHA256:test","private_key":"-----BEGIN"}"""
    }

    override suspend fun fetchFavicon(payload: String): String {
        calls += "fetchFavicon:$payload"
        return ""
    }
    override suspend fun faviconBackfillStart(): String {
        calls += "faviconBackfillStart"
        return """{"running":false,"finished":false,"total":0,"done":0,"fetched":0,"skipped":0,"error":null}"""
    }
    override fun faviconBackfillStatus(): String {
        calls += "faviconBackfillStatus"
        return """{"running":false,"finished":false,"total":0,"done":0,"fetched":0,"skipped":0,"error":null}"""
    }
    override fun faviconBackfillCancel() { calls += "faviconBackfillCancel" }
    override suspend fun vaultDiagnostics(): kotlin.String {
        calls += "vaultDiagnostics"
        return """{"verdict":"no_remote","vaultId":"stub","deviceId":"stubdevice","autosync":{"active":false,"state":"idle","last_sync":null,"pending":0,"conflicts_resolved":0,"access_denied_streak":0},"hasRemote":false,"remoteHost":null,"branch":"main","headOid":null,"headAt":null,"upstreamOid":null,"upstreamAt":null,"ahead":null,"behind":null,"staged":0,"unstaged":0,"commits":[],"entries":0,"folders":0,"tags":0,"totp":0,"archived":0,"trashed":0,"locked":false,"coreVersion":"0.8.1","formatVersion":2,"os":"android","arch":"aarch64","osVersion":null,"headCiphers":0,"headTrash":0,"kitSignerFile":false,"lastError":null,"lastErrorAt":null,"report":"stub report"}"""
    }
    override suspend fun syncOnBackground() { calls += "syncOnBackground" }

    override suspend fun hardwareStatus(platformCapable: Boolean): String =
        """{"capable":$platformCapable,"enabled":false,"backend":"fido2","interaction":"per-use"}"""
    override suspend fun hardwareEnable(transport: MobileHardwareTransport): String = err()
    override suspend fun hardwareDisable(transport: MobileHardwareTransport): String = err()
    override suspend fun unlockWithSecurityKey(
        masterPassword: String,
        transport: MobileHardwareTransport,
    ) = err()
    override suspend fun unlockWithSecurityKeyAndKek(
        kek: ByteArray,
        transport: MobileHardwareTransport,
    ) = err()
    override suspend fun syncPullNow(): SyncPullOutcome {
        calls += "syncPullNow"
        return SyncPullOutcome(tag = "pulled", detail = null)
    }
    override suspend fun `syncNow`(): SyncPullOutcome {
        calls += "syncNow"
        return SyncPullOutcome(tag = "up_to_date", detail = null)
    }
    override suspend fun syncOfflineTick() { calls += "syncOfflineTick" }
    override suspend fun archiveCipher(id: String) { calls += "archiveCipher" }
    override suspend fun unarchiveCipher(id: String) { calls += "unarchiveCipher" }
    override suspend fun restoreCipher(id: String) { calls += "restoreCipher" }
    override suspend fun deviceId(): String = "stub-device"
override suspend fun setAutosyncAllowed(allowed: Boolean) { calls += "setAutosyncAllowed:$allowed" }
    override suspend fun setNudgePolicy(syncAfterChange: Boolean, wifiOnly: Boolean, networkMetered: Boolean) {
        calls += "setNudgePolicy:$syncAfterChange:$wifiOnly:$networkMetered"
    }

    override suspend fun activateAutosyncAfterRemote() {
        calls += "activateAutosyncAfterRemote"
    }
    override suspend fun listArchivedCiphers(): List<MobileCipherMeta> = err()
    override suspend fun listTotpCiphers(): List<MobileCipherMeta> = err()
    override suspend fun listTrashCiphers(): List<MobileCipherMeta> = err()
    override suspend fun syncStatus(): MobileSyncStatus {
        calls += "syncStatus"
        return MobileSyncStatus(active = true, state = "idle", lastSync = null, pending = 0u)
    }

    // ── Unused by these tests: fail loudly if reached. ──────────────────────
    override suspend fun addCipher(payload: String): String = err()
    override suspend fun createFolder(payload: String): String = err()
    override suspend fun createTag(name: String): String = err()
    override suspend fun deleteCipher(id: String) = err()
    override suspend fun deleteFolder(id: String) = err()
    override suspend fun deleteTag(name: String): String = err()
    override suspend fun deviceName(): String = err()
    override suspend fun generatorHistoryAdd(payload: String): String = err()
    override suspend fun generatorHistoryClear() = err()
    override suspend fun generatorHistoryList(): String = err()
    override suspend fun getCipher(id: String, decrypt: Boolean): String = err()
    override suspend fun getSettings(): String = err()
    override suspend fun isUnlocked(): Boolean = err()
    override suspend fun listCiphers(): List<MobileCipherMeta> = err()
    override suspend fun listFolders(): String = err()
    override suspend fun listTags(): String = err()
    override suspend fun lock() = err()
    override suspend fun renameFolder(payload: String) = err()
    override suspend fun setCollection(cipherId: String, collectionId: String?) = err()
    override suspend fun setSettings(payload: String) = err()
    override suspend fun totpCode(id: String): String = err()
    override suspend fun unlock(masterPassword: String) = err()
    override suspend fun unlockWithKek(kek: ByteArray) = err()
    override suspend fun updateCipher(payload: String) = err()
    override suspend fun vaultId(): String = err()

    private fun err(): Nothing = error("StubVault: unexpected call")
    // §4.8-6 sharing surfaces: the stubs never exercise them; bodies
    // mirror the err() discipline so an accidental touch fails loudly.
    override suspend fun `collectionCatalogList`(): String = err()
    // §4.8-7 admin surfaces: same err() discipline.
    override suspend fun `collectionGrant`(payload: String): String = err()
    override suspend fun `collectionRevoke`(payload: String): String = err()
    override suspend fun `joinRequestsStage`(payload: String): String = err()
    override suspend fun `joinRequestsApprove`(payload: String): String = err()
    override suspend fun `joinRequestsDeny`(payload: String): String = err()
    override suspend fun `joinRequestsList`(): String = err()
    override suspend fun `memberInvite`(payload: String): String = err()
    override suspend fun `membersList`(): String = err()
    // §4.8-8 offboarding surfaces: same err() discipline.
    override suspend fun `memberReset`(memberId: String): String = err()
    override suspend fun `memberReplaceDevice`(memberId: String, revokeDevice: Boolean): String = err()
    override suspend fun `memberTransfer`(memberId: String): String = err()
    override suspend fun `memberClaim`(memberId: String): String = err()
    override suspend fun `memberRemove`(memberIds: List<String>, offlineOverride: Boolean): String = err()
    override suspend fun `memberLeaveFile`(): String = err()
    override suspend fun `memberSetRole`(`memberId`: kotlin.String, `role`: kotlin.String): String = err()
    override suspend fun `contactsList`(): String = err()
    // G10 passkey provider surfaces: same err() discipline.
    override suspend fun `passkeyProviderRegister`(requestJson: kotlin.String, origin: kotlin.String, clientDataJson: kotlin.String?, clientDataHash: kotlin.String?, userVerified: kotlin.Boolean): String = err()
    override suspend fun `passkeyProviderAssert`(requestJson: kotlin.String, origin: kotlin.String, credentialId: kotlin.String, clientDataJson: kotlin.String?, clientDataHash: kotlin.String?, userVerified: kotlin.Boolean): String = err()
    override suspend fun `passkeyStoreRegistered`(ceremonyId: kotlin.String, cipherId: kotlin.String?, newLogin: kotlin.String?): String = err()
    override suspend fun `passkeyConsumeAssertion`(ceremonyId: kotlin.String): String = err()
    override suspend fun `myContactCard`(): String = err()
    override suspend fun `contactImportCard`(card: kotlin.String): String = err()
    override suspend fun `contactMarkVerified`(pubkey: kotlin.String): String = err()
    override suspend fun `contactRemove`(pubkey: kotlin.String): String = err()
    override suspend fun `memberLeaveList`(): String = err()
    override suspend fun `memberLeaveApprove`(memberId: String, offlineOverride: Boolean): String = err()
    // §4.8-9 collection CRUD: same err() discipline.
    override suspend fun `collectionCreate`(name: String): String = err()
    override suspend fun `collectionRename`(id: String, name: String): String = err()
    override suspend fun `collectionDelete`(id: String): String = err()
    override suspend fun `collectionCatalogSet`(entries: List<MobileCatalogInput>): String = err()
    override suspend fun `isAdminDevice`(): Boolean = err()
override suspend fun `myRole`(): String = err()
    override suspend fun `noticesList`(`refreshTransport`: Boolean): String = err()
    override suspend fun `activityEvents`(`limit`: ULong): String = err()
    override suspend fun `activityRefusals`(`limit`: ULong): String = err()
    override suspend fun `spaceSettingsGet`(): String = err()
    override suspend fun `spaceSettingsSet`(
        `inviteAuthority`: String?,
        `allowViewerExport`: Boolean?,
        `guestEnabled`: Boolean?,
        `trashPolicy`: String?,
        `joinApproval`: String?,
        `quorumAdminOps`: ULong?,
        `collectionCreateAuthority`: String?,
    ): Unit = err()
    override suspend fun `approvalsList`(): String = err()
    override suspend fun `policiesList`(): String = err()
    override suspend fun `spaceStatus`(): String = err()
    override suspend fun `spacePrepare`(): String = err()
    override suspend fun `spaceFlip`(): String = err()
    override suspend fun `spaceConvertFamily`(): String = err()
    override suspend fun `collectionRequestAccess`(payload: String): String = err()
    override suspend fun `collectionRequestsApprove`(payload: String): String = err()
    override suspend fun `collectionRequestsDeny`(payload: String): String = err()
    override suspend fun `collectionRequestsList`(): String = err()
    override suspend fun `collectionRequestsMine`(): String = err()
    override suspend fun `collectionRequestsWithdraw`(payload: String): String = err()
    override suspend fun `collectionsList`(): String = err()
    override suspend fun `joinIntroduce`(code: String, password: String, deviceName: String, email: String?): String = err()
    override suspend fun `joinPoll`(): String = err()

    // G2/G18 surfaces: the stub's tests never touch these; error on
    // accidental use like every other unset method.
    override suspend fun `importData`(format: String, data: ByteArray): String = err()
    override suspend fun `exportData`(format: String): String = err()
    override suspend fun `exportEncryptedBackup`(passphrase: String): app.baluard.mobile.EncryptedBackup = err()
    override suspend fun `importEncryptedBackup`(passphrase: String, container: kotlin.ByteArray): String = err()
    override suspend fun `repromptVerify`(masterPassword: String): ULong = err()
    override suspend fun `importSharedPackage`(packageB64: String): String = err()
    override suspend fun `openSharedContact`(revealB64: String): String = err()
    override suspend fun `exportGuestReveal`(cipherId: String, expiresAt: ULong, includeTotp: Boolean): String = err()
    override suspend fun `rotateRecoveryPhrase`(oldPassword: String): String = err()
    // G13/G19/G21: groups, health, avatar — never exercised by stubs.
    override suspend fun `groupsList`(): String = err()
    override suspend fun `groupCreate`(payload: String): String = err()
    override suspend fun `groupRename`(payload: String): String = err()
    override suspend fun `groupDelete`(payload: String): String = err()
    override suspend fun `groupMemberAdd`(payload: String): String = err()
    override suspend fun `groupMemberRemove`(payload: String): String = err()
    override suspend fun `healthReport`(): String = err()
    override suspend fun `avatarGet`(): String = err()
    override suspend fun `avatarSet`(payload: String) = err()

    // G16: provider sync setup — the stub never exercises it.
    override suspend fun `setupSync`(
        provider: MobileProvider,
        repoName: String,
        cloneUrl: String?,
    ): String = err()

    // Custom-remote credential surfaces — the stub never exercises them.
    override suspend fun `gitCredentialsSet`(payload: String): String = err()
    override suspend fun `gitRemoteUrl`(): String = err()
    override suspend fun `setupSyncCustom`(cloneUrl: String): String = err()
    override suspend fun `setupSyncFolder`(folderPath: String): String = err()
    override suspend fun `p2pStatus`(): String = "{\"enabled\":false,\"running\":false}"
    override suspend fun `p2pEnable`(): String = err()
    override suspend fun `p2pDisable`() {}
    override suspend fun `p2pSync`(peerNodeId: String): String = err()
    override suspend fun `devicesList`(): String = err()
    override suspend fun `deviceRevoke`(deviceId: String): String = err()
    override suspend fun `spaceKitStatus`(): String = err()
    override suspend fun `spaceKitEnable`(): String = err()
    override suspend fun `spaceKitDisable`(): String = err()
    override suspend fun `outboxPublish`(outboxPath: String, cipherId: String, contactPubkey: String): String = err()
    override suspend fun `outboxUnpublish`(outboxPath: String, cipherId: String): String = err()
    override suspend fun `outboxRevoke`(outboxPath: String) = err()
    override suspend fun `outboxList`(): String = err()
    override suspend fun `outboxLink`(outboxPath: String): String = err()
    override suspend fun `outboxLinks`(): String = err()
    override suspend fun `outboxForget`(outboxId: String) = err()
    override suspend fun `outboxRead`(outboxId: String, cipherId: String): String = err()
    override suspend fun `outboxEntries`(outboxId: String): String = err()
    override suspend fun `outboxResync`(): String = err()
    override suspend fun `standaloneRequests`(): String = err()
    override suspend fun `approveStandalone`(code: String, password: String): String = err()
    override suspend fun `denyStandalone`(reqId: String, epoch: ULong): String = err()
    override suspend fun `enrollRequests`(): String = err()
    override suspend fun `approveEnroll`(code: String, password: String): String = err()
    override suspend fun `denyEnroll`(reqId: String, epoch: ULong): String = err()
    override suspend fun `beginRemoteEnroll`(password: String, deviceName: String): String = err()
    override suspend fun `pollRemoteEnroll`(): String = err()
    override suspend fun `cancelRemoteEnroll`(): String = err()
}
