package app.baluard.mobile

import android.content.Intent
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import androidx.credentials.CreatePublicKeyCredentialResponse
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import androidx.credentials.GetCredentialResponse
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.provider.PendingIntentHandler
import app.baluard.mobile.autofill.AutofillSaveToken
import app.baluard.mobile.passkeys.OriginValidator
import app.baluard.mobile.passkeys.PasskeyRequest
import app.baluard.mobile.passkeys.PasskeyRequestManager
import app.baluard.mobile.passkeys.PasskeyUiRequest
import app.baluard.mobile.passkeys.UnlockReturnLeg
import app.baluard.mobile.platform.AppContextHolder
import app.baluard.mobile.platform.AutofillSavePrefill
import app.baluard.mobile.ui.App
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId

/**
 * FragmentActivity (not plain ComponentActivity): BiometricPrompt's
 * CryptoObject ceremony needs a FragmentActivity host (B5 quick unlock).
 *
 * launchMode="singleTask": autofill save prompts (Phase 6 P4) land here as
 * onNewIntent instead of stacking duplicate app instances.
 */
class MainActivity : FragmentActivity() {

    /** Captured login from the autofill save prompt, until the editor seeds. */
    private var autofillSavePrefill by mutableStateOf<AutofillSavePrefill?>(null)

    /** Autofill picker "View / edit" handoff: the entry the picker wants
     *  opened, until App consumes it (nav jump). */
    private var openCipherId by mutableStateOf<String?>(null)

    /** Vault of the handed-off entry. AutofillSession merges unlocked
     *  vaults, so the entry may live outside the session vault; App keys
     *  its path state on this param, so setting it on a warm handoff
     *  switches vaults (re-locking first, the unlock screen then lands on
     *  the handed-off detail). */
    private var openCipherVault by mutableStateOf<String?>(null)

    /**
     * Staged passkey provider request (G10): re-read from the intent and
     * proven ours via [PasskeyRequestManager] — intent extras alone are
     * never authority (§11).
     */
    private var passkeyRequest by mutableStateOf<PasskeyUiRequest?>(null)

    private val originValidator by lazy { OriginValidator(this) }

    // Fulfillment legs are short one-shot IO on the main-process session.
    private val passkeyScope = kotlinx.coroutines.CoroutineScope(
        kotlinx.coroutines.Dispatchers.Main.immediate +
            kotlinx.coroutines.SupervisorJob(),
    )

    private fun extractPasskeyRequest(intent: Intent?): PasskeyUiRequest? {
        val id = intent?.getStringExtra(
            app.baluard.mobile.passkeys.BaluardCredentialProviderService.EXTRA_REQUEST_ID,
        ) ?: return null
        return when (val staged = PasskeyRequestManager.peek(id)) {
            is PasskeyRequest.Create -> PasskeyUiRequest.Create(
                id = staged.id,
                requestJson = staged.requestJson,
                rpId = staged.rpId,
                rpName = staged.rpName,
                userName = staged.userName,
                origin = staged.origin,
                clientDataHash = staged.clientDataHash,
            )

            is PasskeyRequest.Assert -> PasskeyUiRequest.Assert(
                id = staged.id,
                requestJson = staged.requestJson,
                rpId = staged.rpId,
                origin = staged.origin,
                clientDataHash = staged.clientDataHash,
                credentialId = staged.credentialId,
                allowCredentialIds = staged.allowCredentialIds,
            )

            is PasskeyRequest.Unlock -> PasskeyUiRequest.Unlock(id = staged.id)
            null -> null
        }
    }

    private fun completePasskey(resultJson: String) {
        val request = passkeyRequest ?: return
        val result = Intent()
        when (request) {
            is PasskeyUiRequest.Create -> PendingIntentHandler.setCreateCredentialResponse(
                result,
                CreatePublicKeyCredentialResponse(resultJson),
            )

            is PasskeyUiRequest.Assert -> PendingIntentHandler.setGetCredentialResponse(
                result,
                GetCredentialResponse(PublicKeyCredential(resultJson)),
            )

            is PasskeyUiRequest.Unlock -> return
        }
        PasskeyRequestManager.consume(request.id)
        passkeyRequest = null
        setResult(RESULT_OK, result)
        finish()
    }

    private fun cancelPasskey() {
        val request = passkeyRequest ?: return
        val result = Intent()
        when (request) {
            is PasskeyUiRequest.Create -> PendingIntentHandler.setCreateCredentialException(
                result,
                CreateCredentialCancellationException(),
            )

            is PasskeyUiRequest.Assert -> PendingIntentHandler.setGetCredentialException(
                result,
                GetCredentialCancellationException(),
            )

            is PasskeyUiRequest.Unlock -> return
        }
        PasskeyRequestManager.consume(request.id)
        passkeyRequest = null
        setResult(RESULT_OK, result)
        finish()
    }

    private fun completePasskeyUnlock() {
        val request = passkeyRequest as? PasskeyUiRequest.Unlock ?: return
        PasskeyRequestManager.consume(request.id)
        passkeyRequest = null
        passkeyScope.launch {
            val answered = UnlockReturnLeg.answer(this@MainActivity, originValidator)
            if (!answered) setResult(RESULT_CANCELED)
            finish()
        }
    }

    @OptIn(androidx.compose.ui.ExperimentalComposeUiApi::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Baluard never wants third-party autofill on its own screens
        // (unlock, search, edit forms): the framework's dataset dropdown
        // floating over them is the OEM-reported picker bug's sibling.
        // Compose views carry no resource ids, so the autofill service's
        // idPackage walk cannot exempt them - exclude at the window.
        window.decorView.importantForAutofill =
            android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        // M4: app-wide FLAG_SECURE — screenshots, recents preview, and
        // unprivileged screen recording stay blank for the whole app, not
        // per-screen. Compose UIs render before per-screen effects run, so
        // the flag must be set before first frame. Strictly user-setting
        // driven (default off, fail secure). The only exemption is the E2E
        // gate above (-Pbaluard.e2e), keeping the Settings toggle testable
        // on debug builds.
        AppContextHolder.set(this)
        // E2E builds (-Pbaluard.e2e) skip the flag so Maestro screenshots
        // are not black (E12); no other build type sets BALUARD_E2E.
        if (!BuildConfig.BALUARD_E2E &&
            !app.baluard.mobile.platform.ScreenshotPrefs().allowScreenshots()
        ) {
            window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        }
        AppContextHolder.setActivity(this)
        // M3: install the Keystore-wrapped provider-token encryption key
        // before any provider flow can run.
        app.baluard.mobile.platform.TokenEncryption.install(this)
        enableEdgeToEdge()
        // Cold start with a save handoff; recreation (rotation, process
        // death) must NOT re-seed a form the user already dismissed.
        if (savedInstanceState == null) {
            autofillSavePrefill = extractAutofillSave(intent)
            passkeyRequest = extractPasskeyRequest(intent)
            // Plain extras carry no secret (an id is useless without the
            // unlocked vault), so unlike the save handoff they need no
            // sandbox token despite the exported activity.
            openCipherVault = trustedOpenPath(intent)
            openCipherId = intent?.getStringExtra(EXTRA_OPEN_CIPHER_ID)
            if (BuildConfig.BALUARD_E2E) {
                android.util.Log.e(
                    "PasskeyMain",
                    "onCreate extract=${passkeyRequest?.javaClass?.simpleName} action=${intent?.action}",
                )
            }
        } else if (intent?.getStringExtra(
                app.baluard.mobile.passkeys.BaluardCredentialProviderService.EXTRA_REQUEST_ID,
            ) != null && passkeyRequest == null && extractPasskeyRequest(intent) == null
        ) {
            // Recreation after process death: the in-memory manager died with
            // it, so the staged request is unrecoverable — close the sheet
            // cleanly instead of hanging it (agy BLOCKER-followup). The extract above rules out
            // config-change recreation, where the manager still holds the request.
            val result = Intent()
            if (intent.action == app.baluard.mobile.passkeys.BaluardCredentialProviderService.ACTION_CREATE_PASSKEY) {
                PendingIntentHandler.setCreateCredentialException(
                    result,
                    androidx.credentials.exceptions.CreateCredentialNoCreateOptionException(),
                )
            } else {
                PendingIntentHandler.setGetCredentialException(
                    result,
                    androidx.credentials.exceptions.NoCredentialException(),
                )
            }
            setResult(RESULT_OK, result)
            finish()
            return
        }
        setContent {
            // testTagsAsResourceId exposes Modifier.testTag values as
            // resource-id semantics so Maestro id: selectors resolve
            // (Phase 2). Android-only surface.
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .semantics { testTagsAsResourceId = true },
            ) {
                App(
                    vaultPath = openCipherVault,
                    savePrefill = autofillSavePrefill,
                    onSavePrefillConsumed = { autofillSavePrefill = null },
                    openCipherId = openCipherId,
                    onOpenCipherConsumed = { openCipherId = null },
                    passkeyRequest = passkeyRequest,
                    onPasskeyResult = { completePasskey(it) },
                    onPasskeyCancel = { cancelPasskey() },
                    onPasskeyUnlockComplete = { completePasskeyUnlock() },
                    clientEnv = { clientEnvHeader() },
                )
            }
        }
    }

    /// Facts the Rust runtime cannot see, formatted as a report header.
    /// Android OEMs kill background sync, so the restriction flags are
    /// prime "mobile differs" triage data. Called at copy time so the
    /// flags are fresh, and built per field so one failing read cannot
    /// drop the whole header.
    @Suppress("DEPRECATION")
    private fun clientEnvHeader(): String {
        val lines = mutableListOf<String>()
        runCatching {
            val info = packageManager.getPackageInfo(packageName, 0)
            lines += "app: ${info.versionName ?: "unknown"} (${info.longVersionCode})"
        }
        lines += "android: ${android.os.Build.VERSION.RELEASE} (SDK ${android.os.Build.VERSION.SDK_INT})"
        runCatching {
            val am = getSystemService(ACTIVITY_SERVICE) as android.app.ActivityManager
            lines += "background restricted: ${am.isBackgroundRestricted}"
        }
        runCatching {
            val pm = getSystemService(POWER_SERVICE) as android.os.PowerManager
            lines += "battery optimization ignored: ${pm.isIgnoringBatteryOptimizations(packageName)}"
        }
        runCatching {
            val afm = getSystemService(android.view.autofill.AutofillManager::class.java)
            lines += "autofill enabled: ${afm?.hasEnabledAutofillServices() ?: false}"
        }
        return lines.joinToString("\n", postfix = "\n")
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        extractAutofillSave(intent)?.let { autofillSavePrefill = it }
        extractPasskeyRequest(intent)?.let { passkeyRequest = it }
        // BL0128: the registry-gated path extra serves the autofill
        // pick handoff on a warm app too. Settings removal never acts on
        // this path (App passes the session's own path), so a forged
        // extra can at most switch the visible vault.
        trustedOpenPath(intent)?.let { openCipherVault = it }
        intent?.getStringExtra(EXTRA_OPEN_CIPHER_ID)?.let { openCipherId = it }
    }

    /**
     * BL0128: the plain OPEN_VAULT_PATH extra is attacker-settable by any
     * app (exported launcher). Honor it only when it names a vault the
     * registry discovered (marker-checked scan of the app sandbox), so a
     * forged extra can never key a fabricated directory.
     */
    private fun trustedOpenPath(intent: Intent?): String? =
        intent?.getStringExtra(EXTRA_OPEN_VAULT_PATH)?.takeIf { candidate ->
            candidate.isNotBlank() &&
                app.baluard.mobile.platform.VaultRegistry.listVaults()
                    .any { it.path == candidate }
        }

    private fun extractAutofillSave(intent: Intent?): AutofillSavePrefill? {
        // Spoof guard (peer-review finding #3, revision): MainActivity is
        // exported (launcher), so any app could start it with save extras.
        // getLaunchedFromPackage is API 34+ (would crash on our minSdk 32),
        // so the guard is a one-time token: the :autofill service process
        // writes a random token to app-sandbox storage right before launch
        // and passes it in the intent. Other apps can neither read the
        // sandbox file nor guess the UUID; the token is consumed on use.
        val token = intent?.getStringExtra(EXTRA_SAVE_TOKEN) ?: return null
        // Credentials travel in the consumed sandbox token file; the
        // intent extras carry the random token alone.
        return AutofillSaveToken.consume(token)
    }

    companion object {
        const val EXTRA_SAVE_TOKEN = "baluard.autofill.SAVE_TOKEN"
        const val EXTRA_OPEN_CIPHER_ID = "baluard.autofill.extra.OPEN_CIPHER_ID"
        const val EXTRA_OPEN_VAULT_PATH = "baluard.autofill.extra.OPEN_VAULT_PATH"
    }

    override fun onPause() {
        super.onPause()
        app.baluard.mobile.platform.AppBackground.pause()
    }

    override fun onResume() {
        super.onResume()
        app.baluard.mobile.platform.AppBackground.resume()
    }

    override fun onDestroy() {
        passkeyScope.cancel()
        AppContextHolder.clearActivity(this)
        super.onDestroy()
    }
}
