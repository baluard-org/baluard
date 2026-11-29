package app.baluard.mobile

import android.app.Application
import app.baluard.mobile.platform.AppContextHolder
import app.baluard.mobile.platform.TokenEncryption

/**
 * Process-wide init for BOTH processes: the main app process and `:autofill`
 * (BaluardAutofillService + AutofillActivity). Without this the autofill
 * process never initializes [AppContextHolder], and every platform actual
 * that reads it (Keystore glue, vault registry, biometric) fails (plan gap 1).
 *
 * Open: the play/fdroid flavors subclass it to install their monetization
 * store (ADR 0102).
 */
open class BaluardApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        AppContextHolder.set(this)
        // Main process only: :autofill never writes token files, and
        // BackgroundFetchWorker cold-starts in the main process — without
        // this the worker's vault never has its token-sealing key.
        if (!Application.getProcessName().endsWith(":autofill")) {
            TokenEncryption.install(this)
            app.baluard.mobile.autofill.AutofillSaveToken.sweepExpired()
        }
    }
}
