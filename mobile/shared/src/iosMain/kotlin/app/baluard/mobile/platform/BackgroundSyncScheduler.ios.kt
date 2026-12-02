package app.baluard.mobile.platform

import app.baluard.mobile.backgroundFetch
import app.baluard.mobile.monetization.Entitlements
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import platform.BackgroundTasks.BGAppRefreshTaskRequest
import platform.BackgroundTasks.BGTask
import platform.BackgroundTasks.BGTaskScheduler
import platform.Foundation.NSDate
import platform.Foundation.dateWithTimeIntervalSinceNow

/**
 * iOS `actual` for [BackgroundSyncScheduler] using `BGTaskScheduler`.
 * Schedules a `BGAppRefreshTaskRequest` (`BGTaskSchedulerPermittedIdentifiers`
 * must list [TASK_ID] in `Info.plist`) that runs Rust locked `backgroundFetch`
 * with an expiration handler that cancels the fetch job before suspension.
 */
@OptIn(ExperimentalForeignApi::class)
actual class BackgroundSyncScheduler actual constructor() {

    actual fun setEnabled(enabled: Boolean, intervalMinutes: Int) {
        val scheduler = BGTaskScheduler.sharedScheduler
        if (!enabled || !Entitlements.current().syncUnlocked) {
            scheduler.cancelTaskRequestWithIdentifier(TASK_ID)
            return
        }
        val mins = intervalMinutes.coerceAtLeast(15)
        val request = BGAppRefreshTaskRequest(identifier = TASK_ID).apply {
            earliestBeginDate = NSDate.dateWithTimeIntervalSinceNow(mins * 60.0)
        }
        runCatching {
            scheduler.submitTaskRequest(request, error = null)
        }
    }

    companion object {
        const val TASK_ID = "app.baluard.mobile.sync.fetch"

        private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        /**
         * Must be called once at app launch (`application:didFinishLaunchingWithOptions:`).
         */
        fun registerBackgroundTasks() {
            BGTaskScheduler.sharedScheduler.registerForTaskWithIdentifier(
                identifier = TASK_ID,
                usingQueue = null,
            ) { task ->
                if (task != null) {
                    handleRefreshTask(task)
                }
            }
        }

        private fun handleRefreshTask(task: BGTask) {
            val cfg = SyncConfigStore().load()
            if (cfg.backgroundSyncEnabled && Entitlements.current().syncUnlocked) {
                BackgroundSyncScheduler().setEnabled(true, cfg.backgroundIntervalMinutes)
            }

            if (!Entitlements.current().syncUnlocked || (cfg.wifiOnly && isMeteredNetwork())) {
                task.setTaskCompletedWithSuccess(true)
                return
            }

            val job: Job = scope.launch {
                try {
                    val paths = VaultRegistry.listVaults().map { it.path }
                        .ifEmpty { listOf(AppPaths.defaultVaultPath()) }
                    var allOk = true
                    for (path in paths) {
                        val res = runCatching { backgroundFetch(path) }
                        if (res.isFailure) allOk = false
                    }
                    task.setTaskCompletedWithSuccess(allOk)
                } catch (_: CancellationException) {
                    task.setTaskCompletedWithSuccess(false)
                } catch (_: Throwable) {
                    task.setTaskCompletedWithSuccess(false)
                }
            }

            task.expirationHandler = {
                job.cancel()
                task.setTaskCompletedWithSuccess(false)
            }
        }
    }
}
