import SwiftUI
import UIKit
import BaluardShared

final class AppDelegate: NSObject, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        IosBaluardBridgeRegistry.shared.register(bridge: IosFfiBridge())
        IosMonetizationRegistry.shared.register(bridge: StoreKitMonetizationBridge.shared)
        BackgroundSyncScheduler.companion.registerBackgroundTasks()
        DiagnosticsLogger.shared.start()
        return true
    }
}

@main
struct BaluardApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @Environment(\.scenePhase) private var scenePhase
    @State private var backgroundTaskId: UIBackgroundTaskIdentifier = .invalid

    var body: some Scene {
        WindowGroup {
            ContentView()
        }
        .onChange(of: scenePhase) { _, newPhase in
            switch newPhase {
            case .background:
                beginBackgroundGraceTask()
            case .active:
                endBackgroundGraceTask()
            default:
                break
            }
        }
    }

    private func beginBackgroundGraceTask() {
        endBackgroundGraceTask()
        backgroundTaskId = UIApplication.shared.beginBackgroundTask(
            withName: "baluard-background-sync"
        ) {
            endBackgroundGraceTask()
        }
        // Give Kotlin ON_STOP sync.onBackground + lockInactiveSessions a short
        // grace window before iOS suspends the process.
        DispatchQueue.main.asyncAfter(deadline: .now() + 8.0) {
            endBackgroundGraceTask()
        }
    }

    private func endBackgroundGraceTask() {
        guard backgroundTaskId != .invalid else { return }
        UIApplication.shared.endBackgroundTask(backgroundTaskId)
        backgroundTaskId = .invalid
    }
}
