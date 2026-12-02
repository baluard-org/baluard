import Foundation
import MetricKit

/// Local-only MetricKit diagnostic subscriber. Writes crash, hang, and metric
/// payloads to app-private Application Support storage with zero network upload.
final class DiagnosticsLogger: NSObject, MXMetricManagerSubscriber {
    static let shared = DiagnosticsLogger()

    private let maxFiles = 20
    private let queue = DispatchQueue(label: "app.baluard.mobile.diagnostics", qos: .utility)

    private override init() {
        super.init()
    }

    func start() {
        MXMetricManager.shared.add(self)
    }

    func didReceive(_ payloads: [MXMetricPayload]) {
        queue.async {
            for payload in payloads {
                self.writePayload(prefix: "metrics", data: payload.jsonRepresentation())
            }
        }
    }

    func didReceive(_ payloads: [MXDiagnosticPayload]) {
        queue.async {
            for payload in payloads {
                self.writePayload(prefix: "diagnostic", data: payload.jsonRepresentation())
            }
        }
    }

    private func writePayload(prefix: String, data: Data) {
        guard let dir = diagnosticsDirectory() else { return }
        let ts = Int(Date().timeIntervalSince1970 * 1000)
        let url = dir.appendingPathComponent("\(prefix)-\(ts).json")
        try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        pruneOldFiles(in: dir)
    }

    private func diagnosticsDirectory() -> URL? {
        guard let appSupport = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first else {
            return nil
        }
        var dir = appSupport.appendingPathComponent("baluard/diagnostics", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? dir.setResourceValues(values)
        return dir
    }

    private func pruneOldFiles(in dir: URL) {
        guard let files = try? FileManager.default.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: [.creationDateKey],
            options: [.skipsHiddenFiles]
        ) else {
            return
        }
        if files.count <= maxFiles { return }
        let sorted = files.sorted { lhs, rhs in
            let lDate = (try? lhs.resourceValues(forKeys: [.creationDateKey]).creationDate) ?? .distantPast
            let rDate = (try? rhs.resourceValues(forKeys: [.creationDateKey]).creationDate) ?? .distantPast
            return lDate < rDate
        }
        for file in sorted.prefix(files.count - maxFiles) {
            try? FileManager.default.removeItem(at: file)
        }
    }
}
