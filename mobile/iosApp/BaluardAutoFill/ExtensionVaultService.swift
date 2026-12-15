import CryptoKit
import Foundation
import LocalAuthentication
import os
import Security

enum ExtensionAuthError: LocalizedError, Equatable {
    case noVaultConfigured
    case biometricsUnavailable
    case biometricEnrollmentMissing
    case biometricCanceled
    case deviceNotUnlockedSinceBoot
    case unlockFailed(String)
    case invalidResponse
    case invalidPasskeyResponse

    var errorDescription: String? {
        switch self {
        case .noVaultConfigured:
            return "No Baluard vault is configured. Open Baluard to create or open a vault."
        case .biometricsUnavailable:
            return "Biometric authentication is unavailable. Open Baluard to unlock."
        case .biometricEnrollmentMissing:
            return "Biometric unlock is not enabled for this vault. Open Baluard and enable biometrics in Settings."
        case .biometricCanceled:
            return "Biometric authentication was canceled."
        case .deviceNotUnlockedSinceBoot:
            return "Biometric prompt could not be shown. Unlock your device or open Baluard."
        case let .unlockFailed(detail):
            return "Could not unlock vault: \(detail)"
        case .invalidResponse:
            return "Unexpected vault response."
        case .invalidPasskeyResponse:
            return "Unexpected passkey response from vault."
        }
    }
    var isMissingMainAppSetup: Bool {
        switch self {
        case .noVaultConfigured, .biometricsUnavailable, .biometricEnrollmentMissing:
            return true
        case .biometricCanceled, .deviceNotUnlockedSinceBoot, .unlockFailed,
             .invalidResponse, .invalidPasskeyResponse:
            return false
        }
    }
}

struct AutoFillMatch: Sendable {
    let id: String
    let name: String
    let username: String
    let totp: Bool
}

struct AutoFillPasskeyMatch: Sendable {
    let cipherId: String
    let credentialId: Data
    let credentialIdB64: String
    let rpId: String
    let userName: String
    let userHandle: Data
}

struct DecryptedLogin: Sendable {
    let username: String
    let password: String
}

final class ExtensionVaultService {
    private static let logger = Logger(subsystem: "app.baluard.mobile.autofill", category: "VaultService")
    private static let appGroupId = "group.app.baluard.mobile"
    private static let kekService = "app.baluard.mobile.kek"
    private static let activeVaultKey = "activeVaultPath"

    private static let runtimeConfigured: Void = {
        // Keep Tokio worker pool minimal inside the ~50 MB extension jetsam cap.
        setenv("TOKIO_WORKER_THREADS", "1", 1)
    }()

    init() {
        _ = Self.runtimeConfigured
        if let root = Self.filesRoot() {
            initDataDir(dataDir: root.path)
        }
    }

    func resolveActiveVaultPath() -> String? {
        let defaults = UserDefaults(suiteName: Self.appGroupId) ?? .standard
        if let saved = defaults.string(forKey: Self.activeVaultKey), Self.isVault(at: saved) {
            return saved
        }
        guard let root = Self.filesRoot() else { return nil }
        let defaultPath = root.appendingPathComponent("vault").path
        if Self.isVault(at: defaultPath) {
            return defaultPath
        }
        let vaultsDir = root.appendingPathComponent("vaults")
        if let entries = try? FileManager.default.contentsOfDirectory(atPath: vaultsDir.path) {
            for name in entries.sorted() {
                let candidate = vaultsDir.appendingPathComponent(name).path
                if Self.isVault(at: candidate) {
                    return candidate
                }
            }
        }
        return nil
    }

    func hasBiometricKek(vaultPath: String) -> Bool {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else {
            return false
        }
        let probeCtx = LAContext()
        probeCtx.interactionNotAllowed = true
        var query = Self.baseKekQuery(account: Self.sha256Hex(vaultPath))
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = probeCtx
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    func openAndUnlockWithBiometrics(
        vaultPath: String,
        reason: String = "Unlock Baluard to fill credentials"
    ) async throws -> MobileVault {
        let account = Self.sha256Hex(vaultPath)
        var kek = try await Task.detached(priority: .userInitiated) {
            let context = LAContext()
            var authError: NSError?
            guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError) else {
                Self.logger.error("Biometrics unavailable: \(authError?.localizedDescription ?? "unknown", privacy: .public)")
                throw ExtensionAuthError.biometricsUnavailable
            }
            context.localizedReason = reason

            var query = Self.baseKekQuery(account: account)
            query[kSecReturnData as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            query[kSecUseAuthenticationContext as String] = context

            var item: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &item)
            switch status {
            case errSecSuccess:
                break
            case errSecItemNotFound:
                Self.logger.notice("Biometric KEK item not found in keychain")
                throw ExtensionAuthError.biometricEnrollmentMissing
            case errSecUserCanceled:
                Self.logger.notice("Biometric auth canceled by user")
                throw ExtensionAuthError.biometricCanceled
            case errSecAuthFailed:
                Self.logger.notice("Biometric auth failed: OSStatus \(status, privacy: .public)")
                throw ExtensionAuthError.unlockFailed("Biometric authentication failed. Try again or open Baluard.")
            case errSecInteractionNotAllowed:
                Self.logger.notice("Keychain interaction not allowed (device locked since boot)")
                throw ExtensionAuthError.deviceNotUnlockedSinceBoot
            default:
                Self.logger.error("Keychain KEK lookup failed: OSStatus \(status, privacy: .public)")
                throw ExtensionAuthError.unlockFailed("Keychain error \(status)")
            }

            guard let data = item as? Data, !data.isEmpty else {
                throw ExtensionAuthError.biometricEnrollmentMissing
            }
            return data
        }.value
        defer { kek.resetBytes(in: 0..<kek.count) }

        // Extension never runs Argon2id KDF; only unlock_with_kek is permitted.
        let vault = try await openVault(path: vaultPath)
        do {
            try await vault.unlockWithKek(kek: kek)
            return vault
        } catch {
            Self.logger.error("unlockWithKek failed: \(error.localizedDescription, privacy: .public)")
            try? await vault.lock()
            throw ExtensionAuthError.unlockFailed(error.localizedDescription)
        }
    }

    func queryLogins(vault: MobileVault, target: String) async throws -> [AutoFillMatch] {
        let raw = try await vault.autofillQuery(target: target)
        guard
            let data = raw.data(using: .utf8),
            let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
            let matches = obj["matches"] as? [[String: Any]]
        else {
            throw ExtensionAuthError.invalidResponse
        }
        return matches.compactMap { entry in
            guard let id = entry["id"] as? String else { return nil }
            let name = (entry["name"] as? String) ?? ""
            let username = (entry["username"] as? String) ?? ""
            let totp = (entry["totp"] as? Bool) ?? false
            return AutoFillMatch(id: id, name: name, username: username, totp: totp)
        }
    }

    func queryPasskeys(
        vault: MobileVault,
        rpId: String,
        allowedCredentialIds: [Data]
    ) async throws -> [AutoFillPasskeyMatch] {
        let normalizedRp = rpId.lowercased()
        let allowedSet = Set(allowedCredentialIds)
        let metas = try await vault.listCiphers()
        var results: [AutoFillPasskeyMatch] = []

        for meta in metas where !meta.archived {
            let raw = try await vault.getCipher(id: meta.id, decrypt: false)
            guard
                let data = raw.data(using: .utf8),
                let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                let passkeys = obj["fido2_credentials"] as? [[String: Any]],
                !passkeys.isEmpty
            else { continue }
            let fallbackUser = (obj["username"] as? String) ?? meta.name

            for pk in passkeys {
                if (pk["private_key_missing"] as? Bool) == true { continue }
                guard let pkRp = pk["rp_id"] as? String, !pkRp.isEmpty else { continue }
                let normalizedPkRp = pkRp.lowercased()
                let rpMatches = normalizedRp == normalizedPkRp
                    || normalizedRp.hasSuffix(".\(normalizedPkRp)")
                guard rpMatches else { continue }

                guard
                    let credIdB64 = pk["credential_id"] as? String,
                    let credIdData = Self.base64UrlDecode(credIdB64)
                else { continue }
                if !allowedSet.isEmpty, !allowedSet.contains(credIdData) { continue }

                let userHandle = (pk["user_handle"] as? String).flatMap(Self.base64UrlDecode) ?? Data()
                let userName = (pk["user_name"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? fallbackUser
                results.append(
                    AutoFillPasskeyMatch(
                        cipherId: meta.id,
                        credentialId: credIdData,
                        credentialIdB64: credIdB64,
                        rpId: pkRp,
                        userName: userName,
                        userHandle: userHandle
                    )
                )
            }
        }
        return results
    }

    func loadPassword(vault: MobileVault, cipherId: String) async throws -> DecryptedLogin {
        let raw = try await vault.getCipher(id: cipherId, decrypt: true)
        guard
            let data = raw.data(using: .utf8),
            let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
            let kind = obj["kind"] as? [String: Any],
            let kindData = kind["data"] as? [String: Any]
        else {
            throw ExtensionAuthError.invalidResponse
        }
        let username = (kindData["username"] as? String) ?? ""
        let password = (kindData["password"] as? String) ?? ""
        return DecryptedLogin(username: username, password: password)
    }

    func createLogin(
        vault: MobileVault,
        name: String,
        username: String,
        password: String,
        uri: String
    ) async throws -> String {
        var uris: [[String: Any]] = []
        let trimmedUri = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedUri.isEmpty {
            uris.append(["uri": trimmedUri])
        }
        let payload: [String: Any] = [
            "name": name,
            "favorite": false,
            "reprompt": false,
            "notes": NSNull(),
            "folder_id": NSNull(),
            "collection_id": NSNull(),
            "tags": [] as [String],
            "custom_fields": [] as [[String: Any]],
            "kind": [
                "type": "login",
                "data": [
                    "username": username,
                    "password": password,
                    "uris": uris,
                ],
            ],
        ]
        let jsonData = try JSONSerialization.data(withJSONObject: payload)
        guard let jsonString = String(data: jsonData, encoding: .utf8) else {
            throw ExtensionAuthError.invalidResponse
        }
        return try await vault.addCipher(payload: jsonString)
    }

    private static func baseKekQuery(account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.kekService,
            kSecAttrAccount as String: account,
        ]
        if let group = (Bundle.main.object(forInfoDictionaryKey: "BaluardKeychainAccessGroup") as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !group.isEmpty
        {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }

    private static func filesRoot() -> URL? {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: appGroupId)?
            .appendingPathComponent("baluard", isDirectory: true)
    }

    private static func isVault(at path: String) -> Bool {
        FileManager.default.fileExists(atPath: (path as NSString).appendingPathComponent(".baluard"))
    }

    private static func base64UrlDecode(_ string: String) -> Data? {
        var b64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem != 0 {
            b64.append(String(repeating: "=", count: 4 - rem))
        }
        return Data(base64Encoded: b64)
    }

    private static func sha256Hex(_ input: String) -> String {
        let digest = SHA256.hash(data: Data(input.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
