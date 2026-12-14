import AuthenticationServices
import os
import UIKit

final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let logger = Logger(subsystem: "app.baluard.mobile.autofill", category: "CredentialProvider")
    private let service = ExtensionVaultService()
    private var unlockedVault: MobileVault?
    private var matches: [AutoFillMatch] = []
    private var passkeyMatches: [AutoFillPasskeyMatch] = []
    private var passkeyRequestParams: ASPasskeyCredentialRequestParameters?
    private var targetUrl: String = ""
    private var targetDomain: String = ""
    private var otpMode = false
    private var hasAppeared = false
    private var isConfigurationMode = false
    private var pendingAction: (() -> Void)?

    private let tableView = UITableView(frame: .zero, style: .insetGrouped)
    private let statusLabel: UILabel = {
        let label = UILabel()
        label.isHidden = true
        return label
    }()
    private let spinner = UIActivityIndicatorView(style: .medium)
    private var navController: UINavigationController?
    private let listController = UIViewController()

    override func viewDidLoad() {
        super.viewDidLoad()
        logger.notice("BaluardAutoFill viewDidLoad")
        preferredContentSize = CGSize(width: 420, height: 560)
        view.backgroundColor = .systemGroupedBackground
        setupNavigation()
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        hasAppeared = true
        if let action = pendingAction {
            pendingAction = nil
            action()
        }
    }

    private func runWhenVisible(_ action: @escaping () -> Void) {
        if hasAppeared {
            action()
        } else {
            pendingAction = action
        }
    }

    override func didReceiveMemoryWarning() {
        super.didReceiveMemoryWarning()
        if let vault = unlockedVault {
            unlockedVault = nil
            Task { try? await vault.lock() }
        }
    }

    // MARK: - ASCredentialProviderViewController (iOS 17+)

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        logger.notice("prepareCredentialList(identifiers: \(serviceIdentifiers.count, privacy: .public))")
        otpMode = false
        passkeyRequestParams = nil
        passkeyMatches = []
        let (target, domain) = Self.extractTarget(from: serviceIdentifiers)
        targetUrl = target
        targetDomain = domain

        runWhenVisible { [weak self] in
            Task { @MainActor [weak self] in
                await self?.unlockAndLoadMatches(target: target)
            }
        }
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        otpMode = false
        passkeyRequestParams = requestParameters
        passkeyMatches = []
        let rpId = requestParameters.relyingPartyIdentifier
        let (extractedUrl, extractedDomain) = Self.extractTarget(from: serviceIdentifiers)
        targetDomain = rpId.isEmpty ? extractedDomain : rpId
        targetUrl = extractedUrl.isEmpty && !targetDomain.isEmpty ? "https://\(targetDomain)" : extractedUrl

        let target = targetUrl
        runWhenVisible { [weak self] in
            Task { @MainActor [weak self] in
                await self?.unlockAndLoadMatches(target: target)
            }
        }
    }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: ASCredentialRequest) {
        // Biometric KEK unlock requires user interaction; ask the system to present our UI.
        extensionContext.cancelRequest(
            withError: NSError(
                domain: ASExtensionErrorDomain,
                code: ASExtensionError.userInteractionRequired.rawValue
            )
        )
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: ASCredentialRequest) {
        logger.notice("prepareInterfaceToProvideCredential")
        otpMode = false
        switch credentialRequest {
        case let passwordRequest as ASPasswordCredentialRequest:
            guard let identity = passwordRequest.credentialIdentity as? ASPasswordCredentialIdentity,
                  let cipherId = identity.recordIdentifier
            else {
                cancelWithError(.credentialIdentityNotFound)
                return
            }
            runWhenVisible { [weak self] in
                self?.providePassword(cipherId: cipherId)
            }

        case let passkeyRequest as ASPasskeyCredentialRequest:
            guard let identity = passkeyRequest.credentialIdentity as? ASPasskeyCredentialIdentity else {
                cancelWithError(.credentialIdentityNotFound)
                return
            }
            runWhenVisible { [weak self] in
                self?.providePasskeyAssertion(request: passkeyRequest, identity: identity)
            }

        default:
            if #available(iOS 18.0, *), let otpRequest = credentialRequest as? ASOneTimeCodeCredentialRequest {
                guard let identity = otpRequest.credentialIdentity as? ASOneTimeCodeCredentialIdentity,
                      let cipherId = identity.recordIdentifier
                else {
                    cancelWithError(.credentialIdentityNotFound)
                    return
                }
                runWhenVisible { [weak self] in
                    self?.provideOneTimeCode(cipherId: cipherId, fromList: false)
                }
            } else {
                cancelWithError(.failed)
            }
        }
    }

    @available(iOS 18.0, *)
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        otpMode = true
        passkeyRequestParams = nil
        passkeyMatches = []
        let (target, domain) = Self.extractTarget(from: serviceIdentifiers)
        targetUrl = target
        targetDomain = domain

        runWhenVisible { [weak self] in
            Task { @MainActor [weak self] in
                await self?.unlockAndLoadMatches(target: target)
            }
        }
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: ASCredentialRequest) {
        otpMode = false
        guard let passkeyRequest = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = passkeyRequest.credentialIdentity as? ASPasskeyCredentialIdentity
        else {
            cancelWithError(.failed)
            return
        }
        runWhenVisible { [weak self] in
            self?.providePasskeyRegistration(request: passkeyRequest, identity: identity)
        }
    }

    override func prepareInterfaceForExtensionConfiguration() {
        isConfigurationMode = true
        listController.title = "Baluard AutoFill"
        listController.navigationItem.leftBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .done,
            target: self,
            action: #selector(finishConfigurationTapped)
        )
        listController.navigationItem.rightBarButtonItem = nil

        if let vaultPath = service.resolveActiveVaultPath() {
            if service.hasBiometricKek(vaultPath: vaultPath) {
                showStatus("Baluard AutoFill is ready. Face ID / Touch ID is enabled for your active vault.")
            } else {
                showStatus("Enable Biometric Unlock in Baluard Settings so AutoFill can unlock without your master password.")
            }
        } else {
            showStatus("No Baluard vault found. Open Baluard to create or open a vault.")
        }
    }

    override var keyCommands: [UIKeyCommand]? {
        [
            UIKeyCommand(
                input: UIKeyCommand.inputEscape,
                modifierFlags: [],
                action: #selector(cancelTapped)
            ),
            UIKeyCommand(
                title: "New Login",
                action: #selector(addTapped),
                input: "n",
                modifierFlags: .command
            ),
        ]
    }

    // MARK: - UI Setup

    private func setupNavigation() {
        listController.view.backgroundColor = .systemGroupedBackground

        if !isConfigurationMode {
            listController.title = "Baluard"

            let cancelItem = UIBarButtonItem(
                barButtonSystemItem: .cancel,
                target: self,
                action: #selector(cancelTapped)
            )
            cancelItem.accessibilityLabel = "Cancel AutoFill"
            listController.navigationItem.leftBarButtonItem = cancelItem

            let addItem = UIBarButtonItem(
                barButtonSystemItem: .add,
                target: self,
                action: #selector(addTapped)
            )
            addItem.accessibilityLabel = "Add New Login"
            addItem.isEnabled = false
            listController.navigationItem.rightBarButtonItem = addItem
        }

        tableView.dataSource = self
        tableView.delegate = self
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "CredentialCell")
        tableView.translatesAutoresizingMaskIntoConstraints = false
        if (statusLabel.text ?? "").isEmpty == false {
            tableView.isHidden = true
        }

        statusLabel.font = .preferredFont(forTextStyle: .body)
        statusLabel.adjustsFontForContentSizeCategory = true
        statusLabel.textColor = .secondaryLabel
        statusLabel.textAlignment = .center
        statusLabel.numberOfLines = 0
        statusLabel.translatesAutoresizingMaskIntoConstraints = false

        spinner.hidesWhenStopped = true
        spinner.accessibilityLabel = "Unlocking vault"
        spinner.translatesAutoresizingMaskIntoConstraints = false

        listController.view.addSubview(tableView)
        listController.view.addSubview(statusLabel)
        listController.view.addSubview(spinner)

        NSLayoutConstraint.activate([
            tableView.topAnchor.constraint(equalTo: listController.view.topAnchor),
            tableView.bottomAnchor.constraint(equalTo: listController.view.bottomAnchor),
            tableView.leadingAnchor.constraint(equalTo: listController.view.leadingAnchor),
            tableView.trailingAnchor.constraint(equalTo: listController.view.trailingAnchor),

            statusLabel.centerYAnchor.constraint(equalTo: listController.view.centerYAnchor),
            statusLabel.leadingAnchor.constraint(equalTo: listController.view.layoutMarginsGuide.leadingAnchor),
            statusLabel.trailingAnchor.constraint(equalTo: listController.view.layoutMarginsGuide.trailingAnchor),

            spinner.centerXAnchor.constraint(equalTo: listController.view.centerXAnchor),
            spinner.centerYAnchor.constraint(equalTo: listController.view.centerYAnchor),
        ])

        let nav = UINavigationController(rootViewController: listController)
        addChild(nav)
        nav.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(nav.view)
        NSLayoutConstraint.activate([
            nav.view.topAnchor.constraint(equalTo: view.topAnchor),
            nav.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            nav.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            nav.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
        nav.didMove(toParent: self)
        navController = nav
    }

    // MARK: - Vault Flows

    private func ensureUnlockedVault() async throws -> MobileVault {
        if let existing = unlockedVault {
            return existing
        }
        guard let vaultPath = service.resolveActiveVaultPath() else {
            throw ExtensionAuthError.noVaultConfigured
        }
        let vault = try await service.openAndUnlockWithBiometrics(vaultPath: vaultPath)
        unlockedVault = vault
        return vault
    }

    @MainActor
    private func unlockAndLoadMatches(target: String) async {
        spinner.startAnimating()
        statusLabel.isHidden = true
        tableView.isHidden = true

        do {
            let vault = try await ensureUnlockedVault()
            let foundLogins = try await service.queryLogins(vault: vault, target: target)
            let foundPasskeys: [AutoFillPasskeyMatch]
            if let params = passkeyRequestParams {
                foundPasskeys = try await service.queryPasskeys(
                    vault: vault,
                    rpId: params.relyingPartyIdentifier,
                    allowedCredentialIds: params.allowedCredentials
                )
            } else {
                foundPasskeys = []
            }
            matches = otpMode ? foundLogins.filter(\.totp) : foundLogins
            passkeyMatches = foundPasskeys
            spinner.stopAnimating()
            listController.navigationItem.rightBarButtonItem?.isEnabled = true

            if matches.isEmpty && foundPasskeys.isEmpty {
                if otpMode {
                    showStatus("No logins with one-time codes for \(targetDomain.isEmpty ? "this site" : targetDomain).")
                } else {
                    showStatus("No saved credentials for \(targetDomain.isEmpty ? "this site" : targetDomain). Tap + to add one.")
                }
            } else {
                tableView.isHidden = false
                tableView.reloadData()
            }
        } catch {
            spinner.stopAnimating()
            listController.navigationItem.rightBarButtonItem?.isEnabled = false
            showStatus(friendlyErrorMessage(for: error))
        }
    }

    private func providePassword(cipherId: String) {
        spinner.startAnimating()
        statusLabel.isHidden = true
        tableView.isHidden = true

        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let vault = try await self.ensureUnlockedVault()
                let login = try await self.service.loadPassword(vault: vault, cipherId: cipherId)
                let credential = ASPasswordCredential(user: login.username, password: login.password)
                await self.lockVault()
                self.extensionContext.completeRequest(
                    withSelectedCredential: credential,
                    completionHandler: nil
                )
            } catch {
                await self.lockVault()
                self.spinner.stopAnimating()
                self.handleCredentialFailure(error)
            }
        }
    }

    private func provideOneTimeCode(cipherId: String, fromList: Bool) {
        spinner.startAnimating()
        statusLabel.isHidden = true
        tableView.isHidden = true

        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let vault = try await self.ensureUnlockedVault()
                let raw = try await vault.totpCode(id: cipherId)
                let code = try Self.oneTimeCode(fromPayload: raw)
                await self.lockVault()
                guard #available(iOS 18.0, *) else {
                    self.cancelWithError(.failed)
                    return
                }
                let credential = ASOneTimeCodeCredential(code: code)
                self.extensionContext.completeOneTimeCodeRequest(
                    using: credential,
                    completionHandler: nil
                )
            } catch {
                await self.lockVault()
                self.spinner.stopAnimating()
                if fromList {
                    tableView.isHidden = false
                    showStatus("No one-time code available for this entry.")
                } else {
                    self.handleCredentialFailure(error)
                }
            }
        }
    }

    private static func oneTimeCode(fromPayload payload: String) throws -> String {
        guard let data = payload.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let code = obj["code"] as? String,
              !code.isEmpty
        else {
            throw NSError(
                domain: "app.baluard.autofill",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "TOTP response missing code"]
            )
        }
        return code
    }

    private func providePasskeyAssertion(
        request: ASPasskeyCredentialRequest,
        identity: ASPasskeyCredentialIdentity
    ) {
        performPasskeyAssertion(
            rpId: identity.relyingPartyIdentifier,
            credentialID: identity.credentialID,
            userHandleFallback: identity.userHandle,
            clientDataHash: request.clientDataHash,
            userVerification: request.userVerificationPreference
        )
    }

    private func performPasskeyAssertion(
        rpId: String,
        credentialID: Data,
        userHandleFallback: Data,
        clientDataHash: Data,
        userVerification: ASAuthorizationPublicKeyCredentialUserVerificationPreference
    ) {
        spinner.startAnimating()
        statusLabel.isHidden = true
        tableView.isHidden = true
        listController.navigationItem.rightBarButtonItem?.isEnabled = false

        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let vault = try await self.ensureUnlockedVault()
                // rpId and clientDataHash come exclusively from the OS request/identity.
                let origin = "https://\(rpId)"
                let credentialIdB64 = Self.base64UrlEncode(credentialID)
                let clientDataHashB64 = Self.base64UrlEncode(clientDataHash)
                let requestObj: [String: Any] = [
                    "challenge": Self.randomChallengeBase64Url(),
                    "rpId": rpId,
                    "userVerification": Self.userVerificationString(userVerification),
                    "allowCredentials": [
                        ["type": "public-key", "id": credentialIdB64]
                    ],
                ]
                let requestJson = try Self.encodeJson(requestObj)
                let responseJson = try await vault.passkeyProviderAssert(
                    requestJson: requestJson,
                    origin: origin,
                    credentialId: credentialIdB64,
                    clientDataJson: nil,
                    clientDataHash: clientDataHashB64,
                    userVerified: true
                )
                let parsed = try Self.decodeJson(responseJson)
                guard let ceremonyId = parsed["ceremony_id"] as? String,
                      let assertion = parsed["assertion_response"] as? [String: Any],
                      let response = assertion["response"] as? [String: Any],
                      let authDataB64 = response["authenticatorData"] as? String,
                      let signatureB64 = response["signature"] as? String,
                      let authData = Self.base64UrlDecode(authDataB64),
                      let signature = Self.base64UrlDecode(signatureB64)
                else {
                    throw ExtensionAuthError.invalidPasskeyResponse
                }
                let resolvedHandle: Data
                if let handleB64 = response["userHandle"] as? String,
                   !handleB64.isEmpty,
                   let decodedHandle = Self.base64UrlDecode(handleB64)
                {
                    resolvedHandle = decodedHandle
                } else {
                    resolvedHandle = userHandleFallback
                }
                _ = try? await vault.passkeyConsumeAssertion(ceremonyId: ceremonyId)

                let credential = ASPasskeyAssertionCredential(
                    userHandle: resolvedHandle,
                    relyingParty: rpId,
                    signature: signature,
                    clientDataHash: clientDataHash,
                    authenticatorData: authData,
                    credentialID: credentialID
                )
                await self.lockVault()
                self.extensionContext.completeAssertionRequest(
                    using: credential,
                    completionHandler: nil
                )
            } catch {
                await self.lockVault()
                self.spinner.stopAnimating()
                self.handleCredentialFailure(error)
            }
        }
    }

    private func providePasskeyRegistration(
        request: ASPasskeyCredentialRequest,
        identity: ASPasskeyCredentialIdentity
    ) {
        spinner.startAnimating()
        statusLabel.isHidden = true
        tableView.isHidden = true
        listController.navigationItem.rightBarButtonItem?.isEnabled = false

        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let vault = try await self.ensureUnlockedVault()
                // rpId and clientDataHash come exclusively from the OS request/identity.
                let rpId = identity.relyingPartyIdentifier
                let origin = "https://\(rpId)"
                let clientDataHashB64 = Self.base64UrlEncode(request.clientDataHash)
                let algorithms = request.supportedAlgorithms.map { alg -> [String: Any] in
                    ["type": "public-key", "alg": alg.rawValue]
                }
                let pubKeyCredParams = algorithms.isEmpty
                    ? [["type": "public-key", "alg": -7]]
                    : algorithms
                var requestObj: [String: Any] = [
                    "rp": ["id": rpId, "name": rpId],
                    "user": [
                        "id": Self.base64UrlEncode(identity.userHandle),
                        "name": identity.userName,
                        "displayName": identity.userName,
                    ],
                    "challenge": Self.randomChallengeBase64Url(),
                    "pubKeyCredParams": pubKeyCredParams,
                    "authenticatorSelection": [
                        "residentKey": "required",
                        "userVerification": Self.userVerificationString(request.userVerificationPreference),
                    ],
                ]
                if #available(iOS 18.0, *), let excluded = request.excludedCredentials, !excluded.isEmpty {
                    requestObj["excludeCredentials"] = excluded.map { desc in
                        ["type": "public-key", "id": Self.base64UrlEncode(desc.credentialID)]
                    }
                }
                let requestJson = try Self.encodeJson(requestObj)
                let responseJson = try await vault.passkeyProviderRegister(
                    requestJson: requestJson,
                    origin: origin,
                    clientDataJson: nil,
                    clientDataHash: clientDataHashB64,
                    userVerified: true
                )
                let parsed = try Self.decodeJson(responseJson)
                guard let ceremonyId = parsed["ceremony_id"] as? String,
                      let attestation = parsed["attestation_response"] as? [String: Any],
                      let rawIdB64 = attestation["rawId"] as? String,
                      let response = attestation["response"] as? [String: Any],
                      let attestationObjectB64 = response["attestationObject"] as? String,
                      let credentialIdData = Self.base64UrlDecode(rawIdB64),
                      let attestationObject = Self.base64UrlDecode(attestationObjectB64)
                else {
                    throw ExtensionAuthError.invalidPasskeyResponse
                }

                let credential = ASPasskeyRegistrationCredential(
                    relyingParty: rpId,
                    clientDataHash: request.clientDataHash,
                    credentialID: credentialIdData,
                    attestationObject: attestationObject
                )
                let newLoginJson = try Self.encodeJson([
                    "name": rpId,
                    "username": identity.userName,
                ])
                _ = try await vault.passkeyStoreRegistered(
                    ceremonyId: ceremonyId,
                    cipherId: nil,
                    newLogin: newLoginJson
                )
                await self.lockVault()
                self.extensionContext.completeRegistrationRequest(
                    using: credential,
                    completionHandler: nil
                )
            } catch {
                await self.lockVault()
                self.spinner.stopAnimating()
                self.handleCredentialFailure(error)
            }
        }
    }

    private func lockVault() async {
        guard let vault = unlockedVault else { return }
        unlockedVault = nil
        try? await vault.lock()
    }

    private func showStatus(_ text: String) {
        statusLabel.text = text
        statusLabel.isHidden = false
        tableView.isHidden = true
    }

    private func friendlyErrorMessage(for error: Error) -> String {
        if let authError = error as? ExtensionAuthError {
            return authError.localizedDescription
        }
        if case BaluardError.SecurityKeyRequired = error {
            return "Hardware security key unlock is not supported in AutoFill. Open Baluard."
        }
        return "Could not unlock vault. Open Baluard to check your vault."
    }

    private func handleCredentialFailure(_ error: Error) {
        if (error as? ExtensionAuthError) == .biometricCanceled {
            extensionContext.cancelRequest(
                withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userCanceled.rawValue)
            )
            return
        }
        logger.error("Credential request failed: \(error.localizedDescription, privacy: .public)")
        showStatus(friendlyErrorMessage(for: error))
    }

    private func cancelWithError(_ code: ASExtensionError.Code) {
        Task { @MainActor [weak self] in
            await self?.lockVault()
            self?.extensionContext.cancelRequest(
                withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue)
            )
        }
    }

    @objc private func cancelTapped() {
        cancelWithError(.userCanceled)
    }

    @objc private func finishConfigurationTapped() {
        extensionContext.completeExtensionConfigurationRequest()
    }

    @objc private func addTapped() {
        guard !otpMode else { return }
        let initialName = targetDomain.isEmpty ? "New Login" : targetDomain
        let addVC = AddCredentialViewController(
            initialName: initialName,
            initialUri: targetUrl,
            onSave: { [weak self] name, username, password, uri in
                guard let self else { return }
                let vault = try await self.ensureUnlockedVault()
                _ = try await self.service.createLogin(
                    vault: vault,
                    name: name,
                    username: username,
                    password: password,
                    uri: uri
                )
                let credential = ASPasswordCredential(user: username, password: password)
                await self.lockVault()
                await MainActor.run {
                    self.extensionContext.completeRequest(
                        withSelectedCredential: credential,
                        completionHandler: nil
                    )
                }
            },
            onCancel: { [weak self] in
                self?.navController?.popViewController(animated: true)
            }
        )
        navController?.pushViewController(addVC, animated: true)
    }

    private static func userVerificationString(
        _ pref: ASAuthorizationPublicKeyCredentialUserVerificationPreference
    ) -> String {
        switch pref {
        case .required: return "required"
        case .discouraged: return "discouraged"
        default: return "preferred"
        }
    }

    private static func randomChallengeBase64Url() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return base64UrlEncode(Data(bytes))
    }

    private static func base64UrlEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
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

    private static func encodeJson(_ obj: [String: Any]) throws -> String {
        let data = try JSONSerialization.data(withJSONObject: obj)
        guard let str = String(data: data, encoding: .utf8) else {
            throw ExtensionAuthError.invalidPasskeyResponse
        }
        return str
    }

    private static func decodeJson(_ str: String) throws -> [String: Any] {
        guard let data = str.data(using: .utf8),
              let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            throw ExtensionAuthError.invalidPasskeyResponse
        }
        return obj
    }

    private static func extractTarget(
        from identifiers: [ASCredentialServiceIdentifier]
    ) -> (url: String, domain: String) {
        guard let first = identifiers.first else { return ("", "") }
        let value = first.identifier
        switch first.type {
        case .domain:
            let url = value.hasPrefix("http://") || value.hasPrefix("https://")
                ? value
                : "https://\(value)"
            return (url, value)
        case .URL:
            let host = URL(string: value)?.host ?? value
            return (value, host)
        @unknown default:
            return (value, value)
        }
    }
}

extension CredentialProviderViewController: UITableViewDataSource, UITableViewDelegate {
    private var hasPasskeySection: Bool { !passkeyMatches.isEmpty }

    func numberOfSections(in tableView: UITableView) -> Int {
        hasPasskeySection ? 2 : 1
    }

    func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        if hasPasskeySection {
            return section == 0 ? "Passkeys" : "Logins"
        }
        return nil
    }

    func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        if hasPasskeySection && section == 0 {
            return passkeyMatches.count
        }
        return matches.count
    }

    func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "CredentialCell", for: indexPath)
        var config = cell.defaultContentConfiguration()

        if hasPasskeySection && indexPath.section == 0 {
            let pk = passkeyMatches[indexPath.row]
            let title = pk.userName.isEmpty ? pk.rpId : pk.userName
            config.text = title
            config.secondaryText = "Passkey for \(pk.rpId)"
            config.image = UIImage(systemName: "person.badge.key.fill")
            cell.contentConfiguration = config
            cell.accessoryType = .disclosureIndicator
            cell.accessibilityLabel = "Passkey for \(title), \(pk.rpId)"
            cell.accessibilityHint = "Double-tap to sign in with passkey"
            cell.accessibilityTraits = .button
            return cell
        }

        let match = matches[indexPath.row]
        let title = match.name.isEmpty ? match.username : match.name
        config.text = title
        config.secondaryText = match.username.isEmpty ? nil : match.username
        config.image = nil
        cell.contentConfiguration = config
        cell.accessoryType = .disclosureIndicator
        cell.accessibilityLabel = match.username.isEmpty ? title : "\(title), \(match.username)"
        cell.accessibilityHint = "Double-tap to fill credentials"
        cell.accessibilityTraits = .button
        return cell
    }

    func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        if hasPasskeySection && indexPath.section == 0, let params = passkeyRequestParams {
            let pk = passkeyMatches[indexPath.row]
            performPasskeyAssertion(
                rpId: pk.rpId,
                credentialID: pk.credentialId,
                userHandleFallback: pk.userHandle,
                clientDataHash: params.clientDataHash,
                userVerification: params.userVerificationPreference
            )
            return
        }
        let match = matches[indexPath.row]
        if otpMode {
            provideOneTimeCode(cipherId: match.id, fromList: true)
        } else {
            providePassword(cipherId: match.id)
        }
    }
}
