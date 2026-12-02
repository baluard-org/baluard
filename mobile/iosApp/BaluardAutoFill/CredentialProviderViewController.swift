import AuthenticationServices
import UIKit

@objc(CredentialProviderViewController)
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let service = ExtensionVaultService()
    private var unlockedVault: MobileVault?
    private var matches: [AutoFillMatch] = []
    private var targetUrl: String = ""
    private var targetDomain: String = ""

    private let tableView = UITableView(frame: .zero, style: .insetGrouped)
    private let statusLabel = UILabel()
    private let spinner = UIActivityIndicatorView(style: .medium)
    private var navController: UINavigationController?
    private let listController = UIViewController()

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemGroupedBackground
        setupNavigation()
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
        let (target, domain) = Self.extractTarget(from: serviceIdentifiers)
        targetUrl = target
        targetDomain = domain

        Task { @MainActor [weak self] in
            await self?.unlockAndLoadMatches(target: target)
        }
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        prepareCredentialList(for: serviceIdentifiers)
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
        switch credentialRequest {
        case let passwordRequest as ASPasswordCredentialRequest:
            guard let identity = passwordRequest.credentialIdentity as? ASPasswordCredentialIdentity,
                  let cipherId = identity.recordIdentifier
            else {
                cancelWithError(.credentialIdentityNotFound)
                return
            }
            providePassword(cipherId: cipherId)

        case is ASPasskeyCredentialRequest:
            // Passkey assertion/registration is wired in Phase 5.
            cancelWithError(.failed)

        default:
            cancelWithError(.failed)
        }
    }

    override func prepareInterfaceForExtensionConfiguration() {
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

    // MARK: - UI Setup

    private func setupNavigation() {
        listController.title = "Baluard"
        listController.view.backgroundColor = .systemGroupedBackground

        listController.navigationItem.leftBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .cancel,
            target: self,
            action: #selector(cancelTapped)
        )
        listController.navigationItem.rightBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .add,
            target: self,
            action: #selector(addTapped)
        )
        listController.navigationItem.rightBarButtonItem?.isEnabled = false

        tableView.dataSource = self
        tableView.delegate = self
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "CredentialCell")
        tableView.translatesAutoresizingMaskIntoConstraints = false

        statusLabel.font = .preferredFont(forTextStyle: .body)
        statusLabel.textColor = .secondaryLabel
        statusLabel.textAlignment = .center
        statusLabel.numberOfLines = 0
        statusLabel.translatesAutoresizingMaskIntoConstraints = false
        statusLabel.isHidden = true

        spinner.hidesWhenStopped = true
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
        nav.view.frame = view.bounds
        nav.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(nav.view)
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
            let found = try await service.queryLogins(vault: vault, target: target)
            matches = found
            spinner.stopAnimating()
            listController.navigationItem.rightBarButtonItem?.isEnabled = true

            if found.isEmpty {
                showStatus("No saved logins for \(targetDomain.isEmpty ? "this site" : targetDomain). Tap + to add one.")
            } else {
                tableView.isHidden = false
                tableView.reloadData()
            }
        } catch {
            spinner.stopAnimating()
            listController.navigationItem.rightBarButtonItem?.isEnabled = false
            showStatus(error.localizedDescription)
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
                self.spinner.stopAnimating()
                self.showStatus(error.localizedDescription)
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
    func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        matches.count
    }

    func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "CredentialCell", for: indexPath)
        let match = matches[indexPath.row]
        var config = cell.defaultContentConfiguration()
        config.text = match.name.isEmpty ? match.username : match.name
        config.secondaryText = match.username.isEmpty ? nil : match.username
        cell.contentConfiguration = config
        cell.accessoryType = .disclosureIndicator
        return cell
    }

    func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        let match = matches[indexPath.row]
        providePassword(cipherId: match.id)
    }
}
