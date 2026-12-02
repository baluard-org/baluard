import UIKit

final class AddCredentialViewController: UIViewController {
    private let initialName: String
    private let initialUri: String
    private let onSave: @Sendable (String, String, String, String) async throws -> Void
    private let onCancel: () -> Void

    private let nameField = UITextField()
    private let usernameField = UITextField()
    private let passwordField = UITextField()
    private let uriField = UITextField()
    private let errorLabel = UILabel()
    private let spinner = UIActivityIndicatorView(style: .medium)

    init(
        initialName: String,
        initialUri: String,
        onSave: @escaping @Sendable (String, String, String, String) async throws -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.initialName = initialName
        self.initialUri = initialUri
        self.onSave = onSave
        self.onCancel = onCancel
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "New Login"
        view.backgroundColor = .systemGroupedBackground

        navigationItem.leftBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .cancel,
            target: self,
            action: #selector(cancelTapped)
        )
        navigationItem.rightBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .save,
            target: self,
            action: #selector(saveTapped)
        )

        configureField(nameField, placeholder: "Name (e.g. GitHub)", text: initialName)
        configureField(usernameField, placeholder: "Username or email", text: "")
        usernameField.autocapitalizationType = .none
        usernameField.autocorrectionType = .no
        usernameField.keyboardType = .emailAddress

        configureField(passwordField, placeholder: "Password", text: "")
        passwordField.isSecureTextEntry = true
        passwordField.autocapitalizationType = .none
        passwordField.autocorrectionType = .no

        configureField(uriField, placeholder: "Website URL", text: initialUri)
        uriField.autocapitalizationType = .none
        uriField.autocorrectionType = .no
        uriField.keyboardType = .URL

        let generateButton = UIButton(type: .system)
        generateButton.setTitle("Generate Strong Password", for: .normal)
        generateButton.contentHorizontalAlignment = .leading
        generateButton.addTarget(self, action: #selector(generateTapped), for: .touchUpInside)

        errorLabel.textColor = .systemRed
        errorLabel.font = .preferredFont(forTextStyle: .footnote)
        errorLabel.numberOfLines = 0
        errorLabel.isHidden = true

        spinner.hidesWhenStopped = true

        let stack = UIStackView(arrangedSubviews: [
            nameField,
            usernameField,
            passwordField,
            generateButton,
            uriField,
            errorLabel,
            spinner,
        ])
        stack.axis = .vertical
        stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false

        view.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 20),
            stack.leadingAnchor.constraint(equalTo: view.layoutMarginsGuide.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: view.layoutMarginsGuide.trailingAnchor),
        ])
    }

    private func configureField(_ field: UITextField, placeholder: String, text: String) {
        field.borderStyle = .roundedRect
        field.placeholder = placeholder
        field.text = text
        field.heightAnchor.constraint(greaterThanOrEqualToConstant: 44).isActive = true
    }

    @objc private func generateTapped() {
        let config = PasswordConfig(length: 20, upper: true, numbers: true, symbols: true)
        if let generated = try? generatePassword(config: config) {
            passwordField.text = generated
            passwordField.isSecureTextEntry = false
        }
    }

    @objc private func cancelTapped() {
        onCancel()
    }

    @objc private func saveTapped() {
        let name = (nameField.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let username = (usernameField.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let password = passwordField.text ?? ""
        let uri = (uriField.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines)

        guard !name.isEmpty, !password.isEmpty else {
            showError("Name and password are required.")
            return
        }

        errorLabel.isHidden = true
        navigationItem.rightBarButtonItem?.isEnabled = false
        spinner.startAnimating()

        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                try await self.onSave(name, username, password, uri)
            } catch {
                self.navigationItem.rightBarButtonItem?.isEnabled = true
                self.spinner.stopAnimating()
                self.showError(error.localizedDescription)
            }
        }
    }

    private func showError(_ message: String) {
        errorLabel.text = message
        errorLabel.isHidden = false
    }
}
