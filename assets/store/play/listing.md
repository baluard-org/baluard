# Baluard Password Manager Play store listing

App name: Baluard Password Manager

Short description: Passwords, passkeys and TOTP on your device. No accounts, no servers.

Full description:

Baluard keeps your passwords, passkeys, and one-time codes in an encrypted vault that lives on your device. Nothing sits on our servers, because there are no servers. Your vault is a file you own, and every change stays local until you choose to sync.

If you want a backup you control, connect a vault to your own GitHub, GitLab, or Codeberg repository. Sync runs between your devices and your repo. We never see it. Your hosting account, your keys, your data.

What Baluard does today:
- AES-256-GCM encryption with Argon2id key derivation
- Passkeys and TOTP verification codes stored beside your logins
- Android Autofill for apps and browsers
- Optional accessibility fill fallback for apps and browsers where Android Autofill does not work
- Offline first. Create, edit, and search with no connection
- Optional Git sync to your own repository, with signed history
- Open source under GPL-3.0. Audit it, fork it, leave when you want. No lock-in.

AccessibilityService API (accessibility fill):
Baluard offers an optional fill method that uses Android's AccessibilityService API, for apps and browsers where Android Autofill does not work. It is off by default. To use it, you accept an in-app disclosure, enable the service in Android settings, and tap the Baluard tile in Quick Settings. Baluard then reads the screen to find login fields and fills the login you choose. Screen content is processed on your device and is not sent to Baluard or third parties. If you choose Autofill & save, Baluard saves the web address or app ID to that entry in your encrypted vault. Baluard is not an accessibility tool.

What Baluard does not do:
- No accounts. There is nothing to sign up for.
- No analytics, no trackers, no telemetry.
- No cloud vaults. Nothing to breach on our side.

Pricing and subscription:
Local storage stays free and unlimited. It covers passwords, passkeys, cards, identities, notes, and TOTP verification codes. Baluard Supporter is an optional auto-renewing subscription (9.99 USD per year, with a 14-day free trial through Google Play) that unlocks vault sync to your own git repository and shared vaults. Your vault always stays on your device, and the same app is available free on F-Droid.

Please report anything odd to support@baluard.app so we can fix it. Thanks for trying Baluard.

Category: Tools

Website: https://baluard.app

Contact email: baluard@baluard.app

Privacy policy: https://baluard.app/privacy/

App icon: app-icon-512.png

Feature graphic: feature-graphic-1024x500.png

Phone screenshots: phone/01-login-list-1080x2340.png, phone/02-entry-detail-totp-1080x2340.png, phone/03-editor-1080x2340.png, phone/04-unlock-1080x2340.png, phone/05-security-settings-1080x2340.png
