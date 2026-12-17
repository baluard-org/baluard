Baluard portable (Windows x64)
==============================

Run: double-click baluard-portable.exe. No install, no admin rights.
Runs on Windows 11, x64.

First run: Baluard needs the Microsoft WebView2 runtime to show its
interface. Windows 11 normally ships it. When the machine does not have
it, or has an old version, Baluard offers to install the current
runtime. The install is for your Windows user only, needs no admin
rights, and needs internet once; Baluard starts when it finishes.
Accepting the install writes to your Windows user profile
(%LOCALAPPDATA%\Microsoft\EdgeWebView and related settings). Everything
Baluard itself stores stays in the Baluard folder.

Everything Baluard stores lives in the data\ folder next to the
executable: vaults, settings, logs, and provider tokens. The vault is
encrypted. Provider tokens are stored as files, so the Windows Credential
Manager is never used; this also means PIN and biometric unlock are not
available in the portable build.

Offline use: if this machine must stay fully offline, put a Microsoft
WebView2 Fixed Version runtime in a WebView2\ folder next to
baluard-portable.exe. Baluard uses that runtime instead of installing
anything, and the first-run offer does not appear.

Updates: the app checks GitHub for new versions and offers them in-app.
Accept the prompt and Baluard downloads, verifies, and installs the
update itself, then restarts. Your vaults in data\ are kept. Updating
writes only inside the Baluard folder (the one-time runtime install
above is the exception, and only when you accept it). During the final
install step the app closes for a moment and comes back on its own: do
not start it again while that is happening. Keep about 1 GB free on the
drive for the download and the swap. `baluard self-update` stays
disabled; the app handles updates.

Advanced: baluard-portable.exe also forwards commands to the CLI in a
terminal, using the same data folder. The SSH agent is not served by the
portable build.

Not included in the portable build:
- Browser extension integration (needs the installed version).

The zip is not code-signed. Windows may show a SmartScreen warning on
first run: choose More info, then Run anyway.

Before ejecting the drive, quit Baluard fully (close the window), so the
daemon can stop writing.

Keep the drive formatted NTFS or exFAT.
Only one Baluard window runs per Windows session: starting a second copy focuses the existing window instead.
