import { open } from "@tauri-apps/plugin-dialog";
import { createSignal, Show, useContext } from "solid-js";
import { useAuth } from "../context/AuthContext.jsx";
import { VaultSwitcherContext } from "../context/VaultSwitcherContext.jsx";
import { toastError, toastSuccess } from "../context/toastSignal.js";
import { useI18n } from "../i18n/index.jsx";
import { registerLocalVault } from "../lib/cloneFlow.js";
import { sanitizeError } from "../lib/utils.js";
import CloneFromProviderScreen from "./CloneFromProviderScreen.jsx";
import { IconDownload, IconFolder, IconLock, IconPlus, IconBaluardLogo } from "./Icon.jsx";

// Phase 4 wizard first screen: three entry points.
//   New vault              -> existing create flow (status "init")
//   Download from provider -> CloneFromProviderScreen (clone + unlock)
//   Open local vault       -> advanced: native dir picker -> vaults.register_local -> login
export default function WelcomeScreen() {
	const { t } = useI18n();
	const auth = useAuth();
	const switcher = useContext(VaultSwitcherContext);
	const [view, setView] = createSignal("menu"); // menu | clone

	async function openLocal() {
		try {
			const selected = await open({ directory: true, multiple: false });
			if (!selected) return;
			const { slug } = await registerLocalVault(selected);
			toastSuccess(t("welcome.openLocal"));
			// Refresh the active-vault signal so the login screen shows it, then
			// drop into the normal unlock flow.
			await auth.refreshActiveVault();
			if (switcher) await switcher.refresh();
			auth.setSwitchTarget(slug);
			auth.setStatus("locked");
		} catch (e) {
			toastError(sanitizeError(e, t));
		}
	}

	return (
		<Show
			when={view() === "clone"}
			fallback={
				<div class="welcome-screen flex justify-center h-full overflow-y-auto bg-radial from-[var(--color-detail)] to-[var(--color-bg)] px-4 py-8">
					<div class="welcome-screen__card w-full max-w-md my-auto p-8 rounded-2xl bg-[var(--color-sidebar)] border border-[var(--color-border)] shadow-2xl motion-fade-up">
						<div class="welcome-screen__header text-center mb-8">
							<div class="w-24 h-24 mx-auto mb-4 flex items-center justify-center">
								<IconBaluardLogo class="w-24 h-24 object-contain logo-shadow" />
							</div>
							<h1 class="text-2xl font-bold tracking-tight text-[var(--color-text)]">
								{t("welcome.title").replace("Baluard", "")}<span class="font-logo">Baluard</span>
							</h1>
							<p class="text-sm text-[var(--color-muted)] mt-1">
								{t("welcome.subtitle")}
							</p>
						</div>

						<div class="flex flex-col gap-3">
							<button
								type="button"
								onClick={() => auth.setStatus("init")}
								class="welcome-screen__btn-new w-full px-4 py-4 rounded-xl bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] text-[var(--color-primary-text)] transition-all shadow-lg flex items-start gap-3.5 text-left cursor-pointer"
							>
								<IconPlus class="w-5 h-5 mt-0.5 shrink-0" />
								<div class="min-w-0">
									<div class="font-semibold leading-snug">{t("welcome.newVault")}</div>
									<div class="text-xs opacity-85 mt-0.5 font-normal">{t("welcome.newVaultDesc")}</div>
								</div>
							</button>

							<button
								type="button"
								onClick={() => setView("clone")}
								class="welcome-screen__btn-download w-full px-4 py-4 rounded-xl border border-[var(--color-border)] bg-[var(--color-bg)] hover:border-[var(--color-primary)] text-[var(--color-text)] transition-all flex items-start gap-3.5 text-left cursor-pointer"
							>
								<IconDownload class="w-5 h-5 mt-0.5 shrink-0 text-[var(--color-primary-strong)]" />
								<div class="min-w-0">
									<div class="font-semibold leading-snug">{t("welcome.downloadFromProvider")}</div>
									<div class="text-xs text-[var(--color-muted)] mt-0.5 font-normal">{t("welcome.downloadFromProviderDesc")}</div>
								</div>
							</button>

							<details class="welcome-screen__advanced mt-2 rounded-xl border border-[var(--color-border)] bg-[var(--color-bg)]/50">
								<summary class="px-4 py-3 text-xs font-semibold uppercase tracking-wide text-[var(--color-muted)] hover:text-[var(--color-text)] cursor-pointer select-none list-none flex items-center justify-between">
									<span>{t("welcome.moreOptions")}</span>
									<span class="text-[10px] opacity-70">+</span>
								</summary>
								<div class="px-3 pb-3 pt-1 flex flex-col gap-2">
									<button
										type="button"
										onClick={openLocal}
										class="welcome-screen__btn-open w-full px-3.5 py-3 rounded-xl border border-[var(--color-border)] bg-[var(--color-bg)] hover:border-[var(--color-primary)] text-left transition-all flex items-start gap-3 cursor-pointer"
									>
										<IconFolder class="w-4 h-4 mt-0.5 shrink-0 text-[var(--color-muted)]" />
										<div class="min-w-0">
											<div class="text-sm font-medium text-[var(--color-text)]">{t("welcome.openLocal")}</div>
											<div class="text-[11px] text-[var(--color-muted)] mt-0.5">{t("welcome.openLocalDesc")}</div>
										</div>
									</button>

									<button
										type="button"
										onClick={() => auth.setStatus("recover")}
										class="w-full py-2 text-xs text-[var(--color-muted)] hover:text-[var(--color-text)] transition-colors cursor-pointer text-center"
										data-testid="welcome-recover-link"
									>
										{t("recover.welcomeLink")}
									</button>
								</div>
							</details>
						</div>

						<Show when={auth.activeVault()}>
							<div class="mt-6 text-center border-t border-[var(--color-border)] pt-4">
								<button
									type="button"
									onClick={() => auth.setStatus("locked")}
									class="text-sm font-medium text-[var(--color-muted)] hover:text-[var(--color-text)] transition-colors cursor-pointer"
								>
									{t("welcome.backToLogin")}
								</button>
							</div>
						</Show>
					</div>
				</div>
			}
		>
			<CloneFromProviderScreen onCancel={() => setView("menu")} />
		</Show>
	);
}
