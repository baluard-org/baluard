import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render } from "@solidjs/testing-library";
import { createSignal } from "solid-js";

const [createPassword, setCreatePassword] = createSignal("");
const [activeVault, setActiveVault] = createSignal(null);
const [status, setStatus] = createSignal("welcome");
const authMock = {
	status,
	setStatus: vi.fn((s) => setStatus(s)),
	activeVault,
	createPassword,
	setCreatePassword: vi.fn((p) => setCreatePassword(p)),
	refreshActiveVault: vi.fn(async () => {}),
	setSwitchTarget: vi.fn(),
	createVault: vi.fn(),
};

vi.mock("@tauri-apps/plugin-dialog", () => ({
	open: vi.fn(async () => null),
}));

vi.mock("../context/AuthContext.jsx", () => ({
	useAuth: () => authMock,
}));

vi.mock("../i18n/index.jsx", () => ({
	useI18n: () => ({
		t: (k) => k,
		locale: () => "en",
		setLocale: vi.fn(),
	}),
}));

vi.mock("../context/toastSignal.js", () => ({
	toastError: vi.fn(),
	toastSuccess: vi.fn(),
	toastWarning: vi.fn(),
}));

vi.mock("../lib/cloneFlow.js", () => ({
	registerLocalVault: vi.fn(),
}));

vi.mock("../components/ThemeToggleFloating.jsx", () => ({
	default: () => null,
}));

import WelcomeScreen from "../components/WelcomeScreen.jsx";
import CreateVaultScreen from "../components/CreateVaultScreen.jsx";

describe("Desktop onboarding UX", () => {
	afterEach(() => {
		cleanup();
		vi.clearAllMocks();
		setCreatePassword("");
		setActiveVault(null);
		setStatus("welcome");
	});

	it("WelcomeScreen keeps advanced local/recovery options collapsed by default", () => {
		const { container } = render(() => <WelcomeScreen />);
		expect(container.querySelector(".welcome-screen__btn-new")).not.toBeNull();
		expect(container.querySelector(".welcome-screen__btn-download")).not.toBeNull();

		const details = container.querySelector("details.welcome-screen__advanced");
		expect(details).not.toBeNull();
		expect(details.hasAttribute("open")).toBe(false);
		expect(details.querySelector(".welcome-screen__btn-open")).not.toBeNull();

		const recoverBtn = details.querySelector('[data-testid="welcome-recover-link"]');
		expect(recoverBtn).not.toBeNull();
		fireEvent.click(recoverBtn);
		expect(authMock.setStatus).toHaveBeenCalledWith("recover");
	});

	it("CreateVaultScreen collapses slug editing, omits the family picker, shows inline password hints, and returns to welcome when no vault exists", async () => {
		const { container, getByText, queryByText } = render(() => <CreateVaultScreen />);

		expect(queryByText("create.purposeTitle")).toBeNull();
		expect(queryByText("create.purposeFamily")).toBeNull();

		const adv = container.querySelector("details.create-vault-screen__advanced");
		expect(adv).not.toBeNull();
		expect(adv.hasAttribute("open")).toBe(false);

		const pw = container.querySelector("#create-password");
		const confirm = container.querySelector("#create-confirm");
		fireEvent.input(pw, { target: { value: "short" } });
		await Promise.resolve();
		expect(getByText("create.passwordHint")).toBeTruthy();

		fireEvent.input(confirm, { target: { value: "different" } });
		await Promise.resolve();
		expect(getByText("create.errorMismatch")).toBeTruthy();

		const backBtn = container.querySelector(".create-vault-screen__back-btn");
		fireEvent.click(backBtn);
		expect(authMock.setStatus).toHaveBeenCalledWith("welcome");
		expect(authMock.setCreatePassword).toHaveBeenCalledWith("");
	});
});
