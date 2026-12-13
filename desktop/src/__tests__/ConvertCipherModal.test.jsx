import { cleanup, fireEvent, render } from "@solidjs/testing-library";
import { afterEach, describe, expect, it, vi } from "vitest";
import ConvertCipherModal from "../components/ConvertCipherModal.jsx";
import { I18nProvider } from "../i18n/index.jsx";

// Mount the picker inside the i18n provider (the panel pulls types.* and
// convert.* keys). Cipher is a Login: login itself must not be offered,
// and the key targets are absent by design (ADR 0125).
function mountModal(cipher = { id: "c1", type: "login" }) {
	const onConvert = vi.fn();
	const utils = render(() => (
		<I18nProvider>
			<ConvertCipherModal
				show
				cipher={cipher}
				onConvert={onConvert}
				onClose={() => {}}
			/>
		</I18nProvider>
	));
	return { onConvert, ...utils };
}

afterEach(cleanup);

describe("ConvertCipherModal", () => {
	it("offers the conversion targets, excluding the current kind and key kinds", () => {
		const { queryByTestId } = mountModal();
		expect(queryByTestId("convert-target-secureNote")).toBeTruthy();
		expect(queryByTestId("convert-target-card")).toBeTruthy();
		expect(queryByTestId("convert-target-login")).toBeFalsy();
		expect(queryByTestId("convert-target-sshKey")).toBeFalsy();
		expect(queryByTestId("convert-target-signingKey")).toBeFalsy();
	});

	it("refuses to confirm until a target is picked, then reports the choice", async () => {
		const { getByTestId, onConvert } = mountModal();
		const confirm = () =>
			document.querySelector('[data-testid="confirm-accept"]');
		fireEvent.click(confirm());
		await Promise.resolve();
		expect(onConvert).not.toHaveBeenCalled();
		fireEvent.click(getByTestId("convert-target-secureNote"));
		// Child-signal propagation flushes on microtasks (see
		// ConfirmModalReactivity.test.jsx).
		await Promise.resolve();
		await Promise.resolve();
		expect(confirm().disabled).toBe(false);
		fireEvent.click(confirm());
		await Promise.resolve();
		expect(onConvert).toHaveBeenCalledWith("secureNote");
	});
});
