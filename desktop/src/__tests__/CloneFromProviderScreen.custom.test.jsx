import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, waitFor } from "@solidjs/testing-library";

const calls = [];
let responses = {};
const authSpies = {
	refreshActiveVault: vi.fn(async () => {}),
	setSwitchTarget: vi.fn(),
	setStatus: vi.fn(),
	setVaultInfo: vi.fn(),
};

vi.mock("../lib/daemon.js", () => ({
	daemon: async (action, payload = "") => {
		calls.push({ action, payload });
		const r = responses[action];
		if (r instanceof Error) throw r;
		return r ?? "";
	},
}));

vi.mock("../i18n/index.jsx", () => ({
	useI18n: () => ({ t: (k) => k }),
}));

vi.mock("../context/toastSignal.js", () => ({
	toastError: vi.fn(),
	toastSuccess: vi.fn(),
}));

vi.mock("../lib/providerConnect.js", () => ({
	createProviderConnect: () => ({
		connect: async () => ({}),
		dispose: () => {},
	}),
}));

vi.mock("../context/AuthContext.jsx", () => ({
	useAuth: () => authSpies,
}));

vi.mock("../components/ExternalLink.jsx", () => ({
	default: (props) => <a href={props.href}>{props.children}</a>,
}));
vi.mock("../components/CopyButton.jsx", () => ({
	default: () => <button type="button" />,
}));

import CloneFromProviderScreen from "../components/CloneFromProviderScreen.jsx";
import { slugFromGitUrl, validateCustomGitUrl } from "../lib/cloneFlow.js";

beforeEach(() => {
	calls.length = 0;
	responses = {};
	vi.clearAllMocks();
});

afterEach(() => {
	cleanup();
});

describe("slugFromGitUrl", () => {
	it("extracts normalized slug from HTTPS and SSH URLs", () => {
		expect(slugFromGitUrl("https://git.example.com/alice/My_Vault.git")).toBe("my-vault");
		expect(slugFromGitUrl("git@git.example.com:alice/team-vault.git/")).toBe("team-vault");
		expect(slugFromGitUrl("ssh://git@git.example.com:2222/vaults/work.git")).toBe("work");
		expect(slugFromGitUrl("")).toBe("vault");
	});
});

describe("CloneFromProviderScreen custom git server", () => {
	it("hides the custom git server form behind a collapsed toggle by default", () => {
		const { container } = render(() => <CloneFromProviderScreen onCancel={() => {}} />);
		expect(container.querySelector(".clone-screen__custom-toggle")).not.toBeNull();
		expect(container.querySelector(".clone-screen__custom-form")).toBeNull();
	});

	it("clones from a custom git server with username and password/PAT", async () => {
		responses["vault.clone_start"] = JSON.stringify({ job_id: "J-custom" });
		responses["vault.clone_progress"] = JSON.stringify({
			pct: 100,
			objects_received: 5,
			total_objects: 5,
			bytes_received: 1200,
			phase: "done",
			done: true,
		});
		responses["vault.clone_finalize"] = JSON.stringify({
			slug: "my-vault",
			path: "/tmp/my-vault",
		});

		const { container, getByPlaceholderText } = render(() => (
			<CloneFromProviderScreen onCancel={() => {}} />
		));

		fireEvent.click(container.querySelector(".clone-screen__custom-toggle"));
		await waitFor(() =>
			expect(container.querySelector(".clone-screen__custom-form")).not.toBeNull(),
		);

		fireEvent.input(getByPlaceholderText("clone.customUrlPlaceholder"), {
			target: { value: "https://git.example.com/esteban/my-vault.git" },
		});
		fireEvent.input(getByPlaceholderText("clone.customUsernamePlaceholder"), {
			target: { value: "esteban" },
		});
		fireEvent.input(getByPlaceholderText("clone.customTokenPlaceholder"), {
			target: { value: "pat-secret-123" },
		});
		await Promise.resolve();

		fireEvent.submit(container.querySelector(".clone-screen__custom-form"));

		await waitFor(() =>
			expect(calls.some((c) => c.action === "vault.clone_finalize")).toBe(true),
		);

		const startCall = calls.find((c) => c.action === "vault.clone_start");
		expect(startCall).toBeTruthy();
		const payload = JSON.parse(startCall.payload);
		expect(payload).toEqual({
			clone_url: "https://git.example.com/esteban/my-vault.git",
			provider: "custom",
			slug: "my-vault",
			display_name: "my-vault",
			credentials: {
				host: "git.example.com",
				username: "esteban",
				token: "pat-secret-123",
			},
		});

		// Advances directly to the unlock/enroll step.
		await waitFor(() =>
			expect(container.querySelector("input[type=password]")).not.toBeNull(),
		);
	});

	it("probes connection and supports SSH host-key trust before cloning", async () => {
		let probeCount = 0;
		responses["git.git_probe"] = "";
		const { container, getByPlaceholderText, getByText } = render(() => (
			<CloneFromProviderScreen onCancel={() => {}} />
		));

		// Override daemon mock response per call for probe -> trust -> probe.
		responses["git.git_probe"] = JSON.stringify({
			ok: false,
			kind: "host-untrusted",
			detail: JSON.stringify({
				host_key_untrusted: {
					key_type: "ssh-ed25519",
					fingerprint: "SHA256:abc123",
					attempt_id: "att-1",
					known_other_type: false,
				},
			}),
		});
		responses["git.git_hostkey_trust"] = JSON.stringify({ trusted: true });

		fireEvent.click(container.querySelector(".clone-screen__custom-toggle"));
		await waitFor(() =>
			expect(container.querySelector(".clone-screen__custom-form")).not.toBeNull(),
		);
		fireEvent.input(getByPlaceholderText("clone.customUrlPlaceholder"), {
			target: { value: "ssh://git@git.example.com/esteban/vault.git" },
		});
		await Promise.resolve();
		fireEvent.click(container.querySelector(".clone-screen__custom-probe"));

		await waitFor(() => expect(getByText("SHA256:abc123")).toBeTruthy());

		responses["git.git_probe"] = JSON.stringify({ ok: true });
		fireEvent.click(container.querySelector(".clone-screen__custom-trust"));

		await waitFor(() =>
			expect(calls.some((c) => c.action === "git.git_hostkey_trust")).toBe(true),
		);
		await waitFor(() =>
			expect(getByText("clone.customProbeOk")).toBeTruthy(),
		);
		probeCount = calls.filter((c) => c.action === "git.git_probe").length;
		expect(probeCount).toBe(2);

		// Editing username or token clears the stale probe-ok state.
		fireEvent.input(getByPlaceholderText("clone.customTokenPlaceholder"), {
			target: { value: "new-token" },
		});
		await Promise.resolve();
		expect(() => getByText("clone.customProbeOk")).toThrow();
	});

	it("still rejects an empty repository when cloning", async () => {
		responses["git.git_probe"] = JSON.stringify({
			ok: false,
			kind: "empty",
			detail: "remote repository is empty",
		});
		const { container, getByPlaceholderText, getByText, queryByText } = render(() => (
			<CloneFromProviderScreen onCancel={() => {}} />
		));

		fireEvent.click(container.querySelector(".clone-screen__custom-toggle"));
		await waitFor(() =>
			expect(container.querySelector(".clone-screen__custom-form")).not.toBeNull(),
		);
		fireEvent.input(getByPlaceholderText("clone.customUrlPlaceholder"), {
			target: { value: "ssh://git@git.example.com/esteban/empty.git" },
		});
		await Promise.resolve();
		fireEvent.click(container.querySelector(".clone-screen__custom-probe"));

		await waitFor(() => expect(getByText("remote repository is empty")).toBeTruthy());
		expect(queryByText("clone.customProbeOk")).toBeNull();
	});

	it("rejects embedded URL credentials and unsupported schemes", async () => {
		const { container, getByPlaceholderText, getByText } = render(() => (
			<CloneFromProviderScreen onCancel={() => {}} />
		));

		fireEvent.click(container.querySelector(".clone-screen__custom-toggle"));
		await waitFor(() =>
			expect(container.querySelector(".clone-screen__custom-form")).not.toBeNull(),
		);

		fireEvent.input(getByPlaceholderText("clone.customUrlPlaceholder"), {
			target: { value: "https://alice:secret@git.example.com/alice/vault.git" },
		});
		await Promise.resolve();
		fireEvent.submit(container.querySelector(".clone-screen__custom-form"));
		await waitFor(() =>
			expect(getByText("clone.customErrorEmbeddedCreds")).toBeTruthy(),
		);
		expect(calls.some((c) => c.action === "vault.clone_start")).toBe(false);

		expect(validateCustomGitUrl("file:///tmp/vault")).toBe("unsupported-scheme");
		expect(validateCustomGitUrl("ext::sh -c evil")).toBe("unsupported-scheme");
	});

	it("hides the destructive re-download button when a custom slug clashes", async () => {
		responses["vault.clone_start"] = new Error(
			"A vault 'vault' is already registered. Remove it first.",
		);
		responses["vaults.list"] = JSON.stringify([]);

		const { container, getByPlaceholderText, queryByText } = render(() => (
			<CloneFromProviderScreen onCancel={() => {}} />
		));

		fireEvent.click(container.querySelector(".clone-screen__custom-toggle"));
		await waitFor(() =>
			expect(container.querySelector(".clone-screen__custom-form")).not.toBeNull(),
		);
		fireEvent.input(getByPlaceholderText("clone.customUrlPlaceholder"), {
			target: { value: "https://git.example.com/bob/vault.git" },
		});
		await Promise.resolve();
		fireEvent.submit(container.querySelector(".clone-screen__custom-form"));

		await waitFor(() =>
			expect(container.querySelector(".clone-screen__clash")).not.toBeNull(),
		);
		expect(queryByText("clone.clashOpenExisting")).not.toBeNull();
		expect(queryByText("clone.clashReimport")).toBeNull();
	});
});
