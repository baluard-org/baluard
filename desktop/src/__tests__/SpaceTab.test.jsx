import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, fireEvent, waitFor, cleanup } from "@solidjs/testing-library";

vi.mock("../i18n/index.jsx", () => ({
  useI18n: () => ({
    t: (k, vars) => (vars ? `${k}:${JSON.stringify(vars)}` : k),
    locale: () => "en",
    setLocale: vi.fn(),
  }),
}));

const daemonMock = vi.fn();
vi.mock("../lib/daemon.js", () => ({
  daemon: (...args) => daemonMock(...args),
}));

vi.mock("../context/toastSignal.js", () => ({
  toastError: vi.fn(),
  toastSuccess: vi.fn(),
  toastWarning: vi.fn(),
}));

vi.mock("./FocusTrap.jsx", () => ({ default: () => null }));
vi.mock("../components/FocusTrap.jsx", () => ({ default: () => null }));
vi.mock("../components/TypedConfirmModal.jsx", () => ({ default: () => null }));
vi.mock("../components/ConfirmModal.jsx", () => ({
  default: (props) =>
    props.show ? (
      <div data-testid="confirm-modal">
        <div data-testid="confirm-title">{props.title}</div>
        <div data-testid="confirm-body">{props.body}</div>
        <button data-testid="confirm-submit" onClick={props.onConfirm}>
          {props.confirmLabel}
        </button>
      </div>
    ) : null,
}));

import SpaceTab from "../components/SpaceTab.jsx";
import { AuthContext } from "../context/AuthContext.jsx";

describe("SpaceTab pending-ops fingerprint display", () => {
  beforeEach(() => {
    cleanup();
    daemonMock.mockReset();
  });

  it("shows member display name and key fingerprint in pending row and confirm modal", async () => {
    const pubkey =
      "11223344556677889900aabbccddeeff0011223344556677889900aabbccddeeff";
    daemonMock.mockImplementation(async (action) => {
      if (action === "space.settings") return JSON.stringify({ quorum_admin_ops: 2 });
      if (action === "approvals.list") {
        return JSON.stringify({
          pending: [
            {
              kind: "transfer_ownership",
              params: { new_member_id: "m-ada" },
              approvals: ["m-owner"],
              required: 2,
            },
          ],
        });
      }
      if (action === "members.list") {
        return JSON.stringify({
          members: [
            {
              id: "m-ada",
              display_name: "Ada",
              identity_signing_pubkey: pubkey,
            },
          ],
        });
      }
      if (action === "space.status") return JSON.stringify({ team: true, prepared: true, missing: 0 });
      if (action === "space.kit.status") return JSON.stringify({ enabled: false });
      return JSON.stringify({});
    });

    const authValue = {
      vaultInfo: () => ({ id: "v1", name: "Team", role: "admin" }),
      refreshVaultList: vi.fn(),
      selectVault: vi.fn(),
    };

    const { getByText, getByTestId } = render(() => (
      <AuthContext value={authValue}>
        <SpaceTab />
      </AuthContext>
    ));

    await waitFor(() => {
      expect(getByText(/Ada \(11223344…ccddeeff\)/)).toBeTruthy();
    });

    fireEvent.click(getByText("people.approve"));

    await waitFor(() => {
      const body = getByTestId("confirm-body").textContent;
      expect(body).toContain("Ada (11223344…ccddeeff)");
    });
  });

  it("falls back to display name when member has no identity_signing_pubkey", async () => {
    daemonMock.mockImplementation(async (action) => {
      if (action === "space.settings") return JSON.stringify({ quorum_admin_ops: 2 });
      if (action === "approvals.list") {
        return JSON.stringify({
          pending: [
            {
              kind: "ownership_claim",
              initiated_by: "m-bob",
              params: { new_owner_id: "m-bob" },
              approvals: [],
              required: 2,
            },
          ],
        });
      }
      if (action === "members.list") {
        return JSON.stringify({
          members: [
            {
              id: "m-bob",
              display_name: "Bob",
              identity_signing_pubkey: null,
            },
          ],
        });
      }
      if (action === "space.status") return JSON.stringify({ team: true, prepared: true, missing: 0 });
      if (action === "space.kit.status") return JSON.stringify({ enabled: false });
      return JSON.stringify({});
    });

    const authValue = {
      vaultInfo: () => ({ id: "v1", name: "Team", role: "admin" }),
      refreshVaultList: vi.fn(),
      selectVault: vi.fn(),
    };

    const { getByText, getByTestId } = render(() => (
      <AuthContext value={authValue}>
        <SpaceTab />
      </AuthContext>
    ));

    await waitFor(() => {
      expect(getByText(/Bob/)).toBeTruthy();
    });

    fireEvent.click(getByText("people.approve"));

    await waitFor(() => {
      const body = getByTestId("confirm-body").textContent;
      expect(body).toContain('"name":"Bob"');
      expect(body).not.toContain("()");
    });
  });
});
