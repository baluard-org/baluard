import { invoke } from "@tauri-apps/api/core";

export function persistDesktopPrefs(patch) {
  try {
    if (typeof window !== "undefined" && window.__TAURI_INTERNALS__) {
      invoke("update_desktop_prefs", { patch }).catch(() => {});
    }
  } catch { /* noop */ }
}
