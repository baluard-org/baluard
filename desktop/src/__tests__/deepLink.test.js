import { describe, test, expect, vi, beforeEach } from "vitest";

const listenMock = vi.fn(async () => vi.fn());
vi.mock("@tauri-apps/api/event", () => ({ listen: (...a) => listenMock(...a) }));

import {
  initDeepLink,
  disposeDeepLink,
  flushPendingEntry,
  pendingEntry,
  consumePendingEntry,
  normalizeEntry,
  normalizeNewEntry,
} from "../lib/deepLink.js";

const ID = "c4f62a39-74e8-433b-9fbb-9338a1c3ccf6";

beforeEach(() => {
  listenMock.mockClear();
  disposeDeepLink();
});

describe("normalizeEntry", () => {
  test("accepts a well-shaped payload", () => {
    expect(normalizeEntry({ slug: "baluard-personal", id: ID.toUpperCase() })).toEqual({
      slug: "baluard-personal",
      id: ID,
    });
  });

  test("rejects garbage shapes", () => {
    expect(normalizeEntry(null)).toBeNull();
    expect(normalizeEntry("x")).toBeNull();
    expect(normalizeEntry({ slug: "personal", id: ID })).toBeNull();
    expect(normalizeEntry({ slug: "baluard-personal", id: "not-a-uuid" })).toBeNull();
    expect(normalizeEntry({ slug: "baluard-personal", id: 42 })).toBeNull();
    expect(normalizeEntry({ slug: 42, id: ID })).toBeNull();
  });
});

describe("initDeepLink", () => {
  // initDeepLink registers two channels: entry first, new-entry second.
  function emitEntry(payload) {
    listenMock.mock.calls[0][1]({ payload });
  }

  function emitNew(payload) {
    listenMock.mock.calls[1][1]({ payload });
  }

  test("navigates immediately while unlocked", async () => {
    const route = vi.fn();
    await initDeepLink(route, () => true);
    emitEntry({ slug: "baluard-personal", id: ID });
    expect(route).toHaveBeenCalledWith("entry", { slug: "baluard-personal", id: ID });
    expect(consumePendingEntry()).toBeNull();
  });

  test("stashes while locked and flushes on unlock", async () => {
    const route = vi.fn();
    let unlocked = false;
    await initDeepLink(route, () => unlocked);
    emitEntry({ slug: "baluard-work", id: ID });
    expect(route).not.toHaveBeenCalled();
    expect(pendingEntry()).toEqual({ kind: "entry", slug: "baluard-work", id: ID });
    unlocked = true;
    flushPendingEntry(route);
    expect(route).toHaveBeenCalledWith("entry", { kind: "entry", slug: "baluard-work", id: ID });
    expect(pendingEntry()).toBeNull();
  });

  test("drops malformed payloads", async () => {
    const route = vi.fn();
    await initDeepLink(route, () => true);
    emitEntry({ slug: "nope", id: "x" });
    expect(route).not.toHaveBeenCalled();
  });

  test("routes new-entry links to the add form surface", async () => {
    const route = vi.fn();
    await initDeepLink(route, () => true);
    emitNew({ slug: "baluard-work", uri: "https://x.test/a", name: "X" });
    expect(route).toHaveBeenCalledWith("new", {
      slug: "baluard-work",
      uri: "https://x.test/a",
      name: "X",
    });
  });

  test("stashes a new-entry link while locked", async () => {
    const route = vi.fn();
    await initDeepLink(route, () => false);
    emitNew({ slug: "baluard-work", uri: "https://x.test/a", name: null });
    const stashed = pendingEntry();
    expect(stashed).toEqual({
      kind: "new",
      slug: "baluard-work",
      uri: "https://x.test/a",
      name: null,
    });
    flushPendingEntry(route);
    expect(route).toHaveBeenCalledWith("new", stashed);
    expect(pendingEntry()).toBeNull();
  });

  test("rolls back a partial listener registration", async () => {
    const route = vi.fn();
    const unlisten1 = vi.fn();
    listenMock.mockImplementationOnce(async () => unlisten1).mockImplementationOnce(async () => {
      throw new Error("bus down");
    });
    await expect(initDeepLink(route, () => true)).rejects.toThrow("bus down");
    // The entry channel that did subscribe was rolled back, so a retry
    // starts from zero registrations instead of double-routing links.
    expect(unlisten1).toHaveBeenCalledTimes(1);
    await initDeepLink(route, () => true);
    emitEntry({ slug: "baluard-personal", id: ID });
    expect(route).toHaveBeenCalledTimes(1);
    expect(route).toHaveBeenCalledWith("entry", { slug: "baluard-personal", id: ID });
  });

  test("overlapping inits share one registration and never double-route", async () => {
    const route = vi.fn();
    const unlistens = [];
    listenMock.mockImplementation(async () => {
      // Hold the registration open so the second init call arrives
      // mid-flight and must hit the shared in-flight promise.
      await new Promise((r) => setTimeout(r, 10));
      const off = vi.fn();
      unlistens.push(off);
      return off;
    });
    await Promise.all([initDeepLink(route, () => true), initDeepLink(route, () => true)]);
    // Two channels, ONE registration: the overlapping call must not
    // register its own pair (4 listen calls would double-route links).
    expect(listenMock).toHaveBeenCalledTimes(2);
    emitEntry({ slug: "baluard-personal", id: ID });
    expect(route).toHaveBeenCalledTimes(1);
  });

  test("dispose mid-registration rolls the new channels back", async () => {
    const route = vi.fn();
    const unlistens = [];
    listenMock.mockImplementation(async () => {
      await new Promise((r) => setTimeout(r, 10));
      const off = vi.fn();
      unlistens.push(off);
      return off;
    });
    const done = initDeepLink(route, () => true);
    disposeDeepLink();
    await done;
    // The registration completed after dispose, so it must have rolled
    // itself back instead of leaking live listeners past dispose.
    expect(unlistens.every((off) => off.mock.calls.length === 1)).toBe(true);
    await initDeepLink(route, () => true);
    // calls[0]/[1] are the rolled-back generation's channels; calls[2] is
    // the live re-init's entry channel. Only the live one may route.
    listenMock.mock.calls[2][1]({ payload: { slug: "baluard-personal", id: ID } });
    expect(route).toHaveBeenCalledTimes(1);
    expect(route).toHaveBeenCalledWith("entry", { slug: "baluard-personal", id: ID });
  });
});

describe("normalizeNewEntry", () => {
  test("accepts a well-shaped payload and drops the empty name", () => {
    expect(normalizeNewEntry({ slug: "baluard-personal", uri: "https://x.test", name: "" })).toEqual({
      slug: "baluard-personal",
      uri: "https://x.test",
      name: null,
    });
  });

  test("rejects non-http uris, oversized values, and bad slugs", () => {
    expect(normalizeNewEntry({ slug: "baluard-personal", uri: "javascript:alert(1)" })).toBeNull();
    expect(
      normalizeNewEntry({ slug: "baluard-personal", uri: "https://x.test/" + "a".repeat(2100) }),
    ).toBeNull();
    expect(normalizeNewEntry({ slug: "personal", uri: "https://x.test" })).toBeNull();
    expect(normalizeNewEntry({ slug: "baluard-personal", uri: 42 })).toBeNull();
    expect(normalizeNewEntry(null)).toBeNull();
  });

  test("accepts uppercase schemes", () => {
    expect(
      normalizeNewEntry({ slug: "baluard-personal", uri: "HTTPS://X.TEST", name: null }),
    ).toEqual({ slug: "baluard-personal", uri: "HTTPS://X.TEST", name: null });
  });
});
