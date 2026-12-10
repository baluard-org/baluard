// Unit tests for the relay path helper and the opaque-frame client.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  ridUrlSegment,
  relayUrlFor,
  validRelayBase,
  parseRelayList,
  TetherRelay,
} from "../src/tether-relay.js";

describe("relay URL helpers", () => {
  it("converts standard base64 rid into unpadded base64url", () => {
    // 16 bytes that produce + / and padding in standard base64.
    const bytes = Uint8Array.from({ length: 16 }, (_, i) => [0xab, 0xcd, 0xef, 0x00][i % 4]);
    const std = btoa(String.fromCharCode(...bytes));
    const seg = ridUrlSegment(std);
    expect(seg).not.toMatch(/[+/=]/);
    expect(Buffer.from(seg, "base64url").equals(Buffer.from(bytes))).toBe(true);
  });

  it("strips trailing slashes from the relay base and appends /p/<rid>", () => {
    expect(relayUrlFor("wss://r.example.com///", "AAECAw==")).toBe(
      "wss://r.example.com/p/AAECAw"
    );
  });

  it("validates wss-only relay bases of bounded length", () => {
    expect(validRelayBase("wss://relay.example.com")).toBe(true);
    expect(validRelayBase("ws://relay.example.com")).toBe(false);
    expect(validRelayBase("https://relay.example.com")).toBe(false);
    expect(validRelayBase("")).toBe(false);
    expect(validRelayBase("wss://" + "a".repeat(200))).toBe(false);
  });

  it("parses a comma/newline list, drops invalid entries, dedupes, caps at 3", () => {
    const list = parseRelayList(
      "wss://a.example, ws://bad.example\nwss://a.example, wss://b.example, wss://c.example, wss://d.example",
    );
    expect(list).toEqual(["wss://a.example", "wss://b.example", "wss://c.example"]);
  });
});

class FakeWebSocket {
  static OPEN = 1;
  static instances = [];
  constructor(url) {
    this.url = url;
    this.binaryType = "";
    this.readyState = 0;
    this.sent = [];
    this.onopen = null;
    this.onclose = null;
    this.onerror = null;
    this.onmessage = null;
    FakeWebSocket.instances.push(this);
  }
  send(data) {
    this.sent.push(data);
  }
  close() {
    this.readyState = 3;
    this.onclose?.();
  }
}

describe("TetherRelay", () => {
  beforeEach(() => {
    FakeWebSocket.instances = [];
    vi.stubGlobal("WebSocket", FakeWebSocket);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("connects, delivers binary frames as Uint8Array, and sends bytes", async () => {
    const relay = new TetherRelay("wss://r.example/p/x");
    const p = relay.connect();
    const ws = FakeWebSocket.instances[0];
    expect(ws.binaryType).toBe("arraybuffer");
    ws.readyState = 1;
    ws.onopen();
    await p;

    const frames = [];
    relay.onframe = (b) => frames.push(b);
    const payload = new Uint8Array([1, 2, 3]).buffer;
    ws.onmessage({ data: payload });
    expect(frames[0]).toBeInstanceOf(Uint8Array);
    expect([...frames[0]]).toEqual([1, 2, 3]);

    relay.send(new Uint8Array([9]));
    expect(ws.sent[0]).toBeInstanceOf(Uint8Array);
    expect([...ws.sent[0]]).toEqual([9]);
  });

  it("surfaces connection failures and closes without firing onclose handlers", async () => {
    const relay = new TetherRelay("wss://r.example/p/x");
    const p = relay.connect();
    const ws = FakeWebSocket.instances[0];
    ws.onerror(new Event("error"));
    await expect(p).rejects.toThrow("relay connection failed");

    const closed = vi.fn();
    relay.onclose = closed;
    relay.close();
    expect(closed).not.toHaveBeenCalled();
    expect(() => relay.send(new Uint8Array([1]))).toThrow("relay not open");
  });
});
