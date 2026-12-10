// Lazy WASM loader and linear-memory RPC wrapper for baluard-browser-wasm (ADR 0118).

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export async function loadWasmCore({ wasmBytes = null, wasmUrl = "" } = {}) {
  let bytes = wasmBytes;
  if (!bytes) {
    const url =
      wasmUrl ||
      (typeof chrome !== "undefined" && chrome.runtime?.getURL
        ? chrome.runtime.getURL("baluard_browser_wasm.wasm")
        : "baluard_browser_wasm.wasm");
    const resp = await fetch(url);
    if (!resp.ok) {
      throw new Error(`Failed to load WASM core (HTTP ${resp.status})`);
    }
    bytes = await resp.arrayBuffer();
  }

  let exports = null;
  let memory = null;
  let wiped = false;

  // Provide minimal wasm-bindgen placeholder imports required by transitive
  // wasm_js dependencies when instantiating the raw cdylib directly, plus
  // bw_random_fill backed by Web Crypto.
  const imports = {
    env: {
      bw_random_fill: (ptr, len) => {
        if (!memory) return -1;
        crypto.getRandomValues(new Uint8Array(memory.buffer, ptr >>> 0, len >>> 0));
        return 0;
      },
    },
    wbg: {
      __wbindgen_init_externref_table() {},
    },
    __wbindgen_externref_xform__: {
      __wbindgen_externref_statics_end: () => 0,
      __wbindgen_externref_table_set_null: () => {},
      __wbindgen_externref_table_grow: () => 0,
    },
    __wbindgen_placeholder__: {
      __wbindgen_describe: () => {},
      // externref drop glue: our raw RPC surface never hands out
      // externrefs, so a no-op is safe.
      __wbindgen_object_drop_ref: () => {},
      // getrandom 0.4's wasm_js backend (via the crypto stack's
      // transitive dep) binds globalThis.crypto.getRandomValues. The
      // hash suffix is wasm-bindgen-version specific; a wasm-bindgen
      // bump that changes it breaks instantiation loudly in tests.
      // Catch convention: 0 = ok, 1 = exception handed to exn_store.
      __wbg_getRandomValues_8b6f1f663e6f188d: (ptr, len) => {
        if (!memory) return 1;
        try {
          crypto.getRandomValues(new Uint8Array(memory.buffer, ptr >>> 0, len >>> 0));
          return 0;
        } catch (e) {
          exports?.__wbindgen_exn_store?.(e);
          return 1;
        }
      },
    },
  };
  let instance;
  try {
    ({ instance } = await WebAssembly.instantiate(bytes, imports));
  } catch {
    ({ instance } = await WebAssembly.instantiate(bytes, {}));
  }

  exports = instance.exports;
  memory = exports.memory;

  function writeBytes(buf) {
    const ptr = exports.bw_alloc(buf.length);
    new Uint8Array(memory.buffer, ptr, buf.length).set(buf);
    return ptr;
  }

  function call(op, payload = {}) {
    if (wiped || !exports || !memory) {
      throw new Error("WASM core has been wiped.");
    }
    const opBytes = encoder.encode(op);
    const reqBytes = encoder.encode(typeof payload === "string" ? payload : JSON.stringify(payload));
    const opPtr = writeBytes(opBytes);
    const reqPtr = writeBytes(reqBytes);
    try {
      const packed = exports.bw_call(opPtr, opBytes.length, reqPtr, reqBytes.length);
      const resPtr = Number((packed >> 32n) & 0xffffffffn);
      const resLen = Number(packed & 0xffffffffn);
      const resJson = decoder.decode(new Uint8Array(memory.buffer, resPtr, resLen));
      exports.bw_free_result(resPtr, resLen);
      const parsed = JSON.parse(resJson);
      if (!parsed.ok) {
        throw new Error(parsed.error || "WASM operation failed");
      }
      return JSON.parse(parsed.payload);
    } finally {
      exports.bw_dealloc(opPtr, opBytes.length);
      exports.bw_dealloc(reqPtr, reqBytes.length);
      opBytes.fill(0);
      reqBytes.fill(0);
    }
  }

  function wipe() {
    if (wiped) return;
    wiped = true;
    try {
      if (exports && typeof exports.bw_wipe === "function") {
        exports.bw_wipe();
      }
    } finally {
      if (memory?.buffer) {
        new Uint8Array(memory.buffer).fill(0);
      }
      instance = null;
      exports = null;
      memory = null;
    }
  }

  return { call, wipe };
}
