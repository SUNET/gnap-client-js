import { webcrypto } from "crypto";
import {
  HTTPMethods,
  ProofMethod,
  StorageKeysJWK,
  GrantRequest,
  Continue,
  createClientKeysJWKPairES256,
  fetchGrantResponse,
  pollGrant,
  revokeToken,
} from "../index";
import { signHttpMessage } from "../core/httpsig";

(global as unknown as { window: unknown }).window = {
  crypto: webcrypto,
  location: { href: "" },
};

const body = { access_token: { access: ["x"] } } as unknown as GrantRequest;
let keys: StorageKeysJWK;
let store: Map<string, string>;

beforeAll(async () => {
  keys = await createClientKeysJWKPairES256();
});
beforeEach(() => {
  store = new Map();
  (global as unknown as { sessionStorage: Storage }).sessionStorage = {
    getItem: (k: string) => (store.has(k) ? (store.get(k) as string) : null),
    setItem: (k: string, v: string) => void store.set(k, v),
    removeItem: (k: string) => void store.delete(k),
    clear: () => store.clear(),
    key: () => null,
    length: 0,
  } as Storage;
  jest.spyOn(console, "error").mockImplementation(() => undefined);
});
afterEach(() => jest.restoreAllMocks());

describe("terminal error storage clearing", () => {
  const denied = () =>
    new Response(JSON.stringify({ error: { code: "user_denied" } }), {
      status: 403,
    });
  const run = (persist?: boolean) =>
    fetchGrantResponse(
      HTTPMethods.POST,
      "https://as.example.org/tx",
      body,
      ProofMethod.JWSD,
      keys,
      undefined,
      { persist },
    );

  it("clears stored state by default", async () => {
    store.set("TransactionURL", "x");
    global.fetch = jest.fn().mockResolvedValue(denied());
    await expect(run()).rejects.toMatchObject({ code: "user_denied" });
    expect(store.has("TransactionURL")).toBe(false);
  });

  it("leaves storage untouched when persist === false", async () => {
    store.set("TransactionURL", "x");
    store.set("GrantRequest", "{}");
    global.fetch = jest.fn().mockResolvedValue(denied());
    await expect(run(false)).rejects.toMatchObject({ code: "user_denied" });
    expect(store.get("TransactionURL")).toBe("x");
    expect(store.get("GrantRequest")).toBe("{}");
  });
});

describe("httpsig @target-uri normalization", () => {
  it("signs the serialized URL", async () => {
    const r = await signHttpMessage({
      method: "POST",
      url: "https://as.example",
      privateJWK: keys.privateJWK,
      options: { created: 1 },
    });
    expect(r.signatureBase).toContain('"@target-uri": https://as.example/\n');
    const r2 = await signHttpMessage({
      method: "POST",
      url: "https://as.example:443/a",
      privateJWK: keys.privateJWK,
      options: { created: 1 },
    });
    expect(r2.signatureBase).toContain('"@target-uri": https://as.example/a\n');
  });

  it("fetchGrantResponse fetches the signed URL", async () => {
    const f = jest.fn().mockResolvedValue(new Response("{}", { status: 200 }));
    global.fetch = f;
    await fetchGrantResponse(
      HTTPMethods.POST,
      "https://as.example:443",
      body,
      ProofMethod.HTTPSIG,
      keys,
      undefined,
      { persist: false },
    );
    expect(f.mock.calls[0][0]).toBe("https://as.example/");
  });

  it("revokeToken fetches the signed URL", async () => {
    const f = jest.fn().mockResolvedValue(new Response(null, { status: 204 }));
    global.fetch = f;
    await revokeToken(
      ProofMethod.HTTPSIG,
      { uri: "https://as.example:443", access_token: { value: "t" } },
      keys,
    );
    expect(f.mock.calls[0][0]).toBe("https://as.example/");
  });
});

describe("pollGrant abort cancels in-flight request", () => {
  it("passes signal to fetch and rejects with AbortError", async () => {
    let seen: AbortSignal | undefined;
    global.fetch = jest.fn((_u: unknown, init?: RequestInit) => {
      const sig = init?.signal as AbortSignal;
      seen = sig;
      return new Promise((_res, rej) => {
        sig.addEventListener("abort", () =>
          rej(new DOMException("aborted", "AbortError")),
        );
      });
    }) as unknown as typeof fetch;
    const ac = new AbortController();
    const start: Continue = {
      uri: "https://as/continue/1",
      wait: 0,
      access_token: { value: "t1" },
    };
    const p = pollGrant(ProofMethod.JWSD, start, {
      clientKeysJWK: keys,
      signal: ac.signal,
    });
    await new Promise((r) => setTimeout(r, 50));
    expect(seen).toBe(ac.signal);
    ac.abort();
    const err = await p.catch((e) => e);
    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe("AbortError");
  });
});
