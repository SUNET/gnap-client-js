import { webcrypto } from "crypto";
import { fetchGrantResponse } from "../core/fetchGrantResponse";
import { createClientKeysJWKPairES256 } from "../core/clientKeys";
import { GNAPError } from "../core/error";
import {
  StorageKeysJWK,
  getStorageClientKeysJWK,
  getStorageGrantRequest,
  getStorageGrantResponse,
  setStorageClientKeysJWK,
  setStorageGrantRequest,
  setStorageGrantResponse,
  setStorageInteractionExpirationTime,
  setStorageTransactionURL,
} from "../core/sessionStorage";
import { HTTPMethods } from "../core/utils";
import { GrantRequest, ProofMethod } from "../typescript-client";

// cryptoUtils uses window.crypto; tests run in the node environment
(global as unknown as { window: unknown }).window = { crypto: webcrypto };

const URL_ = "https://as.example.org/transaction";
const body = { access_token: { access: ["x"] } } as unknown as GrantRequest;

function installSessionStorage() {
  const store = new Map<string, string>();
  (global as unknown as { sessionStorage: Storage }).sessionStorage = {
    getItem: (k: string) => (store.has(k) ? (store.get(k) as string) : null),
    setItem: (k: string, v: string) => void store.set(k, v),
    removeItem: (k: string) => void store.delete(k),
    clear: () => store.clear(),
    key: () => null,
    length: 0,
  } as Storage;
}

let keys: StorageKeysJWK;

function seedTransaction() {
  setStorageTransactionURL(URL_);
  setStorageGrantRequest(body);
  setStorageGrantResponse({ instance_id: "abc" });
  setStorageInteractionExpirationTime(60);
  setStorageClientKeysJWK(keys);
}

function mockFetch(responseBody: string, status: number, statusText = "") {
  global.fetch = jest
    .fn()
    .mockResolvedValue(new Response(responseBody, { status, statusText }));
}

const run = () =>
  fetchGrantResponse(HTTPMethods.POST, URL_, body, ProofMethod.JWSD, keys);

beforeAll(async () => {
  keys = await createClientKeysJWKPairES256();
});

beforeEach(() => {
  installSessionStorage();
  seedTransaction();
  jest.spyOn(console, "error").mockImplementation(() => undefined);
});

afterEach(() => {
  jest.restoreAllMocks();
});

describe("fetchGrantResponse errors", () => {
  it("throws GNAPError with code and status on non-ok", async () => {
    mockFetch(
      JSON.stringify({
        error: { code: "invalid_request", description: "bad" },
      }),
      400,
    );
    const err = await run().catch((e) => e);
    expect(err).toBeInstanceOf(GNAPError);
    expect(err.code).toBe("invalid_request");
    expect(err.status).toBe(400);
  });

  it("throws GNAPError when a 200 body contains error", async () => {
    mockFetch(
      JSON.stringify({ error: { code: "user_denied", description: null } }),
      200,
    );
    const err = await run().catch((e) => e);
    expect(err).toBeInstanceOf(GNAPError);
    expect(err.code).toBe("user_denied");
    expect(err.status).toBe(200);
    expect(err.message).toBe("user_denied");
  });

  it.each(["null", "[]", "42", '"text"'])(
    "throws plain Error on 2xx non-object body %s",
    async (bodyText) => {
      mockFetch(bodyText, 200);
      const err = await run().catch((e) => e);
      expect(err).not.toBeInstanceOf(GNAPError);
      expect(err).not.toBeInstanceOf(TypeError);
      expect(err).toBeInstanceOf(Error);
      expect(err.message).toBe("Invalid GrantResponse body");
    },
  );

  it("throws GNAPError with error string as description on 200", async () => {
    mockFetch(JSON.stringify({ error: "invalid_request" }), 200);
    const err = await run().catch((e) => e);
    expect(err).toBeInstanceOf(GNAPError);
    expect(err.code).toBeUndefined();
    expect(err.description).toBe("invalid_request");
    expect(err.message).toBe("invalid_request");
  });

  it("uses description when error object has no string code on 200", async () => {
    mockFetch(JSON.stringify({ error: { code: 5, description: "d" } }), 200);
    const err = await run().catch((e) => e);
    expect(err).toBeInstanceOf(GNAPError);
    expect(err.code).toBeUndefined();
    expect(err.message).toBe("d");
  });

  it("uses Unknown GNAP error when error object has neither code nor description on 200", async () => {
    mockFetch(JSON.stringify({ error: {} }), 200);
    const err = await run().catch((e) => e);
    expect(err).toBeInstanceOf(GNAPError);
    expect(err.code).toBeUndefined();
    expect(err.message).toBe("Unknown GNAP error");
  });

  it("clears transaction storage but keeps client keys on terminal error", async () => {
    mockFetch(JSON.stringify({ error: { code: "user_denied" } }), 403);
    await expect(run()).rejects.toBeInstanceOf(GNAPError);
    expect(sessionStorage.getItem("TransactionURL")).toBeNull();
    expect(sessionStorage.getItem("GrantRequest")).toBeNull();
    expect(sessionStorage.getItem("GrantResponse")).toBeNull();
    expect(sessionStorage.getItem("InteractionExpirationTime")).toBeNull();
    expect(getStorageClientKeysJWK()).toEqual(keys);
  });

  it("leaves storage on non-terminal error", async () => {
    mockFetch(JSON.stringify({ error: { code: "too_fast" } }), 429);
    await expect(run()).rejects.toBeInstanceOf(GNAPError);
    expect(sessionStorage.getItem("TransactionURL")).toBe(URL_);
    expect(getStorageGrantRequest()).toEqual(body);
    expect(getStorageGrantResponse()).toBeTruthy();
    expect(getStorageClientKeysJWK()).toEqual(keys);
  });

  it("leaves storage on network error", async () => {
    global.fetch = jest.fn().mockRejectedValue(new TypeError("network down"));
    await expect(run()).rejects.toThrow("network down");
    expect(sessionStorage.getItem("TransactionURL")).toBe(URL_);
    expect(getStorageGrantResponse()).toBeTruthy();
  });
});

describe("fetchGrantResponse success", () => {
  it("returns GrantResponse and clears transaction state on approved", async () => {
    mockFetch(JSON.stringify({ access_token: { value: "tok" } }), 200);
    const gr = await run();
    expect(gr.access_token?.value).toBe("tok");
    expect(sessionStorage.getItem("TransactionURL")).toBeNull();
    expect(getStorageClientKeysJWK()).toEqual(keys);
  });

  it("rejects unsupported proof method", async () => {
    await expect(
      fetchGrantResponse(HTTPMethods.POST, URL_, body, ProofMethod.MTLS, keys),
    ).rejects.toThrow("ProofMethod not supported");
  });
});
