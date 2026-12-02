import { webcrypto } from "crypto";
import { compactVerify, decodeProtectedHeader, importJWK } from "jose";
import * as lib from "../index";
import {
  HTTPMethods,
  HashMethod,
  ProofMethod,
  StorageKeysJWK,
  GrantRequest,
  Continue,
  TokenManagementInfo,
  createClientKeysJWKPairES256,
  createJWSRequestInit,
  fetchGrantResponse,
  getInteractionHash,
  pollGrant,
  revokeGrant,
  revokeToken,
  rotateToken,
  discoverTransactionEndpoint,
} from "../index";
import { getEncodedHash } from "../core/cryptoUtils";

const win = { crypto: webcrypto, location: { href: "" } };
(global as unknown as { window: unknown }).window = win;

const URL_ = "https://as.example.org/transaction";
const body = { access_token: { access: ["x"] } } as unknown as GrantRequest;
let keys: StorageKeysJWK;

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

const json = (o: unknown, status = 200) =>
  new Response(JSON.stringify(o), { status });

beforeAll(async () => {
  keys = await createClientKeysJWKPairES256();
});
beforeEach(() => {
  installSessionStorage();
  win.location.href = "";
  jest.spyOn(console, "error").mockImplementation(() => undefined);
});
afterEach(() => jest.restoreAllMocks());

describe("exports", () => {
  it("exposes the demo helpers", () => {
    expect(lib.HTTPMethods.DELETE).toBe("DELETE");
    expect(lib.ProofMethod.TEST).toBe("test");
    for (const f of [
      lib.createClientKeysJWKPairES256,
      lib.createJWSRequestInit,
      lib.getInteractionHash,
      lib.pollGrant,
      lib.revokeGrant,
      lib.revokeToken,
      lib.rotateToken,
      lib.discoverTransactionEndpoint,
    ]) {
      expect(typeof f).toBe("function");
    }
  });
});

describe("fetchGrantResponse interaction handling", () => {
  const run = (options?: Parameters<typeof fetchGrantResponse>[6]) =>
    fetchGrantResponse(
      HTTPMethods.POST,
      URL_,
      body,
      ProofMethod.JWSD,
      keys,
      undefined,
      options,
    );

  it("redirects by default", async () => {
    global.fetch = jest
      .fn()
      .mockResolvedValue(json({ interact: { redirect: "https://i/x" } }));
    await run();
    expect(win.location.href).toBe("https://i/x");
  });

  it("onInteract takes over and prevents the redirect", async () => {
    global.fetch = jest
      .fn()
      .mockResolvedValue(json({ interact: { redirect: "https://i/x" } }));
    const onInteract = jest.fn();
    const res = await run({ onInteract });
    expect(win.location.href).toBe("");
    expect(onInteract).toHaveBeenCalledWith({ redirect: "https://i/x" }, res);
  });

  it("returns user_code and user_code_uri responses instead of throwing", async () => {
    global.fetch = jest
      .fn()
      .mockResolvedValueOnce(json({ interact: { user_code: "ABCD" } }))
      .mockResolvedValueOnce(
        json({ interact: { user_code_uri: { code: "AB", uri: "https://u" } } }),
      );
    expect((await run()).interact?.user_code).toBe("ABCD");
    expect((await run()).interact?.user_code_uri?.code).toBe("AB");
  });

  it("still throws for unsupported interaction modes without onInteract", async () => {
    global.fetch = jest
      .fn()
      .mockResolvedValue(json({ interact: { app: "app://x" } }));
    await expect(run()).rejects.toThrow("Only Interact Redirect");
  });

  it("persist:false leaves storage untouched", async () => {
    global.fetch = jest
      .fn()
      .mockResolvedValue(json({ interact: { user_code: "A" } }));
    await run({ persist: false });
    expect(sessionStorage.getItem("GrantResponse")).toBeNull();
  });

  it("ProofMethod.TEST sends a plain unsigned request", async () => {
    const fetchMock = jest.fn().mockResolvedValue(json({ access_token: {} }));
    global.fetch = fetchMock;
    await fetchGrantResponse(
      HTTPMethods.POST,
      URL_,
      body,
      ProofMethod.TEST,
      keys,
    );
    const init = fetchMock.mock.calls[0][1];
    expect(init.body).toBe(JSON.stringify(body));
    expect(init.headers["Detached-JWS"]).toBeUndefined();
  });
});

describe("createJWSRequestInit without body", () => {
  const EMPTY_OBJECT = "{}";

  describe.each([HTTPMethods.POST, HTTPMethods.DELETE])("htm %s", (htm) => {
    it("jws: attached JWS with empty payload as body", async () => {
      const init = await createJWSRequestInit(
        ProofMethod.JWS,
        undefined,
        keys.privateJWK,
        htm,
        URL_,
        "tok",
      );
      expect(init.method).toBe(htm);
      const h = init.headers as Record<string, string>;
      expect(h["Content-Type"]).toBe("application/jose");
      expect(h["Detached-JWS"]).toBeUndefined();
      expect(h.Authorization).toBe("GNAP tok");
      const jws = init.body as string;
      const [header, payload, sig] = jws.split(".");
      expect(payload).toBe("");
      expect(sig.length).toBeGreaterThan(10);
      expect(decodeProtectedHeader(jws)).toMatchObject({
        typ: "gnap-binding-jws",
        htm,
        uri: URL_,
        kid: keys.privateJWK.kid,
      });
      expect(header.length).toBeGreaterThan(0);
      // round trip: signature verifies against the public key, payload is empty
      const pub = await importJWK(keys.publicJWK, keys.publicJWK.alg);
      const res = await compactVerify(jws, pub);
      expect(res.payload.length).toBe(0);
    });

    it("jwsd: body {} and Detached-JWS over its hash", async () => {
      const init = await createJWSRequestInit(
        ProofMethod.JWSD,
        undefined,
        keys.privateJWK,
        htm,
        URL_,
        "tok",
      );
      expect(init.method).toBe(htm);
      expect(init.body).toBe(EMPTY_OBJECT);
      const h = init.headers as Record<string, string>;
      expect(h["Content-Type"]).toBe("application/json");
      expect(h.Authorization).toBe("GNAP tok");
      const [header, payload, sig] = h["Detached-JWS"].split(".");
      expect(payload).toBe(await getEncodedHash(EMPTY_OBJECT));
      expect(decodeProtectedHeader(`${header}..${sig}`)).toMatchObject({
        typ: "gnap-binding-jwsd",
        htm,
      });
      // server quirk: hash in the middle part, signature over base64url(body)
      const pub = await importJWK(keys.publicJWK, keys.publicJWK.alg);
      const signed = `${header}.${Buffer.from(EMPTY_OBJECT).toString("base64url")}.${sig}`;
      await expect(compactVerify(signed, pub)).resolves.toBeDefined();
    });
  });

  it.each([null, undefined])("jwsd: %s body behaves the same", async (b) => {
    const init = await createJWSRequestInit(
      ProofMethod.JWSD,
      b,
      keys.privateJWK,
      HTTPMethods.POST,
      URL_,
    );
    expect(init.body).toBe(EMPTY_OBJECT);
  });

  it("still signs and sends the body when present", async () => {
    const init = await createJWSRequestInit(
      ProofMethod.JWS,
      body,
      keys.privateJWK,
      HTTPMethods.POST,
      URL_,
    );
    expect(typeof init.body).toBe("string");
  });
});

describe("getInteractionHash", () => {
  it("defaults to sha-256 and supports sha-512", async () => {
    const base = "n\nf\nr\nu";
    expect(await getInteractionHash("n", "f", "r", "u")).toBe(
      await getEncodedHash(base),
    );
    const h512 = await getInteractionHash(
      "n",
      "f",
      "r",
      "u",
      HashMethod.SHA_512,
    );
    expect(h512).not.toBe(await getInteractionHash("n", "f", "r", "u"));
    expect(h512.length).toBe(86);
  });
  it("rejects sha3", async () => {
    await expect(
      getInteractionHash("n", "f", "r", "u", HashMethod.SHA3_256),
    ).rejects.toThrow("unsupported hash_method");
  });
});

describe("revoke / rotate / discovery", () => {
  const cont: Continue = {
    uri: "https://as/continue/1",
    access_token: { value: "ct" },
  };
  const manage: TokenManagementInfo = {
    uri: "https://as/token/1",
    access_token: { value: "mt" },
  };

  it("revokeGrant sends signed DELETE with no body", async () => {
    const f = jest.fn().mockResolvedValue(new Response(null, { status: 204 }));
    global.fetch = f;
    await revokeGrant(ProofMethod.JWSD, cont, keys);
    const [url, init] = f.mock.calls[0];
    expect(url).toBe(cont.uri);
    expect(init.method).toBe("DELETE");
    expect(init.body).toBe("{}");
    expect(init.headers.Authorization).toBe("GNAP ct");
  });

  it("revokeToken uses manage uri and token", async () => {
    const f = jest.fn().mockResolvedValue(new Response(null, { status: 204 }));
    global.fetch = f;
    await revokeToken(ProofMethod.JWS, manage, keys);
    expect(f.mock.calls[0][0]).toBe(manage.uri);
    expect(f.mock.calls[0][1].headers.Authorization).toBe("GNAP mt");
  });

  it("revoke throws GNAPError on failure", async () => {
    global.fetch = jest
      .fn()
      .mockResolvedValue(json({ error: { code: "invalid_request" } }, 400));
    await expect(revokeToken(ProofMethod.JWS, manage, keys)).rejects.toThrow();
  });

  it("rotateToken POSTs and returns the new token", async () => {
    const f = jest
      .fn()
      .mockResolvedValue(json({ access_token: { value: "new" } }));
    global.fetch = f;
    const t = await rotateToken(ProofMethod.JWSD, manage, keys);
    expect(t.value).toBe("new");
    expect(f.mock.calls[0][1].method).toBe("POST");
    expect(f.mock.calls[0][1].body).toBe("{}");
  });

  it("rotateToken rejects response without access_token", async () => {
    global.fetch = jest.fn().mockResolvedValue(json({}));
    await expect(rotateToken(ProofMethod.JWSD, manage, keys)).rejects.toThrow(
      "no access_token",
    );
  });

  it("discovery sends OPTIONS and parses Allow", async () => {
    const f = jest.fn().mockResolvedValue(
      new Response('{"a":1}', {
        status: 200,
        headers: { Allow: "post, options" },
      }),
    );
    global.fetch = f;
    const r = await discoverTransactionEndpoint(URL_);
    expect(f.mock.calls[0][1].method).toBe("OPTIONS");
    expect(r).toEqual({ allow: ["POST", "OPTIONS"], body: { a: 1 } });
  });
});

describe("pollGrant", () => {
  const start: Continue = {
    uri: "https://as/continue/1",
    wait: 0,
    access_token: { value: "t1" },
  };
  const pending = (n: number) => ({
    interact: { redirect: "https://again" },
    continue: {
      uri: `https://as/continue/${n}`,
      wait: 0,
      access_token: { value: `t${n}` },
    },
  });

  it("rotates token, ignores repeated interact, returns approved response", async () => {
    const f = jest
      .fn()
      .mockResolvedValueOnce(json(pending(2)))
      .mockResolvedValueOnce(json(pending(3)))
      .mockResolvedValueOnce(json({ access_token: { value: "final" } }));
    global.fetch = f;
    const seen = jest.fn();
    const res = await pollGrant(ProofMethod.JWSD, start, {
      clientKeysJWK: keys,
      onPending: seen,
    });
    expect((res.access_token as { value: string }).value).toBe("final");
    expect(win.location.href).toBe("");
    expect(f.mock.calls.map((c) => c[0])).toEqual([
      "https://as/continue/1",
      "https://as/continue/2",
      "https://as/continue/3",
    ]);
    expect(f.mock.calls[2][1].headers.Authorization).toBe("GNAP t3");
    expect(f.mock.calls[0][1].body).toBe("{}");
    expect(seen).toHaveBeenCalledTimes(2);
    expect(sessionStorage.getItem("GrantResponse")).toBeNull();
  });

  it("honours continue.wait", async () => {
    jest.useFakeTimers();
    try {
      const f = jest
        .fn()
        .mockResolvedValue(json({ access_token: { value: "x" } }));
      global.fetch = f;
      const p = pollGrant(
        ProofMethod.JWSD,
        { ...start, wait: 5 },
        { clientKeysJWK: keys },
      );
      await jest.advanceTimersByTimeAsync(4900);
      expect(f).not.toHaveBeenCalled();
      await jest.advanceTimersByTimeAsync(200);
      await p;
      expect(f).toHaveBeenCalledTimes(1);
    } finally {
      jest.useRealTimers();
    }
  });

  it("aborts via AbortSignal", async () => {
    global.fetch = jest.fn();
    const ac = new AbortController();
    const p = pollGrant(
      ProofMethod.JWSD,
      { ...start, wait: 60 },
      { clientKeysJWK: keys, signal: ac.signal },
    );
    ac.abort();
    await expect(p).rejects.toMatchObject({ name: "AbortError" });
    expect(global.fetch).not.toHaveBeenCalled();
  });

  it("throws when a pending response has no continue", async () => {
    global.fetch = jest.fn().mockResolvedValue(json({}));
    await expect(
      pollGrant(ProofMethod.JWSD, start, { clientKeysJWK: keys }),
    ).rejects.toThrow("neither approved nor continuable");
  });
});
