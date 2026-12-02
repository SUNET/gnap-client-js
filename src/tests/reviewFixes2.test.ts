import { webcrypto } from "crypto";
import {
  HTTPMethods,
  ProofMethod,
  StorageKeysJWK,
  GrantRequest,
  createClientKeysJWKPairES256,
  fetchGrantResponse,
  redirectURIFinish,
} from "../index";
import { signHttpMessage, normalizeRequestUrl } from "../core/httpsig";
import { createRedirectURIGrantRequest } from "../interact/redirectURI/createRedirectURIGrantRequest";
import { getInteractionHash } from "../interact/interactionHash";
import { ECJWK } from "../typescript-client";

const win = {
  crypto: webcrypto,
  location: { href: "", search: "" },
};
(global as unknown as { window: unknown }).window = win;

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
  win.location.href = "";
  jest.spyOn(console, "error").mockImplementation(() => undefined);
});
afterEach(() => jest.restoreAllMocks());

describe("httpsig @target-uri fragment", () => {
  it("strips the fragment, keeps the query", async () => {
    expect(normalizeRequestUrl("https://as.example/tx?a=1#frag")).toBe(
      "https://as.example/tx?a=1",
    );
    const r = await signHttpMessage({
      method: "POST",
      url: "https://as.example/tx#frag",
      privateJWK: keys.privateJWK,
      options: { created: 1 },
    });
    expect(r.signatureBase).toContain('"@target-uri": https://as.example/tx\n');
  });
});

describe("httpsig nonce", () => {
  it("a nonce factory gives a fresh nonce per signed request", async () => {
    let n = 0;
    const options = { nonce: () => `n${++n}` };
    const sign = () =>
      signHttpMessage({
        method: "POST",
        url: "https://as.example/c",
        privateJWK: keys.privateJWK,
        options,
      });
    const a = await sign();
    const b = await sign();
    expect(a.headers["Signature-Input"]).toContain(';nonce="n1"');
    expect(b.headers["Signature-Input"]).toContain(';nonce="n2"');
  });

  it("a string nonce is used as is", async () => {
    const r = await signHttpMessage({
      method: "POST",
      url: "https://as.example/c",
      privateJWK: keys.privateJWK,
      options: { nonce: "fixed" },
    });
    expect(r.headers["Signature-Input"]).toContain(';nonce="fixed"');
  });
});

describe("createRedirectURIGrantRequest proof", () => {
  const pub = () => keys.publicJWK as ECJWK;
  const proofOf = (g: GrantRequest) =>
    (g.client as { key: { proof: unknown } }).key.proof;

  it("httpsig: object proof with alg derived from the JWK", () => {
    const g = createRedirectURIGrantRequest(
      "https://app/cb",
      ["x"],
      ProofMethod.HTTPSIG,
      pub(),
    );
    expect(proofOf(g)).toEqual({
      method: "httpsig",
      alg: "ecdsa-p256-sha256",
    });
  });

  it("httpsig: declares a non default content digest alg", () => {
    const g = createRedirectURIGrantRequest(
      "https://app/cb",
      ["x"],
      ProofMethod.HTTPSIG,
      pub(),
      { contentDigestAlg: "sha-512" },
    );
    expect(proofOf(g)).toEqual({
      method: "httpsig",
      alg: "ecdsa-p256-sha256",
      "content-digest-alg": "sha-512",
    });
  });

  it.each([ProofMethod.JWS, ProofMethod.JWSD])("%s: plain proof", (pm) => {
    const g = createRedirectURIGrantRequest("https://app/cb", ["x"], pm, pub());
    expect(proofOf(g)).toEqual({ method: pm });
  });
});

describe("persist:false and expires_in", () => {
  const run = (response: unknown) => {
    global.fetch = jest
      .fn()
      .mockResolvedValue(
        new Response(JSON.stringify(response), { status: 200 }),
      );
    return fetchGrantResponse(
      HTTPMethods.POST,
      "https://as.example/tx",
      body,
      ProofMethod.JWSD,
      keys,
      undefined,
      { persist: false },
    );
  };

  it("redirect: does not write InteractionExpirationTime", async () => {
    await run({ interact: { redirect: "https://as/i", expires_in: 60 } });
    expect(store.has("InteractionExpirationTime")).toBe(false);
    expect(win.location.href).toBe("https://as/i");
  });

  it("user_code: does not write InteractionExpirationTime", async () => {
    await run({ interact: { user_code: "ABCD", expires_in: 60 } });
    expect(store.has("InteractionExpirationTime")).toBe(false);
  });
});

describe("redirectURIFinish httpsig settings", () => {
  it("continues with the stored alg and sha-512 content digest", async () => {
    const grantRequest = createRedirectURIGrantRequest(
      "https://app/cb",
      ["x"],
      ProofMethod.HTTPSIG,
      keys.publicJWK as ECJWK,
      { contentDigestAlg: "sha-512" },
    );
    const finishNonce = grantRequest.interact?.finish?.nonce as string;
    const tx = "https://as.example/tx";
    store.set("GrantRequest", JSON.stringify(grantRequest));
    store.set("TransactionURL", tx);
    store.set("ClientKeysJWK", JSON.stringify(keys));
    store.set(
      "GrantResponse",
      JSON.stringify({
        interact: { finish: "as-nonce" },
        continue: {
          uri: "https://as.example/continue/1",
          access_token: { value: "ct" },
        },
      }),
    );
    const hash = await getInteractionHash(finishNonce, "as-nonce", "ref1", tx);
    win.location.search = `?hash=${hash}&interact_ref=ref1`;
    const f = jest.fn().mockResolvedValue(
      new Response(JSON.stringify({ access_token: { value: "at" } }), {
        status: 200,
      }),
    );
    global.fetch = f;
    await redirectURIFinish();
    const init = f.mock.calls[0][1];
    expect(init.headers["Content-Digest"]).toMatch(/^sha-512=:/);
  });
});
