import { webcrypto } from "crypto";
import { JWK } from "jose";
import { signHttpMessage, createContentDigest } from "../core/httpsig";
import { fetchGrantResponse } from "../core/fetchGrantResponse";
import { continueGrantRequest } from "../core/continueGrantRequest";
import { revokeToken, rotateToken, revokeGrant } from "../core/grantManagement";
import { createClientKeysJWKPairES256 } from "../core/clientKeys";
import { HTTPMethods } from "../core/utils";
import { GrantRequest, ProofMethod } from "../typescript-client";

(global as unknown as { window: unknown }).window = { crypto: webcrypto };

const subtle = webcrypto.subtle;

function parseSignatureHeaders(headers: Record<string, string>) {
  const sig = headers["Signature"].match(/^sig1=:([A-Za-z0-9+/=]+):$/);
  if (!sig) throw new Error("bad Signature header");
  return Buffer.from(sig[1], "base64");
}

async function genKey(
  alg: RsaHashedKeyGenParams | EcKeyGenParams,
  jwsAlg: string,
) {
  const pair = (await subtle.generateKey(alg, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const privateJWK = {
    ...(await subtle.exportKey("jwk", pair.privateKey)),
    alg: jwsAlg,
    kid: "key-1",
  } as JWK;
  return { privateJWK, publicKey: pair.publicKey };
}

describe("signHttpMessage", () => {
  it("generates a fresh random nonce per request by default", async () => {
    const { privateJWK } = await createClientKeysJWKPairES256();
    const sign = () =>
      signHttpMessage({
        method: "POST",
        url: "https://as.example.org/c",
        privateJWK,
      });
    const nonceOf = (r: { headers: Record<string, string> }) =>
      r.headers["Signature-Input"].match(/;nonce="([0-9a-f]{32})"/)?.[1];
    const a = nonceOf(await sign());
    const b = nonceOf(await sign());
    expect(a).toBeDefined();
    expect(b).toBeDefined();
    expect(a).not.toBe(b);
  });

  it("known answer: signature base and headers (no body, no token)", async () => {
    const { privateJWK } = await createClientKeysJWKPairES256();
    const r = await signHttpMessage({
      method: "POST",
      url: "https://as.example.org/continue/abc",
      privateJWK: { ...privateJWK, kid: "kid-1" },
      options: { created: 1700000000, nonce: "n-1" },
    });
    expect(r.signatureBase).toBe(
      [
        '"@method": POST',
        '"@target-uri": https://as.example.org/continue/abc',
        '"@signature-params": ("@method" "@target-uri");created=1700000000;keyid="kid-1";tag="gnap";nonce="n-1"',
      ].join("\n"),
    );
    expect(r.headers["Signature-Input"]).toBe(
      'sig1=("@method" "@target-uri");created=1700000000;keyid="kid-1";tag="gnap";nonce="n-1"',
    );
    expect(r.headers["Content-Digest"]).toBeUndefined();
    expect(r.headers["Authorization"]).toBeUndefined();
    expect(r.alg).toBe("ecdsa-p256-sha256");
  });

  it("known answer: body, token and nonce", async () => {
    const { privateJWK } = await createClientKeysJWKPairES256();
    const body = '{"a":1}';
    const r = await signHttpMessage({
      method: "POST",
      url: "https://as.example.org/tx",
      body,
      accessToken: "tok",
      privateJWK: { ...privateJWK, kid: "kid-1" },
      options: { created: 1700000000, nonce: "n-1", label: "sig1" },
    });
    const digest = await createContentDigest(body);
    expect(digest).toBe(
      "sha-256=:" +
        Buffer.from(
          await subtle.digest("SHA-256", new TextEncoder().encode(body)),
        ).toString("base64") +
        ":",
    );
    expect(r.signatureBase).toBe(
      [
        '"@method": POST',
        '"@target-uri": https://as.example.org/tx',
        `"content-digest": ${digest}`,
        '"content-type": application/json',
        '"authorization": GNAP tok',
        '"@signature-params": ("@method" "@target-uri" "content-digest" "content-type" "authorization");created=1700000000;keyid="kid-1";tag="gnap";nonce="n-1"',
      ].join("\n"),
    );
    expect(r.headers["Content-Digest"]).toBe(digest);
    expect(r.headers["Content-Type"]).toBe("application/json");
    expect(r.headers["Authorization"]).toBe("GNAP tok");
    expect(r.headers["Signature-Input"]).not.toContain("alg=");
  });

  it("sha-512 content digest", async () => {
    expect(await createContentDigest("x", "sha-512")).toMatch(
      /^sha-512=:[A-Za-z0-9+/]{86}==:$/,
    );
  });

  it("ES256 signature verifies (raw r||s)", async () => {
    const { privateJWK, publicJWK } = await createClientKeysJWKPairES256();
    const r = await signHttpMessage({
      method: "POST",
      url: "https://as.example.org/tx",
      body: "{}",
      privateJWK,
    });
    const sig = parseSignatureHeaders(r.headers);
    expect(sig.length).toBe(64);
    const pub = await subtle.importKey(
      "jwk",
      {
        kty: publicJWK.kty,
        crv: publicJWK.crv,
        x: publicJWK.x,
        y: publicJWK.y,
      },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    expect(
      await subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        pub,
        sig,
        new TextEncoder().encode(r.signatureBase),
      ),
    ).toBe(true);
  });

  it("ES384 signature verifies", async () => {
    const { privateJWK, publicKey } = await genKey(
      { name: "ECDSA", namedCurve: "P-384" },
      "ES384",
    );
    const r = await signHttpMessage({
      method: "DELETE",
      url: "https://as.example.org/t",
      accessToken: "x",
      privateJWK,
    });
    expect(r.alg).toBe("ecdsa-p384-sha384");
    const sig = parseSignatureHeaders(r.headers);
    expect(sig.length).toBe(96);
    expect(
      await subtle.verify(
        { name: "ECDSA", hash: "SHA-384" },
        publicKey,
        sig,
        new TextEncoder().encode(r.signatureBase),
      ),
    ).toBe(true);
  });

  it("RS256 (rsa-v1_5-sha256) signature verifies", async () => {
    const { privateJWK, publicKey } = await genKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      "RS256",
    );
    const r = await signHttpMessage({
      method: "POST",
      url: "https://as.example.org/tx",
      privateJWK,
    });
    expect(r.alg).toBe("rsa-v1_5-sha256");
    expect(
      await subtle.verify(
        "RSASSA-PKCS1-v1_5",
        publicKey,
        parseSignatureHeaders(r.headers),
        new TextEncoder().encode(r.signatureBase),
      ),
    ).toBe(true);
  });

  it("PS512 (rsa-pss-sha512) signature verifies", async () => {
    const { privateJWK, publicKey } = await genKey(
      {
        name: "RSA-PSS",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-512",
      },
      "PS512",
    );
    const r = await signHttpMessage({
      method: "POST",
      url: "https://as.example.org/tx",
      privateJWK,
    });
    expect(r.alg).toBe("rsa-pss-sha512");
    expect(
      await subtle.verify(
        { name: "RSA-PSS", saltLength: 64 },
        publicKey,
        parseSignatureHeaders(r.headers),
        new TextEncoder().encode(r.signatureBase),
      ),
    ).toBe(true);
  });

  it("rejects missing kid and unknown alg", async () => {
    const { privateJWK } = await createClientKeysJWKPairES256();
    await expect(
      signHttpMessage({
        method: "POST",
        url: "u",
        privateJWK: { ...privateJWK, kid: undefined },
      }),
    ).rejects.toThrow(/kid/);
    await expect(
      signHttpMessage({
        method: "POST",
        url: "u",
        privateJWK: { ...privateJWK, alg: undefined },
      }),
    ).rejects.toThrow(/alg/);
  });
});

describe("httpsig wiring", () => {
  const fetchMock = jest.fn();
  beforeEach(() => {
    fetchMock.mockReset();
    fetchMock.mockImplementation(
      async () =>
        new Response(
          JSON.stringify({ access_token: { value: "new", flags: [] } }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    );
    global.fetch = fetchMock as unknown as typeof fetch;
  });

  const lastInit = () => fetchMock.mock.calls[fetchMock.mock.calls.length - 1];

  it("fetchGrantResponse signs POST with content-digest", async () => {
    const keys = await createClientKeysJWKPairES256();
    await fetchGrantResponse(
      HTTPMethods.POST,
      "https://as.example.org/tx",
      { access_token: [] } as unknown as GrantRequest,
      ProofMethod.HTTPSIG,
      keys,
      undefined,
      { persist: false, httpsig: { nonce: "abc" } },
    );
    const [url, init] = lastInit();
    expect(url).toBe("https://as.example.org/tx");
    expect(init.headers["Content-Digest"]).toMatch(/^sha-256=:/);
    expect(init.headers["Signature-Input"]).toContain('nonce="abc"');
    expect(init.headers["Authorization"]).toBeUndefined();
  });

  it("continue, revoke and rotate sign with authorization", async () => {
    const keys = await createClientKeysJWKPairES256();
    const obj = {
      uri: "https://as.example.org/continue/1",
      access_token: { value: "ct" },
    };
    await continueGrantRequest(ProofMethod.HTTPSIG, obj, undefined, {
      clientKeysJWK: keys,
      persist: false,
    });
    expect(lastInit()[1].headers["Authorization"]).toBe("GNAP ct");
    expect(lastInit()[1].headers["Signature-Input"]).toContain(
      '"authorization"',
    );
    expect(lastInit()[1].body).toBeUndefined();

    await revokeGrant(ProofMethod.HTTPSIG, obj, keys);
    expect(lastInit()[1].method).toBe("DELETE");
    const manage = {
      uri: "https://as.example.org/token/1",
      access_token: { value: "mt" },
    };
    await revokeToken(ProofMethod.HTTPSIG, manage, keys);
    expect(lastInit()[1].headers["Signature"]).toMatch(/^sig1=:/);
    const t = await rotateToken(ProofMethod.HTTPSIG, manage, keys);
    expect(t.value).toBe("new");
    expect(lastInit()[1].method).toBe("POST");
  });
});
