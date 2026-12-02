import { JWK } from "jose";
import { HTTPMethods } from "./utils";

/**
 * 7.3.1. HTTP Message Signatures (RFC 9635 7.3.1, RFC 9421) with Content-Digest (RFC 9530).
 *
 * Matches what sunet-auth-server verifies:
 *  - signature params: tag="gnap", integer created, keyid = JWK kid, NO alg param, optional nonce
 *  - covered components: @method, @target-uri, content-digest + content-type (when there is a body),
 *    authorization (when an access token is presented)
 *  - the algorithm is bound to the key (JWK alg or the proof object alg), never sent in the message
 */

export type HttpsigAlgorithm =
  | "ecdsa-p256-sha256"
  | "ecdsa-p384-sha384"
  | "rsa-v1_5-sha256"
  | "rsa-pss-sha512"
  | "ed25519";

export type ContentDigestAlgorithm = "sha-256" | "sha-512";

export type HttpsigOptions = {
  /** RFC 9421 algorithm name. Default: derived from the JWK alg (ES256, ES384, RS256, PS512, EdDSA) */
  alg?: HttpsigAlgorithm;
  /** RFC 9530 digest algorithm for Content-Digest, default "sha-256" */
  contentDigestAlg?: ContentDigestAlgorithm;
  /**
   * Optional signed nonce (signature parameter). Pass a function to get a fresh nonce for every signed request:
   * a fixed string is reused as is, and an AS that consumes nonces per key (replay protection) rejects the
   * second request, for example the second poll in pollGrant().
   * Default: a random nonce is generated for every signed request (sunet-auth-server requires one).
   */
  nonce?: string | (() => string);
  /** Signature label, default "sig1" */
  label?: string;
  /** Override created (integer seconds), default now */
  created?: number;
};

export type HttpsigInput = {
  method: HTTPMethods | string;
  url: string;
  /** Serialized request body. Omit/undefined for requests without content */
  body?: string;
  /** Access token value presented with the request (sent as `Authorization: GNAP <token>`) */
  accessToken?: string;
  privateJWK: JWK;
  options?: HttpsigOptions;
};

export type SignedHttpMessage = {
  /** Headers to send: Signature-Input, Signature, and, as applicable, Content-Digest, Content-Type, Authorization */
  headers: Record<string, string>;
  /** The RFC 9421 signature base that was signed, for display */
  signatureBase: string;
  /** Resolved algorithm name */
  alg: HttpsigAlgorithm;
  /** Covered component identifiers, in order */
  components: string[];
  label: string;
  /** Raw signature, base64 */
  signature: string;
};

const JWS_ALG_TO_HTTPSIG_ALG: Record<string, HttpsigAlgorithm> = {
  ES256: "ecdsa-p256-sha256",
  ES384: "ecdsa-p384-sha384",
  RS256: "rsa-v1_5-sha256",
  PS512: "rsa-pss-sha512",
  EdDSA: "ed25519",
};

type SubtleParams = {
  importAlg: AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams;
  signAlg: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
};

const SUBTLE_PARAMS: Record<HttpsigAlgorithm, SubtleParams> = {
  "ecdsa-p256-sha256": {
    importAlg: { name: "ECDSA", namedCurve: "P-256" },
    signAlg: { name: "ECDSA", hash: "SHA-256" },
  },
  "ecdsa-p384-sha384": {
    importAlg: { name: "ECDSA", namedCurve: "P-384" },
    signAlg: { name: "ECDSA", hash: "SHA-384" },
  },
  "rsa-v1_5-sha256": {
    importAlg: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    signAlg: { name: "RSASSA-PKCS1-v1_5" },
  },
  "rsa-pss-sha512": {
    importAlg: { name: "RSA-PSS", hash: "SHA-512" },
    signAlg: { name: "RSA-PSS", saltLength: 64 },
  },
  ed25519: {
    importAlg: { name: "Ed25519" },
    signAlg: { name: "Ed25519" },
  },
};

const DIGEST_HASH: Record<ContentDigestAlgorithm, string> = {
  "sha-256": "SHA-256",
  "sha-512": "SHA-512",
};

function getCrypto(): Crypto {
  const c: Crypto | undefined =
    (globalThis as { crypto?: Crypto }).crypto ??
    (globalThis as unknown as { window?: { crypto?: Crypto } }).window?.crypto;
  if (!c?.subtle)
    throw new Error("httpsig: WebCrypto (crypto.subtle) not available");
  return c;
}

function getSubtle(): SubtleCrypto {
  return getCrypto().subtle;
}

/** 128 random bits, hex */
function randomNonce(): string {
  const bytes = getCrypto().getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function toBase64(bytes: ArrayBuffer): string {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
}

/** RFC 8941 sf-string */
function sfString(value: string): string {
  // eslint-disable-next-line no-control-regex
  if (/[^\x20-\x7e]/.test(value)) {
    throw new Error("httpsig: structured field string must be printable ASCII");
  }
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/** Resolve the RFC 9421 algorithm from the option or the JWK alg */
export function resolveHttpsigAlgorithm(
  jwk: JWK,
  alg?: HttpsigAlgorithm,
): HttpsigAlgorithm {
  if (alg) {
    if (!(alg in SUBTLE_PARAMS)) {
      throw new Error(`httpsig: unsupported alg ${alg}`);
    }
    return alg;
  }
  const resolved = jwk.alg ? JWS_ALG_TO_HTTPSIG_ALG[jwk.alg] : undefined;
  if (!resolved) {
    throw new Error(
      `httpsig: cannot derive algorithm from JWK alg ${jwk.alg}, pass options.alg`,
    );
  }
  return resolved;
}

/** RFC 9530 Content-Digest header value, e.g. `sha-256=:base64:` */
export async function createContentDigest(
  body: string,
  alg: ContentDigestAlgorithm = "sha-256",
): Promise<string> {
  if (!(alg in DIGEST_HASH)) {
    throw new Error(`httpsig: unsupported content digest alg ${alg}`);
  }
  const digest = await getSubtle().digest(
    DIGEST_HASH[alg],
    new TextEncoder().encode(body),
  );
  return `${alg}=:${toBase64(digest)}:`;
}

/**
 * Serialize a URL the way fetch does (`new URL(url).href`): `https://as.example` becomes `https://as.example/`,
 * default ports are dropped. The fragment is removed because it is never sent in an HTTP request, so the server
 * could not reconstruct it for @target-uri. Use the same string for the signed @target-uri and for the request itself.
 */
export function normalizeRequestUrl(url: string): string {
  const parsed = new URL(url);
  parsed.hash = "";
  return parsed.href;
}

/**
 * Build the RFC 9421 signature base and the signature headers for a request.
 * Returns the headers to send and the signature base (for display in a UI).
 */
export async function signHttpMessage(
  input: HttpsigInput,
): Promise<SignedHttpMessage> {
  const { method, url, body, accessToken, privateJWK } = input;
  const options = input.options ?? {};
  if (!privateJWK.kid) throw new Error("httpsig: JWK must have a kid");
  const alg = resolveHttpsigAlgorithm(privateJWK, options.alg);
  const label = options.label ?? "sig1";
  const created = options.created ?? Math.floor(Date.now() / 1000);
  const hasBody = body !== undefined && body !== null && body !== "";

  const headers: Record<string, string> = {};
  const values: Record<string, string> = {
    "@method": method.toUpperCase(),
    "@target-uri": normalizeRequestUrl(url),
  };
  const components = ["@method", "@target-uri"];

  if (hasBody) {
    headers["Content-Type"] = "application/json";
    headers["Content-Digest"] = await createContentDigest(
      body,
      options.contentDigestAlg,
    );
    values["content-digest"] = headers["Content-Digest"];
    values["content-type"] = headers["Content-Type"];
    components.push("content-digest", "content-type");
  }
  if (accessToken) {
    headers["Authorization"] = `GNAP ${accessToken}`;
    values["authorization"] = headers["Authorization"];
    components.push("authorization");
  }

  // @signature-params: inner list of components plus parameters (no alg, see RFC 9635 7.3.1)
  let params = `(${components.map(sfString).join(" ")});created=${created};keyid=${sfString(privateJWK.kid)};tag="gnap"`;
  const nonce =
    typeof options.nonce === "function"
      ? options.nonce()
      : options.nonce ?? randomNonce();
  params += `;nonce=${sfString(nonce)}`;

  const signatureBase = [
    ...components.map((c) => `"${c}": ${values[c]}`),
    `"@signature-params": ${params}`,
  ].join("\n");

  // importing: drop JWK fields that could conflict with the signing algorithm
  const keyData: JsonWebKey = { ...privateJWK } as JsonWebKey;
  delete keyData.alg;
  delete keyData.use;
  delete keyData.key_ops;
  delete keyData.ext;
  const subtle = getSubtle();
  const key = await subtle.importKey(
    "jwk",
    keyData,
    SUBTLE_PARAMS[alg].importAlg,
    false,
    ["sign"],
  );
  // WebCrypto ECDSA returns raw r||s, as RFC 9421 requires
  const signature = await subtle.sign(
    SUBTLE_PARAMS[alg].signAlg,
    key,
    new TextEncoder().encode(signatureBase),
  );
  const signatureB64 = toBase64(signature);

  headers["Signature-Input"] = `${label}=${params}`;
  headers["Signature"] = `${label}=:${signatureB64}:`;

  return {
    headers,
    signatureBase,
    alg,
    components,
    label,
    signature: signatureB64,
  };
}

/** RequestInit for a GNAP request protected with httpsig. The body (if any) is JSON.stringify(body). */
export async function createHttpsigRequestInit(
  body: unknown | null | undefined,
  privateJWK: JWK,
  htm: HTTPMethods,
  url: string,
  boundAccessToken?: string,
  options?: HttpsigOptions,
): Promise<{ requestInit: RequestInit; signatureBase: string }> {
  const payload =
    body !== undefined && body !== null ? JSON.stringify(body) : undefined;
  const signed = await signHttpMessage({
    method: htm,
    url,
    body: payload,
    accessToken: boundAccessToken,
    privateJWK,
    options,
  });
  return {
    requestInit: { method: htm, headers: signed.headers, body: payload },
    signatureBase: signed.signatureBase,
  };
}
