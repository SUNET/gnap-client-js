import {
  AccessTokenResponse,
  Continue,
  GrantResponse,
  ProofMethod,
  TokenManagementInfo,
} from "../typescript-client";
import { parseErrorResponse } from "./error";
import { createJWSRequestInit } from "./securedRequestInit";
import {
  createHttpsigRequestInit,
  HttpsigOptions,
  normalizeRequestUrl,
} from "./httpsig";
import { StorageKeysJWK } from "./sessionStorage";
import { HTTPMethods } from "./utils";
import { validateClientKeysJWK } from "./clientKeys";
import {
  ContinueGrantOptions,
  continueGrantRequest,
} from "./continueGrantRequest";

/**
 * Requests without content (poll/continue POST, DELETE, token rotate/revoke) are sent in the form sunet-auth-server
 * accepts, see createJWSRequestInit(): jws = attached JWS with empty payload as body (application/jose),
 * jwsd = body "{}" plus a Detached-JWS header over it. httpsig is unaffected.
 *
 * NOTE: the client sends the correct htm (DELETE) for revocation. sunet-auth-server currently only allows POST
 * in the jws htm (SupportedHTTPMethods), so DELETE requests are rejected until the server fix is released.
 */

async function hasErrorObject(response: Response): Promise<boolean> {
  try {
    const text = await response.text();
    if (!text) return false;
    const json: unknown = JSON.parse(text);
    return (
      typeof json === "object" &&
      json !== null &&
      !Array.isArray(json) &&
      "error" in json &&
      (json as { error?: unknown }).error != null
    );
  } catch {
    return false;
  }
}

async function signedFetch(
  htm: HTTPMethods,
  url: string,
  proofMethod: ProofMethod,
  clientKeysJWK: StorageKeysJWK,
  boundAccessToken: string,
  httpsig?: HttpsigOptions,
): Promise<Response> {
  validateClientKeysJWK(clientKeysJWK);
  // httpsig signs @target-uri, so sign and fetch the same serialized URL
  const requestUrl =
    proofMethod === ProofMethod.HTTPSIG ? normalizeRequestUrl(url) : url;
  let init: RequestInit;
  if (proofMethod === ProofMethod.TEST) {
    init = {
      method: htm,
      headers: { Authorization: `GNAP ${boundAccessToken}` },
    };
  } else if (proofMethod === ProofMethod.HTTPSIG) {
    const { requestInit: httpsigInit } = await createHttpsigRequestInit(
      undefined,
      clientKeysJWK.privateJWK,
      htm,
      requestUrl,
      boundAccessToken,
      httpsig,
    );
    init = httpsigInit;
  } else {
    init = await createJWSRequestInit(
      proofMethod,
      undefined,
      clientKeysJWK.privateJWK,
      htm,
      url,
      boundAccessToken,
    );
  }
  const response = await fetch(requestUrl, init);
  if (!response.ok) {
    throw await parseErrorResponse(response);
  }
  // a 2xx response can still carry a GNAP error object: do not report it as success.
  // The check reads a clone, so the caller (rotateToken) can still read the original body.
  if (await hasErrorObject(response.clone())) {
    throw await parseErrorResponse(response);
  }
  return response;
}

/**
 * 5.4. Canceling a Grant Request: DELETE on the continuation URI with the continuation access token.
 */
export async function revokeGrant(
  proofMethod: ProofMethod,
  continueObject: Continue,
  clientKeysJWK: StorageKeysJWK,
  httpsig?: HttpsigOptions,
): Promise<void> {
  if (!continueObject.uri || !continueObject.access_token?.value) {
    throw new Error(
      "continueObject.uri or continueObject.access_token.value is missing",
    );
  }
  await signedFetch(
    HTTPMethods.DELETE,
    continueObject.uri,
    proofMethod,
    clientKeysJWK,
    continueObject.access_token.value,
    httpsig,
  );
}

/**
 * 6.2. Revoke the Access Token: DELETE on the token management URI.
 */
export async function revokeToken(
  proofMethod: ProofMethod,
  manage: TokenManagementInfo,
  clientKeysJWK: StorageKeysJWK,
  httpsig?: HttpsigOptions,
): Promise<void> {
  if (!manage.uri || !manage.access_token?.value) {
    throw new Error("manage.uri or manage.access_token.value is missing");
  }
  await signedFetch(
    HTTPMethods.DELETE,
    manage.uri,
    proofMethod,
    clientKeysJWK,
    manage.access_token.value,
    httpsig,
  );
}

/**
 * 6.1. Rotate the Access Token: POST on the token management URI. Returns the new access token
 * (its `manage` object holds the new management URI and token, use those for later calls).
 */
export async function rotateToken(
  proofMethod: ProofMethod,
  manage: TokenManagementInfo,
  clientKeysJWK: StorageKeysJWK,
  httpsig?: HttpsigOptions,
): Promise<AccessTokenResponse> {
  if (!manage.uri || !manage.access_token?.value) {
    throw new Error("manage.uri or manage.access_token.value is missing");
  }
  const response = await signedFetch(
    HTTPMethods.POST,
    manage.uri,
    proofMethod,
    clientKeysJWK,
    manage.access_token.value,
    httpsig,
  );
  const json = await response.json();
  const token: AccessTokenResponse | undefined =
    json?.access_token ?? undefined;
  if (!token || Array.isArray(token) || !token.value) {
    throw new Error("rotateToken: no access_token in response");
  }
  return token;
}

export type DiscoveryResult = {
  /** Methods listed in the Allow header, upper case */
  allow: string[];
  /** Parsed JSON body, if the server returned one */
  body?: unknown;
};

/**
 * Discovery: unsigned OPTIONS request to the transaction endpoint.
 */
export async function discoverTransactionEndpoint(
  transactionUrl: string,
): Promise<DiscoveryResult> {
  const response = await fetch(transactionUrl, { method: HTTPMethods.OPTIONS });
  if (!response.ok) {
    throw await parseErrorResponse(response);
  }
  const allow = (response.headers.get("Allow") ?? "")
    .split(",")
    .map((m) => m.trim().toUpperCase())
    .filter(Boolean);
  let body: unknown;
  const text = await response.text();
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      body = undefined;
    }
  }
  return { allow, body };
}

export type PollGrantOptions = Omit<
  ContinueGrantOptions,
  "persist" | "onInteract" | "signal"
> & {
  /** Aborts the wait and the in-flight continue request; rejects with an Error named "AbortError" */
  signal?: AbortSignal;
  /** Called with every pending response (after the wait) */
  onPending?: (grantResponse: GrantResponse) => void;
  /** Max number of continue requests, default unlimited */
  maxAttempts?: number;
};

const DEFAULT_WAIT_SECONDS = 5; // 3.1: omission of wait MUST be interpreted as five seconds

function abortError(): Error {
  const e = new Error("pollGrant aborted");
  e.name = "AbortError";
  return e;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(abortError());
    const onAbort = () => {
      clearTimeout(timer);
      reject(abortError());
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * 5.2. Continuing During Pending Interaction (Polling)
 *
 * Waits `continue.wait` seconds (default 5), POSTs the continue URI without content, and repeats while the grant is
 * pending. The continuation token/uri/wait are rotated from every response that carries a `continue` object.
 * Repeated `interact` objects in pending responses are ignored (never redirect, never stored).
 * Resolves with the first response that is not pending (access_token or subject present, or no more `continue`
 * with an error thrown by the AS). Rejects with an AbortError when the signal aborts. GNAP errors from the AS are thrown.
 */
export async function pollGrant(
  proofMethod: ProofMethod,
  continueObject: Continue,
  options: PollGrantOptions = {},
): Promise<GrantResponse> {
  const { signal, onPending, maxAttempts, ...continueOptions } = options;
  let current = continueObject;
  for (
    let attempt = 0;
    maxAttempts === undefined || attempt < maxAttempts;
    attempt++
  ) {
    await sleep((current.wait ?? DEFAULT_WAIT_SECONDS) * 1000, signal);
    let response: GrantResponse;
    try {
      response = await continueGrantRequest(proofMethod, current, undefined, {
        ...continueOptions,
        persist: false,
        signal,
        onInteract: () => undefined, // ignore the interact re-sent by the AS while pending
      });
    } catch (error) {
      if (signal?.aborted) throw abortError();
      throw error;
    }
    if (signal?.aborted) throw abortError();
    if (response.access_token || response.subject) {
      return response;
    }
    if (!response.continue) {
      throw new Error(
        "pollGrant: response is neither approved nor continuable",
      );
    }
    current = response.continue; // rotate token, uri and wait
    onPending?.(response);
  }
  throw new Error("pollGrant: maxAttempts reached");
}
