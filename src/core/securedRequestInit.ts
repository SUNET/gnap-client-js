import { getEncodedHash } from "./cryptoUtils";
import { CompactJWSHeaderParameters, CompactSign, JWK, importJWK } from "jose";
import {
  ContinueRequestAfterInteraction,
  GrantRequest,
  ProofMethod,
} from "../typescript-client";
import { HTTPMethods } from "./utils";

/**
 * 7. Securing Requests from the Client Instance
 *
 * https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20#name-securing-requests-from-the-
 *
 *
 *
 *  13.2. Signing Requests from the Client Software
 * https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20/#name-signing-requests-from-the-c
 *
 */

/**
 * 7.3. Proving Possession of a Key with a Request
 *
 * Any keys presented by the client instance to the AS or RS MUST be validated as part of the request in which they are presented.
 * The type of binding used is indicated by the proof parameter of the key object in Section 7.1. Key proof methods are specified
 * either by a string, which consists of the key proof method name on its own, or by a JSON object with the required field method
 *
 * https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20/#name-proving-possession-of-a-key
 *
 *
 * Values for the method defined by this specification are as follows:
 * - "httpsig" (string or object): HTTP Signing signature headers. See Section 7.3.1.
 * - "mtls" (string): Mutual TLS certificate verification. See Section 7.3.2.
 * - "jwsd" (string): A detached JWS signature header. See Section 7.3.3.
 * - "jws" (string): Attached JWS payload. See Section 7.3.4.
 *
 */

/**
 *  7.3.3. Detached JWS
 * https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20#name-detached-jws
 *  7.3.4. Attached JWS
 * https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20#name-attached-jws
 *
 * @param jwsType
 * @param body
 * @param publicJWK
 * @param privateJWK
 * @param htm
 * @param transactionUrl
 * @param boundAccessToken
 * @returns
 */
export async function createJWSRequestInit(
  jwsType: ProofMethod,
  body: GrantRequest | ContinueRequestAfterInteraction | null | undefined, // undefined/null: request without content (DELETE, OPTIONS, GET)
  privateJWK: JWK,
  htm: HTTPMethods, // for example "POST"
  transactionUrl: string,
  boundAccessToken?: string, // if the grant request is bound to an access token
): Promise<RequestInit> {
  /**
   * createJWSRequestInit() could be self-configuring with a boundAccessToken, if the previous GrandResponse is provided.
   * At the moment it is the function that call createJWSRequestInit() that reads the previous GrantResponse and provide the boundAccessToken to the createJWSRequestInit()
   */

  if (!privateJWK.alg || !privateJWK.kid) {
    throw new Error("createJWSRequestInit: publicJWK must have alg and kid");
  }

  /**
   * JWS HEADER
   */

  // validate JWS "type":
  if (jwsType !== ProofMethod.JWS && jwsType !== ProofMethod.JWSD)
    throw new Error("JWSRequestInit: invalid ProofMethod type");

  // set right typ for the jwsHeader
  let typ;
  if (jwsType === ProofMethod.JWS) typ = "gnap-binding-jws";
  if (jwsType === ProofMethod.JWSD) typ = "gnap-binding-jwsd";

  const jwsHeader: CompactJWSHeaderParameters = {
    typ: typ,
    alg: privateJWK.alg,
    kid: privateJWK.kid,
    htm: htm, // linked to requestInit method
    uri: transactionUrl,
    created: Math.floor(Date.now() / 1000), // RFC: integer seconds
  };

  // When the request is bound to an access token, the JOSE header MUST also include the following:
  //    ath (string): The hash of the access token. The value MUST be the result of Base64url encoding (with no padding)
  //                  of the SHA-256 digest of the ASCII encoding of the associated access token's value.
  // https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20#section-7.3.4-7.2.1
  if (boundAccessToken) {
    const accessTokenHash = await getEncodedHash(boundAccessToken);
    jwsHeader.ath = accessTokenHash;
  }

  const privateKeyLike = await importJWK(privateJWK, privateJWK.alg);

  const hasBody = body !== undefined && body !== null;

  // Request without content (poll/continue POST, DELETE, token rotate/revoke).
  // The RFC says to sign an empty payload and send it in Detached-JWS, but sunet-auth-server rejects that
  // ("No JWS found" for jws, "invalid payload hash" for jwsd). The forms it accepts are:
  //  - jws:  attached JWS with an empty payload ("header..signature") as the request body, application/jose
  //  - jwsd: body "{}" (application/json) with a Detached-JWS header over that body, same as a request with content
  // htm in the JWS header stays the real HTTP method.
  const jsonBody = hasBody ? JSON.stringify(body) : "{}";

  // fetch rejects a body on GET and HEAD, so the workaround above is limited to methods that allow content.
  // Without content the signature over an empty payload goes in the Detached-JWS header, for jws and jwsd.
  // https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20/#section-7.3.4-9
  if (!hasBody && (htm === HTTPMethods.GET || htm === HTTPMethods.HEAD)) {
    const emptyJws = await new CompactSign(new Uint8Array(0))
      .setProtectedHeader(jwsHeader)
      .sign(privateKeyLike);
    const parts = emptyJws.split(".");
    let headers: Record<string, string> = {
      "Detached-JWS": parts[0] + ".." + parts[2],
    };
    if (boundAccessToken) {
      headers = { ...headers, Authorization: `GNAP ${boundAccessToken}` };
    }
    return { method: htm, headers };
  }

  let headers;
  let payload: string;

  if (jwsType === ProofMethod.JWS) {
    // If the HTTP request has content, such as an HTTP POST or PUT method, the payload of the JWS object is the JSON serialized
    // content of the request, and the object is signed according to JWS and serialized into compact form [RFC7515].
    // https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20#section-7.3.4-8
    const jws = await new CompactSign(
      hasBody ? new TextEncoder().encode(jsonBody) : new Uint8Array(0),
    )
      .setProtectedHeader(jwsHeader)
      .sign(privateKeyLike);
    headers = {
      "Content-Type": "application/jose",
    };
    payload = jws;
  } else {
    /**
     * If the HTTP request has content, such as an HTTP POST or PUT method, the payload of the JWS object is the
     * Base64url encoding (without padding) of the SHA256 digest of the bytes of the content.
     *
     * https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20#section-7.3.3-8
     */

    /**
     *
     * Appendix F.  Detached Content
     *
     * One way to do this is to create a JWS
     * in the normal fashion using a representation of the content as the
     * payload but then delete the payload representation from the JWS and
     * send this modified object to the recipient rather than the JWS.  When
     * using the JWS Compact Serialization, the deletion is accomplished by
     * replacing the second field (which contains BASE64URL(JWS Payload))
     * value with the empty string
     *
     * https://datatracker.ietf.org/doc/html/rfc7515/#appendix-F
     */
    const jws = await new CompactSign(new TextEncoder().encode(jsonBody))
      .setProtectedHeader(jwsHeader)
      .sign(privateKeyLike);
    const jwsParts = jws.split(".");
    const jwsdPayload = await getEncodedHash(jsonBody);
    const jwsdHeader = jwsParts[0] + "." + jwsdPayload + "." + jwsParts[2];

    // The signer presents the signed object in compact form [RFC7515] in the Detached-JWS HTTP Header field.
    // https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20#section-7.3.3-9
    headers = {
      "Content-Type": "application/json",
      "Detached-JWS": jwsdHeader,
    };
    payload = jsonBody;
  }

  if (boundAccessToken) {
    // The access token MUST be sent using the HTTP "Authorization" request header field and the "GNAP" authorization
    // scheme along with a key proof as described in Section 7.3 for the key bound to the access token.
    // https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20#section-7.2-4
    headers = { ...headers, ...{ Authorization: `GNAP ${boundAccessToken}` } };
  }

  const requestInit: RequestInit = {
    method: htm, // same as in jwsHeader
    headers: headers,
    body: payload,
  };

  return requestInit;
}
