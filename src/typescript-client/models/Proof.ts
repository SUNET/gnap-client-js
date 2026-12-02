/* generated using openapi-typescript-codegen -- do not edit */
/* istanbul ignore file */
/* tslint:disable */
/* eslint-disable */
import type { ProofMethod } from "./ProofMethod";

/**
 *  7.3. Proving Possession of a Key with a Request
 * https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20#binding-keys
 */
export type Proof = {
  method: ProofMethod;
  /** httpsig object form: RFC 9421 algorithm name, e.g. "ecdsa-p256-sha256". Required by the AS when the object form is used */
  alg?: string;
  /** httpsig object form: RFC 9530 digest algorithm, "sha-256" (default) or "sha-512" */
  "content-digest-alg"?: string;
};
