/* generated using openapi-typescript-codegen -- do not edit */
/* istanbul ignore file */
/* tslint:disable */
/* eslint-disable */
export enum ProofMethod {
  /**
   * @deprecated use HTTPSIG
   */
  HTTPSIGN = "httpsign",
  HTTPSIG = "httpsig",
  JWSD = "jwsd",
  JWS = "jws",
  MTLS = "mtls",
  /**
   * WARNING: sends UNSIGNED requests with no proof of possession of the client key.
   * Only for the SUNET auth-server TestFlow in development. MUST NOT be used in production.
   */
  TEST = "test",
}
