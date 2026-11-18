/* generated using openapi-typescript-codegen -- do not edit */
/* istanbul ignore file */
/* tslint:disable */
/* eslint-disable */
/**
 * Hand-patched from sunet-auth-server ErrorCode.
 * https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20#name-error-response
 */
export enum ErrorCode {
  INVALID_REQUEST = "invalid_request",
  INVALID_CLIENT = "invalid_client",
  INVALID_INTERACTION = "invalid_interaction",
  INVALID_FLAG = "invalid_flag",
  INVALID_ROTATION = "invalid_rotation",
  KEY_ROTATION_NOT_SUPPORTED = "key_rotation_not_supported",
  INVALID_CONTINUATION = "invalid_continuation",
  USER_DENIED = "user_denied",
  REQUEST_DENIED = "request_denied",
  UNKNOWN_USER = "unknown_user",
  UNKNOWN_INTERACTION = "unknown_interaction",
  TOO_FAST = "too_fast",
  TOO_MANY_ATTEMPTS = "too_many_attempts",
}
