import { ErrorCode } from "../typescript-client/models/ErrorCode";

// Error management / definitions
// Back-end seems to answer with http 400 and "details" in the body when there is an error

// In the GNAP:
/**
 * error (object):
 * An error code indicating that something has gone wrong. REQUIRED for an error condition.
 * If included, other fields MUST NOT be included. See Section 3.6.
 *
 * https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-10#name-grant-response
 * https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20/#name-grant-response
 */

/**
 *  3.6. Error Response
 *
 * https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-10#response-error
 * https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20/#name-error-response
 */

export class GNAPError extends Error {
  code?: ErrorCode | string;
  description?: string | null;
  status: number;
  body?: unknown;

  constructor(
    message: string,
    status: number,
    code?: ErrorCode | string,
    description?: string | null,
    body?: unknown,
  ) {
    super(message);
    this.name = "GNAPError";
    this.status = status;
    this.code = code;
    this.description = description;
    this.body = body;
    Object.setPrototypeOf(this, GNAPError.prototype);
  }
}

const isString = (v: unknown): v is string =>
  typeof v === "string" && v.length > 0;

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * Normalize an `error` value found in a GrantResponse or error body.
 * A string is used as description (no code). An object contributes its string code and description.
 * The message falls back to "Unknown GNAP error" when nothing usable is present.
 */
export function normalizeGNAPErrorValue(value: unknown): {
  message: string;
  code?: string;
  description?: string | null;
} {
  if (isString(value)) return { message: value, description: value };
  if (isPlainObject(value)) {
    const code = isString(value.code) ? value.code : undefined;
    const description =
      typeof value.description === "string" || value.description === null
        ? (value.description as string | null)
        : undefined;
    const message =
      (isString(description) ? description : undefined) ||
      code ||
      "Unknown GNAP error";
    return { message, code, description };
  }
  return { message: "Unknown GNAP error" };
}

/**
 * Build a GNAPError from a non-ok (or error) Response. The body is read once as text, then JSON-parsed if possible.
 * Precedence: body.error (GNAP RFC shape), body.detail (FastAPI), body.details (legacy), raw text, statusText.
 */
export async function parseErrorResponse(
  response: Response,
): Promise<GNAPError> {
  let text = "";
  try {
    text = await response.text();
  } catch {
    text = "";
  }

  let body: unknown = text === "" ? undefined : text;
  let parsed: Record<string, unknown> | undefined;
  if (text !== "") {
    try {
      const json: unknown = JSON.parse(text);
      body = json;
      // only a non-null, non-array object is a usable GNAP/FastAPI error body
      if (isPlainObject(json)) parsed = json;
    } catch {
      // not JSON, keep the raw text
    }
  }

  let code: string | undefined;
  let description: string | null | undefined;
  let message: string | undefined;

  const errorObj = parsed?.error;
  if (typeof errorObj === "string") {
    if (errorObj) {
      description = errorObj;
      message = errorObj;
    }
  } else if (isPlainObject(errorObj)) {
    if (isString(errorObj.code)) code = errorObj.code;
    if (
      typeof errorObj.description === "string" ||
      errorObj.description === null
    )
      description = errorObj.description;
    message = description || code;
  }

  if (!message && parsed) {
    for (const key of ["detail", "details"]) {
      const v = parsed[key];
      if (isString(v)) {
        message = v;
        break;
      }
      if (v !== null && typeof v === "object") {
        // empty array/object carries no information: skip it, fall through to raw text/statusText
        const serialized = JSON.stringify(v);
        if (serialized !== "[]" && serialized !== "{}") message = serialized;
        break;
      }
    }
  }

  if (!message && !parsed && text) message = text;
  if (!message) message = response.statusText || `HTTP ${response.status}`;

  return new GNAPError(message, response.status, code, description, body);
}

const TERMINAL_CODES: string[] = [
  ErrorCode.USER_DENIED,
  ErrorCode.REQUEST_DENIED,
  ErrorCode.TOO_MANY_ATTEMPTS,
  ErrorCode.INVALID_CONTINUATION,
];

/** True when the error ends the grant request, so the stored transaction state is useless. */
export function isTerminalGNAPError(err: unknown): err is GNAPError {
  return (
    err instanceof GNAPError && !!err.code && TERMINAL_CODES.includes(err.code)
  );
}
