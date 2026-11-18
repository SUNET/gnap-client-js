import {
  GNAPError,
  isTerminalGNAPError,
  parseErrorResponse,
} from "../core/error";
import { ErrorCode } from "../typescript-client";

const res = (body: string, status = 400, statusText = "Bad Request") =>
  new Response(body, { status, statusText });

describe("parseErrorResponse", () => {
  it("parses RFC shape with description", async () => {
    const err = await parseErrorResponse(
      res(
        JSON.stringify({ error: { code: "user_denied", description: "nope" } }),
        403,
      ),
    );
    expect(err).toBeInstanceOf(GNAPError);
    expect(err.code).toBe("user_denied");
    expect(err.description).toBe("nope");
    expect(err.message).toBe("nope");
    expect(err.status).toBe(403);
    expect(err.body).toEqual({
      error: { code: "user_denied", description: "nope" },
    });
  });

  it("parses RFC shape with null description", async () => {
    const err = await parseErrorResponse(
      res(JSON.stringify({ error: { code: "too_fast", description: null } })),
    );
    expect(err.code).toBe("too_fast");
    expect(err.description).toBeNull();
    expect(err.message).toBe("too_fast");
  });

  it("parses error given as string", async () => {
    const err = await parseErrorResponse(
      res(JSON.stringify({ error: "invalid_request" })),
    );
    expect(err.code).toBeUndefined();
    expect(err.description).toBe("invalid_request");
    expect(err.message).toBe("invalid_request");
  });

  it("parses FastAPI detail string", async () => {
    const err = await parseErrorResponse(
      res(JSON.stringify({ detail: "bad thing" })),
    );
    expect(err.message).toBe("bad thing");
    expect(err.code).toBeUndefined();
  });

  it("stringifies FastAPI detail list", async () => {
    const err = await parseErrorResponse(
      res(JSON.stringify({ detail: [{ msg: "x" }] })),
    );
    expect(err.message).toBe('[{"msg":"x"}]');
  });

  it("parses legacy details", async () => {
    const err = await parseErrorResponse(
      res(JSON.stringify({ details: "legacy" })),
    );
    expect(err.message).toBe("legacy");
  });

  it("uses plain text", async () => {
    const err = await parseErrorResponse(res("JWS could not be deserialized"));
    expect(err.message).toBe("JWS could not be deserialized");
    expect(err.body).toBe("JWS could not be deserialized");
  });

  it("falls back to statusText on empty body", async () => {
    const err = await parseErrorResponse(res("", 500, "Internal Server Error"));
    expect(err.message).toBe("Internal Server Error");
    expect(err.status).toBe(500);
  });

  it("falls back to HTTP status when no statusText", async () => {
    const err = await parseErrorResponse(res("", 502, ""));
    expect(err.message).toBe("HTTP 502");
  });

  it("falls back to statusText for JSON without known fields", async () => {
    const err = await parseErrorResponse(res("{}"));
    expect(err.message).toBe("Bad Request");
  });

  it("uses error string as description without code", async () => {
    const err = await parseErrorResponse(
      res(JSON.stringify({ error: "invalid_request" })),
    );
    expect(err.code).toBeUndefined();
    expect(err.description).toBe("invalid_request");
    expect(err.message).toBe("invalid_request");
  });

  it("falls back to raw text for a JSON array body", async () => {
    const err = await parseErrorResponse(res('["a","b"]', 400, "Bad Request"));
    expect(err.message).toBe('["a","b"]');
    expect(err.body).toEqual(["a", "b"]);
  });

  it("falls back to raw text for a JSON number body", async () => {
    const err = await parseErrorResponse(res("42", 500, "Oops"));
    expect(err.message).toBe("42");
    expect(err.body).toBe(42);
  });

  it("falls back to raw text for a JSON null body", async () => {
    const err = await parseErrorResponse(res("null", 500, "Oops"));
    expect(err.message).toBe("null");
  });

  it("leaves body undefined on empty body", async () => {
    const err = await parseErrorResponse(res("", 500, "Internal Server Error"));
    expect(err.body).toBeUndefined();
  });

  it("skips empty detail array and falls back to statusText", async () => {
    const err = await parseErrorResponse(res(JSON.stringify({ detail: [] })));
    expect(err.message).toBe("Bad Request");
  });

  it("skips empty detail object and falls back to statusText", async () => {
    const err = await parseErrorResponse(res(JSON.stringify({ detail: {} })));
    expect(err.message).toBe("Bad Request");
  });

  it("survives a body that cannot be read", async () => {
    const broken = {
      status: 500,
      statusText: "Oops",
      text: () => Promise.reject(new Error("x")),
    } as unknown as Response;
    const err = await parseErrorResponse(broken);
    expect(err.message).toBe("Oops");
  });
});

describe("isTerminalGNAPError", () => {
  it.each([
    ErrorCode.USER_DENIED,
    ErrorCode.REQUEST_DENIED,
    ErrorCode.TOO_MANY_ATTEMPTS,
    ErrorCode.INVALID_CONTINUATION,
  ])("%s is terminal", (code) => {
    expect(isTerminalGNAPError(new GNAPError("m", 400, code))).toBe(true);
  });

  it("non-terminal codes, missing code and non GNAPError are not terminal", () => {
    expect(
      isTerminalGNAPError(new GNAPError("m", 400, ErrorCode.TOO_FAST)),
    ).toBe(false);
    expect(isTerminalGNAPError(new GNAPError("m", 400))).toBe(false);
    expect(isTerminalGNAPError(new Error("user_denied"))).toBe(false);
    expect(isTerminalGNAPError(undefined)).toBe(false);
  });
});
