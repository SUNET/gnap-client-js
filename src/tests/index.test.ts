import * as lib from "../index";

describe("Public API", () => {
  it("exports the main functions and error helpers", () => {
    expect(typeof lib.fetchGrantResponse).toBe("function");
    expect(typeof lib.continueGrantRequest).toBe("function");
    expect(typeof lib.redirectURIStart).toBe("function");
    expect(typeof lib.parseErrorResponse).toBe("function");
    expect(typeof lib.isTerminalGNAPError).toBe("function");
    expect(lib.GNAPError).toBeDefined();
    expect(lib.ErrorCode.USER_DENIED).toBe("user_denied");
    expect(lib.ProofMethod.HTTPSIG).toBe("httpsig");
  });
});
