import { webcrypto } from "crypto";
import { decodeProtectedHeader } from "jose";
import { createJWSRequestInit } from "../core/securedRequestInit";
import { createClientKeysJWKPairES256 } from "../core/clientKeys";
import { HTTPMethods } from "../core/utils";
import { GrantRequest, ProofMethod } from "../typescript-client";

// cryptoUtils uses window.crypto; tests run in the node environment
(global as unknown as { window: unknown }).window = { crypto: webcrypto };

describe("createJWSRequestInit", () => {
  it("sets created as integer seconds", async () => {
    const { privateJWK } = await createClientKeysJWKPairES256();
    const init = await createJWSRequestInit(
      ProofMethod.JWS,
      {} as GrantRequest,
      privateJWK,
      HTTPMethods.POST,
      "https://as.example.org/tx",
    );
    const header = decodeProtectedHeader(init.body as string);
    expect(Number.isInteger(header.created)).toBe(true);
    expect(
      Math.abs((header.created as number) - Math.floor(Date.now() / 1000)),
    ).toBeLessThanOrEqual(5);
    expect(header.typ).toBe("gnap-binding-jws");
  });
});
