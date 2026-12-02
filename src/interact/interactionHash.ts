import {
  CryptoSubtleDigestAlgorithm,
  getEncodedHash,
} from "../core/cryptoUtils";
import { HashMethod } from "../typescript-client/models/HashMethod";

/**
 *  4.2.3. Calculating the interaction hash
 *
 * https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20/#name-calculating-the-interaction
 *
 *
 *  13.25. Calculating Interaction Hash
 *
 * https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20/#name-calculating-interaction-has
 *
 */

export async function getInteractionHash(
  finishNonce: string,
  finish: string,
  interactRef: string,
  transactionUrl: string,
  hashMethod: HashMethod = HashMethod.SHA_256,
): Promise<string> {
  try {
    // WebCrypto supports only the SHA-2 family; sha3-* from the IANA registry cannot be computed here
    const algorithms: Partial<Record<HashMethod, CryptoSubtleDigestAlgorithm>> =
      {
        [HashMethod.SHA_256]: CryptoSubtleDigestAlgorithm.SHA256,
        [HashMethod.SHA_512]: CryptoSubtleDigestAlgorithm.SHA512,
      };
    const algorithm = algorithms[hashMethod];
    if (!algorithm) {
      throw new Error(`unsupported hash_method ${hashMethod}`);
    }
    const hashBaseString = `${finishNonce}\n${finish}\n${interactRef}\n${transactionUrl}`;
    return await getEncodedHash(hashBaseString, algorithm);
  } catch (error) {
    console.error("getInteractionHash error", error);
    throw new Error(
      error instanceof Error && error.message.startsWith("unsupported")
        ? `getInteractionHash error: ${error.message}`
        : "getInteractionHash error",
    );
  }
}
