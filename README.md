# gnap-client-js

Written in Javascript and Typescript. Types are exported and available to be used.

In sync with the backend implementation https://github.com/SUNET/sunet-auth-server, gnap-client-js is implemented using as a reference the draft #10 of the GNAP protocol https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-10

However some updates have been back-ported:

- Make default hash algorithm SHA256 instead of SHA3-512. https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20#appendix-A-2.9.2.1.1

The `src/typescript-client` types were originally generated with openapi-typescript-codegen from the server OpenAPI. They are now
hand-patched, not regenerated, at sunet-auth-server 0b09663. `openapi.json` is the server OpenAPI at that commit. Do NOT run `npm run generate-types`
(it would overwrite the manual edits below). Manual patches:

- AccessTokenRequest.access = null fixed to Array<string | Access>
- commented out export OpenAPI and OpenAPIConfig in typescript-client
- Manage type (Manage.ts) replaced by the server's TokenManagementInfo (AccessTokenResponse.manage); Manage.ts removed
- ClientKey type is named ClientKey (the server schema calls it Key)
- added models ErrorCode, GNAPErrorDetail and TokenManagementInfo, exported from typescript-client/index.ts
- GrantResponse: added `error?: GNAPErrorDetail`
- ProofMethod: kept all existing values, added `HTTPSIG = "httpsig"`, marked `HTTPSIGN` as `@deprecated` (server will support httpsig soon)
- FinishInteraction.hash_method is optional with no default (the client still sends the value explicitly)

The differences between version 10 and current last available version (v. 20) can be found in this diff: https://author-tools.ietf.org/iddiff?url1=draft-ietf-gnap-core-protocol-10&url2=draft-ietf-gnap-core-protocol-20&difftype=--html

# Status of the GNAP protocol

Last updated on the status of the draft-ietf-gnap-core-protocol version 20 is "Waiting on RFC-Editor" on 23 Mar 2024 https://www.iana.org/performance/ietf-draft-status

- draft-ietf-gnap-core-protocol 20 17 Mar 2024 Waiting on RFC-Editor 23 Mar 2024

Publication Queue
https://www.rfc-editor.org/current_queue.php
https://www.rfc-editor.org/about/queue/
https://www.iana.org/performance/ietf-draft-status/2024

Flowchart of RFC Editor Process: https://www.rfc-editor.org/about/queue/flowchart/

# Other implementations

https://datatracker.ietf.org/doc/html/draft-ietf-gnap-core-protocol-20#name-implementation-status

# References

GNAP: https://datatracker.ietf.org/wg/gnap/documents/
JOSE: https://datatracker.ietf.org/wg/jose/documents/
JSON Web Signature (JWS): https://datatracker.ietf.org/doc/html/rfc7515
Media Types: https://www.iana.org/assignments/media-types/media-types.xhtml
Named Information Hash Algorithm Registry: https://www.iana.org/assignments/named-information/named-information.xhtml
JOSE Javascript: https://github.com/panva/jose
