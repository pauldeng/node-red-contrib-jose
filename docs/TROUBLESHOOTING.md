# Troubleshooting

Each error that leaves a jose node is a new `Error` with one of the codes below. Original error text, causes and token contents are never attached.

- The **Route** column says where the error goes. A Catch node gets `msg.error.code`.
- If **On rejection** is _send to the second output_, `jose verify` and `jose decrypt` send _rejection_ codes there as `msg.error = { code, message, claim?, reason? }`.
- A Catch node shows the message as `Error: <message>`. The second output omits the `Error:` prefix.
- Only the second output has `claim` and `reason`.

| Code                                    | Route     | Cause                                                                                                         | Check                                                                                         |
| --------------------------------------- | --------- | ------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `NO_KEY_CONFIG`                         | Catch     | the node has no `jose-key` selected or it was removed                                                         | select or create a **Key**                                                                    |
| `KEY_UNUSABLE`                          | Catch     | key material failed to parse, is too short, is not canonical, or does not fit the operation or algorithm      | the `jose-key` dialog. The message names the category                                         |
| `INVALID_INPUT`                         | Catch     | a configured option (time value, path, claim check) or a dynamic value is invalid                             | the node dialog, and the value that a field reads from `msg`, flow, global or env             |
| `INVALID_CLAIMS`                        | Catch     | claims are not a plain JSON object or cannot be serialised (function, BigInt, cycle)                          | the claims source                                                                             |
| `OUTPUT_INVALID`                        | Catch     | the destination path cannot be written (scalar or frozen parent, accessor, read-only)                         | the `msg` shape upstream, **Token to**, **Claims to**, **Header to**                          |
| `NODE_CLOSING`                          | Catch     | the message was in flight while the node was redeployed                                                       | expected during deploy. Retry upstream                                                        |
| `JWKS_FETCH`                            | Catch     | the **JWKS URL** could not be reached, redirected, answered without 200, or returned a body that is not JSON  | **JWKS URL**, DNS, TLS, proxy, issuer status                                                  |
| `INTERNAL_ERROR`                        | Catch     | an unexpected error. The debug log records the code and stage                                                 | enable debug logging and report the stage                                                     |
| `NO_TOKEN`                              | rejection | the token property is missing, empty, not a string, has an unexpected scheme, or is not compact serialisation | **Token from**, **Bearer**                                                                    |
| `INPUT_TOO_LARGE`                       | rejection | the token input is larger than 1 MiB                                                                          | upstream body limits                                                                          |
| `ERR_JWT_EXPIRED`                       | rejection | `exp` is in the past (`claim: exp`) or `iat` is older than **Max age** (`claim: iat`)                         | the token lifetime, **Tolerance**, **Max age**                                                |
| `ERR_JWT_CLAIM_VALIDATION_FAILED`       | rejection | a claim or `typ` did not match policy. `claim` and `reason` say which                                         | **Issuer**, **Audience**, **Subject**, **Token type (typ)**, **Required claims**, **Max age** |
| `ERR_JWT_INVALID`                       | rejection | the payload is not a JWT claims set                                                                           | token producer                                                                                |
| `ERR_JWS_INVALID`                       | rejection | not a compact JWS, for example an encrypted token sent to `jose verify`                                       | token producer, node choice                                                                   |
| `ERR_JWS_SIGNATURE_VERIFICATION_FAILED` | rejection | signature does not match the configured key                                                                   | key, tampering                                                                                |
| `ERR_JWE_INVALID`                       | rejection | not a compact JWE                                                                                             | token producer, node choice                                                                   |
| `ERR_JWE_DECRYPTION_FAILED`             | rejection | wrong key, tampered ciphertext or tag                                                                         | key, tampering                                                                                |
| `ERR_JOSE_ALG_NOT_ALLOWED`              | rejection | the token header algorithm differs from the algorithm bound to the key configuration                          | the producer and the `jose-key` **Algorithm** or **Algorithms** agree                         |
| `ERR_JOSE_NOT_SUPPORTED`                | rejection | the token uses an algorithm or header extension this package does not offer                                   | token producer                                                                                |
| `ERR_JWKS_NO_MATCHING_KEY`              | rejection | no key in the set matches the token `kid`/`alg`                                                               | issuer key rotation, **Cache**                                                                |
| `ERR_JWKS_TIMEOUT`                      | Catch     | the JSON Web Key Set request took longer than **Timeout**, also when the response body stopped                | issuer availability, **Timeout**                                                              |
| `ERR_JWKS_INVALID`                      | Catch     | the fetched set is not a valid JSON Web Key Set or one of its members is not a valid key                      | issuer response                                                                               |
| `ERR_JWK_INVALID`                       | Catch     | a key in the set is malformed                                                                                 | issuer response                                                                               |
| `ERR_JWKS_MULTIPLE_MATCHING_KEYS`       | Catch     | several keys match, because the token has no `kid` or the keys share one                                      | the token `kid`, and the `kid` values of the issuer                                           |

## Output destinations

- A path can start with `msg.`: `msg.result` and `result` are the same destination. `msg.msg.result` is the property `msg.result` inside `msg`.
- If **Claims to** and **Header to** are equal or nested, the node fails with `INVALID_INPUT`.
- Two different paths can point into one object. For example, if `msg.a` and `msg.b` are the same object, `a.result` and `b.result.header` overlap. The node then fails with `OUTPUT_INVALID` and writes nothing.

## Remote key sets

- If **Algorithms** lists more than one algorithm, the node ignores keys without `alg`.
- A key that matches but is malformed gives `ERR_JWKS_INVALID`, not `JWKS_FETCH`.
- A redeploy of only `jose verify` keeps the key set cache. A change of the `jose-key` node or a full deploy makes a new cache.
