# @pauldeng/node-red-contrib-jose

Node-RED nodes to sign, verify, encrypt and decrypt JSON Web Tokens (JWT), built on [jose](https://github.com/panva/jose).

The nodes work with shared secrets, PEM keys and certificates, JSON Web Keys (JWK) and JSON Web Key Sets (JWKS), pasted or remote.

You need Node-RED 5 or later on Node.js 24 or later.

## Install

In the Node-RED editor, open **Manage palette → Install** and search for `@pauldeng/node-red-contrib-jose`.

You can also run this command in your Node-RED user directory, and then restart Node-RED:

```sh
npm install @pauldeng/node-red-contrib-jose
```

## Quick start

1. In the Node-RED import menu, import the example `01-sign-and-verify-hs256`.
2. Deploy.
3. Click the button of an inject node.

The Debug sidebar shows the token and the verified claims.

## Examples

| Example                      | What it shows                                                                |
| ---------------------------- | ---------------------------------------------------------------------------- |
| `01-sign-and-verify-hs256`   | Sign and verify with a shared secret.                                        |
| `02-encrypt-and-decrypt`     | Encrypt and decrypt with a shared secret.                                    |
| `03-rs256-pem-key`           | Sign and verify with an RSA key in PEM format.                               |
| `04-verify-with-remote-jwks` | Node-RED serves a key set, and `jose verify` reads it from a URL.            |
| `05-http-bearer-auth`        | Protect an HTTP endpoint with a bearer token. A bad token gets status `401`. |

The examples contain the public sample keys of the [jose](https://github.com/panva/jose) project, so they work immediately. Everyone knows these keys. Replace them before real use:

- For example 01, create a secret with `openssl rand -base64 32`.
- For example 02, run `openssl rand -hex 64` and set **Encoding** to _hex_.

## Nodes

| Node           | What it does                                                                      |
| -------------- | --------------------------------------------------------------------------------- |
| `jose-key`     | Configuration node. Holds a key or a key set, and the algorithms that it permits. |
| `jose sign`    | Makes a signed token (JWS) from a claims object.                                  |
| `jose verify`  | Verifies a signed token, then outputs the claims or rejects the token.            |
| `jose encrypt` | Makes an encrypted token (JWE) from a claims object.                              |
| `jose decrypt` | Decrypts an encrypted token, then outputs the claims or rejects the token.        |

The help sidebar of each node explains its fields.

## Security notes

- A valid signature proves that the producer had the signing key. With a shared secret, each verifier can also sign.
- Encryption alone does not authenticate the sender.
- If identity is important, set **Issuer** and **Audience** on `jose verify` or `jose decrypt`.
- Verification is not authorisation. Your flow must decide what the caller can do.
- Node-RED stores key material in credentials, not in the flow export.
- Catch messages and rejected messages keep their input. A Debug or log node after them can show the token.
- A remote key set stays in the cache for the configured time. A key that the issuer revokes is accepted until the next refresh.
- The nodes do not limit the number of messages in flight. Limit the request rate and body size upstream. A Delay node with an unlimited queue does not limit memory.

Read [SECURITY.md](https://github.com/pauldeng/node-red-contrib-jose/blob/main/SECURITY.md) before you use the nodes in production, or to report a vulnerability.

## Performance

One Node-RED process signs and verifies 5500 to 7700 messages each second. Each message makes one token and checks it:

| Flow                               | Throughput | Median time | 95th percentile |
| ---------------------------------- | ---------: | ----------: | --------------: |
| `jose sign` → `jose verify`, HS256 |     7720/s |     1.23 ms |         1.90 ms |
| `jose sign` → `jose verify`, RS256 |     5596/s |     1.72 ms |         2.56 ms |
| `jose encrypt` → `jose decrypt`    |     5243/s |     1.79 ms |         2.59 ms |

The code of this package uses 4 to 7 % of the busy CPU time. The remainder is jose, Node.js and Node-RED. After garbage collection, the heap was about 42 MiB, with no growth during the run.

These numbers are from one run with small claims and 10 messages in flight. The test machine used an AMD Ryzen 7 5700X3D, Node.js 26.8.1, jose 6.3.1 and Node-RED 5.0.12. To measure on your machine, run `npm run profile` in a clone of the repository.

## More information

- [Troubleshooting](https://github.com/pauldeng/node-red-contrib-jose/blob/main/docs/TROUBLESHOOTING.md): read it when a node reports an error code.
- [Changelog](CHANGELOG.md): read it before you upgrade.
- [Architecture](https://github.com/pauldeng/node-red-contrib-jose/blob/main/docs/ARCHITECTURE.md): read it before you change the code.
- [Testing](https://github.com/pauldeng/node-red-contrib-jose/blob/main/docs/TESTING.md): read it before you run or add tests.
- [jose documentation](https://github.com/panva/jose/tree/v6.3.1/docs): read it for the exact behavior of an algorithm or a claim check.
- [jose changelog](https://github.com/panva/jose/blob/main/CHANGELOG.md): read it before you update jose.
- [RFC 7519 (JWT)](https://www.rfc-editor.org/rfc/rfc7519): read it for the meaning of the claims.
- [RFC 7515 (JWS)](https://www.rfc-editor.org/rfc/rfc7515) and [RFC 7516 (JWE)](https://www.rfc-editor.org/rfc/rfc7516): read them for the token formats.
- [RFC 7517 (JWK)](https://www.rfc-editor.org/rfc/rfc7517) and [RFC 7518 (algorithms)](https://www.rfc-editor.org/rfc/rfc7518): read them for keys and algorithm names.
- [RFC 8725 (JWT best practices)](https://www.rfc-editor.org/rfc/rfc8725): read it before you design a token policy.

## License

MIT
