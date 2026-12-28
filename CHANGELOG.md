# Changelog

All notable changes to this project are documented here. Format: Keep a Changelog. Versioning: semver; breaking changes are called out under **Breaking**.

## [0.2.0] - 2026-12-29

### Breaking

- A remote JSON Web Key Set response whose body stalls now fails with `ERR_JWKS_TIMEOUT` instead of `JWKS_FETCH`, because jose 6.3.1 reports the timeout. The error still goes to the Catch node.

### Added

- Direct encryption (`dir`) accepts a 64-byte secret and then uses `A256CBC-HS512`. A 32-byte secret still uses `A256GCM`.

### Fixed

- The dialogs show the runtime default for a property that an imported flow omits. Before, _Claims_, _Token to_, _Token from_ and _Claims to_ were blank, and _Done_ saved the blank value.
- The key dialog marks _Encryption_ with a key set as invalid. Before, it accepted this choice and the key failed at deploy.
- The node help shows its input and output lists correctly.

### Security

- `jose-verify` and `jose-decrypt` with Bearer stripping no longer block Node-RED on a crafted value of many spaces and a line break. The check time grew with the square of the length. An HTTP `Authorization` header cannot carry such a value, but a message body can.

### Changed

- The operation dialogs have a _General_ and an _Advanced_ tab. A dot marks a tab with an invalid field, and each invalid field gives the reason. The dialogs fit an 800x600 window.
- Two labels are clearer: _Type_ is now _Token type (typ)_, and _Required_ is now _Required claims_. Saved flows do not change.
- The node help is shorter, has one topic for each heading and links a guide for the difficult options.
- HMAC signing and direct encryption with a 32-byte secret are faster, because the key is imported once at deploy and not for each message. In a local measurement, HS256 sign and verify gained 40 to 50 %, and encrypt and decrypt about 20 %.
- jose 6.2.12 is updated to 6.3.1.
- The five examples use the public sample keys and claims of the jose project. They work after import and Deploy, with nothing to paste.
- The release workflow publishes one packed file to npm and attaches the same `.tgz` and its `.sha256` to the GitHub Release.
- Development tools are updated. The `express` override is removed, because Node-RED 5.0.12 pins the fixed version.
- `npm run profile` replaces `npm run bench`.

## [0.1.0] - 2026-09-20

### Added

- `jose-key` configuration node: one key per family (signing or encryption) with one bound algorithm and `auto` selection from the material. Sources: shared secret (strict canonical decoding, RFC 7518 minimum lengths), PEM private key (PKCS#8, PKCS#1, SEC1, encrypted with a passphrase), PEM public key or X.509 certificate, a single JSON Web Key (its `alg`, `use` and `key_ops` are enforced) a pasted JSON Web Key Set with an explicit algorithm list for verification, and a remote JSON Web Key Set URL (https only, loopback http opt-in for testing, cache and timeout settings, jose's kid selection and cooldown; with several allowed algorithms only keys that declare their `alg` are eligible). RSA, P-256/P-384/P-521, Ed25519 and X25519 keys; `RS*`, `PS*`, `ES*`, `Ed25519`, `RSA-OAEP-256` and `ECDH-ES+A256KW`. All key material lives in password-type credentials; `${ENV}` references are honoured.
- `jose-sign`: signs a plain claims object into a compact JWT with the key's algorithm. Expiry modes (TTL, absolute, keep, omit), not-before modes, `iat`, `typ`, issuer, subject, audience and JWT ID setters (literal, message, context, environment, JSON array or random UUID), `kid` header, configurable output property.
- `jose-verify`: verifies a compact JWT against the key's algorithm only. Optional `Bearer` stripping, expected `typ`, required claims (`exp` by default), optional static issuer, audience and subject policy, clock tolerance, maximum token age, configurable claims and header output properties, and a choice between throwing to Catch or routing token rejections to a second output with `msg.error = { code, message, claim, reason }`.
- `jose-encrypt` and `jose-decrypt`: encrypted JWTs (compact JWE) with a 32-byte shared secret, `dir` key management and `A256GCM` content encryption. Same claims, time modes, `typ`, required claims, audience policy and rejection routing as the signing nodes; claims objects created in Function nodes are accepted; a failed decryption or claim check never reveals the decrypted claims.
- Stable error codes with package-owned messages, documented in `docs/TROUBLESHOOTING.md`; jose error causes and payloads are never forwarded. Output destinations are canonicalised and preflighted together before any write, so a failed write never leaves partial output behind.
- Examples `01-sign-and-verify-hs256`, `02-encrypt-and-decrypt`, `03-rs256-pem-key`, `04-verify-with-remote-jwks` and `05-http-bearer-auth`.
- Package skeleton: lint/format/check gates, real Node-RED test harness, package contract test, CI matrix including the Node 24.0 floor line.
- Qualification tooling: `npm run bench` measures raw jose against deployed flows and a burst against a stalled JWKS endpoint; `npm run check:install` installs the packed tarball into a clean Node-RED 5 in Docker and round-trips example 01. `SECURITY.md` states the guarantees and their limits.
- Maintainer release guide and manually triggered OIDC publication workflow, gated on the version tag, public repository, deterministic tests, dependency audit and clean tarball installation.

### Security

- Development tree only: Express 4.22.2 is overridden to 4.22.3 to clear transitive `qs` advisories until Node-RED updates its pin.
