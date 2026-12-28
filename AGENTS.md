# Agent guide

Runtime/editor type names, persisted fields, message shapes and error codes are public contracts.

## Commands

- `npm run check` — package sanity, editor contract, async-style gates
- `npm test` — checks, package contract and real-runtime tests (Node-RED child process)
- `npm run test:runtime` — runtime tier only; the remote JWKS file needs `openssl` on the PATH to mint a throwaway TLS certificate (`apk add openssl` in the `node:24.0-alpine` floor container)
- `npm run test:e2e` — Playwright against the real editor; look at `test/e2e/screenshots/`
- `npm run lint && npm run format:check`
- `npm run profile` — throughput, CPU share of this package and heap growth against a real Node-RED; local only, not a gate
- `npm run check:install` — packs the tarball and installs it into a clean Node-RED 5 on `node:24-alpine` in Docker, then round-trips example 01
- `npm run check:release` — publication metadata sanity; does not publish. Publishing itself follows `docs/RELEASE.md` and is the maintainer's action

## Rules

- Node-RED >= 5 on Node.js >= 24; no compatibility code for older versions.
- `async`/`await` only; no `.then` chains or `new Promise` in runtime or test code.
- Secrets only in credentials; never in `defaults`, logs or files committed to git. The only exception is the public sample keys of the jose project, in `examples/` and `test/fixtures/jose-samples.js`, each with a link to its source.
- Each input settles exactly once via `done()`; errors are new sanitized `Error`s with an allowlisted `code`.
- Commit only when the maintainer asks. `main` is protected: every change, including release version bumps, lands through a pull request with green CI. Never publish.
