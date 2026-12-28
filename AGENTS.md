# Agent guide

Node-RED nodes for signed and encrypted JWT on top of `jose`.

## Public contracts

Runtime and editor type names, persisted fields, message shapes and error codes are public contracts. Do not change them unless the maintainer asks.

## Rules

- Support Node-RED >= 5 on Node.js >= 24. Do not add compatibility code for older versions.
- Use `async`/`await`. Do not use `.then` chains or `new Promise` in runtime or test code.
- Keep secrets only in credentials. Never put them in `defaults`, logs or committed files.
- The only exception is the public sample keys of the jose project, each with a link to its source. They live in `examples/` and `test/fixtures/jose-samples.js`.
- Settle each input exactly once with `done()`.
- Report each error as a new sanitized `Error` with an allowlisted `code`.
- Write documentation in ASD-STE100 style. Keep names, commands and error codes unchanged.

## Git and release

- Commit only when the maintainer asks.
- `main` is protected. Every change lands through a pull request with green CI, also a release version bump.
- Never publish.

## Verify a change

The tests use temporary Node-RED user directories. You can run them without approval.

| Change                                | Run                                                                     |
| ------------------------------------- | ----------------------------------------------------------------------- |
| All changes                           | `npm run lint` and `npm run format:check`                               |
| Runtime, key, token or package change | `npm test` (checks, all Node tests and the coverage gate)               |
| Editor, dialog or node help change    | `npm test`, `npm run test:e2e:ci`, then look at `test/e2e/screenshots/` |
| Packaged files or dependencies        | `npm run check:release` and `npm run check:install` (needs Docker)      |
| Before a release                      | `npm run test:full`                                                     |
| Performance                           | `npm run profile` (local measurement, not a gate)                       |

The remote JWKS tests need `openssl` on the PATH. In the `node:24.0-alpine` container, run `apk add openssl` first.

## Read when

- Before you change token or key code, read the [jose documentation](https://github.com/panva/jose/tree/v6.3.1/docs) for that function.
- Before you change ownership, the key flow or the message path, read `docs/ARCHITECTURE.md`.
- Before you add or move tests, read `docs/TESTING.md`.
- When you add or change an error code, update the table in `docs/TROUBLESHOOTING.md`.
- When you prepare a release, read `docs/RELEASE.md`. The maintainer publishes.
