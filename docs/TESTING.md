# Testing

## Tiers

| Command                | Contains                                                                                      |
| ---------------------- | --------------------------------------------------------------------------------------------- |
| `npm run check`        | Package sanity, the editor contract and the async style gate.                                 |
| `npm test`             | `check`, then all `test/**/*.test.js` files with the coverage gate.                           |
| `npm run test:unit`    | `test/unit/`: unit tests, some with a local key set server.                                   |
| `npm run test:runtime` | `test/runtime/`: a real Node-RED in a child process.                                          |
| `npm run test:e2e`     | `test/e2e/`: Playwright against the real editor.                                              |
| `npm run test:e2e:ci`  | The same, without tests tagged `@local`. CI runs this tier.                                   |
| `npm run test:full`    | Checks, lint, format check, then all Node tests and editor tests, with more parallel workers. |

`test/package-contract.test.js` runs in `npm test`. It checks what the package ships and what the workflows promise.

The `golden-*.spec.js` files run sample cases from jose through the real editor.

## Requirements

- The remote JWKS tests make a temporary certificate with `openssl`. A missing `openssl` is a test failure, not a skip.
- The editor tests need the Playwright browser: `npx playwright install chromium`.
- Look at `test/e2e/screenshots/` after a user interface change.

## Coverage gate

The floors for lines, functions and branches are in `.c8rc.json`. The `test:full` script in `package.json` sets its own floors, with a higher one for branches. A floor can go up, never down.

## Run one file

```sh
node --test test/unit/keys.test.js
npx playwright test test/e2e/dialogs.spec.js
```

## jose samples

`test/fixtures/jose-samples.js` holds the public sample keys, claims and tokens of the jose project. Each entry has a link to its source line. Do not add other secret keys: tests generate them at run time. `test/fixtures/test-certificate.pem` is a certificate without a private key.
