# Architecture

## File ownership

| File                       | Owns                                                                        |
| -------------------------- | --------------------------------------------------------------------------- |
| `nodes/jose-key.js`        | The configuration node: it loads the key material at deploy.                |
| `nodes/jose-sign.js` etc.  | The four operation nodes: each one names its jose call.                     |
| `nodes/*.html`             | Dialogs and help.                                                           |
| `resources/jose-editor.js` | Shared editor code of the dialogs.                                          |
| `lib/keys.js`              | Key parsing, algorithm binding and the JWKS resolvers.                      |
| `lib/operation.js`         | The one input handler of the operation nodes.                               |
| `lib/jwt.js`               | Claims, time modes, token extraction, output paths and the rejection shape. |
| `lib/errors.js`            | The closed table of error codes and the sanitizer.                          |
| `lib/inflight.js`          | One completion for each input, also when the node closes.                   |

## Key path

1. Node-RED gives the stored credential to `jose-key` at deploy.
2. `loadMaterial` in `lib/keys.js` parses it once and binds the algorithms. It does not throw: it returns a state object.
3. A secret becomes a `CryptoKey`, so jose does not import it again for each message. A 64-byte encryption secret stays bytes, because jose accepts only bytes for `A256CBC-HS512`. A PEM key becomes a `KeyObject`. A JWK stays an object, so jose enforces its metadata. A key set becomes a jose resolver.
4. For each message, the operation node calls `keyFor(purpose)`. It checks the family and selects the private or public part.
5. jose uses the key with the bound algorithm list.

## Message path

1. `attach` in `lib/operation.js` checks the node configuration once, at deploy.
2. On input, it gets the key and evaluates the claims source or the token source.
3. A producer applies the claim setters and time modes, then signs or encrypts. A consumer checks the token shape, then verifies or decrypts.
4. `writeOutputs` checks all destinations first, then writes them.
5. The node sends the message and calls `done()`. A rejected token goes to the second output if the node has that setting.

After each `await`, the handler checks that the node is not closed.

## Complexity

- The work of this package for each message is linear in the token size and the claims.
- Two costs do not follow the token size. jose searches the key set to select a key. The output overlap check depends on the depth of the configured paths.
- The work at deploy is linear in the key size and the number of keys.

## Why the package makes its own errors

A jose error can carry the decrypted claims on `cause`. Library messages can also contain input text. Catch nodes and Debug nodes show errors.

Thus each error that leaves a node is a new `Error` with a code from `lib/errors.js` and a message that the package owns. The error also has the `stage` where it occurred. A claim failure adds the claim name and reason, after a check.
