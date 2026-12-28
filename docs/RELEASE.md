# Releasing

The maintainer publishes. An agent review, a dry run or passing local tests do not publish.

## Release a version

1. On a branch, set the new version in `package.json` and `package-lock.json`. Add the dated `CHANGELOG.md` entry: its text becomes the notes of the GitHub Release.
2. Run `npm ci`, `npm run test:full`, `npm audit`, `npm run check:release` and `npm run check:install`. Docker and `openssl` must be available. Look at `test/e2e/screenshots/`.
3. Do a security review of the changes since the last release.
4. Open a pull request. Merge it when CI is green.
5. Create the tag `v<version>` on the resulting `main` commit and push it. Never move a published tag. Pushing a tag does not publish.
6. Start the workflow on the tag: `gh workflow run release.yml --ref v<version>`. Then approve the deployment to the `release` environment.

The workflow stops if the tag and the package version differ. It repeats lint, the format check, `npm test`, the audit of the runtime dependencies and the clean installation. It does not run the editor tests: CI ran them for the pull request. Then it does these steps:

1. It packs the package once and makes the checksum.
2. It creates a draft GitHub Release with the changelog entry as its notes. The workflow attaches the published `.tgz` and its `.sha256` to the GitHub Release. They are the same bytes that it sent to npm.
3. It publishes that `.tgz` to npm with provenance.
4. It makes the draft public.

If a step before the npm publication fails, correct the cause and run the workflow again: it uses the same draft. If npm accepted the version but the GitHub Release is still a draft, publish the draft on its page. Do not run the workflow again for that version.

## Verify the result

A green workflow alone is not sufficient.

1. Run `npm view @pauldeng/node-red-contrib-jose@<version> version dist.attestations`. Make sure that the version and the attestations are there. The registry can need one or two minutes.
2. Download the two files of the GitHub Release into one folder and run `sha256sum -c *.sha256`.
3. Install that version into a clean Node-RED 5 and run example 01.
4. Refresh the package on the [Node-RED Flow Library](https://flows.nodered.org/add/node).

If a published version is wrong, correct it in a new version. Do not move the tag.

## Trusted publishing

Configure this trusted publisher in the npm settings of the package:

| Field             | Value                                 |
| ----------------- | ------------------------------------- |
| GitHub owner      | `pauldeng`                            |
| Repository        | `node-red-contrib-jose`               |
| Workflow filename | `release.yml`                         |
| Environment       | `release`                             |
| Allowed action    | Direct publication with `npm publish` |

The workflow uses OIDC and needs no npm token. A rename of the workflow file breaks the registration. In the same settings, require 2FA and disallow tokens.

Create the GitHub `release` environment before the first run. Add the maintainer as a required reviewer and allow only release tags. Without this step, GitHub creates the environment with no protection.

## Protected `main` and release tags

Two rulesets in `.github/rulesets/` protect the release path. Nobody can bypass them, the owner included.

- `main.json`: `main` changes only through pull requests. All review threads must be resolved, and the four CI checks must pass on the latest commit. No approving review is necessary, so one maintainer can merge their own pull request.
- `release-tags.json`: a pushed tag that matches `v*` cannot change.

To create them again, use **Settings → Rules → Rulesets → Import a ruleset**, or run:

```sh
gh api -X POST repos/pauldeng/node-red-contrib-jose/rulesets --input .github/rulesets/main.json
gh api -X POST repos/pauldeng/node-red-contrib-jose/rulesets --input .github/rulesets/release-tags.json
```

The package contract test compares the required checks in `main.json` with the CI job names.

References: [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/), [npm provenance](https://docs.npmjs.com/generating-provenance-statements/).
