# keyanchor-verify (JavaScript)

An independent verifier for keyanchor proofs, written from [the specification](../docs/SPEC.md), not from
the Python code. It must reach the same verdict as the reference on every
[conformance vector](../spec/vectors) (SPEC §11); CI checks that on every push. It only verifies: it
never signs and never stamps.

- Runs in Node ≥ 22 and in browsers, as plain ES modules without a build step.
- Cryptography comes only from the audited [`@noble`](https://paulmillr.com/noble/) libraries, pinned to exact
  versions with npm provenance (`npm audit signatures`): ML-DSA-44 + Ed25519 composite signatures as in
  OpenSSH 10.6, Ed25519, ECDSA P-256/384/521, FIDO (`sk-`) keys, and RSA through WebCrypto.

```js
import { verifyBundle, checkContent, fileDigest, identities } from "./src/verify.js"
import { esploraLookup } from "./src/explorers.js"
import { calendarFetch } from "./src/calendars.js"

const report = await verifyBundle(bundleBytes)                               // offline: the bundle's block headers
const online = await verifyBundle(bundleBytes, { lookup: esploraLookup(), calendar: calendarFetch() })
checkContent(report, "file", fileDigest(fileBytes))                          // "verified" | "pending" | …
identities(report)                                                           // who the proofs speak for
```

Online, two explorers must agree on every block, and proofs still waiting for Bitcoin are completed from the
public OpenTimestamps calendars in memory, as `keyanchor verify` does. Time-stamp tokens (`keyanchor-bundle/v3`)
are read but never checked: this verifier trusts no time server, so they change no verdict. Check them with the
command line.

## Check a repository in the browser

`web/` is a static page: type `owner/repo` (GitHub), `gitlab.com/group/repo`, `codeberg.org/owner/repo` or a
link to a `bundle.json`, or open `?repo=owner/repo`. It fetches the repository's `.keyanchor/bundle.json` (raw
files on GitHub, the file APIs on GitLab and Codeberg, never the GitHub API), checks the signatures, asks the
calendars and two block explorers, and shows each step and the Bitcoin transactions. A file and its proof can also
be dropped on it. Nothing is uploaded. `npm run build` writes it to `_site/` with the pinned libraries next to it,
an import map and a Content-Security-Policy that allows only its own scripts and network reads.

## Develop

```sh
npm ci --ignore-scripts
npm test
```
