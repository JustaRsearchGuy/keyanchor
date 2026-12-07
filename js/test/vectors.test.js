// The conformance vectors in ../spec/vectors (SPEC §11): this implementation must reach every expected verdict.
// It checks no time-stamp tokens (SPEC §5.2): a case whose verifier trusts a time server is run as a verifier that
// trusts none, which must reach the expected verdicts with "provisional" read as "pending" (tokens only ever lift a
// pending statement to provisional). The reference implementation reaches the same verdicts without trust.
import assert from "node:assert/strict"
import { readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"
import { fileURLToPath } from "node:url"
import { BundleError, checkContent, fromHex, verifyBundle } from "../src/verify.js"

const VECTORS = fileURLToPath(new URL("../../spec/vectors/", import.meta.url))
const FIELD = { file: "sha256", "git-tree": "tree_sha256" }

for (const name of readdirSync(VECTORS).sort()) {
  test(name, async () => {
    const dir = join(VECTORS, name)
    const c = JSON.parse(readFileSync(join(dir, "case.json"), "utf8"))
    const bundle = new Uint8Array(readFileSync(join(dir, "bundle.json")))
    const options = c.mode === "chain"
      ? {
          lookup: async (height) => {
            if (!(String(height) in c.chain)) throw new Error(`block ${height} is not in the chain`)
            return fromHex(c.chain[String(height)])
          },
        }
      : { difficulty: new Map(Object.entries(c.difficulty).map(([p, bits]) => [Number(p), bits])) }

    if (c.expected.bundle === "rejected") {
      await assert.rejects(verifyBundle(bundle, options), BundleError)
      return
    }
    const untrusted = (status) => (c.trust_tsa && status === "provisional" ? "pending" : status)
    const report = await verifyBundle(bundle, options)
    assert.equal(report.overall, untrusted(c.expected.overall))
    assert.deepEqual(report.countersigns,
      Object.fromEntries(Object.entries(c.expected.countersigns).map(([a, s]) => [a, untrusted(s)])))
    assert.deepEqual(c.subjects.map((s) => checkContent(report, s.kind, s[FIELD[s.kind]])),
      c.expected.subjects.map(untrusted))
  })
}
