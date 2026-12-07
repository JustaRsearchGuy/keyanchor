// What the browser page relies on beyond the vectors: Bitcoin transaction ids, calendar answers, repository links.
import assert from "node:assert/strict"
import { readdirSync, readFileSync } from "node:fs"
import { test } from "node:test"
import { fileURLToPath } from "node:url"
import { sha256 } from "@noble/hashes/sha2.js"
import { concat, fromHex, hex } from "../src/bytes.js"
import { calendarAllowed, calendarFetch } from "../src/calendars.js"
import { esploraLookup } from "../src/explorers.js"
import { heightOf, readDetached, TAG_BITCOIN, txidOf } from "../src/ots.js"
import { fetchProof, parseTarget, SourceError } from "../src/sources.js"
import { verifyBundle } from "../src/verify.js"

const ROOT = fileURLToPath(new URL("../../", import.meta.url))
const STATEMENTS = `${ROOT}.keyanchor/statements/`

test("transaction ids of this repository's real proofs match the reference implementation", () => {
  const found = new Map()
  for (const name of readdirSync(STATEMENTS).filter((n) => n.endsWith(".ots"))) {
    for (const a of readDetached(new Uint8Array(readFileSync(STATEMENTS + name))).attestations) {
      if (a.tag === TAG_BITCOIN) found.set(`${name.slice(0, 64)}@${heightOf(a.payload)}`, txidOf(a))
    }
  }
  // the binding and the v0.2.1 countersignature, as `keyanchor` (Python) reports them
  assert.equal(found.get("720044be3505c30f2ccd666d252f8dbc85321f5ab35daf10b0fbb5fdc3f212a6@978942"),
    "51bd7115f47517dc9126468270580ea5edc6ba4337ebdd9effc95c986a137c28")
  assert.equal(found.get("524b51a3e1f6d7a8a15b3fe30768ec5ac7534d4f6963ed23af1fbced8959ec72@979069"),
    "e25e61267a776219d5263a6ad1ead21aae1190603b169844d12d926b035ec9f2")
})

test("this repository's bundle.json verifies with block times, transactions and no token", async () => {
  const bundle = new Uint8Array(readFileSync(`${ROOT}.keyanchor/bundle.json`))
  const steps = []
  const report = await verifyBundle(bundle, { onStep: async (name) => { steps.push(name) } })
  // The newest release may still wait for Bitcoin, so the overall verdict is not pinned; the binding is.
  assert.ok(steps.includes("signatures") && steps.includes("blocks"))
  assert.ok(["verified", "pending"].includes(report.overall))
  const binding = report.results.get("720044be3505c30f2ccd666d252f8dbc85321f5ab35daf10b0fbb5fdc3f212a6").anchor
  assert.equal(binding.height, 978942)
  assert.equal(binding.txid, "51bd7115f47517dc9126468270580ea5edc6ba4337ebdd9effc95c986a137c28")
  assert.ok(binding.time > 1.79e9)
  assert.equal(report.tokens, 0)
})

// Vector 04: one binding waiting for Bitcoin at alice.btc.calendar.opentimestamps.org.
const PENDING = new Uint8Array(readFileSync(`${ROOT}spec/vectors/04-binding-pending/bundle.json`))
const DIGEST = fromHex("287cd0b0aa67f9d07fba2b3b838618c366f1d41f9bd43c91449c04d9c50a5664")
const TX = concat(new Uint8Array(70).fill(1), DIGEST, new Uint8Array(10).fill(2)) // a stand-in transaction
const varbytes = (b) => concat(new Uint8Array([b.length]), b)
// The calendar's answer: the digest inside a transaction, hashed twice, attested in block 900200 (varuint e8 f8 36).
const ANSWER = concat(new Uint8Array([0xf1]), varbytes(TX.subarray(0, 70)), new Uint8Array([0xf0]), varbytes(TX.subarray(102)),
  new Uint8Array([0x08, 0x08, 0x00]), fromHex("0588960d73d71901"), varbytes(new Uint8Array([0xe8, 0xf8, 0x36])))
const ROOT_900200 = sha256(sha256(TX))

test("a pending proof is finished from its calendar, and the transaction id follows the calendar's path", async () => {
  const asked = []
  const calendar = calendarFetch(async (url, init) => {
    asked.push([url, init.headers.Accept])
    return new Response(ANSWER)
  })
  const lookup = async (height) => {
    if (height !== 900200) throw new Error("unknown block")
    return { root: ROOT_900200, time: 1800000000 }
  }
  const steps = []
  const report = await verifyBundle(PENDING, { lookup, calendar, onStep: async (name, info) => { steps.push([name, info]) } })
  assert.deepEqual(asked, [[`https://alice.btc.calendar.opentimestamps.org/timestamp/${hex(DIGEST)}`,
    "application/vnd.opentimestamps.v1"]])
  assert.deepEqual(steps.map(([name]) => name), ["signatures", "calendars", "blocks"])
  assert.equal(steps[1][1].asked[0].status, "fetched")
  assert.equal(report.overall, "verified")
  const anchor = [...report.results.values()][0].anchor
  assert.deepEqual([anchor.height, anchor.time, anchor.txid], [900200, 1800000000, hex(ROOT_900200.slice().reverse())])
})

test("a calendar still waiting (404) leaves the proof pending; without calendar option nothing is asked", async () => {
  const calendar = calendarFetch(async () => new Response("Pending confirmation", { status: 404 }))
  const report = await verifyBundle(PENDING, { lookup: async () => { throw new Error("no") }, calendar })
  assert.equal(report.overall, "pending")
  assert.equal([...report.results.values()][0].calendars[0].status, "pending")
  assert.equal((await verifyBundle(PENDING, { lookup: async () => { throw new Error("no") } })).overall, "pending")
})

test("only the reference's public calendars, over https, are ever asked", () => {
  for (const ok of ["https://alice.btc.calendar.opentimestamps.org", "https://finney.calendar.eternitywall.com",
    "https://btc.calendar.catallaxy.com"]) assert.ok(calendarAllowed(ok), ok)
  for (const bad of ["http://alice.btc.calendar.opentimestamps.org", "https://evil.example/calendar.opentimestamps.org",
    "https://alice.btc.calendar.opentimestamps.org.evil.example", "https://alice.btc.calendar.opentimestamps.org:8443",
    "https://localhost", "not a url"]) assert.ok(!calendarAllowed(bad), bad)
})

test("two explorers must agree; the block time comes with the root", async () => {
  const answers = (root) => async (url) => (url.includes("block-height")
    ? new Response("a".repeat(64)) : Response.json({ merkle_root: root, timestamp: 1765000000 }))
  const same = esploraLookup(["https://a.example/api", "https://b.example/api"], answers("11".repeat(32)))
  assert.deepEqual(await same(1), { root: fromHex("11".repeat(32)), time: 1765000000 })
  let n = 0
  const split = esploraLookup(["https://a.example/api", "https://b.example/api"],
    async (url) => (url.includes("block-height") ? new Response("a".repeat(64))
      : Response.json({ merkle_root: (n++ ? "22" : "11").repeat(32), timestamp: 1 })))
  await assert.rejects(split(1), /disagree/)
  const down = esploraLookup(["https://a.example/api"], async () => { throw new TypeError("Failed to fetch") })
  await assert.rejects(down(1), /a\.example could not be reached/)
})

const RAW = "https://raw.githubusercontent.com/JustaRsearchGuy/keyanchor/HEAD/.keyanchor/bundle.json"
const LAB = "https://gitlab.com/api/v4/projects/group%2Fsub%2Frepo/repository/files/.keyanchor%2Fbundle.json/raw?ref=HEAD"
const BERG = "https://codeberg.org/api/v1/repos/owner/repo/raw/.keyanchor/bundle.json"

test("every accepted way of naming a repository leads to its bundle.json", () => {
  const cases = [
    ["JustaRsearchGuy/keyanchor", RAW, "JustaRsearchGuy/keyanchor"],
    ["  JustaRsearchGuy/keyanchor/ ", RAW, "JustaRsearchGuy/keyanchor"],
    ["github.com/JustaRsearchGuy/keyanchor", RAW, "JustaRsearchGuy/keyanchor"],
    ["https://github.com/JustaRsearchGuy/keyanchor", RAW, "JustaRsearchGuy/keyanchor"],
    ["https://github.com/JustaRsearchGuy/keyanchor.git", RAW, "JustaRsearchGuy/keyanchor"],
    ["https://github.com/JustaRsearchGuy/keyanchor/tree/main/js", RAW, "JustaRsearchGuy/keyanchor"],
    ["https://github.com/JustaRsearchGuy/keyanchor/blob/main/.keyanchor/bundle.json",
      "https://raw.githubusercontent.com/JustaRsearchGuy/keyanchor/main/.keyanchor/bundle.json",
      "https://raw.githubusercontent.com/JustaRsearchGuy/keyanchor/main/.keyanchor/bundle.json"],
    ["gitlab.com/group/sub/repo", LAB, "gitlab.com/group/sub/repo"],
    ["https://gitlab.com/group/sub/repo/-/tree/main", LAB, "gitlab.com/group/sub/repo"],
    ["codeberg.org/owner/repo", BERG, "codeberg.org/owner/repo"],
    ["https://codeberg.org/owner/repo/src/branch/main", BERG, "codeberg.org/owner/repo"],
    ["https://git.example.org/me/app/raw/branch/main/.keyanchor/bundle.json",
      "https://git.example.org/me/app/raw/branch/main/.keyanchor/bundle.json",
      "https://git.example.org/me/app/raw/branch/main/.keyanchor/bundle.json"],
    ["http://127.0.0.1:8000/bundle.json", "http://127.0.0.1:8000/bundle.json", "http://127.0.0.1:8000/bundle.json"],
    ["localhost:8000/bundle.json", "https://localhost:8000/bundle.json", "https://localhost:8000/bundle.json"],
  ]
  for (const [input, url, share] of cases) {
    const target = parseTarget(input)
    assert.deepEqual([target.url, target.share], [url, share], input)
    assert.deepEqual(parseTarget(target.share).url, url, `share link of ${input} leads back`)
  }
  assert.equal(parseTarget("gitlab.com/group/sub/repo").kind, "gitlab")
})

test("anything else is refused with a reason, never fetched", () => {
  for (const bad of ["", "keyanchor", "a/b/c", "-bad/repo", "../x", "http://example.com/bundle.json",
    "https://example.com/repo", "https://user:pw@example.com/bundle.json", "ftp://x/bundle.json",
    "javascript:alert(1)", "github.com/only", "gitlab.com/a/..", "https://github.com:8443/a/b"]) {
    assert.throws(() => parseTarget(bad), SourceError, bad)
  }
})

test("a missing bundle.json is explained in plain words", async () => {
  const notFound = async () => new Response("404: Not Found", { status: 404 })
  await assert.rejects(fetchProof(parseTarget("JustaRsearchGuy/keyanchor"), notFound),
    /no \.keyanchor\/bundle\.json in this repository: the project has not published keyanchor proofs, or uses keyanchor older than 0\.3/)
  await assert.rejects(fetchProof(parseTarget("https://x.example/p/bundle.json"), notFound), /nothing at https:\/\/x\.example/)
  await assert.rejects(fetchProof(parseTarget("a/b"), async () => { throw new TypeError("Load failed") }),
    /could not reach raw\.githubusercontent\.com/)
  await assert.rejects(fetchProof(parseTarget("a/b"), async () => new Response("", { status: 503 })), /HTTP 503/)
})
