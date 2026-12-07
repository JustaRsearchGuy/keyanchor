// keyanchor verification (SPEC keyanchor/v1 §2–§8): release bundle in, verdicts out.
// Independent of the Python reference; agreement is checked by the conformance vectors (SPEC §11).
import { sha256 } from "@noble/hashes/sha2.js"
import { equal, FormatError, fromBase64, fromHex, hex } from "./bytes.js"
import { parseCanonical } from "./canon.js"
import { DIFFICULTY } from "./difficulty.js"
import { checkHeader, timeOf } from "./headers.js"
import { calendarOf, heightOf, readAnswer, readDetached, TAG_BITCOIN, TAG_PENDING, txidOf } from "./ots.js"
import { CLASSICAL_KEY_TYPES, EXPERIMENTAL_PQ_KEY_TYPE, parsePublicKey, PQ_KEY_TYPES, verifySshsig } from "./sshsig.js"

export const VERIFIED = "verified", PENDING = "pending", UNVERIFIABLE = "unverifiable", REFUTED = "refuted"
const RANK = { verified: 0, pending: 1, unverifiable: 2, refuted: 3 }
export const worst = (...statuses) => statuses.reduce((a, b) => (RANK[b] > RANK[a] ? b : a), VERIFIED)
const best = (statuses) => statuses.reduce((a, b) => (RANK[b] < RANK[a] ? b : a))

const SCHEMA = "keyanchor/v1"
const ROLES = { binding: ["classical", "pq"], rotation: ["predecessor", "self"], revocation: ["authority"],
  countersign: ["signer"] }
const BUNDLE_FORMATS = ["keyanchor-bundle/v1", "keyanchor-bundle/v2", "keyanchor-bundle/v3"]
const MAX_BUNDLE = 16 << 20
const HEADER_READ_LIMIT = 1024
const BUNDLE_NAME = /^[0-9a-f]{64}\.(json|ots|(classical|pq|predecessor|self|authority|signer)\.sig)$/
const HEADER_NAME = /^(0|[1-9][0-9]{0,7})\.hdr$/
const TOKEN_NAME = /^[0-9a-f]{64}\.[0-9a-f]{16}\.tsr$/ // as the reference's tsa.TOKEN_NAME
const ADDRESS = /^[0-9a-f]{64}$/

export class BundleError extends Error {}

/**
 * SPEC §8: {files: Map name -> bytes, headers: Map height -> bytes, tokens: Map name -> bytes}. Throws BundleError
 * for a bad bundle. Time-stamp tokens (v3, SPEC §5.2) are kept but never checked here: this verifier trusts no time
 * server, so they change no verdict.
 */
export function unpackBundle(bytes) {
  if (bytes.length > MAX_BUNDLE) throw new BundleError("bundle larger than 16 MiB")
  let doc
  try {
    doc = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes))
  } catch (error) {
    throw new BundleError(`not a keyanchor bundle: ${error.message}`)
  }
  const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v)
  if (!isObject(doc) || !BUNDLE_FORMATS.includes(doc.format) || !isObject(doc.files)) {
    throw new BundleError("not a keyanchor bundle")
  }
  const level = BUNDLE_FORMATS.indexOf(doc.format)
  const files = new Map()
  const headers = new Map()
  const tokens = new Map()
  for (const [name, encoded] of Object.entries(doc.files)) {
    const isHeader = level >= 1 && HEADER_NAME.test(name)
    const isToken = level >= 2 && TOKEN_NAME.test(name)
    if (!(isHeader || isToken || BUNDLE_NAME.test(name)) || typeof encoded !== "string") {
      throw new BundleError(`unexpected bundle entry ${JSON.stringify(name.slice(0, 80))}`)
    }
    let content
    try {
      content = fromBase64(encoded)
    } catch {
      throw new BundleError(`bundle entry ${name} is not base64`)
    }
    if (isHeader) headers.set(Number(name.slice(0, -4)), content.subarray(0, HEADER_READ_LIMIT))
    else if (isToken) tokens.set(name, content)
    else files.set(name, content)
  }
  return { files, headers, tokens }
}

// --- statements (SPEC §2, §3) ---

const isStr = (v) => typeof v === "string"
const isInt = (v) => Number.isInteger(v)
const isAddress = (v) => isStr(v) && ADDRESS.test(v)
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v)

function isKey(value) {
  if (!isStr(value)) return false
  try {
    return parsePublicKey(value) === value
  } catch {
    return false
  }
}

const FIELDS = {
  binding: { created_at: isInt, classical_key: isKey, pq_key: isKey },
  rotation: { created_at: isInt, predecessor: isAddress, pq_key: isKey },
  revocation: { created_at: isInt, revokes: isAddress, reason: isStr },
  countersign: { created_at: isInt, signer: isAddress, items: (v) => Array.isArray(v) && v.length > 0 && v.every(isObj) },
}
const KEY_LIST = (v) => Array.isArray(v) && v.every(isKey)
const IDENTITY_FIELDS = {
  github: { user: isStr, source: isStr, url: isStr, fetched_at: isInt, keys: KEY_LIST },
  forge: { host: isStr, user: isStr, url: isStr, fetched_at: isInt, keys: KEY_LIST },
}

function fieldProblems(statement) {
  const problems = []
  const check = (where, obj, fields) => {
    for (const [name, ok] of Object.entries(fields)) {
      if (!(name in obj)) problems.push(`missing field ${where}${name}`)
      else if (!ok(obj[name])) problems.push(`malformed field ${where}${name}`)
    }
  }
  check("", statement, FIELDS[statement.type])
  if (statement.type === "binding") {
    const identity = "identity" in statement ? statement.identity : {}
    if (!isObj(identity)) problems.push("malformed field identity")
    else {
      for (const [name, fields] of Object.entries(IDENTITY_FIELDS)) {
        if (!(name in identity)) continue
        if (isObj(identity[name])) check(`identity.${name}.`, identity[name], fields)
        else problems.push(`malformed field identity.${name}`)
      }
    }
    const claims = "claims" in statement ? statement.claims : {}
    if (!isObj(claims) || !Object.values(claims).every(isStr)) problems.push("malformed field claims")
  }
  return problems
}

function loadStatements(files) {
  const statements = new Map()
  const addresses = [...files.keys()].filter((n) => n.endsWith(".json")).map((n) => n.slice(0, -5)).sort()
  for (const address of addresses) {
    const raw = files.get(address + ".json")
    const item = { address, raw, statement: {}, signatures: {}, ots: null, problems: [] }
    statements.set(address, item)
    if (hex(sha256(raw)) !== address) item.problems.push("file name does not match SHA-256 of its bytes")
    try {
      item.statement = parseCanonical(raw)
    } catch (error) {
      item.problems.push(error.message)
      item.type = "?"
      continue
    }
    item.type = "type" in item.statement ? String(item.statement.type) : "?"
    if (item.statement.schema !== SCHEMA) item.problems.push("unknown schema")
    if (!Object.hasOwn(ROLES, item.type) || typeof item.statement.type !== "string") {
      item.problems.push(`unknown statement type ${item.type}`)
      continue
    }
    item.problems.push(...fieldProblems(item.statement))
    for (const role of ROLES[item.type]) {
      const sig = files.get(`${address}.${role}.sig`)
      if (sig) item.signatures[role] = sig
      else item.problems.push(`missing ${role} signature`)
    }
    item.ots = files.get(address + ".ots") ?? null
  }
  return statements
}

// --- signatures (SPEC §4) ---

const pqKeyOf = (item) => (!item || item.problems.length || !["binding", "rotation"].includes(item.type)
  ? null : item.statement.pq_key ?? null)

async function checkSignatures(item, statements, result) {
  const s = item.statement
  const ns = `keyanchor-v1-${item.type}`
  const check = async (role, publicKey, allowed) => {
    if (!publicKey) return result.refute(`${role}: no key to verify against`)
    try {
      publicKey = parsePublicKey(publicKey)
    } catch (error) {
      return result.refute(`${role}: ${error.message}`)
    }
    const type = publicKey.split(" ")[0]
    if (type === EXPERIMENTAL_PQ_KEY_TYPE) return result.refute(`${role}: experimental pre-10.6 post-quantum key`)
    if (!allowed.has(type)) return result.refute(`${role}: key type ${type} not allowed here`)
    if (!(await verifySshsig(publicKey, ns, item.raw, item.signatures[role] ?? new Uint8Array()))) {
      result.refute(`${role}: signature does not verify`)
    }
  }
  if (item.type === "binding") {
    await check("classical", s.classical_key, CLASSICAL_KEY_TYPES)
    await check("pq", s.pq_key, PQ_KEY_TYPES)
    for (const name of ["github", "forge"]) {
      const entry = isObj(s.identity) ? s.identity[name] : undefined
      if (entry && !(entry.keys ?? []).includes(s.classical_key)) {
        result.refute(`identity: classical key is not in the embedded ${name} key snapshot`)
      }
    }
    return
  }
  const [field, role] = { rotation: ["predecessor", "predecessor"], revocation: ["revokes", "authority"],
    countersign: ["signer", "signer"] }[item.type]
  const target = statements.get(String(s[field]))
  if (pqKeyOf(target) === null) return result.refute(`${field} statement missing or holds no PQ key`)
  await check(role, pqKeyOf(target), PQ_KEY_TYPES)
  if (item.type === "rotation") await check("self", s.pq_key, PQ_KEY_TYPES)
}

// --- anchors (SPEC §5) ---

/** The proof's Bitcoin and pending attestations, or a final anchor verdict when there is nothing to look up. */
function readAnchor(item) {
  if (!item.ots) return { anchor: { status: "unstamped" } }
  try {
    const proof = readDetached(item.ots)
    if (hex(proof.digest) !== item.address) return { anchor: { status: "refuted", detail: "proof covers a different digest" } }
    return { bitcoin: proof.attestations.filter((a) => a.tag === TAG_BITCOIN),
      pending: proof.attestations.filter((a) => a.tag === TAG_PENDING) }
  } catch (error) {
    if (!(error instanceof FormatError)) throw error
    return { anchor: { status: "refuted", detail: `proof unreadable: ${error.message}` } }
  }
}

/**
 * Ask the calendars of a proof without a Bitcoin attestation for the finished one (as `keyanchor upgrade`, in memory).
 * calendar(uri, msg): bytes of the answer, null while still pending; throws when it cannot be asked. Returns
 * [{uri, status: "fetched" | "pending" | "error", detail}].
 */
async function upgradeAnchor(parsed, calendar) {
  const asked = []
  for (const pending of parsed.pending) {
    let uri = "?"
    try {
      uri = calendarOf(pending.payload)
      const answer = await calendar(uri, pending.msg)
      if (!answer) { asked.push({ uri, status: "pending" }); continue }
      const found = readAnswer(answer, pending).filter((a) => a.tag === TAG_BITCOIN)
      if (!found.length) { asked.push({ uri, status: "pending" }); continue }
      parsed.bitcoin.push(...found)
      asked.push({ uri, status: "fetched" })
    } catch (error) {
      asked.push({ uri, status: "error", detail: error.message })
    }
  }
  return asked
}

async function checkAnchor(parsed, lookup, headers, difficulty) {
  if (parsed.anchor) return parsed.anchor
  let bitcoin
  try {
    bitcoin = parsed.bitcoin.map((a) => ({ msg: a.msg, height: heightOf(a.payload), txid: txidOf(a) }))
  } catch (error) {
    if (!(error instanceof FormatError)) throw error
    return { status: "refuted", detail: `proof unreadable: ${error.message}` }
  }
  if (!bitcoin.length) return { status: parsed.pending.length ? "pending" : "missing" }
  if (bitcoin.some((b) => b.msg.length !== 32)) return { status: "refuted", detail: "attested message is not 32 bytes" }
  const blocks = []
  if (!lookup) {
    for (const { msg, height, txid } of bitcoin) {
      const header = headers.get(height)
      if (!header || !checkHeader(header, height, msg, difficulty)) {
        return { status: "unverifiable", detail: `offline; Bitcoin block ${height} not checked` }
      }
      blocks.push({ height, time: timeOf(header), txid })
    }
  } else {
    for (const { msg, height, txid } of bitcoin) {
      let answer
      try {
        answer = await lookup(height)
      } catch (error) {
        return { status: "unverifiable", detail: `block ${height}: ${error.message}` }
      }
      const root = answer instanceof Uint8Array ? answer : answer.root
      if (!equal(root, msg)) return { status: "refuted", detail: `block ${height}: merkle root mismatch` }
      blocks.push({ height, time: answer.time ?? 0, txid })
    }
  }
  const first = blocks.reduce((a, b) => (b.height < a.height ? b : a))
  return { status: "anchored", height: first.height, time: first.time, txid: first.txid, offline: !lookup }
}

const anchorStatus = (anchor) => ({ anchored: VERIFIED, pending: PENDING, missing: PENDING, unstamped: PENDING,
  refuted: REFUTED })[anchor.status] ?? UNVERIFIABLE

// --- chains (SPEC §6) ---

function resolveChains(statements, results) {
  const usable = (a) => results.get(a).signatures === VERIFIED && results.get(a).anchor.status === "anchored"
  const unresolved = (a) => results.get(a).signatures === VERIFIED && results.get(a).anchor.status !== "anchored" &&
    anchorStatus(results.get(a).anchor) !== REFUTED
  const height = (item) => results.get(item.address).anchor.height
  const ofType = (type) => [...statements.values()].filter((i) => i.type === type)
  const member = (item) => ({ address: item.address, pqKey: item.statement.pq_key, height: height(item),
    revoked: null })

  const byKey = new Map()
  for (const item of ofType("binding")) {
    if (results.get(item.address).signatures !== VERIFIED) continue
    const key = item.statement.classical_key
    byKey.set(key, [...(byKey.get(key) ?? []), item])
  }
  const chains = []
  for (const [classicalKey, bindings] of [...byKey].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const chain = { classicalKey, members: [], status: VERIFIED, orderOffline: false }
    chains.push(chain)
    const anchored = bindings.filter((b) => usable(b.address)).sort((a, b) => height(a) - height(b))
    if (!anchored.length) {
      chain.status = bindings.some((b) => unresolved(b.address) && anchorStatus(results.get(b.address).anchor) === PENDING)
        ? PENDING : UNVERIFIABLE
      continue
    }
    const first = anchored[0]
    if (anchored.length > 1 && height(anchored[1]) === height(first)) {
      chain.status = UNVERIFIABLE
      continue
    }
    chain.members.push(member(first))
    const revocations = ofType("revocation").filter((r) => usable(r.address))
    const revokedAt = (address) => {
      const hs = revocations.filter((r) => r.statement.revokes === address).map(height)
      return hs.length ? Math.min(...hs) : null
    }
    chain.members[0].revoked = revokedAt(first.address)
    for (;;) {
      const tip = chain.members[chain.members.length - 1]
      const admissible = []
      for (const rotation of ofType("rotation").filter((r) => r.statement.predecessor === tip.address)) {
        const result = results.get(rotation.address)
        if (!usable(rotation.address)) {
          if (unresolved(rotation.address)) chain.status = worst(chain.status, anchorStatus(result.anchor))
          continue
        }
        const h = height(rotation)
        if (h <= tip.height) result.refute("rotation anchored before or with its predecessor")
        else if (tip.revoked !== null && h >= tip.revoked) result.refute("rotation anchored after its predecessor was revoked")
        else admissible.push(rotation)
      }
      if (!admissible.length) break
      admissible.sort((a, b) => height(a) - height(b))
      if (admissible.length > 1 && height(admissible[1]) === height(admissible[0])) {
        chain.status = worst(chain.status, UNVERIFIABLE)
        break
      }
      const next = member(admissible[0])
      next.revoked = revokedAt(next.address)
      chain.members.push(next)
    }
  }
  return chains
}

function inForce(chain, h) {
  let governing = null
  for (const m of chain.members) if (m.height <= h) governing = m
  return governing && (governing.revoked === null || governing.revoked > h) ? governing : null
}

/** SPEC §5.1: offline, the order of several key events of a chain is left to an online check. */
function undecidedOffline(statements, results, chains) {
  const counts = (a) => results.get(a).signatures === VERIFIED &&
    ["anchored", "unverifiable"].includes(results.get(a).anchor.status)
  const events = [...statements.values()].filter((i) => ["rotation", "revocation"].includes(i.type) && counts(i.address))
  for (const chain of chains) {
    const bindings = [...statements.values()].filter((i) => i.type === "binding" && !i.problems.length &&
      i.statement.classical_key === chain.classicalKey && counts(i.address))
    if (bindings.length + events.length > 1) {
      chain.orderOffline = true
      chain.status = worst(chain.status, UNVERIFIABLE)
    }
  }
}

/**
 * Verify a release bundle. options.lookup: async height -> 32-byte Merkle root (internal byte order) or
 * {root, time}, throwing when the block cannot be read; omit it to verify offline from the bundle's headers with
 * options.difficulty (Map period -> nBits, default: the built-in table). options.calendar: async (uri, msg) ->
 * answer bytes or null, to fetch finished proofs for statements without a Bitcoin attestation (SPEC §5).
 * options.onStep(name, info), awaited after each phase: "signatures" {results}, "calendars" {asked} (only when a
 * calendar was asked), "blocks" {results}. Returns {overall, countersigns, statements, results, chains, tokens}.
 * Throws BundleError when SPEC §8 requires rejecting the bundle.
 */
export async function verifyBundle(bundleBytes, options = {}) {
  const { files, headers, tokens } = unpackBundle(bundleBytes)
  const lookup = options.lookup ?? null
  const difficulty = options.difficulty ?? DIFFICULTY
  const onStep = options.onStep ?? (async () => {})
  const statements = loadStatements(files)
  const results = new Map()
  for (const [address, item] of statements) {
    const result = { address, type: item.type, signatures: VERIFIED, anchor: null, notes: [], calendars: [],
      tokens: [...tokens.keys()].filter((name) => name.startsWith(address)).length }
    result.refute = (note) => {
      result.signatures = REFUTED
      result.notes.push(note)
    }
    results.set(address, result)
    for (const problem of item.problems) result.refute(problem)
    if (result.signatures === VERIFIED) await checkSignatures(item, statements, result)
  }
  await onStep("signatures", { results })

  const parsed = new Map([...statements].map(([address, item]) => [address, readAnchor(item)]))
  if (options.calendar) {
    const asked = []
    for (const [address, anchor] of parsed) {
      if (anchor.anchor || anchor.bitcoin.length || !anchor.pending.length) continue
      results.get(address).calendars = await upgradeAnchor(anchor, options.calendar)
      asked.push(...results.get(address).calendars.map((c) => ({ address, ...c })))
    }
    if (asked.length) await onStep("calendars", { asked })
  }
  for (const [address, anchor] of parsed) {
    results.get(address).anchor = await checkAnchor(anchor, lookup, headers, difficulty)
  }
  await onStep("blocks", { results })

  const chains = resolveChains(statements, results)
  if ([...results.values()].some((r) => r.anchor.offline)) undecidedOffline(statements, results, chains)
  const memberOf = new Map(chains.flatMap((c) => c.members.map((m) => [m.address, c])))
  const chainOfKey = new Map(chains.map((c) => [c.classicalKey, c]))
  const rootBinding = (address) => {
    let item = statements.get(address)
    for (let i = 0; i < statements.size; i++) {
      if (!item || item.problems.length) return null
      if (item.type === "binding") return item
      if (item.type !== "rotation") return null
      item = statements.get(item.statement.predecessor)
    }
    return null
  }

  const countersigns = {}
  for (const item of statements.values()) {
    if (item.type !== "countersign") continue
    const result = results.get(item.address)
    const set = (status) => { countersigns[item.address] = status }
    if (result.signatures !== VERIFIED) { set(REFUTED); continue }
    const signer = String(item.statement.signer)
    if (result.anchor.status !== "anchored") { set(worst(PENDING, anchorStatus(result.anchor))); continue }
    const chain = memberOf.get(signer)
    if (!chain) {
      const root = rootBinding(signer)
      const undecided = root ? chainOfKey.get(root.statement.classical_key) : undefined
      const signerResult = results.get(signer)
      if (signerResult && signerResult.signatures === VERIFIED && signerResult.anchor.status !== "anchored") {
        set(worst(PENDING, anchorStatus(signerResult.anchor)))
      } else if (undecided && undecided.status !== VERIFIED) {
        set(undecided.status)
      } else {
        set(REFUTED)
      }
      continue
    }
    if (chain.orderOffline) { set(UNVERIFIABLE); continue }
    const governing = inForce(chain, result.anchor.height)
    set(governing && governing.address === signer ? VERIFIED : REFUTED)
  }

  const statuses = [VERIFIED]
  for (const r of results.values()) statuses.push(r.signatures, anchorStatus(r.anchor))
  statuses.push(...chains.map((c) => c.status), ...Object.values(countersigns))
  if (!statements.size) statuses.push(UNVERIFIABLE)
  return { overall: worst(...statuses), countersigns, statements, results, chains, tokens: tokens.size }
}

const DIGEST_FIELD = { file: "sha256", "git-tree": "tree_sha256", "git-history": "history_sha256" }

/** SPEC §7: best status among countersignatures carrying an item of `kind` with this digest; refuted if none. */
export function checkContent(report, kind, digest) {
  const field = DIGEST_FIELD[kind]
  const covering = []
  for (const [address, status] of Object.entries(report.countersigns)) {
    const item = report.statements.get(address)
    const entries = item.problems.length ? [] : item.statement.items
    if (entries.some((e) => e.kind === kind && e[field] === digest)) covering.push(status)
  }
  return covering.length ? best(covering) : REFUTED
}

/** SHA-256 of a file's bytes, for checkContent(report, "file", …). */
export const fileDigest = (bytes) => hex(sha256(bytes))
export { fromHex }

/** OpenSSH fingerprint ("SHA256:…") of a "type base64" public key. */
export function fingerprint(publicKey) {
  const digest = sha256(fromBase64(publicKey.split(" ")[1]))
  return "SHA256:" + btoa(String.fromCharCode(...digest)).replace(/=+$/, "")
}

/**
 * Who the proofs speak for, one entry per key chain: the classical key, the identity its binding recorded
 * (GitHub or another forge), the chain's status and the post-quantum key in force at its newest event.
 */
export function identities(report) {
  return report.chains.map((chain) => {
    const root = chain.members[0] && report.statements.get(chain.members[0].address)
    const identity = root?.statement.identity ?? {}
    const tip = chain.members[chain.members.length - 1]
    return {
      status: chain.status,
      classicalKey: chain.classicalKey,
      classicalFingerprint: fingerprint(chain.classicalKey),
      github: identity.github?.user ?? null,
      forge: identity.forge ? `${identity.forge.user}@${identity.forge.host}` : null,
      forgeHost: identity.forge?.host ?? null,
      forgeUser: identity.forge?.user ?? null,
      pqFingerprint: tip && tip.revoked === null ? fingerprint(tip.pqKey) : null,
      anchoredAt: chain.members[0]?.height ?? null,
    }
  })
}
