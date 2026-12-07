// OpenTimestamps detached proofs (SPEC §5): parse, replay the operations, collect attestations.
import { sha1, ripemd160 } from "@noble/hashes/legacy.js"
import { sha256 } from "@noble/hashes/sha2.js"
import { concat, equal, FormatError, fromHex, hex } from "./bytes.js"

const HEADER_MAGIC = fromHex("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294")
export const TAG_PENDING = "83dfe30d2ef90c8e"
export const TAG_BITCOIN = "0588960d73d71901"
const OP_SHA1 = 0x02, OP_RIPEMD160 = 0x03, OP_SHA256 = 0x08, OP_KECCAK256 = 0x67
const OP_APPEND = 0xf0, OP_PREPEND = 0xf1, OP_REVERSE = 0xf2, OP_HEXLIFY = 0xf3
const UNARY = new Set([OP_SHA1, OP_RIPEMD160, OP_SHA256, OP_KECCAK256, OP_REVERSE, OP_HEXLIFY])
const MAX_MSG = 4096, MAX_PAYLOAD = 8192, MAX_DEPTH = 256

class Reader {
  constructor(bytes) {
    this.bytes = bytes
    this.pos = 0
  }

  byte() {
    if (this.pos >= this.bytes.length) throw new FormatError("truncated proof")
    return this.bytes[this.pos++]
  }

  take(n) {
    if (this.pos + n > this.bytes.length) throw new FormatError("truncated proof")
    const out = this.bytes.subarray(this.pos, this.pos + n)
    this.pos += n
    return out
  }

  varuint() {
    let value = 0n
    let shift = 0n
    for (;;) {
      const b = this.byte()
      value |= BigInt(b & 0x7f) << shift
      if (!(b & 0x80)) return value
      shift += 7n
      if (shift > 63n) throw new FormatError("varuint too long")
    }
  }

  varbytes(max) {
    const n = this.varuint()
    if (n > BigInt(max)) throw new FormatError(`field longer than ${max} bytes`)
    return this.take(Number(n))
  }
}

function apply(tag, arg, msg) {
  let out
  if (tag === OP_SHA256) out = sha256(msg)
  else if (tag === OP_SHA1) out = sha1(msg)
  else if (tag === OP_RIPEMD160) out = ripemd160(msg)
  else if (tag === OP_KECCAK256) throw new FormatError("keccak256 operations are not supported")
  else if (tag === OP_APPEND) out = concat(msg, arg)
  else if (tag === OP_PREPEND) out = concat(arg, msg)
  else if (tag === OP_REVERSE) out = msg.slice().reverse()
  else if (tag === OP_HEXLIFY) out = new TextEncoder().encode(hex(msg))
  else throw new FormatError(`unknown operation 0x${tag.toString(16)}`)
  if (out.length > MAX_MSG) throw new FormatError("operation result too long")
  return out
}

/**
 * Every attestation reachable in the proof: [{msg, tag (hex), payload, trail}]. trail links the operations from the
 * leaf to the attestation ({op, input, prev}), for txidOf.
 */
function readTimestamp(reader, msg, depth, out, trail) {
  if (depth > MAX_DEPTH) throw new FormatError("proof nested too deeply")
  const item = (tag) => {
    if (tag === 0x00) {
      out.push({ msg, tag: hex(reader.take(8)), payload: reader.varbytes(MAX_PAYLOAD), trail })
      return
    }
    let arg = null
    if (tag === OP_APPEND || tag === OP_PREPEND) arg = reader.varbytes(MAX_MSG)
    else if (!UNARY.has(tag)) throw new FormatError(`unknown operation 0x${tag.toString(16)}`)
    readTimestamp(reader, apply(tag, arg, msg), depth + 1, out, { op: tag, input: msg, prev: trail })
  }
  let tag = reader.byte()
  while (tag === 0xff) {
    item(reader.byte())
    tag = reader.byte()
  }
  item(tag)
}

/** Parse a detached proof: {digest, attestations}. Throws FormatError on anything malformed. */
export function readDetached(bytes) {
  const reader = new Reader(bytes)
  if (!equal(reader.take(HEADER_MAGIC.length), HEADER_MAGIC)) throw new FormatError("not an OpenTimestamps proof")
  if (reader.varuint() !== 1n) throw new FormatError("unsupported proof version")
  if (reader.byte() !== OP_SHA256) throw new FormatError("only SHA-256 file digests are supported")
  const digest = reader.take(32)
  const attestations = []
  readTimestamp(reader, digest, 0, attestations, null)
  if (reader.pos !== bytes.length) throw new FormatError("trailing bytes after proof")
  return { digest, attestations }
}

/**
 * A calendar's answer for a pending attestation (OpenTimestamps GET /timestamp/<msg>): the timestamp that continues
 * from it. Returns its attestations, whose trails continue the pending one's. Throws FormatError when malformed.
 */
export function readAnswer(bytes, pending) {
  const reader = new Reader(bytes)
  const attestations = []
  readTimestamp(reader, pending.msg, 0, attestations, pending.trail)
  if (reader.pos !== bytes.length) throw new FormatError("trailing bytes in calendar response")
  return attestations
}

/** Calendar URL of a pending attestation's payload (a varbytes URI). */
export function calendarOf(payload) {
  const uri = new Reader(payload).varbytes(1000)
  return new TextDecoder("utf-8", { fatal: true }).decode(uri)
}

/**
 * The Bitcoin transaction that carries an attestation's path, as mempool.space and explorers show it (reversed hex
 * of its double SHA-256): walking from the leaf, the first message hashed twice with SHA-256 whose input is longer
 * than 64 bytes is the serialized transaction (shorter inputs are Merkle tree nodes). Null when there is none.
 */
export function txidOf(attestation) {
  const ops = []
  for (let node = attestation.trail; node; node = node.prev) ops.push(node)
  ops.reverse()
  for (let i = 0; i + 1 < ops.length; i++) {
    if (ops[i].op === OP_SHA256 && ops[i].input.length > 64 && ops[i + 1].op === OP_SHA256) {
      return hex(sha256(sha256(ops[i].input)).reverse())
    }
  }
  return null
}

/** Height of a Bitcoin attestation's payload. */
export function heightOf(payload) {
  const value = new Reader(payload).varuint()
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new FormatError("block height too large")
  return Number(value)
}
