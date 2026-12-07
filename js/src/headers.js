// SPEC §5.1: a stored 80-byte Bitcoin header proves a Merkle root offline by proof-of-work.
import { sha256 } from "@noble/hashes/sha2.js"
import { equal, hex } from "./bytes.js"

export const PERIOD = 2016
export const EARLIEST = 975744 // 2016 × 484: keyanchor did not exist earlier

function target(bits) {
  const exponent = bits >>> 24
  const mantissa = BigInt(bits & 0x007fffff)
  if (bits & 0x00800000 || mantissa === 0n || exponent > 32) return null
  return exponent >= 3 ? mantissa << BigInt(8 * (exponent - 3)) : mantissa >> BigInt(8 * (3 - exponent))
}

const littleEndian = (bytes) => BigInt("0x" + hex(bytes.slice().reverse()))

/** Block header time (display only). */
export const timeOf = (header) => header[68] | (header[69] << 8) | (header[70] << 16) | (header[71] * 2 ** 24)

/**
 * True iff `header` proves `root` at `height` offline. `difficulty`: Map period -> nBits the verifier knows.
 */
export function checkHeader(header, height, root, difficulty) {
  if (header.length !== 80 || !equal(header.subarray(36, 68), root) || height < EARLIEST) return false
  const bits = (header[72] | (header[73] << 8) | (header[74] << 16) | (header[75] << 24)) >>> 0
  const declared = target(bits)
  if (declared === null) return false
  const period = Math.floor(height / PERIOD)
  const newest = Math.max(...difficulty.keys())
  if (difficulty.has(period)) {
    if (difficulty.get(period) !== bits) return false
  } else if (period < newest || declared > 4n * target(difficulty.get(newest))) {
    return false // a gap in the table, or difficulty far below Bitcoin's: only an online check can tell
  }
  return littleEndian(sha256(sha256(header))) <= declared
}
