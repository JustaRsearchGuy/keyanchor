// Byte helpers shared by the verifier. Strict decoders: anything malformed throws, callers turn that into a verdict.

export class FormatError extends Error {}

const B64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/

/** Strict base64 (standard alphabet, correct padding, no whitespace), like Python's b64decode(validate=True). */
export function fromBase64(text) {
  if (typeof text !== "string" || !B64.test(text)) throw new FormatError("not base64")
  const bin = atob(text)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export function toBase64Url(bytes) {
  let bin = ""
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

export function hex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")
}

export function fromHex(text) {
  if (!/^(?:[0-9a-f]{2})*$/.test(text)) throw new FormatError("not lowercase hex")
  const out = new Uint8Array(text.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(2 * i, 2 * i + 2), 16)
  return out
}

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}

export function equal(a, b) {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false
  return true
}

export const ascii = (text) => new TextEncoder().encode(text)

/** SSH wire format reader (RFC 4251): uint32, string, mpint. */
export class SshReader {
  constructor(bytes) {
    this.bytes = bytes
    this.pos = 0
  }

  take(n) {
    if (this.pos + n > this.bytes.length) throw new FormatError("truncated SSH data")
    const out = this.bytes.subarray(this.pos, this.pos + n)
    this.pos += n
    return out
  }

  byte() {
    return this.take(1)[0]
  }

  uint32() {
    const b = this.take(4)
    return ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0
  }

  string() {
    return this.take(this.uint32())
  }

  text() {
    const raw = this.string()
    for (const b of raw) if (b > 0x7e || b < 0x20) throw new FormatError("SSH name is not printable ASCII")
    return new TextDecoder().decode(raw)
  }

  /** Non-negative mpint as a bigint. */
  mpint() {
    const raw = this.string()
    if (raw.length && raw[0] & 0x80) throw new FormatError("negative mpint")
    if (raw.length > 1 && raw[0] === 0 && !(raw[1] & 0x80)) throw new FormatError("mpint has a needless leading zero")
    return raw.length ? BigInt("0x" + hex(raw)) : 0n
  }

  done() {
    return this.pos === this.bytes.length
  }
}

export function sshString(bytes) {
  const n = bytes.length
  return concat(new Uint8Array([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]), bytes)
}

export function bigintBytes(value, length) {
  const text = value.toString(16).padStart(2 * length, "0")
  if (text.length > 2 * length) throw new FormatError("number too large")
  return fromHex(text)
}
