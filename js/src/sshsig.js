// OpenSSH SSHSIG verification (PROTOCOL.sshsig) for the key types keyanchor accepts (SPEC §3, §4).
// Every primitive comes from audited libraries (noble, WebCrypto); this file only parses and composes.
import { ed25519 } from "@noble/curves/ed25519.js"
import { p256, p384, p521 } from "@noble/curves/nist.js"
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js"
import { sha256, sha512 } from "@noble/hashes/sha2.js"
import { ascii, bigintBytes, concat, equal, FormatError, fromBase64, SshReader, sshString, toBase64Url } from "./bytes.js"

export const PQ_KEY_TYPES = new Set(["ssh-mldsa44-ed25519"])
export const EXPERIMENTAL_PQ_KEY_TYPE = "ssh-mldsa44-ed25519@openssh.com"
export const CLASSICAL_KEY_TYPES = new Set([
  "ssh-ed25519",
  "sk-ssh-ed25519@openssh.com",
  "ecdsa-sha2-nistp256",
  "ecdsa-sha2-nistp384",
  "ecdsa-sha2-nistp521",
  "sk-ecdsa-sha2-nistp256@openssh.com",
  "ssh-rsa",
])

const MAGIC = ascii("SSHSIG")
const CURVES = {
  "ecdsa-sha2-nistp256": { name: "nistp256", curve: p256, size: 32 },
  "ecdsa-sha2-nistp384": { name: "nistp384", curve: p384, size: 48 },
  "ecdsa-sha2-nistp521": { name: "nistp521", curve: p521, size: 66 },
}
const COMPOSITE_PREFIX = ascii("CompositeAlgorithmSignatures2025")
const COMPOSITE_LABEL = ascii("COMPSIG-MLDSA44-Ed25519-SHA512")
const UP_FLAG = 0x01 // FIDO user presence: required, as by `ssh-keygen -Y verify` without no-touch-required

/** Normalize "type base64 [comment]" to "type base64"; the blob must name the same type (SPEC §2). */
export function parsePublicKey(text) {
  const parts = String(text).trim().split(/\s+/)
  if (parts.length < 2) throw new FormatError("not an SSH public key")
  const [type, b64] = parts
  const blob = fromBase64(b64)
  if (blob.length < 4) throw new FormatError("malformed SSH public key blob")
  const n = ((blob[0] << 24) | (blob[1] << 16) | (blob[2] << 8) | blob[3]) >>> 0
  const inner = blob.subarray(4, 4 + n)
  for (const b of inner) if (b > 0x7f) throw new FormatError("malformed SSH public key blob")
  if (new TextDecoder().decode(inner) !== type) throw new FormatError("key type does not match blob type")
  return `${type} ${b64}`
}

function unarmor(signature) {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(signature).trim()
  const lines = text.split(/\r?\n/)
  if (lines[0] !== "-----BEGIN SSH SIGNATURE-----" || lines[lines.length - 1] !== "-----END SSH SIGNATURE-----") {
    throw new FormatError("not an armored SSH signature")
  }
  return fromBase64(lines.slice(1, -1).join(""))
}

async function verifyRaw(keyBlob, sigType, sigBlob, extra, data) {
  const key = new SshReader(keyBlob)
  const keyType = key.text()
  if (keyType === "ssh-ed25519") {
    const pk = key.string()
    if (!key.done() || sigType !== keyType || extra.length) return false
    return ed25519.verify(sigBlob, data, pk, { zip215: false })
  }
  if (keyType === "ssh-mldsa44-ed25519") {
    const pk = key.string()
    if (!key.done() || sigType !== keyType || extra.length || pk.length !== 1344 || sigBlob.length !== 2484) return false
    const message = concat(COMPOSITE_PREFIX, COMPOSITE_LABEL, new Uint8Array([0]), sha512(data))
    return ml_dsa44.verify(sigBlob.subarray(0, 2420), message, pk.subarray(0, 1312), { context: COMPOSITE_LABEL }) &&
      ed25519.verify(sigBlob.subarray(2420), message, pk.subarray(1312), { zip215: false })
  }
  if (keyType in CURVES) {
    const { name, curve, size } = CURVES[keyType]
    if (key.text() !== name) return false
    const point = key.string()
    if (!key.done() || sigType !== keyType || extra.length) return false
    return ecdsa(curve, size, point, sigBlob, data)
  }
  if (keyType === "sk-ssh-ed25519@openssh.com" || keyType === "sk-ecdsa-sha2-nistp256@openssh.com") {
    const ec = keyType.startsWith("sk-ecdsa")
    if (ec && key.text() !== "nistp256") return false
    const pk = key.string()
    const application = key.string()
    if (!key.done() || sigType !== keyType || extra.length !== 5) return false
    const flags = extra[0]
    if (!(flags & UP_FLAG)) return false
    const message = concat(sha256(application), extra, sha256(data))
    return ec ? ecdsa(p256, 32, pk, sigBlob, message) : ed25519.verify(sigBlob, message, pk, { zip215: false })
  }
  if (keyType === "ssh-rsa") {
    const e = key.mpint()
    const n = key.mpint()
    const hash = { "rsa-sha2-256": "SHA-256", "rsa-sha2-512": "SHA-512" }[sigType]
    if (!key.done() || !hash || extra.length || n.toString(2).length < 1024) return false
    const bytes = (v) => bigintBytes(v, Math.ceil(v.toString(16).length / 2))
    const pub = await crypto.subtle.importKey("jwk", { kty: "RSA", n: toBase64Url(bytes(n)), e: toBase64Url(bytes(e)) },
      { name: "RSASSA-PKCS1-v1_5", hash }, false, ["verify"])
    return crypto.subtle.verify("RSASSA-PKCS1-v1_5", pub, sigBlob, data)
  }
  return false
}

function ecdsa(curve, size, point, sigBlob, message) {
  const sig = new SshReader(sigBlob)
  const r = sig.mpint()
  const s = sig.mpint()
  if (!sig.done()) return false
  const compact = concat(bigintBytes(r, size), bigintBytes(s, size))
  return curve.verify(compact, message, point, { lowS: false })
}

/**
 * True iff `signature` (armored SSHSIG bytes) is a valid signature by `publicKey` ("type base64") over `data`
 * in `namespace`. Never throws on malformed input.
 */
export async function verifySshsig(publicKey, namespace, data, signature) {
  try {
    const expected = fromBase64(publicKey.split(" ")[1])
    const blob = new SshReader(unarmor(signature))
    if (!equal(blob.take(6), MAGIC) || blob.uint32() !== 1) return false
    const keyBlob = blob.string()
    const ns = blob.text()
    blob.string() // reserved
    const hashAlg = blob.text()
    const sigField = blob.string()
    if (!blob.done() || !equal(keyBlob, expected) || ns !== namespace) return false
    const hash = { sha256, sha512 }[hashAlg]
    if (!hash) return false
    const signed = concat(MAGIC, sshString(ascii(namespace)), sshString(new Uint8Array()), sshString(ascii(hashAlg)),
      sshString(hash(data)))
    const sig = new SshReader(sigField)
    const sigType = sig.text()
    const sigBlob = sig.string()
    const extra = sig.take(sigField.length - sig.pos)
    return await verifyRaw(keyBlob, sigType, sigBlob, extra, signed)
  } catch {
    return false // hostile or malformed input is a failed signature, never a crash
  }
}
