// SPEC §2: statement bytes must equal the canonical form of their parse (restricted JCS subset).
import { equal, FormatError } from "./bytes.js"

const MAX_INT = 2 ** 53 - 1

function check(value, depth) {
  if (depth > 8) throw new FormatError("statement nested too deeply")
  if (typeof value === "number") {
    if (!Number.isInteger(value) || Math.abs(value) > MAX_INT) throw new FormatError("only integers within ±(2^53-1)")
  } else if (typeof value === "string") {
    if (!value.isWellFormed()) throw new FormatError("string is not valid Unicode")
  } else if (Array.isArray(value)) {
    for (const item of value) check(item, depth + 1)
  } else if (value !== null && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      if (!/^[\x00-\x7f]*$/.test(key)) throw new FormatError("member names must be ASCII")
      check(item, depth + 1)
    }
  } else {
    throw new FormatError(`unsupported JSON value: ${JSON.stringify(value)}`)
  }
}

function serialize(value) {
  if (Array.isArray(value)) return "[" + value.map(serialize).join(",") + "]"
  if (value !== null && typeof value === "object") {
    return "{" + Object.keys(value).sort().map((k) => JSON.stringify(k) + ":" + serialize(value[k])).join(",") + "}"
  }
  return JSON.stringify(value)
}

/** Canonical bytes of a statement object. */
export function canonical(statement) {
  if (statement === null || typeof statement !== "object" || Array.isArray(statement)) {
    throw new FormatError("statement must be a JSON object")
  }
  check(statement, 0)
  return new TextEncoder().encode(serialize(statement))
}

/** Parse statement bytes; throw unless they are byte-identical to their canonical form. */
export function parseCanonical(raw) {
  let statement
  try {
    statement = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw))
  } catch (error) {
    throw new FormatError(`not JSON: ${error.message}`)
  }
  if (!equal(canonical(statement), raw)) throw new FormatError("statement bytes are not canonical")
  return statement
}
