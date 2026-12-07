// Online block lookup for verifyBundle (SPEC §5): two independent Esplora explorers must both answer, and alike.
import { fromHex } from "./bytes.js"

export const EXPLORERS = ["https://blockstream.info/api", "https://mempool.space/api"]

async function rootAt(base, height, fetchFn) {
  const host = new URL(base).host
  let hash, block
  try {
    const hashResponse = await fetchFn(`${base}/block-height/${height}`)
    hash = hashResponse.ok ? (await hashResponse.text()).trim() : ""
    const blockResponse = /^[0-9a-f]{64}$/.test(hash) ? await fetchFn(`${base}/block/${hash}`) : null
    block = blockResponse?.ok ? await blockResponse.json() : null
  } catch {
    throw new Error(`${host} could not be reached`)
  }
  if (!/^[0-9a-f]{64}$/.test(hash)) throw new Error(`${host} knows no block ${height}`)
  if (typeof block?.merkle_root !== "string" || !/^[0-9a-f]{64}$/.test(block.merkle_root) ||
      !Number.isSafeInteger(block.timestamp)) {
    throw new Error(`${host} gave an unusable answer for block ${height}`)
  }
  return { root: block.merkle_root, time: block.timestamp }
}

/**
 * lookup(height) -> {root: Merkle root bytes in internal order, time}; throws when an explorer fails or they
 * disagree.
 */
export function esploraLookup(bases = EXPLORERS, fetchFn = (url) => fetch(url)) {
  const seen = new Map()
  return (height) => {
    if (!seen.has(height)) {
      seen.set(height, Promise.all(bases.map((base) => rootAt(base, height, fetchFn))).then((answers) => {
        if (answers.some((a) => a.root !== answers[0].root)) {
          throw new Error(`block explorers disagree about block ${height}`)
        }
        return { root: fromHex(answers[0].root).reverse(), time: answers[0].time }
      }))
    }
    return seen.get(height)
  }
}
