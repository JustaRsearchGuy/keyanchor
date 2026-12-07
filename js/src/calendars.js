// Finished OpenTimestamps proofs for verifyBundle's options.calendar (SPEC §5): only the public calendars the
// reference implementation asks (ots.CALENDAR_HOST_PATTERNS), only over HTTPS; a proof cannot send a browser elsewhere.
const HOSTS = [/^[a-z0-9.-]+\.calendar\.opentimestamps\.org$/, /^[a-z0-9.-]+\.calendar\.eternitywall\.com$/,
  /^[a-z0-9.-]+\.calendar\.catallaxy\.com$/]
const MAX_ANSWER = 64 << 10

export const calendarAllowed = (uri) => {
  try {
    const url = new URL(uri)
    return url.protocol === "https:" && !url.port && HOSTS.some((h) => h.test(url.hostname))
  } catch {
    return false
  }
}

/** calendar(uri, msg) -> answer bytes, or null while Bitcoin has not confirmed it yet (404). */
export function calendarFetch(fetchFn = (url, init) => fetch(url, init)) {
  return async (uri, msg) => {
    if (!calendarAllowed(uri)) throw new Error(`calendar not allowed: ${uri.slice(0, 80)}`)
    const host = new URL(uri).host
    const hexMsg = Array.from(msg, (b) => b.toString(16).padStart(2, "0")).join("")
    let response
    try {
      response = await fetchFn(`${uri.replace(/\/+$/, "")}/timestamp/${hexMsg}`,
        { headers: { Accept: "application/vnd.opentimestamps.v1" }, credentials: "omit", referrerPolicy: "no-referrer" })
    } catch {
      throw new Error(`${host} could not be reached (offline, or it does not allow browser requests)`)
    }
    if (response.status === 404) return null
    if (!response.ok) throw new Error(`${host} answered HTTP ${response.status}`)
    const bytes = new Uint8Array(await response.arrayBuffer())
    if (bytes.length > MAX_ANSWER) throw new Error(`${host} sent an answer that is too long`)
    return bytes
  }
}
