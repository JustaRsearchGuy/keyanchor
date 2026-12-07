// keyanchor check: the page. All checking is done by ../src (the code the conformance vectors test); this file only
// fetches, shows each step as it completes, and lays out the result.
import { calendarFetch } from "./src/calendars.js"
import { esploraLookup, EXPLORERS } from "./src/explorers.js"
import { fetchProof, parseTarget, SourceError } from "./src/sources.js"
import { BundleError, checkContent, fileDigest, identities, verifyBundle } from "./src/verify.js"
import { MARKS } from "./marks.js"

const $ = (id) => document.getElementById(id)
const picked = { bundle: null, content: null }
const MEMPOOL = "https://mempool.space"
const EXPLORER_NAMES = EXPLORERS.map((u) => new URL(u).host).join(" and ")
const FORGES = { "gitlab.com": ["GitLab", "gitlab"], "codeberg.org": ["Codeberg", "codeberg"] }
const WORD = { verified: "Verified", pending: "Pending", unverifiable: "Unverifiable", refuted: "Refuted",
  running: "Working" }

const MEANING = {
  verified: "Every signature is valid and Bitcoin confirms when each statement existed.",
  pending: "Signed, but not everything is in Bitcoin yet.",
  unverifiable: "The check could not be finished.",
  refuted: "Something failed a check. Do not rely on this proof.",
}
const FILE_MEANING = {
  verified: "This exact file is covered by the proof.",
  pending: "Covered, but not in Bitcoin yet.",
  unverifiable: "This file cannot be tied to one signer.",
  refuted: "The proof does not cover this file. Do not trust it.",
}

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props)
  node.append(...children.filter((c) => c !== null && c !== undefined && c !== false))
  return node
}
const dot = (status) => el("span", { className: `dot ${status}` })
const status = (s) => el("span", { className: "status" }, dot(s), WORD[s])
const link = (href, ...text) => el("a", { href, rel: "noopener noreferrer", target: "_blank" }, ...text)
const utc = (seconds) => new Date(seconds * 1000).toISOString().slice(0, 16).replace("T", " ")
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`

function mark(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg")
  svg.setAttribute("viewBox", "0 0 24 24")
  svg.setAttribute("class", "mark")
  svg.setAttribute("aria-hidden", "true")
  const path = document.createElementNS("http://www.w3.org/2000/svg", "path")
  path.setAttribute("d", MARKS[name])
  svg.append(path)
  return svg
}

// --- live steps: each appears when it completes, with the time it took ---

let clock = 0
let running = null

function addStep(kind, label, detail, ms) {
  const kids = [el("td", {}, dot(kind)), el("td", { className: "label" }, label),
    el("td", { className: "detail" }, ...detail), el("td", { className: "ms", textContent: ms })]
  const row = el("tr", {}, ...kids)
  $("step-rows").append(row)
  return row
}

function startStep(label) {
  running?.remove()
  running = addStep("running", label, [], "")
}

function step(kind, label, ...detail) {
  running?.remove()
  running = null
  const now = performance.now()
  const ms = now - clock
  clock = now
  addStep(kind, label, detail.filter(Boolean), ms < 1000 ? `${Math.max(1, Math.round(ms))} ms` : `${(ms / 1000).toFixed(1)} s`)
}

// --- the check ---

async function check(target) {
  const content = picked.content
  $("step-rows").replaceChildren()
  $("steps").hidden = false
  $("result").hidden = true
  $("go").disabled = true
  clock = performance.now()
  try {
    let bytes
    if (picked.bundle) {
      bytes = picked.bundle.bytes
      step("verified", "Proof loaded", `${picked.bundle.name}, from this computer`)
    } else {
      startStep("Loading proof")
      try {
        bytes = await fetchProof(target)
      } catch (error) {
        if (!(error instanceof SourceError)) throw error
        step("refuted", "Proof not found", error.message)
        return
      }
      step("verified", "Proof loaded", link(target.url, new URL(target.url).host), ` · ${(bytes.length / 1024).toFixed(0)} KB`)
    }
    startStep("Checking signatures")
    let report
    try {
      report = await verifyBundle(bytes, { lookup: esploraLookup(), calendar: calendarFetch(), onStep })
    } catch (error) {
      if (!(error instanceof BundleError)) throw error
      step("refuted", "Not a keyanchor proof", error.message)
      return
    }
    step(report.overall, "Verdict", WORD[report.overall])
    $("step-rows").lastElementChild.classList.add("final")
    render(report, content)
  } catch (error) {
    step("refuted", "Error", error.message)
  } finally {
    $("go").disabled = false
  }
}

async function onStep(name, info) {
  const results = [...info.results?.values() ?? []]
  if (name === "signatures") {
    const bad = results.filter((r) => r.signatures !== "verified")
    const tokens = results.reduce((n, r) => n + r.tokens, 0)
    step(bad.length ? "refuted" : "verified", "Signatures",
      bad.length ? `${bad.length} of ${results.length} invalid: ${bad[0].notes[0]}` : `${plural(results.length, "statement")}, all valid`,
      tokens ? `. ${plural(tokens, "time-server token")}: check with the keyanchor command line` : "")
    startStep("Asking Bitcoin")
  } else if (name === "calendars") {
    // Calendars send no CORS header with their 404 "not finished yet", so in a browser a refused request and a
    // proof Bitcoin has not confirmed look the same: both are reported as not finished, never as an outage.
    const fetched = info.asked.filter((a) => a.status === "fetched").length
    const notYet = info.asked.length - fetched
    const parts = []
    if (fetched) parts.push(`${fetched} finished proof${fetched === 1 ? "" : "s"} fetched`)
    if (notYet) parts.push("not finished yet, usually 1 to 3 hours after signing")
    step(fetched ? "verified" : "pending", "Calendars", parts.join(" · "))
    startStep("Asking two block explorers")
  } else if (name === "blocks") {
    const anchors = results.map((r) => r.anchor)
    const blocks = new Set(anchors.filter((a) => a.status === "anchored").map((a) => a.height)).size
    const problem = anchors.find((a) => a.status === "unverifiable" || a.status === "refuted")
    const waiting = anchors.filter((a) => ["pending", "missing", "unstamped"].includes(a.status)).length
    const parts = []
    if (blocks) parts.push(`${plural(blocks, "block")} confirmed by ${EXPLORER_NAMES}`)
    if (waiting) parts.push(`${waiting} not in Bitcoin yet`)
    if (problem) parts.push(problem.detail)
    step(problem ? (problem.status === "refuted" ? "refuted" : "unverifiable") : waiting ? "pending" : "verified",
      "Bitcoin", parts.join(" · "))
    startStep("Deciding")
  }
}

// --- the result ---

function describe(item) {
  const s = item.statement
  if (item.type === "binding") return "Key binding"
  if (item.type === "rotation") return "New post-quantum key"
  if (item.type === "revocation") return "Key revoked"
  if (item.type === "countersign" && Array.isArray(s.items)) {
    return s.items.map((i) => (i.kind === "file" ? i.name ?? "file" : i.ref ?? i.kind)).join(", ")
  }
  return item.type
}

function statusOf(report, item) {
  if (item.type === "countersign") return report.countersigns[item.address]
  const r = report.results.get(item.address)
  if (r.signatures !== "verified") return "refuted"
  return { anchored: "verified", refuted: "refuted", unverifiable: "unverifiable" }[r.anchor.status] ?? "pending"
}

function anchorTable(report, items) {
  const cols = el("colgroup", {}, el("col"), el("col", { className: "c-status" }), el("col", { className: "c-block" }),
    el("col", { className: "c-time" }), el("col", { className: "c-links" }))
  const head = el("thead", {}, el("tr", {}, ...["Statement", "Status", "Block", "Time (UTC)", ""].map((t) => el("th", { textContent: t }))))
  const rows = items.map((item) => {
    const anchor = report.results.get(item.address).anchor
    const anchored = anchor.status === "anchored"
    return el("tr", {},
      el("td", { className: "what", textContent: describe(item) }),
      el("td", {}, status(statusOf(report, item))),
      el("td", { className: "num", textContent: anchored ? anchor.height.toLocaleString("en") : "not yet" }),
      el("td", { className: "when", textContent: anchored && anchor.time ? utc(anchor.time) : "" }),
      el("td", { className: "links" }, anchored ? mark("bitcoin") : null,
        anchored && anchor.txid ? link(`${MEMPOOL}/tx/${anchor.txid}`, "tx") : null,
        anchored ? link(`${MEMPOOL}/block/${anchor.height}`, "block") : null))
  })
  return el("table", { className: "anchors" }, cols, head, el("tbody", {}, ...rows))
}

function verdict(word, state, text) {
  return [el("div", { className: "verdict" }, dot(state), el("span", { className: "word", textContent: word })),
    el("p", { className: "verdict-text", textContent: text })]
}

function account(who) {
  if (who.github) return [mark("github"), who.github]
  const forge = FORGES[who.forgeHost]
  if (forge) return [mark(forge[1]), who.forgeUser]
  return who.forgeHost ? [`${who.forgeUser} on ${who.forgeHost}`] : ["none recorded"]
}

function render(report, content) {
  const people = identities(report)
  const out = []
  if (content) {
    const digest = fileDigest(content.bytes)
    let state = checkContent(report, "file", digest)
    if (state === "verified" && people.length > 1) state = "unverifiable" // SPEC §10: no signer can be named
    out.push(...verdict(`${content.name}: ${WORD[state].toLowerCase()}`, state, FILE_MEANING[state]))
  }
  out.push(...verdict(content ? `Proof: ${WORD[report.overall].toLowerCase()}` : WORD[report.overall], report.overall,
    MEANING[report.overall]))
  if (people.length > 1) out.push(el("p", { className: "note", textContent: `${people.length} identities in one proof: no single signer.` }))

  const height = (item) => report.results.get(item.address).anchor.height ?? Infinity
  const oldestFirst = (items) => items.sort((a, b) => height(a) - height(b))
  for (const who of people) {
    const facts = [["Account", account(who)], ["Classical key", [el("span", { className: "mono", textContent: who.classicalFingerprint })]]]
    if (who.pqFingerprint) facts.push(["Post-quantum key", [el("span", { className: "mono", textContent: who.pqFingerprint })]])
    out.push(el("h2", { textContent: "Identity" }),
      el("table", { className: "facts" }, el("tbody", {}, ...facts.map(([k, v]) => el("tr", {}, el("th", { textContent: k }), el("td", {}, ...v))))))
  }
  const keyEvents = oldestFirst([...report.statements.values()].filter((i) => ["binding", "rotation", "revocation"].includes(i.type)))
  const releases = oldestFirst([...report.statements.values()].filter((i) => i.type === "countersign"))
  if (keyEvents.length) out.push(el("h2", { textContent: "Keys" }), anchorTable(report, keyEvents))
  if (releases.length) out.push(el("h2", { textContent: "Countersigned, oldest first" }), anchorTable(report, releases))
  $("result").replaceChildren(...out)
  $("result").hidden = false
}

// --- input ---

function showInputError(message) {
  $("input-error").textContent = message
  $("input-error").hidden = !message
}

function submit(event) {
  event?.preventDefault()
  showInputError("")
  const text = $("repo").value
  if (picked.bundle && !text.trim()) return check(null)
  picked.bundle = null // a typed repository replaces a dropped proof
  showPicked()
  let target
  try {
    target = parseTarget(text)
  } catch (error) {
    if (!(error instanceof SourceError)) throw error
    return showInputError(error.message)
  }
  const share = target.share.replace(/[^A-Za-z0-9._~/:-]/g, encodeURIComponent)
  history.replaceState(null, "", `${location.pathname}?repo=${share}`)
  return check(target)
}

async function pick(files) {
  for (const file of files) {
    const bytes = new Uint8Array(await file.arrayBuffer())
    let proof = false
    if (bytes.length < 16 << 20) {
      try {
        proof = String(JSON.parse(new TextDecoder().decode(bytes))?.format).startsWith("keyanchor-bundle/")
      } catch {
        // not JSON: the content to check
      }
    }
    picked[proof ? "bundle" : "content"] = { name: file.name, bytes }
  }
  showPicked()
  if (picked.bundle) {
    $("repo").value = ""
    history.replaceState(null, "", location.pathname)
    return check(null)
  }
}

function showPicked() {
  const parts = [picked.content && `File: ${picked.content.name}`, picked.bundle ? `Proof: ${picked.bundle.name}`
    : picked.content && "Proof: from the repository above"]
  $("picked").textContent = parts.filter(Boolean).join(" · ")
  $("picked").hidden = !picked.bundle && !picked.content
}

$("form").addEventListener("submit", submit)
$("files").addEventListener("change", (e) => pick(e.target.files))
const drop = $("drop")
drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over") })
drop.addEventListener("dragleave", () => drop.classList.remove("over"))
drop.addEventListener("drop", (e) => {
  e.preventDefault()
  drop.classList.remove("over")
  pick(e.dataTransfer.files)
})

const shared = new URLSearchParams(location.search).get("repo")
if (shared) {
  $("repo").value = shared
  submit()
}
