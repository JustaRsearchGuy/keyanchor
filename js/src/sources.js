// Where a repository's proof lives: `.keyanchor/bundle.json` (SPEC §1), fetched as one plain file from a URL that
// browsers may read (CORS): GitHub's raw files, the GitLab and Forgejo file APIs, or any https link to a bundle.json.
// No GitHub API: raw.githubusercontent.com serves the default branch as HEAD.

const MAX_PROOF = 16 << 20 // as the bundle limit (SPEC §8)
const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]"])
const SEGMENT = /^[A-Za-z0-9_.-]+$/
const GITHUB_OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/
const HOSTS = { "github.com": "github", "www.github.com": "github", "gitlab.com": "gitlab", "codeberg.org": "codeberg" }

export class SourceError extends Error {}

const usage = "give owner/repo, a GitHub, GitLab or Codeberg repository link, or an https link to a bundle.json"

function repoPath(kind, parts) {
  // GitLab: a project may sit in groups and subgroups; everything after "/-/" names a page, not the project.
  const cut = parts.indexOf("-")
  const segments = kind === "gitlab" ? parts.slice(0, cut < 0 ? parts.length : cut) : parts.slice(0, 2)
  if (segments.length && segments[segments.length - 1].endsWith(".git")) {
    segments[segments.length - 1] = segments[segments.length - 1].slice(0, -4)
  }
  if (segments.length < 2 || !segments.every((s) => SEGMENT.test(s) && s !== "." && s !== "..")) {
    throw new SourceError(`not a repository: ${usage}`)
  }
  if (kind === "github" && !GITHUB_OWNER.test(segments[0])) throw new SourceError("not a GitHub user or organisation name")
  return segments
}

/**
 * What the user typed, as {kind: "github" | "gitlab" | "codeberg" | "url", path (owner/repo for hosts), url (the
 * bundle.json to fetch), share (the value for ?repo=), label}. Throws SourceError with a reason.
 */
export function parseTarget(text) {
  let input = String(text ?? "").trim()
  if (!input) throw new SourceError(usage)
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(input)) {
    const first = input.split("/")[0].toLowerCase()
    if (HOSTS[first] || first.includes(".") || first.includes(":")) input = `https://${input}`
    else {
      const parts = input.replace(/\/+$/, "").split("/")
      if (parts.length !== 2) throw new SourceError(`not a repository: ${usage}`)
      const [owner, repo] = repoPath("github", parts)
      return github(owner, repo)
    }
  }
  let url
  try {
    url = new URL(input)
  } catch {
    throw new SourceError(`not a link: ${usage}`)
  }
  const host = url.hostname.toLowerCase()
  const loopback = LOOPBACK.has(host)
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) {
    throw new SourceError("only https links (plain http only to this computer)")
  }
  if (url.username || url.password) throw new SourceError("links with a user name or password are not accepted")
  const parts = url.pathname.split("/").filter(Boolean).map(decodeURIComponent)
  const kind = url.port || url.protocol !== "https:" ? null : HOSTS[host]
  if (kind === "github" && parts[2] === "blob" && parts.length > 4) {
    // A GitHub file page: its raw twin is the readable file.
    url = new URL(`https://raw.githubusercontent.com/${parts.slice(0, 2).join("/")}/${parts.slice(3).join("/")}`)
  } else if (kind && !url.pathname.endsWith(".json")) {
    const segments = repoPath(kind, parts)
    if (kind === "github") return github(segments[0], segments[1])
    const path = segments.join("/")
    if (kind === "gitlab") {
      return { kind, path, share: `gitlab.com/${path}`, label: `GitLab ${path}`,
        url: `https://gitlab.com/api/v4/projects/${encodeURIComponent(path)}/repository/files/.keyanchor%2Fbundle.json/raw?ref=HEAD` }
    }
    return { kind, path, share: `codeberg.org/${path}`, label: `Codeberg ${path}`,
      url: `https://codeberg.org/api/v1/repos/${segments.map(encodeURIComponent).join("/")}/raw/.keyanchor/bundle.json` }
  }
  if (!url.pathname.endsWith(".json")) throw new SourceError(`unknown host ${host}: give a link to its bundle.json`)
  url.hash = ""
  return { kind: "url", path: null, url: url.href, share: url.href, label: url.href }
}

function github(owner, repo) {
  const path = `${owner}/${repo}`
  return { kind: "github", path, share: path, label: `GitHub ${path}`,
    url: `https://raw.githubusercontent.com/${path}/HEAD/.keyanchor/bundle.json` }
}

/** Fetch the proof: bytes, or a SourceError that says in plain words what went wrong. */
export async function fetchProof(target, fetchFn = (url, init) => fetch(url, init)) {
  const host = new URL(target.url).host
  let response
  try {
    response = await fetchFn(target.url, { credentials: "omit", referrerPolicy: "no-referrer", cache: "no-cache" })
  } catch {
    throw new SourceError(`could not reach ${host}: you may be offline, or something blocked the request`)
  }
  if (response.status === 404) {
    throw new SourceError(target.kind === "url"
      ? `nothing at ${target.url} (HTTP 404)`
      : "no .keyanchor/bundle.json in this repository: the project has not published keyanchor proofs, or uses " +
        "keyanchor older than 0.3 (or the repository does not exist or is private)")
  }
  if (!response.ok) throw new SourceError(`${host} answered HTTP ${response.status}`)
  const declared = Number(response.headers.get("content-length"))
  if (declared > MAX_PROOF) throw new SourceError("the proof file is larger than 16 MiB")
  const bytes = new Uint8Array(await response.arrayBuffer())
  if (bytes.length > MAX_PROOF) throw new SourceError("the proof file is larger than 16 MiB")
  return bytes
}
