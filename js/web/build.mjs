// Assembles the static browser verifier into js/_site: node web/build.mjs (after npm ci).
// No bundler: the page loads ../src and the pinned @noble packages as ES modules through an import map, and a
// Content-Security-Policy that allows only this site's own scripts and styles, and network reads (no uploads: the page
// only ever GETs) for the proof, the calendars and the block explorers.
import { createHash } from "node:crypto"
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import { dirname, join, relative } from "node:path"
import { fileURLToPath } from "node:url"

const JS = dirname(dirname(fileURLToPath(import.meta.url)))
const SITE = join(JS, "_site")
const NOBLE = ["curves", "hashes", "post-quantum", "ciphers"]

function jsFiles(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return name === "src" || name === "node_modules" ? [] : jsFiles(path)
    return name.endsWith(".js") ? [path] : []
  })
}

rmSync(SITE, { recursive: true, force: true })
mkdirSync(SITE)
cpSync(join(JS, "src"), join(SITE, "src"), { recursive: true })
for (const name of ["app.js", "marks.js", "style.css"]) cpSync(join(JS, "web", name), join(SITE, name))
cpSync(join(JS, "..", "docs", "logo.svg"), join(SITE, "logo.svg"))
for (const pkg of NOBLE) {
  const from = join(JS, "node_modules", "@noble", pkg)
  for (const file of jsFiles(from)) cpSync(file, join(SITE, "vendor", pkg, relative(from, file)))
  cpSync(join(from, "LICENSE"), join(SITE, "vendor", pkg, "LICENSE"))
}

const importmap = JSON.stringify({ imports: Object.fromEntries(NOBLE.map((p) => [`@noble/${p}/`, `./vendor/${p}/`])) })
const hash = createHash("sha256").update(importmap).digest("base64")
const csp = [
  "default-src 'none'",
  `script-src 'self' 'sha256-${hash}'`,
  "style-src 'self'",
  "img-src 'self'",
  // Any https host: a proof may be linked from any server (repository hosts, calendars, the two explorers);
  // plain http only to this computer, as the command line allows.
  "connect-src https: http://127.0.0.1:* http://localhost:*",
  "base-uri 'none'",
  "form-action 'none'",
].join("; ")
writeFileSync(join(SITE, "index.html"),
  readFileSync(join(JS, "web", "index.html"), "utf8").replace("{{CSP}}", csp).replace("{{IMPORTMAP}}", importmap))

// Every import must resolve inside the site, or the page would fail only in a browser.
const missing = []
for (const file of jsFiles(SITE)) {
  const code = readFileSync(file, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "")
  for (const [, spec] of code.matchAll(/(?:^|[\s;])(?:import|export)\s[^'"]*?from\s*["']([^"']+)["']/gm)) {
    const pkg = NOBLE.find((p) => spec.startsWith(`@noble/${p}/`))
    const target = pkg ? join(SITE, "vendor", pkg, spec.slice(`@noble/${pkg}/`.length))
      : spec.startsWith(".") ? join(dirname(file), spec) : null
    if (!target || !existsSync(target)) missing.push(`${relative(SITE, file)}: ${spec}`)
  }
}
if (missing.length) throw new Error(`unresolved imports:\n${missing.join("\n")}`)
console.log(`built ${relative(process.cwd(), SITE)}`)
