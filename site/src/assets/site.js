// keyanchor.dev: install tabs, copy buttons, step reveal, forger-fingerprint scramble, storm canvas.
// Everything here is enhancement: without scripts the page shows all commands and all steps.
(() => {
  "use strict"
  const d = document
  d.documentElement.classList.add("js")
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches
  const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v))
  const once = (el, threshold, fn) => {
    if (!el) return
    const io = new IntersectionObserver((entries) => {
      if (entries.some((e) => e.isIntersecting)) { io.disconnect(); fn() }
    }, { threshold })
    io.observe(el)
  }

  // Install tabs (WAI-ARIA tabs pattern: arrow keys move between tabs).
  const tablist = d.querySelector("[role=tablist]")
  if (tablist) {
    const tabs = [...tablist.querySelectorAll("[role=tab]")]
    const select = (tab, focus) => {
      for (const t of tabs) {
        const on = t === tab
        t.setAttribute("aria-selected", on)
        t.tabIndex = on ? 0 : -1
        d.getElementById(t.getAttribute("aria-controls")).hidden = !on
      }
      if (focus) tab.focus()
    }
    tablist.addEventListener("click", (e) => {
      const tab = e.target.closest("[role=tab]")
      if (tab) select(tab, false)
    })
    tablist.addEventListener("keydown", (e) => {
      const i = tabs.indexOf(d.activeElement)
      const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key]
      if (i < 0 || !step) return
      e.preventDefault()
      select(tabs[(i + step + tabs.length) % tabs.length], true)
    })
    const linux = /Linux/.test(navigator.platform) && !/Android/.test(navigator.userAgent)
    select(tabs[linux ? 1 : 0], false)
    tablist.hidden = false
  }

  // Copy buttons: clipboard, else select the command so ⌘C / Ctrl+C works.
  for (const btn of d.querySelectorAll(".copy")) {
    const code = btn.previousElementSibling
    const label = btn.textContent
    const show = (text, ok) => {
      btn.textContent = text
      btn.classList.toggle("done", ok)
      setTimeout(() => { btn.textContent = label; btn.classList.remove("done") }, 1600)
    }
    btn.addEventListener("click", () => {
      const fallback = () => {
        const range = d.createRange()
        range.selectNodeContents(code)
        const sel = getSelection()
        sel.removeAllRanges()
        sel.addRange(range)
        show(/Mac/.test(navigator.platform) ? "Press ⌘C" : "Press Ctrl+C", false)
      }
      if (!navigator.clipboard) return fallback()
      navigator.clipboard.writeText(code.textContent).then(() => show("Copied ✔", true), fallback)
    })
    btn.hidden = false
  }

  // Steps appear in order once the diagram is in view (CSS staggers them).
  const steps = d.querySelector(".steps")
  if (still) steps && steps.classList.add("in")
  else once(steps, 0.3, () => steps.classList.add("in"))

  // The forger's fingerprint scrambles once per view, then settles on a random fake key.
  const fp = d.querySelector("[data-scramble]")
  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  const rand = (n) => {
    const bytes = crypto.getRandomValues(new Uint8Array(n))
    return Array.from(bytes, (b) => B64[b & 63]).join("")
  }
  if (fp && !still) {
    once(fp, 0.8, () => {
      const target = "SHA256:" + rand(43)
      const t0 = performance.now()
      const tick = (t) => {
        const fixed = Math.floor(clamp((t - t0) / 1400, 0, 1) * 43)
        fp.textContent = target.slice(0, 7 + fixed) + rand(43 - fixed)
        if (fixed < 43) requestAnimationFrame(tick)
        else fp.closest(".fp").classList.add("done")
      }
      requestAnimationFrame(tick)
    })
  }

  // Storm: ~150 particles in the threat section. As the section scrolls away they calm down and settle
  // into a block, like the anchor. Runs only while visible, at most 30 fps; one still frame on reduced motion.
  const sec = d.getElementById("threat")
  const cv = sec && sec.querySelector("canvas")
  const ctx = cv && cv.getContext("2d")
  if (!ctx) return
  const N = 150, COLS = 15, GAP = 7
  let w = 0, h = 0, ps = [], visible = false, raf = 0, last = 0
  const resize = () => {
    const dpr = Math.min(devicePixelRatio || 1, 2)
    const nw = sec.clientWidth, nh = sec.clientHeight
    cv.width = nw * dpr
    cv.height = nh * dpr
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    if (!ps.length || nw !== w) {
      w = nw
      h = nh
      const left = w / 2 - (COLS * GAP) / 2
      ps = Array.from({ length: N }, (_, i) => ({
        x: Math.random() * w, y: Math.random() * h,
        vx: (Math.random() - 0.5) * 2, vy: (Math.random() - 0.5) * 2,
        tx: left + (i % COLS) * GAP, ty: h - 40 - Math.floor(i / COLS) * GAP,
      }))
    }
    h = nh
    if (still) draw(0)
  }
  // 0 = storm while the section fills the screen, 1 = settled once it has mostly scrolled past.
  const calm = () => {
    const r = sec.getBoundingClientRect()
    return clamp((innerHeight * 0.9 - r.bottom) / (innerHeight * 0.55), 0, 1)
  }
  const draw = (c) => {
    ctx.clearRect(0, 0, w, h)
    // violet storm -> cyan anchor
    const r = Math.round(192 - 158 * c), g = Math.round(132 + 79 * c), b = Math.round(252 - 14 * c)
    ctx.fillStyle = `rgba(${r},${g},${b},${0.55 + 0.35 * c})`
    for (const p of ps) ctx.fillRect(p.x, p.y, 2, 2)
  }
  const frame = (t) => {
    raf = requestAnimationFrame(frame)
    if (t - last < 33) return
    last = t
    const c = calm()
    const drag = 1 - 0.12 * c, pull = 0.03 * c, jitter = 0.35 * (1 - c)
    for (const p of ps) {
      p.vx = p.vx * drag + (Math.random() - 0.5) * jitter + (p.tx - p.x) * pull
      p.vy = p.vy * drag + (Math.random() - 0.5) * jitter + (p.ty - p.y) * pull
      p.x += p.vx
      p.y += p.vy
      if (c < 0.5) { // wrap around while stormy; once settling, the pull keeps them inside
        if (p.x < 0) p.x += w; else if (p.x > w) p.x -= w
        if (p.y < 0) p.y += h; else if (p.y > h) p.y -= h
      }
    }
    draw(c)
  }
  const run = () => {
    if (visible && !raf) raf = requestAnimationFrame(frame)
    if (!visible && raf) { cancelAnimationFrame(raf); raf = 0 }
  }
  resize()
  new ResizeObserver(resize).observe(sec)
  if (!still) {
    new IntersectionObserver((entries) => { visible = entries[0].isIntersecting; run() }).observe(sec)
  }
})()
