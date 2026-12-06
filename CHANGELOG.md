# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org). Before 1.0, minor versions may change the format (with a new
`schema`).

## Unreleased

## 0.1.1

Fixes from the first day in public, a clearer README, and a GitHub Action that can be listed in the
Marketplace.

- Docs: the README leads with setup and a new *Verify a download* section with a table of what each
  result means; details moved to a new user guide (`docs/GUIDE.md`).
- Docs: a verifier only sees the proofs it is given; a bundle can leave out an earlier binding or
  revocation, so compare the publisher's fingerprint with one you already trust (README, SPEC, SECURITY).
- README opens in plain English (now, the problem, the solution), with a new three-step diagram: today you
  sign the hand-over, later a forger breaks the old key, anyone verifying trusts the earliest Bitcoin block.
- Clearer first-run text in the guided setup.
- Guide: sign every earlier release at once (all tags in one countersignature), and what that can and
  cannot prove. Roadmap: item 19 will freeze the whole commit history.
- GitHub Action: shorter description, so it can be listed in the GitHub Marketplace (limit 125 characters).
- Homebrew: install by the full name `JustaRsearchGuy/tap/keyanchor`; the formula's wrapper is now
  executable before completions are generated (the first install failed).
- Menu: no longer crashes when the config folder cannot be written (read-only home, managed Macs); remembering
  the proof folder is now best effort.
- Menu: *Check my status* sends statements that never reached a calendar (set up or signed offline), instead
  of showing "waiting" forever. `verify` now says "not sent to Bitcoin yet" for them.
- Menu: signing a tag that is already signed asks before signing it again.
- Esc (or an arrow key) in a typed answer cancels the question instead of ending up in the name or path.
- `verify`, `upgrade` and *Check my status* show "checking Bitcoin blocks at …" while they wait for the
  block explorer, and ask it once per block (about a third faster for proofs with two calendar anchors).

## 0.1.0

First public release.

- `init --github USER` finds the key GitHub publishes for USER by itself: in your ssh-agent, 1Password's
  SSH agent or `~/.ssh`, and signs through the agent holding it (1Password asks for Touch ID). If none of
  your keys is on GitHub it lists both sides' fingerprints and how to fix it. `--classical` still works.
  Keys in a password manager's SSH agent (1Password, Bitwarden, Secretive, Strongbox, Proton Pass, or any
  agent `~/.ssh/config` names) are preferred and you are told to approve there; YubiKey/FIDO2 keys ask for a touch.
- `backup` saves the post-quantum key to 1Password via its CLI, or shows steps for any password manager.
- Requires OpenSSH ≥ 10.6 for post-quantum keys and checks it before asking for any passphrase.
  Experimental `ssh-mldsa44-ed25519@openssh.com` keys from OpenSSH 10.4–10.5 are refused and refuted,
  because OpenSSH 10.6+ cannot verify them; `KEYANCHOR_SSH_KEYGEN` selects the `ssh-keygen` to use.
- `init` binds a classical SSH key to an ML-DSA-44 + Ed25519 key (both sign), optionally embedding the
  signer's published GitHub keys; `--gen-pq` creates the post-quantum key.
- `countersign` vouches for SHA-256 digests of git trees (`keyanchor-tree-v1`) and release files.
- `rotate` and `revoke` maintain the post-quantum key chain.
- `stamp` / `upgrade` anchor statements in Bitcoin through public OpenTimestamps calendars, with a
  stdlib-only proof implementation.
- `verify` checks signatures, Bitcoin anchors (ordered by block height) and the key chain, and with
  `--file` / `--ref` whether local content is covered by a valid countersignature.
- Format and verification algorithm specified in `docs/SPEC.md`.
- One visual language across all commands: ✔ done, ◷ waiting for Bitcoin, ? could not check, ✘ refuted, dim
  next-step hints; colour on terminals (`NO_COLOR` respected), ASCII fallback. `verify` shows one row per
  identity, release and file with SHA256 key fingerprints as `ssh-keygen -l` and GitHub show them, the
  Bitcoin block and date; `--format markdown|json`, `--details` for the technical report. `--help` on every
  command has examples; bare `keyanchor` and `init` open with a small anchor banner (terminals only).
  Accent colours use the terminal's own theme: blue labels, cyan key fingerprints, magenta @users.
  A fully verified chain, and `upgrade` once the Bitcoin proof arrives, end in a green QUANTUM-SAFE panel.
- GitHub Action (`uses: JustaRsearchGuy/keyanchor@v0.1.0`): ✅/❌ check plus a summary table per run.
- `bundle` writes the whole proof into one file to attach to a release; `verify --bundle FILE --file
  app.tar.gz` checks a download without the repository. Hostile bundles cannot write outside their folder.
- Just run `keyanchor`: the first time it guides you through setup (GitHub username, post-quantum key,
  backup, Bitcoin timestamp); afterwards it opens a menu to check your status, sign a release, back up,
  replace or revoke your key. Same as `keyanchor setup`. Scripts and pipes still get the help text.
- Animated pixel anchor in a blue-to-magenta gradient when keyanchor starts in a terminal (about half
  a second; `KEYANCHOR_NO_ANIMATION=1` turns it off, CI and pipes never animate).
- Finds Homebrew's OpenSSH by itself, even unlinked; `KEYANCHOR_SSH_KEYGEN` is only needed for other places.
- Homebrew formula (`scripts/brew-formula.sh` renders it for a release tag).
- `keyanchor completions bash|zsh|fish`: Tab completion generated from the real command list.
- The README logo is generated from the terminal logo's pixels and gradient (`scripts/logo-svg.py`).
- Menu: numbered options, a status header (`✔ in Bitcoin`, `◷ waiting`, `✘ revoked`), Make a release bundle,
  `q`/Esc leave quietly, and giving up a step returns to the menu. PageDown, F-keys and scrolling can no
  longer pick an option by accident. Replacing a key that is not in Bitcoin yet asks first (verifiers reject
  a replacement in the same block). Sign a release suggests the latest tag and checks each file as you type.
- Status output fits 80 columns: each fingerprint sits on its own line; the next step comes last.
- `ka`: the short name for `keyanchor` (Homebrew, pipx and `bin/ka`), with Tab completion for both names.
- Started outside your project, `keyanchor` opens the proof you set up earlier (remembered in
  `~/.config/keyanchor/store`, a local path only) instead of offering first-time setup again.
- PyPI: `pipx install keyanchor`. Releases are uploaded by GitHub Actions through Trusted Publishing (no
  stored token) with Sigstore-signed provenance for every file; `docs/RELEASING.md` lists the steps.
- `verify --offline` (or an unreachable explorer) reports an anchored store as *unverifiable* ("Bitcoin block
  not checked") instead of "waiting for Bitcoin".
- Setup inside another git repository starts that repository's setup instead of opening the remembered one;
  an explicit `--dir` always wins. New keys typed as relative paths go under `~/.ssh`.
- The menu leaves when its terminal goes away instead of redrawing forever; mouse clicks never pick an option.
- Native zsh completion (also installed by Homebrew); release bundles are written next to `.keyanchor/`;
  GitHub job summaries show labels as "**GitHub key:** …".
