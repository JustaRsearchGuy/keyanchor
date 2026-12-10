# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org). Before 1.0, minor versions may change the format (with a new
`schema`).

## 0.4.0

Automation written by the setup, more identity hosts, and a post-quantum Touch ID lock. Update with
`brew upgrade keyanchor` or `pipx upgrade keyanchor`. If `verify` ever said "refuted" on a machine with an
OpenSSH older than 10.6, that was this version's last fix, not a forgery.

- **Setup adds the automation:** when the repository is on GitHub, the guided setup offers the two workflows
  (a check on every push with a badge, and a scheduled job that collects finished Bitcoin proofs), pinned to
  the installed version. Existing files are never replaced without asking. The menu has the same item.
- **Action `auto-commit`** (default off): in `mode: upgrade` it commits finished proofs to the branch instead of
  opening a pull request. Needs `contents: write`, never force-pushes; if the branch moved, the next run
  retries. New output: `commit`.
- **GitLab:** setup writes a ready `.gitlab-ci.yml` (scheduled `keyanchor upgrade`, then commit) and prints the
  token and schedule steps GitLab does not let keyanchor do. Run on gitlab.com's own runners.
- **Forgejo and Codeberg:** the Action runs on Forgejo's runner when `uses:` holds its full address
  (`https://github.com/JustaRsearchGuy/keyanchor@v0.4.0`); the guide lists what differs. Collecting proofs there
  needs `auto-commit: true`, and the Action now says so instead of failing in GitHub's `gh`. `bin/ka` is a file,
  not a link, which Forgejo's runner could not copy twice.
- **`init --forge`** accepts SourceHut (`https://sr.ht/~USER`) and Launchpad (`https://launchpad.net/~USER`).
  The stored identity format is unchanged. A malformed URL now ends with an error message, not a traceback,
  and a pasted key-list address (`…/USER.keys`) asks for the profile page.
- **Touch ID unlock, post-quantum lock:** on macOS 26 or later the passphrase is locked with ML-KEM-768 and
  P-256 together in the Secure Enclave (lock version 2). Older macOS keeps version 1, which keeps working.
  `keyanchor unlock status` shows the version; `keyanchor unlock on` moves a version 1 lock to version 2.
- **The Touch ID prompt names what is signed and the program that asked** ("…, started from Terminal"), and
  each signature shows a notification. Signing still works when notifications are off.
- **Without a network, `verify` gives up quickly:** a host that could not be reached at all (no route, no DNS,
  timed out) after its retries is not asked again in the same run. A CI runner without network once needed
  49 minutes to report "unverifiable".
- **An OpenSSH older than 10.6 no longer makes `verify` say "refuted":** such an `ssh-keygen` (stock macOS,
  Debian) rejects every post-quantum signature, and valid proofs were reported as forged. `verify` now stops
  with "cannot check post-quantum signatures" and how to get a newer OpenSSH (exit 2, unverifiable); `upgrade`
  still stores the proofs it fetched.

## 0.3.1

Fix for keys with non-ASCII comments, such as Secretive's. Update with `brew upgrade keyanchor` or
`pipx upgrade keyanchor`.

- **Public keys with non-ASCII comments** no longer stop `init` with "'ascii' codec can't decode", and `setup`
  no longer skips them in `~/.ssh`. Secretive names keys after the Mac (`…@secretive.Ann’s-MacBook-Air.local`).

## 0.3.0

Faster checks you choose, and a check page in the browser. Update with `brew upgrade keyanchor` or
`pipx upgrade keyanchor`. Bundles with time-stamp tokens need keyanchor 0.3 to read.

- **`.keyanchor/bundle.json`** (SPEC §1, §8): `init`, `rotate`, `revoke`, `countersign`, `stamp` and
  `upgrade` (also the Action's upgrade mode) rewrite the whole proof as one bundle inside the store, so plain
  file hosts serve it in one request. Commit it with the rest; verifying a store ignores it.
- **Check a repository in the browser** (`js/web`): type `owner/repo` (GitHub, GitLab, Codeberg) or a link
  to a `bundle.json`; the page fetches the proof, checks signatures, fetches finished Bitcoin proofs from
  the calendars and asks two block explorers, step by step, with links to the Bitcoin transactions.
- **Time servers you trust** (SPEC §5.2): `--tsa URL` on `init`, `rotate`, `revoke`, `countersign` and
  `stamp` (or `KEYANCHOR_TSA`) adds an RFC 3161 time-stamp token from a server you choose; `stamp --tsa`
  adds one to statements that have none from that server. Only ML-DSA and SLH-DSA tokens are kept; RSA and
  ECDSA ones are refused. A failing server never stops the Bitcoin timestamp. `verify --trust-tsa PEM` (or
  `KEYANCHOR_TRUST_TSA`) counts tokens that lead to that certificate, checked by OpenSSL 3.5 or newer: a
  statement still waiting for Bitcoin is then **provisional** (exit code 4), but only where no order of key
  events depends on it (never a rotation or revocation, never a second binding of the same key). Bitcoin
  still decides; once anchored, a token is shown as extra evidence. Without `--trust-tsa`, tokens change
  nothing.
- `contrib/own-tsa/own_tsa.py`: your own free ML-DSA-65 time server (certificates and a small HTTP server).
- Bundles with tokens use format `keyanchor-bundle/v3`, which older verifiers cannot read; stores without
  tokens still write v1 or v2. `bundle --v1` leaves tokens out.
- The GitHub Action has a `trust-tsa` input and reports `status=provisional`; it passes like pending, and
  `fail-on-pending: true` fails it.
- Conformance vectors 25 to 33 cover time-stamp tokens (case member `trust_tsa`).
- The GitHub Action has an `offline` input: Bitcoin checked against the stored block headers, no block
  explorer needed, for steady badges. keyanchor's own badge uses it.
- Block explorer and calendar lookups retry a rate limit (HTTP 429), a server error or a network error
  twice before the check counts as unverifiable; stamping requests are never repeated.
- **Your own calendar server:** `--calendar URL` (repeatable) on `init`, `rotate`, `revoke`, `countersign`
  and `stamp` stamps with the servers you name instead of the public calendars; on `upgrade` and `verify` it
  adds them to the calendars keyanchor fetches proofs from. `KEYANCHOR_CALENDARS` (comma-separated) sets the
  default. HTTPS only, except plain HTTP to this machine. Verifiers still check the Bitcoin block itself.
- `verify` fetches finished proofs (roadmap item 21): online, for a statement whose proof is still a calendar
  promise, it asks the calendar for the finished proof and uses it for that check only, never writing to the
  store or bundle. The output names each such statement and asks the publisher to run `keyanchor upgrade`;
  JSON output lists them in `proofs_fetched`. `--no-fetch` turns it off.
- Stamping asks all calendars at once (roadmap item 22) and still keeps every answer.
- On Apple's built-in Python, which cannot use TLS 1.3, a calendar lost to a failed TLS handshake is named in
  one line with the fix (Homebrew's Python), instead of disappearing silently. Such a handshake failure is
  no longer retried.

## 0.2.1

Fixes and a conformance suite; no format change. Update with `brew upgrade keyanchor` or
`pipx upgrade keyanchor`.

- `verify` lists countersigned releases oldest first, by Bitcoin block; before, their order looked random.
- **Conformance vectors** in `spec/vectors/` (SPEC §11): 24 bundles with the verdict the spec requires, for
  second implementations (roadmap item 7). The reference implementation passes them in CI.
- A countersignature whose signer's anchor cannot be checked (for example a tampered stored block header,
  offline) is now unverifiable instead of pending, as SPEC §6.5 says: waiting would not fix it.
- A proof whose Bitcoin block number is garbled is now refuted; before, `verify` stopped with "truncated
  proof" and exit code 2, without a verdict and without JSON for `--format json`.

## 0.2.0

Touch ID, verification without internet, two block explorers, Finder right-click, automatic Bitcoin proofs
in the GitHub Action, a whole-history countersignature, and GitLab, Codeberg, Forgejo and Gitea besides
GitHub. Update with `brew upgrade keyanchor` or `pipx upgrade keyanchor`: proof bundles made with 0.2.0
carry Bitcoin block headers (format `keyanchor-bundle/v2`), which keyanchor 0.1.x cannot read; it stops
with "not a keyanchor bundle" and never shows a false ✔.

- **Verify without internet:** `verify --offline` now checks the Bitcoin part too. `upgrade` stores the
  80-byte header of each anchoring block in `.keyanchor/headers/`; offline, the proof must lead to the
  header and the header must carry real proof-of-work at Bitcoin's difficulty (a small table built from two
  block explorers). Reported as "proof-of-work checked offline". Blocks older than keyanchor are not
  accepted offline, and the order of several key events is left to an online check (SPEC §5.1).
- Release bundles carry those headers as format `keyanchor-bundle/v2` (only when there are headers);
  `bundle --v1` writes the old format for verifiers older than 0.2.0.
- **Two block explorers must agree:** `verify` reads each Bitcoin block from blockstream.info and
  mempool.space; a disagreement or a missing answer is unverifiable, never verified. `--explorer` is
  repeatable; giving only your own node uses just that one. The GitHub Action's `explorer` input now
  defaults to both (one URL per line).
- **Beyond GitHub:** `init --forge https://codeberg.org/YOUR_USERNAME` (GitLab, Codeberg, Forgejo, Gitea, also
  self-hosted) finds your key and records that host's `.keys` list as the identity, checked like GitHub's.
- **Touch ID** on macOS: `keyanchor unlock on|off|status`, or the menu's new *Touch ID unlock*. Signing asks for
  a fingerprint (or Apple Watch, or the login password) instead of the passphrase; the passphrase becomes a
  random value locked in the Secure Enclave by the small `keyanchor-unlock` helper, which Homebrew builds.
  Nothing is changed until the lock and Touch ID have been tested; the existing backup stays valid.
- Menu on a Mac with the helper: *Touch ID unlock (on/off)* as item 7 and *Finder right-click (on/off)* as
  item 8, so *Quit* moves from 7 to 9 there; items 1-6 are the same everywhere. A "this Mac: Touch ID" line under *Check my status*, and *Replace my
  key* offers Touch ID for the new key.
- **Backup for any password manager:** `backup --copy` puts the locked key text on the clipboard to paste
  into a note (cleared after Enter, unless you copied something else since); `backup --to FOLDER` writes a
  checked copy to a USB stick or folder; plain `backup` shows the file with the steps. The menu's
  *Back up my key* offers these three. An installed 1Password CLI is only used with `backup --1password`
  (replaces `--manual`).
- **`keyanchor restore`**: paste the key text or `--from FILE`; repairs line breaks and indents from notes
  apps, checks the passphrase, never overwrites a key, and says whether it is a key of `.keyanchor/`.
- Menu: *Sign a release* outside a Git repository says so and asks only for release files, instead of
  asking for a tag that cannot exist.
- `backup` with Touch ID on asks for a backup passphrase and saves a copy locked with it, checked to open,
  instead of the key file, which then opens only on this Mac. A folder backup is written straight to the
  folder; the clipboard copy leaves no file behind.
- **Automatic Bitcoin proofs:** the GitHub Action's `mode: upgrade`, run on a schedule, fetches finished
  proofs and opens (or updates) one pull request from `keyanchor/bitcoin-proofs`. Proofs still waiting and
  unreachable calendars give a warning, not a failed run. New outputs: `status` values `upgraded`,
  `pending`, `unchanged` and `error`, and `pull-request`.
- **Finder right-click** on macOS: `keyanchor finder on` adds *Sign with keyanchor* and *Verify with
  keyanchor* for any file. Signing uses your post-quantum key (Touch ID if on, else a passphrase dialog),
  sends the signature to Bitcoin and saves a portable proof `FILE.keyanchor` next to the file; signing again
  later adds the finished Bitcoin proof. Verifying checks it like `keyanchor verify --bundle FILE.keyanchor
  --file FILE`. Results show as notifications, problems as alerts. `keyanchor finder off` removes both.
- **Freeze the whole history:** `countersign --history REF` covers every commit in one countersignature: a
  SHA-256 hash chain over each commit's message, author, committer, dates, signatures, files and parents.
  Git's SHA-1 ids are never signed. `verify --history REF` accepts newer commits on top and otherwise names
  the first commit that changed (SPEC §3.2, §7.1).
- Tree manifests (`--ref`) are computed in one `git cat-file --batch` process and ignore `git replace`
  replacement objects.
- The GitHub Action (and `scripts/build-openssh.sh`) builds OpenSSH with OpenSSL when it is installed, so
  it checks bindings made with RSA and ECDSA SSH keys too, not only Ed25519.
- `--help` examples carry no `#` comments, so every line can be pasted into zsh; help texts for
  `--github-source` and `--reason`.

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
