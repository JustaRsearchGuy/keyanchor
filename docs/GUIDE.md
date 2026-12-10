# User guide

[Quick start](../README.md#start) · [Install details](#install-details) · [Verify a download](../README.md#verify-a-download)

## Install details

| Platform | Status |
|---|---|
| macOS | ✅ supported and tested in CI; OpenSSH 10.6 from Homebrew: `brew install JustaRsearchGuy/tap/keyanchor openssh && brew unlink openssh` |
| Linux | ✅ supported and tested in CI; needs OpenSSH ≥ 10.6 from your distribution or Homebrew on Linux (some distributions still ship 10.5). [Built from source](../scripts/build-openssh.sh): put its folder first in `PATH` or set `KEYANCHOR_SSH_KEYGEN` |
| Windows | ⏳ not yet: Microsoft's OpenSSH for Windows is still older than 10.6. Use WSL (Linux on Windows) meanwhile; native support and Windows Hello are on the [roadmap](ROADMAP.md) |

Homebrew installs keyanchor, its short name `ka` and OpenSSH 10.6, the first release with final post-quantum
keys; `brew unlink openssh` keeps it next to your system `ssh` instead of replacing it (or its Keychain
options). Without Homebrew: `pipx install keyanchor` (PyPI, with signed provenance), or run `bin/keyanchor`
from a checkout. You also need Python ≥ 3.9, `git` and OpenSSH ≥ 10.6.

The `mldsa44-ed25519` composite signature is an
[IETF draft](https://datatracker.ietf.org/doc/draft-miller-sshm-mldsa44-ed25519-composite-sigs/) that OpenSSH
enables by default since 10.6. Keys from its earlier experimental support (10.4–10.5) are rejected: OpenSSH
10.6+ cannot verify them.

**Tab completion** (comes with Homebrew). fish:

```sh
keyanchor completions fish | tee ~/.config/fish/completions/{keyanchor,ka}.fish >/dev/null
```

zsh (needs zsh's completion system: if `~/.zshrc` has no `compinit` line, add `autoload -Uz compinit && compinit` first):

```sh
echo 'eval "$(keyanchor completions zsh)"' >> ~/.zshrc
```

bash:

```sh
echo 'eval "$(keyanchor completions bash)"' >> ~/.bashrc
```

**Uninstall:** `brew uninstall keyanchor` (or `pipx uninstall keyanchor`). keyanchor never deletes your
keys: your post-quantum key in `~/.ssh`, its backup in your password manager and the `.keyanchor/`
proofs in your repositories stay. Delete them yourself only if you are sure; a published binding cannot
be recalled from Bitcoin, so revoke the key first (`keyanchor` → *Revoke my key*) if you stop using it.

**Waiting for Bitcoin:** run `keyanchor upgrade` (or the menu's *Check my status*) a few hours after
stamping. On GitHub, the Action can do that for you and open a pull request
([how](#fetch-the-bitcoin-proofs-automatically)); on GitLab, a scheduled job ([how](#automation-on-gitlab)).
Until then, `keyanchor verify` asks the calendars itself
([details](#use-without-the-menu)). Faster anchors: [your own calendar server](#your-own-calendar-server).

## Use without the menu

Every step is also a plain command, for scripts and CI. In the repository you publish:

**1. Once:** bind your current key to a new post-quantum key. keyanchor asks for the new key's passphrase
and finds the key GitHub knows as you, in your ssh-agent, 1Password or `~/.ssh`.

```sh
keyanchor init --github YOUR_GITHUB_USERNAME --gen-pq ~/.ssh/id_mldsa44_ed25519
git add .keyanchor && git commit -m "keyanchor: bind post-quantum key"
```

Not on GitHub? Your profile page on GitLab, Codeberg, Forgejo or Gitea (also self-hosted) works the same.
So do SourceHut (`https://sr.ht/~YOUR_USERNAME`, keys from `meta.sr.ht`) and Launchpad
(`https://launchpad.net/~YOUR_USERNAME`):

```sh
keyanchor init --forge https://codeberg.org/YOUR_USERNAME --gen-pq ~/.ssh/id_mldsa44_ed25519
git add .keyanchor && git commit -m "keyanchor: bind post-quantum key"
```

**Then:** back up the new key and its passphrase (`init` reminds you too):

```sh
keyanchor backup
```

**2. A few hours later:** fetch the Bitcoin proof. Run it again until nothing is pending.

```sh
keyanchor upgrade && git add .keyanchor && git commit -m "keyanchor: bitcoin proofs"
```

Every command that changes `.keyanchor/` also rewrites `.keyanchor/bundle.json`, the whole proof in one
file. Commit it with the rest (`git add .keyanchor` already does): a browser can then check your project
straight from your repository, while `keyanchor verify` ignores it. A store made before 0.3 gets it with
its next `keyanchor upgrade`.

**3. Every release:** vouch for the exact content with your post-quantum key.

```sh
keyanchor countersign --pq ~/.ssh/id_mldsa44_ed25519 --ref v1.0 --file dist/app.tar.gz
```

Anyone, any time later, checks the whole chain:

```sh
keyanchor verify
```

or whether this exact content is vouched for:

```sh
keyanchor verify --ref v1.0 --file dist/app.tar.gz
```

<p align="center">
  <img src="demo.svg" alt="Terminal: keyanchor init and countersign sign and timestamp; verify shows the genuine app.tar.gz waiting for Bitcoin and the tampered evil.tar.gz refuted" width="760">
</p>

<sub>A real run, minutes after stamping: the genuine file waits for Bitcoin (◷), the tampered copy is refuted (✘).
Once the proof is available, run `keyanchor upgrade` and verify again.</sub>

**Finished, but not stored yet?** When Bitcoin has confirmed a proof but nobody ran `keyanchor upgrade`,
`verify` (online) fetches the finished proof from the calendar and uses it for this one check. It never
writes it to `.keyanchor/` or into a bundle. The output names each statement checked this way with "the
publisher should run `keyanchor upgrade` to store it": a stored proof no longer needs the calendar.
`--format json` lists those statements in `proofs_fetched`. `--no-fetch` turns this off; `--offline`
never contacts a calendar.

Keys appear as the same `SHA256:` fingerprints that `ssh-keygen -l` and GitHub's key settings show, so
you can compare them by eye. Colours appear in a terminal; `NO_COLOR` turns them off. `--format json`
gives scripts the same rows; `--details` adds the per-statement technical report.

| Exit | Meaning |
|---|---|
| `0` | verified |
| `1` | refuted — a signature, proof or rule failed, or nothing covers the content you asked about |
| `2` | unverifiable (explorer unreachable, offline without stored block headers, an undecidable tie) or usage error |
| `3` | pending — waiting for Bitcoin; run `keyanchor upgrade` |
| `4` | provisional: waiting for Bitcoin, but a [time server you trust](#time-servers-you-trust) vouches for it |

**Without internet:** `keyanchor verify --offline` checks the Bitcoin part with the block headers that
`keyanchor upgrade` stores in `.keyanchor/headers/` (commit them with the rest) and that release bundles
carry: the proof must lead to the header, and the header must carry real proof-of-work at Bitcoin's
difficulty. Results say "proof-of-work checked offline". If the order of several key events matters (a
second binding, a rotation, a revocation), offline verification says so and leaves that to an online
check. `keyanchor bundle --v1` writes a bundle without headers for verifiers older than 0.2.0.

Use `--no-stamp` on a signing command to defer the calendar submission. Run `keyanchor stamp` later, then `keyanchor upgrade` to retrieve the completed proof.

Rotating or retiring keys: `keyanchor rotate --old-pq A --new-pq B` hands authority to a new post-quantum
key (both sign). `keyanchor revoke --pq A` ends A's authority from the revocation's anchor block.
`--dir` points at a store elsewhere.

**Back up your post-quantum key.** Rotation and revocation need it to sign; a lost key cannot hand over
authority, and the original SSH key cannot authorize a rotation.

**Always run `upgrade`.** A fresh proof is only a calendar's promise. Until `upgrade` stores the Bitcoin
path, the proof dies if the calendars do.

## Use with your password manager

The **existing SSH key** can live in a local file, an SSH agent or a compatible FIDO2 security key.
With `--github`, keyanchor looks for a local key that matches the account’s published keys.
Supported discovery paths include password-manager agent sockets, the configured GitHub
`IdentityAgent` and `SSH_AUTH_SOCK`. Approval prompts depend on the agent and its settings.

keyanchor never changes your SSH configuration: it calls OpenSSH 10.6's `ssh-keygen` directly, and your
logins keep using your usual `ssh`. Do not put `ssh-mldsa44-ed25519` into a shared `~/.ssh/config` while
Apple's built-in `ssh` (or another older client) reads it: it stops at algorithms it does not know, even
for unrelated hosts. Keep such settings in a separate config file that only OpenSSH 10.6 uses.

The **new post-quantum key** defaults to a passphrase-protected file. Back it up with the menu's
*Back up my key*, or directly. Copy the key text to the clipboard and paste it into a note in any
password manager:

```sh
keyanchor backup --copy
```

Or save a checked copy on a USB stick or in a folder:

```sh
keyanchor backup --to /Volumes/USB
```

Plain `keyanchor backup` shows the key file, with the steps to add it to a password manager as a file.

The key text (about 58 lines) is still locked by the passphrase, so any password manager works, also
those without file uploads: Apple Passwords (in an entry's notes), Bitwarden, KeePassXC, Proton Pass,
1Password. Save the passphrase in the same item. After you press Enter, keyanchor clears the clipboard if
it still holds the key. Optional: `keyanchor backup --1password` saves the file with a connected
1Password CLI (`op`).

To get the key back on a new computer, paste the key text:

```sh
keyanchor restore
```

or restore a folder backup:

```sh
keyanchor restore --from /Volumes/USB/id_mldsa44_ed25519
```

Restore repairs what notes apps do to the text (line breaks, indents), checks the passphrase, never
overwrites an existing key, and says whether the key is one of the keys in `.keyanchor/`.

For approval on each use through OpenSSH, load the new key into an agent from OpenSSH 10.6 or newer
(with Homebrew: `/opt/homebrew/opt/openssh/bin/ssh-agent` and `/opt/homebrew/opt/openssh/bin/ssh-add -c`;
macOS's built-in agent cannot hold this key type) and give keyanchor the public file via
`--pq ~/.ssh/id_mldsa44_ed25519.pub`. `-c` needs an `ssh-askpass` program to show the prompt.

### Touch ID on a Mac

Instead of typing the passphrase, sign with your fingerprint (or Apple Watch, or the login password).
Turn it on (or in the menu: *Touch ID unlock*):

```sh
keyanchor unlock on
```

`keyanchor unlock status` shows whether it is on; `keyanchor unlock off` goes back to a passphrase you choose.

Turning it on gives the key a long random passphrase that nobody types and locks it in the Mac's Secure
Enclave; signing then asks for Touch ID and hands it to `ssh-keygen`. Your existing backup (the key file and
the passphrase you had) stays valid: re-encrypting changes how the file is locked, not the key, so keep that
backup for a new Mac. A backup made while Touch ID is on asks for a backup passphrase and saves a copy
locked with it (one Touch ID), because the key file itself then opens only on this Mac.
The lock lives in `~/.config/keyanchor/unlock/`, never in a repository. Signatures do
not change at all. Homebrew installs the small `keyanchor-unlock` helper this needs; other installs keep
the passphrase prompt.

**Post-quantum lock.** On macOS 26 or later the passphrase is locked with two Secure Enclave keys, ML-KEM-768
and P-256 (lock version 2), so a quantum computer that breaks P-256 still cannot open it. Before macOS 26 the
lock is P-256 only (version 1); there, Touch ID is a convenience, and keeping the passphrase only is the
strongest choice. `keyanchor unlock status` shows which lock a key has. After updating to macOS 26, run
`keyanchor unlock on` again: it moves the lock to version 2 and gives the key file a new random passphrase.
Touch ID asks twice, and your backups stay valid.

**What the prompt says.** The Touch ID prompt names what is signed and where it started, for example
"countersign a release or file with your keyanchor post-quantum key, started from Terminal". If you did not
start it, cancel. After each signature a notification says "keyanchor key used: … by …". macOS may list it
under Script Editor; allow notifications there to see it. Signing works either way.

### Right-click in Finder

Sign or check any file from Finder's right-click menu. In the project that holds your `.keyanchor/` folder
(or in the menu: *Finder right-click*):

```sh
keyanchor finder on
```

Then right-click a file → **Quick Actions** → **Sign with keyanchor** or **Verify with keyanchor**. Selecting
several files signs them together.

- **Sign with keyanchor** signs the file with your post-quantum key (Touch ID, if it is on; otherwise a
  dialog asks for the key's passphrase), sends the signature to Bitcoin and saves the proof next to it as
  `FILE.keyanchor`. Send both files. The proof holds your key chain and this file's signature only: not
  the names of other files you signed. The signature is also added to your `.keyanchor/` folder.
- Bitcoin confirms it in 1–3 hours. Then choose **Sign with keyanchor** on the same file again: it signs
  nothing new, fetches the Bitcoin proof and updates `FILE.keyanchor`.
- **Verify with keyanchor** checks the file against the `FILE.keyanchor` next to it, exactly like
  `keyanchor verify --bundle FILE.keyanchor --file FILE`. A notification shows the result; a changed
  file or a forged proof shows an alert. macOS lists these notifications under *Script Editor*: close
  them with ✕, because clicking one opens Script Editor (then just press Cancel).

Anyone can check the two files without a Mac:

```sh
keyanchor verify --bundle contract.pdf.keyanchor --file contract.pdf
```

If the actions do not show up, tick them in System Settings → Keyboard → Keyboard Shortcuts → Services →
Files and Folders, or in System Settings → General → Login Items & Extensions → Finder.
`keyanchor finder status` shows whether they are installed and which `.keyanchor/` folder signing adds to.
Run `keyanchor finder on` again after you move that folder. To remove both actions:

```sh
keyanchor finder off
```

## Lock a file for someone

keyanchor signs; it does not encrypt. For a file only one person can open, use
[age](https://age-encryption.org) (1.3 or newer: its keys are post-quantum, ML-KEM-768 + X25519) and let
keyanchor answer what age cannot: *is this really that person's key?* On a Mac: `brew install age`.

**The person who will receive files, once.** Make a key, keep the secret half outside any repository behind a
passphrase, and vouch for the public half with your post-quantum key:

```sh
age-keygen -o lock-key.txt
age-keygen -y lock-key.txt > age-recipient.txt
age -p -o ~/lock-key.age lock-key.txt && rm lock-key.txt
keyanchor countersign --pq ~/.ssh/id_mldsa44_ed25519 --file age-recipient.txt
```

Commit `age-recipient.txt` and `.keyanchor/` and push. Back up `~/lock-key.age` and its passphrase: without
them, files locked for you are lost for good.

**The person who sends a file.** In a clone of that repository, check the key first, then lock:

```sh
keyanchor verify --file age-recipient.txt
age -R age-recipient.txt -o contract.pdf.age contract.pdf
```

`verify` must say that the file matches a countersignature of the identity you expect, and end verified (or
pending, during the first hours before Bitcoin confirms). If someone swapped the key file, it ends refuted:
do not lock. Send `contract.pdf.age` any way you like.

**Opening it:**

```sh
age -d -i ~/lock-key.age -o contract.pdf contract.pdf.age
```

To show who locked the file, the sender signs `contract.pdf.age` like any other file (*Sign with keyanchor* in
Finder, or `countersign --file`) and sends the proof along; age itself does not say who a file is from.

What this does not do:

- A lost key or passphrase cannot be replaced: what was locked for it stays locked.
- A key stolen later opens every file ever locked for it.
- A mirror can show an older key file with its valid countersignature; compare the publisher's fingerprint
  with a source you trust, as for every keyanchor proof.
- age refuses to mix post-quantum and older keys in one file and warns about older ones; keep it that way.

## Ship the proof with your releases

People who download only `app.tar.gz` from a release page have no `.keyanchor/` folder. Attach the whole
proof as one small file:

```sh
keyanchor countersign --pq ~/.ssh/id_mldsa44_ed25519 --ref v1.0 --file dist/app.tar.gz
```

Once Bitcoin has confirmed it (usually 1–3 hours), fetch the proof and attach the bundle. `upgrade` stops
the line while the proof is still pending; `--clobber` replaces a bundle you attached earlier:

```sh
keyanchor upgrade && keyanchor bundle && gh release upload --clobber v1.0 keyanchor-bundle.json
```

Anyone with the download, no clone needed:

```sh
keyanchor verify --bundle keyanchor-bundle.json --file app.tar.gz
```

The bundle is untrusted input like any download: it only carries the statements, signatures and Bitcoin
proofs, and `verify` judges them exactly as it judges a repository's `.keyanchor/` folder.

### Sign every earlier release at once

A project with years of releases can cover all its tags in one signature. `--ref` repeats, so in bash or zsh:

```sh
keyanchor countersign --pq ~/.ssh/id_mldsa44_ed25519 $(git tag | sed 's/^/--ref=/')
```

In fish:

```fish
keyanchor countersign --pq ~/.ssh/id_mldsa44_ed25519 (git tag | sed 's/^/--ref=/')
```

Each tag's files are re-hashed with SHA-256 and anchored together. This proves the releases existed **by
today's Bitcoin block**, not on their original dates: nothing can be backdated. From then on nobody can
change an old release without detection. To cover every commit, not only tags, see the next section.

### Freeze the whole commit history

One countersignature can cover every commit reachable from a branch: each commit's message, author,
committer, dates, signatures, files and parents, hashed with SHA-256 only (git's SHA-1 ids are never
signed). For a typical project it takes a second or two:

```sh
keyanchor countersign --pq ~/.ssh/id_mldsa44_ed25519 --history main
```

Anyone with a full clone can check it later:

```sh
keyanchor verify --history main
```

New commits on top are fine: `verify` stays green and says how many newer commits are not countersigned
yet. Countersign again whenever you like; each signature covers everything below its tip. If anyone
rewrites an older commit (a reworded message, a changed file, another author date, merge parents in
another order, a dropped commit), `verify` fails and names the first commit that changed. A shallow clone
cannot be checked; run `git fetch --unshallow` first. Like every anchor, this proves the history existed
by today's Bitcoin block, not on its original dates.

## Show it on GitHub

Add the action to your repository and every push gets a ✅/❌ check with a summary table on the run page.
The guided setup (`keyanchor`) offers to write this file and the one in the next section when the
repository's `origin` is on GitHub, pinned to the keyanchor you have installed; the menu item *GitHub
automation* does the same later. It never replaces a file you already have without asking.

```yaml
# .github/workflows/keyanchor.yml
name: keyanchor
on: [push]
jobs:
  verify:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - uses: JustaRsearchGuy/keyanchor@v0.4.0
        # with:
        #   refs: HEAD               # also require this commit's tree to be countersigned
        #   files: dist/app.tar.gz   # or these release files
```

Then show the badge in your README:

```markdown
[![keyanchor](https://github.com/OWNER/REPO/actions/workflows/keyanchor.yml/badge.svg)](https://github.com/OWNER/REPO/actions/workflows/keyanchor.yml)
```

Pending proofs (the first hours after stamping) pass with a warning; set `fail-on-pending: true` to make
them fail. The action builds a post-quantum `ssh-keygen` from the pinned, checksum-verified OpenSSH
release (build time varies) because runner images do not ship one yet. It works with Ed25519, ECDSA and RSA
SSH keys.

For a badge, add `offline: true` under `with:`. The check then needs no block explorer: Bitcoin is checked
by proof-of-work against the block headers in `.keyanchor/headers/`, which `keyanchor upgrade` (and the
automatic proofs below) store. Public explorers sometimes rate-limit GitHub's shared runners, and an
answer they don't give is reported as unverifiable, never as passed. Offline cannot decide the order of a
key replacement or revocation; verify online after those. Online lookups retry a rate limit or an
outage twice before they give up.

### Fetch the Bitcoin proofs automatically

A fresh timestamp waits a few hours for Bitcoin. Instead of coming back to run `keyanchor upgrade`, let
the action do it on a schedule. When a proof is finished it opens a pull request with the updated
`.keyanchor/` files (from the branch `keyanchor/bitcoin-proofs`); you review and merge it.

```yaml
# .github/workflows/keyanchor-upgrade.yml
name: keyanchor upgrade
on:
  schedule:
    - cron: "17 */4 * * *"   # every 4 hours
  workflow_dispatch:         # plus a "Run workflow" button
permissions:
  contents: write            # push the proof branch
  pull-requests: write       # open the pull request
jobs:
  upgrade:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - uses: JustaRsearchGuy/keyanchor@v0.4.0
        with:
          mode: upgrade
```

One repository setting is needed once: Settings → Actions → General → Workflow permissions → tick
"Allow GitHub Actions to create and approve pull requests".

What each run does:

- New proofs: it commits them as `github-actions[bot]`, pushes `keyanchor/bitcoin-proofs` and opens a pull
  request into the branch it ran on (the default branch for scheduled runs). If that pull request is
  still open, the run updates it instead of opening a second one.
- Nothing new, or proofs still waiting for Bitcoin: no commit, no pull request, just a line in the job
  summary.
- A calendar or block explorer is down: a warning, not a failed run. The next run tries again.

The output `status` is `upgraded`, `pending`, `unchanged` or `error`; `pull-request` is the pull request's
address.

A pull request opened with the job's own token does not start other workflows, so the keyanchor check
above does not run on it by itself. Close and reopen the pull request to start the checks, or pass a
personal access token or GitHub App token as `token:` instead. GitHub also pauses scheduled workflows in
public repositories with no activity for 60 days; one click on "Enable workflow" starts them again.

**Commit without a pull request** (keyanchor 0.4 or later). Set `auto-commit: true` and the run commits finished
proofs straight onto the branch it ran on, with no pull request to merge. The workflow then needs only
`contents: write`, which lets it change your code, so this is a choice you make, never the default:

```yaml
permissions:
  contents: write            # commit the proofs to the branch
...
        with:
          mode: upgrade
          auto-commit: true
```

It only adds a commit on top, never force-pushes. If the branch moved during the run, nothing is committed
and the next run tries again. A protected branch must allow GitHub Actions to push, and the job must run on a
branch: on a tag, a single commit or a pull request it stops without committing. The output `commit` is
the new commit. A commit pushed with the job's own token does not start other workflows either.

## Automation on GitLab

Signing, stamping and `keyanchor upgrade` work the same on every host. On GitLab, a scheduled job collects
the finished Bitcoin proofs and commits them. The guided setup offers to write this `.gitlab-ci.yml` when the
repository's `origin` is on gitlab.com or a `gitlab.` host, pinned to the keyanchor you have installed (menu:
*GitLab automation*). It never replaces an existing `.gitlab-ci.yml` without asking; if you keep yours, copy
the job into it.

```yaml
# .gitlab-ci.yml
# keyanchor: collect finished Bitcoin proofs on a schedule and commit them.
# Needs a pipeline schedule and a KEYANCHOR_TOKEN CI/CD variable; see the keyanchor guide.
keyanchor-upgrade:
  image: python:3.13
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
  script:
    - if [ -z "$CI_COMMIT_BRANCH" ]; then echo "run the pipeline schedule on a branch, not on a tag"; exit 1; fi
    - pip install --quiet "keyanchor==0.4.0"
    - code=0; keyanchor --dir .keyanchor upgrade || code=$?
    - if [ "$code" != 0 ] && [ "$code" != 3 ]; then echo "upgrade did not finish (exit $code), the next run tries again"; exit 75; fi
    - git add -A -- .keyanchor
    - if git diff --cached --quiet; then echo "no new Bitcoin proofs"; exit 0; fi
    - 'git -c user.name="$GITLAB_USER_NAME" -c user.email="$GITLAB_USER_EMAIL" commit -q -m "keyanchor: add Bitcoin proofs"'
    - remote="$CI_SERVER_PROTOCOL://keyanchor:$KEYANCHOR_TOKEN@${CI_REPOSITORY_URL#*@}"
    - if git push -o ci.skip "$remote" "HEAD:$CI_COMMIT_BRANCH"; then exit 0; fi
    - if git fetch -q "$remote" "$CI_COMMIT_BRANCH" && [ "$(git rev-parse FETCH_HEAD)" != "$CI_COMMIT_SHA" ]; then echo "$CI_COMMIT_BRANCH moved during the run, the next run tries again"; exit 75; fi
    - echo "cannot push to $CI_COMMIT_BRANCH; KEYANCHOR_TOKEN needs the Maintainer role and write_repository, and a protected branch must allow it"; exit 1
  allow_failure:
    exit_codes: [75]       # a calendar was down or the branch moved: a warning, the next run retries
```

GitLab does not let keyanchor make the schedule or the token, so the setup prints these steps:

1. Settings → Access tokens: add a project access token, role Maintainer, scope `write_repository`.
2. Settings → CI/CD → Variables: add that token as `KEYANCHOR_TOKEN`, masked.
3. Build → Pipeline schedules → New schedule: `17 */4 * * *` (every 4 hours), your default branch.
4. Commit `.gitlab-ci.yml` and push.

The job runs only on the schedule. With nothing new it commits nothing. Its push skips the pipeline
(`ci.skip`), so it never starts itself again. If the branch moved while it ran, the job ends as a warning and
the next run stores the proofs.

**Forgejo and Codeberg.** The Action runs on Forgejo's runner: checked with forgejo-runner 13.3 on a local
runner (the check, and the proof job with nothing new to store), not yet on Codeberg's own runners. Three
things differ from GitHub:

- Write the Action's full address, `uses: https://github.com/JustaRsearchGuy/keyanchor@v0.4.0`. A bare
  `JustaRsearchGuy/keyanchor@…` is looked up on the Forgejo side and not found.
- `runs-on:` takes a label your instance's runners offer. The job needs Python 3, git, curl, make and a C
  compiler, because the Action builds its own `ssh-keygen`.
- To collect proofs, set `auto-commit: true`: the pull request mode uses GitHub's `gh` tool. Its push to a
  Forgejo server is untested.

## Your own calendar server

A calendar server collects timestamps, joins them in a Merkle tree and writes the tree's root into a Bitcoin
transaction. The free public calendars do that for everyone on their own schedule, which is why a fresh
proof waits 1-3 hours. Your own calendar sends its own transaction as often as you set it to; the finished
proof is ready once that transaction has as many confirmations as you set, and each transaction costs a
Bitcoin fee that you pay.

Verifiers trust nobody new. The finished proof still ends in a Bitcoin block, and `verify` checks that block
against two block explorers exactly as before. A calendar can fail to deliver a proof; it cannot make a
proof point at a block that does not hold it.

Stamp with your calendar instead of the public ones (any command that stamps: `init`, `rotate`, `revoke`,
`countersign`, `stamp`):

```sh
keyanchor stamp --calendar https://ots.example.com
```

`--calendar` repeats. The calendars you name replace the public ones: with one, its answer is enough;
with two or more, at least two must answer. Name a public one too if you want a fallback, for example
`--calendar https://ots.example.com --calendar https://a.pool.opentimestamps.org`. The URL must be HTTPS;
plain `http://` works only for a server on this machine (`localhost`, `127.0.0.1`, `[::1]`).

Fetch the finished proof the same way:

```sh
keyanchor upgrade --calendar https://ots.example.com
```

keyanchor fetches proofs only from the public calendars and the servers you name (same scheme, host and
port), so a proof can never make it contact other addresses. A verifier who wants to fetch from your
calendar before you run `upgrade` passes the same `--calendar` to `verify`. To avoid repeating the flag, set
the default for every command, the guided menu included (comma-separated):

```sh
export KEYANCHOR_CALENDARS=https://ots.example.com,https://a.pool.opentimestamps.org
```

**Running one.** The official server is [opentimestamps-server](https://github.com/opentimestamps/opentimestamps-server)
(`otsd`), free software under the LGPL 3.0 or later. Its README asks for a Bitcoin Core node (a pruned node
is fine) with a wallet holding funds that only `otsd` uses, and its Python requirements include LevelDB
bindings (`plyvel`) and `python-bitcoinlib`. It listens on localhost; for use beyond this machine the README
asks for a reverse proxy (an nginx example ships in `contrib/nginx`). The URI you give it is what its pending
attestations name, so give it the address keyanchor reaches it at. Speed and cost are its settings:
`--btc-min-tx-interval` (default 6 hours between transactions, randomly stretched up to twice that),
`--btc-conf-target` (default 1008 blocks: a low fee, raised by replace-by-fee while unmined),
`--btc-max-fee` (default 0.001 BTC) and `--btc-min-confirmations` (default 6, at least 2): it hands out
the finished proof only after that many confirmations.

## Time servers you trust

Bitcoin confirms a new statement in 1 to 3 hours. If you and the people who check your work trust a time
server, its signed time-stamp counts in the meantime: `verify` says **provisional** (◑, exit code 4)
instead of pending. Bitcoin still decides. Once the proof is in Bitcoin, the time server's token is only extra
evidence ("also timestamped by …").

**Sign with a time server.** Add `--tsa URL` to `init`, `countersign`, `rotate`, `revoke` or `stamp`
(repeatable), or set `KEYANCHOR_TSA` to space-separated URLs:

```sh
keyanchor countersign --pq ~/.ssh/id_mldsa44_ed25519 --file dist/app.tar.gz --tsa https://tsa.example.org/
keyanchor stamp --tsa https://tsa.example.org/
```

`stamp --tsa` adds a token to every statement that has none from that server yet; `--no-stamp` defers time
servers like the Bitcoin calendars. Tokens are files next to the statement
(`.keyanchor/statements/<address>.<id>.tsr`): commit them with the rest. `keyanchor bundle`
carries them as format `keyanchor-bundle/v3`, written only when there are tokens; older verifiers cannot read
v3, and `bundle --v1` leaves tokens out. A time server that is down or refuses never stops the Bitcoin
timestamp: you get a warning, and `stamp` exits with 2. keyanchor keeps only tokens signed with a post-quantum
algorithm (ML-DSA or SLH-DSA). A server that signs with RSA or ECDSA is refused: a quantum computer could
forge its tokens, exactly when keyanchor matters. Run your own for free (below).

**Check with a time server you trust.** Give `verify` its certificate (the root or an intermediate):

```sh
keyanchor verify --file dist/app.tar.gz --trust-tsa tsa-root.pem
```

or set `KEYANCHOR_TRUST_TSA` (several files separated by `:`). Get that certificate through a channel you
already trust: one that arrives with the proof proves nothing. Without `--trust-tsa`, tokens show as "not
trusted by you" and change nothing. Checking a token needs OpenSSL 3.5 or newer (macOS:
`brew install openssl@3`; keyanchor finds Homebrew's by itself, or set `KEYANCHOR_OPENSSL`). macOS's own
`openssl` is LibreSSL and cannot check them. With an older OpenSSL, tokens show as "not checked" and the
result is what Bitcoin says. A real run, minutes after stamping:

```
$ keyanchor verify --file app.tar.gz --trust-tsa tsa/root.pem
  ◑  Identity  SSH key
     …
     Bitcoin proof     ◷ waiting, usually 1-3 hours
     Time server       ✔ e2e time server · 2026-12-07 11:02 UTC · trusted by you
     provisional: a time server you trust vouches for it until Bitcoin confirms it
  ◑  Checked   file app.tar.gz
     matches countersigned app.tar.gz · provisional: a time server you trust vouches for it until Bitcoin confirms it

  ◑  PROVISIONAL  valid so far, vouched for by a time server you trust until Bitcoin confirms it
```

The same store without `--trust-tsa`, or with another server's root, says pending (exit code 3).

**When provisional never applies.** Only Bitcoin decides an order, so a time server never helps where an
order matters:

- a binding is provisional only if it is the only binding for its SSH key and no rotation or revocation
  names it;
- a countersignature only if its signer is such a binding, already in Bitcoin or itself provisional;
- a rotation or revocation never: it stays pending until Bitcoin confirms it, and so do countersignatures
  of a key that has one.

An anchor that could not be checked (a block explorer down) stays unverifiable. The exact rules:
[Specification §5.2](SPEC.md#52-time-stamp-tokens).

**Your own free time server.** [`contrib/own-tsa/own_tsa.py`](../contrib/own-tsa/own_tsa.py) (Python and
OpenSSL 3.5 or newer) makes a root certificate and an ML-DSA-65 time-stamping certificate (critical extended
key usage timeStamping), then answers RFC 3161 requests:

```sh
python3 contrib/own-tsa/own_tsa.py init ~/my-tsa --name "Example time server"
python3 contrib/own-tsa/own_tsa.py serve ~/my-tsa --port 3180
keyanchor countersign --pq ~/.ssh/id_mldsa44_ed25519 --file dist/app.tar.gz --tsa http://127.0.0.1:3180/
```

Hand `~/my-tsa/root.pem` to your verifiers and move `~/my-tsa/root.key` offline; `serve` needs only
`tsa.pem`, `tsa.key` and `tsa.json`. keyanchor sends plain `http://` only to the same computer: for other
computers, put the server behind HTTPS (any reverse proxy). In a test run on a Mac, making the certificates
took 0.13 s, a token from the server on the same computer about 8 ms and checking one about 15 ms; `init` and
`countersign` each took about 4.7 s, almost all of it the Bitcoin calendars. `openssl ts -reply` cannot sign
with ML-DSA (OpenSSL 3.5.10 and 4.1.0 stop with "signing not supported for this key type"), so the script
writes the token itself and lets `openssl pkeyutl` make the one signature.

**Privacy.** A time server sees the 32-byte statement address (the SHA-256 of the statement, never your
files) and when you asked, from your IP address. The address becomes public anyway when you publish
`.keyanchor/`.

**GitHub Action.** `trust-tsa:` takes PEM paths, one per line. Provisional passes like pending, with a
notice; `fail-on-pending: true` fails both. Tokens count only when the runner has OpenSSL 3.5 or newer;
otherwise the check says what Bitcoin says.

## How it works

`.keyanchor/statements/` holds content-addressed statements: canonical JSON named by its SHA-256, one
`.sig` file per required signature, one `.ots` OpenTimestamps proof. Commit it with your code; it is public
by design.

| Statement | Signed by | Says |
|---|---|---|
| `binding` | classical key **and** PQ key | this classical key's holder chose this PQ key |
| `rotation` | current PQ key **and** new PQ key | authority moves to the new key |
| `revocation` | the revoked PQ key | this key's authority ends here |
| `countersign` | the in-force PQ key | these SHA-256 digests of git trees and files are mine |

![Two keys sign the original binding. A later competing binding has a higher Bitcoin block number.](how-it-works.svg)

Verification follows the anchored key-chain model of [ERC-8373](https://eips.ethereum.org/EIPS/eip-8373)
(an Ethereum draft standard; keyanchor uses only its rules, nothing on Ethereum), adapted to SSH keys,
and orders everything by **Bitcoin block height** — never by self-declared dates, never by block header
times (those can go backwards):

1. Per classical key, the binding with the earliest anchor wins. Two in the same block: undecidable.
2. A rotation counts only if anchored after its predecessor and before that predecessor's revocation.
3. A countersignature counts only if its signer was in force at the countersignature's anchor block.
4. A binding that embeds a GitHub key snapshot must contain its classical key.

Byte-level format and the full algorithm: [Specification](SPEC.md).

## What it proves — and what it doesn't

- **Proves:** by Bitcoin block *h*, the holder of classical key K declared post-quantum key P (both
  signed), and the key in force vouched for exactly these SHA-256 digests.
- **Identity:** `--github` embeds your published key list in the signed, anchored statement, so the
  claim survives later key changes and GitHub itself. It is a snapshot *you* took; a signed commit or a
  `--claim dns=…` record you publish corroborates it.
- **Content:** files and tracked Git blobs are hashed with SHA-256. For submodules the manifest
  records the referenced Git commit ID. A tree match covers the tracked snapshot, including file
  modes and paths. It does not authenticate commit history or uncommitted changes.
- **Not proven:** that a person, not just a key, is who GitHub says; that your key was not stolen
  *before* you bound it. And it only protects you with verifiers that enforce these rules — that is why
  the spec is open and the tool is free.

## Trust and network

| What | Who | Note |
|---|---|---|
| Stamping | the 4 public OpenTimestamps calendars, or only the [calendar servers you name](#your-own-calendar-server) (`--calendar`, `KEYANCHOR_CALENDARS`) | asked in parallel; ≥ 2 must answer (1 if you name a single one); the hash you send is blinded with a random nonce |
| Upgrading, and `verify` for pending proofs | only `*.calendar.opentimestamps.org`, `*.calendar.eternitywall.com`, `*.calendar.catallaxy.com`, plus the calendar servers you name (same scheme, host and port) | a failing calendar is skipped, not fatal; `verify` keeps what it fetches in memory for that check, `--no-fetch` turns it off |
| Block headers | two Esplora APIs that must agree (default blockstream.info and mempool.space; `--explorer`, repeatable) | one lying or down explorer makes a check unverifiable, never passes a false anchor; for high stakes give only an Esplora server (for example electrs) on your own node (`--explorer http://localhost:3002/api`) |
| Offline | the block headers stored in `.keyanchor/headers/` or the bundle | `verify --offline`: proof-of-work at Bitcoin's difficulty, no network at all |
| Published keys | `api.github.com` / `github.com`, or the `--forge` host (`meta.sr.ht` for SourceHut) | only with `--github`, `--forge` or `--live-github` |
| GitLab job | `pypi.org` | installs the pinned keyanchor in the scheduled job |
| GitHub Action | `cdn.openbsd.org` | downloads the pinned, checksum-verified OpenSSH source |
| Time servers (optional) | the URLs you give with `--tsa` or `KEYANCHOR_TSA` | HTTPS, or http to this computer only; the server sees the 32-byte statement address and the time; a failure only warns |
| Time-stamp tokens | the certificates you give with `--trust-tsa` | checked by OpenSSL 3.5 or newer on your computer, no network; only ML-DSA and SLH-DSA signatures count |

Normal stamping sends the calendars a blinded digest. File contents stay local. Optional 1Password
backup sends the private-key file to your selected vault. Publishing the proof bundle shares its
statements, including any embedded GitHub snapshot, release filenames and Git refs.

Apple's Python: macOS's built-in `/usr/bin/python3` (LibreSSL) cannot use TLS 1.3, and its handshake with
`a.pool.opentimestamps.org` and `alice.btc.calendar.opentimestamps.org` fails. keyanchor skips that calendar,
the others cover it, and one line says so. Homebrew's Python (`brew install python`) completes that
handshake; the Homebrew install of keyanchor runs on Homebrew's Python.

**Release provenance.** The workflow for publishing PyPI releases is
[`.github/workflows/release.yml`](../.github/workflows/release.yml). It uses Trusted Publishing. Check the provenance on the PyPI file you download.
