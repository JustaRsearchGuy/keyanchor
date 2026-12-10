# Roadmap

One rule guides every item: **Bitcoin decides who was first.** Anything else may add evidence, never
replace it, because only Bitcoin's history cannot be rewritten by whoever runs a server or holds a
signing key.

| # | Step | Status | Issue |
|:-:|---|:-:|:-:|
| 1 | Bind a classical SSH key to a post-quantum key, anchored in Bitcoin | ✅ |  |
| 2 | Countersign git trees and release files with SHA-256, never SHA-1 | ✅ |  |
| 3 | Rotation and revocation of post-quantum keys | ✅ |  |
| 4 | Readable `verify`, ✅/❌ GitHub Action with a job summary | ✅ |  |
| 4b | Release bundles: verify a download without the repository | ✅ |  |
| 4c | Guided setup and menu (`keyanchor` / `ka`), shell completions | ✅ |  |
| 5 | First real-world anchors and a 0.1.0 release | ✅ binding in block 978,942; v0.1.0 countersigned in block 978,999, v0.1.1 in block 979,031 |  |
| 6 | `pipx install keyanchor` from PyPI with signed provenance, `brew install JustaRsearchGuy/tap/keyanchor` | ✅ shipped with 0.1.0 |  |
| 7 | An independent second implementation that passes the same verdicts | ✅ 0.3.0: the JavaScript verifier (`js/`), written from the spec, passes all 33 test vectors; implementations by other authors welcome | [#11](https://github.com/JustaRsearchGuy/keyanchor/issues/11) |
| 8 | Drop-in browser verifier: drop a file, see who vouched for it (with an interactive "how it works" page) | ✅ 0.3.0: [check page](https://justarsearchguy.github.io/keyanchor/) for `owner/repo` or a dropped file | [#12](https://github.com/JustaRsearchGuy/keyanchor/issues/12) |
| 9 | Optional extra timestamp from a post-quantum time server the user chooses | ✅ 0.3.0: `--tsa`, `verify --trust-tsa`, provisional until Bitcoin; own server in `contrib/own-tsa` | [#14](https://github.com/JustaRsearchGuy/keyanchor/issues/14) |
| 10 | Post-quantum key in hardware: `keyanchor-mac` keeps an `ssh-mldsa87-p384` key in the Mac's Secure Enclave with its own signer (Touch ID and a notification for every use, the prompt names the app that asks, no other app needed); any SSH agent that holds a supported key works too, and other tools can use keyanchor's key through the standard agent protocol; security keys for Macs without a Secure Enclave and for Linux, once devices hold the key type; moved there with *Replace my key* | 👀 waiting for an OpenSSH release | [#9](https://github.com/JustaRsearchGuy/keyanchor/issues/9) |
| 11 | Passwordless unlock on macOS: Touch ID, Apple Watch or login password instead of a passphrase | ✅ 0.2.0: `keyanchor unlock on` | [#2](https://github.com/JustaRsearchGuy/keyanchor/issues/2) |
| 12 | keyanchor for Mac (`keyanchor-mac`, a standalone Homebrew cask): a small app combining 10, 11, 16 and 17 (menu bar, drag and drop, Touch ID, notifications, the hardware key signer, one-click setup of `ssh`, git signing and shells for the shared key), on top of the same CLI | 💡 starts with the OpenSSH release of `ssh-mldsa87-p384` | [#13](https://github.com/JustaRsearchGuy/keyanchor/issues/13) |
| 13 | Automatic Bitcoin proofs: the GitHub Action fetches finished proofs and opens a pull request | ✅ 0.2.0: the Action's `mode: upgrade` | [#4](https://github.com/JustaRsearchGuy/keyanchor/issues/4) |
| 14 | Two independent block explorers must agree before an anchor counts as verified | ✅ 0.2.0: blockstream.info and mempool.space by default | [#5](https://github.com/JustaRsearchGuy/keyanchor/issues/5) |
| 15 | Offline Bitcoin check: stored block headers, proof-of-work verified without internet | ✅ 0.2.0: `verify --offline` | [#1](https://github.com/JustaRsearchGuy/keyanchor/issues/1) |
| 16 | Finder right-click on macOS: *Sign with keyanchor* and *Verify with keyanchor* on any file, Touch ID to sign | ✅ 0.2.0: `keyanchor finder on` | [#3](https://github.com/JustaRsearchGuy/keyanchor/issues/3) |
| 17 | Shortcuts and Raycast actions: sign or verify a file from a keyboard shortcut | 💡 on demand | [#7](https://github.com/JustaRsearchGuy/keyanchor/issues/7) |
| 18 | Native Windows: once Microsoft's OpenSSH for Windows reaches 10.6, a Windows CI job, then Windows Hello unlock (the counterpart of 11) | 👀 waiting for OpenSSH 10.6 on Windows; WSL works meanwhile | [#10](https://github.com/JustaRsearchGuy/keyanchor/issues/10) |
| 19 | Freeze the whole history: one SHA-256 fingerprint over every commit, anchored once, checked by `verify` | ✅ 0.2.0: `countersign --history` / `verify --history` | [#6](https://github.com/JustaRsearchGuy/keyanchor/issues/6) |
| 20 | Beyond GitHub: GitLab, Codeberg, Forgejo and Gitea (also self-hosted) as the place that vouches for your SSH key | ✅ 0.2.0: `init --forge https://HOST/YOUR_USERNAME` | [#8](https://github.com/JustaRsearchGuy/keyanchor/issues/8) |
| 21 | `verify` fetches finished Bitcoin proofs itself, so a downloaded bundle does not stay pending until its publisher updates it | ✅ 0.3.0: `verify` asks the calendars, `--no-fetch` |  |
| 22 | Faster stamping: ask the calendars in parallel; warn when Python cannot reach all of them | ✅ 0.3.0 |  |
| 23 | Fast anchor: your own Bitcoin transaction instead of the free calendars, about 10 minutes for a small fee | ✅ 0.3.0: your own calendar server with `--calendar` sends the transactions |  |
| 24 | Setup adds the automation: one question writes the check and proof workflows, finished proofs stored without a pull request (`auto-commit`) | ✅ 0.4.0: asked by the setup, also in the menu |  |
| 25 | Automation beyond GitHub: a GitLab CI template; test the Action on Codeberg/Forgejo Actions | ✅ 0.4.0: `.gitlab-ci.yml` written by the setup; the Action runs on Forgejo's runner (local run; 👀 Codeberg's own runners untested) |  |
| 26 | More identity hosts: SourceHut and Launchpad (both publish users' SSH keys) | ✅ 0.4.0: `init --forge https://sr.ht/~YOU` or `https://launchpad.net/~YOU` |  |
| 27 | Quantum-safe Touch ID unlock: lock the passphrase with ML-KEM-768 in the Secure Enclave (macOS 26+), together with today's P-256; say plainly in GUIDE and SECURITY.md what older macOS gets | ✅ 0.4.0: lock version 2; `keyanchor unlock on` moves an older lock |  |
| 28 | Pending requests window in `keyanchor-mac`: every signing request waiting for Touch ID, with the asking app, approve or deny | 💡 with 12, on demand |  |
| 29 | Agent forwarding: use the shared key on a remote server over `ssh -A`, every use approved on the Mac | 💡 with 12, on demand |  |
| 30 | OpenSSH certificates for the shared key (companies that sign user keys with a CA) | 💡 with 12, on demand |  |
| 31 | Translations of `keyanchor-mac` and the guided setup | 💡 with 12, on demand |  |
| 32 | Update notice in `keyanchor-mac`: shows when a newer version exists; updating stays with Homebrew | 💡 with 12, on demand |  |

Every open item has an issue: comment there, or add a 👍 to vote; *on demand* items are built when
people ask. [Milestones](https://github.com/JustaRsearchGuy/keyanchor/milestones) show what each release holds.

**0.2.0** (released 2026-12-06) brought 11 (Touch ID), 13 (automatic proofs), 14 (two explorers), 15 (fully offline
verification), 16 (Finder right-click), 19 (whole history) and 20 (beyond GitHub). 16 and 17 are thin
layers over the same CLI: no second implementation, the verdicts stay identical. The Mac app (12) starts
with the hardware key (10), once OpenSSH releases `ssh-mldsa87-p384`.

**0.3.0** (released 2026-12-07) brought 7 (JavaScript verifier), 8 (check page), 9 (time servers you trust), 21
(`verify` fetches finished proofs), 22 (faster stamping) and 23 (your own calendar server).

**0.4.0** (released 2026-12-10) brought 24 (setup adds the automation, `auto-commit`), 25 (GitLab job), 26 (SourceHut and Launchpad)
and 27 (post-quantum Touch ID lock).

## At a glance: today and later

| | Today | Later |
|---|---|---|
| What it is | Proof of handover: "my old key passes to this post-quantum key", timestamped in Bitcoin | same, plus its own holder for the post-quantum key |
| Post-quantum key | ✔ `mldsa44-ed25519`, a passphrase-protected file | ✔ also `ssh-mldsa87-p384` inside the Secure Enclave (10) |
| Touch ID / Apple Watch | ✔ unlocks the key file's passphrase (11) | ✔ per signature with the key in the chip (10); quantum-safe lock (27) |
| Notification on every key use | ✘ | ✔ `keyanchor-mac` (10, 12) |
| Shows which app asks for a signature | ✘ | ✔ named in the Touch ID prompt (10) |
| Security keys (YubiKey and others) | ✔ as the classical key (`sk-` keys) | ✔ the post-quantum key too, once devices support it (10) |
| Keys held by other apps | ✔ any SSH agent | ✔ |
| Lets other tools use its key (`ssh`, git signing) | ✘ | ✔ optional, standard agent protocol (10) |
| Sets up `ssh`, git signing and shells for the key | ✘ | ✔ one click in `keyanchor-mac` (12) |
| Bitcoin decides who was first | ✔ | ✔ |
| Replace and revoke keys, with proof | ✔ | ✔ also onto the chip key (10) |
| Release and git-history signatures | ✔ `countersign` | ✔ |
| Verify: CLI, GitHub Action, browser page, JavaScript | ✔ also on Forgejo's runner; proofs also collected by a GitLab job (25) | ✔ |
| Identity hosts | ✔ GitHub, GitLab, Codeberg, Forgejo, Gitea, SourceHut, Launchpad | ✔ |
| Mac app | Finder right-click and Touch ID helper (11, 16) | ✔ `keyanchor-mac` cask (12) |
| Linux | ✔ | ✔; native Windows once its OpenSSH reaches 10.6 (18) |

## 9. Post-quantum time server (optional, extra evidence)

Some organisations want a timestamp from a named authority next to the Bitcoin anchor, and want it
instantly instead of after a few hours. keyanchor accepts one from **any server the user picks** that
speaks the standards: RFC 3161 time-stamp tokens signed with ML-DSA or SLH-DSA (`--tsa URL`).

- A verifier counts a token only when they trust its server (`verify --trust-tsa ROOT.pem`). The result is
  then *provisional* until Bitcoin confirms, and only where no order of key events depends on it
  (SPEC §5.2): a time server can backdate, Bitcoin cannot.
- Once the Bitcoin proof exists, the token is extra evidence ("also timestamped by … at …").
- Only post-quantum signed tokens count. Classical RSA or ECDSA time-stamps become forgeable on the same
  day as the keys keyanchor protects.
- keyanchor itself does not run a public time server: verifiers would have to trust its operator.
  `contrib/own-tsa` lets a company or a person run their own, free.

Public post-quantum time-stamp authorities are still rare. Once an officially supervised provider (for
example a qualified trust service provider on an EU trusted list) issues post-quantum tokens, it works the
same way, with no change to keyanchor.

## 10. Post-quantum key on a hardware device

Today the post-quantum key is a passphrase-protected file (`~/.ssh/id_mldsa44_ed25519`), backed up in a
password manager. That is acceptable because it signs rarely: the binding, rotations and releases.

No device can hold OpenSSH's `ssh-mldsa44-ed25519` key (December 2026):

| Device | Status |
|---|---|
| YubiKey 6 (public beta) | ML-DSA for PIV certificates; OpenSSH cannot use it for SSH keys yet. Older YubiKeys cannot be updated |
| Apple Secure Enclave (macOS/iOS 26) | ML-DSA-65/87 only; no ML-DSA-44 and no Ed25519, so not this hybrid key |
| Nitrokey 3, SoloKeys Solo 2 | no OpenSSH `ssh-mldsa44-ed25519` support yet |

**The likely first path is the Mac's Secure Enclave.** OpenSSH's development tree added a second hybrid
on 2026-12-05, `ssh-mldsa87-p384` (ML-DSA-87 + ECDSA P-384, not yet released, off by default). Both halves
fit the Secure Enclave on Apple silicon: ML-DSA-87 through CryptoKit, and P-384 through the `SecKey` API,
as reported with an end-to-end `ssh-keygen -Y sign` test in a public community report (2026-12-05, not yet
confirmed by Apple).

**How keyanchor does it, on its own.** `keyanchor-mac` (item 12) brings a small signer: it holds both halves
of the key in the Secure Enclave and asks for Touch ID once per signature. The prompt names the program that
asks ("*git* wants to sign with your keyanchor key"), so a program you did not start cannot get a signature
unnoticed, and every use also shows a notification. By default it starts only while keyanchor signs
(binding, rotation, release countersignatures) and exits afterwards. `ssh-keygen` still makes every
signature through it, so keyanchor keeps no cryptography of its own, and the private key never leaves the
chip. No other app is needed.

Macs without a Secure Enclave, and Linux, use a security key instead, once a device holds
`ssh-mldsa87-p384` or `ssh-mldsa44-ed25519` (table above): the same agent path, nothing keyanchor-specific.

**Third parties, both ways, nothing vendor-specific:**

- keyanchor signs with a key held by **any** SSH agent (a password manager, another key app, a hardware
  key's agent): point `--pq key.pub` at the public key and the agent's socket at `SSH_AUTH_SOCK`.
- Other tools can use the key held by `keyanchor-mac` the same way, if you switch that on: the signer then
  keeps running and speaks the standard SSH agent protocol, so anything that signs through an SSH agent
  (git commit signing, `ssh`, `ssh-keygen -Y`) can use it, with Touch ID for each use. `keyanchor-mac` then
  offers to set up `ssh`, git commit signing and the shells (zsh, bash, fish) to use it, showing each change
  before it writes it.

What keyanchor needs, once an OpenSSH release ships the type: accept `ssh-mldsa87-p384` as `pq_key` in
the spec (today only `ssh-mldsa44-ed25519`), with tests against real keys. Then *Replace my key*
(`keyanchor rotate`) hands the identity from the file key to the hardware key, anchored in Bitcoin like
every other step. A home-built firmware is not planned: a signing device without side-channel hardening
would be weaker than the passphrase-protected file it replaces.

## 11. Passwordless unlock on macOS

The post-quantum key stays an OpenSSH key file, encrypted with a long random passphrase nobody types:

- When turned on (`keyanchor unlock on`, or the menu's *Touch ID unlock*), a new random passphrase is
  encrypted to a Secure Enclave key (CryptoKit
  `SecureEnclave.P256.KeyAgreement`: ECDH with a one-off key, HKDF, AES-GCM). The Secure Enclave key
  requires user presence (`.userPresence`: Touch ID, Apple Watch or the login password) and never leaves
  the Mac. P-256 is classical, which is fine here: the wrapped passphrase never leaves the Mac and is never
  published, so there is nothing for a future quantum attacker to collect; what is published stays
  post-quantum signed and Bitcoin-anchored.
- To sign, keyanchor calls `ssh-keygen -Y sign` as today, with `SSH_ASKPASS_REQUIRE=force` and a small
  Swift helper as `SSH_ASKPASS`. The helper asks for presence, decrypts the passphrase and hands it to
  `ssh-keygen`, which signs and exits. No `ssh-agent`, so no decrypted key stays in memory.
- Only Apple frameworks and OpenSSH do cryptography; no Apple developer account or Keychain entitlement
  is needed. Homebrew builds the helper; other installs keep the passphrase prompt.
- The Secure Enclave key dies with the Mac. Any existing backup (key file + old passphrase) stays valid,
  because re-encrypting changes the file's wrapping, not the key; backups stay the user's choice.

## 12. keyanchor for Mac

A small app, perhaps a menu-bar icon, on top of the item-11 helper: your identity and keys at a glance
(✔ in Bitcoin, ◷ waiting), and backup, *Replace my key* and *Revoke* as buttons behind Touch ID. Same files
and same commands underneath, so the command line keeps working.

**Hardware key signer** (item 10): the app keeps the post-quantum key in the Secure Enclave, shows which key
is in force, and answers signing requests like `ssh-agent` does, with Touch ID for each use, so keyanchor
and any other tool that signs through an SSH agent can use the key without it ever leaving the chip. Until
OpenSSH releases `ssh-mldsa87-p384`, the file key with Touch ID unlock (items 11 and 27) stays the way.

It stays small on purpose: it holds keyanchor's post-quantum key, not passwords or every SSH key you own.
Other key apps and password managers keep working next to it (item 10, third parties). A signed, notarised
Mac app needs an Apple developer account.

**How it ships:** an optional add-on, not a plugin and not a replacement. `keyanchor` (the command line, with
the Touch ID helper and Finder actions) stays the core that everyone installs. The Mac app is a standalone
Homebrew cask (`brew install --cask JustaRsearchGuy/tap/keyanchor-mac`, a project of its own) that needs no
other app and drives the same files and commands, so everything done in the app also works on the command
line and on Linux, and verdicts stay identical.

## 13. Automatic Bitcoin proofs

A fresh timestamp is only a calendar's promise until `keyanchor upgrade` stores the Bitcoin proof, and
people forget to come back after a few hours. The GitHub Action's `mode: upgrade`, run on a schedule,
does it for them: when a proof is finished it commits the updated `.keyanchor/` files to the branch
`keyanchor/bitcoin-proofs` and opens a pull request to review and merge. An open pull request is updated,
never duplicated; proofs still waiting and unreachable calendars give a warning, not a failed run.
Setup: [user guide](GUIDE.md#fetch-the-bitcoin-proofs-automatically). ✅ 0.2.0.

## 14. Two block explorers

`verify` asks two independent block explorers (blockstream.info and mempool.space) for the block behind each
anchor and counts an anchor only when both return the same Merkle root; a disagreement or a missing answer
makes the check unverifiable, never verified. Giving `--explorer` your own Esplora server (for example
electrs on your own node) uses just that one and stays the strongest option. ✅ 0.2.0.

## 15. Offline Bitcoin check

`keyanchor upgrade` stores the 80-byte header of each anchoring block next to the proof (in
`.keyanchor/headers/` and in release bundles), so `verify --offline` checks the Bitcoin part without
internet as well:

- the proof leads to the header's Merkle root, exactly as online;
- the header carries real proof-of-work: its hash is below the target it declares;
- that target matches Bitcoin's actual difficulty at that height, from a small table shipped with
  keyanchor (`keyanchor/difficulty.py`, one entry per two-week period, built from two block explorers).

Faking that means mining a real Bitcoin block at full difficulty for every forged anchor. It is reported
as "proof-of-work checked offline", a notch below an online check, which also confirms the block is part
of the chain everyone follows. Two limits follow from a header not containing its height (SPEC §5.1):
blocks from before keyanchor existed are never accepted offline (their difficulty was far lower), and
when the result depends on the order of several key events (two bindings, a rotation, a revocation),
`verify --offline` says so and leaves that order to an online check.

## 16. Finder right-click on macOS

`keyanchor finder on` installs two Quick Actions, *Sign with keyanchor* and *Verify with keyanchor*, for any
file in Finder (also in the menu: *Finder right-click*). Sign countersigns the file with your post-quantum
key (Touch ID when it is on, otherwise a passphrase dialog), stamps it, and writes `FILE.keyanchor` next to
it: a bundle with your key chain and this file's signature only. Choosing Sign again after Bitcoin confirms
updates that proof without signing again. Verify runs `keyanchor verify --bundle FILE.keyanchor --file FILE`
and shows the verdict as a notification, or as an alert when the file is changed, the proof forged or the
check cannot run. A thin layer over the same commands, so the verdicts are the CLI's. `keyanchor finder off`
removes both actions. ✅ 0.2.0.

## 19. Freeze the whole history

`keyanchor countersign --history REF` covers every commit reachable from a ref in one small item. Each
commit's leaf is the SHA-256 of its headers (author, committer, dates, signatures, encoding), its message,
the SHA-256 manifest of its tree and its parents' leaves. Like git's own ids this forms a hash chain, so the
tip's leaf covers the whole history, but it rests on SHA-256 only: git's SHA-1 ids are never signed. The same
content in a SHA-256 repository gives the same digest. Commits are read as stored; `git replace` and grafts
are ignored, and shallow clones are refused.

`keyanchor verify --history REF` rehashes the history. New commits on top keep it verified: the signed tip
only has to be REF or an ancestor of it. Any change below the signed tip is refuted, and verify names the
first changed commit. For that, the item also carries 12 hex digits of every commit's leaf (about 12 kB per
thousand commits); they only point at the change and never decide the result. Details:
[SPEC §3.2 and §7.1](SPEC.md#32-commit-history-keyanchor-commit-v1).

Like every anchor it proves "this history existed by block *h*", never an earlier date: Bitcoin cannot be
backdated in either direction. What it adds is that nobody can later rewrite the past without detection,
even with SHA-1 collisions or a key broken after the anchor. ✅ 0.2.0.

## 20. Beyond GitHub

Only one step of keyanchor uses GitHub: at `init --github USER`, it downloads USER's public SSH keys from
GitHub (commit-signing keys from `api.github.com`, login keys from `github.com/USER.keys`) and checks
that the SSH key being bound is listed there. Everything else (signatures, Bitcoin anchors, verification)
does not depend on where the code is hosted.

| Host | Public key list | Status |
|---|---|---|
| GitHub | `github.com/USER.keys` | ✅ |
| GitLab, also self-hosted | `gitlab.com/USER.keys`, same format | ✅ 0.2.0 |
| Codeberg, Forgejo, Gitea, also self-hosted | `codeberg.org/USER.keys`, same format | ✅ 0.2.0 |
| Own SSH server (bare repositories) | none | ✅ with `--classical`: no host check; publish your fingerprint yourself |
| ngit (Nostr) | Nostr keys, not SSH keys | 💡 a separate design, on demand |

`init --forge https://codeberg.org/USER` (any of these hosts, at any address) records the host's key list as
a `forge` entry next to `github` in `identity` (SPEC §3), with the host, user, URL and the keys found.
Verifiers check it the same way as `github`; older verifiers ignore the new entry and still check the
signatures and the Bitcoin anchor.

## 21. Fetch finished proofs while verifying

A fresh timestamp is a calendar's promise for the first hours. Before, a recipient saw *pending* until the
publisher ran `keyanchor upgrade` (or merged the automatic pull request of item 13) and published again.
Now `verify` asks the calendars for the finished proof itself, uses it for that check only and never writes
it anywhere; the output asks the publisher to store it with `keyanchor upgrade`. `--no-fetch` turns it off.
✅ 0.3.0.

## 22. Faster stamping

`stamp` asked the four calendars one after another, longer when one hung. It now asks them in parallel and
still keeps every answer, because more calendars make the proof more robust. Apple's built-in Python 3.9
cannot open a TLS 1.3 connection, so it loses a calendar; keyanchor now says so in one line and suggests
Homebrew's Python. ✅ 0.3.0.

## 23. Fast anchor

The free calendars bundle many timestamps into one Bitcoin transaction, which is why a proof takes 1 to 3
hours. Users with a Bitcoin wallet could send their own transaction instead: about 10 minutes to the first
block, for a fee of a few cents at today's rates. The result is a normal OpenTimestamps proof, so verifiers
do not change and Bitcoin still decides. keyanchor would drive the user's wallet as an outside tool, the
way it drives `ssh-keygen`, and never hold coins itself. Possible today with the official calendar software:
[your own calendar server](GUIDE.md#your-own-calendar-server) and `--calendar`.

## 24. Setup adds the automation

The guided setup asks once, when the repository is on GitHub, and writes `.github/workflows/keyanchor.yml`
(a check on every push, with a badge) and `keyanchor-upgrade.yml` (collects finished Bitcoin proofs), pinned to
the installed version. The Action option `auto-commit` stores finished proofs directly instead of opening a
pull request; it needs write permission for the workflow, so it stays a choice. The menu has the same item
for people who skipped it. ✅ 0.4.0.

## 25. Automation beyond GitHub

Signing, stamping and collecting proofs work the same on every host; only the automation was GitHub-only.
On GitLab the setup writes a ready `.gitlab-ci.yml` with a scheduled job (`keyanchor upgrade`, then commit); the
schedule and the access token are settings in GitLab that keyanchor cannot make, so the setup prints the steps.
✅ 0.4.0; the job ran on gitlab.com's own runners (2026-12-10): it fetched a finished proof, committed and pushed
it. Forgejo Actions (Codeberg, self-hosted Forgejo): the Action ran on forgejo-runner 13.3 (a local runner)
for the check and for the proof job; it needs its full address in `uses:`, see the
[guide](GUIDE.md#automation-on-gitlab). A run on Codeberg's own runners, and a proof commit pushed to a Forgejo
server, are still to be tested.

## 26. More identity hosts

Which hosts publish a user's SSH keys as a plain list (checked 2026-12-07):

| Host | Key list | keyanchor |
|---|---|---|
| GitHub | `github.com/USER.keys` | ✅ `--github` |
| GitLab (gitlab.com and self-hosted, e.g. salsa.debian.org, gitlab.freedesktop.org) | `HOST/USER.keys` | ✅ `--forge` |
| Codeberg, Forgejo, Gitea | `HOST/USER.keys` | ✅ `--forge` |
| Gogs | `HOST/USER.keys`, same format (read in Gogs' source; try.gogs.io answers, no public user with keys seen) | ✅ `--forge`, not run against a real key |
| SourceHut | `meta.sr.ht/~USER.keys` | ✅ 0.4.0: `--forge https://sr.ht/~USER` |
| Launchpad | `launchpad.net/~USER/+sshkeys` | ✅ 0.4.0: `--forge https://launchpad.net/~USER` |
| Bitbucket, Gitee, Pagure | no public key list | not possible without an account login |

## 27. Touch ID unlock and quantum computers

The post-quantum key file is encrypted with its passphrase (AES-256 in OpenSSH's key format), which quantum
computers do not break in practice. With Touch ID unlock on (item 11), the `keyanchor-unlock` helper keeps that
passphrase locked by a Secure Enclave **P-256** key, a classical key: someone who has a copy of the disk **and** a
working quantum computer could in theory unlock the passphrase without the user.

macOS 26 added post-quantum keys inside the Secure Enclave (CryptoKit `SecureEnclave.MLKEM768`). The helper
locks the passphrase with both, ML-KEM-768 and P-256, so breaking one is not enough (lock version 2). On macOS
before 26 it stays P-256 only, and the guide and SECURITY.md say so: there, Touch ID is convenience, and keeping
the passphrase only is the strongest choice. Item 10 (the post-quantum signing key itself in hardware) stays
separate. ✅ 0.4.0.

## 28–32. Key holder extras in `keyanchor-mac`

Once other tools can use the key held by `keyanchor-mac` (item 10, opt-in), the app grows the parts a general
key holder needs, each built when people ask for it:

- **28. Pending requests:** a window listing every signing request that waits for Touch ID, with the app that
  asks, so a burst of requests is visible and can be denied in one place.
- **29. Agent forwarding:** `ssh -A` to a server lets that server ask the Mac for a signature; each use still
  needs Touch ID on the Mac and names the server it came from.
- **30. OpenSSH certificates:** a company CA can sign the shared key; the app stores the certificate next to
  the key and offers both to `ssh`.
- **31. Translations:** the app and the guided setup in more languages, starting with German.
- **32. Update notice:** the app checks the public release list and says when a newer version exists. It
  never downloads or installs anything itself; `brew upgrade` does.

None of this changes keyanchor's proofs or the verdicts of `verify`.

## Not planned yet

Not on the list today, for the reasons below. Any of them can come back if the reasons change.

| Idea | Why not now |
|---|---|
| Ethereum (or another proof-of-stake chain) instead of Bitcoin | its history is finalised by validator signatures, which quantum computers will break; it also costs fees |
| Classical (RSA/ECDSA) time-stamp authorities as an anchor | their signatures are forgeable after Q-Day, so they could be backdated |
| A keyanchor-run public time server | verifiers would have to trust the operator; an always-on service for a solo maintainer |
| `curl … \| sh` installer | a security tool should not teach piping scripts from the internet into a shell; use Homebrew or pipx |
