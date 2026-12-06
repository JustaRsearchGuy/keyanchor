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
| 5 | First real-world anchors and a 0.1.0 release | ✅ binding in block 978,942, v0.1.0 countersigned in block 978,999 |  |
| 6 | `pipx install keyanchor` from PyPI with signed provenance, `brew install JustaRsearchGuy/tap/keyanchor` | ✅ shipped with 0.1.0 |  |
| 7 | An independent second implementation that passes the same verdicts | ⏳ | [#11](https://github.com/JustaRsearchGuy/keyanchor/issues/11) |
| 8 | Drop-in browser verifier: drop a file, see who vouched for it (with an interactive "how it works" page) | ⏳ | [#12](https://github.com/JustaRsearchGuy/keyanchor/issues/12) |
| 9 | Optional extra timestamp from a post-quantum time server the user chooses | 💡 on demand | [#14](https://github.com/JustaRsearchGuy/keyanchor/issues/14) |
| 10 | Post-quantum key in hardware (Secure Enclave via `ssh-mldsa87-p384`, later security keys), moved there with *Replace my key* | 👀 waiting for an OpenSSH release | [#9](https://github.com/JustaRsearchGuy/keyanchor/issues/9) |
| 11 | Passwordless unlock on macOS: Touch ID, Apple Watch or login password instead of a passphrase | 📋 planned for 0.2.0 | [#2](https://github.com/JustaRsearchGuy/keyanchor/issues/2) |
| 12 | keyanchor for Mac: a small separate app combining 11, 16 and 17 (menu bar, drag and drop, Touch ID, notifications) on top of the same CLI | 💡 after 0.2.0, on demand | [#13](https://github.com/JustaRsearchGuy/keyanchor/issues/13) |
| 13 | Automatic Bitcoin proofs: the GitHub Action fetches finished proofs and opens a pull request | 📋 planned for 0.2.0 | [#4](https://github.com/JustaRsearchGuy/keyanchor/issues/4) |
| 14 | Two independent block explorers must agree before an anchor counts as verified | 📋 planned for 0.2.0 | [#5](https://github.com/JustaRsearchGuy/keyanchor/issues/5) |
| 15 | Offline Bitcoin check: stored block headers, proof-of-work verified without internet | 📋 **0.2.0 headline** | [#1](https://github.com/JustaRsearchGuy/keyanchor/issues/1) |
| 16 | Finder right-click on macOS: *Sign with keyanchor* and *Verify with keyanchor* on any file, Touch ID to sign | 📋 planned for 0.2.0 | [#3](https://github.com/JustaRsearchGuy/keyanchor/issues/3) |
| 17 | Shortcuts and Raycast actions: sign or verify a file from a keyboard shortcut | 📋 planned for 0.2.x | [#7](https://github.com/JustaRsearchGuy/keyanchor/issues/7) |
| 18 | Native Windows: once Microsoft's OpenSSH for Windows reaches 10.6, a Windows CI job, then Windows Hello unlock (the counterpart of 11) | 👀 waiting for OpenSSH 10.6 on Windows; WSL works meanwhile | [#10](https://github.com/JustaRsearchGuy/keyanchor/issues/10) |
| 19 | Freeze the whole history: one SHA-256 fingerprint over every commit, anchored once, checked by `verify` | 📋 planned for 0.2.0 | [#6](https://github.com/JustaRsearchGuy/keyanchor/issues/6) |
| 20 | Beyond GitHub: GitLab, Codeberg, Forgejo and Gitea (also self-hosted) as the place that vouches for your SSH key | 📋 planned for 0.2.x | [#8](https://github.com/JustaRsearchGuy/keyanchor/issues/8) |

Every open item has an issue: comment there, or add a 👍 to vote; *on demand* items are built when
people ask. [Milestones](https://github.com/JustaRsearchGuy/keyanchor/milestones) show what each release holds.

**0.2.0 order:** 15 (fully offline verification) first, then 11 (Touch ID), 16 (Finder right-click), 13
(automatic proofs), 14 (two explorers) and 19 (whole history). Offline checking comes first because it lets an
air-gapped machine verify a release end to end. 16 and 17 are thin layers over the same CLI: no second
implementation, the verdicts stay identical. A full Mac app (12) waits until users ask for more than these.

## 9. Post-quantum time server (optional, extra evidence)

Some organisations want a timestamp from a named authority next to the Bitcoin anchor, and want it
instantly instead of after a few hours. keyanchor would accept one from **any server the user picks** that
speaks the standards: RFC 3161 time-stamp tokens signed with ML-DSA as specified in RFC 9882.

- Shown as extra evidence ("also timestamped by … at …"), never used to decide which binding was first:
  a time server can backdate, Bitcoin cannot.
- Only post-quantum signed tokens count. Classical RSA or ECDSA time-stamps become forgeable on the same
  day as the keys keyanchor protects.
- keyanchor itself will not run a public time server: verifiers would have to trust its operator, which
  is weaker evidence than Bitcoin.

Public post-quantum time-stamp authorities are still rare; this item starts when a user needs it and a
trustworthy provider exists.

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
as reported with an end-to-end `ssh-keygen -Y sign` test in
[Secretive issue #889](https://github.com/maxgoedjen/secretive/issues/889) (community report, not yet
confirmed by Apple). An SSH agent holding such a key, with Touch ID per signature, would sign keyanchor
statements without the private key ever leaving the chip; keyanchor already signs through an agent
(`--pq key.pub`).

What keyanchor needs, once an OpenSSH release ships the type: accept `ssh-mldsa87-p384` as `pq_key` in
the spec (today only `ssh-mldsa44-ed25519`), with tests against real keys. Then *Replace my key*
(`keyanchor rotate`) hands the identity from the file key to the hardware key, anchored in Bitcoin like
every other step. A home-built firmware is not planned: a signing device without side-channel hardening
would be weaker than the passphrase-protected file it replaces.

## 11. Passwordless unlock on macOS

The post-quantum key stays an OpenSSH key file, encrypted with a long random passphrase nobody types:

- At key creation the passphrase is encrypted to a Secure Enclave key (CryptoKit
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
- The Secure Enclave key dies with the Mac, so setup still saves the key file and passphrase once in a
  password manager.

## 12. keyanchor for Mac

A small app, perhaps a menu-bar icon, on top of the item-11 helper: your identity and keys at a glance
(✔ in Bitcoin, ◷ waiting), and backup, *Replace my key* and *Revoke* as buttons behind Touch ID. Same files
and same commands underneath, so the command line keeps working.

It stays small on purpose: password managers will hold post-quantum keys too, so this app only does what
is specific to keyanchor. Hardware keys are supported once they exist (item 10); keyanchor does not make
its own. Starts when users ask for it; a signed, notarised Mac app also needs an Apple developer account.

## 13. Automatic Bitcoin proofs

A fresh timestamp is only a calendar's promise until `keyanchor upgrade` stores the Bitcoin proof, and
people forget to come back after a few hours. A scheduled mode of the GitHub Action will run the upgrade,
and when a proof is complete open a pull request with the updated `.keyanchor/` files to review and merge.

## 14. Two block explorers

`verify` asks one block explorer (default blockstream.info) for the block headers behind each anchor; a
lying explorer could mislead it. It will ask two independent ones (for example blockstream.info and
mempool.space) and count an anchor only when both return the same Merkle root. Pointing `--explorer` at
your own Bitcoin node stays the strongest option.

## 15. Offline Bitcoin check

`verify --offline` checks signatures, keys and files, but reports the Bitcoin part as "not checked". With
the 80-byte header of each anchoring block stored next to the proof (in `.keyanchor/` and in release
bundles), it can check the Bitcoin part without internet as well:

- the proof leads to the header's Merkle root, exactly as online;
- the header carries real proof-of-work: its hash is below the target it declares;
- that target matches Bitcoin's actual difficulty at that height, from a small table of difficulty
  checkpoints shipped with keyanchor (one entry per two-week adjustment period, a few kilobytes).

Faking that means mining a real Bitcoin block at full difficulty for every forged anchor. It is reported
as "proof-of-work checked offline", a notch below an online check, which also confirms the block is part
of the chain everyone follows.

## 19. Freeze the whole history

Today a countersignature covers file contents: tagged trees and release files, re-hashed with SHA-256. All
tags can be signed at once (see the [guide](GUIDE.md#sign-every-earlier-release-at-once)), but the commit
history itself is not covered, and signing thousands of commits one by one would be slow and large.

A new item kind will cover it in one small statement: a SHA-256 Merkle root over every commit reachable from
a ref, where each commit's leaf hashes its metadata (author, committer, message, parents' leaves) together
with the SHA-256 manifest of its tree. Git's SHA-1 ids are never what is signed. `verify --history REF`
recomputes the root and reports the first commit that no longer matches.

Like every anchor it proves "this history existed by block *h*", never an earlier date: Bitcoin cannot be
backdated in either direction. What it adds is that nobody can later rewrite the past without detection,
even with SHA-1 collisions or a key broken after the anchor.

## 20. Beyond GitHub

Only one step of keyanchor uses GitHub: at `init --github USER`, it downloads USER's public SSH keys from
GitHub (commit-signing keys from `api.github.com`, login keys from `github.com/USER.keys`) and checks
that the SSH key being bound is listed there. Everything else (signatures, Bitcoin anchors, verification)
does not depend on where the code is hosted.

| Host | Public key list | Status |
|---|---|---|
| GitHub | `github.com/USER.keys` | ✅ today |
| GitLab, also self-hosted | `gitlab.com/USER.keys`, same format | 📋 |
| Codeberg, Forgejo, Gitea, also self-hosted | `codeberg.org/USER.keys`, same format | 📋 same code as GitLab |
| Own SSH server (bare repositories) | none | ✅ today with `--classical`: no host check; publish your fingerprint yourself |
| ngit (Nostr) | Nostr keys, not SSH keys | 💡 a separate design, on demand |

Planned: `init --forge https://codeberg.org/USER` (any of these hosts, at any address). The binding records
it as a new `forge` entry next to `github` in `identity` (SPEC §3), with the host, user, URL and the keys
found. Verifiers check it the same way as `github`; older verifiers ignore the new entry and still check
the signatures and the Bitcoin anchor.

## Not planned

| Idea | Why not |
|---|---|
| Ethereum (or another proof-of-stake chain) instead of Bitcoin | its history is finalised by validator signatures, which quantum computers will break; it also costs fees |
| Classical (RSA/ECDSA) time-stamp authorities as an anchor | their signatures are forgeable after Q-Day, so they could be backdated |
| A keyanchor-run public time server | verifiers would have to trust the operator; an always-on service for a solo maintainer |
| `curl … \| sh` installer | a security tool should not teach piping scripts from the internet into a shell; use Homebrew or pipx |
