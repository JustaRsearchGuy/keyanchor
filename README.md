<p align="center">
  <img src="docs/banner.svg" alt="keyanchor: Link your SSH key to a post-quantum key — before anyone can fake it. A Bitcoin timestamp proves your new key came first." width="880">
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#verify-a-download">Verify a download</a> ·
  <a href="docs/GUIDE.md">User guide</a> ·
  <a href="SECURITY.md">Security</a>
</p>

<p align="center">
  <a href="https://github.com/JustaRsearchGuy/keyanchor/actions/workflows/ci.yml"><img src="https://github.com/JustaRsearchGuy/keyanchor/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/JustaRsearchGuy/keyanchor/actions/workflows/keyanchor.yml"><img src="https://github.com/JustaRsearchGuy/keyanchor/actions/workflows/keyanchor.yml/badge.svg" alt="keyanchor: this repository's own proofs, checked on every push"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0"></a>
</p>

## Install

```sh
brew install JustaRsearchGuy/tap/keyanchor openssh && brew unlink openssh
```

macOS still ships OpenSSH 10.5; `brew unlink openssh` keeps 10.6 next to your system `ssh`, and keyanchor
finds it by itself. Linux works the same with Homebrew on Linux, or with OpenSSH ≥ 10.6 from your
distribution and `pipx install keyanchor`. Windows: use WSL for now.
[Platforms, tab completion, uninstall](docs/GUIDE.md#install-details).

To update: `brew upgrade keyanchor`, or `pipx upgrade keyanchor` if you installed it with pipx.

## Start

```sh
keyanchor
```

Or the short name: `ka`. The first time, it walks you through everything: your GitHub username, a new
post-quantum key, the backup, the Bitcoin timestamp. Afterwards the same command opens a menu: status,
sign a release, back up, Touch ID, replace or revoke your key.

When the status says **waiting for Bitcoin**, come back in a few hours and choose *Check my status*. No
wallet, no coins. Keep a backup of the new private key and its passphrase; only the public proof folder,
`.keyanchor/`, belongs in Git.

<p align="center">
  <img src="docs/showcase.svg" alt="Terminal: keyanchor verify --ref v0.2.0 passes for the real release (quantum-safe, proven since Bitcoin block 978,942); a mirror copy of v0.2.0 with one added line in scripts/brew-formula.sh is refuted" width="720">
</p>

## Why

Once quantum computers break today's SSH keys, a forger can sign a fake "here's my new post-quantum key"
announcement as you, and nobody can tell which one is real. keyanchor has your old key and a new
post-quantum key both sign a short hand-over now, and timestamps its hash in Bitcoin through
[OpenTimestamps](https://opentimestamps.org). Nobody can backdate a Bitcoin block: verifiers trust the
hand-over that came first.

<p align="center">
  <img src="docs/fingerprint.svg" alt="After Q-Day a forger can produce a valid-looking key fingerprint, but it is forged. This project's post-quantum key is anchored in Bitcoin block 978,942 and does not change." width="880">
</p>

<p align="center">
  <img src="docs/how-it-works.svg" alt="Three steps: 1. Today you and your new post-quantum key sign a hand-over anchored in Bitcoin block 978,942. 2. Later a forger breaks your old key and anchors a fake hand-over in a much later block. 3. Anyone verifying compares both: the earliest block wins, trusting your post-quantum key and ignoring the forger's." width="880">
</p>

- **No dependencies, no home-made crypto.** Python standard library only; every signature is an OpenSSH
  SSHSIG made and checked by `ssh-keygen`; Git trees are re-hashed with SHA-256, never trusting SHA-1.
- **No account, no server, no fees.** Public OpenTimestamps calendars pay the Bitcoin fee for everyone.
- **Nothing about you leaves your machine** except a blinded 32-byte hash; the opt-in exceptions are in
  [Trust and network](docs/GUIDE.md#trust-and-network).

> [!IMPORTANT]
> **Alpha (0.2).** The format may still change before 1.0; any change bumps `schema`.

## What it supports

✅ works today · 🔜 coming in 0.3 · ⏳ waiting on others · ❌ not supported

**Where your SSH key is published** (keyanchor records it as your identity):

| Host | Status | How |
|---|:-:|---|
| GitHub | ✅ | `--github YOUR_USERNAME` |
| GitLab (gitlab.com or your own server) | ✅ | `--forge https://gitlab.com/YOUR_USERNAME` |
| Codeberg | ✅ | `--forge https://codeberg.org/YOUR_USERNAME` |
| Forgejo and Gitea (any server) | ✅ | `--forge https://HOST/YOUR_USERNAME` |
| No host at all | ✅ | `--classical ~/.ssh/id_ed25519`; the binding then names no published identity |
| Bitbucket, SourceHut | ❌ | not yet |

**Computers and keys:**

| What | Status |
|---|:-:|
| macOS, Linux | ✅ |
| Windows | ⏳ use WSL until Windows ships OpenSSH 10.6 |
| Your current SSH key: Ed25519, ECDSA, RSA, hardware security keys (`sk-`) | ✅ |
| Post-quantum key: ML-DSA-44 + Ed25519 (OpenSSH 10.6) | ✅ |
| Post-quantum key inside hardware (ML-DSA-87 + P-384) | ⏳ waiting for an OpenSSH release |

**Timestamps: who you have to trust, and how fast:**

| Source | Speed | Status | Who you trust |
|---|---|:-:|---|
| Public OpenTimestamps calendars, into Bitcoin | 1 to 3 hours | ✅ default, free | nobody: the proof is checked against Bitcoin |
| Block data from two explorers that must agree, or your own Bitcoin node | seconds | ✅ | nobody when it is your own node |
| Offline, from block headers stored with the proof | instant | ✅ | nobody: proof-of-work is checked |
| Your own calendar server, into Bitcoin | as often as you send transactions | 🔜 | nobody: still Bitcoin |
| A post-quantum time server you choose, for example your company's own | under 1 second | 🔜 | that server, and only if you opt in; Bitcoin still decides any dispute |

**Where things are stored:**

| What | Where | Share it? |
|---|---|---|
| Proof folder `.keyanchor/`: statements, signatures, Bitcoin proofs, block headers | your repository | yes, commit it |
| Post-quantum private key | `~/.ssh/id_mldsa44_ed25519`, locked by a passphrase or Touch ID | never; back it up with `keyanchor backup` (password manager, folder or USB stick, 1Password) |
| Your current SSH key | where it already is: ssh-agent, 1Password or `~/.ssh` | unchanged |
| Proof for a release | `keyanchor-bundle.json`, attached to the release | yes |
| Proof for a single file | `FILE.keyanchor` next to the file (Finder right-click) | yes, send it with the file |

**Ways to check:** command line ✅ · GitHub Action with badge ✅ · Finder right-click on macOS ✅ · page in the browser 🔜

## Verify a download

Download the release file and its proof bundle into the same folder. Replace `app.tar.gz` below with the file you downloaded. You need keyanchor and the publisher’s expected
SSH key fingerprint from a source you already trust. You do not need a private key or a Git clone.

```sh
keyanchor verify --bundle keyanchor-bundle.json --file app.tar.gz
```

Require ✔ on the *Checked* line for your file. Then compare the *GitHub key* `SHA256:` fingerprint in the
Identity section with the one you trust. If the result lists more than one Identity, keyanchor cannot
show which one vouched for the file: do not rely on it. A bundle can leave out older proofs, so keep
proofs you trusted before and compare.
To verify a Git tag’s file tree instead, run `keyanchor verify --ref v1.0` in the checkout.

| Result | What it means for you |
|---|---|
| **verified** | The proofs hold. Compare the publisher's fingerprint, then use the file. |
| **pending** | Bitcoin hasn't confirmed it yet. Ask the publisher for an updated bundle in a few hours. |
| **unverifiable** | The check couldn't finish. Read the reason and try again. |
| **refuted** | Forged, tampered with, or not covered. Don't use it. |

## Learn more

**Use:** [User guide](docs/GUIDE.md) · [Sign a release](docs/GUIDE.md#ship-the-proof-with-your-releases) · [GitHub Action](docs/GUIDE.md#show-it-on-github)<br>
**Understand:** [How it works](docs/GUIDE.md#how-it-works) · [What it proves](docs/GUIDE.md#what-it-proves--and-what-it-doesnt) · [Specification](docs/SPEC.md)<br>
**Project:** [Roadmap](docs/ROADMAP.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

Found a bug or a hole in the spec? Open an issue. Security problems go to [SECURITY.md](SECURITY.md), not to
public issues.

## License

Copyright 2026 JustaRsearchGuy. Licensed under [Apache-2.0](LICENSE); see [NOTICE](NOTICE).
