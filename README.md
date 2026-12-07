<p align="center">
  <img src="docs/banner.svg" alt="keyanchor: Link your SSH key to a post-quantum key — before anyone can fake it. A Bitcoin timestamp proves your new key came first." width="880">
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#verify-a-download">Verify a download</a> ·
  <a href="https://justarsearchguy.github.io/keyanchor/?repo=JustaRsearchGuy/keyanchor">Check live</a> ·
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

## Check any repository

Open the **[check page](https://justarsearchguy.github.io/keyanchor/)**, type `owner/repo` (GitHub, GitLab or
Codeberg) and press Check. It verifies the project's proofs in your browser and links each one to its Bitcoin
transaction. Nothing is uploaded. [Try it on keyanchor itself](https://justarsearchguy.github.io/keyanchor/?repo=JustaRsearchGuy/keyanchor).

<p align="center">
  <a href="https://justarsearchguy.github.io/keyanchor/?repo=JustaRsearchGuy/keyanchor"><img src="docs/check-page.png" alt="The check page for JustaRsearchGuy/keyanchor: proof loaded from GitHub, 6 signatures valid, 6 Bitcoin blocks confirmed by two explorers, verdict Verified; the key binding in block 978,942 and releases v0.1.0 to v0.3.0, each with links to its Bitcoin transaction and block" width="760"></a>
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
> **Alpha (0.3).** The format may still change before 1.0; any change bumps `schema`.

## What it supports

| Area | Supported |
|---|---|
| Identity | GitHub, GitLab, Codeberg, Forgejo, Gitea (also self-hosted), or none |
| Systems | macOS, Linux; Windows through WSL |
| SSH keys | Ed25519, ECDSA, RSA, hardware keys (`sk-`) |
| Post-quantum key | ML-DSA-44 + Ed25519 (OpenSSH 10.6) |
| Checking | command line, GitHub Action, Finder right-click, [web page](https://justarsearchguy.github.io/keyanchor/) |
| Not yet | Bitbucket, SourceHut, native Windows, post-quantum key in hardware |

| Timestamp | Time | You trust |
|---|---|---|
| Bitcoin through the public calendars (default) | 1 to 3 hours | nobody |
| Bitcoin through your own calendar server | your schedule | nobody |
| A post-quantum time server you choose | under 1 second | that server, until Bitcoin confirms |

| What | Where |
|---|---|
| Proofs | `.keyanchor/` in your repository; commit it |
| Post-quantum private key | `~/.ssh/id_mldsa44_ed25519`; never share it, back it up with `keyanchor backup` |
| Release proof | `keyanchor-bundle.json`, attached to the release |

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
| **provisional** | A time server you chose to trust (`--trust-tsa`) vouches for it; Bitcoin hasn't confirmed it yet. |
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
