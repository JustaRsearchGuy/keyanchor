<h1 align="center">
  <img src="docs/logo.svg" alt="" width="112"><br>
  keyanchor
</h1>

<p align="center">
  <b>Link your SSH key to a post-quantum key — before anyone can fake it.</b><br>
  A Bitcoin timestamp proves your new key came first.
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#start">Start</a> ·
  <a href="#verify-a-download">Verify a download</a> ·
  <a href="docs/GUIDE.md">User guide</a> ·
  <a href="docs/ROADMAP.md">Roadmap</a> ·
  <a href="docs/SPEC.md">Spec</a> ·
  <a href="SECURITY.md">Security</a>
</p>

<p align="center">
  <a href="https://github.com/JustaRsearchGuy/keyanchor/actions/workflows/ci.yml"><img src="https://github.com/JustaRsearchGuy/keyanchor/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-blue.svg" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/python%20deps-0-brightgreen.svg" alt="No Python package dependencies">
  <a href="https://github.com/JustaRsearchGuy/homebrew-tap"><img src="https://img.shields.io/badge/brew-JustaRsearchGuy%2Ftap%2Fkeyanchor-orange.svg" alt="Homebrew: brew install JustaRsearchGuy/tap/keyanchor"></a>
</p>

OpenSSH 10.6 (October 2026) added post-quantum keys, while GitHub and developer identities still run on
classical SSH keys.

Once quantum computers can break those old keys, a forger won't just sign code as you — they'll
sign a fake "here's my new post-quantum key" announcement too, and nobody can tell which one is real.

keyanchor fixes this while there's still time. Your old SSH key and a new post-quantum key both sign
a short hand-over, and its hash is timestamped in Bitcoin through [OpenTimestamps](https://opentimestamps.org).
A future forger can copy your old key, but they can't backdate a Bitcoin block — verifiers simply trust
whichever hand-over came first.

<p align="center">
  <img src="docs/how-it-works.svg" alt="Three steps: 1. Today you and your new post-quantum key sign a hand-over anchored in Bitcoin block 978,942. 2. Later a forger breaks your old key and anchors a fake hand-over in a much later block. 3. Anyone verifying compares both: the earliest block wins, trusting your post-quantum key and ignoring the forger's." width="880">
</p>

- **No Python package dependencies.** Standard library only (Python 3.9+; macOS's built-in `python3` is
  enough). It needs `git` and OpenSSH ≥ 10.6, see [Install](#install).
- **No home-made crypto.** Every signature is an OpenSSH SSHSIG, made and checked by OpenSSH's own `ssh-keygen`.
- **No SHA-1 trust.** Git trees are re-hashed file by file with SHA-256; verification never relies on git's SHA-1 ids.
- **No accounts, no server, no fees.** Public OpenTimestamps calendars pay the Bitcoin fee for everyone.

> [!IMPORTANT]
> **Alpha (0.2).** The format may still change before 1.0; any change bumps `schema`. The
> `mldsa44-ed25519` composite signature is an [IETF draft](https://datatracker.ietf.org/doc/draft-miller-sshm-mldsa44-ed25519-composite-sigs/)
> that OpenSSH enables by default since 10.6. Keys from its earlier experimental support (10.4–10.5) are
> rejected: OpenSSH 10.6+ cannot verify them.

> [!NOTE]
> **Nothing about you leaves your machine** except a blinded 32-byte hash sent to the timestamp
> calendars, reads of public Bitcoin block data from two block explorers (`verify`, `upgrade`), a lookup
> of your public SSH keys on GitHub or your `--forge` host (only with `--github`, `--forge` or
> `--live-github`), and, only with `backup --1password`, your encrypted key file sent to your own vault. No telemetry, no account, no keyanchor server.

## Install

```sh
brew install JustaRsearchGuy/tap/keyanchor openssh && brew unlink openssh
```

This installs keyanchor (and its short name `ka`) and **OpenSSH 10.6**, the first release with final
post-quantum keys. macOS still ships 10.5; `brew unlink openssh` keeps 10.6 next to your system `ssh`
instead of replacing it (or its Keychain options), and keyanchor finds it by itself.

| Platform | Status |
|---|---|
| macOS | ✅ supported and tested in CI; OpenSSH 10.6 from Homebrew as above |
| Linux | ✅ supported and tested in CI; needs OpenSSH ≥ 10.6 from your distribution or Homebrew on Linux (some distributions still ship 10.5). [Built from source](scripts/build-openssh.sh): put its folder first in `PATH` or set `KEYANCHOR_SSH_KEYGEN` |
| Windows | ⏳ not yet: Microsoft's OpenSSH for Windows is still older than 10.6. Use WSL (Linux on Windows) meanwhile; native support and Windows Hello are on the [roadmap](docs/ROADMAP.md) |

Without Homebrew: `pipx install keyanchor` (PyPI, with signed provenance), or run `bin/keyanchor` from a
checkout. You also need Python ≥ 3.9, `git` and OpenSSH ≥ 10.6.

<details>
<summary><b>Tab completion</b> (comes with Homebrew)</summary>

fish:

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

</details>

<details>
<summary><b>Uninstall</b></summary>

`brew uninstall keyanchor` (or `pipx uninstall keyanchor`). keyanchor never deletes your
keys: your post-quantum key in `~/.ssh`, its backup in your password manager and the `.keyanchor/`
proofs in your repositories stay. Delete them yourself only if you are sure; a published binding cannot
be recalled from Bitcoin, so revoke the key first (`keyanchor` → *Revoke my key*) if you stop using it.

</details>

## Start

```sh
keyanchor
```

Or the short name: `ka`.

The first time, it walks you through everything: your GitHub username, a new post-quantum key, the
backup, the Bitcoin timestamp. Afterwards the same command opens a menu: check your status, sign a
release, make a release bundle, back up your key, Touch ID and Finder right-click on a Mac, replace or revoke
your key. Arrow keys or numbers; `q` quits.

Keep a recoverable backup of the new private key and its passphrase; the menu offers one. Only the public
proof folder, `.keyanchor/`, belongs in Git. When the status says **waiting for Bitcoin**, come back in a few hours
and choose *Check my status* (or run `keyanchor upgrade`) to collect the Bitcoin proof. No wallet, no coins.
On GitHub, the Action can do that for you and open a pull request
([how](docs/GUIDE.md#fetch-the-bitcoin-proofs-automatically)).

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

## What the result means

| Result | What to do |
|---|---|
| Verified | The supplied proofs passed. Check the publisher’s fingerprint. |
| Pending | The Bitcoin proof is still pending. The publisher can run `keyanchor upgrade` later and share the updated bundle. |
| Unverifiable | keyanchor could not finish the check. Read the reason and retry when it is resolved. |
| Refuted | The evidence failed a check or does not cover this file. Do not accept the download as verified. |

## Learn more

[Use without the menu](docs/GUIDE.md#use-without-the-menu) · [Password managers](docs/GUIDE.md#use-with-your-password-manager) · [Touch ID](docs/GUIDE.md#touch-id-on-a-mac) · [Finder right-click](docs/GUIDE.md#right-click-in-finder) · [Sign a release](docs/GUIDE.md#ship-the-proof-with-your-releases) · [Freeze the commit history](docs/GUIDE.md#freeze-the-whole-commit-history) · [GitHub Action](docs/GUIDE.md#show-it-on-github) · [How the proof works](docs/GUIDE.md#how-it-works) · [What it proves](docs/GUIDE.md#what-it-proves--and-what-it-doesnt) · [Trust and network](docs/GUIDE.md#trust-and-network) · [Roadmap](docs/ROADMAP.md)

## Contributing

Bug reports, spec reviews and second implementations are very welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). Security issues: [SECURITY.md](SECURITY.md), please not as public
issues.

## License

Copyright 2026 JustaRsearchGuy. Licensed under [Apache-2.0](LICENSE); see [NOTICE](NOTICE).
