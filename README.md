<h1 align="center">
  <img src="docs/logo.svg" alt="" width="112"><br>
  keyanchor
</h1>

<p align="center">
  <b>Link your current SSH key to a post-quantum successor, so people can verify which key you chose if your old key is ever compromised.</b><br>
  Quantum computers will be able to forge today's SSH keys; a Bitcoin timestamp proves your choice came first.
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

keyanchor makes your current SSH key (Ed25519, the one GitHub knows) sign a statement naming a hybrid
post-quantum key (ML-DSA-44 + Ed25519), and timestamps that statement in Bitcoin through
[OpenTimestamps](https://opentimestamps.org). When a quantum computer eventually derives your Ed25519
private key, the forger can sign anything — except a statement that is *older* than yours. Verifiers trust
the earliest anchored binding, and from then on only your post-quantum key.

<p align="center">
  <img src="docs/how-it-works.svg" alt="You anchor 'K hands over to P' in Bitcoin block 978,942. Later a forger who obtained K anchors 'K hands over to F' in a much later block. A verifier compares both valid proofs: the earlier block wins, so it trusts P and ignores F." width="900">
</p>

- **No Python package dependencies.** Standard library only (Python 3.9+; macOS's built-in `python3` is
  enough). It needs `git` and OpenSSH ≥ 10.6, see [Install](#install).
- **No home-made crypto.** Every signature is OpenSSH SSHSIG made and checked by your system `ssh-keygen`.
- **No SHA-1 trust.** Git trees are re-hashed file by file with SHA-256; git's SHA-1 ids are never what is signed.
- **No accounts, no server, no fees.** Public OpenTimestamps calendars pay the Bitcoin fee for everyone.

> [!IMPORTANT]
> **Alpha (0.1).** The format may still change before 1.0; any change bumps `schema`. The
> `mldsa44-ed25519` composite signature is an [IETF draft](https://datatracker.ietf.org/doc/draft-miller-sshm-mldsa44-ed25519-composite-sigs/)
> that OpenSSH enables by default since 10.6. Keys from its earlier experimental support (10.4–10.5) are
> rejected: OpenSSH 10.6+ cannot verify them.

> [!NOTE]
> **Nothing about you leaves your machine** except a blinded 32-byte hash sent to the timestamp
> calendars, reads of public Bitcoin block headers during `verify`, and (only with `--github`) a
> lookup of your public GitHub keys. No telemetry, no account, no keyanchor server.

## Install

```sh
brew install JustaRsearchGuy/tap/keyanchor      # also installs the short name: ka
brew install openssh && brew unlink openssh    # OpenSSH 10.6, next to the system one
```

keyanchor needs **OpenSSH ≥ 10.6**, the first release with final post-quantum keys. macOS still ships
10.5; the second line installs 10.6 without replacing your system `ssh` (and its Keychain options), and
keyanchor finds it by itself. On Linux, use your distribution's OpenSSH once it reaches 10.6.

Without Homebrew: `pipx install keyanchor` (PyPI, with signed provenance), or run
`bin/keyanchor` from a checkout. Python ≥ 3.9 and `git`, nothing else.

**Tab completion** comes with Homebrew. Otherwise, for commands and flags:

```sh
keyanchor completions fish | tee ~/.config/fish/completions/{keyanchor,ka}.fish >/dev/null   # fish
echo 'eval "$(keyanchor completions zsh)"' >> ~/.zshrc     # zsh (after compinit)
echo 'eval "$(keyanchor completions bash)"' >> ~/.bashrc   # bash
```

**Uninstall:** `brew uninstall keyanchor` (or `pipx uninstall keyanchor`). keyanchor never deletes your
keys: your post-quantum key in `~/.ssh`, its backup in your password manager and the `.keyanchor/`
proofs in your repositories stay. Delete them yourself only if you are sure; a published binding cannot
be recalled from Bitcoin, so revoke the key first (`keyanchor` → Revoke) if you stop using it.

## Start

```sh
keyanchor      # or the short name: ka
```

The first time, it walks you through everything: your GitHub username, a new post-quantum key, the
backup, the Bitcoin timestamp. Afterwards the same command opens a menu: check your status, sign a
release, make a release bundle, back up, replace or revoke your key. Arrow keys or numbers; `q` quits.

Keep a recoverable backup of the new private key and its passphrase; the menu offers one. Only the public
proof folder, `.keyanchor/`, belongs in Git. When the status says **pending**, come back in a few hours
and choose *Check my status* (or run `keyanchor upgrade`) to collect the Bitcoin proof. No wallet, no coins.

## Verify a download

Download the release file and its proof bundle into the same folder. Replace `app.tar.gz` below with the file you downloaded. You need keyanchor and the publisher’s expected
SSH key fingerprint from a source you already trust. You do not need a private key or a Git clone.

```sh
keyanchor verify --bundle keyanchor-bundle.json --file app.tar.gz
```

Require a verified file result. If the bundle contains several identities, a green file result alone
does not identify the publisher. Check which binding the matching countersignature references and
compare its original SSH key fingerprint with the one you trust.
A bundle can omit an earlier binding or revocation. Keep previously trusted proofs for comparison.
To verify a Git tag’s file tree instead, run `keyanchor verify --ref v1.0` in the checkout.

## What the result means

| Result | What to do |
|---|---|
| Verified | The supplied proofs passed. Check the publisher’s fingerprint. |
| Pending | The Bitcoin proof is still pending. The publisher can run `keyanchor upgrade` later and share the updated bundle. |
| Unverifiable | Keyanchor could not finish the check. Read the reason and retry when it is resolved. |
| Refuted | The evidence failed a check or does not cover this file. Do not accept the download as verified. |

## Learn more

[Use without the menu](docs/GUIDE.md#use-without-the-menu) · [Password managers](docs/GUIDE.md#use-with-your-password-manager) · [Sign a release](docs/GUIDE.md#ship-the-proof-with-your-releases) · [GitHub Action](docs/GUIDE.md#show-it-on-github) · [How the proof works](docs/GUIDE.md#how-it-works) · [What it proves](docs/GUIDE.md#what-it-proves--and-what-it-doesnt) · [Trust and network](docs/GUIDE.md#trust-and-network) · [Roadmap](docs/ROADMAP.md)

## Contributing

Bug reports, spec reviews and second implementations are very welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). Security issues: [SECURITY.md](SECURITY.md), please not as public
issues.

## License

Copyright 2026 JustaRsearchGuy. Licensed under [Apache-2.0](LICENSE); see [NOTICE](NOTICE).
