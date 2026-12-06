# User guide

[Quick start](../README.md#start) · [Verify a download](../README.md#verify-a-download)

## Use without the menu

Every step is also a plain command, for scripts and CI. In the repository you publish:

**1. Once:** bind your current key to a new post-quantum key. keyanchor asks for the new key's passphrase
and finds the key GitHub knows as you, in your ssh-agent, 1Password or `~/.ssh`.

```sh
keyanchor init --github YOUR_GITHUB_USERNAME --gen-pq ~/.ssh/id_mldsa44_ed25519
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

Keys appear as the same `SHA256:` fingerprints that `ssh-keygen -l` and GitHub's key settings show, so
you can compare them by eye. Colours appear in a terminal; `NO_COLOR` turns them off. `--format json`
gives scripts the same rows; `--details` adds the per-statement technical report.

| Exit | Meaning |
|---|---|
| `0` | verified |
| `1` | refuted — a signature, proof or rule failed, or nothing covers the content you asked about |
| `2` | unverifiable (offline, explorer unreachable, an undecidable tie) or usage error |
| `3` | pending — waiting for Bitcoin; run `keyanchor upgrade` |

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

The **new post-quantum key** defaults to a passphrase-protected file. A password manager is optional.
With a connected 1Password CLI, `keyanchor backup` uploads the file as a Document. Save the
passphrase separately in the item. Manual mode prints instructions; you must copy the file yourself.

For approval on each use through OpenSSH, load the new key into an agent from OpenSSH 10.6 or newer
(with Homebrew: `/opt/homebrew/opt/openssh/bin/ssh-agent` and `/opt/homebrew/opt/openssh/bin/ssh-add -c`;
macOS's built-in agent cannot hold this key type) and give keyanchor the public file via
`--pq ~/.ssh/id_mldsa44_ed25519.pub`. `-c` needs an `ssh-askpass` program to show the prompt.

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
change an old release without detection. The full commit history (not only tags) is
[roadmap item 19](ROADMAP.md#19-freeze-the-whole-history).

## Show it on GitHub

Add the action to your repository and every push gets a ✅/❌ check with a summary table on the run page:

```yaml
# .github/workflows/keyanchor.yml
name: keyanchor
on: [push]
jobs:
  verify:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - uses: JustaRsearchGuy/keyanchor@v0.1.1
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
release (build time varies) because runner images do not ship one yet. That build checks Ed25519 SSH
keys only, so the action currently supports bindings made with an Ed25519 key.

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
| Stamping | the 4 public OpenTimestamps calendars | ≥ 2 must answer; the hash you send is blinded with a random nonce |
| Upgrading | only `*.calendar.opentimestamps.org`, `*.calendar.eternitywall.com`, `*.calendar.catallaxy.com` | a failing calendar is skipped, not fatal |
| Block headers | one Esplora API (`--explorer`, default blockstream.info) | a lying explorer can mislead you; for high stakes point `--explorer` at an Esplora server (for example electrs) on your own node (`http://localhost` allowed) |
| GitHub keys | `api.github.com` / `github.com` | only with `--github` or `--live-github` |
| GitHub Action | `cdn.openbsd.org` | downloads the pinned, checksum-verified OpenSSH source |

Normal stamping sends the calendars a blinded digest. File contents stay local. Optional 1Password
backup sends the private-key file to your selected vault. Publishing the proof bundle shares its
statements, including any embedded GitHub snapshot, release filenames and Git refs.

Known quirk: macOS's system Python (LibreSSL) cannot complete TLS with `a.pool.opentimestamps.org`; the
other calendars cover it, so you only see a warning.

**Release provenance.** The workflow for publishing PyPI releases is
[`.github/workflows/release.yml`](../.github/workflows/release.yml). It uses Trusted Publishing. Check the provenance on the PyPI file you download.
