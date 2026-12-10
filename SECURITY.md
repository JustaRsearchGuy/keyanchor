# Security policy

keyanchor exists to make a security claim, so flaws in it matter more than features.

## Reporting

Please report vulnerabilities privately through
[GitHub private vulnerability reporting](https://github.com/JustaRsearchGuy/keyanchor/security/advisories/new),
not as public issues. Include what you can: affected version or commit, a store or proof that triggers
it, and the verdict you expected versus the one you got.

You can expect an acknowledgement within 7 days. Fixes ship in a release with an advisory crediting you,
unless you prefer otherwise.

## In scope

- A verifier accepting something it should refute: a forged or backdated binding, a countersignature by a
  key not in force, a proof that does not commit to the claimed block, content that does not match.
- A verifier crashing or hanging on store or proof content (it must end as refuted or unverifiable).
- Anything that makes `stamp`/`upgrade` contact hosts outside the documented ones or leak more than the
  blinded digest.
- Spec ambiguities that let two implementations reach different verdicts.

## Out of scope

- Breaking ML-DSA, Ed25519, SHA-256 or Bitcoin itself, or bugs in OpenSSH — report those upstream.
- A compromised machine at signing time, a lying `--explorer` you chose (documented trust), and
  denial of service by public calendars.
- Incomplete proof sets: a verifier can evaluate only the bindings and revocations it receives. Compare
  the signer fingerprint and previously trusted proofs when accepting a release from a new source.

## Touch ID unlock (macOS)

With `keyanchor unlock on`, the post-quantum key file gets a long random passphrase. The `keyanchor-unlock`
helper keeps it locked by keys in this Mac's Secure Enclave and gives it to `ssh-keygen` only after Touch ID,
Apple Watch or the login password. The lock never leaves the Mac and is never published; published
statements stay post-quantum signed and Bitcoin-anchored whichever lock you use.

- **Lock version 2 (macOS 26 or later):** ML-KEM-768 and P-256 together, both keys in the Secure Enclave.
  Both shared secrets go into the AES-GCM key, so breaking P-256 with a quantum computer is not enough.
- **Lock version 1 (before macOS 26):** P-256 only. Someone with a copy of the disk and a working quantum
  computer could in theory get the passphrase without you. There, Touch ID is a convenience, and keeping
  the passphrase only is the strongest choice.
- `keyanchor unlock status` shows the version. On macOS 26 or later, `keyanchor unlock on` moves a version 1
  lock to version 2 and gives the key file a new random passphrase. Older copies of the lock and the key
  file (Time Machine, other backups) keep their old protection.
- The Touch ID prompt says what is signed and which program asked, for example "started from Terminal".
  These words come from ssh-keygen's arguments and from program and app names, which a hostile program
  can choose. They help you notice; they prove nothing.
- Each signing with Touch ID shows a notification ("keyanchor key used: …"). It is best effort: with
  notifications off or denied, signing still works and nothing is shown.

Please report as a vulnerability: the helper giving out the passphrase without a Touch ID prompt, or a
version 2 lock that opens with only one of its two keys.

## Supported versions

Security fixes go into the newest release only. Check yours with `keyanchor --version` and compare it with
the [latest release](https://github.com/JustaRsearchGuy/keyanchor/releases/latest). To update:

```sh
brew upgrade keyanchor
```

or, if you installed it with pipx:

```sh
pipx upgrade keyanchor
```
