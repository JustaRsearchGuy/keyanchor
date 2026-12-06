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
