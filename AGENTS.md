# AGENTS.md — keyanchor

Instructions for coding agents (and humans in a hurry). Design and guarantees: `README.md`; wire format and
verification algorithm: `docs/SPEC.md`; workflow: `CONTRIBUTING.md`.

## Hard rules
- **Python ≥ 3.9 standard library only.** No runtime dependencies, ever.
- **No cryptography of our own.** Signatures go through the system `ssh-keygen -Y` (OpenSSH SSHSIG);
  hashing through `hashlib`. Never add a signature or KEM implementation.
- **Order is block height.** Authority decisions use the anchoring Bitcoin block height only; `created_at`
  and block header times are informational.
- **Format is a contract.** Any change to statement bytes, signature namespaces, file layout or the tree
  manifest needs a new `schema` / manifest version, a `docs/SPEC.md` update and a test.
- **Verification never crashes on input.** Hostile or malformed store content must end as `refuted` or
  `unverifiable`, never as a traceback.
- Every new verification rule or edge case gets a test in `tests/`.

## Layout
`keyanchor/canon.py` canonical JSON · `ots.py` OpenTimestamps (parse/serialize/stamp/upgrade/verify) ·
`ssh.py` ssh-keygen wrapper · `gitmanifest.py` SHA-256 tree manifest · `store.py` on-disk statements and
field validation · `verify.py` chain resolution and content checks · `keys.py` finds local keys (agents,
1Password, ~/.ssh) and matches them to GitHub · `render.py` what people see (terminal,
Markdown, JSON) · `cli.py` commands. `action.yml` + `scripts/action-verify.sh` (`mode: upgrade`: `scripts/action-upgrade.sh`): the GitHub Action;
`scripts/build-openssh.sh`: pinned post-quantum `ssh-keygen` for CI; `scripts/demo.sh` + `scripts/ansi2svg.py`
regenerate the user-guide screenshot `docs/demo.svg` from a real run; `scripts/showcase.sh` records the README's
animated `docs/showcase.svg` (verify this repo's real v0.2.0, then a tampered mirror). Runner from a checkout: `bin/keyanchor`.
README art: `scripts/banner-svg.py`, `scripts/fingerprint-svg.py`, `scripts/diagram-svg.py` each print one
`docs/*.svg` (pure CSS animation, still under reduced motion).

## Test
`python3 -m unittest discover -s tests -t .` — flow tests need `ssh-keygen` with final `mldsa44-ed25519`
keys (OpenSSH ≥ 10.6) and skip without it; CI builds OpenSSH 10.6p2 so they always run there.
