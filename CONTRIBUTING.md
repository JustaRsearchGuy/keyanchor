# Contributing

Thanks for helping. The most valuable contributions right now, in order:

1. **Breaking it.** Stores, proofs or key sequences that make `verify` reach a wrong verdict.
2. **Spec review.** Ambiguities or holes in [docs/SPEC.md](docs/SPEC.md).
3. **Second implementations** (Go, Rust, JS) that reach the same verdicts — the spec is the contract.
4. Fixes and documentation.

Report security findings privately using [the security policy](SECURITY.md). Open an issue before large changes so we can agree on the approach.

## Ground rules

- **No Python package dependencies**: Python ≥ 3.9 standard library only.
- **No cryptography of our own.** Signatures go through the system `ssh-keygen -Y`.
- **Format changes are versioned.** Anything that changes statement bytes, namespaces, store layout or the
  tree manifest needs a new `schema`/manifest version, a SPEC update and tests.
- **Every verification rule or edge case gets a test.** Verification must never crash on hostile input.
- Keep it small and readable; clarity beats cleverness here.

## Development

```sh
git clone https://github.com/JustaRsearchGuy/keyanchor && cd keyanchor
python3 -m unittest discover -s tests -t .
bin/keyanchor --help
```

The end-to-end tests need `ssh-keygen` with final `mldsa44-ed25519` keys (OpenSSH ≥ 10.6) and skip without
it. CI builds OpenSSH 10.6p2 from source, so they always run there. Locally:
`export PATH="$(bash scripts/build-openssh.sh /tmp):$PATH"` (about a minute, checksum-verified).

The terminal screenshot `docs/demo.svg` in the user guide comes from a real run: regenerate it with
`bash scripts/demo.sh` when the output changes.

Commits follow [Conventional Commits](https://www.conventionalcommits.org) (`fix: …`, `feat: …`).
User-visible changes go into `CHANGELOG.md` under `Unreleased` in the same pull request.

By contributing you agree that your contribution is licensed under the [Apache-2.0](LICENSE) license.
