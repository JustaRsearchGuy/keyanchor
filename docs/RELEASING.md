# Releasing keyanchor

Every release is signed twice: PyPI attests that GitHub Actions built it from this repository, and
keyanchor itself countersigns it with the maintainer's post-quantum key, anchored in Bitcoin.

## Once

1. **PyPI account** with two-factor authentication.
2. **Trusted publisher on PyPI** (Account → Publishing → *Add a new pending publisher*):
   project `keyanchor`, owner `JustaRsearchGuy`, repository `keyanchor`, workflow `release.yml`,
   environment `pypi`. No token is created or stored anywhere.
3. **GitHub environment `pypi`** (repository Settings → Environments → New environment), with yourself as
   *required reviewer*: every upload then waits for your click.
4. **Homebrew tap**: an empty public repository `JustaRsearchGuy/homebrew-tap`, with the alias
   `Aliases/ka` → `../Formula/keyanchor.rb` (`mkdir Aliases && ln -s ../Formula/keyanchor.rb Aliases/ka`),
   so `brew install JustaRsearchGuy/tap/ka` installs the same formula.

## Each release

1. Bump `__version__` in `keyanchor/__init__.py`, move `## Unreleased` in `CHANGELOG.md` under the new
   version, commit.
2. Tag and countersign the release with the post-quantum key, then wait for Bitcoin:
   ```sh
   git tag -s vX.Y.Z -m "keyanchor X.Y.Z" && git push origin vX.Y.Z
   keyanchor countersign --pq ~/.ssh/id_mldsa44_ed25519 --ref vX.Y.Z
   keyanchor upgrade          # a few hours later, until nothing is pending
   git commit -m "keyanchor: countersign vX.Y.Z" .keyanchor && git push
   ```
3. Publish the GitHub release for the tag and attach the proof: `keyanchor bundle` →
   `gh release create vX.Y.Z keyanchor-bundle.json --notes-from-tag`. Publishing starts
   `release.yml`; approve the `pypi` environment when GitHub asks.
4. Homebrew: `bash scripts/brew-formula.sh vX.Y.Z > ../homebrew-tap/Formula/keyanchor.rb`, commit and
   push the tap, then check `brew install JustaRsearchGuy/tap/keyanchor` and `ka --version`.
5. Check: `pipx install keyanchor` works and the PyPI release page shows *Provenance* for each file.
