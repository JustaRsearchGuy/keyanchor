# Releasing keyanchor

The keyanchor countersignature below covers the tagged Git tree. PyPI build provenance identifies the publishing workflow. To cover a downloadable artifact with keyanchor, pass that exact file to countersign using `--file`.

## Once

1. **PyPI account** with two-factor authentication.
2. **Trusted publisher on PyPI** (Account → Publishing → *Add a new pending publisher*):
   project `keyanchor`, owner `JustaRsearchGuy`, repository `keyanchor`, workflow `release.yml`,
   environment `pypi`. No token is created or stored anywhere. The owner is the **GitHub** name, spelled
   exactly as in the repository URL, not the PyPI username; a mismatch fails with `invalid-publisher`.
3. **GitHub environment `pypi`** (repository Settings → Environments → New environment), with yourself as
   *required reviewer*: every upload then waits for your click.
4. **Homebrew tap**: a public repository `JustaRsearchGuy/homebrew-tap` holding `Formula/keyanchor.rb`.
   Install with the full name `JustaRsearchGuy/tap/keyanchor`: Homebrew asks users to trust third-party
   formulae by their canonical name, so an alias such as `tap/ka` fails on a first install.

## Each release

Replace every `vX.Y.Z` below with the new version (for example `v0.1.2`) before pasting;
`bin/keyanchor --version` shows the version in the checkout.

1. Bump `__version__` in `keyanchor/__init__.py`, move `## Unreleased` in `CHANGELOG.md` under the new
   version, commit.
2. Tag and countersign the release with the post-quantum key:
   ```sh
   git tag -s vX.Y.Z -m "keyanchor X.Y.Z" && git push origin vX.Y.Z
   keyanchor countersign --pq ~/.ssh/id_mldsa44_ed25519 --ref vX.Y.Z
   ```
   A few hours later, once Bitcoin has confirmed it (run `upgrade` again until nothing is pending):
   ```sh
   keyanchor upgrade
   git add .keyanchor && git commit --only .keyanchor -m "keyanchor: countersign vX.Y.Z" && git push
   ```
3. Run `keyanchor bundle` and check the bundle before publishing:
   `keyanchor verify --bundle keyanchor-bundle.json --ref vX.Y.Z`. Require exit code 0.
   Then run `gh release create vX.Y.Z keyanchor-bundle.json --notes-from-tag`.
   Publishing starts `release.yml`. Approve the `pypi` environment when GitHub asks.
4. Homebrew: `bash scripts/brew-formula.sh vX.Y.Z > ../homebrew-tap/Formula/keyanchor.rb`, commit and
   push the tap, then check `brew install JustaRsearchGuy/tap/keyanchor` and `ka --version`.
5. Check: `pipx install keyanchor` works and the PyPI release page shows *Provenance* for each file.
6. GitHub Marketplace: on the release page, *Edit* → *Publish this Action to the GitHub Marketplace*,
   categories Security and Continuous integration. The Marketplace reads `action.yml` from the tag, so its
   `description` must already be under 125 characters when you tag.

## Website

The one-page site lives in `site/` (`src/` by hand; `build.py` adds the version, GitHub stars from 50 on,
and the binding fingerprint). Preview with `python3 site/build.py && python3 -m http.server -d site/dist`.

Once, in Cloudflare → Workers & Pages → Create → Pages → connect `JustaRsearchGuy/keyanchor`:
build command `python3 site/build.py`, output directory `site/dist`, production branch `main`. Free plan;
enable nothing else. It deploys to `<project>.pages.dev`; add the custom domain once it is bought.
Pushes to `main` rebuild it; after a release, *Retry deployment* refreshes the stars and version.
