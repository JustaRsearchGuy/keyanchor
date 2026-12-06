#!/bin/bash
# Prints the Homebrew formula for a published release tag, for the JustaRsearchGuy/homebrew-tap repo:
#   bash scripts/brew-formula.sh v0.1.0 > ../homebrew-tap/Formula/keyanchor.rb
# OpenSSH is deliberately not a dependency: Homebrew would link its `ssh` in front of the system one and
# break macOS Keychain options in ~/.ssh/config. keyanchor finds an unlinked Homebrew OpenSSH by itself.
set -euo pipefail
tag="${1:?usage: brew-formula.sh vX.Y.Z}"
url="https://github.com/JustaRsearchGuy/keyanchor/archive/refs/tags/${tag}.tar.gz"
sha=$(curl -fsSL "$url" | shasum -a 256 | cut -d' ' -f1)

cat <<RUBY
class Keyanchor < Formula
  desc "Bind your SSH identity key to a post-quantum key, anchored in Bitcoin"
  homepage "https://github.com/JustaRsearchGuy/keyanchor"
  url "${url}"
  sha256 "${sha}"
  license "Apache-2.0"

  depends_on "python@3.13"

  def install
    libexec.install "keyanchor"
    (bin/"keyanchor").write <<~SH
      #!/bin/bash
      export PYTHONPATH="#{libexec}\${PYTHONPATH:+:\$PYTHONPATH}"
      exec "#{Formula["python@3.13"].opt_bin}/python3.13" -m keyanchor "\$@"
    SH
    chmod 0755, bin/"keyanchor"  # Pathname#write creates 0644; completions below run it
    bin.install_symlink bin/"keyanchor" => "ka"  # short name, same program
    # Tab completion for both names (bash loads per command name; fish too).
    (bash_completion/"keyanchor").write Utils.safe_popen_read(bin/"keyanchor", "completions", "bash")
    bash_completion.install_symlink bash_completion/"keyanchor" => "ka"
    fish = Utils.safe_popen_read(bin/"keyanchor", "completions", "fish")
    (fish_completion/"keyanchor.fish").write fish
    (fish_completion/"ka.fish").write fish
    (zsh_completion/"_keyanchor").write Utils.safe_popen_read(bin/"keyanchor", "completions", "zsh")  # covers ka
    if OS.mac?
      # Touch ID unlock (\`keyanchor unlock on\`): a small Swift helper, Apple frameworks only, no Developer ID needed.
      system "swift", "build", "-c", "release", "--disable-sandbox", "--package-path", "macos/unlock"
      bin.install "macos/unlock/.build/release/keyanchor-unlock"
    end
  end

  def caveats
    <<~EOS
      keyanchor needs OpenSSH 10.6 or newer for post-quantum keys. Install it next to the system one:
        brew install openssh && brew unlink openssh
      Then just run: keyanchor   (or the short name: ka). On a Mac: keyanchor unlock on  (Touch ID)
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/keyanchor --version")
    assert_match "guided setup", shell_output("#{bin}/keyanchor --help")
    assert_match version.to_s, shell_output("#{bin}/ka --version")
    assert_predicate bin/"keyanchor-unlock", :executable? if OS.mac?
  end
end
RUBY
