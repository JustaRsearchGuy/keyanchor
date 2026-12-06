#!/usr/bin/env bash
# Regenerate docs/demo.svg from a real run: throwaway keys, live calendar stamps, one genuine and one
# tampered file. Needs network and a post-quantum ssh-keygen. Usage: bash scripts/demo.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

KG=$(python3 -c "import sys; sys.path.insert(0, '$ROOT'); from keyanchor.ssh import ssh_keygen; print(ssh_keygen())")
"$KG" -q -t ed25519 -N '' -C you -f id_ed25519
"$KG" -q -t mldsa44-ed25519 -N '' -C you-pq -f id_mldsa44
printf 'release v1.0\n' > app.tar.gz
cp app.tar.gz evil.tar.gz && echo backdoor >> evil.tar.gz

cat > session.sh <<EOF
K="$ROOT/bin/keyanchor"
stty cols 100 rows 60 2>/dev/null || true  # a real width, so progress lines are written and erased whole
p() { printf '\033[2m\$\033[0m \033[1m%s\033[0m\n' "\$*"; }
p keyanchor init --classical id_ed25519 --pq id_mldsa44
"\$K" init --classical id_ed25519 --pq id_mldsa44; echo
p keyanchor countersign --pq id_mldsa44 --file app.tar.gz
"\$K" countersign --pq id_mldsa44 --file app.tar.gz; echo
p keyanchor verify --file app.tar.gz --file evil.tar.gz
"\$K" verify --file app.tar.gz --file evil.tar.gz || true
EOF

# `script` gives the commands a real terminal, so they print colours exactly as users see them.
# The logo animation is off: a still picture shows its last frame anyway.
env -u NO_COLOR -u CI TERM=xterm-256color COLORTERM=truecolor KEYANCHOR_NO_ANIMATION=1 \
  script -q session.ansi bash session.sh > /dev/null
python3 "$ROOT/scripts/ansi2svg.py" session.ansi "$ROOT/docs/demo.svg" "keyanchor"
echo "wrote docs/demo.svg"
