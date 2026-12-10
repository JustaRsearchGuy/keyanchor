#!/usr/bin/env bash
# Build ssh-keygen from a pinned, checksum-verified OpenSSH release (post-quantum signatures need >= 10.6;
# CI runner images ship older ones). Prints the directory holding ssh-keygen. Usage: build-openssh.sh WORKDIR
set -euo pipefail
OPENSSH=openssh-10.6p2
OPENSSH_SHA256=9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b

cd "${1:?usage: build-openssh.sh WORKDIR}"
curl -fsSLO "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/$OPENSSH.tar.gz"
echo "$OPENSSH_SHA256  $OPENSSH.tar.gz" | shasum -a 256 -c - >&2
tar xzf "$OPENSSH.tar.gz"
cd "$OPENSSH"
# With OpenSSL, the build checks RSA and ECDSA keys too; without it, only Ed25519 (and the post-quantum key).
ssl_dir=""
for dir in "${OPENSSL_DIR:-}" /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3; do
  if [ -n "$dir" ] && [ -f "$dir/include/openssl/evp.h" ]; then ssl_dir=$dir; break; fi
done
if ./configure --without-zlib ${ssl_dir:+--with-ssl-dir="$ssl_dir"} > /dev/null 2>&1; then
  with_openssl=1
else
  echo "warning: OpenSSL headers not found (install libssl-dev or openssl@3);" \
    "building without OpenSSL: Ed25519 SSH keys only" >&2
  make distclean > /dev/null 2>&1 || true
  ./configure --without-openssl --without-zlib > /dev/null
  with_openssl=0
fi
make -j4 ssh-keygen > /dev/null
rm -f pq-check pq-check.pub ecdsa-check ecdsa-check.pub
./ssh-keygen -q -t mldsa44-ed25519 -N '' -f "$PWD/pq-check" >&2   # fail here, not silently later
if [ "$with_openssl" = 1 ]; then ./ssh-keygen -q -t ecdsa -N '' -f "$PWD/ecdsa-check" >&2; fi
pwd
