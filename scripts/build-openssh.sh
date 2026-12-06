#!/usr/bin/env bash
# Build ssh-keygen from a pinned, checksum-verified OpenSSH release (post-quantum signatures need >= 10.4;
# CI runner images ship older ones). Prints the directory holding ssh-keygen. Usage: build-openssh.sh WORKDIR
set -euo pipefail
OPENSSH=openssh-10.6p2
OPENSSH_SHA256=9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b

cd "${1:?usage: build-openssh.sh WORKDIR}"
curl -fsSLO "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/$OPENSSH.tar.gz"
echo "$OPENSSH_SHA256  $OPENSSH.tar.gz" | shasum -a 256 -c - >&2
tar xzf "$OPENSSH.tar.gz"
cd "$OPENSSH"
./configure --without-openssl --without-zlib > /dev/null
make -j4 ssh-keygen > /dev/null
rm -f pq-check pq-check.pub
./ssh-keygen -q -t mldsa44-ed25519 -N '' -f "$PWD/pq-check" >&2   # fail here, not silently later
pwd
