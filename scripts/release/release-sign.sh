#!/bin/sh
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
# w-sec item 74 — the release signing driver.
#
# Builds the release tarball, signs it with the Ed25519 minisign-shaped
# container (bin/alecto-bench sign — the in-tree crypto, zero deps),
# then DOGFOODS: verifies the signature with bin/alecto-bench verify,
# and proves the negative leg (a tampered copy must fail).
#
# The secret key path comes from ALECTO_SECRET_KEY (never an argument —
# the key must not land in shell history or process listings); the
# public key is pinned in docs/reference/RELEASE-SIGNING.md with its
# fingerprint (alecto-bench fingerprint prints it).
#
# usage: scripts/release/release-sign.sh <version>   (e.g. v0.0.1-prealpha)
set -eu

VER=${1:?usage: release-sign.sh <version>}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

KEY=${ALECTO_SECRET_KEY:?ALECTO_SECRET_KEY must name the release secret key file}
[ -f "$KEY" ] || { echo "no such key: $KEY"; exit 1; }
[ -x bin/alecto-bench ] || make bin/alecto-bench

TAR="alecto-$VER.tar.gz"
SIG="$TAR.minisig"

echo "== building $TAR"
git archive --format=tar.gz --prefix="alecto-$VER/" -o "$TAR" HEAD

echo "== checksums"
sha256sum "$TAR" | tee "$TAR.sha256"

echo "== signing (Ed25519, minisign container)"
bin/alecto-bench sign "$TAR" "$KEY"

echo "== dogfood: verify"
bin/alecto-bench verify "$TAR" "$SIG" "${ALECTO_PUBLIC_KEY:-release.pub}"
echo "verify: rc=0 — the signature is valid"

echo "== dogfood: the tamper leg must fail"
cp "$TAR" "$TAR.tampered"
printf '\x00' >> "$TAR.tampered"
if bin/alecto-bench verify "$TAR.tampered" "$SIG" \
      "${ALECTO_PUBLIC_KEY:-release.pub}" 2>/dev/null; then
    echo "TAMPER GATE FAILURE: a modified file verified"
    rm -f "$TAR.tampered"
    exit 1
fi
rm -f "$TAR.tampered"
echo "tamper: rc=1 — a modified file refuses to verify"

echo "== the fingerprint (docs/reference/RELEASE-SIGNING.md carries it)"
bin/alecto-bench fingerprint "${ALECTO_PUBLIC_KEY:-release.pub}"

echo ""
echo "release artifacts: $TAR $TAR.sha256 $SIG"
echo "publish the tarball + sig + checksum; pin the fingerprint in the docs"
