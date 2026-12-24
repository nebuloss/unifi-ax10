#!/bin/bash
# Re-vendor the BearSSL crypto subset used by src/lib/unifi/crypto.c.
#
#   Usage: tools/vendor-bearssl.sh [tag]        (default tag: v0.6)
#
# Pulls the given BearSSL release from the authoritative source, copies only the
# files we compile (unmodified) into src/lib/unifi/bearssl/, and records the
# version in VENDOR.md. We vendor (not submodule) on purpose: BearSSL is
# effectively frozen, we use a small subset, and the device/container builds
# must be self-contained and offline. Bumping crypto should be deliberate:
# run this, then review the diff and re-run the test suite (the known-answer
# vectors in tests/test_crypto.c must still pass).
set -euo pipefail
TAG="${1:-v0.6}"
URL="https://www.bearssl.org/git/BearSSL"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
D="$ROOT/src/lib/unifi/bearssl"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "cloning BearSSL $TAG ..."
git clone --quiet "$URL" "$TMP/b"
git -C "$TMP/b" checkout --quiet "$TAG"
S="$TMP/b"

rm -rf "$D"; mkdir -p "$D"
cp "$S"/inc/*.h "$D"/
cp "$S"/src/inner.h "$S"/src/config.h "$D"/
for f in hash/md5.c hash/ghash_ctmul.c \
         symcipher/aes_ct.c symcipher/aes_ct_enc.c symcipher/aes_ct_dec.c \
         symcipher/aes_ct_cbcenc.c symcipher/aes_ct_cbcdec.c symcipher/aes_ct_ctr.c \
         aead/gcm.c; do
  cp "$S/src/$f" "$D/"
done
for f in dec16be dec16le dec32be dec32le dec64be dec64le \
         enc16be enc16le enc32be enc32le enc64be enc64le ccopy; do
  cp "$S/src/codec/$f.c" "$D/"
done
cp "$S/LICENSE.txt" "$D/LICENSE.txt"
cat > "$D/VENDOR.md" <<VEOF
BearSSL $TAG (https://bearssl.org) by Thomas Pornin — MIT license (LICENSE.txt).
Vendored subset: constant-time AES-128 (aes_ct), GCM (gcm + ghash_ctmul), MD5,
and the codec helpers. Files are upstream and unmodified — do not hand-edit;
re-run tools/vendor-bearssl.sh to update. Used only by src/lib/unifi/crypto.c.
VEOF
echo "vendored $(ls "$D"/*.c | wc -l) .c + $(ls "$D"/*.h | wc -l) .h from BearSSL $TAG"
