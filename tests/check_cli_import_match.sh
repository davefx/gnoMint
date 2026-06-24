#!/bin/sh
# check_cli_import_match.sh — verify that importing a certificate which is the
# signed form of a pending certificate request adopts that request's private
# key (the "generate CSR here, get it signed elsewhere, import the cert" flow).
#
# We build, with OpenSSL, a key + a CSR + a certificate that all share one key
# pair and subject, plus an unrelated certificate. Importing the CSR then its
# key leaves a pending request holding the key; importing the matching
# certificate must attach that key to it, while the unrelated certificate must
# adopt nothing. Adoption is checked directly in the SQLite database, and the
# attached key is compared (by RSA modulus) against the original.

set -eu

GNOMINT_CLI=${GNOMINT_CLI:-../src/gnomint-cli}
if [ ! -x "$GNOMINT_CLI" ]; then
    echo "SKIP: $GNOMINT_CLI not built or not executable" >&2
    exit 77
fi
if ! command -v openssl >/dev/null 2>&1; then
    echo "SKIP: openssl not available to generate fixtures" >&2
    exit 77
fi
if ! command -v sqlite3 >/dev/null 2>&1; then
    echo "SKIP: sqlite3 not available to inspect the database" >&2
    exit 77
fi

TMPDIR_HERE=$(mktemp -d /tmp/gnomint-cli-impmatch-XXXXXX)
if command -v cygpath >/dev/null 2>&1; then TMPDIR_HERE=$(cygpath -m "$TMPDIR_HERE"); fi
trap 'rm -rf "$TMPDIR_HERE"' EXIT

DB="$TMPDIR_HERE/m.gnomint"
KEY="$TMPDIR_HERE/leaf.key"
CSR="$TMPDIR_HERE/leaf.csr"
CRT="$TMPDIR_HERE/leaf.crt"
OTHER="$TMPDIR_HERE/other.crt"
OUT="$TMPDIR_HERE/out.txt"
SUBJ="/C=ES/O=ImportMatch/CN=importmatch.example.com"

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$KEY" 2>/dev/null
openssl req -new -key "$KEY" -subj "$SUBJ" -out "$CSR" 2>/dev/null
openssl req -x509 -key "$KEY" -subj "$SUBJ" -days 30 -out "$CRT" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=Unrelated Cert" \
    -keyout "$TMPDIR_HERE/other.key" -out "$OTHER" 2>/dev/null

# CSR first (pending, no key), then key (attaches to the CSR), then the
# matching cert (must adopt), then an unrelated cert (must not).
LC_ALL=C "$GNOMINT_CLI" "$DB" >"$OUT" 2>&1 <<EOF || true
importfile $CSR
importfile $KEY
importfile $CRT
importfile $OTHER
quit
EOF

fail=0

if ! grep -qi "private key has been attached" "$OUT"; then
    echo "FAIL: no adoption notice was printed on import" >&2; fail=1
fi

# The matching certificate must now hold the key; the unrelated one must not.
matched=$(sqlite3 "$DB" \
    "SELECT private_key_in_db FROM certificates WHERE dn LIKE '%importmatch%';" 2>/dev/null)
other=$(sqlite3 "$DB" \
    "SELECT private_key_in_db FROM certificates WHERE dn LIKE '%Unrelated%';" 2>/dev/null)

if [ "$matched" != "1" ]; then
    echo "FAIL: matching certificate did not adopt the CSR's key (private_key_in_db=$matched)" >&2
    fail=1
fi
if [ "$other" = "1" ]; then
    echo "FAIL: unrelated certificate unexpectedly adopted a key" >&2
    fail=1
fi

# The attached key (plaintext in a non-password DB) must be the original key.
sqlite3 "$DB" "SELECT private_key FROM certificates WHERE dn LIKE '%importmatch%';" \
    > "$TMPDIR_HERE/adopted.key" 2>/dev/null
mod_orig=$(openssl rsa -in "$KEY" -noout -modulus 2>/dev/null || true)
mod_adopt=$(openssl rsa -in "$TMPDIR_HERE/adopted.key" -noout -modulus 2>/dev/null || true)
if [ -z "$mod_orig" ] || [ "$mod_orig" != "$mod_adopt" ]; then
    echo "FAIL: adopted key does not match the original CSR key" >&2
    fail=1
fi

if [ "$fail" -eq 0 ]; then
    echo "PASS: imported certificate adopts its matching CSR's private key"
    exit 0
else
    echo "--- captured session ---" >&2; cat "$OUT" >&2
    exit 1
fi
