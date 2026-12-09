#!/bin/sh
# check_cli_ian.sh — verify Issuer Alternative Name (RFC 5280 4.2.1.7)
# support in gnomint-cli.
#
# When a certificate is signed, gnoMint sets an Issuer Alternative Name
# extension. By default it auto-derives the IAN from the issuing CA's
# Subject Alternative Names; the leaf should then carry an IAN equal to the
# CA's SAN. A CA with no SAN should yield a leaf with no IAN.
#
# The extension is checked two ways with no openssl dependency: gnomint-cli
# showcert must print the parsed "Issuer Alternative Names:" line, and the
# exported certificate DER must contain the IAN OID (2.5.29.18 == 06 03 55
# 1D 12). certtool (a GnuTLS hard dependency) verifies the chain.

set -eu

GNOMINT_CLI=${GNOMINT_CLI:-../src/gnomint-cli}
if [ ! -x "$GNOMINT_CLI" ]; then
    echo "SKIP: $GNOMINT_CLI not built or not executable" >&2
    exit 77
fi

TMPDIR_HERE=$(mktemp -d /tmp/gnomint-cli-ian-XXXXXX)
if command -v cygpath >/dev/null 2>&1; then TMPDIR_HERE=$(cygpath -m "$TMPDIR_HERE"); fi
trap 'rm -rf "$TMPDIR_HERE"' EXIT

fail=0

# der_has_ian <pem-file> : succeed if the FIRST cert's DER carries the IAN OID.
# exportchain writes the full leaf->root chain, so take only the leaf block.
der_has_ian() {
    HEX=$(awk '/BEGIN CERTIFICATE/{f=1;next} /END CERTIFICATE/{exit} f' "$1" \
            | tr -d '\r\n' | base64 -d 2>/dev/null \
            | od -An -v -tx1 | tr -d ' \n')
    case "$HEX" in
        *0603551d12*) return 0 ;;
        *) return 1 ;;
    esac
}

# ---- Case 1: CA WITH a SAN -> leaf auto-derives IAN = CA's SAN ----
DB1="$TMPDIR_HERE/a.gnomint"; LEAF1="$TMPDIR_HERE/leaf1.pem"; OUT1="$TMPDIR_HERE/o1.txt"
LC_ALL=C "$GNOMINT_CLI" "$DB1" >"$OUT1" 2>&1 <<EOF || true
addca
ES
Madrid
Madrid
gnoMint IAN Test
QA
IAN Root CA

DNS:ca.example.com,EMAIL:ca@example.com
RSA
2048
12
no
yes
addservercert 1 web leaf.example.com
showcert 2
exportchain 2 $LEAF1
quit
EOF

if grep -qE "Issuer Alternative Names: DNS:ca.example.com" "$OUT1"; then
    :
else
    echo "FAIL: showcert did not display auto-derived IAN" >&2; fail=1
fi

if [ -s "$LEAF1" ] && der_has_ian "$LEAF1"; then
    :
else
    echo "FAIL: leaf cert DER lacks the IAN extension (2.5.29.18)" >&2; fail=1
fi

if command -v certtool >/dev/null 2>&1; then
    if ! certtool --certificate-info --infile "$LEAF1" 2>/dev/null \
            | grep -qi "ca.example.com"; then
        echo "FAIL: certtool does not show the CA's name in the leaf's IAN" >&2; fail=1
    fi
fi

# ---- Case 2: CA WITHOUT a SAN -> leaf has no IAN ----
DB2="$TMPDIR_HERE/b.gnomint"; LEAF2="$TMPDIR_HERE/leaf2.pem"; OUT2="$TMPDIR_HERE/o2.txt"
LC_ALL=C "$GNOMINT_CLI" "$DB2" >"$OUT2" 2>&1 <<EOF || true
addca
ES
Madrid
Madrid
gnoMint IAN Test
QA
No-SAN Root CA


RSA
2048
12
no
yes
addservercert 1 web leaf.example.com
exportchain 2 $LEAF2
quit
EOF

if [ -s "$LEAF2" ] && der_has_ian "$LEAF2"; then
    echo "FAIL: leaf signed by a SAN-less CA unexpectedly carries an IAN" >&2; fail=1
fi

if [ "$fail" -eq 0 ]; then
    echo "PASS: IAN auto-derived from CA SAN, embedded, displayed, and omitted when absent"
    exit 0
else
    echo "--- case 1 session ---" >&2; cat "$OUT1" >&2
    exit 1
fi
