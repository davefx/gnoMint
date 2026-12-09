#!/bin/sh
# check_cli_crl_reasons.sh — verify that gnomint-cli embeds RFC 5280
# revocation reason codes and a CRL number into generated CRLs, and that
# the re-signed CRL still verifies against the issuing CA.
#
# GnuTLS has no API to attach a reasonCode to a CRL entry, so gnoMint adds
# it by post-processing the signed DER (src/crl_asn1.c) and re-signing. This
# test guards that path: a malformed splice would break signature
# verification, and a missing splice would drop the reasonCode bytes.
#
# certtool (a hard GnuTLS dependency) verifies the signature and shows the
# CRL number; certtool does not print CRL-entry reasons, so the reasonCode
# is checked by decoding the DER and scanning for its OID (2.5.29.21) and
# the expected CRLReason ENUMERATED value — no openssl dependency.

set -eu

GNOMINT_CLI=${GNOMINT_CLI:-../src/gnomint-cli}
if [ ! -x "$GNOMINT_CLI" ]; then
    echo "SKIP: $GNOMINT_CLI not built or not executable" >&2
    exit 77
fi
if ! command -v certtool >/dev/null 2>&1; then
    echo "SKIP: certtool (GnuTLS) not found" >&2
    exit 77
fi

TMPDIR_HERE=$(mktemp -d /tmp/gnomint-cli-crlreason-XXXXXX)
if command -v cygpath >/dev/null 2>&1; then TMPDIR_HERE=$(cygpath -m "$TMPDIR_HERE"); fi
trap 'rm -rf "$TMPDIR_HERE"' EXIT

DB="$TMPDIR_HERE/r.gnomint"
CRL="$TMPDIR_HERE/r.crl"
CA="$TMPDIR_HERE/ca.pem"
OUT="$TMPDIR_HERE/out.txt"

# Three leaves: cert 2 revoked with a token reason, cert 3 with a numeric
# reason code, cert 4 revoked with no reason (must carry no reasonCode).
LC_ALL=C "$GNOMINT_CLI" "$DB" >"$OUT" 2>&1 <<EOF || true
addca
ES
Madrid
Madrid
gnoMint CRL Reason Test
QA
CRL Reason Root CA


RSA
2048
12
no
yes
addservercert 1 web key.example.com
addservercert 1 web super.example.com
addservercert 1 web plain.example.com
revoke 2 --reason keyCompromise
Yes
revoke 3 --reason 4
Yes
revoke 4
Yes
badrevoke
exportchain 1 $CA
crlgen 1 $CRL
quit
EOF

fail=0
check() {
    label=$1; pattern=$2
    if ! grep -qE "$pattern" "$OUT"; then
        echo "FAIL: $label — expected /$pattern/ in output" >&2
        fail=1
    fi
}

# Reason echoed back for the named-token form.
check "named reason echoed"    "Revocation reason: Key compromise"
check "crlgen succeeded"       "CRL generated successfully"

if [ ! -s "$CRL" ]; then
    echo "FAIL: CRL not created or empty" >&2
    cat "$OUT" >&2
    exit 1
fi

# 1) Signature must verify against the issuing CA (the re-sign worked).
if certtool --verify-crl --load-ca-certificate "$CA" --infile "$CRL" 2>&1 \
        | grep -qiE "Verified\. The certificate is trusted"; then
    :
else
    echo "FAIL: re-signed CRL does not verify against its CA" >&2
    certtool --verify-crl --load-ca-certificate "$CA" --infile "$CRL" 2>&1 >&2 || true
    fail=1
fi

# 2) CRL number (RFC 5280 §5.2.3) must be present.
if ! certtool --crl-info --infile "$CRL" 2>/dev/null | grep -qi "CRL Number"; then
    echo "FAIL: CRL lacks a CRL Number extension" >&2
    fail=1
fi

# 3) reasonCode bytes: decode PEM -> DER -> hex, then scan for the
#    reasonCode extension. OID 2.5.29.21 encodes as 06 03 55 1D 15; the
#    extnValue wraps ENUMERATED { reason } as 04 03 0A 01 RR.
HEX=$(sed -n '/BEGIN X509 CRL/,/END X509 CRL/p' "$CRL" \
        | sed '1d;$d' | tr -d '\r\n' | base64 -d 2>/dev/null \
        | od -An -v -tx1 | tr -d ' \n')

# keyCompromise == 1  -> ...04030a0101 ; superseded == 4 -> ...04030a0104
case "$HEX" in
    *0603551d1504030a0101*) ;;
    *) echo "FAIL: keyCompromise reasonCode (04030A0101) not found in CRL DER" >&2; fail=1 ;;
esac
case "$HEX" in
    *0603551d1504030a0104*) ;;
    *) echo "FAIL: superseded reasonCode (04030A0104) not found in CRL DER" >&2; fail=1 ;;
esac

# The no-reason cert must contribute exactly two reasonCode OID occurrences
# total (one per reasoned cert), i.e. cert 4 added none.
n_oid=$(printf '%s' "$HEX" | grep -o '0603551d15' | wc -l)
if [ "$n_oid" -ne 2 ]; then
    echo "FAIL: expected 2 reasonCode extensions, found $n_oid" >&2
    fail=1
fi

if [ "$fail" -eq 0 ]; then
    echo "PASS: CRL number + reasonCode embedded and CRL verifies (RSA)"
    exit 0
else
    echo "--- captured session ---" >&2
    cat "$OUT" >&2
    exit 1
fi
