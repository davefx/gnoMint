#!/bin/sh
# check_cli_mldsa.sh - ML-DSA (FIPS 204) keys through gnomint-cli.
#
# GnuTLS only gets ML-DSA when it is built with leancrypto, so support is
# detected at runtime. Two outcomes:
#
#  * Not available (e.g. Debian/Ubuntu GnuTLS today): choosing ML-DSA must
#    be refused with a clear message and the prompt must go on (we answer
#    RSA and the CA still gets created). Then SKIP (77), because the
#    post-quantum part can't run here.
#
#  * Available: ML-DSA-87 CA, an RSA server cert and an ML-DSA-65 CSR
#    signed by it, and a CRL; everything checked with certtool and, when
#    it knows ML-DSA, OpenSSL as an independent verifier.

set -eu

GNOMINT_CLI=${GNOMINT_CLI:-../src/gnomint-cli}
if [ ! -x "$GNOMINT_CLI" ]; then
    echo "SKIP: $GNOMINT_CLI not built or not executable" >&2
    exit 77
fi

T=$(mktemp -d /tmp/gnomint-cli-mldsa-XXXXXX)
if command -v cygpath >/dev/null 2>&1; then T=$(cygpath -m "$T"); fi
trap 'rm -rf "$T"' EXIT

# Compile the schema locally (as check_cli_banner.sh does) so the test
# doesn't depend on `make install`.
export GSETTINGS_BACKEND=keyfile
export XDG_CONFIG_HOME="$T/config"
mkdir -p "$XDG_CONFIG_HOME"
SCHEMA_SRC="${abs_top_srcdir:-..}/gconf/io.github.davefx.gnoMint.gschema.xml"
if [ -f "$SCHEMA_SRC" ]; then
    mkdir -p "$T/schemas"
    cp "$SCHEMA_SRC" "$T/schemas/"
    glib-compile-schemas "$T/schemas"
    export GSETTINGS_SCHEMA_DIR="$T/schemas"
fi

cli() {
    # $1 = db, stdin = commands, stdout = transcript
    LC_ALL=C timeout 120 "$GNOMINT_CLI" "$1" 2>&1 || true
}

fail() {
    echo "FAIL: $1" >&2
    if [ -n "${2:-}" ] && [ -f "$2" ]; then
        echo "--- $2 ---" >&2; cat "$2" >&2; echo "--- end ---" >&2
    fi
    exit 1
}

# ---- Probe: ask for an ML-DSA CA; fall back to RSA if refused -----------
cli "$T/probe.gnomint" >"$T/probe.out" <<'INNER'
addca
ES


Test Org

ML-DSA Test CA


ML-DSA
87
240
No
Yes
quit
INNER

if grep -q "ML-DSA is not available" "$T/probe.out"; then
    # Unavailable path: the refusal must not derail the session. Retry,
    # answering RSA after the refusal.
    cli "$T/fallback.gnomint" >"$T/fallback.out" <<'INNER'
addca
ES


Test Org

Fallback CA


ML-DSA
RSA
2048
240
No
Yes
listcert
quit
INNER
    grep -q "ML-DSA is not available" "$T/fallback.out" \
        || fail "unavailable: no refusal message" "$T/fallback.out"
    grep -q "CA generated successfully" "$T/fallback.out" \
        || fail "unavailable: session did not recover with RSA" "$T/fallback.out"
    grep -q "Exiting gnomint-cli" "$T/fallback.out" \
        || fail "unavailable: gnomint-cli did not exit cleanly" "$T/fallback.out"
    echo "SKIP: this GnuTLS has no ML-DSA (refusal and RSA fallback verified)"
    exit 77
fi

# ---- Available path -----------------------------------------------------
grep -q "CA generated successfully" "$T/probe.out" \
    || fail "ML-DSA-87 CA was not created" "$T/probe.out"

DB="$T/probe.gnomint"

# RSA server cert under the ML-DSA CA (id 2), then an ML-DSA-65 CSR.
cli "$DB" >"$T/issue.out" <<'INNER'
addservercert 1 web rsa-under-pq.example.com
addcsr
ES


Test Org

pq-leaf.example.com
pq@example.com

ML-DSA
65
No
Yes
listcsr
quit
INNER
grep -q "Certificate generated successfully" "$T/issue.out" \
    || fail "RSA server cert under ML-DSA CA failed" "$T/issue.out"
grep -q "pq-leaf" "$T/issue.out" || fail "ML-DSA-65 CSR not created" "$T/issue.out"

# addservercert also left its own CSR behind? It removes it after signing,
# so the ML-DSA CSR is the only one; find its id from listcsr anyway.
CSR_ID=$(sed -n '/listcsr/,$p' "$T/issue.out" | awk '/pq-leaf/ {print $1; exit}')
[ -n "$CSR_ID" ] || fail "could not find the ML-DSA CSR id" "$T/issue.out"

# sign <csr> <ca>: months, then purpose confirmations; empty answers take
# the defaults, the final "Yes" confirms.
{
    echo "sign $CSR_ID 1"
    echo "12"
    i=0; while [ $i -lt 20 ]; do echo ""; i=$((i+1)); done
    echo "listcert"
    echo "quit"
} > "$T/sign.cmds"
cli "$DB" <"$T/sign.cmds" >"$T/sign.out"
grep -q "Certificate signed" "$T/sign.out" || fail "signing the ML-DSA CSR failed" "$T/sign.out"

cli "$DB" >"$T/export.out" <<INNER
exportchain 2 $T/rsa-chain.pem
exportchain 3 $T/pq-chain.pem
crlgen 1 $T/crl.pem
quit
INNER
for f in rsa-chain.pem pq-chain.pem crl.pem; do
    [ -s "$T/$f" ] || fail "$f was not written" "$T/export.out"
done

# Split chains: first cert = leaf, last = CA.
split_chain() {
    awk -v out="$T/$2" 'BEGIN{n=0} /BEGIN CERTIFICATE/{n++} {print > (out "-" n ".pem")}' "$T/$1"
}
split_chain rsa-chain.pem rsa
split_chain pq-chain.pem pq
CA="$T/pq-2.pem"
[ -s "$CA" ] || CA="$T/rsa-2.pem"
[ -s "$CA" ] || fail "exportchain did not include the CA" "$T/export.out"

# ---- Verification with GnuTLS -------------------------------------------
if command -v certtool >/dev/null 2>&1; then
    certtool --certificate-info --infile "$CA" > "$T/ca.info"
    grep -q "ML-DSA-87" "$T/ca.info" || fail "CA key is not ML-DSA-87" "$T/ca.info"
    certtool --certificate-info --infile "$T/pq-1.pem" > "$T/leaf.info"
    grep -q "ML-DSA-65" "$T/leaf.info" || fail "leaf key is not ML-DSA-65" "$T/leaf.info"
    for c in rsa-1 pq-1; do
        certtool --verify --load-ca-certificate "$CA" --infile "$T/$c.pem" > "$T/$c.verify" 2>&1 \
            || fail "certtool rejected $c" "$T/$c.verify"
    done
    certtool --verify-crl --load-ca-certificate "$CA" --infile "$T/crl.pem" > "$T/crl.info" 2>&1 \
        || fail "certtool rejected the CRL" "$T/crl.info"
    grep -q "Signature Algorithm: ML-DSA-87" "$T/crl.info" \
        || fail "CRL not signed with ML-DSA-87" "$T/crl.info"
    echo "  certtool: CA ML-DSA-87, leaf ML-DSA-65, both leaves and the CRL verify"
else
    fail "certtool is needed to check ML-DSA output"
fi

# ---- Independent check with OpenSSL (>= 3.5 knows ML-DSA) ---------------
if command -v openssl >/dev/null 2>&1 && \
   openssl list -signature-algorithms 2>/dev/null | grep -qi 'ml-dsa'; then
    for c in rsa-1 pq-1; do
        openssl verify -CAfile "$CA" "$T/$c.pem" > "$T/$c.ossl" 2>&1 \
            || fail "openssl rejected $c" "$T/$c.ossl"
    done
    openssl crl -in "$T/crl.pem" -CAfile "$CA" -noout > "$T/crl.ossl" 2>&1 \
        || fail "openssl rejected the CRL" "$T/crl.ossl"
    grep -q "verify OK" "$T/crl.ossl" || fail "openssl did not verify the CRL" "$T/crl.ossl"
    echo "  openssl: both leaves and the CRL verify"
fi

echo "PASS: ML-DSA CA, RSA and ML-DSA leaves and CRL issued and verified"
