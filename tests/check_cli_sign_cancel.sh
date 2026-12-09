#!/bin/sh
# check_cli_sign_cancel.sh - answering 0 months at the `sign` prompt
# ("0 to cancel") must cancel cleanly: no certificate, the CSR kept, and
# no further prompts. It used to free the creation data and carry on
# using it (use-after-free), asking the remaining questions anyway.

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

T=$(mktemp -d /tmp/gnomint-cli-sign-cancel-XXXXXX)
if command -v cygpath >/dev/null 2>&1; then T=$(cygpath -m "$T"); fi
trap 'rm -rf "$T"' EXIT

ossl() { MSYS2_ARG_CONV_EXCL='*' openssl "$@" 2>/dev/null; }
ossl req -x509 -newkey rsa:2048 -nodes -subj "/CN=Cancel Test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -days 3650 -keyout "$T/ca.key" -out "$T/ca.pem"
ossl req -new -newkey rsa:2048 -nodes -subj "/CN=cancel.example.com" \
    -keyout "$T/req.key" -out "$T/req.csr"

DB="$T/cancel.gnomint"
LC_ALL=C "$GNOMINT_CLI" "$DB" >"$T/setup.out" 2>&1 <<INNER || true
importfile $T/ca.pem
importfile $T/ca.key
importfile $T/req.csr
quit
INNER

# Answer 0 to the months prompt; the following "yes" lines would be
# consumed by any prompt that wrongly keeps going after the cancel.
LC_ALL=C "$GNOMINT_CLI" "$DB" >"$T/sign.out" 2>&1 <<'INNER' || true
sign 1 1
0
yes
yes
yes
yes
yes
yes
yes
yes
yes
yes
yes
yes
listcert
listcsr
quit
INNER

fail() { echo "FAIL: $1" >&2; cat "$T/sign.out" >&2; exit 1; }

grep -q "Operation cancelled" "$T/sign.out" || fail "no 'Operation cancelled' message"
grep -q "Certificate signed" "$T/sign.out" && fail "a certificate was signed after cancelling"
grep -q "purpose" "$T/sign.out" && fail "kept asking about purposes after cancelling"
grep -q "Exiting gnomint-cli" "$T/sign.out" || fail "gnomint-cli did not exit cleanly"
grep -q "cancel.example" "$T/sign.out" || fail "the CSR disappeared"

echo "PASS: cancelling sign at the months prompt stops cleanly"
