#!/bin/sh
# check_cli_expired_ca.sh - gnoMint must refuse to issue certificates with
# a CA whose certificate has already expired (RFC 5280: a certificate is
# only valid while its issuer is). Before this check, gnoMint happily
# produced certificates "born expired" (notBefore = now, notAfter = the
# CA's notAfter, years in the past).
#
# Covered paths: addservercert, sign <csr> <ca>, renewcert, plus the
# hidden GSettings override `allow-expired-ca-signing` and a control case
# with a valid CA.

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
# -not_before/-not_after need OpenSSL >= 3.4.
if ! openssl req -help 2>&1 | grep -q -- '-not_after'; then
    echo "SKIP: openssl too old for -not_before/-not_after" >&2
    exit 77
fi

TMPDIR_HERE=$(mktemp -d /tmp/gnomint-cli-expired-ca-XXXXXX)
if command -v cygpath >/dev/null 2>&1; then TMPDIR_HERE=$(cygpath -m "$TMPDIR_HERE"); fi
trap 'rm -rf "$TMPDIR_HERE"' EXIT

# Keyfile GSettings backend + locally compiled schema, as in
# check_cli_banner.sh, so the override can be toggled per run.
export GSETTINGS_BACKEND=keyfile
export XDG_CONFIG_HOME="$TMPDIR_HERE/config"
KEYFILE="$XDG_CONFIG_HOME/glib-2.0/settings/keyfile"
mkdir -p "$(dirname "$KEYFILE")"
SCHEMA_SRC="${abs_top_srcdir:-..}/gconf/io.github.davefx.gnoMint.gschema.xml"
SCHEMA_DIR="$TMPDIR_HERE/schemas"
mkdir -p "$SCHEMA_DIR"
cp "$SCHEMA_SRC" "$SCHEMA_DIR/"
glib-compile-schemas "$SCHEMA_DIR"
export GSETTINGS_SCHEMA_DIR="$SCHEMA_DIR"

set_override() {
    printf '[io/github/davefx/gnoMint]\nallow-expired-ca-signing=%s\n' "$1" > "$KEYFILE"
}

fail() {
    echo "FAIL: $1" >&2
    if [ -n "${2:-}" ] && [ -f "$2" ]; then
        echo "--- captured ---" >&2; cat "$2" >&2; echo "--- end ---" >&2
    fi
    exit 1
}

ossl() { MSYS2_ARG_CONV_EXCL='*' openssl "$@" 2>/dev/null; }

F="$TMPDIR_HERE"

# Expired CA: valid 2020-01-01 .. 2021-01-01.
ossl req -x509 -newkey rsa:2048 -nodes -subj "/CN=Expired Test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -not_before 20200101000000Z -not_after 20210101000000Z \
    -keyout "$F/ca.key" -out "$F/ca.pem"

# A leaf issued by that CA back when it was valid, with its key, so that
# renewcert has something to renew.
ossl req -new -newkey rsa:2048 -nodes -subj "/CN=old.example.com" \
    -keyout "$F/leaf.key" -out "$F/leaf.csr"
ossl x509 -req -in "$F/leaf.csr" -CA "$F/ca.pem" -CAkey "$F/ca.key" \
    -set_serial 1000 -not_before 20200201000000Z -not_after 20201201000000Z \
    -out "$F/leaf.pem"

# A pending CSR for `sign`.
ossl req -new -newkey rsa:2048 -nodes -subj "/CN=pending.example.com" \
    -keyout "$F/pending.key" -out "$F/pending.csr"

DB="$F/expired.gnomint"

# Populate: CA (id 1) + key, leaf (id 2) + key, CSR (id 1).
LC_ALL=C "$GNOMINT_CLI" "$DB" >"$F/setup.out" 2>&1 <<INNER || true
importfile $F/ca.pem
importfile $F/ca.key
importfile $F/leaf.pem
importfile $F/leaf.key
importfile $F/pending.csr
listcert
listcsr
quit
INNER
grep -q "Expired Test CA" "$F/setup.out" || fail "setup: CA not imported" "$F/setup.out"
grep -q "old.example.com" "$F/setup.out" || fail "setup: leaf not imported" "$F/setup.out"
grep -q "pending.example" "$F/setup.out" || fail "setup: CSR not imported" "$F/setup.out"

count_certs() {
    LC_ALL=C "$GNOMINT_CLI" "$DB" 2>&1 <<'INNER' | grep -cE '^[0-9]+[[:space:]]+[YN][[:space:]]' || true
listcert
quit
INNER
}
count_csrs() {
    LC_ALL=C "$GNOMINT_CLI" "$DB" 2>&1 <<'INNER' | sed -n '/listcsr/,$p' | grep -cE '^[0-9]+[[:space:]]' || true
listcsr
quit
INNER
}

[ "$(count_certs)" = 2 ] || fail "setup: expected 2 certificates"
[ "$(count_csrs)" = 1 ] || fail "setup: expected 1 CSR"

# ---- 1. Refused by default ---------------------------------------------
set_override false

LC_ALL=C "$GNOMINT_CLI" "$DB" >"$F/add.out" 2>&1 <<'INNER' || true
addservercert 1 web host.example.com
quit
INNER
grep -q "has expired" "$F/add.out" || fail "addservercert: no 'has expired' refusal" "$F/add.out"
grep -q "generated successfully" "$F/add.out" && fail "addservercert: certificate was generated anyway" "$F/add.out"
[ "$(count_certs)" = 2 ] || fail "addservercert: a certificate was added"
[ "$(count_csrs)" = 1 ] || fail "addservercert: left an orphan CSR behind"

LC_ALL=C "$GNOMINT_CLI" "$DB" >"$F/sign.out" 2>&1 <<'INNER' || true
sign 1 1
quit
INNER
grep -q "has expired" "$F/sign.out" || fail "sign: no 'has expired' refusal" "$F/sign.out"
grep -q "Certificate signed" "$F/sign.out" && fail "sign: certificate was signed anyway" "$F/sign.out"
[ "$(count_certs)" = 2 ] || fail "sign: a certificate was added"
[ "$(count_csrs)" = 1 ] || fail "sign: the CSR was consumed"

LC_ALL=C "$GNOMINT_CLI" "$DB" >"$F/renew.out" 2>&1 <<'INNER' || true
renewcert 2
yes
quit
INNER
grep -q "has expired" "$F/renew.out" || fail "renewcert: no 'has expired' refusal" "$F/renew.out"
grep -q "Certificate renewed" "$F/renew.out" && fail "renewcert: renewed anyway" "$F/renew.out"
[ "$(count_certs)" = 2 ] || fail "renewcert: a certificate was added"

# ---- 2. Hidden override -------------------------------------------------
set_override true

LC_ALL=C "$GNOMINT_CLI" "$DB" >"$F/add2.out" 2>&1 <<'INNER' || true
addservercert 1 web host.example.com
quit
INNER
grep -q "generated successfully" "$F/add2.out" || fail "override: addservercert still refused" "$F/add2.out"
grep -q "non-compliant" "$F/add2.out" || fail "override: no warning printed" "$F/add2.out"
[ "$(count_certs)" = 3 ] || fail "override: certificate not added"

# ---- 2b. Older installed schema without the key ------------------------
# A user upgrading the binary but still running with the previous
# gschema must get the safe default (refuse), not a GLib abort.
OLD_SCHEMA_DIR="$TMPDIR_HERE/old-schemas"
mkdir -p "$OLD_SCHEMA_DIR"
sed '/<key name="allow-expired-ca-signing"/,/<\/key>/d' "$SCHEMA_SRC" \
    > "$OLD_SCHEMA_DIR/io.github.davefx.gnoMint.gschema.xml"
grep -q allow-expired-ca-signing "$OLD_SCHEMA_DIR/io.github.davefx.gnoMint.gschema.xml" \
    && fail "test setup: could not strip the key from the schema copy"
glib-compile-schemas "$OLD_SCHEMA_DIR"
printf '[io/github/davefx/gnoMint]\n' > "$KEYFILE"
GSETTINGS_SCHEMA_DIR="$OLD_SCHEMA_DIR" LC_ALL=C "$GNOMINT_CLI" "$DB" >"$F/old.out" 2>&1 <<'INNER' || true
addservercert 1 web host.example.com
quit
INNER
grep -q "has expired" "$F/old.out" || fail "old schema: no clean refusal" "$F/old.out"
grep -q "Exiting gnomint-cli" "$F/old.out" || fail "old schema: gnomint-cli did not survive" "$F/old.out"

# ---- 3. Control: a valid CA is not affected ----------------------------
set_override false
DB2="$F/valid.gnomint"
ossl req -x509 -newkey rsa:2048 -nodes -subj "/CN=Valid Test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -days 3650 -keyout "$F/vca.key" -out "$F/vca.pem"
LC_ALL=C "$GNOMINT_CLI" "$DB2" >"$F/valid.out" 2>&1 <<INNER || true
importfile $F/vca.pem
importfile $F/vca.key
addservercert 1 web ok.example.com
quit
INNER
grep -q "generated successfully" "$F/valid.out" || fail "valid CA: addservercert failed" "$F/valid.out"
grep -q "has expired" "$F/valid.out" && fail "valid CA: wrongly reported as expired" "$F/valid.out"

echo "PASS: expired CAs cannot issue certificates (addservercert, sign, renewcert); override and valid CA behave"
