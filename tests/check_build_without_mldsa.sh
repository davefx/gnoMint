#!/bin/sh
# check_build_without_mldsa.sh - gnoMint must still build against GnuTLS
# releases without ML-DSA (<= 3.8.9), whose headers lack GNUTLS_PK_MLDSA*
# and GNUTLS_SIGN_MLDSA*.
#
# We can't install an old GnuTLS here, so we fake its headers: a wrapper
# gnutls/gnutls.h includes the real one, poisons the ML-DSA identifiers
# (any later use is a compile error, as with old headers) and undefines
# HAVE_GNUTLS_MLDSA (what configure would have found). Every source file
# that mentions ML-DSA is then compiled with those headers.

set -eu

CC=${CC:-cc}
srcdir=${abs_top_srcdir:-..}
builddir=${abs_top_builddir:-..}

T=$(mktemp -d /tmp/gnomint-nomldsa-XXXXXX)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/gnutls"
cat > "$T/gnutls/gnutls.h" <<'HDR'
#ifndef GNOMINT_TEST_FAKE_OLD_GNUTLS_H
#define GNOMINT_TEST_FAKE_OLD_GNUTLS_H
#include_next <gnutls/gnutls.h>
#pragma GCC poison GNUTLS_PK_MLDSA44 GNUTLS_PK_MLDSA65 GNUTLS_PK_MLDSA87
#pragma GCC poison GNUTLS_SIGN_MLDSA44 GNUTLS_SIGN_MLDSA65 GNUTLS_SIGN_MLDSA87
#undef HAVE_GNUTLS_MLDSA
#endif
HDR

files=$(grep -l 'GNUTLS_PK_MLDSA\|GNUTLS_SIGN_MLDSA' "$srcdir"/src/*.c || true)
if [ -z "$files" ]; then
    echo "SKIP: no source file uses the ML-DSA identifiers" >&2
    exit 77
fi

rc=0
for f in $files; do
    echo "compiling $(basename "$f") with pre-ML-DSA GnuTLS headers"
    # shellcheck disable=SC2086
    if ! $CC -fsyntax-only -I"$T" -I"$builddir" -I"$srcdir" -I"$srcdir/src" \
            -DHAVE_CONFIG_H ${GNOMINT_TEST_CFLAGS:-} "$f"; then
        echo "FAIL: $(basename "$f") does not build without ML-DSA in GnuTLS" >&2
        rc=1
    fi
done
exit $rc
