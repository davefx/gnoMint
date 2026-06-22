//  gnoMint: a graphical interface for managing a certification authority
//  Copyright (C) 2006-2009 David Marín Carreño <davefx@gmail.com>
//
//  This file is part of gnoMint.
//
//  gnoMint is free software; you can redistribute it and/or modify
//  it under the terms of the GNU General Public License as published by
//  the Free Software Foundation; either version 3 of the License, or
//  (at your option) any later version.
//
//  This program is distributed in the hope that it will be useful,
//  but WITHOUT ANY WARRANTY; without even the implied warranty of
//  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//  GNU General Public License for more details.
//
//  You should have received a copy of the GNU General Public License
//  along with this program; if not, write to the Free Software
//  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA

#ifndef _CRL_ASN1_H_
#define _CRL_ASN1_H_

#include <glib.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <gnutls/abstract.h>

/* One revoked certificate's serial number and the RFC 5280 reason it was
 * revoked for. `serial` holds the big-endian INTEGER content exactly as
 * gnutls_x509_crt_get_serial() reports it (which is also how GnuTLS stores
 * the serial in the CRL entry, so byte-for-byte comparison is valid). */
typedef struct {
	guchar *serial;
	gsize   serial_len;
	gint    reason;      /* CrlReason; only valid codes are embedded */
} CrlReasonEntry;

/* Post-process a GnuTLS-produced, *signed* CRL (DER) to add the RFC 5280
 * reasonCode CRL-entry extension (OID 2.5.29.21) to every revoked entry
 * whose serial matches an entry in `reasons` carrying a valid reason, then
 * re-sign the modified TBSCertList with `ca_key` using `sign_algo` (which
 * must be the algorithm GnuTLS used for the original signature, so the
 * copied signatureAlgorithm field stays consistent).
 *
 * GnuTLS exposes no API to attach a reasonCode to a CRL entry, hence this
 * libtasn1 DER surgery. On success the out_der and out_len pair receive a
 * freshly g_malloc'd DER buffer (caller frees with g_free) and TRUE returns.
 * When no entry needs a reason the input is copied through unchanged.
 * Returns FALSE on any parse/sign error, leaving *out_der as NULL. */
gboolean crl_asn1_embed_reasons (const guchar *crl_der, gsize crl_der_len,
                                 const CrlReasonEntry *reasons, guint n_reasons,
                                 gnutls_privkey_t ca_key,
                                 gnutls_sign_algorithm_t sign_algo,
                                 guchar **out_der, gsize *out_len);

#endif /* _CRL_ASN1_H_ */
