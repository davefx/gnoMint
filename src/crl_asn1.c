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

//  crl_asn1.c — embed RFC 5280 reasonCode CRL-entry extensions into a CRL
//  produced by GnuTLS, which has no API for per-entry reason codes.
//
//  A CertificateList is:
//    SEQUENCE {
//      tbsCertList SEQUENCE {
//        version              INTEGER OPTIONAL,
//        signature            AlgorithmIdentifier,
//        issuer               Name,
//        thisUpdate           Time,
//        nextUpdate           Time OPTIONAL,
//        revokedCertificates  SEQUENCE OF SEQUENCE {
//             userCertificate     INTEGER,
//             revocationDate      Time,
//             crlEntryExtensions  Extensions OPTIONAL  -- what we add
//        } OPTIONAL,
//        crlExtensions        [0] EXPLICIT Extensions OPTIONAL
//      },
//      signatureAlgorithm AlgorithmIdentifier,
//      signatureValue     BIT STRING
//    }
//
//  We rebuild revokedCertificates with a reasonCode extension spliced into
//  each matching entry, copy every other field verbatim, then re-sign the
//  new tbsCertList. The signature covers exactly the bytes we emit, so the
//  result is internally consistent regardless of GnuTLS's original encoding.

#include <config.h>

#include <string.h>
#include <glib.h>
#include <libtasn1.h>

#include "crl_asn1.h"
#include "crl.h"

/* ASN.1 identifier octets we care about (all low-tag, single byte). */
#define DER_TAG_INTEGER     0x02
#define DER_TAG_BITSTRING   0x03
#define DER_TAG_OCTETSTRING 0x04
#define DER_TAG_ENUMERATED  0x0a
#define DER_TAG_OID         0x06
#define DER_TAG_SEQUENCE    0x30
#define DER_TAG_UTCTIME     0x17
#define DER_TAG_GENTIME     0x18
#define DER_TAG_CONTEXT0    0xa0   /* [0] constructed */

typedef struct {
	const guchar *p;            /* start of the TLV (at the tag)        */
	gsize         hdr;          /* tag + length octet count             */
	const guchar *content;      /* start of the value                   */
	gsize         content_len;  /* value length                         */
	gsize         total;        /* hdr + content_len                    */
	guchar        tag;          /* first identifier octet               */
} DerTlv;

/* Parse one TLV at der[0 .. der_len). Returns FALSE on any malformation. */
static gboolean
der_read_tlv (const guchar *der, gsize der_len, DerTlv *out)
{
	unsigned char cls;
	int tag_len = 0, len_len = 0;
	unsigned long tag = 0;
	long clen;

	if (der_len < 2)
		return FALSE;
	if (asn1_get_tag_der (der, (int) der_len, &cls, &tag_len, &tag) != ASN1_SUCCESS)
		return FALSE;
	if (tag_len < 1 || (gsize) tag_len >= der_len)
		return FALSE;
	clen = asn1_get_length_der (der + tag_len, (int) (der_len - tag_len), &len_len);
	if (clen < 0 || len_len < 1)
		return FALSE;
	if ((gsize) tag_len + (gsize) len_len + (gsize) clen > der_len)
		return FALSE;

	out->p           = der;
	out->hdr         = (gsize) tag_len + (gsize) len_len;
	out->content     = der + out->hdr;
	out->content_len = (gsize) clen;
	out->total       = out->hdr + out->content_len;
	out->tag         = der[0];
	return TRUE;
}

/* Append a DER length encoding for `len` to `out`. */
static void
der_put_len (GByteArray *out, gsize len)
{
	unsigned char buf[16];
	int n = 0;

	asn1_length_der ((unsigned long) len, buf, &n);
	g_byte_array_append (out, buf, n);
}

/* Append a complete TLV (single-octet tag) to `out`. */
static void
der_put_tlv (GByteArray *out, guchar tag, const guchar *content, gsize len)
{
	g_byte_array_append (out, &tag, 1);
	der_put_len (out, len);
	if (len)
		g_byte_array_append (out, content, len);
}

/* Build crlEntryExtensions = SEQUENCE OF { reasonCode } for one reason and
 * append it to `out`. The reasonCode extension is:
 *   SEQUENCE { OID 2.5.29.21, OCTET STRING { ENUMERATED reason } }
 * marked non-critical (BOOLEAN omitted), as RFC 5280 §5.3.1 recommends. */
static void
der_put_reason_extensions (GByteArray *out, gint reason)
{
	static const guchar reason_oid[] = { 0x55, 0x1d, 0x15 };   /* 2.5.29.21 */
	guchar enumerated[3];
	GByteArray *extension = g_byte_array_new ();   /* one Extension's content */
	GByteArray *extensions = g_byte_array_new ();  /* SEQUENCE OF content     */

	/* CRLReason ::= ENUMERATED { ... } -> 0a 01 RR */
	enumerated[0] = DER_TAG_ENUMERATED;
	enumerated[1] = 0x01;
	enumerated[2] = (guchar) reason;

	der_put_tlv (extension, DER_TAG_OID, reason_oid, sizeof (reason_oid));
	der_put_tlv (extension, DER_TAG_OCTETSTRING, enumerated, sizeof (enumerated));

	der_put_tlv (extensions, DER_TAG_SEQUENCE, extension->data, extension->len);
	der_put_tlv (out, DER_TAG_SEQUENCE, extensions->data, extensions->len);

	g_byte_array_free (extension, TRUE);
	g_byte_array_free (extensions, TRUE);
}

/* Look up the reason for a revoked entry by matching its serial bytes. */
static gint
reason_for_serial (const CrlReasonEntry *reasons, guint n_reasons,
                   const guchar *serial, gsize serial_len)
{
	guint i;
	for (i = 0; i < n_reasons; i++) {
		if (! crl_reason_is_valid (reasons[i].reason))
			continue;
		if (reasons[i].serial_len == serial_len &&
		    memcmp (reasons[i].serial, serial, serial_len) == 0)
			return reasons[i].reason;
	}
	return -1;
}

gboolean
crl_asn1_embed_reasons (const guchar *crl_der, gsize crl_der_len,
                        const CrlReasonEntry *reasons, guint n_reasons,
                        gnutls_privkey_t ca_key,
                        gnutls_sign_algorithm_t sign_algo,
                        guchar **out_der, gsize *out_len)
{
	DerTlv cl, tbs, sigalg, field, revoked;
	const guchar *q, *pre_start, *post_start = NULL;
	gsize remaining, pre_len, post_len = 0;
	gboolean have_revoked = FALSE, any = FALSE;
	guint i;

	GByteArray *new_revoked_content = NULL, *new_revoked = NULL;
	GByteArray *new_tbs_content = NULL, *new_tbs = NULL;
	GByteArray *sigbits = NULL, *sigval = NULL;
	GByteArray *new_cl_content = NULL, *new_cl = NULL;
	gnutls_datum_t tbs_datum, sig = { NULL, 0 };
	const guchar *e;
	gsize erem;
	gboolean ok = FALSE;

	g_return_val_if_fail (out_der != NULL && out_len != NULL, FALSE);
	*out_der = NULL;
	*out_len = 0;

	for (i = 0; i < n_reasons; i++)
		if (crl_reason_is_valid (reasons[i].reason)) { any = TRUE; break; }

	/* Nothing to embed: hand back an untouched copy. */
	if (! any) {
		*out_der = g_malloc (crl_der_len);
		memcpy (*out_der, crl_der, crl_der_len);
		*out_len = crl_der_len;
		return TRUE;
	}

	/* CertificateList ::= SEQUENCE { tbsCertList, signatureAlgorithm, sig } */
	if (! der_read_tlv (crl_der, crl_der_len, &cl) || cl.tag != DER_TAG_SEQUENCE)
		return FALSE;
	if (! der_read_tlv (cl.content, cl.content_len, &tbs) || tbs.tag != DER_TAG_SEQUENCE)
		return FALSE;
	if (! der_read_tlv (cl.content + tbs.total, cl.content_len - tbs.total, &sigalg) ||
	    sigalg.tag != DER_TAG_SEQUENCE)
		return FALSE;

	/* Walk the tbsCertList fields. */
	q         = tbs.content;
	remaining = tbs.content_len;
	pre_start = q;

	if (! der_read_tlv (q, remaining, &field))
		return FALSE;
	if (field.tag == DER_TAG_INTEGER) {                 /* version (optional) */
		q += field.total; remaining -= field.total;
		if (! der_read_tlv (q, remaining, &field))
			return FALSE;
	}
	if (field.tag != DER_TAG_SEQUENCE)                  /* signature alg */
		return FALSE;
	q += field.total; remaining -= field.total;

	if (! der_read_tlv (q, remaining, &field) || field.tag != DER_TAG_SEQUENCE)
		return FALSE;                               /* issuer */
	q += field.total; remaining -= field.total;

	if (! der_read_tlv (q, remaining, &field) ||
	    (field.tag != DER_TAG_UTCTIME && field.tag != DER_TAG_GENTIME))
		return FALSE;                               /* thisUpdate */
	q += field.total; remaining -= field.total;

	if (remaining > 0 && der_read_tlv (q, remaining, &field) &&
	    (field.tag == DER_TAG_UTCTIME || field.tag == DER_TAG_GENTIME)) {
		q += field.total; remaining -= field.total; /* nextUpdate (optional) */
	}

	pre_len = (gsize) (q - pre_start);

	if (remaining > 0 && der_read_tlv (q, remaining, &field) &&
	    field.tag == DER_TAG_SEQUENCE) {
		revoked = field; have_revoked = TRUE;       /* revokedCertificates */
		q += field.total; remaining -= field.total;
	}

	if (remaining > 0) {                                /* crlExtensions [0] */
		if (! der_read_tlv (q, remaining, &field) || field.tag != DER_TAG_CONTEXT0)
			return FALSE;
		post_start = field.p;
		post_len   = field.total;
		q += field.total; remaining -= field.total;
	}
	if (remaining != 0)
		return FALSE;

	/* No revoked list to modify — copy through. */
	if (! have_revoked) {
		*out_der = g_malloc (crl_der_len);
		memcpy (*out_der, crl_der, crl_der_len);
		*out_len = crl_der_len;
		return TRUE;
	}

	/* Rebuild revokedCertificates, splicing reasonCode where matched. */
	new_revoked_content = g_byte_array_new ();
	e    = revoked.content;
	erem = revoked.content_len;
	while (erem > 0) {
		DerTlv entry, serial;
		gint reason;

		if (! der_read_tlv (e, erem, &entry) || entry.tag != DER_TAG_SEQUENCE)
			goto out;
		if (! der_read_tlv (entry.content, entry.content_len, &serial) ||
		    serial.tag != DER_TAG_INTEGER)
			goto out;

		reason = reason_for_serial (reasons, n_reasons,
		                            serial.content, serial.content_len);

		if (reason >= 0) {
			/* New entry = original entry body + crlEntryExtensions. The
			 * original GnuTLS entry never carries extensions, so we just
			 * append ours after userCertificate + revocationDate. */
			GByteArray *body = g_byte_array_new ();
			g_byte_array_append (body, entry.content, entry.content_len);
			der_put_reason_extensions (body, reason);
			der_put_tlv (new_revoked_content, DER_TAG_SEQUENCE, body->data, body->len);
			g_byte_array_free (body, TRUE);
		} else {
			g_byte_array_append (new_revoked_content, entry.p, entry.total);
		}

		e += entry.total; erem -= entry.total;
	}

	new_revoked = g_byte_array_new ();
	der_put_tlv (new_revoked, DER_TAG_SEQUENCE,
	             new_revoked_content->data, new_revoked_content->len);

	/* tbsCertList content = pre (version..nextUpdate) + revoked + crlExtensions */
	new_tbs_content = g_byte_array_new ();
	g_byte_array_append (new_tbs_content, pre_start, pre_len);
	g_byte_array_append (new_tbs_content, new_revoked->data, new_revoked->len);
	if (post_len)
		g_byte_array_append (new_tbs_content, post_start, post_len);

	new_tbs = g_byte_array_new ();
	der_put_tlv (new_tbs, DER_TAG_SEQUENCE, new_tbs_content->data, new_tbs_content->len);

	/* Re-sign the rebuilt tbsCertList. */
	tbs_datum.data = new_tbs->data;
	tbs_datum.size = new_tbs->len;
	if (gnutls_privkey_sign_data2 (ca_key, sign_algo, 0, &tbs_datum, &sig) < 0)
		goto out;

	/* signatureValue BIT STRING: one leading "unused bits" octet = 0. */
	sigbits = g_byte_array_new ();
	g_byte_array_append (sigbits, (const guchar[]){ 0x00 }, 1);
	g_byte_array_append (sigbits, sig.data, sig.size);
	sigval = g_byte_array_new ();
	der_put_tlv (sigval, DER_TAG_BITSTRING, sigbits->data, sigbits->len);

	/* CertificateList = tbsCertList + signatureAlgorithm (copied) + sig */
	new_cl_content = g_byte_array_new ();
	g_byte_array_append (new_cl_content, new_tbs->data, new_tbs->len);
	g_byte_array_append (new_cl_content, sigalg.p, sigalg.total);
	g_byte_array_append (new_cl_content, sigval->data, sigval->len);

	new_cl = g_byte_array_new ();
	der_put_tlv (new_cl, DER_TAG_SEQUENCE, new_cl_content->data, new_cl_content->len);

	*out_der = g_malloc (new_cl->len);
	memcpy (*out_der, new_cl->data, new_cl->len);
	*out_len = new_cl->len;
	ok = TRUE;

out:
	if (sig.data)
		gnutls_free (sig.data);
	if (new_revoked_content) g_byte_array_free (new_revoked_content, TRUE);
	if (new_revoked)         g_byte_array_free (new_revoked, TRUE);
	if (new_tbs_content)     g_byte_array_free (new_tbs_content, TRUE);
	if (new_tbs)             g_byte_array_free (new_tbs, TRUE);
	if (sigbits)             g_byte_array_free (sigbits, TRUE);
	if (sigval)              g_byte_array_free (sigval, TRUE);
	if (new_cl_content)      g_byte_array_free (new_cl_content, TRUE);
	if (new_cl)              g_byte_array_free (new_cl, TRUE);

	return ok;
}
