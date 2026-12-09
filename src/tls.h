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

#ifndef _TLS_H_
#define _TLS_H_

#include "uint160.h"

#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <gnutls/pkcs12.h>
#include <gnutls/abstract.h>
#include <stdio.h>

#define TLS_INVALID_PASSWORD GNUTLS_E_DECRYPTION_FAILED
#define TLS_NON_MATCHING_PRIVATE_KEY -2000

typedef struct {
	gchar * country;
	gchar * state;
	gchar * city;
	gchar * org;
	gchar * ou;
	gchar * cn;
	gchar * emailAddress;

	gint key_type;
	gint key_bitlength;

	gint key_months_before_expiration;
	time_t activation;
	time_t expiration;

	gchar * crl_distribution_point;

	gchar * password; 

        gchar * parent_ca_id_str;

	gchar * subject_alt_name; // Comma-separated list of SANs (e.g., "DNS:example.com,DNS:*.example.com,IP:192.168.1.1")
} TlsCreationData;

typedef struct {
	gint key_months_before_expiration;
	time_t activation;
	time_t expiration;
	
	UInt160 serial;

        gboolean ca;
        gboolean crl_signing;
	gboolean digital_signature;
	gboolean data_encipherment;
	gboolean key_encipherment;
	gboolean non_repudiation;
	gboolean key_agreement;

	gboolean email_protection;
	gboolean code_signing;
	gboolean web_client;
	gboolean web_server;
	gboolean time_stamping;
	gboolean ocsp_signing;
	gboolean any_purpose;

	gchar * crl_distribution_point;

	gchar * cadb_password;

	gchar * subject_alt_name; // Comma-separated list of SANs (e.g., "DNS:example.com,DNS:*.example.com,IP:192.168.1.1")

	/* Non-compliant override: let tls_generate_certificate sign with a CA
	 * whose certificate has already expired. FALSE (the g_new0 default)
	 * means refuse. Set from the hidden allow-expired-ca-signing key. */
	gboolean allow_expired_ca;

	/* Issuer Alternative Names (RFC 5280 4.2.1.7), same comma-separated
	 * format as subject_alt_name. NULL means "auto-derive from the issuing
	 * CA's SAN"; an empty string means "no IAN"; a non-empty string is used
	 * verbatim. */
	gchar * issuer_alt_name;

} TlsCertCreationData;

typedef struct __TlsCert {	
	UInt160 serial_number;

	gchar * cn;
	gchar * o;
	gchar * ou;
	gchar * c;
	gchar * st;
	gchar * l;
	gchar * dn;
	gchar * emailAddress;

	gchar * i_cn;
	gchar * i_o;
	gchar * i_ou;
	gchar * i_c;
	gchar * i_st;
	gchar * i_l;
	gchar * i_dn;
	gchar * i_emailAddress;

	gchar * sha1;
	gchar * md5;
	gchar * sha256;
	gchar * sha512;

	gchar * key_id;

        gchar * subject_key_id;
        gchar * issuer_key_id;

	gchar * crl_distribution_point;

	gchar * subject_alt_name; // Human-readable SANs (e.g., "DNS:example.com, IP:192.168.1.1")
	gchar * issuer_alt_name;  // Human-readable IANs (RFC 5280 4.2.1.7), same format

	GList * uses;

	/* 64-bit so a notBefore/notAfter past 2038 survives on 32-bit-time_t
	 * platforms (i386). Populated from GnuTLS's time_t getter when parsing
	 * a PEM (capped there on i386), but overridden from the database's
	 * 64-bit columns when the certificate is DB-resident — see
	 * ca_file_get_stored_cert_dates(). */
	gint64 expiration_time;
	gint64 activation_time;
} TlsCert;

typedef struct __TlsCsr {
	gchar * cn;
	gchar * o;
	gchar * ou;
	gchar * c;
	gchar * st;
	gchar * l;
	gchar * dn;
	gchar * emailAddress;

	gchar * key_id;
	
	gchar * subject_alt_name; // Human-readable SANs (e.g., "DNS:example.com, IP:192.168.1.1")
} TlsCsr;

void tls_init (void);

gchar * tls_generate_rsa_keys (TlsCreationData *creation_data,
			       gchar ** private_key,
			       gnutls_x509_privkey_t **key);

gchar * tls_generate_dsa_keys (TlsCreationData *creation_data,
			       gchar ** private_key,
			       gnutls_x509_privkey_t **key);

gchar * tls_generate_ecdsa_keys (TlsCreationData *creation_data,
			        gchar ** private_key,
			        gnutls_x509_privkey_t **key);

gchar * tls_generate_eddsa_keys (TlsCreationData *creation_data,
			        gchar ** private_key,
			        gnutls_x509_privkey_t **key);

/* key_type enum values used in TlsCreationData (consumed by the
 * dispatchers in ca_creation.c / csr_creation.c). */
typedef enum {
	TLS_KEY_TYPE_RSA   = 0,
	TLS_KEY_TYPE_DSA   = 1,
	TLS_KEY_TYPE_ECDSA = 2,
	TLS_KEY_TYPE_EDDSA = 3,
	/* ML-DSA (FIPS 204). key_bitlength holds the parameter set:
	 * 44, 65 or 87. Only usable when tls_mldsa_available(). */
	TLS_KEY_TYPE_MLDSA = 4,
} TlsKeyType;

/* TRUE when the GnuTLS we run against can actually generate and sign with
 * ML-DSA keys. GnuTLS >= 3.8.10 declares the algorithms in its headers but
 * only implements them when built with leancrypto, so this is a runtime
 * probe (done once, then cached). */
gboolean tls_mldsa_available (void);
/* Why ML-DSA is unavailable in this build (translated, static string). */
const gchar * tls_mldsa_unavailable_reason (void);

/* Digest to pass to GnuTLS signing calls for a key of algorithm `pk`:
 * ML-DSA signs the message itself (GNUTLS_DIG_UNKNOWN); every other
 * algorithm keeps `classic_default`. */
gnutls_digest_algorithm_t tls_sign_digest_for_pk (int pk,
                                                  gnutls_digest_algorithm_t classic_default);

gchar * tls_generate_mldsa_keys (TlsCreationData *creation_data,
                                 gchar **private_key,
                                 gnutls_x509_privkey_t **key);

gchar * tls_generate_pkcs8_encrypted_private_key (gchar *private_key, gchar *passphrase);
gchar * tls_load_pkcs8_private_key (gchar *pem, gchar *passphrase, const gchar * key_id, gint *tls_error);

gnutls_datum_t * tls_generate_pkcs12 (gchar *certificate, gchar *private_key, gchar *passphrase);

gchar * tls_generate_self_signed_certificate (TlsCreationData * creation_data, 
					      gnutls_x509_privkey_t *key,
					      gchar ** certificate);

gchar * tls_generate_csr (TlsCreationData * creation_data, 
			  gnutls_x509_privkey_t *key,
			  gchar ** csr);

/* Returns a newly allocated, user-readable error if the CA certificate in
 * ca_cert_pem must not issue certificates at time `now` (i.e. it has
 * expired), or NULL if it may. allow_expired turns the expiry refusal off. */
gchar * tls_ca_check_can_issue (const gchar *ca_cert_pem, time_t now,
				gboolean allow_expired);

gchar * tls_generate_certificate (TlsCertCreationData * creation_data,
				  gchar *csr_pem,
				  gchar *ca_cert_pem,
				  gchar *ca_priv_key_pem,
				  gchar **certificate);

TlsCert * tls_parse_cert_pem (const char * pem_certificate);

/* Reads only the validity period (notBefore/notAfter) from a certificate PEM,
 * as 64-bit Unix timestamps, without the cost of a full tls_parse_cert_pem().
 * Used to re-derive a date from the certificate when its database column is
 * NULL (i.e. the date could not be represented when the cert was stored). The
 * values come from GnuTLS's time_t getter, so on a 32-bit-time_t build they are
 * still capped at 2038 — callers should pass them through
 * gnomint_time_display_is_uncertain(). Returns TRUE on success. */
gboolean tls_cert_pem_get_validity (const gchar *pem_certificate,
                                    gint64 *activation, gint64 *expiration);

/* Fills `serial` with a cryptographically random serial number (128 bits of
 * CSPRNG entropy, positive DER INTEGER) per CA/Browser Forum BR 7.1, replacing
 * predictable sequential serials. Returns FALSE if the CSPRNG fails. */
gboolean tls_generate_random_serial (UInt160 *serial);

gboolean tls_is_ca_pem (const char * pem_certificate);
void tls_cert_free (TlsCert *);

TlsCsr * tls_parse_csr_pem (const char * pem_csr);
void tls_csr_free (TlsCsr *);

void tls_creation_data_free (TlsCreationData *cd);

gchar * tls_generate_crl (GList * revoked_certs, 
                          guchar *ca_pem, 
                          guchar *ca_private_key,
                          gint crl_version,
                          time_t current_timestamp,
                          time_t next_crl_timestamp);

gchar * tls_generate_dh_params (guint bits);

gboolean tls_cert_check_issuer (const gchar *cert_pem, const gchar *ca_pem);

gchar * tls_get_private_key_id (const gchar *privkey_pem);
gchar * tls_get_public_key_id (const gchar *certificate_pem);

#ifdef ADVANCED_GNUTLS
gchar * tls_get_csr_public_key_id (const gchar *csr_pem);
#endif

#endif
