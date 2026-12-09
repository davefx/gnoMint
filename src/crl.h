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

#ifndef _CRL_WINDOW_H_
#define _CRL_WINDOW_H_

#include <glib.h>

/* RFC 5280 §5.3.1 CRLReason values. Code 7 is not used; 8 is removeFromCRL
 * (delta-CRL only) and is intentionally not offered as a revocation reason.
 * GNOMINT_CRL_REASON_NONE is a gnoMint-internal sentinel meaning "no reason stored"
 * (NULL revocation_reason column) and is never emitted into a CRL. */
typedef enum {
	GNOMINT_CRL_REASON_NONE                  = -1,
	GNOMINT_CRL_REASON_UNSPECIFIED           = 0,
	GNOMINT_CRL_REASON_KEY_COMPROMISE        = 1,
	GNOMINT_CRL_REASON_CA_COMPROMISE         = 2,
	GNOMINT_CRL_REASON_AFFILIATION_CHANGED   = 3,
	GNOMINT_CRL_REASON_SUPERSEDED            = 4,
	GNOMINT_CRL_REASON_CESSATION_OF_OPERATION = 5,
	GNOMINT_CRL_REASON_CERTIFICATE_HOLD      = 6,
	GNOMINT_CRL_REASON_PRIVILEGE_WITHDRAWN   = 9,
	GNOMINT_CRL_REASON_AA_COMPROMISE         = 10
} CrlReason;

/* TRUE if reason is a real RFC 5280 reasonCode that should be embedded in the
 * CRL (i.e. 0..10 excluding the gaps, but NOT the NONE sentinel). */
gboolean crl_reason_is_valid (gint reason);

/* Human-readable, translated name for display ("Key compromise"). Returns a
 * sensible string for any input, including GNOMINT_CRL_REASON_NONE ("Unspecified"). */
const gchar *crl_reason_get_name (gint reason);

/* Short canonical machine token used by the CLI ("keyCompromise"). */
const gchar *crl_reason_get_token (gint reason);

/* Parse a CLI-supplied reason: accepts a canonical token (case-insensitive)
 * or a decimal code. Returns the CrlReason, or GNOMINT_CRL_REASON_NONE if invalid. */
gint crl_reason_parse (const gchar *str);

/* NULL-terminated array of the reasons offered in the UI, in display order. */
const CrlReason *crl_reason_list (void);

#ifndef GNOMINTCLI
#include <gtk/gtk.h>
void crl_window_display (void);
void crl_cancel_clicked_cb (GtkButton *button, gpointer userdata);
void crl_ok_clicked_cb (GtkButton *button, gpointer userdata);
#endif

#ifdef GNOMINTCLI
gchar * crl_generate (guint64 ca_id, gchar *filename);
#else
typedef void (*CrlGenerateCallback)(gchar *error, gpointer user_data);
void crl_generate (guint64 ca_id, gchar *filename,
                   CrlGenerateCallback cb, gpointer user_data);
#endif

#endif
