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


#include <config.h>

#include <glib-object.h>
#include <gtk/gtk.h>
#include <libintl.h>
#include <stdlib.h>
#include <string.h>

#include "new_ca_window.h"
#include "creation_process_window.h"
#include "ca_file.h"
#include "tls.h"
#include "pkey_manage.h"
#include "country_table.h"
#include "san_manager.h"

#include <glib/gi18n.h>
#include "dialog.h"
#include "gnomint_time.h"

GtkBuilder * new_ca_window_gtkb = NULL;
GtkWidget *san_manager_widget = NULL;

G_MODULE_EXPORT void on_new_ca_privkey_type_toggle (GtkCheckButton *button,
                                                    gpointer        user_data);

void new_ca_window_display()
{
	// Workaround for libglade
	GtkBuilder *san_builder;
	GtkWidget *alignment;
	gchar *ui_file;

	new_ca_window_gtkb = gtk_builder_new();
	ui_file = g_build_filename (PACKAGE_DATA_DIR, "gnomint", "new_ca_window.ui", NULL);
	gtk_builder_add_from_file(new_ca_window_gtkb, ui_file, NULL);
	g_free(ui_file);
	
	
	country_table_populate_dropdown(GTK_DROP_DOWN(gtk_builder_get_object(new_ca_window_gtkb, "country_combobox")));

	gtk_check_button_set_active(GTK_CHECK_BUTTON(gtk_builder_get_object (new_ca_window_gtkb, "rsa_radiobutton")), TRUE);

	gtk_spin_button_set_value (GTK_SPIN_BUTTON(gtk_builder_get_object(new_ca_window_gtkb, "keylength_spinbutton")), 2048);

	// Initialize SAN manager widget
	san_builder = gtk_builder_new();
	ui_file = g_build_filename(PACKAGE_DATA_DIR, "gnomint", "san_manager_widget.ui", NULL);
	gtk_builder_add_from_file(san_builder, ui_file, NULL);
	g_free(ui_file);
	san_manager_widget = san_manager_create(san_builder, "san_manager_vbox");
	
	if (san_manager_widget) {
		alignment = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "san_alignment"));
		gtk_box_append(GTK_BOX(alignment), san_manager_widget);
		gtk_widget_set_visible(san_manager_widget, TRUE);
	}

	/* Connect signals explicitly (gtk_builder_connect_signals removed in GTK 4) */
	GtkWidget *w;
	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "rsa_radiobutton"));
	if (w) g_signal_connect(w, "notify::active", G_CALLBACK(on_new_ca_privkey_type_toggle), NULL);
	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "dsa_radiobutton"));
	if (w) g_signal_connect(w, "notify::active", G_CALLBACK(on_new_ca_privkey_type_toggle), NULL);
	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "ecdsa_radiobutton"));
	if (w) g_signal_connect(w, "notify::active", G_CALLBACK(on_new_ca_privkey_type_toggle), NULL);
	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "eddsa_radiobutton"));
	if (w) g_signal_connect(w, "notify::active", G_CALLBACK(on_new_ca_privkey_type_toggle), NULL);
	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "mldsa_radiobutton"));
	if (w) {
		g_signal_connect(w, "notify::active", G_CALLBACK(on_new_ca_privkey_type_toggle), NULL);
		/* ML-DSA needs GnuTLS >= 3.8.10 built with leancrypto: offer it
		 * only when the runtime probe says it works, and say why if not. */
		if (! tls_mldsa_available ()) {
			gtk_widget_set_sensitive (w, FALSE);
			gchar *tip = g_strdup_printf (_("Not available: %s"),
			                              tls_mldsa_unavailable_reason ());
			gtk_widget_set_tooltip_text (w, tip);
			g_free (tip);
		}
	}

	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "new_ca_pwd_protect_yes_radiobutton"));
	if (w) g_signal_connect(w, "toggled", G_CALLBACK(on_new_ca_pwd_protect_radiobutton_toggled), NULL);
	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "new_ca_pwd_protect_no_radiobutton"));
	if (w) g_signal_connect(w, "toggled", G_CALLBACK(on_new_ca_pwd_protect_radiobutton_toggled), NULL);

	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "new_ca_pwd_entry_1"));
	if (w) g_signal_connect(w, "changed", G_CALLBACK(on_new_ca_pwd_entry_changed), NULL);
	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "new_ca_pwd_entry_2"));
	if (w) g_signal_connect(w, "changed", G_CALLBACK(on_new_ca_pwd_entry_changed), NULL);

	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "cn_entry"));
	if (w) g_signal_connect(w, "changed", G_CALLBACK(on_cn_entry_changed), NULL);

	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "new_ca_next1"));
	if (w) g_signal_connect(w, "clicked", G_CALLBACK(on_new_ca_next1_clicked), NULL);
	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "new_ca_previous2"));
	if (w) g_signal_connect(w, "clicked", G_CALLBACK(on_new_ca_previous2_clicked), NULL);
	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "new_ca_next2"));
	if (w) g_signal_connect(w, "clicked", G_CALLBACK(on_new_ca_next2_clicked), NULL);
	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "new_ca_previous3"));
	if (w) g_signal_connect(w, "clicked", G_CALLBACK(on_new_ca_previous3_clicked), NULL);
	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "new_ca_commit"));
	if (w) g_signal_connect(w, "clicked", G_CALLBACK(on_new_ca_commit_clicked), NULL);
	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "new_ca_cancel1"));
	if (w) g_signal_connect(w, "clicked", G_CALLBACK(on_new_ca_cancel_clicked), NULL);
	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "new_ca_cancel2"));
	if (w) g_signal_connect(w, "clicked", G_CALLBACK(on_new_ca_cancel_clicked), NULL);
	w = GTK_WIDGET(gtk_builder_get_object(new_ca_window_gtkb, "new_ca_cancel3"));
	if (w) g_signal_connect(w, "clicked", G_CALLBACK(on_new_ca_cancel_clicked), NULL);

	on_new_ca_privkey_type_toggle (NULL, NULL);

	{
		static const char *bbox_ids[] = {
			"hbuttonbox1", "hbuttonbox12", "hbuttonbox4", NULL
		};
		dialog_notebook_fix_tab_focus (
		    GTK_NOTEBOOK (gtk_builder_get_object (new_ca_window_gtkb, "new_ca_notebook")),
		    bbox_ids, new_ca_window_gtkb);
	}

	gtk_widget_set_visible (
	    GTK_WIDGET (gtk_builder_get_object (new_ca_window_gtkb, "new_ca_window")), TRUE);

	gtk_window_set_transient_for (GTK_WINDOW (gtk_builder_get_object (new_ca_window_gtkb, "new_ca_window")),
	    dialog_get_main_window ());
	gtk_window_present (GTK_WINDOW (gtk_builder_get_object (new_ca_window_gtkb, "new_ca_window")));
}



// TAB Manage

void new_ca_tab_activate (int tab_number)
{
	GtkNotebook *notebook = GTK_NOTEBOOK(gtk_builder_get_object (new_ca_window_gtkb, "new_ca_notebook"));
	
	gtk_notebook_set_current_page (notebook, tab_number);

}

G_MODULE_EXPORT void on_new_ca_privkey_type_toggle (GtkCheckButton *button,
						     gpointer        user_data)
{
	GtkCheckButton *rsatoggle   = GTK_CHECK_BUTTON (gtk_builder_get_object (new_ca_window_gtkb, "rsa_radiobutton"));
	GtkCheckButton *dsatoggle   = GTK_CHECK_BUTTON (gtk_builder_get_object (new_ca_window_gtkb, "dsa_radiobutton"));
	GtkCheckButton *ecdsatoggle = GTK_CHECK_BUTTON (gtk_builder_get_object (new_ca_window_gtkb, "ecdsa_radiobutton"));
	GtkCheckButton *mldsatoggle = GTK_CHECK_BUTTON (gtk_builder_get_object (new_ca_window_gtkb, "mldsa_radiobutton"));
	GtkWidget      *mldsa_combo = GTK_WIDGET (gtk_builder_get_object (new_ca_window_gtkb, "mldsa_level_combo"));
	GtkCheckButton *eddsatoggle = GTK_CHECK_BUTTON (gtk_builder_get_object (new_ca_window_gtkb, "eddsa_radiobutton"));

	GtkAdjustment *adj = GTK_ADJUSTMENT (gtk_builder_get_object (new_ca_window_gtkb, "adjustmentCAKeyLength"));
	GtkWidget *spin    = GTK_WIDGET (gtk_builder_get_object (new_ca_window_gtkb, "keylength_spinbutton"));
	GtkWidget *combo   = GTK_WIDGET (gtk_builder_get_object (new_ca_window_gtkb, "ecdsa_curve_combo"));
	GtkLabel  *label   = GTK_LABEL  (gtk_builder_get_object (new_ca_window_gtkb, "label21"));
	gdouble    value   = gtk_spin_button_get_value (GTK_SPIN_BUTTON (spin));

	if (mldsa_combo)
		gtk_widget_set_visible (mldsa_combo, FALSE);

	if (rsatoggle && gtk_check_button_get_active (rsatoggle)) {
		gtk_adjustment_set_upper (adj, 10240);
		gtk_widget_set_visible(spin, TRUE);
		if (combo) gtk_widget_set_visible(combo, FALSE);
		if (label) {
			gtk_label_set_text (label, _("Private key bit length:"));
			gtk_widget_set_visible(GTK_WIDGET(label), TRUE);
		}
	} else if (dsatoggle && gtk_check_button_get_active(dsatoggle)) {
		gtk_adjustment_set_upper (adj, 3072);
		if (value > 3072)
			gtk_spin_button_set_value (GTK_SPIN_BUTTON (spin), 3072);
		gtk_widget_set_visible(spin, TRUE);
		if (combo) gtk_widget_set_visible(combo, FALSE);
		if (label) {
			gtk_label_set_text (label, _("Private key bit length:"));
			gtk_widget_set_visible(GTK_WIDGET(label), TRUE);
		}
	} else if (ecdsatoggle && gtk_check_button_get_active(ecdsatoggle)) {
		gtk_widget_set_visible(spin, FALSE);
		if (combo) {
			gtk_widget_set_visible(combo, TRUE);
			if (gtk_drop_down_get_selected (GTK_DROP_DOWN (combo)) == GTK_INVALID_LIST_POSITION)
				gtk_drop_down_set_selected (GTK_DROP_DOWN (combo), 0);
		}
		if (label) {
			gtk_label_set_text (label, _("ECDSA curve:"));
			gtk_widget_set_visible(GTK_WIDGET(label), TRUE);
		}
	} else if (mldsatoggle && gtk_check_button_get_active (mldsatoggle)) {
		gtk_widget_set_visible(spin, FALSE);
		if (combo) gtk_widget_set_visible(combo, FALSE);
		if (mldsa_combo) gtk_widget_set_visible (mldsa_combo, TRUE);
		if (label) {
			gtk_label_set_text (label, _("ML-DSA parameter set:"));
			gtk_widget_set_visible(GTK_WIDGET(label), TRUE);
		}
	} else if (eddsatoggle && gtk_check_button_get_active(eddsatoggle)) {
		gtk_widget_set_visible(spin, FALSE);
		if (combo) gtk_widget_set_visible(combo, FALSE);
		if (label) gtk_widget_set_visible(GTK_WIDGET(label), FALSE);
	}
}


G_MODULE_EXPORT void on_cn_entry_changed (GtkEditable *editable,
			 gpointer user_data) 
{
	GtkButton *button = GTK_BUTTON(gtk_builder_get_object (new_ca_window_gtkb, "new_ca_next1"));

	if (strlen (gtk_editable_get_text(GTK_EDITABLE(editable)))) 
		gtk_widget_set_sensitive (GTK_WIDGET(button), TRUE);
	else
		gtk_widget_set_sensitive (GTK_WIDGET(button), FALSE);
		
}

G_MODULE_EXPORT void on_new_ca_next1_clicked (GtkButton *widget,
			      gpointer user_data)
{
	GtkEditable *cn = GTK_EDITABLE(gtk_builder_get_object (new_ca_window_gtkb, "cn_entry"));
	if (!strlen (gtk_editable_get_text (cn))) {
		dialog_error (_("Please enter a Common Name (CN) for the CA."));
		return;
	}
	new_ca_tab_activate (1);
}

G_MODULE_EXPORT void on_new_ca_previous2_clicked (GtkButton *widget,
				  gpointer user_data) 
{
	new_ca_tab_activate (0);
}

G_MODULE_EXPORT void on_new_ca_next2_clicked (GtkButton *widget,
			      gpointer user_data) 
{
	new_ca_tab_activate (2);
}

G_MODULE_EXPORT void on_new_ca_previous3_clicked (GtkButton *widget,
				  gpointer user_data) 
{
	new_ca_tab_activate (1);
}

G_MODULE_EXPORT void on_new_ca_cancel_clicked (GtkButton *widget,
			       gpointer user_data) 
{
	
	GtkWindow *window = GTK_WINDOW(gtk_builder_get_object (new_ca_window_gtkb, "new_ca_window"));

	gtk_window_destroy(GTK_WINDOW(GTK_WIDGET(window)));
	
}


G_MODULE_EXPORT void on_new_ca_pwd_entry_changed (GtkEntry *entry,
				       gpointer user_data)
{
	const gchar *text1;
	const gchar *text2;
	
	GtkEntry *pwd_entry_1 = GTK_ENTRY(gtk_builder_get_object (new_ca_window_gtkb, "new_ca_pwd_entry_1"));
	GtkEntry *pwd_entry_2 = GTK_ENTRY(gtk_builder_get_object (new_ca_window_gtkb, "new_ca_pwd_entry_2"));
	GtkButton *commit_button = GTK_BUTTON(gtk_builder_get_object (new_ca_window_gtkb, "new_ca_commit"));

	text1 = gtk_editable_get_text(GTK_EDITABLE(pwd_entry_1));
	text2 = gtk_editable_get_text(GTK_EDITABLE(pwd_entry_2));

	if (strlen(text1) && strlen(text2) && ! strcmp(text1, text2)) {
		gtk_widget_set_sensitive (GTK_WIDGET(commit_button), TRUE);		
	} else {
		gtk_widget_set_sensitive (GTK_WIDGET(commit_button), FALSE);		
	}

}


G_MODULE_EXPORT void on_new_ca_pwd_protect_radiobutton_toggled (GtkCheckButton *radiobutton, 
						     gpointer user_data)
{
	GtkCheckButton *yes = GTK_CHECK_BUTTON(gtk_builder_get_object (new_ca_window_gtkb, 
								     "new_ca_pwd_protect_yes_radiobutton"));
	GtkLabel *pwd_label_1 = GTK_LABEL(gtk_builder_get_object (new_ca_window_gtkb, "new_ca_pwd_label_1"));
	GtkLabel *pwd_label_2 = GTK_LABEL(gtk_builder_get_object (new_ca_window_gtkb, "new_ca_pwd_label_2"));
	GtkEntry *pwd_entry_1 = GTK_ENTRY(gtk_builder_get_object (new_ca_window_gtkb, "new_ca_pwd_entry_1"));
	GtkEntry *pwd_entry_2 = GTK_ENTRY(gtk_builder_get_object (new_ca_window_gtkb, "new_ca_pwd_entry_2"));
	GtkButton *commit_button = GTK_BUTTON(gtk_builder_get_object (new_ca_window_gtkb, "new_ca_commit"));

	if (gtk_check_button_get_active (GTK_CHECK_BUTTON(yes))) {
		gtk_widget_set_sensitive (GTK_WIDGET(pwd_label_1), TRUE);
		gtk_widget_set_sensitive (GTK_WIDGET(pwd_label_2), TRUE);
		gtk_widget_set_sensitive (GTK_WIDGET(pwd_entry_1), TRUE);
		gtk_widget_set_sensitive (GTK_WIDGET(pwd_entry_2), TRUE);
		on_new_ca_pwd_entry_changed (pwd_entry_1, NULL);
	} else {
		gtk_widget_set_sensitive (GTK_WIDGET(pwd_label_1), FALSE);
		gtk_widget_set_sensitive (GTK_WIDGET(pwd_label_2), FALSE);
		gtk_widget_set_sensitive (GTK_WIDGET(pwd_entry_1), FALSE);
		gtk_widget_set_sensitive (GTK_WIDGET(pwd_entry_2), FALSE);
		gtk_widget_set_sensitive (GTK_WIDGET(commit_button), TRUE);		
	}

}


static void
__new_ca_commit_password_cb (gchar *password, gpointer user_data)
{
	TlsCreationData *ca_creation_data = (TlsCreationData *) user_data;
	GtkWindow *window;

	if (!password) {
		/* The user hasn't provided a valid password */
		tls_creation_data_free (ca_creation_data);
		return;
	}

	ca_creation_data->password = password;

	window = GTK_WINDOW(gtk_builder_get_object (new_ca_window_gtkb, "new_ca_window"));
	gtk_window_destroy(GTK_WINDOW(GTK_WIDGET(window)));

	creation_process_window_ca_display (ca_creation_data);
}

/* Key type and size currently chosen in the window: TLS_KEY_TYPE_* and
 * bit length (RSA/DSA), curve size (ECDSA), 0 (Ed25519) or ML-DSA
 * parameter set (44/65/87). Walks the radios most specific first. */
void
new_ca_window_read_key_choice (gint *key_type, gint *key_bitlength)
{
	GtkWidget *mldsa = GTK_WIDGET (gtk_builder_get_object (new_ca_window_gtkb, "mldsa_radiobutton"));
	GtkWidget *eddsa = GTK_WIDGET (gtk_builder_get_object (new_ca_window_gtkb, "eddsa_radiobutton"));
	GtkWidget *ecdsa = GTK_WIDGET (gtk_builder_get_object (new_ca_window_gtkb, "ecdsa_radiobutton"));
	GtkWidget *dsa   = GTK_WIDGET (gtk_builder_get_object (new_ca_window_gtkb, "dsa_radiobutton"));

	if (mldsa && gtk_widget_get_sensitive (mldsa) &&
	    gtk_check_button_get_active (GTK_CHECK_BUTTON (mldsa)))
		*key_type = TLS_KEY_TYPE_MLDSA;
	else if (eddsa && gtk_check_button_get_active (GTK_CHECK_BUTTON (eddsa)))
		*key_type = TLS_KEY_TYPE_EDDSA;
	else if (ecdsa && gtk_check_button_get_active (GTK_CHECK_BUTTON (ecdsa)))
		*key_type = TLS_KEY_TYPE_ECDSA;
	else if (dsa && gtk_check_button_get_active (GTK_CHECK_BUTTON (dsa)))
		*key_type = TLS_KEY_TYPE_DSA;
	else
		*key_type = TLS_KEY_TYPE_RSA;

	if (*key_type == TLS_KEY_TYPE_MLDSA) {
		static const int levels[] = { 44, 65, 87 };
		GtkDropDown *dd = GTK_DROP_DOWN (gtk_builder_get_object (new_ca_window_gtkb, "mldsa_level_combo"));
		guint sel = dd ? gtk_drop_down_get_selected (dd) : GTK_INVALID_LIST_POSITION;
		*key_bitlength = (sel < G_N_ELEMENTS (levels)) ? levels[sel] : 87;
	} else if (*key_type == TLS_KEY_TYPE_ECDSA) {
		static const int ecdsa_bitlengths[] = { 256, 384, 521 };
		GtkDropDown *dd = GTK_DROP_DOWN (gtk_builder_get_object (new_ca_window_gtkb, "ecdsa_curve_combo"));
		guint sel = dd ? gtk_drop_down_get_selected (dd) : GTK_INVALID_LIST_POSITION;
		*key_bitlength = (sel < G_N_ELEMENTS (ecdsa_bitlengths)) ? ecdsa_bitlengths[sel] : 256;
	} else if (*key_type == TLS_KEY_TYPE_EDDSA) {
		*key_bitlength = 0;  /* fixed by the curve */
	} else {
		GtkWidget *spin = GTK_WIDGET (gtk_builder_get_object (new_ca_window_gtkb, "keylength_spinbutton"));
		*key_bitlength = gtk_spin_button_get_value_as_int (GTK_SPIN_BUTTON (spin));
	}
}

G_MODULE_EXPORT void on_new_ca_commit_clicked (GtkButton *widg,
			       gpointer user_data)
{
	TlsCreationData *ca_creation_data = NULL;

	GtkWidget *widget = NULL;
	GtkWindow *window = NULL;
	gint active = -1;
	gchar *text = NULL;

	time_t tmp;
	struct tm * expiration_time;

	ca_creation_data = g_new0 (TlsCreationData, 1);
	{
		GtkDropDown *country_dd = GTK_DROP_DOWN(gtk_builder_get_object (new_ca_window_gtkb, "country_combobox"));
		const gchar *code = country_table_get_code (country_dd);
		if (code)
			ca_creation_data->country = g_strndup (code, 2);
		else
			ca_creation_data->country = NULL;
	}
		
	widget = GTK_WIDGET(gtk_builder_get_object (new_ca_window_gtkb, "st_entry"));
	text = (gchar *) gtk_editable_get_text(GTK_EDITABLE(widget));
	if (strlen (text))
		ca_creation_data->state = g_strdup (text);
	else
		ca_creation_data->state = NULL;

	widget = GTK_WIDGET(gtk_builder_get_object (new_ca_window_gtkb, "city_entry"));
	text = (gchar *) gtk_editable_get_text(GTK_EDITABLE(widget));
	if (strlen (text))
		ca_creation_data->city = g_strdup (text);
	else
		ca_creation_data->city = NULL;

	widget = GTK_WIDGET(gtk_builder_get_object (new_ca_window_gtkb, "o_entry"));
	text = (gchar *) gtk_editable_get_text(GTK_EDITABLE(widget));
	if (strlen (text))
		ca_creation_data->org = g_strdup (text);
	else
		ca_creation_data->org = NULL;

	widget = GTK_WIDGET(gtk_builder_get_object (new_ca_window_gtkb, "ou_entry"));
	text = (gchar *) gtk_editable_get_text(GTK_EDITABLE(widget));
	if (strlen (text))
		ca_creation_data->ou = g_strdup (text);
	else
		ca_creation_data->ou = NULL;

	widget = GTK_WIDGET(gtk_builder_get_object (new_ca_window_gtkb, "cn_entry"));
	text = (gchar *) gtk_editable_get_text(GTK_EDITABLE(widget));
	if (strlen (text))
		ca_creation_data->cn = g_strdup (text);
	else
		ca_creation_data->cn = NULL;

	widget = GTK_WIDGET(gtk_builder_get_object (new_ca_window_gtkb, "email_entry"));
	text = (gchar *) gtk_editable_get_text(GTK_EDITABLE(widget));
	if (strlen (text))
		ca_creation_data->emailAddress = g_strdup (text);
	else
		ca_creation_data->emailAddress = NULL;

	// Get SANs from SAN manager widget
	if (san_manager_widget) {
		gchar *san_string = san_manager_get_string(san_manager_widget);
		if (san_string && san_string[0])
			ca_creation_data->subject_alt_name = san_string;
		else {
			g_free(san_string);
			ca_creation_data->subject_alt_name = NULL;
		}
	} else {
		ca_creation_data->subject_alt_name = NULL;
	}

	new_ca_window_read_key_choice (&ca_creation_data->key_type, &ca_creation_data->key_bitlength);

	widget = GTK_WIDGET(gtk_builder_get_object (new_ca_window_gtkb, "months_before_expiration_spinbutton"));
	active = gtk_spin_button_get_value_as_int (GTK_SPIN_BUTTON(widget));
	ca_creation_data->key_months_before_expiration = active;

	tmp = time (NULL);	
	ca_creation_data->activation = tmp;
	
	expiration_time = g_new (struct tm,1);
#ifndef WIN32
	localtime_r (&tmp, expiration_time);
#else
	expiration_time = localtime(&tmp);
#endif
	expiration_time->tm_mon = expiration_time->tm_mon + ca_creation_data->key_months_before_expiration;
	expiration_time->tm_year = expiration_time->tm_year + (expiration_time->tm_mon / 12);
	expiration_time->tm_mon = expiration_time->tm_mon % 12;
	{
		gboolean exp_overflow = FALSE;
		ca_creation_data->expiration = gnomint_mktime_checked (expiration_time, &exp_overflow);
		if (exp_overflow)
			dialog_info (_("This system uses a 32-bit time_t and cannot represent "
				       "dates after 2038-01-19. The new CA's expiration date has "
				       "been clamped to that limit. To issue longer-lived CAs, "
				       "run gnoMint on a 64-bit platform."));
	}
#ifndef WIN32
	g_free (expiration_time);
#endif


	widget = GTK_WIDGET(gtk_builder_get_object (new_ca_window_gtkb, "crl_distribution_point_entry"));
	text = (gchar *) gtk_editable_get_text(GTK_EDITABLE(widget));
	if (strlen (text))
		ca_creation_data->crl_distribution_point = g_strdup (text);
	else
		ca_creation_data->crl_distribution_point = NULL;


	if (ca_file_is_password_protected()) {
		pkey_manage_ask_password (__new_ca_commit_password_cb, ca_creation_data);
		return;
        }

	window = GTK_WINDOW(gtk_builder_get_object (new_ca_window_gtkb, "new_ca_window"));
	gtk_window_destroy(GTK_WINDOW(GTK_WIDGET(window)));

	creation_process_window_ca_display (ca_creation_data);
	




}




