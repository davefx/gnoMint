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

#include <libintl.h>
#include <gio/gio.h>

#include <glib/gi18n.h>

#include "preferences.h"


static GSettings * preferences_settings;

void preferences_init (int argc, char **argv)
{
        preferences_settings = g_settings_new ("io.github.davefx.gnoMint");
}


gboolean preferences_get_gnome_keyring_export ()
{
        return g_settings_get_boolean (preferences_settings, "gnome-keyring-export");
}

void preferences_set_gnome_keyring_export (gboolean new_value)
{
        g_settings_set_boolean (preferences_settings, "gnome-keyring-export", new_value);
}

gint preferences_get_expire_warning_days (void)
{
        if (!preferences_settings)
                return 30;  /* default if uninitialised */
        return g_settings_get_int (preferences_settings, "expire-warning-days");
}

gboolean preferences_get_allow_expired_ca_signing (void)
{
        if (!preferences_settings)
                return FALSE;
        {
                /* The key is newer than the rest of the schema: an older
                 * installed gschema must yield the safe default instead of
                 * making GLib abort. */
                GSettingsSchema *schema = NULL;
                gboolean has_key;
                g_object_get (preferences_settings, "settings-schema", &schema, NULL);
                has_key = schema && g_settings_schema_has_key (schema, "allow-expired-ca-signing");
                if (schema)
                        g_settings_schema_unref (schema);
                if (! has_key)
                        return FALSE;
        }
        return g_settings_get_boolean (preferences_settings, "allow-expired-ca-signing");
}


void preferences_deinit ()
{
        g_object_unref (preferences_settings);
        preferences_settings = NULL;
}

