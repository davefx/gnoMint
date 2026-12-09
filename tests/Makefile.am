## tests/Makefile.am — make check harness
##
## Stage 1 — static checks, no display needed (issue #42):
##   check_y2k38             Standalone Y2K38 verification
##   check_ui_consistency    Static .ui consistency checker
##
## Stage 2A — C runtime checks under headless Wayland (issue #43):
##   check_workflows         GTK workflow regression tests, run via
##                           run-headless.sh (weston headless backend).
##
## Stage 2B — end-to-end GUI tests under mutter headless Wayland:
##   check_gui_full.py       AT-SPI-driven black-box tests, run via
##                           run-mutter.sh (mutter --headless).

TESTS = check_y2k38 check_ui_consistency \
        check_workflows.sh check_gui_full_wrapper.sh \
        check_cli_email.sh check_cli_wizard.sh check_cli_parity.sh \
        check_cli_info.sh check_cli_lifecycle.sh \
        check_cli_keys.sh check_cli_banner.sh check_cli_import.sh \
        check_cli_importdir.sh check_cli_dhgen.sh check_cli_passphrase.py \
        check_cli_algorithms.sh check_cli_y2038.sh \
        check_cli_y2038_import.sh check_cli_y2038_backfill.sh \
        check_cli_mldsa.sh check_build_without_mldsa.sh \
        check_cli_expired_ca.sh check_cli_sign_cancel.sh \
        check_cli_crl_reasons.sh check_cli_ian.sh \
        check_cli_import_match.sh
check_PROGRAMS = check_y2k38 check_ui_consistency check_workflows

EXTRA_DIST = run-headless.sh run-gui-test.sh \
             check_workflows.sh check_gui_full_wrapper.sh \
             gui_harness.py check_gui_full.py \
             check_cli_email.sh check_cli_wizard.sh \
             check_cli_parity.sh check_cli_info.sh check_cli_lifecycle.sh \
             check_cli_keys.sh check_cli_banner.sh check_cli_import.sh \
             check_cli_importdir.sh check_cli_dhgen.sh \
             check_cli_passphrase.py check_cli_algorithms.sh \
             check_cli_y2038.sh check_cli_y2038_import.sh \
             check_cli_y2038_backfill.sh check_cli_mldsa.sh \
             check_build_without_mldsa.sh check_cli_expired_ca.sh \
             check_cli_sign_cancel.sh check_cli_crl_reasons.sh \
             check_cli_ian.sh check_cli_import_match.sh

AM_TESTS_ENVIRONMENT = \
	CC='$(CC)' abs_top_srcdir='$(abs_top_srcdir)' \
	abs_top_builddir='$(abs_top_builddir)' \
	GNOMINT_TEST_CFLAGS='$(GNOMINT_CFLAGS) $(GNOMINTCLI_CFLAGS)'; \
	export CC abs_top_srcdir abs_top_builddir GNOMINT_TEST_CFLAGS;

# ---------------------------------------------------------------
# Y2K38 verification — no GUI dependencies, just stdio + time.h.
# ---------------------------------------------------------------

check_y2k38_SOURCES = check_y2k38.c
# NOTE: deliberately does NOT force -D_TIME_BITS=64. This test must observe the
# platform's real time_t ABI (the same one the shipped gnomint binaries use), so
# that on legacy 32-bit-time_t platforms such as i386 it reports the Y2038 limit
# honestly (SKIP) instead of testing a 64-bit configuration the binaries don't
# actually use. See issue #86.
check_y2k38_CFLAGS = \
	-I$(top_srcdir) \
	-I$(top_builddir) \
	-D_FILE_OFFSET_BITS=64 \
	-DHAVE_CONFIG_H

# ---------------------------------------------------------------
# Static UI consistency checker
#
# Links against gnomint's GUI object files so signal handler
# symbols are resolvable via dlsym() at test time. The test
# never invokes GTK directly — it parses .ui XML and looks up
# handler names in the running test binary's symbol table.
#
# src/main.c provides main_window_gtkb and the on_*_activate
# handlers; it is compiled here with -DGNOMINT_UI_TEST so its
# main() is suppressed (see the #ifndef GNOMINT_UI_TEST guard
# at the bottom of src/main.c).
# ---------------------------------------------------------------

check_ui_consistency_SOURCES = \
	check_ui_consistency.c \
	$(top_srcdir)/src/main.c \
	$(top_srcdir)/src/cert_row.c \
	$(top_srcdir)/src/prop_node.c \
	$(top_srcdir)/src/ca_selector.c \
	$(top_srcdir)/src/country_table.c \
	$(top_srcdir)/src/new_ca_window.c \
	$(top_srcdir)/src/new_req_window.c \
	$(top_srcdir)/src/new_cert.c \
	$(top_srcdir)/src/cert_renewal.c \
	$(top_srcdir)/src/cert_diff.c \
	$(top_srcdir)/src/ca_bulk.c \
	$(top_srcdir)/src/creation_process_window.c \
	$(top_srcdir)/src/dialog.c \
	$(top_srcdir)/src/gnomint_time.c \
	$(top_srcdir)/src/ca.c \
	$(top_srcdir)/src/ca_creation.c \
	$(top_srcdir)/src/tls.c \
	$(top_srcdir)/src/ca_file.c \
	$(top_srcdir)/src/certificate_properties.c \
	$(top_srcdir)/src/ca_policy.c \
	$(top_srcdir)/src/csr_creation.c \
	$(top_srcdir)/src/csr_properties.c \
	$(top_srcdir)/src/pkey_manage.c \
	$(top_srcdir)/src/preferences-gui.c \
	$(top_srcdir)/src/preferences-window.c \
	$(top_srcdir)/src/crl.c \
	$(top_srcdir)/src/crl_asn1.c \
	$(top_srcdir)/src/uint160.c \
	$(top_srcdir)/src/import.c \
	$(top_srcdir)/src/export.c \
	$(top_srcdir)/src/san_entry.c \
	$(top_srcdir)/src/san_manager.c \
	$(top_srcdir)/src/wizard_window.c

check_ui_consistency_CFLAGS = \
	-I$(top_srcdir) \
	-I$(top_builddir) \
	-I$(top_srcdir)/src \
	$(GNOMINT_CFLAGS) \
	$(LIBGNUTLS_CFLAGS) \
	$(LIBGCRYPT_CFLAGS) \
	$(SQLITE_CFLAGS) \
	-DPACKAGE_DATA_DIR=\""$(datadir)"\" \
	-DGNOMINT_UI_DIR=\""$(abs_top_srcdir)/gui"\" \
	-DCOMPILATION_DATE=`date +%s` \
	-DHAVE_CONFIG_H \
	-DGDK_VERSION_MIN_REQUIRED=GDK_VERSION_4_10 \
	-DGNOMINT_UI_TEST

check_ui_consistency_LDADD = \
	$(GNOMINT_LIBS) \
	$(LIBGCRYPT_LIBS) \
	$(LIBGNUTLS_LIBS) \
	$(SQLITE_LIBS) \
	$(LTLIBINTL) \
	-ldl

check_ui_consistency_LDFLAGS = \
	-export-dynamic

# ---------------------------------------------------------------
# check_workflows — runtime GTK workflow tests under headless Wayland.
# Links the same GUI object files as check_ui_consistency so populate
# functions and global builders are reachable. Run by run-headless.sh
# which manages a weston subprocess.
# ---------------------------------------------------------------

check_workflows_SOURCES = \
	check_workflows.c \
	$(top_srcdir)/src/main.c \
	$(top_srcdir)/src/cert_row.c \
	$(top_srcdir)/src/prop_node.c \
	$(top_srcdir)/src/ca_selector.c \
	$(top_srcdir)/src/country_table.c \
	$(top_srcdir)/src/new_ca_window.c \
	$(top_srcdir)/src/new_req_window.c \
	$(top_srcdir)/src/new_cert.c \
	$(top_srcdir)/src/cert_renewal.c \
	$(top_srcdir)/src/cert_diff.c \
	$(top_srcdir)/src/ca_bulk.c \
	$(top_srcdir)/src/creation_process_window.c \
	$(top_srcdir)/src/dialog.c \
	$(top_srcdir)/src/gnomint_time.c \
	$(top_srcdir)/src/ca.c \
	$(top_srcdir)/src/ca_creation.c \
	$(top_srcdir)/src/tls.c \
	$(top_srcdir)/src/ca_file.c \
	$(top_srcdir)/src/certificate_properties.c \
	$(top_srcdir)/src/ca_policy.c \
	$(top_srcdir)/src/csr_creation.c \
	$(top_srcdir)/src/csr_properties.c \
	$(top_srcdir)/src/pkey_manage.c \
	$(top_srcdir)/src/preferences-gui.c \
	$(top_srcdir)/src/preferences-window.c \
	$(top_srcdir)/src/crl.c \
	$(top_srcdir)/src/crl_asn1.c \
	$(top_srcdir)/src/uint160.c \
	$(top_srcdir)/src/import.c \
	$(top_srcdir)/src/export.c \
	$(top_srcdir)/src/san_entry.c \
	$(top_srcdir)/src/san_manager.c \
	$(top_srcdir)/src/wizard_window.c

check_workflows_CFLAGS = \
	-I$(top_srcdir) \
	-I$(top_builddir) \
	-I$(top_srcdir)/src \
	$(GNOMINT_CFLAGS) \
	$(LIBGNUTLS_CFLAGS) \
	$(LIBGCRYPT_CFLAGS) \
	$(SQLITE_CFLAGS) \
	-DPACKAGE_DATA_DIR=\""$(datadir)"\" \
	-DGNOMINT_UI_DIR=\""$(abs_top_srcdir)/gui"\" \
	-DTEST_PEM_PATH=\""$(abs_top_srcdir)/certs/test-cert.pem"\" \
	-DTEST_FIXTURE_PATH=\""$(abs_top_srcdir)/certs/example-ca.gnomint"\" \
	-DCOMPILATION_DATE=`date +%s` \
	-DHAVE_CONFIG_H \
	-DGDK_VERSION_MIN_REQUIRED=GDK_VERSION_4_10 \
	-DGNOMINT_UI_TEST

check_workflows_LDADD = \
	$(GNOMINT_LIBS) \
	$(LIBGCRYPT_LIBS) \
	$(LIBGNUTLS_LIBS) \
	$(SQLITE_LIBS) \
	$(LTLIBINTL)

check_workflows_LDFLAGS = \
	-export-dynamic
