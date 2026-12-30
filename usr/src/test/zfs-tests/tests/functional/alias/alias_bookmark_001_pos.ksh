#!/bin/ksh -p
#
# This file and its contents are supplied under the terms of the
# Common Development and Distribution License ("CDDL"), version 1.0.
# You may only use this file in accordance with the terms of version
# 1.0 of the CDDL.
#
# A full copy of the text of the CDDL should have accompanied this
# source.  A copy of the CDDL is also available via the Internet at
# http://www.illumos.org/license/CDDL.
#

#
# Copyright 2026 Jason King
#

. $STF_SUITE/tests/functional/alias/alias.kshlib

#
# DESCRIPTION:
# Bookmarks can be created, listed and destroyed inside a zone using
# aliased names; a bookmark cannot be created from a snapshot's real name.
#
# STRATEGY:
# 1. Delegate DS1 as al1; boot.  Snapshot al1@s and bookmark it as al1#bm.
# 2. Verify the zone lists al1#bm, the global zone has DS1#bm, and the
#    bookmark's guid matches DS1@s.
# 3. Verify bookmarking DS1@s by its real name fails.
# 4. Destroy al1#bm; verify it is gone in the global zone.
#

verify_runnable "global"

function cleanup
{
	typeset ds

	alias_zone_reset
	# -R: some tests leave clones that depend on other test datasets
	for ds in $ALIAS_DS1; do
		datasetexists $ds && log_must zfs destroy -R $ds
	done
}

log_assert "bookmarks can be created and destroyed by alias"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1
alias_zone_boot_with $ALIAS_DS1:al1

log_must zlogin $TESTZONE zfs snapshot al1@s
log_must zlogin $TESTZONE zfs bookmark al1@s al1#bm

alias_expect "bookmarks of al1" \
    "$(zlogin $TESTZONE zfs list -H -o name -t bookmark -r al1)" "al1#bm"
log_must zfs list -t bookmark $ALIAS_DS1#bm
alias_expect "guid of al1#bm" "$(alias_zone_get guid al1#bm)" \
    "$(get_prop guid $ALIAS_DS1@s)"

log_mustnot zlogin $TESTZONE zfs bookmark $ALIAS_DS1@s al1#bm2
log_mustnot zfs list -t bookmark $ALIAS_DS1#bm2

log_must zlogin $TESTZONE zfs destroy al1#bm
log_mustnot zfs list -t bookmark $ALIAS_DS1#bm

log_pass "bookmarks can be created and destroyed by alias"
