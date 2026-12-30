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
# Channel programs need privileges a zone does not have.  Running one from
# a zone, by alias or by real pool name, fails cleanly (and the system and
# zone keep running).
#
# STRATEGY:
# 1. Delegate DS1 as al1; boot.  Write a trivial channel program in the
#    zone.
# 2. Verify 'zfs program' (and 'zfs program -n') against al1 and against
#    $TESTPOOL fail.
# 3. Verify the zone still works.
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

log_assert "channel programs fail cleanly in a zone"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1
alias_zone_boot_with $ALIAS_DS1:al1

log_must zlogin $TESTZONE "echo 'return 0' > /tmp/alias.zcp"
log_mustnot zlogin $TESTZONE zfs program al1 /tmp/alias.zcp
log_mustnot zlogin $TESTZONE zfs program -n al1 /tmp/alias.zcp
log_mustnot zlogin $TESTZONE zfs program $TESTPOOL /tmp/alias.zcp
log_mustnot zlogin $TESTZONE zfs program -n $TESTPOOL /tmp/alias.zcp

alias_zone_visible al1

log_pass "channel programs fail cleanly in a zone"
