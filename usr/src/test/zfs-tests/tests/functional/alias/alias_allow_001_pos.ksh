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
# Delegated permissions can be granted and removed inside a zone using
# aliased names.  'zfs allow' on an aliased dataset shows permissions only
# under aliased names, hiding permissions set above the alias; for a
# dataset delegated without an alias, permissions on its global-zone
# parent are still shown as before.
#
# STRATEGY:
# 1. In the global zone, allow everyone 'snapshot' on $TESTPOOL/$TESTFS.
#    Delegate DS1 as al1 and DS3 without an alias; boot.  Create al1/fs.
# 2. In the zone, allow everyone create,mount on al1.
# 3. Verify 'zfs allow al1/fs' shows permissions on al1 and no real
#    dataset names; verify the global zone sees them on DS1.
# 4. Verify 'zfs allow DS3' still shows the permissions on
#    $TESTPOOL/$TESTFS.
# 5. Remove the permissions in the zone; verify they are gone.
#

verify_runnable "global"

function cleanup
{
	typeset ds

	alias_zone_reset
	# -R: some tests leave clones that depend on other test datasets
	for ds in $ALIAS_DS1 $ALIAS_DS3; do
		datasetexists $ds && log_must zfs destroy -R $ds
	done
}

log_assert "zfs allow works by alias"

function cleanup_allow
{
	zfs unallow -e snapshot $TESTPOOL/$TESTFS
	cleanup
}
log_onexit cleanup_allow

alias_zone_install
alias_create_datasets $ALIAS_DS1 $ALIAS_DS3
log_must zfs allow -e snapshot $TESTPOOL/$TESTFS
alias_zone_boot_with $ALIAS_DS1:al1 $ALIAS_DS3
log_must zlogin $TESTZONE zfs create al1/fs

log_must zlogin $TESTZONE zfs allow -e create,mount al1

typeset out
out=$(zlogin $TESTZONE zfs allow al1/fs) || log_fail "zfs allow failed"
print -r -- "$out"
print -r -- "$out" | grep -q "Permissions on al1 " || \
    log_fail "'zfs allow al1/fs' does not show permissions on al1"
print -r -- "$out" | grep -q "$TESTPOOL" && \
    log_fail "'zfs allow al1/fs' shows real dataset names"
zfs allow $ALIAS_DS1 | grep -q "Permissions on $ALIAS_DS1 " || \
    log_fail "global zone does not see permissions on $ALIAS_DS1"

out=$(zlogin $TESTZONE zfs allow $ALIAS_DS3) || log_fail "zfs allow failed"
print -r -- "$out" | grep -q "Permissions on $TESTPOOL/$TESTFS " || \
    log_fail "'zfs allow $ALIAS_DS3' does not show its parent's permissions"

log_must zlogin $TESTZONE zfs unallow -e create,mount al1
zlogin $TESTZONE zfs allow al1 | grep -q "Permissions on al1 " && \
    log_fail "permissions on al1 remain after unallow"
zfs allow $ALIAS_DS1 | grep -q "Permissions on $ALIAS_DS1 " && \
    log_fail "permissions on $ALIAS_DS1 remain after unallow"

log_pass "zfs allow works by alias"
