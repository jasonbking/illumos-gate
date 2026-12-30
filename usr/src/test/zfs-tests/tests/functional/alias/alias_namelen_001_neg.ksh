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
# An alias can be longer or shorter than the real name it stands for, so a
# name that fits in one form may not fit in the other:
#   - a dataset or snapshot whose aliased name would be too long must not be
#     shown to the zone (rather than handed to it truncated), and listing
#     must still succeed;
#   - creating a dataset whose aliased name fits but whose real name is too
#     long must fail cleanly.
#
# STRATEGY:
# 1. Delegate DS1 with a 150 character alias.  In the global zone give it a
#    child with a 120 character name and a snapshot with a 110 character
#    name (both fine as real names, too long as aliased names).
# 2. Delegate a dataset with a 200 character name as 'sh'.  Boot.
# 3. Verify 'zfs list -t all -r <long alias>' and a full 'zfs list -t all'
#    succeed, show only the long alias itself under it, and show no name of
#    255 or more characters.
# 4. Verify creating sh/<50 characters> (real name too long) fails and
#    creates nothing, while sh/<20 characters> works.
#

verify_runnable "global"

function mkname # length
{
	nawk -v n=$1 'BEGIN {
		s = ""
		for (i = 0; i < n; i++)
			s = s "a"
		print s
	}'
}

typeset longalias=$(mkname 150)
typeset longds=$TESTPOOL/$TESTFS/$(mkname 200)
typeset c120=$(mkname 120)
typeset s110=$(mkname 110)
typeset c50=$(mkname 50)
typeset c20=$(mkname 20)

function cleanup
{
	alias_zone_reset
	alias_destroy_datasets $ALIAS_DS1 $longds
}

function check_lengths # list
{
	print -r -- "$1" | nawk 'length($0) >= 255 { print; bad = 1 }
	    END { exit bad }' || log_fail "a name of 255+ characters is listed"
}

log_assert "names too long in one form are handled in the other"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1 $longds
log_must zfs create $ALIAS_DS1/$c120
log_must zfs snapshot $ALIAS_DS1@$s110
alias_zone_boot_with $ALIAS_DS1:$longalias $longds:sh

typeset list
list=$(zlogin $TESTZONE zfs list -H -o name -t all -r $longalias) || \
    log_fail "zfs list -r of the long alias failed"
check_lengths "$list"
alias_expect "datasets under the long alias" "$list" "$longalias"

list=$(zlogin $TESTZONE zfs list -H -o name -t all) || \
    log_fail "zfs list failed"
check_lengths "$list"

log_mustnot zlogin $TESTZONE zfs create sh/$c50
log_mustnot datasetexists $longds/$c50
log_must zlogin $TESTZONE zfs create sh/$c20
log_must datasetexists $longds/$c20

log_pass "names too long in one form are handled in the other"
