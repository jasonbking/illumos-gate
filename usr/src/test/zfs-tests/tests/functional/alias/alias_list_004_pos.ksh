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
# An alias is only translated when it is a whole leading name component:
# with alias 'data', the names 'data', 'data/...', 'data@...' and
# 'data#...' refer to the aliased dataset, but 'datax' and 'data2/fs' do
# not.
#
# STRATEGY:
# 1. Delegate DS1 as 'data' and DS2 as 'datax'; boot the zone.
# 2. Verify, by comparing guids with the global zone, that 'data' is DS1
#    and 'datax' is DS2.
# 3. Verify 'data2' and 'data2/fs' do not exist in the zone.
# 4. In the zone, create data/fs, snapshot data@s and bookmark data#bm;
#    verify each appears in the zone under its aliased name and in the
#    global zone under DS1, and that nothing was created under DS2.
#

verify_runnable "global"

function cleanup
{
	alias_zone_reset
	alias_destroy_datasets $ALIAS_DS1 $ALIAS_DS2
}

log_assert "aliases are translated only as whole name components"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1 $ALIAS_DS2
alias_zone_boot_with $ALIAS_DS1:data $ALIAS_DS2:datax

alias_expect "guid of data" "$(alias_zone_get guid data)" \
    "$(get_prop guid $ALIAS_DS1)"
alias_expect "guid of datax" "$(alias_zone_get guid datax)" \
    "$(get_prop guid $ALIAS_DS2)"

log_mustnot zlogin $TESTZONE zfs list data2
log_mustnot zlogin $TESTZONE zfs list data2/fs

log_must zlogin $TESTZONE zfs create data/fs
log_must zlogin $TESTZONE zfs snapshot data@s
log_must zlogin $TESTZONE zfs bookmark data@s data#bm

typeset list
list=$(zlogin $TESTZONE zfs list -H -o name -t all -r data | sort)
alias_expect "zfs list -r data" "$list" \
    "$(print "data\ndata/fs\ndata@s" | sort)"
alias_expect "bookmarks of data" \
    "$(zlogin $TESTZONE zfs list -H -o name -t bookmark data)" "data#bm"

log_must datasetexists $ALIAS_DS1/fs
log_must snapexists $ALIAS_DS1@s
log_must zfs list -t bookmark $ALIAS_DS1#bm
alias_expect "contents of $ALIAS_DS2" \
    "$(zfs list -H -o name -t all -r $ALIAS_DS2)" $ALIAS_DS2

log_pass "aliases are translated only as whole name components"
