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
# When a zone has both aliased and non-aliased datasets with a common
# ancestor, 'zfs list' shows each dataset once; in particular the common
# ancestors (visible because of the non-aliased dataset) are not repeated.
#
# STRATEGY:
# 1. Delegate DS1 as al1, DS2 without an alias and DS3 as al3 (all under
#    $TESTPOOL/$TESTFS); boot the zone.
# 2. Verify 'zfs list' in the zone has no duplicate entries.
# 3. Verify $TESTPOOL and $TESTPOOL/$TESTFS each appear exactly once and
#    al1, al3 and DS2 are listed.
# 4. Verify 'zfs list -r DS2' shows only DS2.
#

verify_runnable "global"

function cleanup
{
	alias_zone_reset
	alias_destroy_datasets $ALIAS_DS1 $ALIAS_DS2 $ALIAS_DS3
}

log_assert "aliased and non-aliased datasets in one pool are listed once"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1 $ALIAS_DS2 $ALIAS_DS3
alias_zone_boot_with $ALIAS_DS1:al1 $ALIAS_DS2 $ALIAS_DS3:al3

typeset list dups
typeset -i n

list=$(zlogin $TESTZONE zfs list -H -o name) || \
    log_fail "zfs list in $TESTZONE failed"
dups=$(print -r -- "$list" | sort | uniq -d)
if [[ -n $dups ]]; then
	print -r -- "$list"
	log_fail "duplicate entries in zfs list: $dups"
fi

for ds in $TESTPOOL $TESTPOOL/$TESTFS; do
	n=$(print -r -- "$list" | grep -cx "$ds")
	((n == 1)) || log_fail "$ds listed $n times"
done
alias_zone_visible al1 al3 $ALIAS_DS2

alias_expect "zfs list -r $ALIAS_DS2" \
    "$(zlogin $TESTZONE zfs list -H -o name -r $ALIAS_DS2)" $ALIAS_DS2

log_pass "aliased and non-aliased datasets in one pool are listed once"
