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
# Inside a zone, a pool is presented under the alias of each aliased
# dataset in it, and under its real name only if a dataset in it is
# delegated without an alias.
#
# STRATEGY:
# 1. Delegate DS1 as al1 and DS2 as al2 (both in $TESTPOOL); boot the zone.
# 2. Verify 'zpool list' shows al1 and al2 but not $TESTPOOL, that
#    'zpool list $TESTPOOL' fails, and that 'zpool get name', 'zpool get
#    guid' and 'zpool status' work under each alias and refer to $TESTPOOL.
# 3. Also delegate DS3 without an alias and reboot the zone.
# 4. Verify 'zpool list' shows al1, al2 and $TESTPOOL, each once, and
#    'zpool get name $TESTPOOL' reports $TESTPOOL.
#

verify_runnable "global"

function cleanup
{
	alias_zone_reset
	alias_destroy_datasets $ALIAS_DS1 $ALIAS_DS2 $ALIAS_DS3
}

function zone_pools
{
	zlogin $TESTZONE zpool list -H -o name || \
	    log_fail "zpool list in $TESTZONE failed"
}

function has_pool # list pool
{
	print -r -- "$1" | grep -qx "$2"
}

log_assert "pools are presented to a zone under dataset aliases"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1 $ALIAS_DS2 $ALIAS_DS3
alias_zone_boot_with $ALIAS_DS1:al1 $ALIAS_DS2:al2

typeset gzguid=$(zpool get -H -o value guid $TESTPOOL)
typeset pools

pools=$(zone_pools)
for p in al1 al2; do
	has_pool "$pools" $p || log_fail "$p missing from zpool list: $pools"
done
has_pool "$pools" $TESTPOOL && log_fail "$TESTPOOL visible in $TESTZONE"
log_mustnot zlogin $TESTZONE zpool list $TESTPOOL

for p in al1 al2; do
	alias_expect "zpool name of $p" \
	    "$(zlogin $TESTZONE zpool get -H -o value name $p)" $p
	alias_expect "zpool guid of $p" \
	    "$(zlogin $TESTZONE zpool get -H -o value guid $p)" $gzguid
	zlogin $TESTZONE zpool status $p | grep -q "pool: $p\$" || \
	    log_fail "'zpool status $p' does not report pool $p"
done

alias_zone_boot_with $ALIAS_DS1:al1 $ALIAS_DS2:al2 $ALIAS_DS3

pools=$(zone_pools)
for p in al1 al2 $TESTPOOL; do
	typeset -i n=$(print -r -- "$pools" | grep -cx $p)
	((n == 1)) || log_fail "$p listed $n times by zpool list: $pools"
done
alias_expect "zpool name of $TESTPOOL" \
    "$(zlogin $TESTZONE zpool get -H -o value name $TESTPOOL)" $TESTPOOL

log_pass "pools are presented to a zone under dataset aliases"
