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
# An aliased dataset can only be reached by its alias inside the zone.  Its
# real (global zone) name, and the real names of its descendants and
# snapshots, must not be usable, even when its parent is visible because a
# sibling is delegated without an alias; nor may it appear when listing
# the children of that parent.
#
# STRATEGY:
# 1. In the global zone, create DS1 with a child and a snapshot, and DS2.
# 2. Delegate DS1 as al1 and DS2 without an alias (so $TESTPOOL/$TESTFS is
#    visible, read-only, in the zone); boot the zone.
# 3. Verify listing DS1, DS1/fs and DS1@s by their real names fails.
# 4. Verify creating, snapshotting or setting a property on DS1 by its real
#    name fails, and check from the global zone that nothing changed.
# 5. Verify listing the children of $TESTPOOL/$TESTFS shows only DS2.
# 6. Verify al1 is still usable.
#

verify_runnable "global"

function cleanup
{
	alias_zone_reset
	alias_destroy_datasets $ALIAS_DS1 $ALIAS_DS2
}

log_assert "aliased datasets cannot be reached by their real names"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1 $ALIAS_DS2
log_must zfs create $ALIAS_DS1/fs
log_must zfs snapshot $ALIAS_DS1@s

alias_zone_boot_with $ALIAS_DS1:al1 $ALIAS_DS2

for name in $ALIAS_DS1 $ALIAS_DS1/fs $ALIAS_DS1@s; do
	log_mustnot zlogin $TESTZONE zfs list $name
done

typeset comp=$(get_prop compression $ALIAS_DS1)

log_mustnot zlogin $TESTZONE zfs create $ALIAS_DS1/new
log_mustnot zlogin $TESTZONE zfs snapshot $ALIAS_DS1@new
log_mustnot zlogin $TESTZONE zfs set compression=gzip-9 $ALIAS_DS1
datasetexists $ALIAS_DS1/new && log_fail "$ALIAS_DS1/new was created"
snapexists $ALIAS_DS1@new && log_fail "$ALIAS_DS1@new was created"
alias_expect "compression of $ALIAS_DS1" \
    "$(get_prop compression $ALIAS_DS1)" $comp

typeset kids=$(zlogin $TESTZONE zfs list -H -o name -r -d 1 \
    $TESTPOOL/$TESTFS | sort)
typeset expected=$(print "$TESTPOOL/$TESTFS\n$ALIAS_DS2" | sort)
if [[ "$kids" != "$expected" ]]; then
	print -r -- "$kids"
	log_fail "unexpected children of $TESTPOOL/$TESTFS in $TESTZONE"
fi

log_must zlogin $TESTZONE zfs list al1 al1/fs al1@s

log_pass "aliased datasets cannot be reached by their real names"
