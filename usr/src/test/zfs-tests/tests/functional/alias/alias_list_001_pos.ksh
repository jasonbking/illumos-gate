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
# Inside a zone, aliased datasets (and their descendants and snapshots) are
# listed under their aliases, and neither their real names nor the
# global-zone datasets above them are visible.
#
# STRATEGY:
# 1. In the global zone, create DS1 with a child and a snapshot, and DS2.
# 2. Delegate DS1 as al1 and DS2 as al2; boot the zone.
# 3. Verify 'zfs list -r -t all al1' shows exactly al1, al1/fs and
#    al1@gzsnap.
# 4. Verify a full 'zfs list -t all' shows al1, al1/fs, al1@gzsnap and al2,
#    and nothing in $TESTPOOL under its real name.
# 5. Verify $TESTPOOL and $TESTPOOL/$TESTFS (parents of the aliased
#    datasets) do not exist as far as the zone can tell.
# 6. Verify the 'name' property reports the aliased name.
#

verify_runnable "global"

function cleanup
{
	alias_zone_reset
	alias_destroy_datasets $ALIAS_DS1 $ALIAS_DS2
}

log_assert "zfs list in a zone shows aliased datasets only by alias"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1 $ALIAS_DS2
log_must zfs create $ALIAS_DS1/fs
log_must zfs snapshot $ALIAS_DS1@gzsnap

alias_zone_boot_with $ALIAS_DS1:al1 $ALIAS_DS2:al2

typeset list expected
list=$(zlogin $TESTZONE zfs list -H -o name -r -t all al1 | sort)
expected=$(print "al1\nal1/fs\nal1@gzsnap" | sort)
if [[ "$list" != "$expected" ]]; then
	print -r -- "$list"
	log_fail "'zfs list -r al1' in $TESTZONE is not al1, al1/fs, al1@gzsnap"
fi

list=$(zlogin $TESTZONE zfs list -H -o name -t all) || \
    log_fail "zfs list in $TESTZONE failed"
for ds in al1 al1/fs al1@gzsnap al2; do
	print -r -- "$list" | grep -qx "$ds" || {
		print -r -- "$list"
		log_fail "$ds missing from zfs list in $TESTZONE"
	}
done
if print -r -- "$list" | grep -E "^${TESTPOOL}([/@#]|\$)"; then
	log_fail "real $TESTPOOL dataset names are visible in $TESTZONE"
fi

log_mustnot zlogin $TESTZONE zfs list $TESTPOOL
log_mustnot zlogin $TESTZONE zfs list $TESTPOOL/$TESTFS

alias_expect "name of al1/fs" "$(alias_zone_get name al1/fs)" al1/fs
alias_expect "name of al1@gzsnap" "$(alias_zone_get name al1@gzsnap)" \
    al1@gzsnap

log_pass "zfs list in a zone shows aliased datasets only by alias"
