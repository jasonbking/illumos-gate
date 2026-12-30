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
# Snapshots can be created inside a zone using aliased names: several in one
# command, recursively, and with properties.
#
# STRATEGY:
# 1. Create DS1 with a child fs; delegate DS1 as al1 and DS2 as al2; boot.
# 2. Snapshot al1@a and al1/fs@a in one command; verify in the global zone.
# 3. Snapshot al1@r recursively; verify both snapshots exist.
# 4. Verify 'zfs list -t snapshot -r al1' lists the four snapshots.
# 5. Snapshot with a user property and read it back in the zone.
# 6. Verify one command snapshotting both al1 and al2 is refused (libzfs
#    treats them as different pools) and creates nothing.
#

verify_runnable "global"

function cleanup
{
	typeset ds

	alias_zone_reset
	# -R: some tests leave clones that depend on other test datasets
	for ds in $ALIAS_DS1 $ALIAS_DS2; do
		datasetexists $ds && log_must zfs destroy -R $ds
	done
}

log_assert "snapshots can be created by alias"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1 $ALIAS_DS2
log_must zfs create $ALIAS_DS1/fs
alias_zone_boot_with $ALIAS_DS1:al1 $ALIAS_DS2:al2

log_must zlogin $TESTZONE zfs snapshot al1@a al1/fs@a
log_must snapexists $ALIAS_DS1@a
log_must snapexists $ALIAS_DS1/fs@a

log_must zlogin $TESTZONE zfs snapshot -r al1@r
log_must snapexists $ALIAS_DS1@r
log_must snapexists $ALIAS_DS1/fs@r

alias_expect "snapshots under al1" \
    "$(zlogin $TESTZONE zfs list -H -o name -t snapshot -r al1 | sort)" \
    "$(print "al1@a\nal1@r\nal1/fs@a\nal1/fs@r" | sort)"

log_must zlogin $TESTZONE zfs snapshot -o com.example:p=v al1@p
alias_expect "com.example:p on al1@p" \
    "$(alias_zone_get com.example:p al1@p)" v

log_mustnot zlogin $TESTZONE zfs snapshot al1@x al2@x
log_mustnot snapexists $ALIAS_DS1@x
log_mustnot snapexists $ALIAS_DS2@x

log_pass "snapshots can be created by alias"
