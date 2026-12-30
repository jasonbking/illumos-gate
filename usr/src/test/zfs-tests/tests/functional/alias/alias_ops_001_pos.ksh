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
# Filesystems and volumes can be created, renamed and destroyed inside a
# zone using aliased names, and the operations act on the real datasets.
#
# STRATEGY:
# 1. Delegate DS1 as al1 and DS2 as al2; boot the zone.
# 2. In the zone, create a filesystem, a nested filesystem (-p), a volume and
#    a sparse volume under al1; verify they exist under DS1 in the global
#    zone and that the zone reports the volume's type.
# 3. Rename a filesystem and (with -p) a volume within al1; verify in both
#    zones.
# 4. Verify renaming from al1 to al2 is refused (libzfs treats them as
#    different pools) and moves nothing.
# 5. Destroy a volume and (with -r) a tree; verify in both zones.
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

log_assert "datasets can be created, renamed and destroyed by alias"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1 $ALIAS_DS2
alias_zone_boot_with $ALIAS_DS1:al1 $ALIAS_DS2:al2

log_must zlogin $TESTZONE zfs create al1/fs
log_must zlogin $TESTZONE zfs create -p al1/a/b/c
log_must zlogin $TESTZONE zfs create -V 16m al1/vol
log_must zlogin $TESTZONE zfs create -s -V 1g al1/a/svol
for ds in fs a/b/c vol a/svol; do
	log_must datasetexists $ALIAS_DS1/$ds
done
alias_expect "type of al1/vol" "$(alias_zone_get type al1/vol)" volume

log_must zlogin $TESTZONE zfs rename al1/fs al1/a/fs2
log_must zlogin $TESTZONE zfs rename -p al1/vol al1/x/y/vol2
log_mustnot datasetexists $ALIAS_DS1/fs
log_mustnot datasetexists $ALIAS_DS1/vol
log_must datasetexists $ALIAS_DS1/a/fs2
log_must datasetexists $ALIAS_DS1/x/y/vol2
log_must zlogin $TESTZONE zfs list al1/a/fs2 al1/x/y/vol2

log_mustnot zlogin $TESTZONE zfs rename al1/a/fs2 al2/fs2
log_must datasetexists $ALIAS_DS1/a/fs2
log_mustnot datasetexists $ALIAS_DS2/fs2

log_must zlogin $TESTZONE zfs destroy al1/x/y/vol2
log_must zlogin $TESTZONE zfs destroy -r al1/a
log_mustnot datasetexists $ALIAS_DS1/x/y/vol2
log_mustnot datasetexists $ALIAS_DS1/a
alias_expect "datasets under al1" \
    "$(zlogin $TESTZONE zfs list -H -o name -r al1 | sort)" \
    "$(print "al1\nal1/x\nal1/x/y" | sort)"

log_pass "datasets can be created, renamed and destroyed by alias"
