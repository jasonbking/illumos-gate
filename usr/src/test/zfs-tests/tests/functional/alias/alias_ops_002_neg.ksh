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
# A zone cannot use rename to move a dataset out of an aliased dataset: not
# to a visible global-zone parent, not to the dataset's real name, and not
# into a dataset delegated without an alias.  Nor can it rename the
# aliased dataset itself.  Renames within the alias still work.
#
# STRATEGY:
# 1. Delegate DS1 as al1 and DS2 without an alias (so $TESTPOOL/$TESTFS is
#    visible, read-only); boot the zone and create al1/fs.
# 2. Verify each rename below fails and that nothing changed in the
#    global zone:
#      al1/fs -> $TESTPOOL/$TESTFS/escaped
#      al1/fs -> DS1/fs2 (the real name)
#      al1/fs -> DS2/fs
#      al1    -> al1x
# 3. Verify renaming al1/fs to al1/fs3, and recursively renaming a
#    snapshot, still work.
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

log_assert "rename cannot move a dataset out of an alias"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1 $ALIAS_DS2
alias_zone_boot_with $ALIAS_DS1:al1 $ALIAS_DS2
log_must zlogin $TESTZONE zfs create al1/fs

log_mustnot zlogin $TESTZONE zfs rename al1/fs $TESTPOOL/$TESTFS/escaped
log_mustnot zlogin $TESTZONE zfs rename al1/fs $ALIAS_DS1/fs2
log_mustnot zlogin $TESTZONE zfs rename al1/fs $ALIAS_DS2/fs
log_mustnot zlogin $TESTZONE zfs rename al1 al1x

log_mustnot datasetexists $TESTPOOL/$TESTFS/escaped
log_mustnot datasetexists $ALIAS_DS1/fs2
log_mustnot datasetexists $ALIAS_DS2/fs
log_mustnot datasetexists ${ALIAS_DS1}x
log_must datasetexists $ALIAS_DS1/fs

log_must zlogin $TESTZONE zfs rename al1/fs al1/fs3
log_must datasetexists $ALIAS_DS1/fs3
log_must zlogin $TESTZONE zfs snapshot -r al1@s
log_must zlogin $TESTZONE zfs rename -r al1@s al1@t
log_must snapexists $ALIAS_DS1@t
log_must snapexists $ALIAS_DS1/fs3@t

log_pass "rename cannot move a dataset out of an alias"
