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
# Snapshots can be destroyed inside a zone using aliased names, as a list,
# as a range, and recursively, and a dry run reports aliased names.
#
# STRATEGY:
# 1. Create DS1 with a child fs; delegate DS1 as al1; boot.  In the zone,
#    recursively snapshot al1@s1 to al1@s5.
# 2. Verify 'zfs destroy -nv al1/fs@s1%s4' names only al1/fs snapshots and
#    no real dataset names.
# 3. Destroy al1@s1,s2 (a list), then al1@s3%s4 (a range); verify in the
#    global zone exactly those snapshots of DS1 are gone and al1/fs's
#    snapshots remain.
# 4. Destroy al1@s5 recursively; verify DS1@s5 and DS1/fs@s5 are gone.
#

verify_runnable "global"

function cleanup
{
	typeset ds

	alias_zone_reset
	# -R: some tests leave clones that depend on other test datasets
	for ds in $ALIAS_DS1; do
		datasetexists $ds && log_must zfs destroy -R $ds
	done
}

log_assert "snapshots can be destroyed by alias"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1
log_must zfs create $ALIAS_DS1/fs
alias_zone_boot_with $ALIAS_DS1:al1

for s in s1 s2 s3 s4 s5; do
	log_must zlogin $TESTZONE zfs snapshot -r al1@$s
done

typeset out
out=$(zlogin $TESTZONE zfs destroy -nv al1/fs@s1%s4) || \
    log_fail "zfs destroy -nv failed: $out"
print -r -- "$out"
for s in s1 s2 s3 s4; do
	print -r -- "$out" | grep -q "al1/fs@$s\$" || \
	    log_fail "destroy -nv did not list al1/fs@$s"
done
print -r -- "$out" | grep -q "$TESTPOOL" && \
    log_fail "destroy -nv output contains real dataset names"

log_must zlogin $TESTZONE zfs destroy al1@s1,s2
log_mustnot snapexists $ALIAS_DS1@s1
log_mustnot snapexists $ALIAS_DS1@s2
log_must snapexists $ALIAS_DS1@s3

log_must zlogin $TESTZONE zfs destroy al1@s3%s4
log_mustnot snapexists $ALIAS_DS1@s3
log_mustnot snapexists $ALIAS_DS1@s4
log_must snapexists $ALIAS_DS1@s5
for s in s1 s2 s3 s4; do
	log_must snapexists $ALIAS_DS1/fs@$s
done

log_must zlogin $TESTZONE zfs destroy -r al1@s5
log_mustnot snapexists $ALIAS_DS1@s5
log_mustnot snapexists $ALIAS_DS1/fs@s5

log_pass "snapshots can be destroyed by alias"
