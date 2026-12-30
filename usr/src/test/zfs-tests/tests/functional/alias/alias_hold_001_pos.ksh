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
# User holds can be placed, listed and released inside a zone using
# aliased names, including recursively, and they act on the real
# snapshots.
#
# STRATEGY:
# 1. Create DS1 with a child fs; delegate DS1 as al1; boot.  Recursively
#    snapshot al1@s.
# 2. Hold al1@s with tag 'keep', and recursively with tag 'tag2'.
# 3. Verify the global zone sees the holds on DS1@s and DS1/fs@s, that the
#    zone lists them under aliased names only, and that al1@s cannot be
#    destroyed.
# 4. Release both holds; verify none remain and the snapshots can be
#    destroyed.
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

log_assert "holds can be placed and released by alias"
log_onexit cleanup

function gz_tags # snapshot
{
	zfs holds -H $1 | nawk '{ print $2 }' | sort | \
	    nawk '{ printf("%s%s", NR > 1 ? "," : "", $0) }'
}

alias_zone_install
alias_create_datasets $ALIAS_DS1
log_must zfs create $ALIAS_DS1/fs
alias_zone_boot_with $ALIAS_DS1:al1

log_must zlogin $TESTZONE zfs snapshot -r al1@s
log_must zlogin $TESTZONE zfs hold keep al1@s
log_must zlogin $TESTZONE zfs hold -r tag2 al1@s

alias_expect "holds on $ALIAS_DS1@s" "$(gz_tags $ALIAS_DS1@s)" "keep,tag2"
alias_expect "holds on $ALIAS_DS1/fs@s" "$(gz_tags $ALIAS_DS1/fs@s)" "tag2"

typeset names
names=$(zlogin $TESTZONE zfs holds -H -r al1@s | nawk '{ print $1 }' | \
    sort -u)
alias_expect "snapshots with holds in the zone" "$names" \
    "$(print "al1/fs@s\nal1@s" | sort)"

log_mustnot zlogin $TESTZONE zfs destroy al1@s

log_must zlogin $TESTZONE zfs release keep al1@s
log_must zlogin $TESTZONE zfs release -r tag2 al1@s
alias_expect "holds on $ALIAS_DS1@s" "$(gz_tags $ALIAS_DS1@s)" ""
alias_expect "holds on $ALIAS_DS1/fs@s" "$(gz_tags $ALIAS_DS1/fs@s)" ""

log_must zlogin $TESTZONE zfs destroy -r al1@s
log_mustnot snapexists $ALIAS_DS1@s

log_pass "holds can be placed and released by alias"
