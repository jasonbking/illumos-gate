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
# The 'origin' and 'clones' properties are reported using aliased names
# inside a zone.  An origin outside the zone's datasets is hidden, and
# clones outside the zone's datasets are left out of 'clones' (and do not
# stop the snapshot from being listed).
#
# STRATEGY:
# 1. In the global zone, create a snapshot outside the zone's datasets and
#    clone it into DS1.  Delegate DS1 as al1 and DS2 as al2; boot the zone.
# 2. In the zone, snapshot al1@s and clone it as al1/clone and al2/clone.
# 3. Verify origin is al1@s for both clones, clones of al1@s is
#    {al1/clone, al2/clone}, and origin of the clone made in the global
#    zone is '-'.
# 4. In the global zone, clone DS1@s outside the zone's datasets.
# 5. Verify al1@s can still be listed in the zone and its clones are still
#    {al1/clone, al2/clone}.
#

verify_runnable "global"

typeset outside=$TESTPOOL/$TESTFS/outside
typeset outclone=$TESTPOOL/$TESTFS/outclone

function cleanup
{
	typeset ds

	alias_zone_reset
	# -R: there are clones between these datasets
	for ds in $ALIAS_DS1 $outside $ALIAS_DS2; do
		datasetexists $ds && log_must zfs destroy -R $ds
	done
}

function zone_clones # snapshot
{
	alias_zone_get clones $1 | tr ',' '\n' | sort
}

log_assert "origin and clones are reported using zone names"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1 $ALIAS_DS2 $outside
log_must zfs snapshot $outside@s
log_must zfs clone $outside@s $ALIAS_DS1/gzclone

alias_zone_boot_with $ALIAS_DS1:al1 $ALIAS_DS2:al2

log_must zlogin $TESTZONE zfs snapshot al1@s
log_must zlogin $TESTZONE zfs clone al1@s al1/clone
log_must zlogin $TESTZONE zfs clone al1@s al2/clone

typeset expected=$(print "al1/clone\nal2/clone" | sort)

alias_expect "origin of al1/clone" "$(alias_zone_get origin al1/clone)" \
    al1@s
alias_expect "origin of al2/clone" "$(alias_zone_get origin al2/clone)" \
    al1@s
alias_expect "clones of al1@s" "$(zone_clones al1@s)" "$expected"
alias_expect "origin of al1/gzclone" "$(alias_zone_get origin al1/gzclone)" \
    "-"

log_must zfs clone $ALIAS_DS1@s $outclone

log_must zlogin $TESTZONE zfs list -t snapshot al1@s
alias_expect "clones of al1@s with a clone outside the zone" \
    "$(zone_clones al1@s)" "$expected"

log_pass "origin and clones are reported using zone names"
