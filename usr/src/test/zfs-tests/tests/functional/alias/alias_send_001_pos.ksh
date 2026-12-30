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
# zfs send and receive work inside a zone using aliased names: full,
# incremental (-i and -I), from a bookmark, of a filesystem with no
# snapshot, replicated (-R) including a clone, and receiving a clone with
# -o origin.  Size estimates (-nv) use aliased names.
#
# STRATEGY:
# 1. Delegate DS1 as al1 and DS2 as al2; boot.  In the zone create
#    al1/fs@a, @b and @c, bookmark al1/fs#bma, clone al1/fs@b as
#    al1/fsclone, and create al1/fsonly with no snapshots.
# 2. Send and receive, in the zone, each case below into al2; verify the
#    result in the global zone under DS2:
#      full                  al1/fs@a               -> al2/full
#      -i                    @a..al1/fs@b           -> al2/full
#      -I                    @a..al1/fs@c           -> al2/inc
#      from a bookmark       al1/fs#bma..al1/fs@b   -> al2/bm
#      filesystem            al1/fsonly             -> al2/fsonly
#      -R (with a clone)     al1@rep                -> al2/rep (recv -d)
#      -o origin             @a..al1/fs@b           -> al2/oclone
# 3. Verify the received clones' origins, in the zone and the global zone.
# 4. Verify 'zfs send -nv' names al1/fs@b and no real dataset names.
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

log_assert "send and receive work by alias"
log_onexit cleanup

function zrun
{
	log_must zlogin $TESTZONE "$*"
}

alias_zone_install
alias_create_datasets $ALIAS_DS1 $ALIAS_DS2
alias_zone_boot_with $ALIAS_DS1:al1 $ALIAS_DS2:al2

zrun zfs create al1/fs
for s in a b c; do
	zrun zfs snapshot al1/fs@$s
done
zrun zfs bookmark al1/fs@a al1/fs#bma
zrun zfs clone al1/fs@b al1/fsclone
zrun zfs create al1/fsonly

# full, then incremental
zrun "zfs send al1/fs@a | zfs recv al2/full"
log_must snapexists $ALIAS_DS2/full@a
zrun "zfs send -i @a al1/fs@b | zfs recv al2/full"
log_must snapexists $ALIAS_DS2/full@b

# -I
zrun "zfs send al1/fs@a | zfs recv al2/inc"
zrun "zfs send -I @a al1/fs@c | zfs recv al2/inc"
log_must snapexists $ALIAS_DS2/inc@b
log_must snapexists $ALIAS_DS2/inc@c

# from a bookmark
zrun "zfs send al1/fs@a | zfs recv al2/bm"
zrun "zfs send -i al1/fs#bma al1/fs@b | zfs recv al2/bm"
log_must snapexists $ALIAS_DS2/bm@b

# a filesystem with no snapshot
zrun "zfs send al1/fsonly | zfs recv al2/fsonly"
log_must datasetexists $ALIAS_DS2/fsonly

# replicated, including the clone
zrun zfs snapshot -r al1@rep
zrun zfs create al2/rep
zrun "zfs send -R al1@rep | zfs recv -d al2/rep"
log_must snapexists $ALIAS_DS2/rep/fs@rep
log_must snapexists $ALIAS_DS2/rep/fsclone@rep
alias_expect "origin of al2/rep/fsclone" \
    "$(alias_zone_get origin al2/rep/fsclone)" al2/rep/fs@b
alias_expect "origin of $ALIAS_DS2/rep/fsclone" \
    "$(get_prop origin $ALIAS_DS2/rep/fsclone)" $ALIAS_DS2/rep/fs@b

# receive as a clone of an existing snapshot
zrun "zfs send -i @a al1/fs@b | zfs recv -o origin=al1/fs@a al2/oclone"
alias_expect "origin of al2/oclone" "$(alias_zone_get origin al2/oclone)" \
    al1/fs@a
alias_expect "origin of $ALIAS_DS2/oclone" \
    "$(get_prop origin $ALIAS_DS2/oclone)" $ALIAS_DS1/fs@a

typeset out
out=$(zlogin $TESTZONE zfs send -nv -i @a al1/fs@b 2>&1) || \
    log_fail "zfs send -nv failed: $out"
print -r -- "$out"
print -r -- "$out" | grep -q "al1/fs@b" || \
    log_fail "send -nv output does not name al1/fs@b"
print -r -- "$out" | grep -q "$TESTPOOL" && \
    log_fail "send -nv output contains real dataset names"

log_pass "send and receive work by alias"
