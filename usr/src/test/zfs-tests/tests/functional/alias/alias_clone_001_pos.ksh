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
# rollback, clone and promote work inside a zone using aliased names, and a
# failed promote reports the conflict using aliased names.
#
# STRATEGY:
# 1. Delegate DS1 as al1; boot.  Create al1/fs with snapshots @a and @b.
# 2. Roll al1/fs back to @a with -r; verify @b is gone in the global zone.
# 3. Clone al1/fs@a as al1/clone; verify its origin in the zone (al1/fs@a)
#    and in the global zone (DS1/fs@a).
# 4. Promote al1/clone; verify al1/fs's origin is now al1/clone@a in the
#    zone and DS1/clone@a in the global zone.
# 5. Set up a promote with a conflicting snapshot name; verify it fails,
#    names the conflicting parent by its alias, and shows no real names.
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

log_assert "rollback, clone and promote work by alias"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1
alias_zone_boot_with $ALIAS_DS1:al1

log_must zlogin $TESTZONE zfs create al1/fs
log_must zlogin $TESTZONE zfs snapshot al1/fs@a
log_must zlogin $TESTZONE zfs snapshot al1/fs@b

log_must zlogin $TESTZONE zfs rollback -r al1/fs@a
log_mustnot snapexists $ALIAS_DS1/fs@b
log_must snapexists $ALIAS_DS1/fs@a

log_must zlogin $TESTZONE zfs clone al1/fs@a al1/clone
alias_expect "origin of al1/clone" "$(alias_zone_get origin al1/clone)" \
    al1/fs@a
alias_expect "origin of $ALIAS_DS1/clone" \
    "$(get_prop origin $ALIAS_DS1/clone)" $ALIAS_DS1/fs@a

log_must zlogin $TESTZONE zfs promote al1/clone
alias_expect "origin of al1/fs" "$(alias_zone_get origin al1/fs)" \
    al1/clone@a
alias_expect "origin of $ALIAS_DS1/fs" "$(get_prop origin $ALIAS_DS1/fs)" \
    $ALIAS_DS1/clone@a

log_must zlogin $TESTZONE zfs create al1/fs2
log_must zlogin $TESTZONE zfs snapshot al1/fs2@x
log_must zlogin $TESTZONE zfs clone al1/fs2@x al1/c2
log_must zlogin $TESTZONE zfs snapshot al1/c2@x

typeset out
if out=$(zlogin $TESTZONE zfs promote al1/c2 2>&1); then
	log_fail "conflicting promote succeeded"
fi
print -r -- "$out"
print -r -- "$out" | grep -q "al1/fs2@x" || \
    log_fail "promote error does not name al1/fs2@x"
print -r -- "$out" | grep -q "$TESTPOOL" && \
    log_fail "promote error contains real dataset names"

log_pass "rollback, clone and promote work by alias"
