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
# 'zfs diff' and the written@snapshot property work inside a zone using
# aliased names.
#
# STRATEGY:
# 1. Delegate DS1 as al1; boot.  In the zone create al1/fs mounted at
#    /al1fs.
# 2. Create file a, snapshot @s1, create file b, remove a, snapshot @s2.
# 3. Verify 'zfs diff al1/fs@s1 al1/fs@s2' reports a removed and b added.
# 4. Verify 'zfs diff al1/fs@s1 al1/fs' (against the live filesystem,
#    which uses a temporary snapshot) works.
# 5. Verify written@s1 is non-zero for al1/fs and for al1/fs@s2.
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

log_assert "zfs diff and written@ work by alias"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1
alias_zone_boot_with $ALIAS_DS1:al1

log_must zlogin $TESTZONE zfs create -o mountpoint=/al1fs al1/fs
log_must zlogin $TESTZONE touch /al1fs/a
log_must zlogin $TESTZONE zfs snapshot al1/fs@s1
log_must zlogin $TESTZONE "dd if=/dev/urandom of=/al1fs/b bs=128k count=8"
log_must zlogin $TESTZONE rm /al1fs/a
log_must zlogin $TESTZONE zfs snapshot al1/fs@s2

typeset out
out=$(zlogin $TESTZONE zfs diff -H al1/fs@s1 al1/fs@s2) || \
    log_fail "zfs diff failed: $out"
print -r -- "$out"
print -r -- "$out" | nawk -F'\t' '$1 == "-" && $2 == "/al1fs/a" { f = 1 }
    END { exit !f }' || log_fail "zfs diff did not report /al1fs/a removed"
print -r -- "$out" | nawk -F'\t' '$1 == "+" && $2 == "/al1fs/b" { f = 1 }
    END { exit !f }' || log_fail "zfs diff did not report /al1fs/b added"

log_must zlogin $TESTZONE zfs diff al1/fs@s1 al1/fs

typeset -i w
w=$(zlogin $TESTZONE zfs get -H -p -o value written@s1 al1/fs)
((w > 0)) || log_fail "written@s1 of al1/fs is $w"
w=$(zlogin $TESTZONE zfs get -H -p -o value written@s1 al1/fs@s2)
((w > 0)) || log_fail "written@s1 of al1/fs@s2 is $w"

log_pass "zfs diff and written@ work by alias"
