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
# Encrypted datasets can be created and their keys managed inside a zone
# using aliased names; encryptionroot is reported by alias.
#
# STRATEGY:
# 1. Delegate DS1 as al1; boot.  In the zone create al1/enc with a
#    passphrase and al1/enc/child.
# 2. Verify encryptionroot is al1/enc for both in the zone (DS1/enc in the
#    global zone) and the key is available.
# 3. Unload the key, then load it; verify keystatus each time.
# 4. Change the passphrase; verify the old one no longer loads the key and
#    the new one does.
# 5. Make al1/enc/child its own encryption root, then make it inherit
#    again; verify encryptionroot each time.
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

log_assert "key management works by alias"
log_onexit cleanup

typeset pass1="alias-passphrase-1"
typeset pass2="alias-passphrase-2"

function keystatus # dataset
{
	alias_zone_get keystatus $1
}

alias_zone_install
alias_create_datasets $ALIAS_DS1
alias_zone_boot_with $ALIAS_DS1:al1

log_must zlogin $TESTZONE "echo $pass1 | zfs create -o encryption=on \
    -o keyformat=passphrase -o keylocation=prompt al1/enc"
log_must zlogin $TESTZONE zfs create al1/enc/child

alias_expect "encryptionroot of al1/enc" \
    "$(alias_zone_get encryptionroot al1/enc)" al1/enc
alias_expect "encryptionroot of al1/enc/child" \
    "$(alias_zone_get encryptionroot al1/enc/child)" al1/enc
alias_expect "encryptionroot of $ALIAS_DS1/enc" \
    "$(get_prop encryptionroot $ALIAS_DS1/enc)" $ALIAS_DS1/enc
alias_expect "keystatus" "$(keystatus al1/enc)" available

log_must zlogin $TESTZONE zfs unload-key al1/enc
alias_expect "keystatus after unload-key" "$(keystatus al1/enc)" unavailable
log_must zlogin $TESTZONE "echo $pass1 | zfs load-key al1/enc"
alias_expect "keystatus after load-key" "$(keystatus al1/enc)" available

log_must zlogin $TESTZONE "echo $pass2 | zfs change-key \
    -o keyformat=passphrase al1/enc"
log_must zlogin $TESTZONE zfs unload-key al1/enc
log_mustnot zlogin $TESTZONE "echo $pass1 | zfs load-key al1/enc"
log_must zlogin $TESTZONE "echo $pass2 | zfs load-key al1/enc"
alias_expect "keystatus" "$(keystatus al1/enc)" available

log_must zlogin $TESTZONE "echo $pass1 | zfs change-key \
    -o keyformat=passphrase al1/enc/child"
alias_expect "encryptionroot of al1/enc/child" \
    "$(alias_zone_get encryptionroot al1/enc/child)" al1/enc/child
log_must zlogin $TESTZONE zfs change-key -i al1/enc/child
alias_expect "encryptionroot of al1/enc/child" \
    "$(alias_zone_get encryptionroot al1/enc/child)" al1/enc

log_pass "key management works by alias"
