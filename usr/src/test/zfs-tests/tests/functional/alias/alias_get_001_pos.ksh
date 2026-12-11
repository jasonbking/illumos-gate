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
# The source of an inherited property is reported in terms the zone can
# see: an aliased name when the property is inherited from within an
# aliased dataset, "global zone" when an aliased dataset inherits it from
# above the alias, and (as before aliases existed) the real name of the
# parent for a dataset delegated without an alias.
#
# STRATEGY:
# 1. In the global zone, set atime=off on $TESTPOOL/$TESTFS.  Delegate DS1
#    as al1 and DS2 without an alias (both children of $TESTPOOL/$TESTFS);
#    boot the zone.
# 2. In the zone, set compression=lz4 on al1 and create al1/child.
# 3. Verify the sources seen in the zone:
#      compression of al1        local
#      compression of al1/child  inherited from al1
#      atime of al1              inherited from global zone
#      atime of al1/child        inherited from global zone
#      atime of DS2              inherited from $TESTPOOL/$TESTFS
#      atime of $TESTPOOL/$TESTFS local
#

verify_runnable "global"

function cleanup
{
	alias_zone_reset
	alias_destroy_datasets $ALIAS_DS1 $ALIAS_DS2
	log_must zfs inherit atime $TESTPOOL/$TESTFS
}

log_assert "inherited property sources are reported using zone names"
log_onexit cleanup

alias_zone_install
alias_create_datasets $ALIAS_DS1 $ALIAS_DS2
log_must zfs set atime=off $TESTPOOL/$TESTFS
alias_zone_boot_with $ALIAS_DS1:al1 $ALIAS_DS2

log_must zlogin $TESTZONE zfs set compression=lz4 al1
log_must zlogin $TESTZONE zfs create al1/child

alias_expect "source of compression on al1" \
    "$(alias_zone_source compression al1)" "local"
alias_expect "source of compression on al1/child" \
    "$(alias_zone_source compression al1/child)" "inherited from al1"
alias_expect "source of atime on al1" \
    "$(alias_zone_source atime al1)" "inherited from global zone"
alias_expect "source of atime on al1/child" \
    "$(alias_zone_source atime al1/child)" "inherited from global zone"
alias_expect "source of atime on $ALIAS_DS2" \
    "$(alias_zone_source atime $ALIAS_DS2)" \
    "inherited from $TESTPOOL/$TESTFS"
alias_expect "source of atime on $TESTPOOL/$TESTFS" \
    "$(alias_zone_source atime $TESTPOOL/$TESTFS)" "local"

log_pass "inherited property sources are reported using zone names"
