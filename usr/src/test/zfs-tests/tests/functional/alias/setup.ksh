#! /usr/bin/ksh -p
#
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
# Copyright 2022 Jason King
#

. $STF_SUITE/tests/functional/alias/alias.kshlib

verify_runnable "global"

set -A disks $DISKS

default_setup_noexit ${disks[0]}

# The test zone is installed on its own pool; see alias.cfg.
log_must zpool create -f $ZONEPOOL ${disks[1]}

log_pass
