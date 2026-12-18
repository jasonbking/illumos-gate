#!/usr/bin/ksh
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
# Test that a run in progress survives a restart of svc.periodicd: the new
# svc.periodicd adopts the run's contract, keeps the instance's auxiliary
# state as running until the run finishes, and then tidies up after it.
#

. $(dirname $0)/periodic_common.kshlib

pt_init

m=$(pt_method adopt.sh '
	touch $dir/adopt.started
	sleep 15
	touch $dir/adopt.finished')
pt_import adopt "
	<periodic_method period='3600' exec='$m' timeout_seconds='120' />"
fmri=$(pt_fmri adopt)
svcadm enable $fmri

pt_wait 30 test -f $pt_dir/adopt.started || fatal "$fmri didn't run"
ctid=$(svcprop -p restarter/contract $fmri 2>/dev/null)
[[ -n "$ctid" ]] || fatal "restarter/contract isn't set during the run"
oldpid=$(pgrep -c $(svcs -Ho ctid $pt_restarter) svc.periodicd)

svcadm restart $pt_restarter
if ! pt_wait 30 pt_state_is $pt_restarter online; then
	fatal "$pt_restarter didn't come back online"
fi
newpid=$(pgrep -c $(svcs -Ho ctid $pt_restarter) svc.periodicd)
if [[ -n "$newpid" && "$newpid" != "$oldpid" ]]; then
	pass "svc.periodicd restarted"
else
	warn "svc.periodicd didn't restart (pid $oldpid, then $newpid)"
fi

if [[ -f $pt_dir/adopt.finished ]]; then
	warn "the run finished before the test could check it was adopted"
else
	if grep -q "$fmri: adopted contract $ctid of a run still in progress" \
	    $pt_restarter_log; then
		pass "the new svc.periodicd adopts the run's contract"
	else
		warn "svc.periodicd didn't log adopting contract $ctid"
	fi
	if pt_aux_is $fmri running; then
		pass "the auxiliary state stays running"
	else
		warn "the auxiliary state is" \
		    "$(svcprop -p restarter/auxiliary_state $fmri) after the" \
		    "restart"
	fi
	pt_expect_state $fmri online 10 "the instance stays online"
fi

if pt_wait 60 test -f $pt_dir/adopt.finished; then
	pass "the adopted run finishes"
else
	warn "the adopted run didn't finish"
fi
pt_expect_log $fmri "Method \"start\" from before $pt_restarter restarted" \
    30 "the end of the adopted run is logged"
if pt_wait 10 pt_aux_is $fmri scheduled; then
	pass "the auxiliary state is scheduled after the adopted run"
else
	warn "the auxiliary state is" \
	    "$(svcprop -p restarter/auxiliary_state $fmri) after the run"
fi
if svcprop -q -p restarter/contract $fmri; then
	warn "restarter/contract is still set after the adopted run"
else
	pass "restarter/contract is removed after the adopted run"
fi
pt_expect_state $fmri online 1 "the instance is online after the run"

pt_fini
