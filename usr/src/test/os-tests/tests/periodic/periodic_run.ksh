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
# Copyright 2026 Jason King
#

#
# Test that svc.periodicd runs periodic and scheduled services:
#
# - a periodic service runs every period, with the SMF_* environment, its
#   output going to its log, and its restarter properties kept up to date;
# - a run that is still in progress when the next is due causes that one
#   to be skipped;
# - restarting an instance leaves a run in progress to finish;
# - a scheduled service runs on its schedule.
#

. $(dirname $0)/periodic_common.kshlib

pt_init

#
# A periodic service that runs every 3 seconds, recording each run.
#
m=$(pt_method run.sh '
	echo "$(date +%s) $SMF_FMRI $SMF_METHOD $SMF_RESTARTER" >> $dir/run.out
	echo "output from the run method"
	exit 0')
pt_import run "
	<periodic_method period='3' exec='$m' timeout_seconds='30' />"
fmri=$(pt_fmri run)
svcadm enable $fmri

pt_expect_state $fmri online 30 "a periodic service comes online"

if pt_wait 30 eval '(( $(pt_lines $pt_dir/run.out) >= 3 ))'; then
	pass "a periodic service runs repeatedly"
	first=$(head -1 $pt_dir/run.out | cut -d' ' -f1)
	third=$(sed -n 3p $pt_dir/run.out | cut -d' ' -f1)
	if (( third - first >= 5 && third - first <= 8 )); then
		pass "runs are a period apart"
	else
		warn "the first and third runs are $((third - first))s" \
		    "apart, not 6s"
	fi
else
	warn "$fmri ran $(pt_lines $pt_dir/run.out) times in 30s"
fi

if [[ $(head -1 $pt_dir/run.out | cut -d' ' -f2-) == \
    "$fmri start $pt_restarter" ]]; then
	pass "the method has the SMF_* environment"
else
	warn "the method's environment is wrong: $(head -1 $pt_dir/run.out)"
fi

log=$(svcs -L $fmri)
if [[ "$log" == "/var/svc/log/$(pt_svc run | tr / -):default.log" &&
    $(svcprop -p restarter/logfile $fmri) == "$log" ]]; then
	pass "the instance's log is recorded as svc.startd records it"
else
	warn "the instance's log is \"$log\""
fi
pt_expect_log $fmri "Executing start method (\"$m\")." 1 \
    "the log records each run"
pt_expect_log $fmri "output from the run method" 1 \
    "the method's output goes to the log"
pt_expect_log $fmri 'Method "start" exited with status 0.' 1 \
    "the log records each run's exit status"

if pt_wait 10 eval 'pt_aux_is $fmri scheduled || pt_aux_is $fmri running'
then
	pass "the auxiliary state is running or scheduled"
else
	warn "the auxiliary state is" \
	    "$(svcprop -p restarter/auxiliary_state $fmri)"
fi

svcadm disable -s $fmri
n=$(pt_lines $pt_dir/run.out)
sleep 5
if (( $(pt_lines $pt_dir/run.out) == n )); then
	pass "a disabled periodic service doesn't run"
else
	warn "$fmri ran after it was disabled"
fi

#
# A run that takes longer than the period: the runs that come due while it
# is in progress are skipped, and runs never overlap.
#
m=$(pt_method skip.sh '
	if ! mkdir $dir/skip.lock 2>/dev/null; then
		echo overlap >> $dir/skip.overlap
	fi
	echo run >> $dir/skip.out
	sleep 5
	rmdir $dir/skip.lock')
pt_import skip "
	<periodic_method period='2' exec='$m' timeout_seconds='30' />"
fmri=$(pt_fmri skip)
svcadm enable $fmri

pt_expect_log $fmri \
    'Previous run of method "start" is still in progress; skipping this run.' \
    30 "a run that comes due while one is in progress is skipped"
if pt_wait 30 eval '(( $(pt_lines $pt_dir/skip.out) >= 2 ))'; then
	pass "the service runs again after a skipped run"
else
	warn "$fmri didn't run again after a skipped run"
fi
if [[ -f $pt_dir/skip.overlap ]]; then
	warn "runs of $fmri overlapped"
else
	pass "runs don't overlap"
fi
svcadm disable -s $fmri

#
# Restarting an instance while it runs: the run carries on to the end.
#
m=$(pt_method restart.sh '
	touch $dir/restart.started
	sleep 8
	touch $dir/restart.finished')
pt_import restart "
	<periodic_method period='600' exec='$m' timeout_seconds='60' />"
fmri=$(pt_fmri restart)
svcadm enable $fmri

if pt_wait 30 test -f $pt_dir/restart.started; then
	pt_expect_state $fmri online 1 "a periodic service is online as it runs"
	if pt_aux_is $fmri running; then
		pass "the auxiliary state is running during a run"
	else
		warn "the auxiliary state is" \
		    "$(svcprop -p restarter/auxiliary_state $fmri) during a run"
	fi
	if svcprop -q -p restarter/contract $fmri; then
		pass "the run's contract is recorded"
	else
		warn "restarter/contract isn't set during a run"
	fi

	svcadm restart $fmri
	pt_expect_state $fmri online 30 "a restarted instance comes back online"
	if pt_wait 30 test -f $pt_dir/restart.finished; then
		pass "a run in progress finishes after a restart"
	else
		warn "the run of $fmri didn't finish after a restart"
	fi
	if pt_wait 10 pt_aux_is $fmri scheduled; then
		pass "the auxiliary state is scheduled after a run"
	else
		warn "the auxiliary state is" \
		    "$(svcprop -p restarter/auxiliary_state $fmri) after a run"
	fi
	if svcprop -q -p restarter/contract $fmri; then
		warn "restarter/contract is still set after the run"
	else
		pass "the run's contract is removed when it finishes"
	fi
else
	warn "$fmri didn't run"
fi
svcadm disable -s $fmri

#
# A scheduled service that runs every minute.
#
m=$(pt_method sched.sh 'date +%s >> $dir/sched.out')
pt_import sched "
	<scheduled_method interval='minute' exec='$m' timeout_seconds='30' />"
fmri=$(pt_fmri sched)
svcadm enable $fmri

pt_expect_state $fmri online 30 "a scheduled service comes online"
if pt_wait 150 eval '(( $(pt_lines $pt_dir/sched.out) >= 2 ))'; then
	pass "a scheduled service runs on its schedule"
	first=$(head -1 $pt_dir/sched.out)
	second=$(sed -n 2p $pt_dir/sched.out)
	if (( second - first >= 59 && second - first <= 61 )); then
		pass "scheduled runs are an interval apart"
	else
		warn "scheduled runs are $((second - first))s apart, not 60s"
	fi
else
	warn "$fmri ran $(pt_lines $pt_dir/sched.out) times in 150s"
fi
svcadm disable -s $fmri

pt_fini
