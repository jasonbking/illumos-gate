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
# Test how svc.periodicd handles runs that fail:
#
# - a run that takes longer than its timeout is killed, and counts as a
#   fault; the first fault degrades the instance, and the third in a row
#   puts it into maintenance;
# - a successful run after a fault brings it back online;
# - the start method's exit status is honoured (fatal errors, degrade,
#   temporary disable);
# - a configuration that can't work (an unknown timezone or user) puts the
#   instance into maintenance when it is enabled.
#

. $(dirname $0)/periodic_common.kshlib

pt_init

#
# A run that never finishes in time.
#
m=$(pt_method timeout.sh '
	sleep 600 &
	echo $$ $! >> $dir/timeout.pids
	wait')
pt_import timeout "
	<periodic_method period='4' exec='$m' timeout_seconds='1' />"
fmri=$(pt_fmri timeout)
svcadm enable $fmri

pt_expect_log $fmri "Method or service exit timed out.  Killing contract" 30 \
    "a run that exceeds its timeout is killed"
pt_expect_log $fmri 'Method "start" timed out.' 10 \
    "a run that timed out is logged"
pt_expect_state $fmri degraded 10 "the first fault degrades the instance"
pt_expect_state $fmri maintenance 30 \
    "the third fault in a row puts the instance into maintenance"
pt_expect_log $fmri 'Method "start" failed 3 times in a row' 1 \
    "the move to maintenance is logged"

#
# Every process of every run (the method's shell and its sleep) was killed.
#
alive=""
for pid in $(cat $pt_dir/timeout.pids); do
	kill -0 $pid 2>/dev/null && alive="$alive $pid"
done
if [[ -z "$alive" ]]; then
	pass "the processes of runs that timed out are gone"
else
	warn "processes of runs that timed out are still running:$alive"
fi
svcadm disable -s $fmri

#
# A run that fails once, then succeeds.
#
m=$(pt_method recover.sh '
	if [[ ! -f $dir/recover.failed ]]; then
		touch $dir/recover.failed
		exit 1
	fi
	exit 0')
pt_import recover "
	<periodic_method period='3' exec='$m' timeout_seconds='30' />"
fmri=$(pt_fmri recover)
svcadm enable $fmri

pt_expect_state $fmri degraded 30 "a failed run degrades the instance"
pt_expect_state $fmri online 30 "a successful run brings it back online"
pt_expect_log $fmri 'Method "start" succeeded; leaving degraded state.' 1 \
    "leaving degraded is logged"
svcadm disable -s $fmri

#
# Exit statuses.
#
exits()
{
	typeset name="$1" status="$2" state="$3" what="$4"
	typeset m fmri

	m=$(pt_method $name.sh "exit $status")
	pt_import $name "
	<periodic_method period='600' exec='$m' timeout_seconds='30' />"
	fmri=$(pt_fmri $name)
	svcadm enable $fmri
	pt_expect_state $fmri $state 30 "$what"
	pt_expect_log $fmri "Method \"start\" exited with status $status." 1 \
	    "exit status $status is logged"
}

exits fatal 95 maintenance \
    "SMF_EXIT_ERR_FATAL puts the instance into maintenance"
exits config 96 maintenance \
    "SMF_EXIT_ERR_CONFIG puts the instance into maintenance"
exits degrade 97 degraded "SMF_EXIT_MON_DEGRADE degrades the instance"
exits tempdisable 101 disabled \
    "SMF_EXIT_TEMP_DISABLE disables the instance"
if [[ $(svcprop -c -p general/enabled $(pt_fmri tempdisable)) == "true" ]]
then
	pass "SMF_EXIT_TEMP_DISABLE disables the instance only temporarily"
else
	warn "SMF_EXIT_TEMP_DISABLE disabled the instance permanently"
fi
exits disable 98 disabled "SMF_EXIT_MON_OFFLINE disables the instance"
if [[ $(svcprop -c -p general/enabled $(pt_fmri disable)) == "false" ]]
then
	pass "SMF_EXIT_MON_OFFLINE disables the instance permanently"
else
	warn "SMF_EXIT_MON_OFFLINE disabled the instance only temporarily"
fi
for name in fatal config degrade tempdisable disable; do
	svcadm disable -s $(pt_fmri $name)
done

#
# Configurations that can't work.
#
pt_import badtz "
	<scheduled_method interval='day' hour='3' timezone='Nowhere/Nothing'
	    exec=':true' timeout_seconds='30' />"
svcadm enable $(pt_fmri badtz)
pt_expect_state $(pt_fmri badtz) maintenance 30 \
    "an unknown timezone puts the instance into maintenance"
svcadm disable -s $(pt_fmri badtz)

m=$(pt_method baduser.sh 'exit 0')
pt_import baduser "
	<periodic_method period='600' exec='$m' timeout_seconds='30'>
		<method_context>
			<method_credential user='nosuchuser_periodictest' />
		</method_context>
	</periodic_method>"
svcadm enable $(pt_fmri baduser)
pt_expect_state $(pt_fmri baduser) maintenance 30 \
    "an unknown method user puts the instance into maintenance"
svcadm disable -s $(pt_fmri baduser)

pt_fini
