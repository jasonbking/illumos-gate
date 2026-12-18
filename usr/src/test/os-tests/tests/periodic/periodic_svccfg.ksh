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
# Test svccfg(8)'s handling of periodic_method and scheduled_method:
#
# - importing either delegates the service to svc.periodicd, and naming
#   another restarter is an error;
# - exporting writes them back as the same elements, without the implied
#   restarter or svc.periodicd's run history (the periodic_restarter
#   property group), and the export imports back to the same properties;
# - a periodic property group that the element can't hold is exported
#   generically, and still imports back to the same properties.
#

. $(dirname $0)/periodic_common.kshlib

#
# The properties of the given property groups of svc, sorted, for comparing
# before and after a round trip.
#
props()
{
	typeset svc="$1"
	typeset pg args=""
	shift

	for pg in "$@"; do
		args="$args -p $pg"
	done
	svcprop $args "svc:/$svc" | sort
}

#
# Export the test service called name, check the export with the given
# egrep patterns (those starting with ! must not match), then delete the
# service, import the export, and check that the given property groups are
# unchanged.
#
roundtrip()
{
	typeset name="$1" what="$2" pgs="$3"
	shift 3
	typeset svc=$(pt_svc $name)
	typeset xml="$pt_dir/$name.export.xml"
	typeset before="$pt_dir/$name.before" after="$pt_dir/$name.after"
	typeset pat ok=true

	if ! svccfg export "svc:/$svc" > "$xml"; then
		warn "$what: export failed"
		return
	fi

	for pat in "$@"; do
		if [[ "$pat" == !* ]]; then
			if egrep -q -- "${pat#!}" "$xml"; then
				warn "$what: export matches ${pat#!}"
				ok=false
			fi
		elif ! egrep -q -- "$pat" "$xml"; then
			warn "$what: export does not match $pat"
			ok=false
		fi
	done

	props $svc $pgs > "$before"
	svcadm disable -s "svc:/$svc:default"
	svccfg delete -f "svc:/$svc"
	if ! svccfg import "$xml"; then
		warn "$what: failed to import the export"
		return
	fi
	props $svc $pgs > "$after"

	if [[ ! -s "$before" ]]; then
		warn "$what: no properties to compare"
		ok=false
	elif ! diff -u "$before" "$after"; then
		warn "$what: properties changed in a round trip"
		ok=false
	fi

	[[ $ok == true ]] && pass "$what"
}

pt_init

#
# A periodic_method delegates the service to svc.periodicd.
#
pt_import periodic "
	<periodic_method period='3600' delay='10' jitter='5' persistent='true'
	    recover='true' exec=':true' timeout_seconds='60'>
		<method_context working_directory='/var/tmp' />
	</periodic_method>"
svc=$(pt_svc periodic)
if [[ $(svcprop -p general/restarter "svc:/$svc") == "$pt_restarter" ]]; then
	pass "periodic_method sets the restarter"
else
	warn "periodic_method didn't set the restarter to $pt_restarter"
fi
if [[ $(svcprop -p periodic/period "svc:/$svc") == 3600 &&
    $(svcprop -p start/exec "svc:/$svc") == ":true" ]]; then
	pass "periodic_method creates the periodic and start property groups"
else
	warn "periodic_method's property groups are wrong"
	svcprop -p periodic -p start "svc:/$svc"
fi

#
# Running it creates the periodic_restarter property group, which mustn't
# be exported.
#
svcadm enable $(pt_fmri periodic)
if ! pt_wait 30 svcprop -q -p periodic_restarter/next_run \
    $(pt_fmri periodic); then
	warn "svc.periodicd didn't save the run times of $(pt_fmri periodic)"
fi

roundtrip periodic "periodic_method export round trip" "periodic start" \
    "<periodic_method " "period='3600'" "delay='10'" "jitter='5'" \
    "persistent='true'" "recover='true'" "exec=':true'" \
    "timeout_seconds='60'" "working_directory='/var/tmp'" \
    "!<restarter" "!<exec_method" "!periodic_restarter" \
    "!name='periodic'"

#
# Naming another restarter is an error.
#
file="$pt_dir/badrestarter.xml"
pt_manifest badrestarter "$file" "
	<restarter>
		<service_fmri value='svc:/system/svc/restarter:default' />
	</restarter>
	<periodic_method period='60' exec=':true' timeout_seconds='60' />"
pt_svcs="$pt_svcs $(pt_svc badrestarter)"
if svccfg import "$file" 2>/dev/null; then
	warn "imported a periodic_method with another restarter"
else
	pass "a periodic_method with another restarter is rejected"
fi

#
# Naming svc.periodicd itself is fine.
#
pt_import goodrestarter "
	<restarter>
		<service_fmri value='$pt_restarter' />
	</restarter>
	<periodic_method period='60' exec=':true' timeout_seconds='60' />"
if [[ $(svcprop -p general/restarter \
    "svc:/$(pt_svc goodrestarter)") == "$pt_restarter" ]]; then
	pass "a periodic_method may name svc.periodicd as its restarter"
else
	warn "a periodic_method naming svc.periodicd has the wrong restarter"
fi

#
# A scheduled_method, with a second schedule in a property group.
#
pt_import scheduled "
	<scheduled_method interval='day' hour='3' minute='15'
	    timezone='America/Chicago' recover='true' exec=':true'
	    timeout_seconds='60' />
	<property_group name='weekly' type='schedule'>
		<propval name='interval' type='astring' value='week' />
		<propval name='day' type='astring' value='monday' />
		<propval name='hour' type='integer' value='4' />
	</property_group>"
svc=$(pt_svc scheduled)
if [[ $(svcprop -p general/restarter "svc:/$svc") == "$pt_restarter" ]]; then
	pass "scheduled_method sets the restarter"
else
	warn "scheduled_method didn't set the restarter to $pt_restarter"
fi

roundtrip scheduled "scheduled_method export round trip" \
    "schedule weekly start" \
    "<scheduled_method " "interval='day'" "hour='3'" "minute='15'" \
    "timezone='America/Chicago'" "recover='true'" \
    "<property_group name='weekly' type='schedule'" \
    "!<restarter" "!<exec_method" "!<property_group name='schedule'"

#
# A property the periodic_method element can't hold: the property groups
# are exported generically, and import back the same.
#
pt_import generic "
	<periodic_method period='600' exec=':true' timeout_seconds='60' />"
svccfg -s "svc:/$(pt_svc generic)" setprop periodic/extra = astring: "x" ||
    fatal "failed to add periodic/extra"

roundtrip generic "generic export of an unusual periodic property group" \
    "periodic start" \
    "<exec_method " "<property_group name='periodic' type='periodic'" \
    "name='extra'" "!<periodic_method"

pt_fini
