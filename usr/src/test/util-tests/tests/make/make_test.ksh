#!/usr/bin/ksh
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
# Copyright 2019 OmniOS Community Edition (OmniOSce) Association.
#

: "${MAKE:=/usr/bin/make}"
: "${FILEDIR:=/opt/util-tests/tests/files}"

[[ -d "$FILEDIR" ]] || fail "no files directory $FILEDIR"

typeset -i fail=0

function fail {
	echo "FAIL $@"
	((fail++))
}

function pass {
	echo "PASS $@"
}

function check_results {
	typeset expected="$1"
	typeset actual="$2"
	typeset name="$3"

	if ! cmp -s $expected $actual; then
		fail "$name"
		diff -u "$expected" "$actual" | sed 's/^/    /'
	else
		pass "$name"
	fi
}

test_make_C() {
	TD=$(mktemp -d -t)

	if [[ ! -d "$TD" ]]; then
		fail "couldn't create test directory $TD"
		return
	fi

	# Create output files corresponding to running make in each directory
	# and to running make with a -C argument pointing to the directory.
	# The results should be identical.
	for s in "" a b c; do
		# Baseline - running 'make' in the directory
		( cd "$FILEDIR/make_a/$s"; $MAKE ) > $TD/M_a_$s.out 2>&1

		# Running 'make -C' from a directory with no make* files
		( cd "$TD"; $MAKE -C "$FILEDIR/make_a/$s" ) \
		    > $TD/Ce_a_$s.out 2>&1
		check_results $TD/{M,Ce}_a_$s.out \
		    "make -C a/$s from empty directory"

		# Running 'make -C' from a directory WITH make* files
		( cd "$FILEDIR/make_a"; $MAKE -C "$FILEDIR/make_a/$s" ) \
		    > $TD/C_a_$s.out 2>&1
		check_results $TD/{M,C}_a_$s.out \
		    "make -C a/$s from non-empty directory"

		# Using MAKEFLAGS from a directory with no make* files
		( cd "$TD"; MAKEFLAGS="-C $FILEDIR/make_a/$s" $MAKE) \
		    > $TD/Fe_a_$s.out 2>&1
		check_results $TD/{M,Fe}_a_$s.out \
		    "makeflags -C a/$s from empty directory"

		# Using MAKEFLAGS from a directory WITH make* files
		( cd "$FILEDIR/make_a"; \
		    MAKEFLAGS="-C $FILEDIR/make_a/$s" $MAKE) \
		    > $TD/F_a_$s.out 2>&1
		check_results $TD/{M,F}_a_$s.out \
		    "makeflags -C a/$s from non-empty directory"
	done

	rm -rf "$TD"
}

test_make_C_multiple() {
	TD=$(mktemp -d -t)

	if [[ ! -d "$TD" ]]; then
		fail "couldn't create test directory $TD"
		return
	fi

	# Expected output
	( cd "$FILEDIR/make_a/b"; $MAKE ) > $TD/expect 2>&1

	# Running 'make -C' from a directory with no make* files
	( cd "$TD"; $MAKE -C $FILEDIR/make_a/a -C $FILEDIR/make_a/b ) \
	    > $TD/empty 2>&1
	check_results $TD/{expect,empty} "make -C -C from empty directory"

	# Running 'make -C' from a directory WITH make* files
	( cd "$FILEDIR/make_a"; \
	    $MAKE -C $FILEDIR/make_a/a -C $FILEDIR/make_a/b ) \
	    > $TD/with 2>&1
	check_results $TD/{expect,with} "make -C -C from non-empty directory"

	# Using MAKEFLAGS from a directory with no make* files
	( cd "$TD";
	    MAKEFLAGS="-C $FILEDIR/make_a/a -C $FILEDIR/make_a/b" $MAKE ) \
	    > $TD/emptyflags 2>&1
	check_results $TD/{expect,emptyflags} \
	    "makeflags -C -C from empty directory"

	# Using MAKEFLAGS from a directory WITH make* files
	( cd "$FILEDIR/make_a";
	    MAKEFLAGS="-C $FILEDIR/make_a/a -C $FILEDIR/make_a/b" $MAKE ) \
	    > $TD/withflags 2>&1
	check_results $TD/{expect,withflags} \
	    "makeflags -C -C from non-empty directory"

	( cd "$FILEDIR/make_l"; $MAKE -C ../make_a/a -C ../b ) \
	    > $TD/relative 2>&1
	check_results $TD/{expect,relative} \
	    "make -C -C relative from empty directory"

	rm -rf "$TD"
}

test_make_C_invalid() {
	outf=$(mktemp)

	tst="make -C error"
	$MAKE -C > $outf 2>&1 && fail "$tst" || pass "$tst"
	egrep -s 'Missing argument' $outf && pass "$tst (output)" \
	    || fail "$tst (output)"

	tst="MAKEFLAGS=-C error"
	MAKEFLAGS="-C" $MAKE > $outf 2>&1 && fail "$tst" || pass "$tst"
	egrep -s 'Missing argument' $outf && pass "$tst (output)" \
	    || fail "$tst (output)"

	tst="make -C <noexist>"
	$MAKE -C /no/such/directory > $outf 2>&1 && fail "$tst" || pass "$tst"
	egrep -s 'No such file or directory' $outf && pass "$tst (output)" \
	    || fail "$tst (output)"

	tst="MAKEFLAGS=-C <noexist>"
	MAKEFLAGS="-C /no/such/directory" $MAKE > $outf 2>&1 && fail "$tst" \
	    || pass "$tst"
	egrep -s 'No such file or directory' $outf  && pass "$tst (output)" \
	    || fail "$tst (output)"

	rm -f $outf
}

#
# Run make in a test directory and check the "Entering directory" and
# "Leaving directory" messages, and that they are respectively the first and
# last lines of output.  Any other output is ignored.
#
function check_w {
	typeset name="$1" dir="$2" out="$TD/out"
	shift 2

	(
		unset MAKEFLAGS MAKELEVEL
		cd "$TD" && "$MAKE" "$@"
	) > "$out" 2>&1

	cat > "$TD/expect" <<-EOF
	$MAKEPROG: Entering directory \`$dir'
	$MAKEPROG: Leaving directory \`$dir'
	EOF
	sed -n -e 1p -e '$p' "$out" > "$TD/ends"
	check_results "$TD/expect" "$TD/ends" "$name"
}

test_make_w() {
	typeset MAKEPROG=${MAKE##*/}

	TD=$(mktemp -d -t)

	if [[ ! -d "$TD" ]]; then
		fail "couldn't create test directory $TD"
		return
	fi
	# The messages contain the physical path
	TD=$(cd "$TD" && pwd -P)

	mkdir "$TD/sub" "$TD/syntax"
	printf 'all:\n\t@echo ok\n\nbad:\n\t@false\n' > "$TD/sub/Makefile"
	printf 'all:\n\t@echo ok\n\nnonsense\n' > "$TD/syntax/Makefile"
	printf 'all bad:\n\t@$(MAKE) -w -C sub $@\n' > "$TD/Makefile"

	check_w "make -w" "$TD/sub" -w -C sub
	check_w "make -w (SysV mode)" "$TD/sub" -V -w -C sub
	check_w "make -w, failed command" "$TD/sub" -w -C sub bad
	check_w "make -w, unknown target" "$TD/sub" -w -C sub nosuch
	check_w "make -w, makefile syntax error" "$TD/syntax" -w -C syntax

	# Nested makes include the level, and must be paired even on failure
	for t in all bad; do
		check_w "make -w, nested $t" "$TD" -w $t
		cat > "$TD/expect" <<-EOF
		$MAKEPROG: Entering directory \`$TD'
		$MAKEPROG[1]: Entering directory \`$TD/sub'
		$MAKEPROG[1]: Leaving directory \`$TD/sub'
		$MAKEPROG: Leaving directory \`$TD'
		EOF
		grep ' directory `' "$TD/out" > "$TD/dirs"
		check_results "$TD/expect" "$TD/dirs" \
		    "make -w, nested $t, all messages"
	done

	rm -rf "$TD"
}

test_make_C
test_make_C_multiple
test_make_C_invalid
test_make_w

[[ $fail -gt 0 ]] && exit -1

exit 0

