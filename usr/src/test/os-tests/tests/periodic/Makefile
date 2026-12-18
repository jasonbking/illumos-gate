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

include $(SRC)/cmd/Makefile.cmd
include $(SRC)/test/Makefile.com

PERIODIC = $(SRC)/cmd/svc/periodic

#
# sched_test is built with svc.periodicd's scheduling code, which, like
# svc.periodicd, is 64-bit only.
#
PROGS = sched_test.64
SCRIPTS = \
	periodic_adopt \
	periodic_faults \
	periodic_run \
	periodic_svccfg
DATAFILES = periodic_common.kshlib

OBJS64 = sched_test.64.o sched.64.o

CSTD = $(CSTD_GNU99)
CPPFLAGS += -I$(PERIODIC) -D_REENTRANT

ROOTOPTPKG = $(ROOT)/opt/os-tests
TESTDIR = $(ROOTOPTPKG)/tests/periodic

CMDS = $(PROGS:%=$(TESTDIR)/%) $(SCRIPTS:%=$(TESTDIR)/%)
$(CMDS) := FILEMODE = 0555
DATA = $(DATAFILES:%=$(TESTDIR)/%)
$(DATA) := FILEMODE = 0444

LDLIBS64 += -lc

all: $(PROGS)

install: $(CMDS) $(DATA)

clobber: clean
	-$(RM) $(PROGS)

clean:
	-$(RM) $(OBJS64)

$(CMDS) $(DATA): $(TESTDIR) $(PROGS)

$(TESTDIR):
	$(INS.dir)

$(TESTDIR)/%: %
	$(INS.file)

$(TESTDIR)/%: %.ksh
	$(INS.rename)

%.64.o: %.c
	$(COMPILE64.c) $< -o $@

%.64.o: $(PERIODIC)/%.c
	$(COMPILE64.c) $< -o $@

sched_test.64: $(OBJS64)
	$(LINK64.c) -o $@ $(OBJS64) $(LDLIBS64)
	$(POST_PROCESS)
