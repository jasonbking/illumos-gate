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
# Build a program that runs during the build. It's compiled for the system that
# runs the build, with that system's headers and libraries, and isn't installed.
# Include this at the end of the Makedo file. It uses PROG, LIBS, CPPOPTS, STD,
# WARN and SMATCH like the others, and:
#
#	SRCS		its sources
#
$(D)/$(PROG): $(SRCS)
	$(NATIVECC) $(NATIVE_CFLAGS) $(NATIVE_CFLAGS.my) $(CPPOPTS) -o $@ \
	    $(SRCS) $(LIBS:%=-l%)
$(D)/$(PROG): CERRWARN += $(WARN)
$(D)/$(PROG): NATIVE_CFLAGS.my :=
.if "$(VERBOSE)" != "no"
$(D)/$(PROG): NATIVE_CFLAGS.my := $(CCVERBOSE)
.endif
.if !empty(STD)
$(D)/$(PROG): CSTD = $(STD)
.endif
all: $(D)/$(PROG)
CLOBBER +=	$(D)/$(PROG)
