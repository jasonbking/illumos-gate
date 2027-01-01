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
.local NATIVEOBJS O
NATIVEOBJS :=
.for s in $(SRCS)
O :=		$(D)/$(s|base|noext).o
NATIVEOBJS :=	$(NATIVEOBJS) $(O)
$(O): $(s)
	$(NATIVECC) $(NATIVE_CFLAGS) $(NATIVE_CFLAGS.my) $(NATIVE_CPP.my) \
	    -c -o $@ $<
.endfor
$(D)/$(PROG): $(NATIVEOBJS)
	$(NATIVECC) $(NATIVE_CFLAGS) $(NATIVE_CFLAGS.my) -o $@ $(NATIVEOBJS) \
	    $(NATIVE_LIBS.my)
$(D)/$(PROG): NATIVE_LIBS.my := $(LIBS:%=-l%)
$(NATIVEOBJS): NATIVE_CPP.my := $(CPPOPTS)
$(NATIVEOBJS) $(D)/$(PROG): CERRWARN += $(WARN.my)
$(NATIVEOBJS) $(D)/$(PROG): WARN.my := $(WARN)
$(NATIVEOBJS) $(D)/$(PROG): NATIVE_CFLAGS.my :=
.if "$(VERBOSE)" != "no"
$(NATIVEOBJS) $(D)/$(PROG): NATIVE_CFLAGS.my := $(CCVERBOSE)
.endif
.if !empty(STD)
$(NATIVEOBJS) $(D)/$(PROG): CSTD = $(STD)
.endif
all: $(D)/$(PROG)
CLOBBER +=	$(NATIVEOBJS) $(D)/$(PROG)
