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
# What lib.mk and prog.mk have in common. The compilers, their options and the
# recipes come from Makefile.master, as they do for the other makefiles.
#

.if !defined(MACH)
MACH != uname -p
.endif

include $(SRC)/Makefile.master

# makedo has no '?' in front of commands, and it notices changed recipes itself
PROCESS_COMMENT = @$(MCS) -d -a $(RELEASE_CM) -a $(DEV_CM)
$(RELEASE_BUILD)PROCESS_COMMENT = @$(MCS) -d -a $(RELEASE_CM)

#
# The variables that a component can set in its Makedo file. component.mk makes
# them local to that component.
#
#	LIB		name of a library, without lib
#	VERS		version of a library, such as .1
#	ROOTFS		the library is in /lib instead of /usr/lib if this is set
#	HDRS		headers to install in /usr/include
#	MAPFILES	default: mapfile-vers in the component's directory
#
#	PROG		name of a command
#	VARIANTS	xpg4 and/or xpg6, to build the command for those as well
#	XPG4_OBJECTS	more objects for the VARIANTS
#	LINKS		other names of the command
#
#	BITS		32 and/or 64
#	OBJECTS		objects; a command without them is built from PROG.c
#	SRCDIRS		where their sources are, default: the component's directory
#	LIBS		libraries to link with, such as c for -lc
#	CPPOPTS WARN	added to CPPFLAGS and CERRWARN
#	STD		used in place of CSTD
#
COMPONENT =	LIB VERS ROOTFS HDRS MAPFILES PROG VARIANTS XPG4_OBJECTS \
		LINKS BITS OBJECTS SRCDIRS LIBS CPPOPTS WARN STD

ARCH_32 =	$(MACH)
ARCH_64 =	$(MACH64)

# Where things for ARCH_32 and ARCH_64 are in the proto area
SUBDIR_32 =
SUBDIR_64 =	/$(MACH64)

CC_32 =		$(CC)
CC_64 =		$(CC64)
CFLAGS_32 =	$(CFLAGS)
CFLAGS_64 =	$(CFLAGS64)
LDLIBS_32 =	$(LDLIBS32)
LDLIBS_64 =	$(LDLIBS64)

ROOTINC =	$(ROOT)/usr/include
ROOTBIN =	$(ROOT)/usr/bin
ROOTXPG4 =	$(ROOT)/usr/xpg4/bin
ROOTXPG6 =	$(ROOT)/usr/xpg6/bin

CFLAGS +=	$(CCSTACKPROTECT)
CFLAGS64 +=	$(CCSTACKPROTECT)

LDFLAGS.cmd =	$(BDIRECT) $(ENVLDFLAGS1) $(ENVLDFLAGS2) $(ENVLDFLAGS3) \
		$(MAPFILE.NES:%=-Wl,-M%) $(MAPFILE.PGA:%=-Wl,-M%) \
		$(MAPFILE.NED:%=-Wl,-M%)

#
# lib.mk and prog.mk add to these. They start with ':=' so that '+=' expands
# what it adds right away, since that uses variables that change in a loop.
#
CLOBBER :=
LINKED_32 :=
LINKED_64 :=

ROOTDIRS =	$(ROOTINC) $(ROOT)/lib $(ROOT)/lib/$(MACH64) \
		$(ROOT)/usr/lib $(ROOT)/usr/lib/$(MACH64) \
		$(ROOTBIN) $(ROOTBIN)/$(MACH64) $(ROOTXPG4) $(ROOTXPG6)

rootdirs: $(ROOTDIRS)
$(ROOTDIRS):
	$(MKDIR) -p $@

clobber:
	-$(RM) -r $(CLOBBER)
