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

# Without this, the default rules would also make a .c file from a .l or .y file,
# right next to that
.SUFFIXES:

#
# The variables that a component can set in its Makedo file. component.mk makes
# them local to that component. sgs.mk describes MSGS and MSGNAME.
#
#	LIB		name of a library, without lib
#	VERS		version of a library, such as .1
#	ROOTFS		the library is in /lib instead of /usr/lib if this is set;
#			a command uses the runtime linker in /lib
#	PLUGINDIR	where to install the library instead, such as usr/lib/varpd
#	DEVLINK		if this is no, there is no link without the version
#	COMPAT		if this is no, there are no links to that in /usr/lib
#	HDRS		headers to install in /usr/include
#	HDRDIR		where those are, default: the component's directory
#	HDRDEST		a directory in /usr/include to install them in, if any
#	GENHDRS		generated headers that have to be there before compiling
#	EXTPICS_32	more objects from pics to link, such as those from
#	EXTPICS_64	assembly; they have no CTF data, and the component has
#			to have the rules for them
#	ASOBJECTS	more objects to link, from .S files in SRCDIRS; they have no
#			CTF data either
#	ASOPTS		more options for compiling those
#	COPTS		more compiler options that aren't for the preprocessor
#	BIGPIC		if this is yes, C_BIGPICFLAGS is used as well; it can also
#			be 32 or 64 for just that one
#	STATIC		if this is yes, only a static library is built, which isn't
#			installed and has no CTF data
#	STANDOBJECTS, STANDOPTS, STANDMAPFILES, STANDINSTALL
#			for the standalone library, see stand.mk
#	OBJECTS_32, OBJECTS_64, SRCDIRS_32, SRCDIRS_64, CPPOPTS_32, CPPOPTS_64,
#	LIBS_32, LIBS_64, ASOBJECTS_32, ASOBJECTS_64, ASOPTS_32, ASOPTS_64,
#	COPTS_32, COPTS_64
#			what to add to OBJECTS, SRCDIRS and so on for just that one
#	PCFILE		file for pkg-config, made from the same name with .in
#	VERSPKG		version to put in that
#	LDOPTS		more options for linking
#	MAPFILES	default for a library: mapfile-vers in the component's
#			directory, none if there isn't one
#	NDL		.ndl files, to build with what ndrgen makes from them
#	RUNPATH		directory with libraries that aren't in the usual ones, both
#			for linking and at run time
#	PROBES		D script with the probes that a library's objects have
#
#	PROG		name of a command
#	BINDIR		where to install it, default: usr/bin
#	VARIANTS	xpg4 and/or xpg6, to build the command for those as well
#	XPG4_OBJECTS	more objects for the VARIANTS
#	LINKS		other names of the command
#	CTF		if this is no, a command with OBJECTS has no CTF data; if
#			this is objs, that's made for each object and then merged
#	LAZYLIBS	more libraries to link with, but only loaded when needed
#	SCRIPTS		shell scripts to install, made from the same name with .sh
#	SCRIPTDIR	where to install them, default: BINDIR
#
#	FILES		other files to install, three words for each: the mode, the
#			directory to install it in, and where it is in the
#			component's directory
#	SYMLINKS	pairs of a symbolic link to install and where it goes
#	BITS		32 and/or 64
#	OBJECTS		objects; a command without them is built from PROG.c
#	SRCDIRS		where their sources are, default: the component's directory
#	LIBS		libraries to link with, such as c for -lc
#	CPPFIRST	options that go in front of the others in CPPFLAGS
#	CPPOPTS WARN	added to CPPFLAGS and CERRWARN
#	STD		used in place of CSTD
#	VERBOSE		if this is no, CCVERBOSE isn't used; for a library, both
#			uses it for the 64-bit one as well, and 64 for just that
#			one; for a command, this can also name what to use it for:
#			std, xpg4 and/or xpg6
#	SMATCH SMOFF	options for smatch, see Makefile.smatch
#
COMPONENT =	LIB VERS ROOTFS DEVLINK COMPAT HDRS HDRDIR HDRDEST GENHDRS \
		PLUGINDIR EXTPICS_32 EXTPICS_64 ASOBJECTS \
		ASOBJECTS_32 ASOBJECTS_64 ASOPTS ASOPTS_32 ASOPTS_64 \
		COPTS COPTS_32 COPTS_64 BIGPIC STATIC \
		STANDOBJECTS STANDOPTS STANDMAPFILES STANDINSTALL \
		OBJECTS_32 OBJECTS_64 SRCDIRS_32 SRCDIRS_64 \
		CPPOPTS_32 CPPOPTS_64 LIBS_32 LIBS_64 PCFILE VERSPKG \
		MSGS MSGS_32 MSGS_64 MSGNAME \
		LDOPTS MAPFILES PROBES CPPFIRST NDL \
		RUNPATH \
		PROG BINDIR VARIANTS XPG4_OBJECTS LINKS CTF LAZYLIBS SCRIPTS \
		SCRIPTDIR FILES SYMLINKS \
		BITS OBJECTS SRCDIRS LIBS CPPOPTS WARN STD VERBOSE \
		SMATCH SMOFF

ARCH_32 =	$(MACH)
ARCH_64 =	$(MACH64)
ARCHS =		$(ARCH_32) $(ARCH_64)

# Where things for ARCH_32 and ARCH_64 are in the proto area
SUBDIR_32 =
SUBDIR_64 =	/$(MACH64)

CC_32 =		$(CC)
CC_64 =		$(CC64)
CFLAGS_32 =	$(CFLAGS)
CFLAGS_64 =	$(CFLAGS64)
STANDFLAGS_32 =	$(STAND_FLAGS_32)
STANDFLAGS_64 =	$(STAND_FLAGS_64)
BIGPICFLAGS_32 =	$(C_BIGPICFLAGS)
BIGPICFLAGS_64 =	$(C_BIGPICFLAGS64)
COMPILE_32.s =	$(COMPILE.s)
COMPILE_64.s =	$(COMPILE64.s)
LD_32 =		$(LD)
LD_64 =		$(LD64)
LDLIBS_32 =	$(LDLIBS32)
LDLIBS_64 =	$(LDLIBS64)

ROOTINC =	$(ROOT)/usr/include
ROOTXPG4 =	$(ROOT)/usr/xpg4/bin
ROOTXPG6 =	$(ROOT)/usr/xpg6/bin

# Makes the message tables of the linker and its libraries
SGSMSG =	$(ONBLD_TOOLS)/bin/$(MACH)/sgsmsg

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

# Directories for plugins and such, which have one for ARCH_64 as well
ARCHDIRS =	$(ROOT)/usr/lib/fs/autofs $(ROOT)/usr/lib/fs/nfs \
		$(ROOT)/usr/lib/fs/smb $(ROOT)/usr/lib/fs/smbfs \
		$(ROOT)/usr/lib/nfs $(ROOT)/usr/lib/reparse \
		$(ROOT)/usr/lib/smbsrv

ROOTDIRS =	$(ROOTINC) $(ROOT)/lib $(ROOT)/lib/$(MACH64) \
		$(ROOT)/usr/lib $(ROOT)/usr/lib/$(MACH64) \
		$(ROOT)/usr/lib/pkgconfig \
		$(ROOT)/usr/lib/$(MACH64)/pkgconfig $(ROOT)/usr/lib/brand \
		$(ROOT)/usr/demo/ELF \
		$(ROOT)/usr/lib/varpd $(ROOT)/usr/lib/varpd/$(MACH64) \
		$(ROOT)/usr/ccs/lib $(ROOT)/usr/ccs/lib/$(MACH64) \
		$(ROOT)/usr/bin $(ROOT)/usr/bin/$(MACH64) \
		$(ROOTXPG4) $(ROOTXPG6) $(ROOT)/usr/sbin $(ROOT)/sbin \
		$(ROOT)/etc $(ROOT)/etc/dladm $(ROOT)/etc/fs/zfs \
		$(ROOT)/etc/security \
		$(ROOTINC)/bsm $(ROOTINC)/rpcsvc $(ROOTINC)/sys \
		$(ROOTINC)/ads $(ROOTINC)/libfakekernel $(ROOTINC)/libmlrpc \
		$(ROOTINC)/netsmb $(ROOTINC)/nfs $(ROOTINC)/security \
		$(ROOTINC)/smbsrv \
		$(ROOTINC)/tsol \
		$(ROOT)/lib/svc/manifest/network \
		$(ROOT)/lib/svc/manifest/system $(ROOT)/lib/svc/method \
		$(ROOT)/usr/lib/fs/zfs $(ROOT)/usr/lib/zones \
		$(ARCHDIRS) $(ARCHDIRS:%=%/$(MACH64)) \
		$(ROOT)/usr/sadm/install/scripts \
		$(ROOT)/usr/share/lib/xml/dtd

rootdirs: $(ROOTDIRS)
$(ROOTDIRS):
	$(MKDIR) -p $@

clobber:
	-$(RM) -r $(CLOBBER)
