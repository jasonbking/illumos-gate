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
# them local to that component. sgs.mk describes MSGS and MSGNAME, mdb.mk what's
# for debugger modules, java.mk what's for jar files, and native.mk is for programs
# that run during the build.
#
# For several commands or libraries in one directory, the Makedo file sets the
# variables of the first one, includes prog.mk or lib.mk, changes what's different
# for the next one and includes that again. prog.mk empties PROG, ARCHIVE,
# OBJECTS, LINKS, SCRIPTS, SCRIPTSED, SYMLINKS and MODE for the next one.
#
#	LIB		name of a library, without lib
#	VERS		version of a library, such as .1
#	ROOTFS		the library is in /lib instead of /usr/lib if this is set;
#			a command uses the runtime linker in /lib
#	PLUGINDIR	where to install the library instead, such as usr/lib/varpd
#	PLUGINDIR_64	the same for the 64-bit one, default: the directory for the
#			architecture in PLUGINDIR; none in PLUGINDIR if the library
#			isn't installed
#	MODULE		file name of a library that isn't called lib$(LIB).so$(VERS),
#			such as a plugin; there is no link without the version
#	DEVLINK		name of the link without the version, no if there is none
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
#			installed and has no CTF data; if it's objs, only the
#			objects are built, for others to link with by their paths
#	FILTER		if this is yes, it's a filter: it has no objects, its MAPFILES
#			or LDOPTS name the libraries that it stands for
#	SONAME_32, SONAME_64
#			the name in the library, if it isn't the one of the file,
#			or none if it doesn't have one
#	LINKER		ld if ld links it, rather than the compiler; LINKER_32 and
#			LINKER_64 are for just that one
#	CRT		yes, 32 or 64 to link crti.o and crtn.o, for LINKER = ld
#	STANDOBJECTS, STANDOPTS, STANDMAPFILES, STANDINSTALL
#			for the standalone library, see stand.mk
#	OBJECTS_32, OBJECTS_64, SRCDIRS_32, SRCDIRS_64, CPPOPTS_32, CPPOPTS_64,
#	LIBS_32, LIBS_64, ASOBJECTS_32, ASOBJECTS_64, ASOPTS_32, ASOPTS_64,
#	COPTS_32, COPTS_64, LDOPTS_32, LDOPTS_64, CPPFIRST_32, CPPFIRST_64
#			what to add to OBJECTS, SRCDIRS and so on for just that one
#	PCFILE		file for pkg-config, made from the same name with .in
#	VERSPKG		version to put in that
#	LDOPTS		more options for linking
#	MAPFILES	default for a library: mapfile-vers in the component's
#			directory, none if there isn't one
#	NDL		.ndl files, to build with what ndrgen makes from them
#	RUNPATH		directory with libraries that aren't in the usual ones, both
#			for linking and at run time; RUNPATH_64 is for the 64-bit
#			one, default: the directory for the architecture in RUNPATH
#	PROBES		D script with the probes that the objects have
#
#	PROG		name of a command
#	BINDIR		where to install it, default: usr/bin
#	BINDIR_32	where to install the 32-bit or 64-bit one, if that isn't
#	BINDIR_64	BINDIR or its $(MACH64) directory
#	ISAEXEC		names in BINDIR that are links to isaexec, which runs the
#			one for the kind of processor
#	VARIANTS	xpg4 and/or xpg6, to build the command for those as well
#	XPG4_OBJECTS	more objects for the VARIANTS
#	XPG4FLAGS	what to define for xpg4, default: -DXPG4, none for nothing
#	XPG6FLAGS	the same for xpg6, default: -DXPG4 -DXPG6
#	OBJECTS_xpg4, OBJECTS_xpg6, CPPOPTS_xpg4, CPPOPTS_xpg6, CPPFIRST_xpg4,
#	CPPFIRST_xpg6, LIBS_xpg4, LIBS_xpg6, LIBS_std
#			what to add to OBJECTS, CPPOPTS and so on for just that one,
#			std is the one in BINDIR
#	LINKS		other names of the command, with a / for ones in another
#			directory
#	ARCHIVE		name of a static library, without lib, to build in place of
#			PROG, for others in usr/src; it isn't installed
#	CTF		if this is no, a command with OBJECTS has no CTF data; if
#			this is objs, that's made for each object and then merged
#	LAZYLIBS	more libraries to link with, but only loaded when needed
#	SCRIPTS		scripts to install, made from the same name with .sh; one
#			that's listed with its .sh, .ksh or .pl loses that
#	SCRIPTSED	what sed changes in them, default: nothing
#	SCRIPTDIR	where to install them, default: BINDIR
#
#	MODE		mode to install the command, script or library with
#	TEXTDOMAIN	where to look up messages, default: SUNW_OST_OSCMD for a
#			command and SUNW_OST_OSLIB for a library
#	CXX		if this is yes, there are .cc sources, and the C++ compiler
#			links
#	ARCHIVES	files to link with by their paths, such as an ARCHIVE;
#			ARCHIVES_64 is for the 64-bit library, default: ARCHIVES
#	FILES		other files to install, three words for each: the mode, the
#			directory to install it in, and where it is in the
#			component's directory; a % in a name is written as \%
#	FILESAS		the same with another name, three words for each: the mode,
#			the path to install it as, and where it is
#	DIRS		directories to make that nothing is installed in, such as ones
#			that a daemon writes to
#	SYMLINKS	pairs of a symbolic link to install and where it goes
#	HARDLINKS	pairs of a hard link to install and the installed file that
#			it's for, if that isn't the command, see LINKS
#	BITS		32 and/or 64
#	OBJECTS		objects; a command without them is built from PROG.c
#	SRCDIRS		where their sources are, default: the component's directory
#	OBJSRCS		pairs of an object and its source, for a command's objects
#			that have another name than their source
#	LIBS		libraries to link with, such as c for -lc
#	CPPFIRST	options that go in front of the others in CPPFLAGS
#	CPPOPTS WARN	added to CPPFLAGS and CERRWARN
#	STD		used in place of CSTD
#	VERBOSE		if this is no, CCVERBOSE isn't used; for a library, both
#			uses it for the 64-bit one as well, and 64 for just that
#			one; for a command, this can also name what to use it for:
#			std, xpg4 and/or xpg6, or 32 and/or 64
#	SMATCH SMOFF	options for smatch, see Makefile.smatch
#
COMPONENT =	LIB VERS ROOTFS DEVLINK COMPAT HDRS HDRDIR HDRDEST GENHDRS \
		PLUGINDIR EXTPICS_32 EXTPICS_64 ASOBJECTS ASOBJECTS_32 \
		ASOBJECTS_64 ASOPTS ASOPTS_32 ASOPTS_64 COPTS COPTS_32 \
		COPTS_64 BIGPIC STATIC STANDOBJECTS STANDOPTS STANDMAPFILES \
		STANDINSTALL OBJECTS_32 OBJECTS_64 SRCDIRS_32 SRCDIRS_64 \
		CPPOPTS_32 CPPOPTS_64 LIBS_32 LIBS_64 PCFILE VERSPKG MSGS \
		MSGS_32 MSGS_64 MSGNAME LDOPTS MAPFILES PROBES CPPFIRST NDL \
		RUNPATH PROG BINDIR VARIANTS XPG4_OBJECTS LINKS CTF LAZYLIBS \
		SCRIPTS SCRIPTDIR FILES SYMLINKS BITS OBJECTS SRCDIRS LIBS \
		CPPOPTS WARN STD VERBOSE SMATCH SMOFF TEXTDOMAIN MODE \
		SCRIPTSED MODULE LDOPTS_32 LDOPTS_64 BUILT FILTER LINKER \
		LINKER_32 LINKER_64 CRT SONAME_32 SONAME_64 MDBTGT KMDB \
		MDBDIR KMDBDIR MDB_OBJECTS CXX ARCHIVE ARCHIVES JARFILE \
		JARDIR \
		JAVASRCS CLASSPATH JAVAOPTS MANIFEST SRCS CPPFIRST_32 \
		CPPFIRST_64 ASTLICENSE ASTHDRS PLUGINDIR_64 RUNPATH_64 \
		ARCHIVES_64 FMDTYPE FMLIBS ASTSRC ASTDIRS ASTCOPIES ASTMORE \
		BINDIR_32 BINDIR_64 ISAEXEC ASTSED ASTNOTE FILESAS DIRS \
		HARDLINKS XPG4FLAGS XPG6FLAGS LIBS_std OBJECTS_xpg4 \
		OBJECTS_xpg6 CPPOPTS_xpg4 CPPOPTS_xpg6 CPPFIRST_xpg4 \
		CPPFIRST_xpg6 LIBS_xpg4 LIBS_xpg6 OBJSRCS

# For CPPOPTS: one of these is empty, depending on whether it's a DEBUG build
DEBUGDEF =
NDEBUGDEF =
$(NOT_RELEASE_BUILD)DEBUGDEF = -DDEBUG
$(RELEASE_BUILD)NDEBUGDEF = -DNDEBUG

ARCH_32 =	$(MACH)
ARCH_64 =	$(MACH64)
ARCHS =		$(ARCH_32) $(ARCH_64)

# Where things for ARCH_32 and ARCH_64 are in the proto area
SUBDIR_32 =
SUBDIR_64 =	/$(MACH64)

CC_32 =		$(CC)
CC_64 =		$(CC64)
CCC_32 =	$(CCC)
CCC_64 =	$(CCC64)
CCFLAGS_32 =	$(CCFLAGS)
CCFLAGS_64 =	$(CCFLAGS64)
CCNEEDED_32 =	$(CCNEEDED)
CCNEEDED_64 =	$(CCNEEDED64:%$(GCCLIBDIR)=%$(GCCLIBDIR64))
CFLAGS_32 =	$(CFLAGS)
CFLAGS_64 =	$(CFLAGS64)
STANDFLAGS_32 =	$(STAND_FLAGS_32)
STANDFLAGS_64 =	$(STAND_FLAGS_64)
BIGPICFLAGS_32 =	$(C_BIGPICFLAGS)
BIGPICFLAGS_64 =	$(C_BIGPICFLAGS64)
COMPILE_32.s =	$(COMPILE.s)
COMPILE_64.s =	$(COMPILE64.s)
OFFSETS_CREATE_32 = $(OFFSETS_CREATE)
OFFSETS_CREATE_64 = $(OFFSETS_CREATE64)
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
LINKSTO :=
LINKED_64 :=

# More directories in the proto area; prog.mk and component.mk add those that they
# install in, and Makedo.top has the rule for them. These ones are for plugins
# and such, which have one for ARCH_64 as well
ARCHDIRS =	$(ROOT)/usr/lib/fs/autofs $(ROOT)/usr/lib/fs/nfs \
		$(ROOT)/usr/lib/fs/smb $(ROOT)/usr/lib/fs/smbfs \
		$(ROOT)/usr/lib/nfs $(ROOT)/usr/lib/reparse \
		$(ROOT)/usr/lib/smbsrv

ROOTDIRS :=	$(ROOTINC) $(ROOT)/lib $(ROOT)/lib/$(MACH64) \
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

clobber:
	-$(RM) -r $(CLOBBER)
