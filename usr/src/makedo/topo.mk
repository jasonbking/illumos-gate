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
# Build and install a module for libtopo. Include this at the end of the module's
# Makedo file. It's named after its directory, and the directory also decides
# where it's installed: those in modules/common work on every platform. It uses
# OBJECTS, SRCDIRS, LIBS, CPPOPTS and so on like prog.mk, but the component's
# directory and libtopo don't have to be listed.
# In a running system 64 is a symbolic link to $(MACH64).
#
PROG =		$(D|base).so
BITS =		32 64
.if empty(D|match */common/*)
BINDIR =	usr/platform/$(D|dir|base)/lib/fm/topo/plugins
.else
BINDIR =	usr/lib/fm/topo/plugins
.endif
CTF =		objs
STD =		$(CSTD_GNU99)
TEXTDOMAIN =	SUNW_OST_OSLIB
COPTS =		$(CC_PICFLAGS) $(GSHARED)
CPPOPTS :=	-I$(D) -D_POSIX_PTHREAD_SEMANTICS -D_REENTRANT $(CPPOPTS)
MAPFILES =	lib/fm/topo/libtopo/common/topo_mod.map
SRCDIRS :=	$(D) $(SRCDIRS)
LDOPTS +=	$(ZDEFS) $(ZIGNORE)
LDOPTS_32 :=	-R/usr/lib/fm -L$(ROOT)/usr/lib/fm $(LDOPTS_32)
LDOPTS_64 :=	-R/usr/lib/fm/64 -L$(ROOT)/usr/lib/fm/$(MACH64) $(LDOPTS_64)
LIBS :=		topo nvpair c $(LIBS)

.include <prog.mk>

# That's for commands
.for a in $(MACH) $(MACH64)
$(D)/$(a)/$(D|base).so: MAPFILE.NES =
.endfor
