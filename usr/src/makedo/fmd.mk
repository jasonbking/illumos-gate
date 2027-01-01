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
# Build and install a module for fmd, the fault manager. Include this at the end
# of the module's Makedo file. It uses OBJECTS, SRCDIRS, LIBS, CPPOPTS, WARN and
# so on like prog.mk, and these variables:
#
#	MODULE		its name, if it isn't that of the directory
#	FMDTYPE		plugin (the default), which has a configuration file
#			$(MODULE).conf and is 32-bit, or scheme, which there's
#			also a 64-bit one of
#	FMLIBS		libraries from usr/lib/fm
#
.if empty(MODULE)
MODULE =	$(D|base)
.endif
PROG =		$(MODULE).so
CTF =		objs
COPTS +=	$(CC_PICFLAGS) $(GSHARED)
CPPOPTS +=	-D_POSIX_PTHREAD_SEMANTICS -D_REENTRANT
LDOPTS +=	$(ZDEFS) $(ZTEXT) $(ZIGNORE)
.if "$(FMDTYPE)" == "scheme"
.if empty(OBJECTS)
OBJECTS =	scheme.o
.endif
BINDIR =	usr/lib/fm/fmd/schemes
BITS =		32 64
CPPOPTS +=	-D$(MACH) -I$(D)
MAPFILES =	cmd/fm/fmd/common/fmd_fmri.map
.else
BINDIR =	usr/lib/fm/fmd/plugins
MAPFILES =	cmd/fm/fmd/common/fmd_api.map cmd/fm/fmd/common/fmd_fmri.map
FILES +=	0644 $(BINDIR) $(MODULE).conf
.endif
.if !empty(FMLIBS)
LDOPTS_32 +=	-L$(ROOT)/usr/lib/fm -R/usr/lib/fm
LDOPTS_64 +=	-L$(ROOT)/usr/lib/fm/$(MACH64) -R/usr/lib/fm/$(MACH64)
.endif
LIBS +=		$(FMLIBS) nvpair c

.include <prog.mk>
