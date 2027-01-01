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
# Build and install a plugin for picld, the daemon of the platform information
# and control library. Include this in place of lib.mk. Its name is $(LIB), and
# it uses OBJECTS, LIBS and CPPOPTS like the others.
#
VERS =		.1
BITS =		32
PLUGINDIR =	usr/lib/picl/plugins
MAPFILES =	none
CPPOPTS +=	-Ilib/libpicl -Ilib/libpicltree -Icmd/picl/plugins/inc
LDOPTS +=	-Wl,-znolazyload
WARN +=		-_gcc=-Wno-parentheses -_gcc=-Wno-char-subscripts \
		$(CNOWARN_UNINIT) -_gcc=-Wno-switch -_gcc=-Wno-unused-function \
		-_gcc=-Wno-unused-variable

.include <lib.mk>
