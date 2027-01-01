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
# Options to compile libshell and the programs that are made from the same source.
# The FEATURE files are in the directory for the architecture.
#
CPPFIRST_32 =	-Icmd/ast/libshell/$(ARCH_32)
CPPFIRST_64 =	-Icmd/ast/libshell/$(ARCH_64)
CPPFIRST =	-Icontrib/ast/src/cmd/ksh93/include -I$(ROOT)/usr/include/ast
CPPOPTS =	-DSHOPT_CMDLIB_BLTIN=0 '-DSH_CMDLIB_DIR="/usr/ast/bin"' \
		'-DSHOPT_CMDLIB_HDR="../common/illumos_cmdlist.h"' \
		-DSHOPT_2DMATCH -DSHOPT_BGX -DSHOPT_BRACEPAT -DSHOPT_DYNAMIC \
		-DSHOPT_ESH -DSHOPT_FILESCAN -DSHOPT_FIXEDARRAY \
		-DSHOPT_HISTEXPAND -DSHOPT_KIA -DSHOPT_MULTIBYTE \
		-DSHOPT_NAMESPACE -DSHOPT_OPTIMIZE -DSHOPT_PFSH=0 \
		-DSHOPT_RAWONLY -DSHOPT_STATS -DSHOPT_SUID_EXEC -DSHOPT_SYSRC \
		-DSHOPT_TYPEDEF -DSHOPT_VSH -DKSHELL -D_BLD_shell \
		-D_PACKAGE_ast -D_API_ast=20100309 \
		'-DERROR_CATALOG="libshell"' -DERROR_CONTEXT_T=Error_context_t
CPPOPTS +=	'-DUSAGE_LICENSE= \
		"[-author?David Korn <dgk@research.att.com>]" \
		"[-copyright?Copyright (c) 1982-2012 AT&T Intellectual Property]" \
		"[-license?http://www.eclipse.org/org/documents/epl-v10.html]" \
		"[--catalog?libshell]"'
