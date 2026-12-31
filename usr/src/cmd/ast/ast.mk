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
# Build one of the libraries from AT&T's AST, whose source is in contrib/ast.
# Include this in place of lib.mk. It uses:
#
#	ASTLICENSE	years and author for the license in generated headers
#	ASTHDRS		pairs of a generated header and the file in FEATURE that
#			it's made from
#
# The headers are made for each architecture, and usr/include/ast gets one that
# has both.
#
.local AST H TOOL
AST :=		contrib/ast
TOOL :=		cmd/ast/tools/proto

SRCDIRS +=	$(AST)/src/lib/lib$(LIB)
STD =		$(CSTD_GNU99)
VERBOSE =	both
COPTS +=	-_gnu=-Wno-unknown-pragmas
SMOFF +=	all_func_returns,strcpy_overflow
CPPFIRST_32 :=	-I$(D)/$(ARCH_32)/ast -I$(D)/$(ARCH_32)
CPPFIRST_64 :=	-I$(D)/$(ARCH_64)/ast -I$(D)/$(ARCH_64)

.for h f in $(ASTHDRS)
.for a in $(MACH) $(MACH64)
H :=		$(D)/$(a)/ast/$(h)
$(H): $(D)/$(a)/FEATURE/$(f) $(AST)/lib/package/ast.lic \
    $(AST)/lib/package/ast.def $(AST)/lib/package/epl.def $(TOOL) | $(D)/$(a)/ast
	cd $(@D)/.. && $(SRC)/$(TOOL) -p -s -l $(SRC)/$(AST)/lib/package/ast.lic \
	    -o '$(ASTLICENSE)' FEATURE/$(<F) | \
	    $(SED) -e 's^$(SRC)/^^g' -e 's/  *$$//' \
	    -e '/def.* _def_.*_$(MACH64)/s/$(MACH64)/$(LIB)/' \
	    -e '/def.* _def_.*_$(MACH)/s/$(MACH)/$(LIB)/' > ast/$(@F)
GENHDRS +=	$(D)/$(a)/ast/$(h)
CLOBBER +=	$(H)
.endfor

$(ROOT)/usr/include/ast/$(h): FILEMODE = 644
$(ROOT)/usr/include/ast/$(h): $(D)/$(MACH)/ast/$(h) $(D)/$(MACH64)/ast/$(h) | \
    $(ROOT)/usr/include/ast $(D)/ast
	{ printf '%s\n' '/*' ' * BEGIN illumos section' \
	    ' *   This is an unstable interface; changes may be made' \
	    ' *   without notice.' ' * END illumos section' ' */'; \
	    diff -D __$(MACH64) $< $(<D)/../../$(MACH64)/ast/$(<F) || \
	    [ $$? -eq 1 ]; } > $(<D)/../../ast/$(@F)
	$(INS) -s -m $(FILEMODE) -f $(@D) $(<D)/../../ast/$(@F)
install_h: $(ROOT)/usr/include/ast/$(h)
.endfor

$(D)/ast $(D)/$(MACH)/ast $(D)/$(MACH64)/ast:
	$(MKDIR) -p $@
ROOTDIRS +=	$(ROOT)/usr/include/ast
CLOBBER +=	$(D)/ast

.include <lib.mk>
