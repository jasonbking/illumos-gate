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
#	ASTSRC		where its source is, if that isn't src/lib/lib$(LIB)
#	ASTDIRS		subdirectories of that for the objects
#	ASTLICENSE	years and author for the license in generated headers
#	ASTHDRS		pairs of a generated header and the file in FEATURE that
#			it's made from
#	ASTCOPIES	headers to install from its source
#	ASTMORE		other headers to install. The component makes them in the
#			ast directory of each architecture with $(ASTSED).
#
# The headers are made for each architecture, and usr/include/ast gets one that
# has both.
#
.local AST ASTARCHS H TOOL
AST :=		contrib/ast
TOOL :=		cmd/ast/tools/proto
.if empty(ASTSRC)
ASTSRC =	$(AST)/src/lib/lib$(LIB)
.endif
ASTARCHS :=	$(MACH) $(MACH64)
.if "$(BITS)" == "32"
ASTARCHS :=	$(MACH)
.endif

# This takes the source directory and the architecture out of generated headers
ASTSED =	$(SED) -e 's^$(SRC)/^^g' -e 's/  *$$//' \
		-e '/def.* _def_.*_$(MACH64)/s/$(MACH64)/$(LIB)/' \
		-e '/def.* _def_.*_$(MACH)/s/$(MACH)/$(LIB)/'

SRCDIRS +=	$(ASTSRC)
STD =		$(CSTD_GNU99)
VERBOSE =	both
COPTS +=	-_gnu=-Wno-unknown-pragmas
CPPFIRST_32 :=	-I$(D)/$(ARCH_32)/ast -I$(D)/$(ARCH_32) $(CPPFIRST_32)
CPPFIRST_64 :=	-I$(D)/$(ARCH_64)/ast -I$(D)/$(ARCH_64) $(CPPFIRST_64)

.for a in $(ASTARCHS)
.for h f in $(ASTHDRS)
H :=		$(D)/$(a)/ast/$(h)
$(H): $(D)/$(a)/FEATURE/$(f) $(AST)/lib/package/ast.lic \
    $(AST)/lib/package/ast.def $(AST)/lib/package/epl.def $(TOOL) | $(D)/$(a)/ast
	cd $(@D)/.. && $(SRC)/$(TOOL) -p -s -l $(SRC)/$(AST)/lib/package/ast.lic \
	    -o '$(ASTLICENSE)' FEATURE/$(<F) | $(ASTSED) > ast/$(@F)
GENHDRS +=	$(D)/$(a)/ast/$(h)
.endfor
.for f in $(ASTCOPIES)
H :=		$(D)/$(a)/ast/$(f|base)
$(H): $(ASTSRC)/$(f) | $(D)/$(a)/ast
	$(ASTSED) $< > $@
GENHDRS +=	$(D)/$(a)/ast/$(f|base)
.endfor
GENHDRS +=	$(ASTMORE:%=$(D)/$(a)/ast/%)
$(D)/$(a)/ast:
	$(MKDIR) -p $@
CLOBBER +=	$(D)/$(a)/ast
.for d in $(ASTDIRS)
$(D)/$(a)/pics/$(d):
	$(MKDIR) -p $@
.endfor
.if !empty(ASTDIRS)
$(OBJECTS:%=$(D)/$(a)/pics/%): | $(ASTDIRS:%=$(D)/$(a)/pics/%)
.endif
.endfor

.for h f in $(ASTHDRS)
ASTMORE +=	$(h)
.endfor
.for f in $(ASTCOPIES)
ASTMORE +=	$(f|base)
.endfor
.for h in $(ASTMORE)
H :=		$(ROOT)/usr/include/ast/$(h)
$(H): FILEMODE = 644
$(H): $(ASTARCHS:%=$(D)/%/ast/$(h)) | $(ROOT)/usr/include/ast $(D)/ast
.if $(h) == ast_limits.h || $(h) == ast_dirent.h
	{ $(ASTNOTE); echo '#ifndef __$(MACH64)'; cat $<; \
	    echo '#else /* __$(MACH64) */'; \
	    cat $(<D)/../../$(MACH64)/ast/$(<F); \
	    echo '#endif /* __$(MACH64) */'; } > $(<D)/../../ast/$(@F)
.elif "$(BITS)" == "32"
	{ $(ASTNOTE); cat $<; } > $(<D)/../../ast/$(@F)
.else
	{ $(ASTNOTE); \
	    diff -D __$(MACH64) $< $(<D)/../../$(MACH64)/ast/$(<F) || \
	    [ $$? -eq 1 ]; } > $(<D)/../../ast/$(@F)
.endif
	$(INS) -s -m $(FILEMODE) -f $(@D) $(<D)/../../ast/$(@F)
install_h: $(H)
.endfor
ASTNOTE =	printf '%s\n' '/*' ' * BEGIN illumos section' \
		' *   This is an unstable interface; changes may be made' \
		' *   without notice.' ' * END illumos section' ' */'

$(D)/ast:
	$(MKDIR) -p $@
ROOTDIRS +=	$(ROOT)/usr/include/ast
CLOBBER +=	$(D)/ast

.include <lib.mk>
