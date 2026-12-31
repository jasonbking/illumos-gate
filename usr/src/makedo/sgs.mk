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
# Build and install a library that is part of the linker (cmd/sgs). Include this
# in place of lib.mk. It has what cmd/sgs/Makefile.com has for the others, and
# these variables:
#
#	MSGS		the files with the library's messages
#	MSGS_32		more of those for just that one
#	MSGS_64
#	MSGNAME		name of the function that returns a message, if it isn't
#			the default
#
# An object such as cook64.o is built from cook.c with -D_ELF64 if there is no
# cook64.c. The same goes for cook32.o, without -D_ELF64. Unlike other
# libraries, these have no text domain.
#
.local A DTEXTDOM VERSREF SGS

SGS :=		cmd/sgs
DTEXTDOM =
VERSREF =	-ulink_ver_string

STD =		$(CSTD_GNU99)
VERBOSE =	both
WARN +=		-_gcc=-Wno-unused-value
CPPOPTS :=	-Icommon/elfcap $(CPPOPTS)
$(NOT_RELEASE_BUILD)CPPOPTS += -DDEBUG
LDOPTS +=	$(ZIGNORE) $(VERSREF)
.if !empty(MSGS)
OBJECTS +=	msg.o
GENHDRS +=	$(ARCHS:%=$(D)/%/msg.h)
.endif
SRCDIRS_32 :=	$(D)/$(ARCH_32) $(SRCDIRS_32)
SRCDIRS_64 :=	$(D)/$(ARCH_64) $(SRCDIRS_64)
.if "$(STATIC)" != "yes"
LIBS +=		conv c
.endif

.include <lib.mk>

.for b in 32 64
A :=		$(D)/$(ARCH_$(b))

.if !empty(MSGS)
$(A)/msg.h + $(A)/msg.c: $(MSGS) $(MSGS_$(b)) $(SGS)/messages/sgs.ident
	$(SGSMSG) -i $(SGS)/messages/sgs.ident -h $(@D)/msg.h -d $(@D)/msg.c \
	    $(MSGNAME:%=-n %) $(MSGS) $(MSGS_$(b))
CLOBBER +=	$(A)/msg.h $(A)/msg.c
.endif

.for d in $(SRCDIRS)
$(A)/pics/%64.o: $(d)/%.c | $(A)/pics install_h
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) -c -D_ELF64 -o $@ $<
	$(POST_PROCESS_O)
$(A)/pics/%32.o: $(d)/%.c | $(A)/pics install_h
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) -c -o $@ $<
	$(POST_PROCESS_O)
.endfor

$(OBJECTS:%=$(A)/pics/%) $(OBJECTS_$(b):%=$(A)/pics/%): CPPFLAGS.first := \
    -I$(A) -I$(D)/common -I$(SGS)/include -I$(SGS)/include/$(MACH)

.if "$(STATIC)" != "yes"
# libconv is only used here and isn't installed.
$(A)/lib$(LIB).so$(VERS): LDOPTS += -L$(SGS)/libconv/$(ARCH_$(b))
.endif
.endfor
