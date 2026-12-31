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
# Build and install a library, module or command that is part of the linker
# (cmd/sgs). Include this in place of lib.mk or prog.mk. It has what
# cmd/sgs/Makefile.com has for the others, and these variables:
#
#	MSGS		the files with its messages
#	MSGS_32		more of those for just that one
#	MSGS_64
#	MSGNAME		name of the function that returns a message, if it isn't
#			the default
#
# An object such as cook64.o is built from cook.c with -D_ELF64 if there is no
# cook64.c. The same goes for cook32.o, without -D_ELF64. A MODULE has to name
# conv and c in LIBS if it needs them. Unlike other
# libraries, these have no text domain. A command only has CTF data if CTF is set.
#
.local A B O P T FIRST DTEXTDOM VERSREF SGS SGSLIBS SGSUSED

SGS :=		cmd/sgs
DTEXTDOM =
VERSREF =	-ulink_ver_string

# Those are taken from where they're built, not from the proto area
SGSLIBS :=	conv crle elf ld lddbg rtld
.for l in $(SGSLIBS)
SO_$(l) :=	.so
.endfor
SO_conv :=	.a

STD =		$(CSTD_GNU99)
VERBOSE =	both
WARN +=		-_gcc=-Wno-unused-value
CPPOPTS :=	-Icommon/elfcap $(CPPOPTS)
$(NOT_RELEASE_BUILD)CPPOPTS += -DDEBUG
LDOPTS +=	$(ZIGNORE)
.if empty(MODULE) || !empty(LIBS|match conv)
LDOPTS +=	$(VERSREF)
.endif
.if empty(SRCDIRS)
SRCDIRS =	$(D)/common $(SGS)/common
.endif

B :=		$(BITS)
.if !empty(PROG)
VERBOSE =
.if empty(CTF)
CTF =		no
.endif
.if empty(BITS)
B :=		32
.endif
.elif empty(BITS)
B :=		32 64
.endif

.if !empty(MSGS)
.if !empty(PROG) && $(B|count) == 1
GENHDRS +=	$(D)/msg.h
SRCDIRS :=	$(D) $(SRCDIRS)
.else
.for b in $(B)
GENHDRS +=	$(D)/$(ARCH_$(b))/msg.h
.endfor
.endif
.if empty(OBJECTS|match msg.o)
OBJECTS +=	msg.o
.endif
.endif
SRCDIRS_32 :=	$(D)/$(ARCH_32) $(SRCDIRS_32)
SRCDIRS_64 :=	$(D)/$(ARCH_64) $(SRCDIRS_64)
.if empty(PROG) && empty(MODULE) && "$(STATIC)" != "yes"
.if empty(LIBS|match conv)
LIBS +=		conv
.endif
LIBS +=		c
.endif

SGSUSED :=
.for l in $(SGSLIBS)
.if !empty(LIBS|match $(l))
SGSUSED +=	$(l)
.endif
.endfor

.for b in $(B)
.if !empty(PROG) && $(B|count) == 1
A :=		$(D)
.else
A :=		$(D)/$(ARCH_$(b))
.endif
.if !empty(PROG)
P :=		$(A)
T :=		$(A)/$(PROG)
.if $(b) == 32
T +=		$(VARIANTS:%=$(A)/$(PROG).%)
.endif
.else
P :=		$(A)/pics
T :=		$(A)/lib$(LIB).so$(VERS)
.if !empty(MODULE)
T :=		$(A)/$(MODULE)
.endif
.endif

.if !empty(MSGS) && empty(BUILT|match $(A)/msg.h)
$(A)/msg.h + $(A)/msg.c: $(MSGS) $(MSGS_$(b)) $(SGS)/messages/sgs.ident
	$(SGSMSG) -i $(SGS)/messages/sgs.ident -h $(@D)/msg.h -d $(@D)/msg.c \
	    $(MSGNAME:%=-n %) $(MSGS) $(MSGS_$(b))
CLOBBER +=	$(A)/msg.h $(A)/msg.c
BUILT +=	$(A)/msg.h
.endif

.for d in $(SRCDIRS)
.if empty(BUILT|match $(P)/%64.o:$(d))
$(P)/%64.o: $(d)/%.c | $(P:$(D)=) install_h
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) -c -D_ELF64 -o $@ $<
	$(POST_PROCESS_O)
$(P)/%32.o: $(d)/%.c | $(P:$(D)=) install_h
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) -c -o $@ $<
	$(POST_PROCESS_O)
BUILT +=	$(P)/%64.o:$(d)
.endif
.endfor

O :=		$(OBJECTS) $(OBJECTS_$(b))
.for v in $(VARIANTS)
O +=		$(OBJECTS:%=$(v)_%) $(XPG4_OBJECTS:%=$(v)_%)
.endfor
$(O:%=$(P)/%): CPPFLAGS.first := \
    -I$(A) -I$(D)/common -I$(SGS)/include -I$(SGS)/include/$(MACH) $(CPPFIRST)

# What's linked with this one takes it from here
.if empty(PROG) && empty(MODULE) && "$(STATIC)" != "yes" && \
    !empty(SGSLIBS|match $(LIB))
$(A)/lib$(LIB).so: | $(T)
	$(RM) $@; $(SYMLINK) $(LINKTO) $@
$(A)/lib$(LIB).so: LINKTO := $(T|base)
all: $(A)/lib$(LIB).so
$(D): $(A)/lib$(LIB).so
CLOBBER +=	$(A)/lib$(LIB).so
.endif

.for l in $(SGSUSED)
.if "$(l)" != "$(LIB)" || !empty(PROG)
.if !empty(PROG)
$(T): $(SGS)/lib$(l)/$(ARCH_$(b))/lib$(l)$(SO_$(l))
$(T): LDFLAGS.cmd += -L$(SGS)/lib$(l)/$(ARCH_$(b))
.elif "$(STATIC)" != "yes"
$(T): $(SGS)/lib$(l)/$(ARCH_$(b))/lib$(l)$(SO_$(l))
$(T): DYNOPTS += -L$(SGS)/lib$(l)/$(ARCH_$(b))
.endif
.endif
.endfor
.endfor

# They have these from here
FIRST :=	$(CPPFIRST)
CPPFIRST :=

.if !empty(PROG)
.include <prog.mk>
.else
.include <lib.mk>
.endif

CPPFIRST :=	$(FIRST)
