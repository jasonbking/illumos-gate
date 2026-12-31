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
# Build and install the standalone version of a library, libstandX.so, which
# kmdb links with. Include this after lib.mk. It uses SRCDIRS, CPPOPTS and VERBOSE as
# well, and these variables:
#
#	STANDOBJECTS	the objects
#	STANDOPTS	added to CPPFLAGS for those
#	STANDMAPFILES	mapfiles to link it with, if any
#	STANDINSTALL	if this is no, it isn't installed
#
# There is no stack protector, since kmdb doesn't have what that needs.
#
# common/linktest_stand.c has what kmdb would provide. It's only linked in to
# find out if anything else is missing.
#
.local STANDLIB A B O S I STANDDIRS STANDLDFLAGS

STANDLIB :=	libstand$(LIB).so
B :=		$(BITS)
.if empty(BITS)
B :=		32 64
.endif
STANDLDFLAGS =	$(ZNOVERSION) $(BREDUCE) $(STANDMAPFILES:%=-Wl,-M%) -dy -r

.for b in $(B)
A :=		$(D)/$(ARCH_$(b))
O :=		$(STANDOBJECTS:%=$(A)/objs/%)
S :=		$(A)/$(STANDLIB)
I :=		$(ROOT)/usr/lib$(SUBDIR_$(b))
STANDDIRS :=	$(SRCDIRS) $(SRCDIRS_$(b)) $(D)/common

$(A)/objs:
	$(MKDIR) -p $@

.for d in $(STANDDIRS|unique)
$(A)/objs/%.o: $(d)/%.c | $(A)/objs install_h
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) -c -o $@ $<
	$(POST_PROCESS_O)
.if !empty(ASOBJECTS)
$(A)/objs/%.o: $(d)/%.S | $(A)/objs install_h
	$(COMPILE_$(b).s) -o $@ $<
	$(POST_PROCESS_S_O)
.endif
.endfor

$(O) $(A)/objs/linktest_stand.o: TEXT_DOMAIN = SUNW_OST_OSLIB
$(O) $(A)/objs/linktest_stand.o: CCSTACKPROTECT =
$(O) $(A)/objs/linktest_stand.o: AS_CPPFLAGS += $(STANDOPTS) -D_ASM
$(O) $(A)/objs/linktest_stand.o: CERRWARN += $(WARN)
$(O) $(A)/objs/linktest_stand.o: CFLAGS_$(b) += $(STANDFLAGS_$(b))
$(O) $(A)/objs/linktest_stand.o: CPPFLAGS += $(CPPOPTS) $(STANDOPTS)
.if !empty(STD)
$(O) $(A)/objs/linktest_stand.o: CSTD = $(STD)
.endif
.if $(b) == 32 && "$(VERBOSE)" != "no" && "$(VERBOSE)" != "64"
$(O) $(A)/objs/linktest_stand.o: CFLAGS += $(CCVERBOSE)
.elif $(b) == 64 && ("$(VERBOSE)" == "both" || "$(VERBOSE)" == "64")
$(O) $(A)/objs/linktest_stand.o: CFLAGS64 += $(CCVERBOSE)
.endif

$(S): OBJS := $(O)
$(S): LINKTEST := $(A)/objs/linktest_stand.o
$(S): $(O) $(A)/objs/linktest_stand.o $(STANDMAPFILES)
	$(LD_$(b)) $(BREDUCE) $(ZDEFS) $(STANDLDFLAGS) -o $@.linktest \
	    $(OBJS) $(LINKTEST)
	$(RM) $@.linktest
	$(LD_$(b)) $(STANDLDFLAGS) -o $@ $(OBJS)

all: $(S)
.if "$(STANDINSTALL)" == "no"
$(D): $(S)
.else
$(I)/$(STANDLIB): $(S) | $(I)
	$(INS.file)
$(D): $(I)/$(STANDLIB)
.endif
CLOBBER +=	$(A)/objs $(S)
.endfor
