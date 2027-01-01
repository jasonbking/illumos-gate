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
# Compile the objects of a part of kmdb. Include this at the end of the Makedo
# file, which links them itself. kmdb runs on its own in the kernel, so they're
# compiled without what needs libc or the stack protector. It uses OBJECTS,
# SRCDIRS, CPPOPTS, CPPFIRST, WARN, STD and GENHDRS like the others, and:
#
#	ASOBJECTS	objects made from assembly sources (.S)
#	ASOPTS		added to AS_CPPFLAGS for those
#
# The objects are in $(D)/$(MACH64).
#
.local OBJS.my
OBJS.my :=	$(OBJECTS:%=$(D)/$(MACH64)/%)
$(D)/$(MACH64):
	$(MKDIR) -p $@

.for d in $(SRCDIRS)
$(D)/$(MACH64)/%.o: $(d)/%.c | $(D)/$(MACH64) install_h
	$(CC_64) $(CFLAGS_64) $(CPPFLAGS) -c -o $@ $<
	$(CTFCONVERT_O)
.if !empty(ASOBJECTS)
$(D)/$(MACH64)/%.o: $(d)/%.S | $(D)/$(MACH64) install_h
	$(COMPILE_64.s) -o $@ $<
.endif
.endfor

.if !empty(GENHDRS)
$(OBJS.my) $(ASOBJECTS:%=$(D)/$(MACH64)/%): | $(GENHDRS)
.endif
$(OBJS.my): TEXT_DOMAIN = SUNW_OST_OSCMD
$(OBJS.my): DTS_ERRNO =
$(OBJS.my): CCSTACKPROTECT =
$(OBJS.my): CFLAGS_64 += $(CTF_FLAGS_64) $(STANDFLAGS_64)
$(OBJS.my): CERRWARN += $(WARN)
.if "$(VERBOSE)" == "yes"
$(OBJS.my): CFLAGS_64 += $(CCVERBOSE)
.endif
.if !empty(STD)
$(OBJS.my): CSTD = $(STD)
.endif
$(OBJS.my): CPPFLAGS += $(CPPOPTS)
.if !empty(CPPFIRST)
$(OBJS.my): CPPFLAGS.first = $(CPPFIRST)
.endif
$(ASOBJECTS:%=$(D)/$(MACH64)/%): TEXT_DOMAIN = SUNW_OST_OSCMD
$(ASOBJECTS:%=$(D)/$(MACH64)/%): DTS_ERRNO =
$(ASOBJECTS:%=$(D)/$(MACH64)/%): AS_CPPFLAGS += -D_ASM $(ASOPTS)

install: $(D)
CLOBBER +=	$(OBJS.my) $(ASOBJECTS:%=$(D)/$(MACH64)/%)
