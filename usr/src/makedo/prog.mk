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
# Build and install a command, see rules.mk for the variables. Include this at
# the end of the component's Makedo file.
#

.local A O T I

.if empty(BITS)
BITS =		32
.endif
.if empty(BINDIR)
BINDIR =	usr/bin
.endif
.if empty(SRCDIRS)
SRCDIRS =	$(D)
.endif

.if empty(SCRIPTDIR)
SCRIPTDIR =	$(BINDIR)
.endif

.for s in $(SCRIPTS)
T :=		$(D)/$(s)
$(T): $(D)/$(s).sh
	$(RM) $@
	cat $< > $@
	chmod +x $@

$(ROOT)/$(SCRIPTDIR)/$(s): FILEMODE = 0555
$(ROOT)/$(SCRIPTDIR)/$(s): $(T) | $(ROOT)/$(SCRIPTDIR)
	$(INS.file)

all: $(T)
$(D): $(ROOT)/$(SCRIPTDIR)/$(s)
CLOBBER +=	$(T)
.endfor

.if !empty(PROG)
all: | install_h

.for b in $(BITS)
.if $(BITS|count) == 1
A :=		$(D)
.else
A :=		$(D)/$(ARCH_$(b))
$(A):
	$(MKDIR) -p $@
$(A)/$(PROG) $(VARIANTS:%=$(A)/$(PROG).%): | $(A)
.endif

# The standards that a command can follow only have a 32-bit one
.for v in std $(VARIANTS)
.if $(b) == 32 || $(v) == std

.if $(v) == std
T :=		$(A)/$(PROG)
O :=		$(OBJECTS:%=$(A)/%)
.if $(BITS|count) == 1
I :=		$(ROOT)/$(BINDIR)
.else
I :=		$(ROOT)/$(BINDIR)$(SUBDIR_$(b))
.endif
.for d in $(SRCDIRS)
$(A)/%.o: $(d)/%.c | install_h
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) -c -o $@ $<
	$(POST_PROCESS_O)
.endfor
.else
T :=		$(A)/$(PROG).$(v)
O :=		$(OBJECTS:%=$(A)/$(v)_%) $(XPG4_OBJECTS:%=$(A)/$(v)_%)
I :=		$(ROOT)/usr/$(v)/bin
.for d in $(SRCDIRS)
$(A)/$(v)_%.o: $(d)/%.c | install_h
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) -c -o $@ $<
	$(POST_PROCESS_O)
.endfor
.if $(v) == xpg6
$(O) $(T): CFLAGS += -DXPG4 -DXPG6
.else
$(O) $(T): CFLAGS += -DXPG4
.endif
.endif

$(O) $(T): TEXT_DOMAIN = SUNW_OST_OSCMD
.if empty(VERBOSE) || !empty(VERBOSE|match $(v))
$(O) $(T): CFLAGS_$(b) += $(CCVERBOSE)
.endif
.if !empty(ROOTFS)
$(T): LDFLAGS.cmd += -Wl,-I/lib/ld.so.1
.endif
$(T): LDFLAGS.cmd += $(LDOPTS) $(MAPFILES:%=-Wl,-M%)
.if !empty(LAZYLIBS)
$(T): LDLAZY = $(ZLAZYLOAD) $(LAZYLIBS:%=-l%) $(ZNOLAZYLOAD)
.endif
.if !empty(GENHDRS)
$(O) $(T): | $(GENHDRS)
.endif
$(T): $(MAPFILES)
$(O) $(T): CPPFLAGS += $(CPPOPTS)
.if !empty(CPPFIRST)
$(O) $(T): CPPFLAGS.first = $(CPPFIRST)
.endif
$(O) $(T): CERRWARN += $(WARN)
.if !empty(STD)
$(O) $(T): CSTD = $(STD)
.endif

.if empty(OBJECTS)
$(T): $(D)/$(PROG).c | install_h
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) $(LDFLAGS.cmd) $(LDCHECKS) \
	    -o $@ $< $(LDLIBS_$(b)) $(LDSTACKPROTECT) $(LIBS:%=-l%) \
	    $(LDLAZY)
	$(POST_PROCESS)
.else
.if "$(CTF)" != "no"
$(O) $(T): CFLAGS_$(b) += $(CTF_FLAGS_$(b))
.if "$(CTF)" == "objs"
$(O): POST_PROCESS_O += ; $(CTFCONVERT_O)
$(T): PROCESS_CTF = $(CTFMERGE) $(CTFMRGFLAGS) -L VERSION -o $@ $(OBJS)
.else
$(T): PROCESS_CTF = $(CTFCONVERT) -L VERSION $@
.endif
.endif
$(T): OBJS := $(O)
$(T): $(O)
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) $(LDFLAGS.cmd) $(LDCHECKS) \
	    -o $@ $(OBJS) $(LDLIBS_$(b)) $(LDSTACKPROTECT) $(LIBS:%=-l%) \
	    $(LDLAZY)
	$(POST_PROCESS)
.endif

$(I)/$(PROG): FILEMODE = 0555
.if $(v) == std
$(I)/$(PROG): $(T) | $(I)
	$(INS.file)
.else
$(I)/$(PROG): $(T) | $(I)
	$(INS.rename)
.endif
$(LINKS:%=$(I)/%): $(I)/$(PROG)
	$(RM) $@
	$(LN) $< $@

all: $(T)
$(D): $(I)/$(PROG) $(LINKS:%=$(I)/%)
CLOBBER +=	$(O) $(T)

# For libdeps.mk. The compiler always links with libc.
LINKED_$(b) +=	$(T)
LIBS_$(T) :=	$(LIBS) $(LAZYLIBS) c
.endif
.endfor
.endfor
.endif

# These can only be made once what they link to is there
.for l t in $(SYMLINKS)
$(ROOT)/$(l): | $(PROG:%=$(ROOT)/$(BINDIR)/%) \
    $(SCRIPTS:%=$(ROOT)/$(SCRIPTDIR)/%) $(ROOT)/$(l|dir)
	$(RM) $@
	$(SYMLINK) $(t) $@
$(D): $(ROOT)/$(l)
.endfor

install: $(D)
