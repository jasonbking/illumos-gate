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

# A Makedo file for several commands sets their variables and then includes this
# for each one. The recipes use these copies, since the component's own
# variables have other values by the time that they run.
.local A B G M O T I N S LIBS.my LAZYLIBS.my CPPOPTS.my CPPFIRST.my WARN.my STD.my \
    LDOPTS.my COPTS.my LIBS_32.my LIBS_64.my CPPOPTS_32.my \
    CPPOPTS_64.my LDOPTS_32.my LDOPTS_64.my ARCHIVES.my CPPFIRST_32.my \
    CPPFIRST_64.my CPPOPTS_xpg4.my CPPOPTS_xpg6.my CPPFIRST_xpg4.my \
    CPPFIRST_xpg6.my LIBS_xpg4.my LIBS_xpg6.my LIBS_std.my

.for v in LIBS LIBS_32 LIBS_64 LAZYLIBS CPPOPTS CPPOPTS_32 CPPOPTS_64 CPPFIRST \
    CPPFIRST_32 CPPFIRST_64 WARN STD LDOPTS LDOPTS_32 LDOPTS_64 COPTS ARCHIVES \
    CPPOPTS_xpg4 CPPOPTS_xpg6 CPPFIRST_xpg4 CPPFIRST_xpg6 LIBS_std \
    LIBS_xpg4 LIBS_xpg6
$(v).my :=	$($(v))
.endfor

.if !empty(ARCHIVE)
PROG :=		lib$(ARCHIVE).a
BINDIR :=	none
CTF :=		no
.endif

B :=		$(BITS)
.if empty(BITS)
B :=		32
.endif
.if empty(BINDIR)
BINDIR =	usr/bin
.endif
.if empty(SRCDIRS)
SRCDIRS =	$(D)
.endif

.if empty(MODE)
MODE =		0555
.endif

.if !empty(SCRIPTDIR)
N :=		$(SCRIPTDIR)
.else
N :=		$(BINDIR)
.endif
S :=
.for s in $(SCRIPTS)
T :=		$(D)/$(s)
.if empty(T|match *.sh *.ksh *.pl)
$(T): $(D)/$(s).sh
.else
T :=		$(D)/$(s|base|noext)
$(T): $(D)/$(s)
.endif
	$(RM) $@
	$(EDIT) $< > $@
	chmod +x $@
.if empty(SCRIPTSED)
$(T): EDIT = cat
.else
$(T): EDIT := $(SED) $(SCRIPTSED)
.endif

I :=		$(ROOT)/$(N)/$(T|base)
$(I): FILEMODE := $(MODE)
$(I): $(T) | $(ROOT)/$(N)
	$(INS.file)

all: $(T)
$(D): $(I)
CLOBBER +=	$(T)
S +=		$(I)
ROOTDIRS +=	$(ROOT)/$(N)
.endfor

.if !empty(PROG)
all: | install_h

.for b in $(B)
.if $(B|count) == 1
A :=		$(D)
.else
A :=		$(D)/$(ARCH_$(b))
.if empty(BUILT|match $(A))
$(A):
	$(MKDIR) -p $@
BUILT +=	$(A)
.endif
.endif

# The standards that a command can follow only have one, the 32-bit one if there
# is one
.for v in std $(VARIANTS)
.if $(b) == 32 || $(v) == std || $(B|count) == 1

.if $(v) == std
T :=		$(A)/$(PROG)
O :=		$(OBJECTS:%=$(A)/%) $(OBJECTS_$(b):%=$(A)/%)
.if $(B|count) == 1
I :=		$(ROOT)/$(BINDIR)
.else
I :=		$(ROOT)/$(BINDIR)$(SUBDIR_$(b))
.endif
.if !empty(BINDIR_$(b))
I :=		$(ROOT)/$(BINDIR_$(b))
.endif
.for d in $(SRCDIRS_$(b)) $(SRCDIRS)
.if empty(BUILT|match $(A)/%.o:$(d))
$(A)/%.o: $(d)/%.c | install_h
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) -c -o $@ $<
	$(POST_PROCESS_O)
.if "$(CXX)" == "yes"
$(A)/%.o: $(d)/%.cc | install_h
	$(CCC_$(b)) $(CCFLAGS_$(b)) $(CPPFLAGS) -c -o $@ $<
	$(POST_PROCESS_O)
.endif
BUILT +=	$(A)/%.o:$(d)
.endif
.endfor
.else
T :=		$(A)/$(PROG).$(v)
O :=		$(OBJECTS:%=$(A)/$(v)_%) $(XPG4_OBJECTS:%=$(A)/$(v)_%) \
    $(OBJECTS_$(v):%=$(A)/$(v)_%)
I :=		$(ROOT)/usr/$(v)/bin
.for d in $(SRCDIRS_$(b)) $(SRCDIRS)
.if empty(BUILT|match $(A)/$(v)_%.o:$(d))
$(A)/$(v)_%.o: $(d)/%.c | install_h
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) -c -o $@ $<
	$(POST_PROCESS_O)
BUILT +=	$(A)/$(v)_%.o:$(d)
.endif
.endfor
.endif

# These have a source with another name
.for o s in $(OBJSRCS)
.if $(v) == std
N :=		$(A)/$(o)
.else
N :=		$(A)/$(v)_$(o)
.endif
.if !empty(O|match $(N)) && empty(BUILT|match $(N))
$(N): $(s) | install_h
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) -c -o $@ $<
	$(POST_PROCESS_O)
.endif
.endfor

# N is what's new: an object can be in more than one command
.if empty(BUILT|match *.o)
N :=		$(O)
.else
N :=
.for o in $(O)
.if empty(BUILT|match $(o))
N +=		$(o)
.endif
.endfor
.endif
BUILT +=	$(N)

.if $(v) == xpg6
.if empty(XPG6FLAGS)
XPG6FLAGS =	-DXPG4 -DXPG6
.endif
$(N) $(T): CFLAGS_$(b) += $(XPG6FLAGS:none=)
.elif $(v) != std
.if empty(XPG4FLAGS)
XPG4FLAGS =	-DXPG4
.endif
$(N) $(T): CFLAGS_$(b) += $(XPG4FLAGS:none=)
.endif

.if empty(TEXTDOMAIN)
$(N) $(T): TEXT_DOMAIN = SUNW_OST_OSCMD
.else
$(N) $(T): TEXT_DOMAIN := $(TEXTDOMAIN)
.endif
.if empty(VERBOSE) || !empty(VERBOSE|match $(v) $(b))
$(N) $(T): CFLAGS_$(b) += $(CCVERBOSE)
.endif
.if !empty(ROOTFS)
$(T): LDFLAGS.cmd += -Wl,-I/lib/ld.so.1
.endif
# MAPFILE.NGB is only the 32-bit one
M :=		$(MAPFILES)
.if $(b) == 64
M :=		$(M:%/$(MACH)_gcc_map.noexeglobs=%/$(MACH64)_gcc_map.noexeglobs)
.endif
$(T): MAPS := $(M:%=-Wl,-M%)
$(T): LDFLAGS.cmd += $(LDOPTS.my) $(LDOPTS_$(b).my) \
    $(MAPS)
.if !empty(LAZYLIBS)
$(T): LDLAZY = $(ZLAZYLOAD) $(LAZYLIBS.my:%=-l%) $(ZNOLAZYLOAD)
.endif
.if $(B|count) != 1
$(N) $(T): | $(A)
.endif
.if !empty(GENHDRS)
$(N) $(T): | $(GENHDRS)
.endif
$(N) $(T): CPPFLAGS += $(CPPOPTS.my) $(CPPOPTS_$(b).my)
.if !empty(CPPFIRST) || !empty(CPPFIRST_$(b))
$(N) $(T): CPPFLAGS.first = $(CPPFIRST_$(b).my) $(CPPFIRST.my)
.endif
.if $(v) != std
$(N) $(T): CPPFLAGS += $(CPPOPTS_$(v).my)
.if !empty(CPPFIRST_$(v))
$(N) $(T): CPPFLAGS.first = $(CPPFIRST_$(v).my) $(CPPFIRST.my)
.endif
.endif
.if !empty(LIBS_$(v))
$(T): LDLIBS.v = $(LIBS_$(v).my:%=-l%)
.endif
.if "$(CXX)" == "yes"
$(T): LINKCMD = $(CCC_$(b)) $(CCFLAGS_$(b)) $(CPPFLAGS) $(NORUNPATH)
$(T): LDFLAGS.cmd += $(CCNEEDED_$(b))
$(N) $(T): CCERRWARN += $(WARN.my)
$(N) $(T): CCFLAGS_$(b) += $(COPTS.my)
.else
$(T): LINKCMD = $(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS)
.endif
$(N) $(T): CERRWARN += $(WARN.my)
.if !empty(COPTS)
$(N) $(T): CFLAGS_$(b) += $(COPTS.my)
.endif
.if !empty(STD)
$(N) $(T): CSTD = $(STD.my)
.endif

.if empty(O)
$(T): $(SRCDIRS|word 1)/$(PROG).c $(ARCHIVES) | install_h
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) $(LDFLAGS.cmd) $(LDCHECKS) \
	    -o $@ $< $(ARCHIVES.my) $(LDLIBS_$(b)) $(LDSTACKPROTECT) $(LIBS.my:%=-l%) \
	    $(LIBS_$(b).my:%=-l%) $(LDLIBS.v) \
	    $(LDLAZY)
	$(POST_PROCESS)
.else
.if "$(CTF)" != "no"
$(N) $(T): CFLAGS_$(b) += $(CTF_FLAGS_$(b))
.if "$(CTF)" == "objs"
$(N): POST_PROCESS_O += ; $(CTFCONVERT_O)
$(T): PROCESS_CTF = $(CTFMERGE) $(CTFMRGFLAGS) -L VERSION -o $@ $(OBJS)
.else
$(T): PROCESS_CTF = $(CTFCONVERT) -L VERSION $@
.endif
.endif
$(T): OBJS := $(O)
.if !empty(PROBES)
# dtrace changes its objects, so it gets copies, which are linked
G :=		$(PROBES|base|noext)
G :=		$(A)/$(G).o
$(A)/dt:
	$(MKDIR) -p $@
$(G): $(PROBES) $(O) | $(A)/dt
	$(CP) $(OBJS) $(@|dir)/dt
	$(DTRACE) -G -$(b) -s $< -o $@ $(DTOBJS)
$(G): OBJS := $(O)
$(G): DTOBJS := $(O:$(A)/%=$(A)/dt/%)
$(T): OBJS := $(G) $(O:$(A)/%=$(A)/dt/%)
$(T): $(G)
CLOBBER +=	$(G) $(O:$(A)/%=$(A)/dt/%)
.endif
.if !empty(ARCHIVE)
$(T): $(O)
	$(RM) $@
	$(AR) cr $@ $(OBJS)
	$(POST_PROCESS_A)
.else
$(T): $(O) $(ARCHIVES)
	$(LINKCMD) $(LDFLAGS.cmd) $(LDCHECKS) \
	    -o $@ $(OBJS) $(ARCHIVES.my) $(LDLIBS_$(b)) $(LDSTACKPROTECT) $(LIBS.my:%=-l%) \
	    $(LIBS_$(b).my:%=-l%) $(LDLIBS.v) \
	    $(LDLAZY)
	$(POST_PROCESS)
.endif
.endif

.if empty(ARCHIVE)
$(T): $(M)
.endif

all: $(T)
$(D): $(T)
.if "$(BINDIR)" != "none"
$(I)/$(PROG): FILEMODE := $(MODE)
ROOTDIRS +=	$(I)
.if $(v) == std
$(I)/$(PROG): $(T) | $(I)
	$(INS.file)
.else
$(I)/$(PROG): $(T) | $(I)
	$(INS.rename)
.endif
.for l in $(LINKS)
N :=		$(l)
.if empty(N|match */*) || $(v) == std
.if empty(N|match */*)
N :=		$(I)/$(l)
.else
N :=		$(ROOT)/$(l)
ROOTDIRS +=	$(N:%/$(l|base)=%)
.endif
$(N): $(I)/$(PROG) | $(N:%/$(l|base)=%)
	$(RM) $@
	$(LN) $< $@
$(D): $(N)
.endif
.endfor

$(D): $(I)/$(PROG)
.endif
CLOBBER +=	$(O) $(T)

# For libdeps.mk. The compiler always links with libc.
.if empty(ARCHIVE)
LINKED_$(b) +=	$(T)
.endif
LIBS_$(T) :=	$(LIBS) $(LIBS_$(b)) $(LIBS_$(v)) $(LAZYLIBS) c
.endif
.endfor
.endfor
.endif

# These find the one for the kind of processor
.for l in $(ISAEXEC)
I :=		$(ROOT)/$(BINDIR)
$(I)/$(l): $(ROOT)/usr/lib/isaexec | $(I)
	$(RM) $@
	$(LN) $< $@
$(D): $(I)/$(l)
ROOTDIRS +=	$(ROOT)/$(BINDIR)
.endfor

# These can only be made once what they link to is there
.if "$(BINDIR)" != "none"
S +=		$(PROG:%=$(ROOT)/$(BINDIR)/%)
.endif
.for l t in $(SYMLINKS)
$(ROOT)/$(l): | $(S) $(ROOT)/$(l|dir)
	$(RM) $@
	$(SYMLINK) $(t) $@
ROOTDIRS +=	$(ROOT)/$(l|dir)
$(D): $(ROOT)/$(l)
.endfor

install: $(D)

# These are only for this one
PROG :=
ARCHIVE :=
OBJECTS :=
OBJSRCS :=
PROBES :=
LINKS :=
ISAEXEC :=
SCRIPTS :=
LINKSTO +=	$(SYMLINKS)
SYMLINKS :=
SCRIPTSED :=
MODE :=
