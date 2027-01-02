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
# Build and install a library, see rules.mk for the variables. Include this at
# the end of the component's Makedo file.
#

# A Makedo file for several libraries or modules sets their variables and then
# includes this for each one. The recipes use these copies, since the component's
# own variables have other values by the time that they run.
.local DYNLIB LINK SONAME.my STATLIB INC LIBDIR COMPATDIR PCDIR A B N P S X T I H G \
    BIGPIC.my COPTS.my COPTS_32.my COPTS_64.my CPPOPTS.my CPPOPTS_32.my \
    CPPOPTS_64.my CPPFIRST.my WARN.my STD.my ASOPTS.my ASOPTS_32.my \
    ASOPTS_64.my LDOPTS.my LDOPTS_32.my LDOPTS_64.my MAPFILES.my RUNPATH.my \
    VERSPKG.my MODE.my ARCHIVES.my ARCHIVES_64.my RUNPATH_64.my TEXTDOMAIN.my

.for v in COPTS COPTS_32 COPTS_64 CPPOPTS CPPOPTS_32 CPPOPTS_64 CPPFIRST WARN \
    STD ASOPTS ASOPTS_32 ASOPTS_64 LDOPTS LDOPTS_32 LDOPTS_64 MAPFILES RUNPATH \
    VERSPKG ARCHIVES ARCHIVES_64 RUNPATH_64 TEXTDOMAIN
$(v).my :=	$($(v))
.endfor

MODE.my :=	$(MODE)
.if empty(MODE)
MODE.my :=	755
.endif
.if !empty(MODULE)
DYNLIB :=	$(MODULE)
.else
DYNLIB :=	lib$(LIB).so$(VERS)
.endif
.if "$(DEVLINK)" == "no" || (!empty(MODULE) && empty(DEVLINK))
LINK :=
.elif empty(DEVLINK) || "$(DEVLINK)" == "yes"
LINK :=		lib$(LIB).so
.else
LINK :=		$(DEVLINK)
.endif
.if empty(TEXTDOMAIN)
TEXTDOMAIN.my := SUNW_OST_OSLIB
.endif
.if empty(RUNPATH_64)
RUNPATH_64.my := $(RUNPATH)$(SUBDIR_64)
.endif
.if empty(ARCHIVES_64)
ARCHIVES_64.my := $(ARCHIVES)
.endif
STATLIB :=	lib$(LIB).a

B :=		$(BITS)
.if empty(BITS)
B :=		32 64
.endif
.if empty(SRCDIRS)
SRCDIRS =	$(D)
.endif
.if empty(HDRDIR)
HDRDIR =	$(D)
.endif
.if empty(MAPFILES)
MAPFILES.my :=	$(D)/mapfile-vers
.elif "$(MAPFILES)" == "none"
MAPFILES.my :=
.endif

.if !empty(PLUGINDIR)
LIBDIR :=	$(ROOT)/$(PLUGINDIR)
.elif empty(ROOTFS)
LIBDIR :=	$(ROOT)/usr/lib
.else
LIBDIR :=	$(ROOT)/lib
.endif

INC :=		$(ROOTINC)$(HDRDEST:%=/%)

# ndrgen writes to the current directory
.if !empty(NDL)
SRCDIRS +=	$(D)/ndl
$(D)/ndl:
	$(MKDIR) -p $@
.for n in $(NDL)
H :=		$(n|base|noext)_ndr
OBJECTS :=	$(OBJECTS) $(H).o
H :=		$(D)/ndl/$(H).c
$(H): $(n) | $(D)/ndl install_h
	cd $(@|dir) && $(NDRGEN) -Y $(ANSI_CPP) $(CPPFLAGS) $(NDLSRC)
$(H): NDLSRC := $(n:$(D)/%=$(SRC)/$(D)/%)
CLOBBER +=	$(H)
.endfor
.endif

install_h: $(HDRS:%=$(INC)/%)
.for h in $(HDRS)
H :=		$(INC)/$(h)
$(H): $(HDRDIR)/$(h) | $(H|dir)
	$(INS.file)
ROOTDIRS +=	$(H|dir)
.endfor

$(D): install_h

.for b in $(B)
A :=		$(D)/$(ARCH_$(b))
P :=		$(OBJECTS:%=$(A)/pics/%) $(OBJECTS_$(b):%=$(A)/pics/%)
S :=		$(ASOBJECTS:%=$(A)/pics/%) $(ASOBJECTS_$(b):%=$(A)/pics/%)
X :=		$(S) $(EXTPICS_$(b):%=$(A)/pics/%)
SONAME.my :=	$(SONAME_$(b))
.if empty(SONAME_$(b))
SONAME.my :=	$(DYNLIB)
.elif "$(SONAME_$(b))" == "none"
SONAME.my :=
.endif
.if "$(STATIC)" == "yes"
T :=		$(A)/$(STATLIB)
.elif "$(STATIC)" == "objs"
T :=
.else
T :=		$(A)/$(DYNLIB)
.endif
I :=		$(LIBDIR)$(SUBDIR_$(b))
.if $(b) == 64 && !empty(PLUGINDIR_64)
I :=		$(ROOT)/$(PLUGINDIR_64)
.endif
G :=		$(ARCHIVES.my)
H :=		$(RUNPATH.my)
.if $(b) == 64
G :=		$(ARCHIVES_64.my)
H :=		$(RUNPATH_64.my)
.endif
.if !empty(T)
$(T): RUNDIR := $(H)
.endif
X +=		$(G)

.if empty(BUILT|match $(A)/pics)
$(A)/pics:
	$(MKDIR) -p $@
BUILT +=	$(A)/pics
.endif

# N is what's new: an object can be in more than one of them
.if empty(BUILT|match $(A)/pics/*.o)
N :=		$(P)
.else
N :=
.for o in $(P)
.if empty(BUILT|match $(o))
N +=		$(o)
.endif
.endfor
.endif
BUILT +=	$(N)

.for d in $(SRCDIRS_$(b)) $(SRCDIRS)
.if empty(BUILT|match $(A)/pics/%.o:$(d))
$(A)/pics/%.o: $(d)/%.c | $(A)/pics install_h
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) -c -o $@ $<
	$(POST_PROCESS_O)
.if !empty(ASOBJECTS) || !empty(ASOBJECTS_$(b))
$(A)/pics/%.o: $(d)/%.S | $(A)/pics install_h
	$(COMPILE_$(b).s) -o $@ $<
	$(POST_PROCESS_S_O)
.endif
.if "$(CXX)" == "yes"
$(A)/pics/%.o: $(d)/%.cc | $(A)/pics install_h
	$(CCC_$(b)) $(CCFLAGS_$(b)) $(CPPFLAGS) -c -o $@ $<
	$(POST_PROCESS_CC_O)
.endif
BUILT +=	$(A)/pics/%.o:$(d)
.endif
.endfor

.if !empty(ASOBJECTS) || !empty(ASOBJECTS_$(b))
$(S): $(ARCH_$(b))_CFLAGS += $($(ARCH_$(b))_C_PICFLAGS)
$(S): AS_CPPFLAGS += -D_ASM $(ASOPTS.my) $(ASOPTS_$(b).my)
$(S): TEXT_DOMAIN = $(TEXTDOMAIN.my)
.endif

$(N): $(ARCH_$(b))_CFLAGS += $($(ARCH_$(b))_C_PICFLAGS)
.if "$(CXX)" == "yes"
$(N): CCFLAGS_$(b) += $($(ARCH_$(b))_CC_PICFLAGS) $(CCTF_FLAGS_$(b))
$(N) $(T): CCFLAGS_$(b) += $(COPTS.my) $(COPTS_$(b).my)
$(N) $(T): CCERRWARN += $(WARN.my)
.endif
.if "$(CTF)" != "no"
$(N): CFLAGS_$(b) += $(CTF_FLAGS_$(b))
.endif
$(N) $(T): CFLAGS_$(b) += $(COPTS.my) $(COPTS_$(b).my)
$(N): CPPFLAGS += $(CPPOPTS.my) $(CPPOPTS_$(b).my) -DPIC -D_REENTRANT
.if !empty(CPPFIRST) || !empty(CPPFIRST_$(b))
$(N): CPPFLAGS.first = $(CPPFIRST_$(b)) $(CPPFIRST.my)
.endif
.if "$(STATIC)" != "yes" && "$(CTF)" != "no"
$(N): POST_PROCESS_O += ; $(CTFCONVERT_O)
.endif
$(N) $(T): TEXT_DOMAIN = $(TEXTDOMAIN.my)
$(N) $(T): CERRWARN += $(WARN.my)
.if "$(BIGPIC)" == "yes" || "$(BIGPIC)" == "$(b)"
$(N) $(T): CFLAGS_$(b) += $(BIGPICFLAGS_$(b))
.endif
.if !empty(STD)
$(N) $(T): CSTD = $(STD.my)
.endif
.if !empty(GENHDRS)
$(N): | $(GENHDRS)
.endif
.if $(b) == 32 && "$(VERBOSE)" != "no" && "$(VERBOSE)" != "64"
$(N) $(T): CFLAGS += $(CCVERBOSE)
.elif $(b) == 64 && ("$(VERBOSE)" == "both" || "$(VERBOSE)" == "64")
$(N) $(T): CFLAGS64 += $(CCVERBOSE)
.endif

# dtrace changes its objects, so it gets copies, which are linked
.if !empty(PROBES)
G :=		$(PROBES:%.d=$(A)/pics/%.o)
G :=		$(A)/pics/$(G|base)
X +=		$(G)
$(A)/pics/dt:
	$(MKDIR) -p $@
$(G): $(PROBES) $(P) | $(A)/pics/dt
	$(CP) $(OBJS) $(@|dir)/dt
	$(DTRACE) -G -$(b) -C -s $< -o $@ $(DTOBJS)
	$(POST_PROCESS_O)
$(G): OBJS := $(P)
$(G): DTOBJS := $(P:$(A)/pics/%=$(A)/pics/dt/%)
$(T): OBJS := $(P:$(A)/pics/%=$(A)/pics/dt/%)
.elif !empty(T)
$(T): OBJS := $(P)
.endif
.if !empty(T)
$(T): EXTOBJS := $(X)
.endif

all: $(T)
CLOBBER +=	$(A)/pics $(T)

.if "$(STATIC)" == "objs"
all $(D): $(P) $(X)
.elif "$(STATIC)" == "yes"
$(T): $(P) $(X)
	$(RM) $@
	$(AR) cr $@ $(OBJS) $(EXTOBJS)
	$(POST_PROCESS_A)
$(D): $(T)

INSTALLED_$(LIB)_$(b) :=	$(T)
.else
$(T): LDLIST := $(LIBS:%=-l%) $(LIBS_$(b):%=-l%)
.if !empty(RUNPATH)
$(T): LDLIBS_$(b) += -L$(ROOT)/$(RUNDIR)
$(T): DYNOPTS += -R/$(RUNDIR)
.endif
.if "$(FILTER)" == "yes"
$(T): SONAME := $(SONAME.my)
# There are no objects to tell ld that it's a 64-bit one
.if $(b) == 64
$(T): FLAG64 := -64
.endif
$(T): $(MAPFILES.my) $(MAPFILE.FLT)
	$(LD_$(b)) $(FLAG64) -o $@ $(GSHARED) $(SONAME:%=-Wl,-h%) $(ZTEXT) \
	    $(ZDEFS) $(BDIRECT) $(MAPFILES.my:%=-Wl,-M%) $(MAPFILE.FLT:%=-Wl,-M%) \
	    $(MAPFILE.PGA:%=-Wl,-M%) $(MAPFILE.NED:%=-Wl,-M%) $(LDCHECKS) \
	    $(ZNODUMP) $(ZNOLDYNSYM) $(LDOPTS.my) $(LDOPTS_$(b).my) $(DYNOPTS)
	$(POST_PROCESS_SO)
.else
.if "$(LINKER)" == "ld" || "$(LINKER_$(b))" == "ld"
$(T): LINKCMD = $(LD_$(b))
.elif "$(CXX)" == "yes"
$(T): LINKCMD = $(CCC_$(b)) $(CCFLAGS_$(b))
$(T): DYNOPTS += $(NORUNPATH) $(CCNEEDED_$(b))
.else
$(T): LINKCMD = $(CC_$(b)) $(CFLAGS_$(b))
.endif
.if "$(CRT)" == "yes" || "$(CRT)" == "$(b)"
$(A)/pics/crti.o $(A)/pics/crtn.o: AS_CPPFLAGS += -D_ASM
$(A)/pics/crti.o $(A)/pics/crtn.o: TEXT_DOMAIN = $(TEXTDOMAIN.my)
$(A)/pics/crt%.o: lib/crt/$(ARCH_$(b))/crt%.s | $(A)/pics install_h
	$(COMPILE_$(b).s) -o $@ $<
	$(POST_PROCESS_S_O)
$(T): $(A)/pics/crti.o $(A)/pics/crtn.o
$(T): CRTI := $(A)/pics/crti.o
$(T): CRTN := $(A)/pics/crtn.o
.endif
$(T): SONAME := $(SONAME.my)
$(T): $(P) $(X) $(MAPFILES.my)
	$(LINKCMD) -o $@ $(GSHARED) $(SONAME:%=-Wl,-h%) \
	    $(ZTEXT) $(ZDEFS) $(BDIRECT) $(LDOPTS.my) $(LDOPTS_$(b).my) $(DYNOPTS) \
	    $(MAPFILES.my:%=-Wl,-M%) \
	    $(MAPFILE.PGA:%=-Wl,-M%) $(MAPFILE.NED:%=-Wl,-M%) $(LDCHECKS) \
	    $(CRTI) $(OBJS) $(EXTOBJS) $(LDLIBS_$(b)) $(LDSTACKPROTECT) \
	    $(LDLIST) $(CRTN)
	$(POST_PROCESS_SO) ; $(DYNCTF)
# ctfmerge fails when it gets no objects, as with only ASOBJECTS
.if "$(CTF)" != "no" && !empty(P)
$(T): DYNCTF = $(CTFMERGE) $(CTFMRGFLAGS) -t -f -L VERSION -o $@ $(OBJS)
.else
$(T): DYNCTF = :
.endif

.endif

.if "$(PLUGINDIR)" == "none"
$(D): $(T)
.else
ROOTDIRS +=	$(I)
$(I)/$(DYNLIB): FILEMODE := $(MODE.my)
$(I)/$(DYNLIB): $(T) | $(I)
	$(INS.file)
$(LINK:%=$(I)/%): | $(I)/$(DYNLIB)
	$(RM) $@; $(SYMLINK) $(DYNLIB) $@

$(D): $(I)/$(DYNLIB) $(LINK:%=$(I)/%)
.endif

.if !empty(ROOTFS) && "$(COMPAT)" != "no"
COMPATDIR :=	$(ROOT)/usr/lib$(SUBDIR_$(b))
$(COMPATDIR)/$(DYNLIB) $(LINK:%=$(COMPATDIR)/%): | $(I)/$(DYNLIB) $(COMPATDIR)
	$(RM) $@; $(SYMLINK) \
	    ../../$(SUBDIR_$(b):/%=../)lib$(SUBDIR_$(b))/$(DYNLIB) $@
$(D): $(COMPATDIR)/$(DYNLIB) $(LINK:%=$(COMPATDIR)/%)
.endif

.if !empty(PCFILE)
PCDIR :=	$(ROOT)/usr/lib$(SUBDIR_$(b))/pkgconfig
.for d in $(SRCDIRS)
$(A)/%.pc: $(d)/%.pc.in
	$(SED) -e "s@__LIBDIR__@$(PCLIB)@g" -e "s@__VERSPKG__@$(VERSPKG.my)@g" \
	    $< > $@
.endfor
$(A)/$(PCFILE): PCLIB := lib$(SUBDIR_$(b))
$(PCDIR)/$(PCFILE): FILEMODE = 444
$(PCDIR)/$(PCFILE): $(A)/$(PCFILE) | $(PCDIR)
	$(INS.file)
$(D): $(PCDIR)/$(PCFILE)
CLOBBER +=	$(A)/$(PCFILE)
.endif

# For libdeps.mk
.if !empty(LINK)
INSTALLED_$(LIB)_$(b) :=	$(I)/$(DYNLIB) $(I)/$(LINK)
.endif
LINKED_$(b) +=	$(T)
LIBS_$(T) :=	$(LIBS) $(LIBS_$(b))
.endif
.endfor

# These can only be made once what they link to is there
.for l t in $(SYMLINKS)
$(ROOT)/$(l): | $(INSTALLED_$(LIB)_32) $(INSTALLED_$(LIB)_64) $(ROOT)/$(l|dir)
	$(RM) $@
	$(SYMLINK) $(t) $@
$(D): $(ROOT)/$(l)
.endfor


# The others keep their values for the next one
HDRS :=
NDL :=
PROBES :=
LINKSTO +=	$(SYMLINKS)
SYMLINKS :=
