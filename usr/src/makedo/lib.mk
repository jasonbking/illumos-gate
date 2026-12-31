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

.local DYNLIB LINK STATLIB INC LIBDIR COMPATDIR PCDIR A P S X T I H G

DYNLIB :=	lib$(LIB).so$(VERS)
.if "$(DEVLINK)" != "no"
LINK :=		lib$(LIB).so
.else
LINK :=
.endif
STATLIB :=	lib$(LIB).a

.if empty(BITS)
BITS =		32 64
.endif
.if empty(SRCDIRS)
SRCDIRS =	$(D)
.endif
.if empty(HDRDIR)
HDRDIR =	$(D)
.endif
.if empty(MAPFILES)
MAPFILES =	$(D)/mapfile-vers
.elif "$(MAPFILES)" == "none"
MAPFILES =
.endif

.if !empty(PLUGINDIR)
LIBDIR =	$(ROOT)/$(PLUGINDIR)
.elif empty(ROOTFS)
LIBDIR =	$(ROOT)/usr/lib
.else
LIBDIR =	$(ROOT)/lib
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
.endfor

$(D): install_h

.for b in $(BITS)
A :=		$(D)/$(ARCH_$(b))
P :=		$(OBJECTS:%=$(A)/pics/%) $(OBJECTS_$(b):%=$(A)/pics/%)
S :=		$(ASOBJECTS:%=$(A)/pics/%) $(ASOBJECTS_$(b):%=$(A)/pics/%)
X :=		$(S) $(EXTPICS_$(b):%=$(A)/pics/%)
.if "$(STATIC)" == "yes"
T :=		$(A)/$(STATLIB)
.else
T :=		$(A)/$(DYNLIB)
.endif
I :=		$(LIBDIR)$(SUBDIR_$(b))

$(A)/pics:
	$(MKDIR) -p $@

.for d in $(SRCDIRS_$(b)) $(SRCDIRS)
$(A)/pics/%.o: $(d)/%.c | $(A)/pics install_h
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) -c -o $@ $<
	$(POST_PROCESS_O)
.if !empty(ASOBJECTS) || !empty(ASOBJECTS_$(b))
$(A)/pics/%.o: $(d)/%.S | $(A)/pics install_h
	$(COMPILE_$(b).s) -o $@ $<
	$(POST_PROCESS_S_O)
.endif
.endfor

.if !empty(ASOBJECTS) || !empty(ASOBJECTS_$(b))
$(S): $(ARCH_$(b))_CFLAGS += $($(ARCH_$(b))_C_PICFLAGS)
$(S): AS_CPPFLAGS += -D_ASM $(ASOPTS) $(ASOPTS_$(b))
$(S): TEXT_DOMAIN = SUNW_OST_OSLIB
.endif

$(P): $(ARCH_$(b))_CFLAGS += $($(ARCH_$(b))_C_PICFLAGS)
$(P): CFLAGS_$(b) += $(CTF_FLAGS_$(b))
$(P) $(T): CFLAGS_$(b) += $(COPTS) $(COPTS_$(b))
$(P): CPPFLAGS += $(CPPOPTS) $(CPPOPTS_$(b)) -DPIC -D_REENTRANT
.if !empty(CPPFIRST)
$(P): CPPFLAGS.first = $(CPPFIRST)
.endif
.if "$(STATIC)" != "yes"
$(P): POST_PROCESS_O += ; $(CTFCONVERT_O)
.endif
$(P) $(T): TEXT_DOMAIN = SUNW_OST_OSLIB
$(P) $(T): CERRWARN += $(WARN)
.if "$(BIGPIC)" == "yes" || "$(BIGPIC)" == "$(b)"
$(P) $(T): CFLAGS_$(b) += $(BIGPICFLAGS_$(b))
.endif
.if !empty(STD)
$(P) $(T): CSTD = $(STD)
.endif
.if !empty(GENHDRS)
$(P): | $(GENHDRS)
.endif
.if $(b) == 32 && "$(VERBOSE)" != "no" && "$(VERBOSE)" != "64"
$(P) $(T): CFLAGS += $(CCVERBOSE)
.elif $(b) == 64 && ("$(VERBOSE)" == "both" || "$(VERBOSE)" == "64")
$(P) $(T): CFLAGS64 += $(CCVERBOSE)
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
.else
$(T): OBJS := $(P)
.endif
$(T): EXTOBJS := $(X)

all: $(T)
CLOBBER +=	$(A)/pics $(T)

.if "$(STATIC)" == "yes"
$(T): $(P) $(X)
	$(RM) $@
	$(AR) cr $@ $(OBJS) $(EXTOBJS)
	$(POST_PROCESS_A)
$(D): $(T)

INSTALLED_$(LIB)_$(b) :=	$(T)
.else
$(T): LDLIST := $(LIBS:%=-l%) $(LIBS_$(b):%=-l%)
.if !empty(RUNPATH)
$(T): LDLIBS_$(b) += -L$(ROOT)/$(RUNPATH)$(SUBDIR_$(b))
$(T): LDRPATH = -R/$(RUNPATH)$(SUBDIR_$(b))
.endif
$(T): $(P) $(X) $(MAPFILES)
	$(CC_$(b)) $(CFLAGS_$(b)) -o $@ $(GSHARED) -Wl,-h$(DYNLIB) \
	    $(ZTEXT) $(ZDEFS) $(BDIRECT) $(LDOPTS) $(LDRPATH) \
	    $(MAPFILES:%=-Wl,-M%) \
	    $(MAPFILE.PGA:%=-Wl,-M%) $(MAPFILE.NED:%=-Wl,-M%) $(LDCHECKS) \
	    $(OBJS) $(EXTOBJS) $(LDLIBS_$(b)) $(LDSTACKPROTECT) $(LDLIST)
	$(POST_PROCESS_SO) ; \
	    $(CTFMERGE) $(CTFMRGFLAGS) -t -f -L VERSION -o $@ $(OBJS)

$(I)/$(DYNLIB): FILEMODE = 755
$(I)/$(DYNLIB): $(T) | $(I)
	$(INS.file)
$(LINK:%=$(I)/%): | $(I)/$(DYNLIB)
	$(RM) $@; $(SYMLINK) $(DYNLIB) $@

$(D): $(I)/$(DYNLIB) $(LINK:%=$(I)/%)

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
	$(SED) -e "s@__LIBDIR__@$(PCLIB)@g" -e "s@__VERSPKG__@$(VERSPKG)@g" \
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

install: $(D)
