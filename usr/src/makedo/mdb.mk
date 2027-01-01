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
# Build and install a module for the debuggers mdb and kmdb. Include this at the
# end of the module's Makedo file. It uses OBJECTS, SRCDIRS, BITS, LIBS, CPPOPTS,
# WARN, SMOFF and STD like the others, and these variables:
#
#	MODULE		its name, if it isn't that of the directory
#	MDBTGT		what it's for: kvm (the default) for the kernel, proc for
#			processes and raw for files
#	KMDB		yes for one that both mdb and kmdb have, which is the
#			default for kvm, and only if mdb doesn't have it
#	MDB_OBJECTS	more objects for the mdb one
#	MDBDIR		where mdb's one goes, if that isn't usr/lib/mdb/$(MDBTGT)
#	KMDBDIR		where kmdb's one goes, if that isn't kernel/kmdb
#	ASOBJECTS	objects from .S files
#
# There's a 64-bit one, and a 32-bit one too if MDBTGT isn't kvm.
#
.local A B K M N S T I MODS SETDYNFLAG
MODS :=		cmd/mdb/common/modules
SETDYNFLAG :=	cmd/mdb/tools/setdynflag/setdynflag

M :=		$(MODULE)
.if empty(MODULE)
M :=		$(D|base)
.endif
.if empty(MDBTGT)
MDBTGT =	kvm
.endif
K :=		$(KMDB)
B :=		$(BITS)
.if "$(MDBTGT)" == "kvm"
.if empty(KMDB)
K :=		yes
.endif
.if empty(BITS)
B :=		64
.endif
.elif empty(BITS)
B :=		32 64
.endif
.if empty(MDBDIR)
MDBDIR =	usr/lib/mdb/$(MDBTGT)
.endif
.if empty(KMDBDIR)
KMDBDIR =	kernel/kmdb
.endif
.if empty(SRCDIRS)
SRCDIRS =	$(D)
.endif
.if empty(STD)
STD =		$(CSTD_GNU99)
.endif

.for b in $(B)
A :=		$(D)/$(ARCH_$(b))
.for k in dmod kmod
.if $(k) == dmod && "$(K)" != "only" || $(k) == kmod && $(b) == 64 && !empty(K|match yes only)
S :=		$(ASOBJECTS:%=$(A)/$(k)/%)
N :=		$(OBJECTS:%=$(A)/$(k)/%) $(S)
.if $(k) == dmod
N +=		$(MDB_OBJECTS:%=$(A)/dmod/%)
.endif
$(A)/$(k):
	$(MKDIR) -p $@
.for d in $(SRCDIRS_$(b)) $(SRCDIRS)
$(A)/$(k)/%.o: $(d)/%.c | $(A)/$(k) install_h
	$(CC_$(b)) $(CFLAGS_$(b)) $(CPPFLAGS) -c -o $@ $<
	$(CTFCONVERT_O)
.if !empty(ASOBJECTS)
$(A)/$(k)/%.o: $(d)/%.S | $(A)/$(k) install_h
	$(COMPILE_$(b).s) -o $@ $<
.endif
.endfor
.if !empty(ASOBJECTS)
$(S): AS_CPPFLAGS += -D_ASM
.endif
.if !empty(GENHDRS)
$(N): | $(GENHDRS)
.endif

.if $(k) == dmod
T :=		$(A)/dmod/$(M).so
I :=		$(ROOT)/$(MDBDIR)$(SUBDIR_$(b))
$(N): $(ARCH_$(b))_CFLAGS += $($(ARCH_$(b))_C_BIGPICFLAGS)
$(T): $(N) $(MODS)/conf/mapfile-extern
	$(CC_$(b)) $(CFLAGS_$(b)) -o $@ $(LDFLAGS.cmd) $(ZTEXT) $(LDCHECKS) \
	    $(ZDEFS) $(ZIGNORE) -Wl,-M$(MODS)/conf/mapfile-extern $(GSHARED) $(OBJS) \
	    $(LDLIBS_$(b)) $(LDSTACKPROTECT) $(LDLIST)
	$(CTFMERGE) $(CTFMRGFLAGS) -L VERSION -o $@ $(OBJS)
	$(POST_PROCESS_SO)
$(T): LDLIST := $(LIBS:%=-l%) -lc -lproc
LINKED_$(b) +=	$(T)
LIBS_$(T) :=	$(LIBS) c proc
.else
T :=		$(A)/kmod/$(M)
I :=		$(ROOT)/$(KMDBDIR)$(SUBDIR_$(b))
$(N): CPPFLAGS += -D_KMDB
$(N): DTS_ERRNO =
$(N): CCSTACKPROTECT =
$(N): CFLAGS_$(b) += -xmodel=kernel -_gcc=-mno-mmx -_gcc=-mno-sse
$(T): $(N) $(MODS)/conf/mapfile $(SETDYNFLAG)
	$(LD) -ztype=kmod -Wl,-M$(MODS)/conf/mapfile -Nmisc/kmdbmod -o $@ \
	    $(OBJS)
	$(CTFMERGE) $(CTFMRGFLAGS) -l "$(UTS_LABEL)" -o $@ $(OBJS)
	$(POST_PROCESS)
	$(SETDYNFLAG) -f DF_1_NOKSYMS $@
.endif

$(N) $(T): TEXT_DOMAIN = SUNW_OST_OSCMD
$(N) $(T): CSTD = $(STD)
$(N) $(T): CERRWARN += $(WARN)
$(N) $(T): SMOFF += all_func_returns,index_overflow
$(N) $(T): CFLAGS_$(b) += $(CCVERBOSE)
$(N): CFLAGS_$(b) += $(CTF_FLAGS_$(b))
.if $(b) == 64
$(N): CPPFLAGS += -D_ELF64
.endif
.if "$(MDBTGT)" == "kvm"
$(N): CPPFLAGS += -D_KERNEL
.elif "$(MDBTGT)" == "proc"
$(N): CPPFLAGS += -D_USER
.endif
$(N): CPPFLAGS += -Icmd/mdb/common $(CPPOPTS)
.if !empty(CPPFIRST)
$(N): CPPFLAGS.first = $(CPPFIRST)
.endif
$(T): OBJS := $(N)

all: $(T)
CLOBBER +=	$(A)/$(k)
ROOTDIRS +=	$(I)
$(I)/$(T|base): FILEMODE = 0555
$(I)/$(T|base): $(T) | $(I)
	$(INS.file)
$(D): $(I)/$(T|base)
.endif
.endfor
.endfor
