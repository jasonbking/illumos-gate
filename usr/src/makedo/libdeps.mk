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

.local B N P

#
# A library can also be found through a symbolic link in another directory, so
# what's linked with it has to wait for that as well. The link may be there
# already, and is gone for a moment while it's replaced.
#
.for l t in $(LINKSTO)
N :=		$(l|base)
.if !empty(N|match lib*.so)
N :=		$(N:lib%.so=%)
B :=		32
.if "$(l|dir|base)" == "$(MACH64)"
B :=		64
.endif
INSTALLED_$(N)_$(B) :=	$(INSTALLED_$(N)_$(B)) $(ROOT)/$(l)
.endif
.endfor

#
# Let everything that is linked depend on the libraries that it's linked with.
# This comes after all components, since those can be in any order. Libraries
# that no component builds have to be in the proto area already.
#
.for b in 32 64
.for t in $(LINKED_$(b))
.for l in $(LIBS_$(t))
$(t): $(INSTALLED_$(l)_$(b))
.endfor
.if !empty(LDSTACKPROTECT)
$(t): $(INSTALLED_ssp_ns_$(b))
.endif
.endfor
.endfor

#
# A symbolic link to something that isn't there yet would be made again the next
# time, so make what it points to first, if that's from here. N is what's left of
# the path in the link without the ../ in front of it, and P the directory that
# it starts from.
#
.for l t in $(LINKSTO)
P :=		$(ROOT)/$(l|dir)
N :=		$(t:./%=%)
.for i in 1 2 3 4 5 6 7 8
.if !empty(N|match ../*)
N :=		$(N:../%=%)
P :=		$(P|dir)
.endif
.endfor
.if target($(P)/$(N))
$(ROOT)/$(l): | $(P)/$(N)
.endif
.endfor
