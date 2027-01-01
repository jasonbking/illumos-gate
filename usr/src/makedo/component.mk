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
# Read the Makedo file of the component in $(DIR). The variables that it can set
# are local to this file and what it includes, so nothing is left over from
# another component. D is its directory.
#
.local $(COMPONENT) D F

D :=		$(DIR)
BUILT :=

include $(D)/Makedo

install: $(D)

.for m d f in $(FILES)
F :=		$(ROOT)/$(d)/$(f|base)
$(F): FILEMODE = $(m)
$(F): $(D)/$(f) | $(ROOT)/$(d)
	$(INS.file)
$(D): $(F)
ROOTDIRS +=	$(ROOT)/$(d)
.if !empty(F|match $(ROOTINC)/*)
install_h: $(F)
.endif
.endfor

.for d in $(DIRS)
$(D): | $(ROOT)/$(d)
ROOTDIRS +=	$(ROOT)/$(d)
.endfor

.for m t f in $(FILESAS)
$(ROOT)/$(t): FILEMODE = $(m)
.if "$(t|base)" == "$(f|base)"
$(ROOT)/$(t): $(D)/$(f) | $(ROOT)/$(t|dir)
	$(INS.file)
.else
$(ROOT)/$(t): $(D)/$(f) | $(ROOT)/$(t|dir)
	$(INS.rename)
.endif
$(D): $(ROOT)/$(t)
ROOTDIRS +=	$(ROOT)/$(t|dir)
.endfor

.for l t in $(HARDLINKS)
$(ROOT)/$(l): $(ROOT)/$(t) | $(ROOT)/$(l|dir)
	$(RM) $@
	$(LN) $< $@
$(D): $(ROOT)/$(l)
ROOTDIRS +=	$(ROOT)/$(l|dir)
.endfor
