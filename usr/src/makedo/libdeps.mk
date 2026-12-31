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
# Let everything that is linked depend on the libraries that it's linked with.
# This comes after all components, since those can be in any order. Libraries
# that no component builds have to be in the proto area already.
#
.for b in 32 64
.for t in $(LINKED_$(b))
.for l in $(LIBS_$(t))
$(t): $(INSTALLED_$(l)_$(b))
.endfor
.endfor
.endfor
