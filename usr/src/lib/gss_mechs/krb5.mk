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
# What the parts of Kerberos have in common. A program or library that uses the
# Kerberos mechanism directly links with $(KRB5_MECH) (64-bit: $(KRB5_MECH_64)),
# and needs $(KRB5_RPATH) to find it when it runs.
#
KRB5_DEFS =	-DKRB5_DNS_LOOKUP -DKRB5_DNS_LOOKUP_KDC
$(RELEASE_BUILD)KRB5_DEFS += -DNDEBUG
KRB5_INC =	-Ilib/gss_mechs/mech_krb5/include \
		-Iuts/common/gssapi/mechs/krb5/include
KRB5_MECH =	$(ROOT)/usr/lib/gss/mech_krb5.so
KRB5_MECH_64 =	$(ROOT)/usr/lib/$(MACH64)/gss/mech_krb5.so
KRB5_RPATH =	-R/usr/lib/gss
KRB5_RPATH_64 =	-R/usr/lib/$(MACH64)/gss
