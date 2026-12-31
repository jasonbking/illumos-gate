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
# Build and install a jar file. Include this at the end of the component's
# Makedo file, or after lib.mk for a library with a Java part. It uses these:
#
#	JARFILE		its name
#	JARDIR		where it goes
#	JAVASRCS	the sources
#	CLASSPATH	jar files that they need, which are made first
#	JAVAOPTS	more options for javac
#	MANIFEST	the file with its manifest, if it has one
#
# javac finds out by itself in which order the classes have to be compiled, so
# one command compiles them all.
#
.local J C
J :=		$(D)/$(JARFILE)
C :=		$(D)/classes

$(J): $(JAVASRCS) $(MANIFEST) $(CLASSPATH)
	$(RM) -r $(@D)/classes $@
	$(MKDIR) $(@D)/classes
	$(JAVAC) $(JAVAFLAGS) $(JAVAOPTS) $(JCLASSPATH) -d $(@D)/classes \
	    $(JAVASRCS)
	$(JAR) $(JARCMD) -C $(@D)/classes .
.if empty(CLASSPATH)
$(J): JCLASSPATH =
.else
$(J): JCLASSPATH := -classpath `$(ECHO) $(CLASSPATH) | $(TR) ' ' :`
.endif
.if empty(MANIFEST)
$(J): JARCMD := cf $(J)
.else
$(J): JARCMD := cfm $(J) $(MANIFEST)
.endif
all: $(J)
CLOBBER +=	$(C) $(J)

$(ROOT)/$(JARDIR)/$(JARFILE): FILEMODE = 644
$(ROOT)/$(JARDIR)/$(JARFILE): $(J) | $(ROOT)/$(JARDIR)
	$(INS.file)
ROOTDIRS +=	$(ROOT)/$(JARDIR)
$(D): $(ROOT)/$(JARDIR)/$(JARFILE)
install: $(D)
