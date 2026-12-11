/*
 * This file and its contents are supplied under the terms of the
 * Common Development and Distribution License ("CDDL"), version 1.0.
 * You may only use this file in accordance with the terms of version
 * 1.0 of the CDDL.
 *
 * A full copy of the text of the CDDL should have accompanied this
 * source.  A copy of the CDDL is also available via the Internet at
 * http://www.illumos.org/license/CDDL.
 */

/*
 * Copyright 2026 Jason King
 */

/*
 * Output helpers shared by the lldp(8) subcommands.
 */

#include <err.h>
#include <errno.h>
#include <libintl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/sysmacros.h>
#include <sys/termios.h>
#include <libdladm.h>
#include <libdlaggr.h>
#include <libdllink.h>
#include <liblldp.h>

#include "lldp.h"

/* For -v: the terminal width to wrap at (0 means don't wrap) */
static int wrap_width;

/* Our libdladm handle, or NULL if one couldn't be opened */
static dladm_handle_t
lldp_dlh(void)
{
	static dladm_handle_t	dlh;
	static bool		tried;

	if (!tried) {
		tried = true;
		if (dladm_open(&dlh) != DLADM_STATUS_OK)
			dlh = NULL;
	}
	return (dlh);
}

/*
 * The datalink name of an agent's link, given its hardware name (which is
 * what lldpd reports). If the link hasn't been renamed, they're the same.
 */
void
link_name(const char *hwname, char *buf, size_t buflen)
{
	dladm_handle_t		dlh = lldp_dlh();
	datalink_id_t		linkid;
	char			name[MAXLINKNAMELEN];

	(void) strlcpy(buf, hwname, buflen);

	if (dlh == NULL)
		return;

	if (dladm_dev2linkid(dlh, hwname, &linkid) == DLADM_STATUS_OK &&
	    dladm_datalink_id2info(dlh, linkid, NULL, NULL, NULL, name,
	    sizeof (name)) == DLADM_STATUS_OK) {
		(void) strlcpy(buf, name, buflen);
	}
}

typedef struct aggr_port_walk {
	datalink_id_t	apw_linkid;	/* The port to look for */
	datalink_id_t	apw_aggrid;	/* Its aggregation */
} aggr_port_walk_t;

static int
aggr_port_cb(dladm_handle_t dlh, datalink_id_t aggrid, void *arg)
{
	aggr_port_walk_t	*apw = arg;
	dladm_aggr_grp_attr_t	ginfo = { 0 };

	if (dladm_aggr_info(dlh, aggrid, &ginfo, DLADM_OPT_ACTIVE) !=
	    DLADM_STATUS_OK) {
		return (DLADM_WALK_CONTINUE);
	}
	for (uint32_t i = 0; i < ginfo.lg_nports; i++) {
		if (ginfo.lg_ports[i].lp_linkid == apw->apw_linkid)
			apw->apw_aggrid = aggrid;
	}
	free(ginfo.lg_ports);

	return (apw->apw_aggrid == DATALINK_INVALID_LINKID ?
	    DLADM_WALK_CONTINUE : DLADM_WALK_TERMINATE);
}

/* The aggregation a physical link is a port of, if any */
static datalink_id_t
link_aggr(dladm_handle_t dlh, datalink_id_t linkid)
{
	aggr_port_walk_t apw = { linkid, DATALINK_INVALID_LINKID };

	(void) dladm_walk_datalink_id(aggr_port_cb, dlh, &apw,
	    DATALINK_CLASS_AGGR, DATALINK_ANY_MEDIATYPE, DLADM_OPT_ACTIVE);
	return (apw.apw_aggrid);
}

/*
 * The name lldpd names a datalink's agent (and its SMF property group) by:
 * a physical link's hardware name (e.g. igb0 for net0), or an aggregation's
 * datalink name (it has no hardware name). Returns 0, ENOENT if there's no
 * such datalink, ENOTSUP if it isn't a physical link or an aggregation
 * (which is all lldpd has agents for), or EIO if libdladm couldn't tell us.
 * If kindp isn't NULL, it's set to the kind of link it is; for a port of an
 * aggregation (which lldpd doesn't run an agent on), aggrbuf is set to the
 * aggregation's name.
 */
int
link_hwname(const char *link, char *buf, size_t buflen, link_kind_t *kindp,
    char *aggrbuf, size_t aggrlen)
{
	dladm_handle_t		dlh = lldp_dlh();
	datalink_id_t		linkid, aggrid;
	datalink_class_t	class;
	dladm_phys_attr_t	dpa;
	link_kind_t		kind = LINK_PHYS;

	if (dlh == NULL)
		return (EIO);

	if (dladm_name2info(dlh, link, &linkid, NULL, &class, NULL) !=
	    DLADM_STATUS_OK) {
		return (ENOENT);
	}
	if (class == DATALINK_CLASS_AGGR) {
		(void) strlcpy(buf, link, buflen);
		if (kindp != NULL)
			*kindp = LINK_AGGR;
		return (0);
	}
	if (class != DATALINK_CLASS_PHYS)
		return (ENOTSUP);
	if (dladm_phys_info(dlh, linkid, &dpa, DLADM_OPT_ACTIVE) !=
	    DLADM_STATUS_OK &&
	    dladm_phys_info(dlh, linkid, &dpa, DLADM_OPT_PERSIST) !=
	    DLADM_STATUS_OK) {
		return (EIO);
	}

	if ((aggrid = link_aggr(dlh, linkid)) != DATALINK_INVALID_LINKID) {
		kind = LINK_AGGR_PORT;
		if (aggrbuf != NULL && dladm_datalink_id2info(dlh, aggrid,
		    NULL, NULL, NULL, aggrbuf, aggrlen) != DLADM_STATUS_OK) {
			(void) snprintf(aggrbuf, aggrlen, "%u", aggrid);
		}
	}

	(void) strlcpy(buf, dpa.dp_dev, buflen);
	if (kindp != NULL)
		*kindp = kind;
	return (0);
}

typedef struct link_walk {
	char	**lw_names;
	uint_t	lw_n;
} link_walk_t;

static void
link_walk_add(link_walk_t *lw, const char *name)
{
	char **names;

	names = reallocarray(lw->lw_names, lw->lw_n + 1, sizeof (char *));
	if (names == NULL || (names[lw->lw_n] = strdup(name)) == NULL)
		err(EXIT_FAILURE, gettext("failed to allocate memory"));
	lw->lw_names = names;
	lw->lw_n++;
}

static int
link_walk_cb(dladm_handle_t dlh, datalink_id_t linkid, void *arg)
{
	link_walk_t		*lw = arg;
	datalink_class_t	class;
	char			name[MAXLINKNAMELEN];
	dladm_phys_attr_t	dpa;

	if (dladm_datalink_id2info(dlh, linkid, NULL, &class, NULL, name,
	    sizeof (name)) != DLADM_STATUS_OK) {
		return (DLADM_WALK_CONTINUE);
	}

	if (class == DATALINK_CLASS_AGGR) {
		link_walk_add(lw, name);
		return (DLADM_WALK_CONTINUE);
	}

	if (dladm_phys_info(dlh, linkid, &dpa, DLADM_OPT_ACTIVE) !=
	    DLADM_STATUS_OK ||
	    link_aggr(dlh, linkid) != DATALINK_INVALID_LINKID) {
		return (DLADM_WALK_CONTINUE);
	}
	link_walk_add(lw, dpa.dp_dev);
	return (DLADM_WALK_CONTINUE);
}

/*
 * The agent names (see link_hwname()) of the system's (active) links that
 * lldpd runs agents on: physical links that aren't ports of an aggregation,
 * and aggregations. The caller frees them (each name, and the array).
 */
void
agent_links(char ***namesp, uint_t *np)
{
	dladm_handle_t	dlh = lldp_dlh();
	link_walk_t	lw = { NULL, 0 };

	if (dlh != NULL) {
		(void) dladm_walk_datalink_id(link_walk_cb, dlh, &lw,
		    DATALINK_CLASS_PHYS | DATALINK_CLASS_AGGR,
		    DATALINK_ANY_MEDIATYPE, DLADM_OPT_ACTIVE);
	}
	*namesp = lw.lw_names;
	*np = lw.lw_n;
}

/*
 * Wrap -v output to the terminal's width (if stdout is a terminal).
 */
void
vline_init(void)
{
	struct winsize ws;

	if (isatty(STDOUT_FILENO) &&
	    ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
		wrap_width = ws.ws_col;
	}
}

/*
 * A line of -v output (of every subcommand that has one): a label and a
 * value, with the value aligned at VALUE_COL. Values may span lines (e.g. a
 * multi-line system description), and are wrapped (at spaces, where
 * possible) to the terminal's width.
 */
void
vline(int indent, const char *label, const char *value)
{
	const char	*p = value;
	int		col;

	if (label != NULL) {
		col = printf("%*s%s:", indent, "", label);
	} else {
		col = 0;
	}

	do {
		size_t len = strcspn(p, "\n");
		size_t avail = (wrap_width > VALUE_COL + 20) ?
		    (size_t)(wrap_width - VALUE_COL) : SIZE_MAX;

		/*
		 * Wrap long lines, at a space or after a comma (for lists)
		 * if there's one.
		 */
		while (len > avail) {
			size_t brk = avail;

			while (brk > avail / 2 && p[brk] != ' ' &&
			    p[brk - 1] != ',')
				brk--;
			if (p[brk] != ' ' && p[brk - 1] != ',')
				brk = avail;

			(void) printf("%*s%.*s\n", MAX(VALUE_COL - col, 1), "",
			    (int)brk, p);
			col = 0;
			p += brk;
			len -= brk;
			while (*p == ' ' && len > 0) {
				p++;
				len--;
			}
		}

		(void) printf("%*s%.*s\n", MAX(VALUE_COL - col, 1), "",
		    (int)len, p);
		col = 0;
		p += len;
	} while (*p++ == '\n' && *p != '\0');
}

void
vsection(int indent, const char *label)
{
	(void) printf("%*s%s:\n", indent, "", label);
}

/*
 * How long ago something happened, given its age in seconds: "never" (for
 * LLDP_NO_CHANGE), "45s ago", "3m12s ago", "2h05m ago", or "6d04h ago".
 */
void
age_str(uint32_t age, char *buf, size_t buflen)
{
	if (age == LLDP_NO_CHANGE) {
		(void) strlcpy(buf, gettext("never"), buflen);
	} else if (age < 60) {
		(void) snprintf(buf, buflen, gettext("%us ago"), age);
	} else if (age < 3600) {
		(void) snprintf(buf, buflen, gettext("%um%02us ago"),
		    age / 60, age % 60);
	} else if (age < 86400) {
		(void) snprintf(buf, buflen, gettext("%uh%02um ago"),
		    age / 3600, (age % 3600) / 60);
	} else {
		(void) snprintf(buf, buflen, gettext("%ud%02uh ago"),
		    age / 86400, (age % 86400) / 3600);
	}
}
