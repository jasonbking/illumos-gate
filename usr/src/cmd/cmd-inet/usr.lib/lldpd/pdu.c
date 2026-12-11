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
 * Copyright 2023 Jason King
 */

#include <sys/debug.h>
#include <sys/ethernet.h>
#include <sys/sysmacros.h>
#include <sys/vlan.h>
#include <liblldp.h>
#include <string.h>
#include <umem.h>

#include "agent.h"
#include "buf.h"
#include "config.h"
#include "lldpd.h"
#include "log.h"
#include "neighbor.h"
#include "pdu.h"
#include "tlv.h"

/*
 * The number of 'standard' TLV types
 */
#define	TLV_NUM_STANDARD 9
#define	TLV_LEN_MAX	(0x1ff)

static inline lldp_tlv_type_t
tlv_type(uint16_t tlv)
{
	return (tlv >> 9);
}

static inline uint16_t
tlv_len(uint16_t tlv)
{
	return (tlv & TLV_LEN_MAX);
}

static bool get_tlv(log_t *, buf_t *, tlv_t *);
static bool get_tlv_expect(log_t *, buf_t *, lldp_tlv_type_t, tlv_t *);

static bool write_end(buf_t *);
static bool write_chassis_id(agent_t *, buf_t *);
static bool write_port_id(agent_t *, buf_t *);
static bool write_ttl(buf_t *, uint16_t);

static bool write_portdesc(agent_t *, buf_t *);
static bool write_sysname(agent_t *, buf_t *);
static bool write_sysdesc(agent_t *, buf_t *);
static bool write_syscap(agent_t *, buf_t *);
static bool write_mgmtaddr(agent_t *, buf_t *);

static bool write_native_vlan(agent_t *, buf_t *);
static bool write_vlans(agent_t *, buf_t *);
static bool write_vlan_name(agent_t *, buf_t *);
static bool write_mgmt_vlan(agent_t *, buf_t *);
static bool write_link_aggr(agent_t *, buf_t *);

static bool write_phycfg(agent_t *, buf_t *);
static bool write_mtu(agent_t *, buf_t *);

typedef struct tlv_tbl {
	uint_t	tlv;
	bool	(*write)(agent_t *, buf_t *);
} tlv_tbl_t;

static bool write_tlv_table(tlv_tbl_t *, uint_t, uint_t, agent_t *, buf_t *);

static tlv_tbl_t tlv_tbl[] = {
	{ LLDP_TX_PORTDESC, write_portdesc },
	{ LLDP_TX_SYSNAME, write_sysname },
	{ LLDP_TX_SYSDESC, write_sysdesc },
	{ LLDP_TX_SYSCAP, write_syscap },
	{ LLDP_TX_MGMTADDR, write_mgmtaddr },
};

static tlv_tbl_t tlv_8021_tlv_tbl[] = {
	{ LLDP_TX_X1_NATIVE_VLAN, write_native_vlan },
	{ LLDP_TX_X1_VLANS, write_vlans },
	{ LLDP_TX_X1_VLAN_NAME, write_vlan_name },
	{ LLDP_TX_X2_MGMT_VLAN, write_mgmt_vlan },
	{ LLDP_TX_X1_LINK_AGGR, write_link_aggr },
};

static tlv_tbl_t tlv_8023_tlv_tbl[] = {
	{ LLDP_TX_X3_PHYCFG, write_phycfg },
	{ LLDP_TX_X3_MTU, write_mtu },
};

/*
 * Which standard TLVs can only appear more than once in a PDU. This excludes
 * LLDP_TLV_ORG_SPEC since that is handled specially.
 */
static lldp_tlv_type_t tlv_multi[] = {
	LLDP_TLV_MGMT_ADDR,
};

static inline uint16_t
make_tlv(lldp_tlv_type_t type, uint16_t len)
{
	VERIFY3U(type, <=, LLDP_TLV_MAX);
	VERIFY3U(len, <=, TLV_LEN_MAX);
	return ((uint16_t)type << 9 | len);
}

/*
 * Build an LLDPDU in buf (whose size is the link's maximum PDU size). The
 * optional TLVs are included as space allows. Returns false if the
 * mandatory TLVs don't fit.
 */
bool
make_pdu(agent_t *a, buf_t *buf)
{
	agent_cfg_t *cfg;
	buf_t w = *buf;
	buf_t copy;
	buf_t tlv_w;
	bool all_fit;

	ASSERT(MUTEX_HELD(&a->a_lock));
	mutex_enter(&lldp_config_lock);

	cfg = &a->a_cfg;

	/* The mandatory TLVs, plus room for the End TLV */
	if (!write_chassis_id(a, &w) || !write_port_id(a, &w) ||
	    !write_ttl(&w, a->a_tx.tx_ttl) || buf_len(&w) < 2) {
		mutex_exit(&lldp_config_lock);
		return (false);
	}

	/*
	 * When writing TLVs, guarantee space for the final END TLV.
	 */
	copy = w;
	VERIFY(buf_take(&copy, buf_len(&w) - 2, &tlv_w));

	/*
	 * Each table is attempted even if an earlier one didn't fit, since
	 * smaller TLVs may still fit. If anything was left out, it's an
	 * LLDPDU length error (lldpV2StatsTxLLDPDULengthErrors).
	 */
	all_fit = write_tlv_table(tlv_tbl, ARRAY_SIZE(tlv_tbl),
	    cfg->ac_tx_tlvs, a, &tlv_w);
	all_fit &= write_tlv_table(tlv_8021_tlv_tbl,
	    ARRAY_SIZE(tlv_8021_tlv_tbl), cfg->ac_tx_8021_tlvs, a, &tlv_w);
	all_fit &= write_tlv_table(tlv_8023_tlv_tbl,
	    ARRAY_SIZE(tlv_8023_tlv_tbl), cfg->ac_tx_8023_tlvs, a, &tlv_w);
	if (!all_fit)
		a->a_stats.las_length_errs++;

	ASSERT3S((int)buf_len(&w), >=, (int)buf_len(&tlv_w));

	/* Skip past all the TLVs written so far */
	VERIFY(buf_skip(&w, buf_len(&w) - buf_len(&tlv_w)));

	/* Write out the END TLV. We guaranteed space for this above */
	VERIFY(write_end(&w));

	/* Make buf reflect the amount of data written */
	VERIFY(buf_truncate(buf, buf_len(buf) - buf_len(&w)));

	mutex_exit(&lldp_config_lock);
	return (true);
}

/*
 * Build a shutdown LLDPDU (the mandatory TLVs with a TTL of 0) in buf.
 * Returns false if it doesn't fit.
 */
bool
make_shutdown_pdu(agent_t *a, buf_t *buf)
{
	buf_t w = *buf;
	bool ok;

	ASSERT(MUTEX_HELD(&a->a_lock));

	ok = write_chassis_id(a, &w) && write_port_id(a, &w) &&
	    write_ttl(&w, 0) && write_end(&w);

	if (!ok)
		return (false);

	/* Set written length in buf */
	VERIFY(buf_truncate(buf, buf_len(buf) - buf_len(&w)));
	return (true);
}

bool
process_pdu(log_t *log, buf_t *raw, neighbor_t **np, pdu_rx_stats_t *st)
{
	neighbor_t	*nb = NULL;
	buf_t		buf = { 0 };
	tlv_t		chassis = { 0 };
	tlv_t		port = { 0 };
	tlv_t		ttl = { 0 };
	buf_t		ttl_buf;
	uint8_t		pdu_count[TLV_NUM_STANDARD] = { 0 };
	bool		ret = true;
	/* Set when a failure is ours (no memory) rather than the PDU's */
	bool		nomem = false;

	TRACE_ENTER(log);

	*np = NULL;
	(void) memset(st, '\0', sizeof (*st));

	/* Even the smallest valid PDU has the mandatory TLVs */
	if (buf_len(raw) == 0) {
		st->prs_malformed = true;
		TRACE_RETURN(log);
		return (false);
	}

	nb = neighbor_new();
	if (nb == NULL) {
		log_warn(log, "failed to allocate new neighbor", LOG_T_END);
		TRACE_RETURN(log);
		return (false);
	}

	nb->nb_pdu = umem_alloc(buf_len(raw), UMEM_DEFAULT);
	if (nb->nb_pdu == NULL) {
		log_warn(log, "failed to allocate neighbor PDU", LOG_T_END);
		neighbor_free(nb);
		TRACE_RETURN(log);
		return (false);
	}
	nb->nb_pdu_alloc = buf_len(raw);
	(void) memcpy(nb->nb_pdu, buf_ptr(raw), buf_len(raw));
	nb->nb_pdu_len = buf_len(raw);

	buf_init(&buf, nb->nb_pdu, nb->nb_pdu_len);

	/*
	 * 802.1AB 8.2 -- The first three PDUs must be (in order):
	 * chassis id, port id, and ttl.
	 */
	if (!get_tlv_expect(log, &buf, LLDP_TLV_CHASSIS_ID, &chassis)) {
		ret = false;
		goto done;
	}
	/* Subtype (1 byte) + chassis id (1-LLDP_CHASSIS_MAX bytes) */
	if (buf_len(&chassis.tlv_buf) < 2 ||
	    buf_len(&chassis.tlv_buf) > LLDP_CHASSIS_MAX + 1) {
		log_warn(log, "Chassis ID PDU length is invalid",
		    LOG_T_UINT32, "len", buf_len(&chassis.tlv_buf),
		    LOG_T_END);
		ret = false;
		goto done;
	}
	pdu_count[LLDP_TLV_CHASSIS_ID]++;
	VERIFY3U(nb->nb_core_tlvs.tlvl_n, ==, NB_TLV_CHASSIS);
	if (!tlv_list_add(&nb->nb_core_tlvs, &chassis)) {
		nomem = true;
		ret = false;
		goto done;
	}

	if (!get_tlv_expect(log, &buf, LLDP_TLV_PORT_ID, &port)) {
		ret = false;
		goto done;
	}
	/* Subtype (1 byte) + port id (1-LLDP_PORT_MAX bytes) */
	if (buf_len(&port.tlv_buf) < 2 ||
	    buf_len(&port.tlv_buf) > LLDP_PORT_MAX + 1) {
		log_warn(log, "Port ID PDU length is invalid",
		    LOG_T_UINT32, "len", buf_len(&port.tlv_buf),
		    LOG_T_END);
		ret = false;
		goto done;
	}
	pdu_count[LLDP_TLV_PORT_ID]++;
	VERIFY3U(nb->nb_core_tlvs.tlvl_n, ==, NB_TLV_PORT);
	if (!tlv_list_add(&nb->nb_core_tlvs, &port)) {
		nomem = true;
		ret = false;
		goto done;
	}

	if (!get_tlv_expect(log, &buf, LLDP_TLV_TTL, &ttl)) {
		ret = false;
		goto done;
	}
	if (buf_len(&ttl.tlv_buf) < 2) {
		log_warn(log, "TTL PDU length is invalid",
		    LOG_T_UINT32, "len", buf_len(&ttl.tlv_buf),
		    LOG_T_END);
		ret = false;
		goto done;
	}
	pdu_count[LLDP_TLV_TTL]++;
	VERIFY3U(nb->nb_core_tlvs.tlvl_n, ==, NB_TLV_TTL);
	if (!tlv_list_add(&nb->nb_core_tlvs, &ttl)) {
		nomem = true;
		ret = false;
		goto done;
	}

	/* Any octets beyond the first two are ignored */
	ttl_buf = ttl.tlv_buf;
	VERIFY(buf_get16(&ttl_buf, &nb->nb_ttl));

	while (buf_len(&buf) > 0) {
		tlv_t tlv = { 0 };

		if (!get_tlv(log, &buf, &tlv)) {
			log_warn(log, "failed to read TLV pair; "
			    "PDU is truncated",
			    LOG_T_END);
			ret = false;
			goto done;
		}

		if (tlv.tlv_type == LLDP_TLV_END) {
			pdu_count[LLDP_TLV_END]++;
			break;
		}

		if (tlv.tlv_type == LLDP_TLV_ORG_SPEC) {
			/*
			 * Verify there's at least 4 bytes in the TLV for
			 * OUI (3) + subtype (1).
			 */
			if (buf_len(&tlv.tlv_buf) < 4) {
				log_warn(log, "Org specific TLV is too short "
				    "for its header; discarding TLV",
				    LOG_T_UINT32, "len", buf_len(&tlv.tlv_buf),
				    LOG_T_END);
				st->prs_discarded_tlvs++;
				continue;
			}

			if (!tlv_list_add(&nb->nb_org_tlvs, &tlv)) {
				nomem = true;
				ret = false;
				goto done;
			}

			pdu_count[LLDP_TLV_ORG_SPEC]++;
		} else if (tlv.tlv_type < TLV_NUM_STANDARD) {
			bool ok = false;

			if (pdu_count[tlv.tlv_type] > 0) {
				for (uint_t i = 0; i < ARRAY_SIZE(tlv_multi);
				    i++) {
					if (tlv_multi[i] == tlv.tlv_type) {
						ok = true;
						break;
					}
				}

				if (!ok) {
					log_warn(log, "TLV appears more than"
					    " once in PDU; discarding PDU",
					    LOG_T_UINT32, "type", tlv.tlv_type,
					    LOG_T_STRING, "type_str",
					    lldp_tlv_type_str(tlv.tlv_type),
					    LOG_T_END);
					ret = false;
					goto done;
				}
			}

			if (!tlv_list_add(&nb->nb_core_tlvs, &tlv)) {
				nomem = true;
				ret = false;
				goto done;
			}
			pdu_count[tlv.tlv_type]++;
		} else {
			/* A reserved TLV type (9-126) */
			st->prs_unknown_tlvs++;
			if (!tlv_list_add(&nb->nb_unknown_tlvs, &tlv)) {
				nomem = true;
				ret = false;
				goto done;
			}
		}
	}

	if (pdu_count[LLDP_TLV_END] == 0) {
		log_warn(log, "PDU did not end with an END tlv; discarding",
		    LOG_T_END);
		ret = false;
		goto done;
	}

	/*
	 * Anything after the END TLV (e.g. ethernet padding) isn't part of
	 * the LLDPDU; drop it so it doesn't factor into neighbor_same().
	 */
	nb->nb_pdu_len = buf_cptr(&buf) - nb->nb_pdu;

done:
	if (!ret) {
		st->prs_malformed = !nomem;
		neighbor_free(nb);
		nb = NULL;
	}

	*np = nb;

	TRACE_RETURN(log);
	return (ret);
}

static bool
write_tlv_table(tlv_tbl_t *tbl, uint_t tbl_len, uint_t tlvs, agent_t *a,
    buf_t *w)
{
	bool all_fit = true;

	for (uint_t i = 0; i < tbl_len; i++) {
		/* TLV not marked for TX, skip */
		if ((tbl[i].tlv & tlvs) == 0)
			continue;

		/*
		 * If this TLV is too big (no space left), we skip it.
		 * However, subsequent TLVs might still be able to fit.
		 * make_pdu() guarantees that space is left for the final
		 * END TLV, so we don't need to worry about that here.
		 */
		buf_t save = *w;
		if (!tbl[i].write(a, w)) {
			*w = save;
			all_fit = false;
		}
	}

	return (all_fit);
}

static bool
get_tlv(log_t *log, buf_t *buf, tlv_t *tlvp)
{
	uint16_t tl;

	TRACE_ENTER(log);

	if (!buf_get16(buf, &tl)) {
		log_warn(log, "unexpected PDU during processing", LOG_T_END);
		TRACE_RETURN(log)
		return (false);
	}

	log_debug(log, "read TLV header",
	    LOG_T_XINT32, "header", (uint32_t)tl,
	    LOG_T_UINT32, "type", tlv_type(tl),
	    LOG_T_STRING, "type_str", lldp_tlv_type_str(tlv_type(tl)),
	    LOG_T_UINT32, "len", tlv_len(tl),
	    LOG_T_END);

	tlvp->tlv_type = tlv_type(tl);
	if (!buf_take(buf, tlv_len(tl), &tlvp->tlv_buf)) {
		log_warn(log, "TLV length larger than remaining data in PDU",
		    LOG_T_UINT32, "tlv_len", tlv_len(tl),
		    LOG_T_UINT32, "remaining", buf_len(buf),
		    LOG_T_END);
		TRACE_RETURN(log)
		return (false);
	}

	TRACE_RETURN(log)
	return (true);
}

static bool
get_tlv_expect(log_t *log, buf_t *buf, lldp_tlv_type_t type, tlv_t *tlvp)
{
	TRACE_ENTER(log);

	log_debug(log, "expecting TLV type",
	    LOG_T_UINT32, "type", type,
	    LOG_T_STRING, "type_str", lldp_tlv_type_str(type),
	    LOG_T_END);

	if (!get_tlv(log, buf, tlvp)) {
		TRACE_RETURN(log)
		return (false);
	}

	if (tlvp->tlv_type != type) {
		log_warn(log, "Unexpected TLV type while processing PDU",
		    LOG_T_STRING, "tlv_type_str",
		    lldp_tlv_type_str(tlvp->tlv_type),
		    LOG_T_UINT32, "tlv_type", (uint32_t)tlvp->tlv_type,
		    LOG_T_STRING, "expecting", lldp_tlv_type_str(type),
		    LOG_T_END);
		TRACE_RETURN(log)
		return (false);
	}

	TRACE_RETURN(log)
	return (true);
}

static bool
write_end(buf_t *w)
{
	uint16_t tv = make_tlv(LLDP_TLV_END, 0);
	return (buf_put16(w, tv));
}

/* The chassis id this agent advertises (see agent_chassis_update()) */
static bool
write_chassis_id(agent_t *a, buf_t *w)
{
	const lldp_chassis_t *chassis = &a->a_chassis;
	uint16_t tv;

	VERIFY(MUTEX_HELD(&a->a_lock));
	tv = make_tlv(LLDP_TLV_CHASSIS_ID, chassis->llc_len + 1);

	if (!buf_put16(w, tv))
		return (false);
	if (!buf_put8(w, chassis->llc_type))
		return (false);
	if (!buf_putbytes(w, chassis->llc_id, chassis->llc_len))
		return (false);

	return (true);
}

static bool
write_port_id(agent_t *a, buf_t *w)
{
	const lldp_port_t *port = &a->a_port;

	VERIFY(MUTEX_HELD(&a->a_lock));

	/* The TLV contains the subtype (1 byte) followed by the id */
	uint16_t tv = make_tlv(LLDP_TLV_PORT_ID, port->llp_len + 1);

	if (!buf_put16(w, tv))
		return (false);
	if (!buf_put8(w, port->llp_type))
		return (false);
	if (!buf_putbytes(w, port->llp_id, port->llp_len))
		return (false);

	return (true);
}

static bool
write_ttl(buf_t *w, uint16_t ttl)
{
	uint16_t tv = make_tlv(LLDP_TLV_TTL, sizeof (ttl));

	if (!buf_put16(w, tv))
		return (false);
	if (!buf_put16(w, ttl))
		return (false);
	return (true);
}

static bool
write_portdesc(agent_t *a, buf_t *w)
{
	VERIFY(MUTEX_HELD(&a->a_lock));

	const char *desc;
	size_t desclen;
	uint16_t tv;

	/* If no description is configured, use the one derived for the port */
	desc = (a->a_cfg.ac_desc != NULL) ? a->a_cfg.ac_desc : a->a_port_desc;
	desclen = (desc == NULL) ? 0 : strlen(desc);
	if (desclen > LLDP_PORT_DESC_MAX) {
		log_warn(a->a_tx.tx_log, "port description is too long; TLV "
		    "will be truncated",
		    LOG_T_UINT32, "len", desclen,
		    LOG_T_END);
		desclen = LLDP_PORT_DESC_MAX;
	}

	tv = make_tlv(LLDP_TLV_PORT_DESC, desclen);
	if (!buf_put16(w, tv))
		return (false);
	if (!buf_putbytes(w, desc, desclen))
		return (false);

	return (true);
}

static bool
write_sysname(agent_t *a, buf_t *w)
{
	VERIFY(MUTEX_HELD(&lldp_config_lock));

	size_t namelen;
	uint16_t tv;

	namelen = (lldp_config->lcfg_sysname == NULL) ?
	    0 : strlen(lldp_config->lcfg_sysname);
	if (namelen > LLDP_SYS_NAME_MAX) {
		log_warn(a->a_tx.tx_log, "system name is too long; TLV "
		    "will be truncated",
		    LOG_T_UINT32, "len", namelen,
		    LOG_T_END);
		namelen = LLDP_SYS_NAME_MAX;
	}

	tv = make_tlv(LLDP_TLV_SYS_NAME, namelen);
	if (!buf_put16(w, tv))
		return (false);
	if (!buf_putbytes(w, lldp_config->lcfg_sysname, namelen))
		return (false);

	return (true);
}

static bool
write_sysdesc(agent_t *a, buf_t *w)
{
	VERIFY(MUTEX_HELD(&lldp_config_lock));

	size_t desclen;
	uint16_t tv;

	desclen = (lldp_config->lcfg_sysdesc == NULL) ?
	    0 : strlen(lldp_config->lcfg_sysdesc);
	if (desclen > LLDP_SYS_DESC_MAX) {
		log_warn(a->a_tx.tx_log, "system description is too long; TLV "
		    "will be truncated",
		    LOG_T_UINT32, "len", desclen,
		    LOG_T_END);
		desclen = LLDP_SYS_DESC_MAX;
	}

	tv = make_tlv(LLDP_TLV_SYS_DESC, desclen);
	if (!buf_put16(w, tv))
		return (false);
	if (!buf_putbytes(w, lldp_config->lcfg_sysdesc, desclen))
		return (false);

	return (true);
}

static bool
write_syscap(agent_t *a, buf_t *w)
{
	VERIFY(MUTEX_HELD(&lldp_config_lock));

	uint16_t tv = make_tlv(LLDP_TLV_SYS_CAP, 4);

	if (!buf_put16(w, tv))
		return (false);
	if (!buf_put16(w, lldp_config->lcfg_syscap))
		return (false);
	if (!buf_put16(w, lldp_config->lcfg_encap))
		return (false);

	return (true);
}

static bool
write_mgmtaddr(agent_t *a __unused, buf_t *w __unused)
{
	/* XXX: Not yet implemented; send nothing */
	return (true);
}

static bool
write_native_vlan(agent_t *a __unused, buf_t *w __unused)
{
	/* XXX: Not yet implemented; send nothing */
	return (true);
}

/*
 * The Link Aggregation TLV (802.1Q-2018 D.2.7), as sent for an aggregation
 * as a whole. Since 802.1AX-2014, its status gives the kind of port it's
 * sent from: an individual aggregation port (a member link), or the
 * aggregator. lldpd doesn't run agents on member links (see
 * lldp_agent_add()), so only an aggregation's agent sends it, as the
 * aggregator; for any other link, nothing is sent. The aggregated port id
 * (nominally an ifIndex, which datalinks don't have) is the aggregation's
 * datalink id.
 */
static bool
write_link_aggr(agent_t *a, buf_t *w)
{
	static const uint8_t oui_8021[3] = { 0x00, 0x80, 0xc2 };
	uint16_t	tv = make_tlv(LLDP_TLV_ORG_SPEC, 9);
	uint8_t		status;

	VERIFY(MUTEX_HELD(&a->a_lock));

	if (!a->a_aggr)
		return (true);

	status = LLDP_LINK_AGGR_CAP | LLDP_LINK_AGGR_STATUS |
	    LLDP_LINK_AGGR_PORT_TYPE_SET(LLDP_LINK_AGGR_PT_AGGREGATOR);

	return (buf_put16(w, tv) &&
	    buf_putbytes(w, oui_8021, sizeof (oui_8021)) &&
	    buf_put8(w, (uint8_t)LLDP_8021_AGGR) &&
	    buf_put8(w, status) &&
	    buf_put16(w, (uint16_t)(a->a_linkid >> 16)) &&
	    buf_put16(w, (uint16_t)(a->a_linkid & 0xffff)));
}

static bool
write_vlans(agent_t *a __unused, buf_t *w __unused)
{
	/* XXX: Not yet implemented; send nothing */
	return (true);
}

static bool
write_vlan_name(agent_t *a __unused, buf_t *w __unused)
{
	/* XXX: Not yet implemented; send nothing */
	return (true);
}

static bool
write_mgmt_vlan(agent_t *a __unused, buf_t *w __unused)
{
	/* XXX: Not yet implemented; send nothing */
	return (true);
}

static bool
write_phycfg(agent_t *a, buf_t *w)
{
	const agent_phy_t	*phy = &a->a_phy;
	uint16_t		tv = make_tlv(LLDP_TLV_ORG_SPEC, 9);
	uint8_t			an = 0;

	VERIFY(MUTEX_HELD(&a->a_lock));

	if (!buf_put16(w, tv))
		return (false);
	if (!buf_putbytes(w, lldp_oui_8023, sizeof (lldp_oui_8023)))
		return (false);
	if (!buf_put8(w, (uint8_t)LLDP_8023_PHYCFG))
		return (false);

	/*
	 * Auto-negotiation support/status:
	 *	bit 0	auto-negotiation supported
	 *	bit 1	auto-negotiation enabled
	 *	bits 2-7 reserved
	 */
	if (phy->ap_autoneg_sup)
		an |= 0x01;
	if (phy->ap_autoneg_en)
		an |= 0x02;
	if (!buf_put8(w, an))
		return (false);

	/* PMD auto-negotiation advertised capability (RFC 4836) */
	if (!buf_put16(w, phy->ap_adv_caps))
		return (false);

	/* Operational MAU type (dot3MauType, via lldp_ether_media_to_mau()) */
	if (!buf_put16(w, phy->ap_mau))
		return (false);

	return (true);
}

/*
 * IEEE 802.3 Maximum Frame Size TLV. This is the SDU and not the MTU, so
 * it includes the ethernet header + vlan tag (since we always support
 * vlan tagging) plus the FCS.
 */
static bool
write_mtu(agent_t *a, buf_t *w)
{
	uint16_t	tv = make_tlv(LLDP_TLV_ORG_SPEC, 6);
	uint32_t	frame_size;

	VERIFY(MUTEX_HELD(&a->a_lock));

	frame_size = a->a_dl_info.di_max_sdu + sizeof (struct ether_header) +
	    VLAN_TAGSZ + ETHERFCSL;
	frame_size = MIN(frame_size, UINT16_MAX);

	if (!buf_put16(w, tv))
		return (false);
	if (!buf_putbytes(w, lldp_oui_8023, sizeof (lldp_oui_8023)))
		return (false);
	if (!buf_put8(w, (uint8_t)LLDP_8023_MTU))
		return (false);
	if (!buf_put16(w, (uint16_t)frame_size))
		return (false);

	return (true);
}
