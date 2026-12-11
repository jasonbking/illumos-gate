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
 * Copyright 2024 Jason King
 */

#include <atomic.h>
#include <errno.h>
#include <inttypes.h>
#include <libdlpi.h>
#include <libuutil.h>
#include <pthread.h>
#include <string.h>
#include <stropts.h>
#include <synch.h>
#include <umem.h>
#include <unistd.h>
#include <sys/containerof.h>
#include <sys/debug.h>
#include <sys/dld.h>
#include <sys/dld_ioc.h>
#include <sys/mac.h>
#include <sys/mac_ether.h>
#include <sys/ethernet.h>
#include <sys/sysmacros.h>
#include <sys/time.h>

#include "agent.h"
#include "config.h"
#include "log.h"
#include "neighbor.h"
#include "notify.h"
#include "pdu.h"
#include "timer.h"
#include "util.h"

static void *agent_thread(void *);
static void agent_update_phy(agent_t *);
static bool open_port(agent_t *);
static void recv_frame(int, void *);

static void tx_initialize(agent_t *);
static void rx_init_lldp(agent_t *);
static void update_objects(agent_t *);
static uint32_t delete_objects(agent_t *);
static void agent_notify(agent_t *);
static void tx_add_credit(agent_t *);
static void something_changed_remote(agent_t *);

static void tx_init(agent_t *);
static void tx_fini(tx_t *);
static bool tx_machine(agent_t *);
static bool tx_next_state(tx_t *);

static void rx_init(agent_t *);
static void rx_fini(rx_t *);
static bool rx_machine(agent_t *);
static bool rx_next_state(agent_t *);

static void ttr_init(agent_t *);
static void ttr_fini(ttr_t *);
static bool ttr_machine(agent_t *);
static bool ttr_next_state(ttr_t *);

static const char *tx_statestr(tx_state_t);
static const char *rx_statestr(rx_state_t);
static const char *ttr_statestr(ttr_state_t);

static bool tx_frame(dlpi_handle_t, buf_t *, log_t *);
static void tx_send(agent_t *, bool);
static void agent_send_shutdown(agent_t *);
static void agent_port_update(agent_t *, bool);
static void agent_chassis_update(agent_t *, bool);
static void agent_port_switch(agent_t *);
static bool agent_port_open(agent_t *);
static void agent_port_close(agent_t *);
static void agent_port_sync(agent_t *);
static void agent_release_port(agent_t *);
static void rx_process_frame(agent_t *);

static const uint_t	lldp_sap = 0x88cc;
static const uint8_t	lldp_addr[ETHERADDRL] = {
	0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e
};

static uu_list_pool_t	*agent_list_pool;

mutex_t			agent_list_lock = ERRORCHECKMUTEX;
uu_list_t		*agent_list;

static inline bool
dec(uint16_t *vp)
{
	if (*vp == 0)
		return (false);
	(*vp)--;
	return (true);
}

static inline lldp_admin_status_t
admin_status(const agent_t *a)
{
	return (a->a_cfg.ac_status);
}

static inline bool
too_many_neighbors(const agent_t *a)
{
	if (uu_list_numnodes(a->a_neighbors) >= a->a_cfg.ac_neighbor_max)
		return (true);
	return (false);
}

/*
 * The largest LLDPDU we can send or receive on the agent's link: the link's
 * maximum SDU (as reported by libdlpi, and kept up to date via
 * DL_NOTE_SDU_SIZE), limited to what fits in a buf_t.
 */
static size_t
agent_max_pdu(const agent_t *a)
{
	return (MIN(a->a_dl_info.di_max_sdu, UINT16_MAX));
}

/*
 * Create an agent for a link. name is the link's hardware name (the
 * agent's canonical name), linkname is its datalink name (which differs if
 * the link has been renamed).
 */
agent_t *
agent_create(const char *name, const char *linkname, datalink_id_t linkid,
    bool aggr)
{
	agent_t *a;
	int ret;

	a = umem_zalloc(sizeof (*a), UMEM_NOFAIL);

	VERIFY0(mutex_init(&a->a_lock, USYNC_THREAD|LOCK_ERRORCHECK, NULL));
	VERIFY0(cond_init(&a->a_cv, USYNC_THREAD, NULL));
	VERIFY0(cond_init(&a->a_release_cv, USYNC_THREAD, NULL));
	uu_list_node_init(a, &a->a_node, agent_list_pool);

	a->a_name = xstrdup(name);
	a->a_linkname = xstrdup((linkname != NULL) ? linkname : name);
	a->a_linkid = linkid;
	a->a_aggr = aggr;
	a->a_port_enabled = false;

	(void) log_child(log, &a->a_log,
	    LOG_T_STRING, "agent", a->a_name,
	    LOG_T_STRING, "link", a->a_linkname,
	    LOG_T_END);

	if (!lldp_clock_init(a, &a->a_clk))
		nomem();

	tx_init(a);
	rx_init(a);
	ttr_init(a);
	lldp_timer_init(&a->a_clk, &a->a_notify_timer, "notifyInterval", a,
	    a->a_log, "notifyExpired", &a->a_notify_expired);

	a->a_neighbors = neighbor_list_new(a);

	/*
	 * Start with the default agent configuration, overridden by any
	 * agent-specific configuration in SMF.
	 */
	config_agent_init(a);

	mutex_enter(&a->a_lock);
	agent_chassis_update(a, false);
	mutex_exit(&a->a_lock);

	a->a_dl_cb.fc_fn = recv_frame;
	a->a_dl_cb.fc_arg = a;

	agent_update_phy(a);

	/*
	 * A disabled agent leaves its link closed. Otherwise, failing to
	 * open the link means we can't run an agent on it at all.
	 */
	if (a->a_cfg.ac_status != LLDP_LINK_DISABLED) {
		if (!agent_port_open(a)) {
			agent_destroy(a);
			return (NULL);
		}
	} else {
		log_info(a->a_log, "agent is disabled; not opening link",
		    LOG_T_END);

		/* Without the link open, the port id can't be its address */
		mutex_enter(&a->a_lock);
		agent_port_update(a, false);
		mutex_exit(&a->a_lock);
	}

	ret = thr_create(NULL, 0, agent_thread, a, THR_SUSPENDED, &a->a_tid);
	if (ret != 0)
		panic("failed to create agent thread");

	return (a);
}

void
agent_start(agent_t *a)
{
	VERIFY0(thr_continue(a->a_tid));
}

/*
 * Ask the agent's thread to exit. If shutdown is set (an orderly shutdown
 * of lldpd), the thread first sends a shutdown LLDPDU (TTL of 0) if it was
 * advertising on its link, so neighbors discard our information immediately
 * rather than when it ages out. This doesn't wait for the thread to exit;
 * use agent_wait() for that. Requesting the exit of every agent before
 * waiting on any lets the agents shut down in parallel.
 */
void
agent_stop(agent_t *a, bool shutdown)
{
	VERIFY(!IS_AGENT_THREAD(a));

	if (a->a_tid == 0)
		return;

	mutex_enter(&a->a_lock);
	a->a_send_shutdown = shutdown;
	a->a_exit = true;
	VERIFY0(cond_signal(&a->a_cv));
	mutex_exit(&a->a_lock);
}

/*
 * Wait for the agent's thread (which must have been asked to exit with
 * agent_stop()) to exit.
 */
void
agent_wait(agent_t *a)
{
	thread_t tid = a->a_tid;

	VERIFY(!IS_AGENT_THREAD(a));

	if (tid == 0)
		return;

	VERIFY0(thr_join(tid, NULL, NULL));
	a->a_tid = 0;
}

/*
 * Called by the agent's thread as it exits during an orderly shutdown.
 */
static void
agent_send_shutdown(agent_t *a)
{
	ASSERT(MUTEX_HELD(&a->a_lock));
	ASSERT(IS_AGENT_THREAD(a));

	switch (a->a_tx.tx_state) {
	case TX_IDLE:
	case TX_INFO_FRAME:
		/*
		 * The tx state machine only leaves TX_LLDP_INITIALIZE when
		 * the port is enabled and the agent is transmitting.
		 */
		if (!a->a_port_enabled)
			break;

		log_info(a->a_log, "sending shutdown LLDPDU", LOG_T_END);
		tx_send(a, true);
		break;
	default:
		break;
	}
}

void
agent_destroy(agent_t *a)
{
	agent_stop(a, false);
	agent_wait(a);

	if (a->a_dlh != NULL) {
		cancel_fd(dlpi_fd(a->a_dlh));
		dlpi_close(a->a_dlh);
		a->a_dlh = NULL;
	}

	/*
	 * Free the neighbors (and any in-flight neighbor) first; their
	 * rxInfoAge timers are attached to the agent's clock.
	 */
	if (a->a_neighbors != NULL) {
		void		*cookie = NULL;
		neighbor_t	*nb;

		while ((nb = uu_list_teardown(a->a_neighbors,
		    &cookie)) != NULL) {
			neighbor_free(nb);
		}
	}
	neighbor_free(a->a_rx.rx_neighbor);
	a->a_rx.rx_neighbor = NULL;
	a->a_rx.rx_curr_neighbor = NULL;

	lldp_timer_fini(&a->a_notify_timer);
	ttr_fini(&a->a_ttr);
	tx_fini(&a->a_tx);
	rx_fini(&a->a_rx);
	lldp_clock_fini(&a->a_clk);
	config_agent_cfg_free(&a->a_cfg);
	free(a->a_port_desc);
	free(a->a_name);
	free(a->a_linkname);
	if (a->a_neighbors != NULL)
		uu_list_destroy(a->a_neighbors);
	VERIFY0(cond_destroy(&a->a_release_cv));
	VERIFY0(cond_destroy(&a->a_cv));
	VERIFY0(mutex_destroy(&a->a_lock));
	umem_free(a, sizeof (*a));
}

/*
 * Replace the SMF-configurable portion of an agent's configuration with
 * that of cfg. Values derived from the system rather than from SMF (topo
 * information, MTU) are retained, and the port id is rebuilt. The agent
 * takes ownership of any memory referenced by cfg, so the caller must not
 * use or free it after this returns.
 */
void
agent_set_cfg(agent_t *a, agent_cfg_t *cfg)
{
	VERIFY(!IS_AGENT_THREAD(a));

	agent_cfg_t	old;
	agent_cfg_t	*cur = &a->a_cfg;

	mutex_enter(&a->a_lock);

	old = *cur;

	/* Carry over the values that don't come from SMF */
	cfg->ac_label = old.ac_label;
	cfg->ac_devname = old.ac_devname;
	cfg->ac_portnum = old.ac_portnum;
	cfg->ac_has_portnum = old.ac_has_portnum;
	cfg->ac_mtu = old.ac_mtu;
	old.ac_label = old.ac_devname = NULL;

	*cur = *cfg;

	/*
	 * If txCreditMax was lowered, don't let the current credit exceed
	 * the new maximum (tx_add_credit() only stops at exactly the max).
	 */
	if (a->a_ttr.ttr_tx_credit > cur->ac_tx_credit_max)
		a->a_ttr.ttr_tx_credit = cur->ac_tx_credit_max;

	/* The port id or its source, or the chassis id, may have changed */
	agent_port_update(a, true);
	agent_chassis_update(a, true);

	if (old.ac_status != cur->ac_status) {
		log_info(a->a_log, "agent admin status change",
		    LOG_T_STRING, "old_status",
		    lldp_admin_status_str(old.ac_status),
		    LOG_T_STRING, "new_status",
		    lldp_admin_status_str(cur->ac_status),
		    LOG_T_END);
	}

	/* What we advertise may have changed, so (re)send our info */
	a->a_local_changes = true;
	VERIFY0(cond_signal(&a->a_cv));

	mutex_exit(&a->a_lock);

	config_agent_cfg_free(&old);

	/* The agent may have been enabled or disabled */
	agent_port_sync(a);
}

void
agent_set_status(agent_t *a, lldp_admin_status_t status)
{
	VERIFY(!IS_AGENT_THREAD(a));

	lldp_admin_status_t old_status;

	switch (status) {
	case LLDP_LINK_DISABLED:
	case LLDP_LINK_RX:
	case LLDP_LINK_TX:
	case LLDP_LINK_TXRX:
		break;
	default:
		panic("invalid admin status");
	}

	mutex_enter(&a->a_lock);
	old_status = a->a_cfg.ac_status;
	a->a_cfg.ac_status = status;
	VERIFY0(cond_signal(&a->a_cv));
	log_info(a->a_log, "agent admin status change",
	    LOG_T_STRING, "old_status", lldp_admin_status_str(old_status),
	    LOG_T_STRING, "new_status", lldp_admin_status_str(status),
	    LOG_T_END);
	mutex_exit(&a->a_lock);

	agent_port_sync(a);
}

lldp_admin_status_t
agent_get_status(agent_t *a)
{
	VERIFY(!IS_AGENT_THREAD(a));

	lldp_admin_status_t status;

	mutex_enter(&a->a_lock);
	status = admin_status(a);
	mutex_exit(&a->a_lock);

	return (status);
}

void
agent_local_change(agent_t *a)
{
	VERIFY(!IS_AGENT_THREAD(a));

	mutex_enter(&a->a_lock);
	a->a_local_changes = true;
	VERIFY0(cond_signal(&a->a_cv));
	mutex_exit(&a->a_lock);
}

size_t
agent_num_neighbors(agent_t *a)
{
	size_t n;

	VERIFY(!IS_AGENT_THREAD(a));

	mutex_enter(&a->a_lock);
	n = uu_list_numnodes(a->a_neighbors);
	mutex_exit(&a->a_lock);
	return (n);
}

static void *
agent_thread(void *arg)
{
	agent_t		*a = arg;
	int		ret;
	bool		run_tx, run_rx, run_ttr;
	timestruc_t	rel;

	log = a->a_log;

	mutex_enter(&a->a_lock);

	VERIFY0(pthread_setname_np(pthread_self(), a->a_name));

	run_tx = tx_machine(a);
	run_rx = rx_machine(a);
	run_ttr = ttr_machine(a);

	lldp_clock_start(&a->a_clk);
	while (!a->a_exit) {
		/*
		 * Run each state machine until they are 'idle' -- i.e.
		 * there are no conditions present to allow the state
		 * machines to transition to a new state.
		 */
		do {
			if (run_tx)
				run_tx = tx_machine(a);
			if (run_rx)
				run_rx = rx_machine(a);
			if (run_ttr)
				run_ttr = ttr_machine(a);
		} while (run_tx || run_rx || run_ttr);

		/*
		 * Wait for an external trigger (via cv) or for the clock
		 * to tick, then recheck for any state transitions.
		 *
		 * We wait using a relative timeout computed from the clock's
		 * monotonic deadline, so changes to the system time don't
		 * affect us. Whatever woke us (timeout, signal, or a
		 * spurious wakeup), lldp_clock_advance() processes any
		 * ticks that are due.
		 */
		while (!run_tx && !run_rx && !run_ttr) {
			/*
			 * The main thread wants to close the link. This is
			 * checked once the state machines are idle, so that
			 * if the agent was just disabled, the tx state
			 * machine has already sent its shutdown LLDPDU.
			 */
			if (a->a_release) {
				agent_release_port(a);
				run_tx = tx_next_state(&a->a_tx);
				run_rx = rx_next_state(a);
				run_ttr = ttr_next_state(&a->a_ttr);
				continue;
			}

			lldp_clock_reltime(&a->a_clk, &rel);
			ret = cond_reltimedwait(&a->a_cv, &a->a_lock, &rel);
			VERIFY(ret == 0 || ret == ETIME || ret == EINTR);

			if (a->a_exit)
				break;

			/*
			 * Before anything is sent with a new port or chassis
			 * id, tell neighbors to discard what we sent with the
			 * old one.
			 */
			agent_port_switch(a);

			(void) lldp_clock_advance(&a->a_clk);

			/* An event held back by the notification interval */
			if (a->a_notify_expired) {
				a->a_notify_expired = false;
				agent_notify(a);
			}

			run_tx = tx_next_state(&a->a_tx);
			run_rx = rx_next_state(a);
			run_ttr = ttr_next_state(&a->a_ttr);
		}
	}

	if (a->a_send_shutdown)
		agent_send_shutdown(a);

	mutex_exit(&a->a_lock);
	return (a);
}

static uint16_t
tx_ttl(const agent_t *a)
{
	const agent_cfg_t *cfg = &a->a_cfg;
	uint32_t val = cfg->ac_tx_interval * cfg->ac_tx_hold + 1;
	return (MIN(UINT16_MAX, val));
}

static void
tx_init(agent_t *a)
{
	tx_t *tx = &a->a_tx;

	TRACE_ENTER(a->a_log);

	(void) log_child(a->a_log, &tx->tx_log,
	    LOG_T_STRING, "state_machine", "tx",
	    LOG_T_END);

	lldp_timer_init(&a->a_clk, &tx->tx_shutdown, "txShutdownWhile", tx,
	    tx->tx_log, NULL, NULL);
	tx->tx_state = TX_BEGIN;

	TRACE_RETURN(a->a_log);
}

static void
tx_fini(tx_t *tx)
{
	lldp_timer_fini(&tx->tx_shutdown);
	log_fini(tx->tx_log);
}

static bool
tx_machine(agent_t *a)
{
	tx_t	*tx = &a->a_tx;

	TRACE_ENTER(tx->tx_log);

	log_debug(tx->tx_log, "state machine running",
	    LOG_T_STRING, "state", tx_statestr(tx->tx_state),
	    LOG_T_END);

	switch (tx->tx_state) {
	case TX_LLDP_INITIALIZE:
		tx_initialize(a);
		lldp_timer_set(&tx->tx_shutdown, 0);
		break;
	case TX_IDLE:
		log_trace(tx->tx_log, "set tx_ttl",
		    LOG_T_UINT32, "tx_ttl", (uint32_t)tx->tx_ttl,
		    LOG_T_END);
		tx->tx_ttl = tx_ttl(a);
		break;
	case TX_SHUTDOWN_FRAME:
		tx_send(a, true);
		lldp_timer_set(&tx->tx_shutdown, a->a_cfg.ac_reinit_delay);
		break;
	case TX_INFO_FRAME:
		tx_send(a, false);
		if (dec(&a->a_ttr.ttr_tx_credit)) {
			uint32_t credit = a->a_ttr.ttr_tx_credit;

			log_trace(tx->tx_log, "dec(tx_credit)",
			    LOG_T_UINT32, "tx_credit", credit,
			    LOG_T_END);
		}
		tx->tx_now = false;
		break;
	}

	bool next = tx_next_state(tx);

	TRACE_RETURN(tx->tx_log);
	return (next);
}

static bool
tx_next_state(tx_t *tx)
{
	agent_t *a = __containerof(tx, agent_t, a_tx);
	tx_state_t next = tx->tx_state;

	TRACE_ENTER(tx->tx_log);

	if (!a->a_port_enabled) {
		next = TX_LLDP_INITIALIZE;
		goto done;
	}

	switch (tx->tx_state) {
	case TX_LLDP_INITIALIZE:
		if (admin_status(a) == LLDP_LINK_TX ||
		    admin_status(a) == LLDP_LINK_TXRX) {
			next = TX_IDLE;
			break;
		}
		break;
	case TX_IDLE:
		if (admin_status(a) == LLDP_LINK_DISABLED ||
		    admin_status(a) == LLDP_LINK_RX) {
			next = TX_SHUTDOWN_FRAME;
			break;
		}

		if (tx->tx_now && a->a_ttr.ttr_tx_credit > 0) {
			next = TX_INFO_FRAME;
			break;
		}
		break;
	case TX_SHUTDOWN_FRAME:
		if (lldp_timer_val(&tx->tx_shutdown) == 0) {
			next = TX_LLDP_INITIALIZE;
			break;
		}
		break;
	case TX_INFO_FRAME:
		next = TX_IDLE;
		break;
	default:
		panic("invalid state");
	}

done:
	if (tx->tx_state == next) {
		TRACE_RETURN(tx->tx_log);
		return (false);
	}

	log_debug(tx->tx_log, "state transition",
	    LOG_T_STRING, "oldstate", tx_statestr(tx->tx_state),
	    LOG_T_STRING, "newstate", tx_statestr(next),
	    LOG_T_END);

	tx->tx_state = next;

	TRACE_RETURN(tx->tx_log);
	return (true);
}

static void
rx_init(agent_t *a)
{
	rx_t *rx = &a->a_rx;

	(void) memset(rx, '\0', sizeof (*rx));

	(void) log_child(a->a_log, &rx->rx_log,
	    LOG_T_STRING, "state_machine", "rx",
	    LOG_T_END);

	lldp_timer_init(&a->a_clk, &rx->rx_too_many_neighbors_timer,
	    "tooManyNeighborsTimer", rx, rx->rx_log, NULL, NULL);
	rx->rx_buf = NULL;
	rx->rx_buf_size = 0;
	rx->rx_qhead = rx->rx_qcount = 0;
	rx->rx_state = RX_BEGIN;
}

static inline bool
rx_frame_pending(const rx_t *rx)
{
	return (rx->rx_qcount > 0);
}

/*
 * Remove the oldest frame from the receive queue, transferring ownership
 * of its data to *pdu.
 */
static void
rx_dequeue(rx_t *rx, rx_pdu_t *pdu)
{
	VERIFY3U(rx->rx_qcount, >, 0);

	*pdu = rx->rx_queue[rx->rx_qhead];
	(void) memset(&rx->rx_queue[rx->rx_qhead], '\0', sizeof (*pdu));
	rx->rx_qhead = (rx->rx_qhead + 1) % RX_QUEUE_LEN;
	rx->rx_qcount--;
}

static void
rx_pdu_free(rx_pdu_t *pdu)
{
	if (pdu->rp_data != NULL)
		umem_free(pdu->rp_data, pdu->rp_len);
	(void) memset(pdu, '\0', sizeof (*pdu));
}

/* Discard any received frames that haven't been processed */
static void
rx_queue_flush(rx_t *rx)
{
	rx_pdu_t pdu;

	while (rx_frame_pending(rx)) {
		rx_dequeue(rx, &pdu);
		rx_pdu_free(&pdu);
	}
}

static void
rx_fini(rx_t *rx)
{
	lldp_timer_fini(&rx->rx_too_many_neighbors_timer);
	rx_queue_flush(rx);
	if (rx->rx_buf != NULL)
		umem_free(rx->rx_buf, rx->rx_buf_size);
	rx->rx_buf = NULL;
	rx->rx_buf_size = 0;
	log_fini(rx->rx_log);
}

static bool
rx_next_state(agent_t *a)
{
	rx_t		*rx = &a->a_rx;
	rx_state_t	next = rx->rx_state;

	if (!rx->rx_info_age && !a->a_port_enabled) {
		next = LLDP_WAIT_PORT_OPERATIONAL;
		goto done;
	}

	switch (rx->rx_state) {
	case LLDP_WAIT_PORT_OPERATIONAL:
		if (rx->rx_info_age) {
			next = DELETE_AGED_INFO;
			break;
		}

		if (a->a_port_enabled) {
			next = RX_LLDP_INITIALIZE;
			break;
		}
		break;
	case DELETE_AGED_INFO:
		next = LLDP_WAIT_PORT_OPERATIONAL;
		break;
	case RX_LLDP_INITIALIZE:
		if (admin_status(a) == LLDP_LINK_RX ||
		    admin_status(a) == LLDP_LINK_TXRX) {
			next = RX_WAIT_FOR_FRAME;
			break;
		}
		break;
	case RX_WAIT_FOR_FRAME:
		if (rx->rx_info_age) {
			next = DELETE_INFO;
			break;
		}

		if (rx_frame_pending(rx)) {
			next = RX_FRAME;
			break;
		}

		if (admin_status(a) == LLDP_LINK_DISABLED ||
		    admin_status(a) == LLDP_LINK_TX) {
			next = RX_LLDP_INITIALIZE;
			break;
		}
		break;
	case RX_FRAME:
		/*
		 * A bad frame doesn't produce a valid rx_ttl, so check for it
		 * first rather than act on a stale TTL.
		 */
		if (rx->rx_bad_frame) {
			next = RX_WAIT_FOR_FRAME;
			break;
		}

		if (rx->rx_ttl == 0) {
			next = DELETE_INFO;
			break;
		}

		if (rx->rx_changes) {
			next = UPDATE_INFO;
			break;
		}

		next = RX_WAIT_FOR_FRAME;
		break;
	case DELETE_INFO:
		next = RX_WAIT_FOR_FRAME;
		break;
	case UPDATE_INFO:
		next = RX_WAIT_FOR_FRAME;
		break;
	default:
		panic("invalid state");
	}

done:
	if (rx->rx_state == next) {
		TRACE_RETURN(rx->rx_log);
		return (false);
	}

	log_debug(rx->rx_log, "state transition",
	    LOG_T_STRING, "oldstate", rx_statestr(rx->rx_state),
	    LOG_T_STRING, "newstate", rx_statestr(next),
	    LOG_T_END);

	rx->rx_state = next;
	return (true);
}

static bool
rx_machine(agent_t *a)
{
	rx_t *rx = &a->a_rx;

	TRACE_ENTER(rx->rx_log);

	log_debug(rx->rx_log, "state machine running",
	    LOG_T_STRING, "state", rx_statestr(rx->rx_state),
	    LOG_T_END);

	switch (rx->rx_state) {
	case LLDP_WAIT_PORT_OPERATIONAL:
		/* Abandon any frame that was being processed */
		neighbor_free(rx->rx_neighbor);
		rx->rx_neighbor = NULL;
		rx->rx_curr_neighbor = NULL;
		break;
	case DELETE_AGED_INFO:
		if (delete_objects(a) > 0)
			something_changed_remote(a);
		rx->rx_info_age = false;
		break;
	case RX_LLDP_INITIALIZE:
		/* rx_init_lldp() also discards any queued frames */
		rx_init_lldp(a);
		break;
	case RX_WAIT_FOR_FRAME:
		rx->rx_bad_frame = false;
		rx->rx_info_age = false;
		break;
	case RX_FRAME:
		rx->rx_changes = false;
		rx_process_frame(a);
		break;
	case DELETE_INFO:
		if (delete_objects(a) > 0)
			something_changed_remote(a);
		break;
	case UPDATE_INFO:
		update_objects(a);
		something_changed_remote(a);
		break;
	}

	bool next = rx_next_state(a);

	TRACE_RETURN(rx->rx_log);
	return (next);
}

/*
 * The ttr machine goes TX_TIMER_IDLE -> TX_TICK -> TX_TIMER_IDLE on every
 * clock tick (once a second). Those transitions are routine, so they (and
 * running the machine in those states, which does nothing of note) aren't
 * logged.
 */
static inline bool
ttr_is_tick(ttr_state_t from, ttr_state_t to)
{
	return ((from == TX_TIMER_IDLE && to == TX_TICK) ||
	    (from == TX_TICK && to == TX_TIMER_IDLE));
}

static void
ttr_init(agent_t *a)
{
	ttr_t *ttr = &a->a_ttr;

	(void) log_child(a->a_log, &ttr->ttr_log,
	    LOG_T_STRING, "state_machine", "ttr",
	    LOG_T_END);
	/*
	 * txTTR has no flag: when it expires, the ttr state machine goes
	 * through TX_TIMER_EXPIRES to SIGNAL_TX, which sets tx_now (and
	 * reloads the timer). Having the timer also set tx_now would
	 * trigger a second transmission.
	 */
	lldp_timer_init(&a->a_clk, &ttr->ttr_timer, "txTTR", ttr, ttr->ttr_log,
	    NULL, NULL);
	ttr->ttr_state = TTR_BEGIN;
}

static void
ttr_fini(ttr_t *ttr)
{
	lldp_timer_fini(&ttr->ttr_timer);
	log_fini(ttr->ttr_log);
}

static bool
ttr_next_state(ttr_t *ttr)
{
	agent_t *a = __containerof(ttr, agent_t, a_ttr);
	ttr_state_t next = ttr->ttr_state;

	if (!a->a_port_enabled || admin_status(a) == LLDP_LINK_DISABLED ||
	    admin_status(a) == LLDP_LINK_RX) {
		next = TX_TIMER_INITIALIZE;
		goto done;
	}

	switch (ttr->ttr_state) {
	case TX_TIMER_INITIALIZE:
		if (admin_status(a) == LLDP_LINK_TX ||
		    admin_status(a) == LLDP_LINK_TXRX) {
			next = TX_TIMER_IDLE;
			break;
		}
		break;
	case TX_TIMER_IDLE:
		if (a->a_local_changes) {
			next = SIGNAL_TX;
			break;
		}

		if (lldp_timer_val(&ttr->ttr_timer) == 0) {
			next = TX_TIMER_EXPIRES;
			break;
		}

		if (a->a_new_neighbor) {
			next = TX_FAST_START;
			break;
		}

		if (ttr->ttr_tick) {
			next = TX_TICK;
			break;
		}
		break;
	case TX_TIMER_EXPIRES:
		next = SIGNAL_TX;
		break;
	case TX_TICK:
		next = TX_TIMER_IDLE;
		break;
	case SIGNAL_TX:
		next = TX_TIMER_IDLE;
		break;
	case TX_FAST_START:
		next = TX_TIMER_EXPIRES;
		break;
	default:
		panic("invalid state");
	}

done:
	if (ttr->ttr_state == next) {
		TRACE_RETURN(ttr->ttr_log);
		return (false);
	}

	if (!ttr_is_tick(ttr->ttr_state, next)) {
		log_debug(ttr->ttr_log, "state transition",
		    LOG_T_STRING, "oldstate", ttr_statestr(ttr->ttr_state),
		    LOG_T_STRING, "newstate", ttr_statestr(next),
		    LOG_T_END);
	}

	ttr->ttr_state = next;

	return (true);
}

static bool
ttr_machine(agent_t *a)
{
	ttr_t *ttr = &a->a_ttr;

	if (ttr->ttr_state != TX_TICK && ttr->ttr_state != TX_TIMER_IDLE) {
		log_debug(ttr->ttr_log, "state machine running",
		    LOG_T_STRING, "state", ttr_statestr(ttr->ttr_state),
		    LOG_T_END);
	}

	switch (ttr->ttr_state) {
	case TX_TIMER_INITIALIZE:
		lldp_timer_set(&ttr->ttr_timer, 0);
		ttr->ttr_tick = false;
		ttr->ttr_tx_fast = 0;
		ttr->ttr_tx_credit = a->a_cfg.ac_tx_credit_max;
		a->a_tx.tx_now = false;
		a->a_new_neighbor = false;
		break;
	case TX_TIMER_IDLE:
		break;
	case TX_TICK:
		ttr->ttr_tick = false;
		tx_add_credit(a);
		break;
	case TX_TIMER_EXPIRES:
		if (dec(&ttr->ttr_tx_fast)) {
			log_trace(ttr->ttr_log, "decremented tx_fast",
			    LOG_T_UINT32, "tx_fast", (uint32_t)ttr->ttr_tx_fast,
			    LOG_T_END);
		}
		break;
	case SIGNAL_TX:
		a->a_tx.tx_now = true;
		a->a_local_changes = false;
		/*
		 * 802.1AB 9.2.9: while fast transmission is active (txFast > 0)
		 * use msgFastTx, otherwise msgTxInterval.
		 */
		lldp_timer_set(&ttr->ttr_timer, ttr->ttr_tx_fast > 0 ?
		    a->a_cfg.ac_tx_fast_msg : a->a_cfg.ac_tx_interval);
		break;
	case TX_FAST_START:
		a->a_new_neighbor = false;
		if (ttr->ttr_tx_fast == 0)
			ttr->ttr_tx_fast = a->a_cfg.ac_tx_fast_init;
		break;
	}

	return (ttr_next_state(ttr));
}

static void
tx_initialize(agent_t *a)
{
	/* TODO */
}

static void
rx_init_lldp(agent_t *a)
{
	rx_t		*rx = &a->a_rx;
	void		*cookie = NULL;
	neighbor_t	*nb;
	uint32_t	count = 0;

	rx_queue_flush(rx);

	rx->rx_too_many_neighbors = false;
	lldp_timer_set(&rx->rx_too_many_neighbors_timer, 0);

	neighbor_free(rx->rx_neighbor);
	rx->rx_neighbor = NULL;
	rx->rx_curr_neighbor = NULL;

	/* E.g. the link came back up: start afresh */
	while ((nb = uu_list_teardown(a->a_neighbors, &cookie)) != NULL) {
		neighbor_free(nb);
		a->a_stats.las_rem_deletes++;
		count++;
	}

	if (count > 0) {
		log_info(rx->rx_log, "discarded neighbors",
		    LOG_T_UINT32, "count", count,
		    LOG_T_END);
		something_changed_remote(a);
	}
}

/*
 * Add the newly received neighbor information (rx_neighbor) to the agent's
 * neighbor list, replacing any existing information from the same MSAP
 * (rx_curr_neighbor).
 */
static void
update_objects(agent_t *a)
{
	rx_t		*rx = &a->a_rx;
	neighbor_t	*old_nb = rx->rx_curr_neighbor;
	neighbor_t	*nb = rx->rx_neighbor;
	uu_list_index_t	idx;

	VERIFY3P(nb, !=, NULL);
	ASSERT3P(old_nb, !=, nb);
	ASSERT(old_nb == NULL || !neighbor_same(old_nb, nb));

	if (old_nb != NULL) {
		char changed[256];

		/* What the neighbor now says differently */
		neighbor_diff(old_nb, nb, changed, sizeof (changed));
		log_info(rx->rx_log, "neighbor changed",
		    LOG_T_CHASSIS, "chassis",
		    tlv_list_get(&nb->nb_core_tlvs, NB_TLV_CHASSIS),
		    LOG_T_PORT, "port",
		    tlv_list_get(&nb->nb_core_tlvs, NB_TLV_PORT),
		    LOG_T_STRING, "changed", changed,
		    LOG_T_END);

		uu_list_remove(a->a_neighbors, old_nb);
		neighbor_free(old_nb);
		a->a_stats.las_rem_updates++;
	} else {
		a->a_stats.las_rem_inserts++;
	}

	lldp_timer_init(&a->a_clk, &nb->nb_timer, "rxInfoAge", nb,
	    rx->rx_log, "rxInfoAge", &rx->rx_info_age);
	lldp_timer_set(&nb->nb_timer, rx->rx_ttl);

	/*
	 * Look up the insertion point now rather than reuse the index from
	 * rx_process_frame(); removing old_nb above invalidates it.
	 */
	VERIFY3P(uu_list_find(a->a_neighbors, nb, NULL, &idx), ==, NULL);
	uu_list_insert(a->a_neighbors, nb, idx);

	if (old_nb == NULL) {
		log_info(rx->rx_log, "new neighbor",
		    LOG_T_CHASSIS, "chassis",
		    tlv_list_get(&nb->nb_core_tlvs, NB_TLV_CHASSIS),
		    LOG_T_PORT, "port",
		    tlv_list_get(&nb->nb_core_tlvs, NB_TLV_PORT),
		    LOG_T_UINT32, "ttl", (uint32_t)nb->nb_ttl,
		    LOG_T_END);

		/* 802.1AB 9.2.7.7.4: trigger fast transmission */
		a->a_new_neighbor = true;
	}

	rx->rx_neighbor = NULL;
	rx->rx_curr_neighbor = NULL;
}

/* Returns the number of neighbors deleted */
static uint32_t
delete_objects(agent_t *a)
{
	neighbor_t	*nb;
	uu_list_walk_t	*wk;
	log_t		*l = a->a_rx.rx_log;
	uint32_t	count, deleted = 0;

	/*
	 * A shutdown PDU (TTL 0) for a known MSAP: rx_process_frame() leaves
	 * the matching neighbor in rx_curr_neighbor.
	 */
	nb = a->a_rx.rx_curr_neighbor;
	if (nb != NULL) {
		log_info(l, "neighbor shut down",
		    LOG_T_CHASSIS, "chassis",
		    tlv_list_get(&nb->nb_core_tlvs, NB_TLV_CHASSIS),
		    LOG_T_PORT, "port",
		    tlv_list_get(&nb->nb_core_tlvs, NB_TLV_PORT),
		    LOG_T_END);

		uu_list_remove(a->a_neighbors, nb);
		neighbor_free(nb);
		a->a_rx.rx_curr_neighbor = NULL;
		a->a_stats.las_rem_deletes++;
		deleted++;
	}

	log_debug(l, "ageing out neighbors", LOG_T_END);

	wk = xuu_list_walk_start(a->a_neighbors, UU_WALK_ROBUST);
	if (wk == NULL) {
		/* This should be the only reason we fail */
		VERIFY3U(uu_error(), ==, UU_ERROR_NO_MEMORY);
		nomem();
	}

	count = 0;
	while ((nb = uu_list_walk_next(wk)) != NULL) {
		if (lldp_timer_val(&nb->nb_timer) > 0)
			continue;

		log_info(l, "ageing out neighbor",
		    LOG_T_CHASSIS, "chassis",
		    tlv_list_get(&nb->nb_core_tlvs, NB_TLV_CHASSIS),
		    LOG_T_PORT, "port",
		    tlv_list_get(&nb->nb_core_tlvs, NB_TLV_PORT),
		    LOG_T_END);

		uu_list_remove(a->a_neighbors, nb);
		neighbor_free(nb);
		a->a_stats.las_ageouts++;
		a->a_stats.las_rem_deletes++;
		count++;
	}

	if (count > 0) {
		log_info(l, "ageing out complete",
		    LOG_T_UINT32, "num_aged", count,
		    LOG_T_END);
	}

	uu_list_walk_end(wk);
	return (deleted + count);
}

void
something_changed_local(agent_t *a, bool locked)
{
	VERIFY(!IS_AGENT_THREAD(a));

	if (!locked)
		mutex_enter(&a->a_lock);

	a->a_local_changes = true;
	VERIFY0(cond_signal(&a->a_cv));

	if (!locked)
		mutex_exit(&a->a_lock);
}

/*
 * The agent's neighbors (its remote systems data) have changed
 * (somethingChangedRemote in 802.1AB). Record when, wake anyone waiting for
 * a change, and (rate limited) publish an event.
 */
static void
something_changed_remote(agent_t *a)
{
	ASSERT(MUTEX_HELD(&a->a_lock));

	a->a_rem_change = gethrtime();
	notify_change();

	if (a->a_cfg.ac_notify) {
		a->a_notify_pending = true;
		agent_notify(a);
	}
}

/*
 * Publish a change event if one is pending, unless one was published
 * within the last notification_interval seconds (a_notify_timer is still
 * running). In that case, it's published when the timer expires
 * (a_notify_expired), so every change is covered by an event that follows
 * it, but there's at most one event per interval (as for
 * lldpV2NotificationInterval).
 */
static void
agent_notify(agent_t *a)
{
	ASSERT(MUTEX_HELD(&a->a_lock));

	if (!a->a_notify_pending || lldp_timer_val(&a->a_notify_timer) > 0)
		return;

	a->a_notify_pending = false;
	if (!a->a_cfg.ac_notify)
		return;

	notify_publish(a->a_log, a->a_name, a->a_linkid,
	    MIN(uu_list_numnodes(a->a_neighbors), UINT32_MAX), &a->a_stats);
	lldp_timer_set(&a->a_notify_timer, a->a_cfg.ac_notify_interval);
}

static void
port_set(lldp_port_t *p, lldp_port_type_t type, const void *id, size_t len)
{
	(void) memset(p, '\0', sizeof (*p));
	p->llp_type = type;
	p->llp_len = MIN(len, sizeof (p->llp_id));
	(void) memcpy(p->llp_id, id, p->llp_len);
}

static bool
port_same(const lldp_port_t *l, const lldp_port_t *r)
{
	return (l->llp_type == r->llp_type && l->llp_len == r->llp_len &&
	    memcmp(l->llp_id, r->llp_id, l->llp_len) == 0);
}

static void
desc_add(char *buf, size_t buflen, const char *s)
{
	if (s == NULL || *s == '\0')
		return;
	if (*buf != '\0')
		(void) strlcat(buf, ", ", buflen);
	(void) strlcat(buf, s, buflen);
}

/*
 * Build the port id for the agent's configured port id source, falling back
 * to the datalink name if the source isn't available, and the default port
 * description: what we know that identifies the port (its datalink name,
 * topo label, and device description), less what the port id carries.
 */
static void
agent_port_build(agent_t *a, lldp_port_t *port, char **descp)
{
	const agent_cfg_t	*cfg = &a->a_cfg;
	lldp_port_id_src_t	src = cfg->ac_port_id_src;
	const char		*why = NULL;
	char			desc[LLDP_PORT_DESC_MAX + 1] = "";
	size_t			len;

	ASSERT(MUTEX_HELD(&a->a_lock));

	switch (src) {
	case LLDP_PORT_ID_SRC_IFNAME:
		break;
	case LLDP_PORT_ID_SRC_HWNAME:
		port_set(port, LLDP_PORT_IFNAME, a->a_name, strlen(a->a_name));
		break;
	case LLDP_PORT_ID_SRC_MACADDR:
		if (a->a_macaddrlen == 0) {
			why = "link has no MAC address";
			break;
		}
		port_set(port, LLDP_PORT_MACADDR, a->a_macaddr,
		    a->a_macaddrlen);
		break;
	case LLDP_PORT_ID_SRC_LABEL:
		if (cfg->ac_label == NULL || *cfg->ac_label == '\0') {
			why = "port has no topo label";
			break;
		}
		port_set(port, LLDP_PORT_LOCAL, cfg->ac_label,
		    strlen(cfg->ac_label));
		break;
	case LLDP_PORT_ID_SRC_LOCAL:
		if (cfg->ac_port_id == NULL || *cfg->ac_port_id == '\0') {
			why = "port_id property is not set";
			break;
		}
		port_set(port, LLDP_PORT_LOCAL, cfg->ac_port_id,
		    strlen(cfg->ac_port_id));
		break;
	}

	if (why != NULL) {
		log_warn(a->a_log, "port id type unavailable; using the "
		    "datalink name",
		    LOG_T_STRING, "port_id_type",
		    lldp_prop_name(LLDP_PROP_PORT_ID_TYPE, src),
		    LOG_T_STRING, "reason", why,
		    LOG_T_END);
		src = LLDP_PORT_ID_SRC_IFNAME;
	}

	if (src == LLDP_PORT_ID_SRC_IFNAME) {
		port_set(port, LLDP_PORT_IFNAME, a->a_linkname,
		    strlen(a->a_linkname));
	}

	len = (src == LLDP_PORT_ID_SRC_LOCAL) ? strlen(cfg->ac_port_id) :
	    (src == LLDP_PORT_ID_SRC_LABEL) ? strlen(cfg->ac_label) : 0;
	if (len > LLDP_PORT_MAX) {
		log_warn(a->a_log, "port id is too long; truncating",
		    LOG_T_UINT32, "len", (uint32_t)len,
		    LOG_T_UINT32, "max", LLDP_PORT_MAX,
		    LOG_T_END);
	}

	/*
	 * The datalink name is omitted if the port id is the datalink name,
	 * or the hardware name of a link that hasn't been renamed.
	 */
	if (src != LLDP_PORT_ID_SRC_IFNAME && (src != LLDP_PORT_ID_SRC_HWNAME ||
	    strcmp(a->a_name, a->a_linkname) != 0)) {
		desc_add(desc, sizeof (desc), a->a_linkname);
	}
	if (src != LLDP_PORT_ID_SRC_LABEL)
		desc_add(desc, sizeof (desc), cfg->ac_label);
	desc_add(desc, sizeof (desc), cfg->ac_devname);

	*descp = xstrdup(desc);
}

/*
 * (Re)build the agent's port id and default port description. If the port
 * id changes and staged is set (the agent's thread is running), the new id
 * is staged for the agent's thread to switch to (see agent_port_switch());
 * otherwise it takes effect immediately. The caller must signal the agent
 * (e.g. via a local change) for a staged change to be noticed.
 */
static void
agent_port_update(agent_t *a, bool staged)
{
	lldp_port_t	port;
	const lldp_port_t *target;
	char		*desc;
	char		oldstr[LLDP_PORT_MAX * 3 + 64];
	char		newstr[LLDP_PORT_MAX * 3 + 64];
	char		typestr[LLDP_TYPESTR_LEN];

	ASSERT(MUTEX_HELD(&a->a_lock));

	agent_port_build(a, &port, &desc);

	free(a->a_port_desc);
	a->a_port_desc = desc;

	/* What we're advertising, or are about to */
	target = a->a_port_change ? &a->a_new_port : &a->a_port;
	if (port_same(&port, target))
		return;

	(void) lldp_port_str(&a->a_port, oldstr, sizeof (oldstr));
	(void) lldp_port_str(&port, newstr, sizeof (newstr));

	if (!staged || a->a_port.llp_len == 0) {
		a->a_port = port;
		a->a_port_change = false;
		log_info(a->a_log, "port id",
		    LOG_T_STRING, "port_id", newstr,
		    LOG_T_STRING, "port_id_type",
		    lldp_port_typestr(port.llp_type, typestr, sizeof (typestr)),
		    LOG_T_END);
		return;
	}

	if (port_same(&port, &a->a_port)) {
		/* Changed back before the agent switched */
		a->a_port_change = false;
		return;
	}

	log_info(a->a_log, "port id changing",
	    LOG_T_STRING, "old_port_id", oldstr,
	    LOG_T_STRING, "new_port_id", newstr,
	    LOG_T_STRING, "port_id_type",
	    lldp_port_typestr(port.llp_type, typestr, sizeof (typestr)),
	    LOG_T_END);

	a->a_new_port = port;
	a->a_port_change = true;
}

static bool
chassis_same(const lldp_chassis_t *l, const lldp_chassis_t *r)
{
	return (l->llc_type == r->llc_type && l->llc_len == r->llc_len &&
	    memcmp(l->llc_id, r->llc_id, l->llc_len) == 0);
}

/*
 * Pick up the system's chassis id (lldp_config). As for the port id (see
 * agent_port_update()), if it has changed and staged is set, the new id is
 * staged for the agent's thread to switch to; otherwise it takes effect
 * immediately.
 */
static void
agent_chassis_update(agent_t *a, bool staged)
{
	lldp_chassis_t		chassis;
	const lldp_chassis_t	*target;
	char			oldstr[LLDP_CHASSIS_MAX * 4 + 1];
	char			newstr[LLDP_CHASSIS_MAX * 4 + 1];

	ASSERT(MUTEX_HELD(&a->a_lock));

	mutex_enter(&lldp_config_lock);
	chassis = lldp_config->lcfg_chassis;
	mutex_exit(&lldp_config_lock);

	/* What we're advertising, or are about to */
	target = a->a_chassis_change ? &a->a_new_chassis : &a->a_chassis;
	if (chassis_same(&chassis, target))
		return;

	if (!staged || a->a_chassis.llc_len == 0) {
		a->a_chassis = chassis;
		a->a_chassis_change = false;
		return;
	}

	if (chassis_same(&chassis, &a->a_chassis)) {
		/* Changed back before the agent switched */
		a->a_chassis_change = false;
		return;
	}

	(void) lldp_chassis_str(&a->a_chassis, oldstr, sizeof (oldstr));
	(void) lldp_chassis_str(&chassis, newstr, sizeof (newstr));
	log_info(a->a_log, "chassis id changing",
	    LOG_T_STRING, "old_chassis_id", oldstr,
	    LOG_T_STRING, "new_chassis_id", newstr,
	    LOG_T_END);

	a->a_new_chassis = chassis;
	a->a_chassis_change = true;
}

/*
 * Switch to a staged port id. Our neighbors identify the information we
 * send by our chassis id and port id, so a new port id looks like a new
 * neighbor; first send a shutdown LLDPDU with the old port id so they
 * discard the old information now rather than when it ages out.
 */
static void
agent_port_switch(agent_t *a)
{
	ASSERT(MUTEX_HELD(&a->a_lock));
	ASSERT(IS_AGENT_THREAD(a));

	if (!a->a_port_change && !a->a_chassis_change)
		return;

	/* With the old ids */
	agent_send_shutdown(a);

	if (a->a_port_change)
		a->a_port = a->a_new_port;
	if (a->a_chassis_change)
		a->a_chassis = a->a_new_chassis;
	a->a_port_change = a->a_chassis_change = false;
	a->a_local_changes = true;
}

static bool
tx_frame(dlpi_handle_t dlh, buf_t *b, log_t *l)
{
	int ret;

	VERIFY3U(buf_len(b), >, 0);

	ret = dlpi_send(dlh, lldp_addr, sizeof (lldp_addr), buf_ptr(b),
	    buf_len(b), NULL);
	if (ret != DLPI_SUCCESS)
		log_dlerr(l, "failed to send PDU", ret);

	(void) memset(buf_ptr(b), '\0', buf_len(b));
	return (ret == DLPI_SUCCESS);
}

/*
 * Build and send an LLDPDU (or a shutdown LLDPDU), using a frame sized to
 * the link's current maximum SDU.
 */
static void
tx_send(agent_t *a, bool shutdown)
{
	tx_t	*tx = &a->a_tx;
	size_t	len = agent_max_pdu(a);
	uint8_t	*frame;
	buf_t	b;
	bool	ok;

	ASSERT(MUTEX_HELD(&a->a_lock));

	if (a->a_dlh == NULL) {
		log_debug(tx->tx_log, "link is closed; not sending",
		    LOG_T_BOOLEAN, "shutdown", shutdown,
		    LOG_T_END);
		return;
	}

	if (len == 0) {
		log_error(tx->tx_log, "link has no maximum SDU; not sending",
		    LOG_T_END);
		return;
	}

	frame = umem_zalloc(len, UMEM_NOFAIL);
	buf_init(&b, frame, len);

	ok = shutdown ? make_shutdown_pdu(a, &b) : make_pdu(a, &b);
	if (ok) {
		if (tx_frame(a->a_dlh, &b, tx->tx_log))
			a->a_stats.las_out_frames++;
	} else {
		a->a_stats.las_length_errs++;
		log_error(tx->tx_log, "link's maximum SDU is too small for "
		    "the mandatory TLVs; not sending",
		    LOG_T_UINT32, "max_sdu", (uint32_t)len,
		    LOG_T_BOOLEAN, "shutdown", shutdown,
		    LOG_T_END);
	}

	umem_free(frame, len);
}

static void
tx_add_credit(agent_t *a)
{
	if (a->a_ttr.ttr_tx_credit == a->a_cfg.ac_tx_credit_max)
		return;
	a->a_ttr.ttr_tx_credit++;
}

static void
recv_frame(int fd __unused, void *arg)
{
	agent_t		*a = arg;
	rx_t		*rx = &a->a_rx;
	rx_pdu_t	*pdu;
	uint8_t		src[DLPI_PHYSADDR_MAX] = { 0 };
	dlpi_recvinfo_t	di = { 0 };
	size_t		srclen = sizeof (src);
	size_t		len;
	int		ret;

	/* We should be running outside the agent's thread */
	VERIFY3U(thr_self(), !=, a->a_tid);

	mutex_enter(&a->a_lock);

	/*
	 * agent_port_close() dissociates the handle before closing it, which
	 * also discards any event that's pending for it, so this shouldn't
	 * happen; but if it did, there's nothing to read (or reschedule).
	 */
	if (a->a_dlh == NULL) {
		mutex_exit(&a->a_lock);
		return;
	}

	/*
	 * Size the receive buffer to the link's current maximum SDU. This
	 * can't be done when DL_NOTE_SDU_SIZE arrives, since notifications
	 * are delivered from within dlpi_recv() while it's writing into the
	 * buffer. Received frames are copied into the queue, so nothing
	 * else refers to this buffer.
	 */
	if (rx->rx_buf_size != agent_max_pdu(a)) {
		if (rx->rx_buf != NULL)
			umem_free(rx->rx_buf, rx->rx_buf_size);
		rx->rx_buf_size = agent_max_pdu(a);
		rx->rx_buf = (rx->rx_buf_size > 0) ?
		    umem_alloc(rx->rx_buf_size, UMEM_NOFAIL) : NULL;
	}

	len = rx->rx_buf_size;
	ret = dlpi_recv(a->a_dlh, &src, &srclen, rx->rx_buf, &len, 0, &di);
	if (ret != DLPI_SUCCESS) {
		log_dlerr(rx->rx_log, "receive error", ret);
		a->a_stats.las_in_errors++;
		goto done;
	}

	if (di.dri_totmsglen > rx->rx_buf_size) {
		log_info(rx->rx_log, "oversize message",
		    LOG_T_MAC, "src", src,
		    LOG_T_UINT32, "len", (uint32_t)di.dri_totmsglen,
		    LOG_T_UINT32, "max", (uint32_t)rx->rx_buf_size,
		    LOG_T_END);
		a->a_stats.las_discarded++;
		/* XXX: do we need to drain dlh? */

		goto done;
	}

	/*
	 * Notifications (e.g. link up/down) will generate 0
	 * byte reads, so we just ignore.
	 */
	if (di.dri_totmsglen == 0)
		goto done;

	if (rx->rx_qcount == RX_QUEUE_LEN) {
		log_debug(rx->rx_log, "receive queue full; discarding frame",
		    LOG_T_MAC, "src", src,
		    LOG_T_UINT32, "len", (uint32_t)len,
		    LOG_T_END);
		a->a_stats.las_discarded++;
		goto done;
	}

	log_debug(rx->rx_log, "received frame",
	    LOG_T_MAC, "src", src,
	    LOG_T_UINT32, "len", (uint32_t)len,
	    LOG_T_UINT32, "queued", rx->rx_qcount + 1,
	    LOG_T_END);

	pdu = &rx->rx_queue[(rx->rx_qhead + rx->rx_qcount) % RX_QUEUE_LEN];
	pdu->rp_data = umem_alloc(len, UMEM_NOFAIL);
	pdu->rp_len = len;
	(void) memcpy(pdu->rp_data, rx->rx_buf, len);
	pdu->rp_srclen = MIN(srclen, sizeof (pdu->rp_src));
	(void) memcpy(pdu->rp_src, src, pdu->rp_srclen);
	rx->rx_qcount++;

done:
	if (!schedule_fd(dlpi_fd(a->a_dlh), &a->a_dl_cb)) {
		log_syserr(log, "failed to schedule port", errno);
		a->a_port_enabled = false;
	}
	mutex_exit(&a->a_lock);
	VERIFY0(cond_signal(&a->a_cv));
}

static void rx_process_pdu(agent_t *, const rx_pdu_t *);

/*
 * Process the oldest frame in the receive queue (RX_FRAME).
 */
static void
rx_process_frame(agent_t *a)
{
	rx_pdu_t pdu;

	rx_dequeue(&a->a_rx, &pdu);
	rx_process_pdu(a, &pdu);
	rx_pdu_free(&pdu);
}

static void
rx_process_pdu(agent_t *a, const rx_pdu_t *pdu)
{
	rx_t		*rx = &a->a_rx;
	neighbor_t	*nb, *curr;
	pdu_rx_stats_t	st;
	buf_t		b;

	VERIFY3U(pdu->rp_len, <=, UINT16_MAX);
	buf_init(&b, pdu->rp_data, pdu->rp_len);

	/* Any previous frame should have been fully consumed */
	ASSERT3P(rx->rx_neighbor, ==, NULL);
	neighbor_free(rx->rx_neighbor);
	rx->rx_neighbor = NULL;
	rx->rx_curr_neighbor = NULL;

	if (!process_pdu(rx->rx_log, &b, &nb, &st)) {
		/*
		 * 802.1AB 9.2.7.7.2: an invalid LLDPDU counts against both
		 * statsFramesDiscardedTotal and statsFramesInErrorsTotal.
		 * If we merely couldn't allocate memory, the frame is still
		 * discarded, but it wasn't in error.
		 */
		a->a_stats.las_discarded++;
		if (st.prs_malformed)
			a->a_stats.las_in_errors++;
		rx->rx_bad_frame = true;
		return;
	}
	VERIFY3P(nb, !=, NULL);

	a->a_stats.las_in_frames++;
	a->a_stats.las_unknown_tlvs += st.prs_unknown_tlvs;
	a->a_stats.las_discarded_tlvs += st.prs_discarded_tlvs;

	(void) memcpy(nb->nb_src, pdu->rp_src, pdu->rp_srclen);
	nb->nb_srclen = pdu->rp_srclen;

	rx->rx_ttl = nb->nb_ttl;
	curr = uu_list_find(a->a_neighbors, nb, NULL, NULL);

	/*
	 * A shutdown PDU. If we know the MSAP, delete_objects() (via
	 * DELETE_INFO) removes it. Either way the PDU itself isn't needed.
	 */
	if (rx->rx_ttl == 0) {
		rx->rx_curr_neighbor = curr;
		neighbor_free(nb);
		return;
	}

	if (curr == NULL) {
		/*
		 * A new MSAP. If we're at our limit, discard the new
		 * information (802.1AB 9.2.7.7.4); tooManyNeighborsTimer
		 * tracks how long the condition persists.
		 */
		if (rx->rx_too_many_neighbors &&
		    lldp_timer_val(&rx->rx_too_many_neighbors_timer) == 0) {
			rx->rx_too_many_neighbors = false;
		}

		if (too_many_neighbors(a)) {
			lldp_timer_t *t = &rx->rx_too_many_neighbors_timer;

			if (!rx->rx_too_many_neighbors) {
				log_warn(rx->rx_log, "too many neighbors; "
				    "discarding information from new neighbor",
				    LOG_T_UINT32, "neighbor_max",
				    (uint32_t)a->a_cfg.ac_neighbor_max,
				    LOG_T_CHASSIS, "chassis",
				    tlv_list_get(&nb->nb_core_tlvs,
				    NB_TLV_CHASSIS),
				    LOG_T_PORT, "port",
				    tlv_list_get(&nb->nb_core_tlvs,
				    NB_TLV_PORT),
				    LOG_T_END);
			}

			rx->rx_too_many_neighbors = true;
			lldp_timer_set(t, MAX(lldp_timer_val(t), rx->rx_ttl));
			a->a_stats.las_rem_drops++;

			neighbor_free(nb);
			rx->rx_changes = false;
			return;
		}

		rx->rx_neighbor = nb;
		rx->rx_changes = true;
		return;
	}

	if (neighbor_same(curr, nb)) {
		/*
		 * Nothing changed; just refresh the existing information's
		 * TTL and restart its rxInfoAge timer.
		 */
		curr->nb_ttl = rx->rx_ttl;
		lldp_timer_set(&curr->nb_timer, rx->rx_ttl);
		neighbor_free(nb);
		rx->rx_changes = false;
		return;
	}

	rx->rx_curr_neighbor = curr;
	rx->rx_neighbor = nb;
	rx->rx_changes = true;
}

/*
 * Read a (fixed size) MAC property of the agent's link. libdladm only
 * exposes the media property as a string, so we issue the same ioctl
 * libdladm uses to get the raw values. Must be called from the main thread
 * (it uses dl_handle).
 */
static bool
link_get_prop(agent_t *a, mac_prop_id_t id, const char *name, void *val,
    size_t len)
{
	dld_ioc_macprop_t	*dip;
	size_t			dsize = DLD_MACPROP_BUFSIZE(len);
	bool			ret = false;

	dip = umem_zalloc(dsize, UMEM_NOFAIL);
	dip->pr_linkid = a->a_linkid;
	dip->pr_num = id;
	dip->pr_flags = 0;
	dip->pr_valsize = len;
	(void) strlcpy(dip->pr_name, name, sizeof (dip->pr_name));

	if (ioctl(dladm_dld_fd(dl_handle), DLDIOC_GETMACPROP, dip) == 0) {
		(void) memcpy(val, dip->pr_val, len);
		ret = true;
	}

	umem_free(dip, dsize);
	return (ret);
}

static bool
link_get_flag(agent_t *a, mac_prop_id_t id, const char *name)
{
	uint8_t v = 0;

	return (link_get_prop(a, id, name, &v, sizeof (v)) && v != 0);
}

/*
 * IANAifMauAutoNegCapBits are SNMP BITS: bit 0 is the most significant bit
 * of the (16-bit, for this TLV) field.
 */
#define	MAU_CAP_BIT(n)		((uint16_t)(0x8000 >> (n)))
#define	MAU_CAP_OTHER		MAU_CAP_BIT(0)	/* bOther */
#define	MAU_CAP_10BASET		MAU_CAP_BIT(1)	/* b10baseT */
#define	MAU_CAP_10BASETFD	MAU_CAP_BIT(2)	/* b10baseTFD */
#define	MAU_CAP_100BASET4	MAU_CAP_BIT(3)	/* b100baseT4 */
#define	MAU_CAP_100BASETX	MAU_CAP_BIT(4)	/* b100baseTX */
#define	MAU_CAP_100BASETXFD	MAU_CAP_BIT(5)	/* b100baseTXFD */
#define	MAU_CAP_1000BASEX	MAU_CAP_BIT(12)	/* b1000baseX */
#define	MAU_CAP_1000BASEXFD	MAU_CAP_BIT(13)	/* b1000baseXFD */
#define	MAU_CAP_1000BASET	MAU_CAP_BIT(14)	/* b1000baseT */
#define	MAU_CAP_1000BASETFD	MAU_CAP_BIT(15)	/* b1000baseTFD */

static const struct {
	mac_prop_id_t	ac_id;
	const char	*ac_name;
	uint16_t	ac_bit;
} adv_caps[] = {
	{ MAC_PROP_ADV_10HDX_CAP, "adv_10hdx_cap", MAU_CAP_10BASET },
	{ MAC_PROP_ADV_10FDX_CAP, "adv_10fdx_cap", MAU_CAP_10BASETFD },
	/* libdladm has no name for this one; the kernel only uses the id */
	{ MAC_PROP_ADV_100T4_CAP, "adv_100t4_cap", MAU_CAP_100BASET4 },
	{ MAC_PROP_ADV_100HDX_CAP, "adv_100hdx_cap", MAU_CAP_100BASETX },
	{ MAC_PROP_ADV_100FDX_CAP, "adv_100fdx_cap", MAU_CAP_100BASETXFD },
	/*
	 * The 16-bit field only has room for speeds up to 1G; anything
	 * faster is reported as bOther.
	 */
	{ MAC_PROP_ADV_2500FDX_CAP, "adv_2500fdx_cap", MAU_CAP_OTHER },
	{ MAC_PROP_ADV_5000FDX_CAP, "adv_5000fdx_cap", MAU_CAP_OTHER },
	{ MAC_PROP_ADV_10GFDX_CAP, "adv_10gfdx_cap", MAU_CAP_OTHER },
	{ MAC_PROP_ADV_25GFDX_CAP, "adv_25gfdx_cap", MAU_CAP_OTHER },
	{ MAC_PROP_ADV_40GFDX_CAP, "adv_40gfdx_cap", MAU_CAP_OTHER },
	{ MAC_PROP_ADV_50GFDX_CAP, "adv_50gfdx_cap", MAU_CAP_OTHER },
	{ MAC_PROP_ADV_100GFDX_CAP, "adv_100gfdx_cap", MAU_CAP_OTHER },
	{ MAC_PROP_ADV_200GFDX_CAP, "adv_200gfdx_cap", MAU_CAP_OTHER },
	{ MAC_PROP_ADV_400GFDX_CAP, "adv_400gfdx_cap", MAU_CAP_OTHER },
};

static bool
media_is_1000base_x(mac_ether_media_t m)
{
	switch (m) {
	case ETHER_MEDIA_1000BASE_X:
	case ETHER_MEDIA_1000BASE_SX:
	case ETHER_MEDIA_1000BASE_LX:
	case ETHER_MEDIA_1000BASE_CX:
	case ETHER_MEDIA_1000BASE_BX:
		return (true);
	default:
		return (false);
	}
}

/*
 * Refresh the information we advertise in the 802.3 MAC/PHY
 * Configuration/Status TLV. Called from the main thread, with a_lock held
 * if the agent's thread is running.
 */
static void
agent_update_phy(agent_t *a)
{
	agent_phy_t		phy = { 0 };
	uint32_t		media = ETHER_MEDIA_UNKNOWN;
	uint8_t			v;

	/* An aggregation has no single PHY (and doesn't send the TLV) */
	if (a->a_aggr)
		return;

	/*
	 * There's no property for whether a link supports auto-negotiation
	 * (only the cap_autoneg kstat); a link whose driver implements the
	 * adv_autoneg_cap property is assumed to support it.
	 */
	if (link_get_prop(a, MAC_PROP_AUTONEG, "adv_autoneg_cap", &v,
	    sizeof (v))) {
		phy.ap_autoneg_sup = true;
		phy.ap_autoneg_en = (v != 0);
	}

	if (!link_get_prop(a, MAC_PROP_MEDIA, "media", &media,
	    sizeof (media))) {
		media = ETHER_MEDIA_UNKNOWN;
	}
	phy.ap_mau = lldp_ether_media_to_mau((mac_ether_media_t)media);

	if (phy.ap_autoneg_en) {
		for (size_t i = 0; i < ARRAY_SIZE(adv_caps); i++) {
			if (link_get_flag(a, adv_caps[i].ac_id,
			    adv_caps[i].ac_name)) {
				phy.ap_adv_caps |= adv_caps[i].ac_bit;
			}
		}

		/* 1000BASE-X and 1000BASE-T have separate bits */
		bool x = media_is_1000base_x((mac_ether_media_t)media);

		if (link_get_flag(a, MAC_PROP_ADV_1000HDX_CAP,
		    "adv_1000hdx_cap")) {
			phy.ap_adv_caps |= x ?
			    MAU_CAP_1000BASEX : MAU_CAP_1000BASET;
		}
		if (link_get_flag(a, MAC_PROP_ADV_1000FDX_CAP,
		    "adv_1000fdx_cap")) {
			phy.ap_adv_caps |= x ?
			    MAU_CAP_1000BASEXFD : MAU_CAP_1000BASETFD;
		}
	}

	if (memcmp(&phy, &a->a_phy, sizeof (phy)) != 0) {
		log_debug(a->a_log, "link PHY information",
		    LOG_T_UINT32, "media", media,
		    LOG_T_UINT32, "mau", (uint32_t)phy.ap_mau,
		    LOG_T_BOOLEAN, "autoneg_supported", phy.ap_autoneg_sup,
		    LOG_T_BOOLEAN, "autoneg_enabled", phy.ap_autoneg_en,
		    LOG_T_XINT32, "adv_caps", (uint32_t)phy.ap_adv_caps,
		    LOG_T_END);
		a->a_phy = phy;
	}
}

static void
lldp_dlpi_cb(dlpi_handle_t dlh, dlpi_notifyinfo_t *ni, void *arg)
{
	agent_t *a = arg;

	ASSERT(MUTEX_HELD(&a->a_lock));

	switch (ni->dni_note) {
	case DL_NOTE_LINK_UP:
		log_info(a->a_log, "link up; port enabled",
		    LOG_T_END);
		a->a_port_enabled = true;

		/* The media (e.g. transceiver) may have changed */
		agent_update_phy(a);
		break;

	case DL_NOTE_SPEED:
		agent_update_phy(a);
		break;

	case DL_NOTE_LINK_DOWN:
		log_info(a->a_log, "link down; port disabled",
		    LOG_T_END);

		a->a_port_enabled = false;
		break;

	case DL_NOTE_PHYS_ADDR:
		if (ni->dni_physaddrlen == 0 ||
		    ni->dni_physaddrlen > sizeof (a->a_dl_info.di_physaddr))
			break;

		(void) memcpy(a->a_dl_info.di_physaddr, ni->dni_physaddr,
		    ni->dni_physaddrlen);
		a->a_dl_info.di_physaddrlen = ni->dni_physaddrlen;

		/*
		 * If we couldn't get the factory address, the port id
		 * (if it's the MAC address) follows the current address.
		 */
		if (!a->a_mac_factory) {
			(void) memcpy(a->a_macaddr, ni->dni_physaddr,
			    ni->dni_physaddrlen);
			a->a_macaddrlen = ni->dni_physaddrlen;
			agent_port_update(a, true);
		}
		break;

	case DL_NOTE_SDU_SIZE:
		log_info(log, "max SDU changed",
		    LOG_T_STRING, "port", a->a_name,
		    LOG_T_UINT32, "max_sdu", ni->dni_size,
		    LOG_T_END);

		a->a_dl_info.di_max_sdu = ni->dni_size;
		break;
	}

	something_changed_local(a, true);
}

static bool
open_port(agent_t *a)
{
	int ret;

	ret = dlpi_open(a->a_name, &a->a_dlh, 0);
	if (ret != DLPI_SUCCESS) {
		log_dlerr(log, "failed to open link", ret);
		goto fail;
	}

	ret = dlpi_info(a->a_dlh, &a->a_dl_info, 0);
	if (ret != DLPI_SUCCESS) {
		log_dlerr(log, "failed to get link info", ret);
		goto fail;
	}

	/*
	 * Prefer the factory MAC address (e.g. for the port id), since the
	 * current address can be changed. Not every driver supports
	 * retrieving it, so fall back to the current address.
	 */
	a->a_macaddrlen = sizeof (a->a_macaddr);
	ret = dlpi_get_physaddr(a->a_dlh, DL_FACT_PHYS_ADDR, a->a_macaddr,
	    &a->a_macaddrlen);
	if (ret == DLPI_SUCCESS && a->a_macaddrlen > 0) {
		a->a_mac_factory = true;
	} else {
		log_debug(a->a_log, "factory MAC address not available; "
		    "using current address",
		    LOG_T_STRING, "errmsg", dlpi_strerror(ret),
		    LOG_T_END);
		a->a_macaddrlen = MIN(a->a_dl_info.di_physaddrlen,
		    sizeof (a->a_macaddr));
		(void) memcpy(a->a_macaddr, a->a_dl_info.di_physaddr,
		    a->a_macaddrlen);
		a->a_mac_factory = false;
	}

	ret = dlpi_enabmulti(a->a_dlh, lldp_addr, sizeof (lldp_addr));
	if (ret != DLPI_SUCCESS) {
		log_dlerr(log, "failed to bind to LLDP multicast address", ret);
		goto fail;
	}

	ret = dlpi_bind(a->a_dlh, lldp_sap, NULL);
	if (ret != DLPI_SUCCESS) {
		log_dlerr(log, "failed to bind to LLDP SAP", ret);
		goto fail;
	}

	ret = dlpi_enabnotify(a->a_dlh, DL_NOTE_LINK_DOWN | DL_NOTE_LINK_UP |
	    DL_NOTE_PHYS_ADDR | DL_NOTE_SDU_SIZE | DL_NOTE_SPEED, lldp_dlpi_cb,
	    a, &a->a_dl_nid);
	if (ret != DLPI_SUCCESS) {
		log_dlerr(log, "failed to enable DLPI notifications", ret);
		goto fail;
	}

	return (true);

fail:
	if (a->a_dlh != NULL) {
		dlpi_close(a->a_dlh);
		a->a_dlh = NULL;
	}

	return (false);
}

/*
 * Open the agent's link (if it isn't already) and start receiving on it.
 * The port becomes enabled when DLPI reports the link is up. Only called
 * from the main thread.
 */
static bool
agent_port_open(agent_t *a)
{
	bool ok;

	VERIFY(!IS_AGENT_THREAD(a));

	mutex_enter(&a->a_lock);
	if (a->a_dlh != NULL) {
		mutex_exit(&a->a_lock);
		return (true);
	}

	/* Opening a DLPI link requires net_rawaccess */
	lldp_priv_bracket(true);
	ok = open_port(a);
	lldp_priv_bracket(false);

	if (ok && !schedule_fd(dlpi_fd(a->a_dlh), &a->a_dl_cb)) {
		dlpi_close(a->a_dlh);
		a->a_dlh = NULL;
		ok = false;
	}

	if (ok) {
		log_info(a->a_log, "opened link", LOG_T_END);

		/* The port id may need the link's MAC address */
		agent_port_update(a, true);
		VERIFY0(cond_signal(&a->a_cv));
	} else {
		log_warn(a->a_log, "failed to open link", LOG_T_END);
	}

	mutex_exit(&a->a_lock);
	return (ok);
}

/*
 * Close the agent's link, so it can be renamed or removed. If the agent's
 * thread is running, it first sends a shutdown LLDPDU if it was advertising
 * on the link (agent_release_port()). The agent's state machines see the
 * port as disabled until the link is reopened. Only called from the main
 * thread.
 */
static void
agent_port_close(agent_t *a)
{
	VERIFY(!IS_AGENT_THREAD(a));

	mutex_enter(&a->a_lock);
	if (a->a_dlh == NULL) {
		mutex_exit(&a->a_lock);
		return;
	}

	/*
	 * Only the main thread asks the agent's thread to exit, so if it
	 * hasn't been asked to, it's still running and will answer.
	 */
	if (a->a_tid != 0 && !a->a_exit) {
		a->a_release = true;
		VERIFY0(cond_signal(&a->a_cv));
		while (a->a_release)
			(void) cond_wait(&a->a_release_cv, &a->a_lock);
	}

	/*
	 * Dissociating the handle from the event port also discards any
	 * event pending for it, so recv_frame() won't be called for it.
	 */
	cancel_fd(dlpi_fd(a->a_dlh));
	dlpi_close(a->a_dlh);
	a->a_dlh = NULL;
	a->a_port_enabled = false;
	rx_queue_flush(&a->a_rx);
	VERIFY0(cond_signal(&a->a_cv));

	log_info(a->a_log, "closed link", LOG_T_END);
	mutex_exit(&a->a_lock);
}

/*
 * Called by the agent's thread when the main thread wants to close the
 * link: tell neighbors to discard our information (if we were advertising),
 * then stop using the link.
 */
static void
agent_release_port(agent_t *a)
{
	ASSERT(MUTEX_HELD(&a->a_lock));
	ASSERT(IS_AGENT_THREAD(a));

	agent_send_shutdown(a);
	a->a_port_enabled = false;
	a->a_release = false;
	VERIFY0(cond_broadcast(&a->a_release_cv));
}

/*
 * Open or close the agent's link as needed: it's open when the agent isn't
 * disabled and its link hasn't been offlined. Only called from the main
 * thread (which is the only one that changes either).
 */
static void
agent_port_sync(agent_t *a)
{
	bool want, have;

	VERIFY(!IS_AGENT_THREAD(a));

	mutex_enter(&a->a_lock);
	want = !a->a_offline && a->a_cfg.ac_status != LLDP_LINK_DISABLED;
	have = (a->a_dlh != NULL);
	mutex_exit(&a->a_lock);

	if (want && !have)
		(void) agent_port_open(a);
	else if (!want && have)
		agent_port_close(a);
}

/*
 * The agent's link is being offlined (e.g. for DR): release it. It stays
 * closed until agent_online(), regardless of the agent's admin status.
 */
void
agent_offline(agent_t *a)
{
	VERIFY(!IS_AGENT_THREAD(a));

	mutex_enter(&a->a_lock);
	a->a_offline = true;
	mutex_exit(&a->a_lock);

	log_info(a->a_log, "link offlined", LOG_T_END);
	agent_port_sync(a);
}

/*
 * Undo agent_offline(). Returns false if the link should be open (the agent
 * isn't disabled), but couldn't be opened.
 */
bool
agent_online(agent_t *a)
{
	bool ok;

	VERIFY(!IS_AGENT_THREAD(a));

	mutex_enter(&a->a_lock);
	a->a_offline = false;
	mutex_exit(&a->a_lock);

	log_info(a->a_log, "link onlined", LOG_T_END);
	agent_port_sync(a);

	mutex_enter(&a->a_lock);
	ok = (a->a_dlh != NULL || a->a_cfg.ac_status == LLDP_LINK_DISABLED);
	mutex_exit(&a->a_lock);

	return (ok);
}

/*
 * Find the agent for a link, by the link's hardware name (the agent's
 * canonical name) or, if the datalink has been renamed, by its datalink
 * name. A hardware name match takes precedence, so a datalink renamed to
 * the hardware name of a different link is found by the latter. Caller
 * must hold agent_list_lock.
 */
agent_t *
agent_find(const char *name)
{
	agent_t	key = { .a_name = (char *)name };
	agent_t	*a;

	ASSERT(MUTEX_HELD(&agent_list_lock));

	a = uu_list_find(agent_list, &key, NULL, NULL);
	if (a != NULL)
		return (a);

	for (a = uu_list_first(agent_list); a != NULL;
	    a = uu_list_next(agent_list, a)) {
		if (strcmp(a->a_linkname, name) == 0)
			return (a);
	}

	return (NULL);
}

/*
 * Find the agent for a link by its datalink id. Caller must hold
 * agent_list_lock.
 */
agent_t *
agent_find_linkid(datalink_id_t linkid)
{
	ASSERT(MUTEX_HELD(&agent_list_lock));

	for (agent_t *a = uu_list_first(agent_list); a != NULL;
	    a = uu_list_next(agent_list, a)) {
		if (a->a_linkid == linkid)
			return (a);
	}
	return (NULL);
}

/*
 * What the agent is doing, from its admin status and the state of its link
 * (see lldp_agent_state_t).
 */
static lldp_agent_state_t
agent_state(const agent_t *a)
{
	ASSERT(MUTEX_HELD(&a->a_lock));

	if (a->a_cfg.ac_status == LLDP_LINK_DISABLED)
		return (LLDP_AGENT_DISABLED);
	if (a->a_offline)
		return (LLDP_AGENT_OFFLINE);
	if (a->a_dlh == NULL)
		return (LLDP_AGENT_FAILED);
	if (!a->a_port_enabled)
		return (LLDP_AGENT_DOWN);
	if (a->a_port_change || a->a_chassis_change)
		return (LLDP_AGENT_CHANGING);
	return (LLDP_AGENT_ACTIVE);
}

/*
 * A snapshot of the agent's configuration and state, for
 * LLDP_DOOR_CMD_AGENTS.
 */
void
agent_get_info(agent_t *a, lldp_agent_info_t *ai)
{
	const agent_cfg_t	*cfg = &a->a_cfg;
	const char		*desc;

	(void) memset(ai, '\0', sizeof (*ai));

	mutex_enter(&a->a_lock);

	(void) strlcpy(ai->lai_link, a->a_name, sizeof (ai->lai_link));
	ai->lai_linkid = a->a_linkid;
	ai->lai_status = cfg->ac_status;
	ai->lai_state = agent_state(a);
	ai->lai_port_id_src = cfg->ac_port_id_src;

	ai->lai_port = a->a_port;
	if (a->a_port_change)
		ai->lai_new_port = a->a_new_port;

	/* As write_portdesc() sends it */
	desc = (cfg->ac_desc != NULL) ? cfg->ac_desc : a->a_port_desc;
	if (desc != NULL) {
		(void) strlcpy(ai->lai_port_desc, desc,
		    sizeof (ai->lai_port_desc));
	}

	CTASSERT(sizeof (ai->lai_macaddr) >= sizeof (a->a_macaddr));
	(void) memcpy(ai->lai_macaddr, a->a_macaddr, a->a_macaddrlen);
	ai->lai_macaddr_len = a->a_macaddrlen;
	ai->lai_mac_factory = a->a_mac_factory;

	ai->lai_autoneg_sup = a->a_phy.ap_autoneg_sup;
	ai->lai_autoneg_en = a->a_phy.ap_autoneg_en;
	ai->lai_autoneg_caps = a->a_phy.ap_adv_caps;
	ai->lai_mau = a->a_phy.ap_mau;

	ai->lai_neighbors = MIN(uu_list_numnodes(a->a_neighbors), UINT16_MAX);
	ai->lai_neighbor_max = cfg->ac_neighbor_max;
	ai->lai_too_many = a->a_rx.rx_too_many_neighbors;

	ai->lai_tx_interval = cfg->ac_tx_interval;
	ai->lai_tx_hold = cfg->ac_tx_hold;
	ai->lai_ttl = tx_ttl(a);
	ai->lai_tx_fast_msg = cfg->ac_tx_fast_msg;
	ai->lai_tx_fast_init = cfg->ac_tx_fast_init;
	ai->lai_tx_fast = a->a_ttr.ttr_tx_fast;
	ai->lai_tx_credit = a->a_ttr.ttr_tx_credit;
	ai->lai_tx_credit_max = cfg->ac_tx_credit_max;
	ai->lai_reinit_delay = cfg->ac_reinit_delay;
	ai->lai_next_tx = lldp_timer_val(&a->a_ttr.ttr_timer);

	ai->lai_tx_tlvs = cfg->ac_tx_tlvs;
	ai->lai_tx_8021_tlvs = cfg->ac_tx_8021_tlvs;
	ai->lai_tx_8023_tlvs = cfg->ac_tx_8023_tlvs;

	if (a->a_rem_change == 0) {
		ai->lai_change_age = LLDP_NO_CHANGE;
	} else {
		ai->lai_change_age = MIN((gethrtime() - a->a_rem_change) /
		    NANOSEC, LLDP_NO_CHANGE - 1);
	}
	ai->lai_notify = cfg->ac_notify;
	ai->lai_aggr = a->a_aggr;
	ai->lai_notify_interval = cfg->ac_notify_interval;

	if (cfg->ac_label != NULL) {
		(void) strlcpy(ai->lai_label, cfg->ac_label,
		    sizeof (ai->lai_label));
	}
	if (cfg->ac_devname != NULL) {
		(void) strlcpy(ai->lai_devname, cfg->ac_devname,
		    sizeof (ai->lai_devname));
	}
	ai->lai_portnum = cfg->ac_has_portnum ? cfg->ac_portnum : UINT32_MAX;

	mutex_exit(&a->a_lock);
}

static int
agent_name_cmp(const void *a, const void *b, void *arg __unused)
{
	const agent_t *l = a;
	const agent_t *r = b;

	return (strcmp(l->a_name, r->a_name));
}

void
agent_init(void)
{
	TRACE_ENTER(log);

	mutex_enter(&agent_list_lock);

	agent_list_pool = uu_list_pool_create("agent-pool", sizeof (agent_t),
	    offsetof(agent_t, a_node), agent_name_cmp, UU_LIST_POOL_DEBUG);
	if (agent_list_pool == NULL) {
		int ev = uu_error();

		log_fatal(SMF_EXIT_ERR_FATAL, log,
		    "failed to create agent list pool",
		    LOG_T_STRING, "errmsg", uu_strerror(ev),
		    LOG_T_UINT32, "uu_error", ev,
		    LOG_T_END);
	}

	/* Sorted by name; door clients rely on this ordering */
	agent_list = uu_list_create(agent_list_pool, NULL,
	    UU_LIST_DEBUG | UU_LIST_SORTED);
	if (agent_list == NULL) {
		int ev = uu_error();

		log_fatal(SMF_EXIT_ERR_FATAL, log,
		    "failed to create agent list",
		    LOG_T_STRING, "errmsg", uu_strerror(ev),
		    LOG_T_UINT32, "uu_error", ev,
		    LOG_T_END);
	}

	mutex_exit(&agent_list_lock);
	TRACE_RETURN(log);
}

#define	MKSTR(x) case x: return (#x)
static const char *
tx_statestr(tx_state_t st)
{
	switch (st) {
	MKSTR(TX_LLDP_INITIALIZE);
	MKSTR(TX_IDLE);
	MKSTR(TX_SHUTDOWN_FRAME);
	MKSTR(TX_INFO_FRAME);
	}
	panic("invalid state");
}

static const char *
rx_statestr(rx_state_t st)
{
	switch (st) {
	MKSTR(LLDP_WAIT_PORT_OPERATIONAL);
	MKSTR(DELETE_AGED_INFO);
	MKSTR(RX_LLDP_INITIALIZE);
	MKSTR(RX_WAIT_FOR_FRAME);
	MKSTR(RX_FRAME);
	MKSTR(DELETE_INFO);
	MKSTR(UPDATE_INFO);
	}
	panic("invalid state");
}

static const char *
ttr_statestr(ttr_state_t st)
{
	switch (st) {
	MKSTR(TX_TIMER_INITIALIZE);
	MKSTR(TX_TIMER_IDLE);
	MKSTR(TX_TIMER_EXPIRES);
	MKSTR(SIGNAL_TX);
	MKSTR(TX_TICK);
	MKSTR(TX_FAST_START);
	}
	panic("invalid state");
}
#undef MKSTR
