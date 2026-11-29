/*
 * libwebsockets-test-server - libwebsockets test implementation
 *
 * Written in 2010-2019 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * The person who associated a work with this deed has dedicated
 * the work to the public domain by waiving all of his or her rights
 * to the work worldwide under copyright law, including all related
 * and neighboring rights, to the extent allowed by law. You can copy,
 * modify, distribute and perform the work, even for commercial purposes,
 * all without asking permission.
 *
 * The test apps are intended to be adapted for use in your code, which
 * may be proprietary.  So unlike the library itself, they are licensed
 * Public Domain.
 *
 * Notice that the lws_pthread... locking apis are all zero-footprint
 * NOPs in the case LWS_MAX_SMP == 1, which is the default.  When lws
 * is built for multiple service threads though, they resolve to their
 * pthreads equivalents.
 *
 * With more than one service thread, the connections to one mirror instance
 * may be on different threads, and only a connection's own thread may use
 * lws apis on it.  So whatever one connection's callback wants done to the
 * others (ask for writeable, flow control, a timeout) is handed to each one's
 * own thread with lws_wsi_handoff(), which is safe to call holding the
 * instance lock: it takes no lws lock, and the instance lock keeps every
 * member from being freed, since CLOSED takes it to leave.  Calling the apis
 * directly holding the lock would also deadlock against CLOSED on another
 * thread, which holds lws locks while it waits for ours.
 */

#if !defined (LWS_PLUGIN_STATIC)
#if !defined(LWS_DLL)
#define LWS_DLL
#endif
#if !defined(LWS_INTERNAL)
#define LWS_INTERNAL
#endif
#include <libwebsockets.h>
#endif

#include <string.h>
#include <stdlib.h>

#define QUEUELEN 32
/* queue free space below this, rx flow is disabled */
#define RXFLOW_MIN (4)
/* queue free space above this, rx flow is enabled */
#define RXFLOW_MAX ((2 * QUEUELEN) / 3)

/*
 * Named mirror instances are created on demand by whoever asks for a new name,
 * and live as long as somebody is connected to them, so idle connections on
 * fresh names could otherwise use up every instance.  The default instance
 * (no ?mirror= in the URL, the one the test page uses) doesn't count against
 * this limit, so it can always be joined however many named ones exist.
 */
#define MIRROR_MAX_NAMED_INSTANCES 8

/*
 * The mirror relays whole ws messages; this is the largest one it will
 * reassemble from fragments (and pieces of frames bigger than one read) and
 * relay.  The test page sends drawing commands of a few hundred bytes.
 */
#define MIRROR_MAX_MESSAGE 4096

/*
 * Max strlen of a mirror instance name.  The name is the only thing separating
 * one mirror instance from another, so we must be able to store it whole: a
 * longer name is refused, rather than stored truncated and then matched
 * against in full (which would let a prefix of somebody's long name join his
 * instance).
 */
#define MIRROR_NAME_LEN 29

struct mirror_instance;

struct per_session_data__lws_mirror {
	struct lws *wsi;
	struct mirror_instance *mi;
	lws_dll2_t same_mi_list;	/* membership of mi->same_mi_pss_list */
	uint8_t *rx;		/* LWS_PRE + message being reassembled, or NULL */
	size_t rx_len;		/* bytes of message in rx after LWS_PRE */
	uint32_t tail;
	char writable_handed;	/* under mi->lock: a MIRROR_OP_WRITABLE queued */
};

/* what one connection's callback hands to another's own thread to do */
enum mirror_op {
	MIRROR_OP_WRITABLE,
	MIRROR_OP_RX_ON,
	MIRROR_OP_RX_OFF,
	MIRROR_OP_HOG_TIMEOUT,
};

/* this is the element in the ring */
struct a_message {
	void *payload;
	size_t len;
	char binary;	/* relay as a BINARY message, else TEXT */
};

struct mirror_instance {
	lws_dll2_t list;	/* membership of vhost mi_list */
	lws_pthread_mutex(lock) /* protects all mirror instance data */
	lws_dll2_owner_t same_mi_pss_list;
	/**< must hold the the per_vhost_data__lws_mirror.lock as well
	 * to change mi list membership */
	struct lws_ring *ring;
	int messages_allocated;
	char name[MIRROR_NAME_LEN + 1];
	char rx_enabled;
};

struct per_vhost_data__lws_mirror {
	lws_pthread_mutex(lock) /* protects mi_list membership changes */
	lws_dll2_owner_t mi_list;
};


/*
 * On the connection's own thread: do what another connection's callback, or
 * our own, asked for while holding the instance lock.  It is only called
 * while the connection is up: not once it has started to close.
 */
static void
mirror_op_cb(struct lws *wsi, void *buf, size_t len)
{
	struct per_session_data__lws_mirror *pss =
			(struct per_session_data__lws_mirror *)lws_wsi_user(wsi);
	struct mirror_instance *mi = pss->mi;
	int hog;

	if (len != 1 || !mi)
		return;

	switch (*(const uint8_t *)buf) {
	case MIRROR_OP_WRITABLE:
		/* a message after this hands us another */
		lws_pthread_mutex_lock(&mi->lock); /* mi lock { */
		pss->writable_handed = 0;
		lws_pthread_mutex_unlock(&mi->lock); /* } mi lock */
		lws_callback_on_writable(wsi);
		break;
	case MIRROR_OP_RX_ON:
		lws_rx_flow_control(wsi, 1);
		break;
	case MIRROR_OP_RX_OFF:
		lws_rx_flow_control(wsi, 0);
		break;
	case MIRROR_OP_HOG_TIMEOUT:
		/*
		 * Our policy is if you are the slowest connection, you had
		 * better transmit something to help with that within 3s, or we
		 * will hang up on you to stop you blocking the FIFO for
		 * everyone else.  We may have caught up since we were told,
		 * so only if we still are.
		 */
		lws_pthread_mutex_lock(&mi->lock); /* mi lock { */
		hog = lws_ring_get_count_waiting_elements(mi->ring,
							  &pss->tail) &&
		      pss->tail == lws_ring_get_oldest_tail(mi->ring);
		lws_pthread_mutex_unlock(&mi->lock); /* } mi lock */
		if (hog)
			lws_set_timeout(wsi, PENDING_TIMEOUT_USER_REASON_BASE,
					3);
		break;
	}
}

/* call holding mi->lock, which keeps pss from being freed meanwhile */
static int
__mirror_hand(struct per_session_data__lws_mirror *pss, enum mirror_op op)
{
	uint8_t o = (uint8_t)op;

	if (!lws_wsi_handoff(pss->wsi, mirror_op_cb, &o, sizeof(o)))
		return 0;

	lwsl_warn("%s: unable to hand op %d to %s\n", __func__, (int)op,
		  lws_wsi_tag(pss->wsi));

	return 1;
}

/* enable or disable rx from all connections to this mirror instance */
static void
__mirror_rxflow_instance(struct mirror_instance *mi, int enable)
{
	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&mi->same_mi_pss_list)) {
		struct per_session_data__lws_mirror *pss =
			lws_container_of(d, struct per_session_data__lws_mirror,
					 same_mi_list);

		__mirror_hand(pss, enable ? MIRROR_OP_RX_ON : MIRROR_OP_RX_OFF);
	} lws_end_foreach_dll(d);

	mi->rx_enabled = (char)enable;
}

/*
 * Find out which connection to this mirror instance has the longest number
 * of still unread elements in the ringbuffer and update the lws_ring "oldest
 * tail" with it.  Elements behind the "oldest tail" are freed and recycled for
 * new head content.  Elements after the "oldest tail" are still waiting to be
 * read by somebody.
 *
 * If the oldest tail moved on from before, check if it created enough space
 * in the queue to re-enable RX flow control for the mirror instance.
 *
 * Mark connections that are at the oldest tail as being on a 3s timeout to
 * transmit something, otherwise the connection will be closed.  Without this,
 * a choked or nonresponsive connection can block the FIFO from freeing up any
 * new space for new data.
 *
 * You can skip calling this if on your connection, before processing, the tail
 * was not equal to the current worst, ie,  if the tail you will work on is !=
 * lws_ring_get_oldest_tail(ring) then no need to call this when the tail
 * has changed; it wasn't the oldest so it won't change the oldest.
 *
 * Returns 0 if oldest unchanged or 1 if oldest changed from this call.
 */
static int
__mirror_update_worst_tail(struct mirror_instance *mi)
{
	uint32_t wai, worst = 0, worst_tail = 0, oldest;
	struct per_session_data__lws_mirror *worst_pss = NULL;

	oldest = lws_ring_get_oldest_tail(mi->ring);

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&mi->same_mi_pss_list)) {
		struct per_session_data__lws_mirror *pss =
			lws_container_of(d, struct per_session_data__lws_mirror,
					 same_mi_list);

		wai = (uint32_t)lws_ring_get_count_waiting_elements(mi->ring,
									&pss->tail);
		if (wai >= worst) {
			worst = wai;
			worst_tail = pss->tail;
			worst_pss = pss;
		}
	} lws_end_foreach_dll(d);

	if (!worst_pss)
		return 0;

	lws_ring_update_oldest_tail(mi->ring, worst_tail);
	if (oldest == lws_ring_get_oldest_tail(mi->ring))
		return 0;
	/*
	 * The oldest tail did move on.  Check if we should re-enable rx flow
	 * for the mirror instance since we made some space now.
	 */
	if (!mi->rx_enabled && /* rx is disabled */
	    lws_ring_get_count_free_elements(mi->ring) >= RXFLOW_MAX)
		/* there is enough space, let's re-enable rx for our instance */
		__mirror_rxflow_instance(mi, 1);

	/* if nothing in queue, no timeout needed */
	if (!worst)
		return 1;

	/*
	 * The guy(s) with the oldest tail block the ringbuffer from recycling
	 * the FIFO entries he has not read yet.  Don't allow those guys to
	 * block the FIFO operation for very long.
	 */
	lws_start_foreach_dll(struct lws_dll2 *, d2,
			      lws_dll2_get_head(&mi->same_mi_pss_list)) {
		struct per_session_data__lws_mirror *pss =
			lws_container_of(d2, struct per_session_data__lws_mirror,
					 same_mi_list);

		if (pss->tail == worst_tail)
			__mirror_hand(pss, MIRROR_OP_HOG_TIMEOUT);
	} lws_end_foreach_dll(d2);

	return 1;
}

static void
__mirror_callback_all_in_mi_on_writable(struct mirror_instance *mi)
{
	/* ask for WRITABLE callback for every wsi on this mi */
	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&mi->same_mi_pss_list)) {
		struct per_session_data__lws_mirror *pss =
			lws_container_of(d, struct per_session_data__lws_mirror,
					 same_mi_list);

		/* one queued is enough: it asks after any more messages */
		if (!pss->writable_handed && !__mirror_hand(pss,
							MIRROR_OP_WRITABLE))
			pss->writable_handed = 1;
	} lws_end_foreach_dll(d);
}

static void
__mirror_destroy_message(void *_msg)
{
	struct a_message *msg = _msg;

	free(msg->payload);
	msg->payload = NULL;
	msg->len = 0;
}

static int
__mirror_count_named_instances(struct per_vhost_data__lws_mirror *v)
{
	int n = 0;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&v->mi_list)) {
		struct mirror_instance *mi = lws_container_of(d,
						struct mirror_instance, list);

		if (mi->name[0])
			n++;
	} lws_end_foreach_dll(d);

	return n;
}

static void
mirror_rx_discard(struct per_session_data__lws_mirror *pss)
{
	free(pss->rx);
	pss->rx = NULL;
	pss->rx_len = 0;
}

/*
 * A RECEIVE is not a message: a message may come in several fragments, and a
 * frame bigger than one read comes in several pieces, any of which may end
 * partway through a UTF-8 sequence.  Collect the pieces until the message is
 * complete, so we only ever relay whole messages, as the type they were sent
 * as.
 *
 * Returns 0 if the piece was taken (lws_is_final_fragment() says if the
 * message is complete now), or -1 if the connection must be closed, with the
 * close reason already set.
 */
static int
mirror_rx_reassemble(struct lws *wsi, struct per_session_data__lws_mirror *pss,
		     const void *in, size_t len)
{
	uint8_t *p;

	if (len > MIRROR_MAX_MESSAGE - pss->rx_len) {
		lws_close_reason(wsi, LWS_CLOSE_STATUS_MESSAGE_TOO_LARGE,
				 (uint8_t *)"too large", 9);
		return -1;
	}

	p = realloc(pss->rx, LWS_PRE + pss->rx_len + len);
	if (!p) {
		lws_close_reason(wsi, LWS_CLOSE_STATUS_UNEXPECTED_CONDITION,
				 (uint8_t *)"oom", 3);
		return -1;
	}
	pss->rx = p;
	if (len)
		memcpy(pss->rx + LWS_PRE + pss->rx_len, in, len);
	pss->rx_len += len;

	return 0;
}

static int
callback_lws_mirror(struct lws *wsi, enum lws_callback_reasons reason,
		    void *user, void *in, size_t len)
{
	struct per_session_data__lws_mirror *pss =
			(struct per_session_data__lws_mirror *)user;
	struct per_vhost_data__lws_mirror *v =
			(struct per_vhost_data__lws_mirror *)
			lws_protocol_vh_priv_get(lws_get_vhost(wsi),
						 lws_get_protocol(wsi));
	char name[300], update_worst, sent_something, more, *pn = name;
	struct mirror_instance *mi = NULL;
	const struct a_message *msg;
	struct a_message amsg;
	uint32_t oldest_tail;
	int n;

	switch (reason) {
	case LWS_CALLBACK_ESTABLISHED:
		lwsl_info("%s: LWS_CALLBACK_ESTABLISHED\n", __func__);
		if (!v) {
			lws_protocol_vh_priv_zalloc(lws_get_vhost(wsi),
					lws_get_protocol(wsi),
					sizeof(struct per_vhost_data__lws_mirror));
			v = (struct per_vhost_data__lws_mirror *)
					lws_protocol_vh_priv_get(lws_get_vhost(wsi),
								 lws_get_protocol(wsi));
			lws_pthread_mutex_init(&v->lock);
		}

		/*
		 * mirror instance name... defaults to "", but if URL includes
		 * "?mirror=xxx", will be "xxx"
		 */

		n = lws_get_urlarg_by_name_safe(wsi, "mirror", name,
						sizeof(name) - 1);
		if (n < 0) {
			if (n != -1) {
				/*
				 * It was there but did not fit... don't
				 * silently drop him into the default instance
				 */
				lwsl_notice("%s: mirror name too long\n",
					    __func__);

				return -1;
			}

			lwsl_debug("get urlarg failed\n");
			name[0] = '\0';
			n = 0;
		}

		if (n > MIRROR_NAME_LEN) {
			lwsl_notice("%s: mirror name too long\n", __func__);

			return -1;
		}

		//lwsl_notice("%s: mirror name '%s'\n", __func__, pn);

		/* is there already a mirror instance of this name? */

	lws_pthread_mutex_lock(&v->lock); /* vhost lock { */

	/* is there already a mirror instance of this name? */

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&v->mi_list)) {
		struct mirror_instance *mi1 = lws_container_of(d,
						struct mirror_instance, list);

		if (!strcmp(pn, mi1->name)) {
			/* yes... we will join it */
			mi = mi1;
			break;
		}
	} lws_end_foreach_dll(d);

	if (!mi) {

		/* no existing mirror instance for name */
		if (pn[0] && __mirror_count_named_instances(v) >=
						MIRROR_MAX_NAMED_INSTANCES) {
			lws_pthread_mutex_unlock(&v->lock); /* } vh lock */
			lwsl_notice("%s: too many named mirror instances\n",
				    __func__);
			return -1;
		}

		/* create one with this name, and join it */
		mi = malloc(sizeof(*mi));
		if (!mi)
			goto bail1;
		memset(mi, 0, sizeof(*mi));
		mi->ring = lws_ring_create(sizeof(struct a_message),
					   QUEUELEN,
					   __mirror_destroy_message);
		if (!mi->ring) {
			free(mi);
			goto bail1;
		}

		lws_dll2_add_head(&mi->list, &v->mi_list);
		/* the name was length-checked above, so this is exact */
		lws_strncpy(mi->name, pn, sizeof(mi->name));
		mi->rx_enabled = 1;

		lws_pthread_mutex_init(&mi->lock);

		lwsl_notice("Created new mi %p '%s'\n", mi, pn);
	}

	/* add our pss to list of guys bound to this mi */

	lws_dll2_add_head(&pss->same_mi_list, &mi->same_mi_pss_list);

		/* init the pss */

		pss->mi = mi;
		pss->tail = lws_ring_get_oldest_tail(mi->ring);
		pss->wsi = wsi;

		lws_pthread_mutex_unlock(&v->lock); /* } vhost lock */
		break;

	case LWS_CALLBACK_CLOSED:
		/* drop any partial message we were reassembling */
		mirror_rx_discard(pss);

		/* detach our pss from the mirror instance */
		mi = pss->mi;
		if (!mi)
			break;

		lws_pthread_mutex_lock(&v->lock); /* vhost lock { */

	/* remove our closing pss from its mirror instance list */
	lws_dll2_remove(&pss->same_mi_list);
	pss->mi = NULL;

	if (lws_dll2_count(&mi->same_mi_pss_list)) {
		/*
		 * Still other pss using the mirror instance.  The pss
		 * going away may have had the oldest tail, reconfirm
		 * using the remaining pss what is the current oldest
		 * tail.  If the oldest tail moves on, this call also
		 * will re-enable rx flow control when appropriate.
		 */
		lws_pthread_mutex_lock(&mi->lock); /* mi lock { */
		__mirror_update_worst_tail(mi);
		lws_pthread_mutex_unlock(&mi->lock); /* } mi lock */
		lws_pthread_mutex_unlock(&v->lock); /* } vhost lock */
		break;
	}

	/* No more pss using the mirror instance... delete mi */

	lws_dll2_remove(&mi->list);
	lws_ring_destroy(mi->ring);
	lws_pthread_mutex_destroy(&mi->lock);

	free(mi);

	lws_pthread_mutex_unlock(&v->lock); /* } vhost lock */
	break;

	case LWS_CALLBACK_CONFIRM_EXTENSION_OKAY:
		return 1; /* disallow compression */

	case LWS_CALLBACK_PROTOCOL_INIT: /* per vhost */
		if (lws_cmdline_option_cx(lws_get_context(wsi), "--lws-stub"))
			return 0;
		if (!v) {
			lws_protocol_vh_priv_zalloc(lws_get_vhost(wsi),
				lws_get_protocol(wsi),
				sizeof(struct per_vhost_data__lws_mirror));
			v = (struct per_vhost_data__lws_mirror *)
				lws_protocol_vh_priv_get(lws_get_vhost(wsi),
							 lws_get_protocol(wsi));
			if (!v)
				return 0;
			lws_pthread_mutex_init(&v->lock);
		}
		break;

	case LWS_CALLBACK_PROTOCOL_DESTROY:
		lws_pthread_mutex_destroy(&v->lock);
		break;

	case LWS_CALLBACK_SERVER_WRITEABLE:
		if (!pss->mi)
			/* we refused him at ESTABLISHED, he's closing */
			break;

		lws_pthread_mutex_lock(&pss->mi->lock); /* instance lock { */
		oldest_tail = lws_ring_get_oldest_tail(pss->mi->ring);
		update_worst = oldest_tail == pss->tail;
		sent_something = 0;

		do {
			msg = lws_ring_get_element(pss->mi->ring, &pss->tail);
			if (!msg)
				break;

			if (!msg->payload) {
				lwsl_err("%s: NULL payload: worst = %d,"
					 " pss->tail = %d\n", __func__,
					 oldest_tail, pss->tail);
				if (lws_ring_consume(pss->mi->ring, &pss->tail,
						     NULL, 1))
					continue;
				break;
			}

			n = lws_write(wsi, (unsigned char *)msg->payload +
				      LWS_PRE, msg->len, msg->binary ?
						LWS_WRITE_BINARY : LWS_WRITE_TEXT);
			if (n < 0) {
				lwsl_info("%s: WRITEABLE: %d\n", __func__, n);

				goto bail2;
			}
			sent_something = 1;
			lws_ring_consume(pss->mi->ring, &pss->tail, NULL, 1);

		} while (!lws_send_pipe_choked(wsi));

		/* any left for us to send? */
		more = !!lws_ring_get_count_waiting_elements(pss->mi->ring,
							     &pss->tail);

		if (sent_something && update_worst)
			/*
			 * If we were originally at the oldest fifo position of
			 * all the tails, now we used some up we may have
			 * changed the oldest fifo position and made some space.
			 */
			__mirror_update_worst_tail(pss->mi);

		lws_pthread_mutex_unlock(&pss->mi->lock); /* } instance lock */

		/* our own wsi, on our own thread, now we let go of the lock */
		if (more)
			lws_callback_on_writable(wsi);
		if (sent_something && update_worst)
			/*
			 * We are no longer holding the oldest tail (since we
			 * sent something).  So free us of the timeout related
			 * to hogging the oldest tail.
			 */
			lws_set_timeout(wsi, NO_PENDING_TIMEOUT, 0);
		break;

bail2:
		lws_pthread_mutex_unlock(&pss->mi->lock); /* } instance lock */

		return -1;

	case LWS_CALLBACK_RECEIVE:
		if (!pss->mi || mirror_rx_reassemble(wsi, pss, in, len))
			return -1;

		if (!lws_is_final_fragment(wsi))
			/* wait for the rest of the message */
			break;

		/*
		 * The whole message is here.  BINARY is relayed as it is.
		 * lws validates TEXT as UTF-8 unless the vhost disabled it,
		 * but we are about to send this on to other people's browsers
		 * as TEXT, which they must fail their connection on if it is
		 * not valid UTF-8, so make sure.
		 */
		amsg.binary = (char)lws_frame_is_binary(wsi);
		if (!amsg.binary) {
			unsigned char st = 0;

			if (lws_check_utf8(&st, pss->rx + LWS_PRE,
					   pss->rx_len) || st) {
				lws_close_reason(wsi,
					LWS_CLOSE_STATUS_INVALID_PAYLOAD,
					(uint8_t *)"bad utf8", 8);
				return -1;
			}
		}

		/* the reassembly buffer becomes the ring element payload */

		amsg.payload = pss->rx;
		amsg.len = pss->rx_len;
		pss->rx = NULL;
		pss->rx_len = 0;

		lws_pthread_mutex_lock(&pss->mi->lock); /* mi lock { */
		if (!lws_ring_insert(pss->mi->ring, &amsg, 1)) {
			/* the ring is full: drop the message */
			__mirror_destroy_message(&amsg);
			lwsl_notice("dropping!\n");
			if (pss->mi->rx_enabled)
				__mirror_rxflow_instance(pss->mi, 0);
			goto req_writable;
		}

		if (pss->mi->rx_enabled &&
		    lws_ring_get_count_free_elements(pss->mi->ring) <
								    RXFLOW_MIN)
			__mirror_rxflow_instance(pss->mi, 0);

req_writable:
		__mirror_callback_all_in_mi_on_writable(pss->mi);

		lws_pthread_mutex_unlock(&pss->mi->lock); /* } mi lock */
		break;

	case LWS_CALLBACK_EVENT_WAIT_CANCELLED:
		lwsl_info("LWS_CALLBACK_EVENT_WAIT_CANCELLED\n");
		break;

	default:
		break;
	}

	return 0;

bail1:
	lws_pthread_mutex_unlock(&v->lock); /* } vhost lock */
	return 1;
}

#define LWS_PLUGIN_PROTOCOL_MIRROR { \
		"lws-mirror-protocol", \
		callback_lws_mirror, \
		sizeof(struct per_session_data__lws_mirror), \
		4096, /* rx buf size must be >= permessage-deflate rx size */ \
		0, NULL, 0 \
	}

#if !defined (LWS_PLUGIN_STATIC)

LWS_VISIBLE const struct lws_protocols lws_mirror_protocols[] = {
	LWS_PLUGIN_PROTOCOL_MIRROR
};

/*
 * The exported lws_plugin_protocol_t struct MUST be named EXACTLY the same as
 * your plugin's shared object suffix (after removing 'libprotocol_').
 * lwsws uses this exact string directly in its dlsym() lookup on startup.
 */
LWS_VISIBLE const lws_plugin_protocol_t lws_mirror = {
	.hdr = {
		.name = "lws mirror",
		._class = "lws_protocol_plugin",
		.lws_build_hash = LWS_BUILD_HASH,
		.api_magic = LWS_PLUGIN_API_MAGIC
	},

	.protocols = lws_mirror_protocols,
	.count_protocols = LWS_ARRAY_SIZE(lws_mirror_protocols),
	.extensions = NULL,
	.count_extensions = 0,
};

#endif
