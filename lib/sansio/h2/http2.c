/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2019 Andy Green <andy@warmcat.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 */

#include "private-lib-core.h"

/*
 * bitmap of control messages that are valid to receive for each http2 state
 */

static const uint16_t http2_rx_validity[] = {
	/* LWS_H2S_IDLE */
		(1 << LWS_H2_FRAME_TYPE_SETTINGS) |
		(1 << LWS_H2_FRAME_TYPE_PRIORITY) |
//		(1 << LWS_H2_FRAME_TYPE_WINDOW_UPDATE)| /* ignore */
		(1 << LWS_H2_FRAME_TYPE_HEADERS) |
		(1 << LWS_H2_FRAME_TYPE_CONTINUATION),
	/* LWS_H2S_RESERVED_LOCAL */
		(1 << LWS_H2_FRAME_TYPE_SETTINGS) |
		(1 << LWS_H2_FRAME_TYPE_RST_STREAM) |
		(1 << LWS_H2_FRAME_TYPE_PRIORITY) |
		(1 << LWS_H2_FRAME_TYPE_WINDOW_UPDATE),
	/* LWS_H2S_RESERVED_REMOTE */
		(1 << LWS_H2_FRAME_TYPE_SETTINGS) |
		(1 << LWS_H2_FRAME_TYPE_HEADERS) |
		(1 << LWS_H2_FRAME_TYPE_CONTINUATION) |
		(1 << LWS_H2_FRAME_TYPE_RST_STREAM) |
		(1 << LWS_H2_FRAME_TYPE_PRIORITY),
	/* LWS_H2S_OPEN */
		(1 << LWS_H2_FRAME_TYPE_DATA) |
		(1 << LWS_H2_FRAME_TYPE_HEADERS) |
		(1 << LWS_H2_FRAME_TYPE_PRIORITY) |
		(1 << LWS_H2_FRAME_TYPE_RST_STREAM) |
		(1 << LWS_H2_FRAME_TYPE_SETTINGS) |
		(1 << LWS_H2_FRAME_TYPE_PUSH_PROMISE) |
		(1 << LWS_H2_FRAME_TYPE_PING) |
		(1 << LWS_H2_FRAME_TYPE_GOAWAY) |
		(1 << LWS_H2_FRAME_TYPE_WINDOW_UPDATE) |
		(1 << LWS_H2_FRAME_TYPE_CONTINUATION),
	/* LWS_H2S_HALF_CLOSED_REMOTE */
		(1 << LWS_H2_FRAME_TYPE_SETTINGS) |
		(1 << LWS_H2_FRAME_TYPE_WINDOW_UPDATE) |
		(1 << LWS_H2_FRAME_TYPE_PRIORITY) |
		(1 << LWS_H2_FRAME_TYPE_RST_STREAM),
	/* LWS_H2S_HALF_CLOSED_LOCAL */
		(1 << LWS_H2_FRAME_TYPE_DATA) |
		(1 << LWS_H2_FRAME_TYPE_HEADERS) |
		(1 << LWS_H2_FRAME_TYPE_PRIORITY) |
		(1 << LWS_H2_FRAME_TYPE_RST_STREAM) |
		(1 << LWS_H2_FRAME_TYPE_SETTINGS) |
		(1 << LWS_H2_FRAME_TYPE_PUSH_PROMISE) |
		(1 << LWS_H2_FRAME_TYPE_PING) |
		(1 << LWS_H2_FRAME_TYPE_GOAWAY) |
		(1 << LWS_H2_FRAME_TYPE_WINDOW_UPDATE) |
		(1 << LWS_H2_FRAME_TYPE_CONTINUATION),
	/* LWS_H2S_CLOSED */
		(1 << LWS_H2_FRAME_TYPE_SETTINGS) |
		(1 << LWS_H2_FRAME_TYPE_PRIORITY) |
		(1 << LWS_H2_FRAME_TYPE_WINDOW_UPDATE) |
		(1 << LWS_H2_FRAME_TYPE_RST_STREAM),
};

static const char *preface = "PRI * HTTP/2.0\x0d\x0a\x0d\x0aSM\x0d\x0a\x0d\x0a";

static const char * const h2_state_names[] = {
	"LWS_H2S_IDLE",
	"LWS_H2S_RESERVED_LOCAL",
	"LWS_H2S_RESERVED_REMOTE",
	"LWS_H2S_OPEN",
	"LWS_H2S_HALF_CLOSED_REMOTE",
	"LWS_H2S_HALF_CLOSED_LOCAL",
	"LWS_H2S_CLOSED",
};

#if 0
static const char * const h2_setting_names[] = {
	"",
	"H2SET_HEADER_TABLE_SIZE",
	"H2SET_ENABLE_PUSH",
	"H2SET_MAX_CONCURRENT_STREAMS",
	"H2SET_INITIAL_WINDOW_SIZE",
	"H2SET_MAX_FRAME_SIZE",
	"H2SET_MAX_HEADER_LIST_SIZE",
	"reserved",
	"H2SET_ENABLE_CONNECT_PROTOCOL"
};

void
lws_h2_dump_settings(struct http2_settings *set)
{
	int n;

	for (n = 1; n < H2SET_COUNT; n++)
		lwsl_notice("   %30s: %10d\n", h2_setting_names[n], set->s[n]);
}
#else
void
lws_h2_dump_settings(struct http2_settings *set)
{
	/* dump compiled out of this build */
}
#endif

struct lws_h2_protocol_send *
lws_h2_new_pps(enum lws_h2_protocol_send_type type)
{
	struct lws_h2_protocol_send *pps = lws_zalloc(sizeof(*pps), "pps");

	if (pps)
		pps->type = type;

	return pps;
}

void lws_h2_init(struct lws *wsi)
{
	wsi->h2.h2n->our_set = wsi->a.vhost->h2.set;
	wsi->h2.h2n->peer_set = lws_h2_defaults;
}

void
lws_h2_state(struct lws *wsi, enum lws_h2_states s)
{
	if (!wsi)
		return;
	lwsl_info("%s: %s: state %s -> %s\n", __func__, lws_wsi_tag(wsi),
			h2_state_names[wsi->h2.h2_state],
			h2_state_names[s]);

	/*
	 * If the stream is being closed after we started sending a response
	 * but never sent END_STREAM (and it wasn't an immortal SSE / long-poll
	 * stream that legitimately lives without END_STREAM), the response was
	 * incomplete -- usually a headers-only response written without
	 * LWS_WRITE_H2_STREAM_END.  Warn so the user code bug is visible even
	 * when the peer (or the network) closed the stream before the
	 * PENDING_TIMEOUT_HTTP_RESPONSE watchdog could fire.
	 *
	 * Two normal situations must not trip it though:
	 *
	 *  - client streams also end up here with sent_response_headers set,
	 *    since lws_http_response_started() is called from the shared h2
	 *    write path for any HEADERS write... for a client that is the
	 *    request HEADERS, and lws does not (by default) put END_STREAM on
	 *    bodyless request HEADERS.  The warning is only about server user
	 *    code leaving a response incomplete, so restrict it to the server
	 *    role; and
	 *
	 *  - if the peer is RST_STREAMing the stream away from under us (eg,
	 *    a browser cancelling an <img> load that returned HTML), that is
	 *    not a local response bug either.
	 *
	 *  - an established websocket (RFC 8441 extended CONNECT over h2):
	 *    its :status handshake response is headers-only with no
	 *    END_STREAM by design -- the stream then carries ws frames
	 *    until one side closes it.  Without this exemption every ws
	 *    peer disconnect trips the warning spuriously.
	 */
	if (s == LWS_H2_STATE_CLOSED &&
	    wsi->http.sent_response_headers && !wsi->h2.send_END_STREAM &&
	    !wsi->mux_stream_immortal && lwsi_role_server(wsi) &&
#if defined(LWS_ROLE_WS)
	    !lwsi_role_ws(wsi) &&
#endif
	    !wsi->h2.peer_rst_status) {
		struct lws *nwsi = lws_get_network_wsi(wsi);

		if (!nwsi->h2.h2n || nwsi->h2.h2n->type !=
				     LWS_H2_FRAME_TYPE_RST_STREAM ||
		    nwsi->h2.h2n->swsi != wsi)
			lwsl_wsi_warn(wsi, "h2 stream closed with response "
				      "headers sent but no END_STREAM "
				      "(incomplete response; user code "
				      "likely wrote a headers-only response "
				      "without LWS_WRITE_H2_STREAM_END), "
				      "protocol=%s, uri=\"%s\"",
				      wsi->a.protocol ?
					      wsi->a.protocol->name : "none",
				      lws_wsi_request_uri(wsi) ?
				      lws_wsi_request_uri(wsi) : "");
	}

	(void)h2_state_names;
	wsi->h2.h2_state = (uint8_t)s;
}

/*
 * The peer has finished sending on this stream: a frame carrying END_STREAM
 * has been consumed as far as this stream is concerned.
 *
 * wsi->h2.END_STREAM is the single source of truth for "the peer closed his
 * side", used by the frame-header validity checks, the HALF_CLOSED_REMOTE /
 * CLOSED transitions in lws_h2_parse_end_of_frame(), lws_read_h1()'s body
 * completion for a request with no content-length, and
 * lws_h2_bind_for_post_before_action().  It is only ever latched here and (for
 * a HEADERS block, which may also clear it) at update_end_headers.
 *
 * A vhost using LWS_SERVER_OPTION_VH_H2_HALF_CLOSED_LONG_POLL deliberately
 * ignores the peer's END_STREAM so its half-closed streams can live on as
 * immortal long polls; that is decided for the HEADERS at update_end_headers,
 * and a DATA frame on such a stream must not latch it either.
 */

static void
lws_h2_peer_ended_stream(struct lws *swsi)
{
	if (swsi->h2.END_STREAM)
		return;

	if (lws_check_opt(swsi->a.vhost->options,
			  LWS_SERVER_OPTION_VH_H2_HALF_CLOSED_LONG_POLL))
		return;

	lwsl_info("%s: %s: peer END_STREAM\n", __func__, lws_wsi_tag(swsi));

	swsi->h2.END_STREAM = 1;
}

/*
 * Queue a WINDOW_UPDATE giving the peer \p credit more on stream \p sid, or
 * the connection if sid is 0.
 *
 * They're additive, so if one for the same sid is still waiting to go out, the
 * credit is added to that instead.  Each grant otherwise takes its own pending
 * send, and a peer that grants in small steps faster than the connection gets
 * writeable, eg, a stream doing its own rx flow control, or every DATA frame
 * giving connection credit back, fills the pending sends and has us drop our
 * own connection.
 */

static int
lws_h2_pps_window_update(struct lws *wsi, unsigned int sid, unsigned int credit)
{
	struct lws *nwsi = lws_get_network_wsi(wsi);
	struct lws_h2_protocol_send *pps;

	if (nwsi && nwsi->h2.h2n)
		lws_start_foreach_dll(struct lws_dll2 *, d,
				      lws_dll2_get_head(&nwsi->h2.h2n->pps_owner)) {
			pps = lws_container_of(d, struct lws_h2_protocol_send,
					       list);

			/* a window can't be more than 2^31 - 1 (RFC9113 6.9.1) */

			if (pps->type == LWS_H2_PPS_UPDATE_WINDOW &&
			    pps->u.update_window.sid == sid &&
			    credit <= 0x7fffffffu - pps->u.update_window.credit) {
				pps->u.update_window.credit += credit;
				return 0;
			}
		} lws_end_foreach_dll(d);

	pps = lws_h2_new_pps(LWS_H2_PPS_UPDATE_WINDOW);
	if (!pps)
		return 1;

	pps->u.update_window.sid = sid;
	pps->u.update_window.credit = credit;

	lws_pps_schedule(wsi, pps);

	return 0;
}

/*
 * Give the peer back connection-level (sid 0) flow control credit only:
 * for DATA on streams that are already gone, a stream-level update would
 * itself be a protocol error, but the frame still consumed connection
 * window that must be returned or the peer eventually cannot send on any
 * stream.
 */

static int
lws_h2_update_conn_txcredit(struct lws *nwsi, int bump)
{
	if (!bump)
		return 0;

	nwsi->txc.peer_tx_cr_est += bump;
	lws_wsi_txc_describe(&nwsi->txc, __func__, nwsi->mux.my_sid);

	return lws_h2_pps_window_update(nwsi, 0, (unsigned int)bump);
}

int
lws_h2_update_peer_txcredit(struct lws *wsi, unsigned int sid, int bump)
{
	struct lws *nwsi = lws_get_network_wsi(wsi);

	assert(wsi);

	if (!bump)
		return 0;

	if (sid == (unsigned int)-1)
		sid = (unsigned int)wsi->mux.my_sid;

	lwsl_info("%s: sid %d: bump %d -> %d\n", __func__, sid, bump,
			(int)wsi->txc.peer_tx_cr_est + bump);

	wsi->txc.peer_tx_cr_est += bump;
	lws_wsi_txc_describe(&wsi->txc, __func__, wsi->mux.my_sid);

	if (lws_h2_pps_window_update(wsi, sid, (unsigned int)bump))
		return 1;

	return lws_h2_update_conn_txcredit(nwsi, bump);
}

int
lws_h2_get_peer_txcredit_estimate(struct lws *wsi)
{
	lws_wsi_txc_describe(&wsi->txc, __func__, wsi->mux.my_sid);
	return (int)wsi->txc.peer_tx_cr_est;
}

uint32_t
lws_h2_get_peer_rst_status(struct lws *wsi)
{
	if (!wsi)
		return 0;

	return wsi->h2.peer_rst_status;
}

static int
lws_h2_update_peer_txcredit_thresh(struct lws *wsi, unsigned int sid, int threshold, int bump)
{
	if (wsi->txc.peer_tx_cr_est > threshold)
		return 0;

	return lws_h2_update_peer_txcredit(wsi, sid, bump);
}

/* cx + vh lock */

static struct lws *
__lws_wsi_server_new(struct lws_vhost *vh, struct lws *parent_wsi,
		     unsigned int sid)
{
	struct lws *nwsi = lws_get_network_wsi(parent_wsi);
	struct lws_h2_netconn *h2n = nwsi->h2.h2n;
	char tmp[50], tmp1[50];
	unsigned int n, b = 0;
	struct lws *wsi;
	const char *p;

	lws_context_assert_lock_held(vh->context);
	lws_vhost_assert_lock_held(vh);

	/*
	 * The identifier of a newly established stream MUST be numerically
   	 * greater than all streams that the initiating endpoint has opened or
   	 * reserved.  This governs streams that are opened using a HEADERS frame
   	 * and streams that are reserved using PUSH_PROMISE.  An endpoint that
   	 * receives an unexpected stream identifier MUST respond with a
   	 * connection error (Section 5.4.1) of type PROTOCOL_ERROR.
	 */
	if (sid <= h2n->highest_sid_opened) {
		lwsl_info("%s: tried to open lower sid %d (%d)\n", __func__,
				sid, (int)h2n->highest_sid_opened);
		/* our caller holds the locks, and there is no stream either way */
		if (lws_h2_goaway(nwsi, H2_ERR_PROTOCOL_ERROR, "Bad sid"))
			lwsl_info("%s: GOAWAY not queued\n", __func__);

		return NULL;
	}

	/* no more children allowed by parent */
	if (lws_wsi_mux_child_count(parent_wsi) + 1 >
	    parent_wsi->h2.h2n->our_set.s[H2SET_MAX_CONCURRENT_STREAMS]) {
		lwsl_notice("reached concurrent stream limit\n");
		return NULL;
	}

	n = 0;
	p = &parent_wsi->lc.gutag[1];
	do {
		if (*p == '|') {
			b++;
			if (b == 3)
				continue;
		}
		tmp1[n++] = *p++;
	} while (b < 3 && n < sizeof(tmp1) - 2);
	tmp1[n] = '\0';
	lws_snprintf(tmp, sizeof(tmp), "h2_sid%u_(%s)", sid, tmp1);
	wsi = lws_create_new_server_wsi(vh, parent_wsi->tsi, LWSLCG_WSI_MUX, tmp);
	if (!wsi) {
		lwsl_notice("new server wsi failed (%s)\n", lws_vh_tag(vh));
		return NULL;
	}

#if defined(LWS_WITH_SERVER)
	if (lwsi_role_server(parent_wsi)) {
		lws_metrics_caliper_bind(wsi->cal_conn, wsi->a.context->mth_srv);
	}
#endif

	h2n->highest_sid_opened = sid;

	lws_wsi_mux_insert(wsi, parent_wsi, sid);
	if (sid >= h2n->highest_sid)
		h2n->highest_sid = sid + 2;

	wsi->mux_substream = 1;
	wsi->seen_nonpseudoheader = 0;

	wsi->txc.tx_cr = (int32_t)nwsi->h2.h2n->peer_set.s[H2SET_INITIAL_WINDOW_SIZE];
	wsi->txc.peer_tx_cr_est =
			(int32_t)nwsi->h2.h2n->our_set.s[H2SET_INITIAL_WINDOW_SIZE];

	/*
	 * A server's stream starts by reading its request.  A client's (the
	 * sid-1 child of the migration) stays UNCONNECTED until its adopter
	 * lets it send.
	 */
	lws_wsi_event(wsi, LWS_WSIEV_STREAM_OPENED);

	/*
	 * The stream is on protocols[0] by assignment, unbound and with no
	 * pss, as an h1 connection is from accept until its request: the
	 * request's gates bind the protocol and allocate the pss with its
	 * BIND (lws_bind_protocol_assigned()), so the protocol never sees a
	 * pss it was not told of, nor has one freed with no DROP.  A stream
	 * closed before its request gets there has nothing to free, and
	 * protocols[0] gets its CLOSED_HTTP with user NULL, as for an h1
	 * connection closed before its request.  (A client's sid-1 child is
	 * given the connection's pss when the connection migrates to it.)
	 */
	wsi->a.protocol = &vh->protocols[0];

#if defined(LWS_WITH_SERVER) && defined(LWS_WITH_SECURE_STREAMS)
	/* a stream of a server ss connection is an accepted ss of its own */
	if (lws_ss_server_accept_bind(wsi)) {
		/*
		 * By now the stream is a mux child, tagged, bound to the vhost
		 * and counted: only the close path undoes all of it
		 */
		lws_close_free_wsi(wsi, LWS_CLOSE_STATUS_NOSTATUS,
				   "h2 new stream fail");

		return NULL;
	}
#endif

	/* get the ball rolling */
	lws_validity_confirmed(wsi);

	lwsl_info("%s: %s new ch %s, sid %d, usersp=%p\n", __func__,
		  lws_wsi_tag(parent_wsi), lws_wsi_tag(wsi), sid, wsi->user_space);

	lws_wsi_txc_describe(&wsi->txc, __func__, wsi->mux.my_sid);
	lws_wsi_txc_describe(&nwsi->txc, __func__, 0);

	return wsi;
}

struct lws *
lws_wsi_h2_adopt(struct lws *parent_wsi, struct lws *wsi)
{
	struct lws *nwsi = lws_get_network_wsi(parent_wsi);
	uint32_t lim;

	/*
	 * No more children allowed by parent.  As a client we are opening
	 * the stream, so the applicable limit is the peer's advertised
	 * SETTINGS_MAX_CONCURRENT_STREAMS (some CDNs give 2): exceeding it
	 * just gets the stream RST_STREAM REFUSED_STREAM.  The caller must
	 * queue the transaction until a stream closes.
	 */
#if defined(LWS_WITH_CLIENT)
	if (lwsi_role_client(parent_wsi))
		lim = parent_wsi->h2.h2n->peer_set.s[H2SET_MAX_CONCURRENT_STREAMS];
	else
#endif
		lim = parent_wsi->h2.h2n->our_set.s[H2SET_MAX_CONCURRENT_STREAMS];

	if ((uint32_t)lws_wsi_mux_child_count(parent_wsi) + 1 > lim) {
		lwsl_wsi_info(parent_wsi, "reached concurrent stream limit %u",
			      (unsigned int)lim);
		return NULL;
	}

	/* sid is set just before issuing the headers, ensuring monoticity */

	wsi->seen_nonpseudoheader = 0;
#if defined(LWS_WITH_CLIENT)
	wsi->client_mux_substream = 1;
	/*
	 * How long the connection stays warm after its last stream closes is
	 * the choice of the request that last used it
	 */
	parent_wsi->keep_warm_secs = wsi->keep_warm_secs;
	/*
	 * A reused client stream is a mux substream just like the first one.
	 * Without this, HPACK skips capturing custom (non-indexed) response
	 * headers into the ah unknown-header list (that capture is gated on
	 * mux_substream), so a pooled client's 2nd+ request drops custom
	 * response headers and leaves a stale list that lws_hdr_custom_*
	 * subsequently walks out of bounds.
	 */
	wsi->mux_substream = 1;
#if defined(LWS_ROLE_WS)
	/*
	 * A ws ask (it has the client ws object) joining the connection asks
	 * with an extended CONNECT (RFC 8441), like the connection's first
	 * stream does when it migrates: otherwise it goes as a plain GET
	 */
	if (wsi->ws)
		wsi->do_ws = 1;
#endif
#endif
	wsi->h2.initialized = 1;

#if 0
	/* only assign sid at header send time when we know it */
	if (!wsi->mux.my_sid) {
		wsi->mux.my_sid = nwsi->h2.h2n->highest_sid;
		nwsi->h2.h2n->highest_sid += 2;
	}
#endif

	lwsl_info("%s: binding wsi %s to sid %d (next %d)\n", __func__,
		lws_wsi_tag(wsi), (int)wsi->mux.my_sid, (int)nwsi->h2.h2n->highest_sid);

	lws_wsi_mux_insert(wsi, parent_wsi, wsi->mux.my_sid);

	wsi->txc.tx_cr = (int32_t)nwsi->h2.h2n->peer_set.s[H2SET_INITIAL_WINDOW_SIZE];
	wsi->txc.peer_tx_cr_est = (int32_t)
			nwsi->h2.h2n->our_set.s[H2SET_INITIAL_WINDOW_SIZE];

	lws_wsi_txc_describe(&wsi->txc, __func__, wsi->mux.my_sid);

	if (lws_ensure_user_space(wsi))
		goto bail1;

	lws_wsi_event_role(wsi, LWS_WSIEV_MUX_STREAM_ADOPTED, &role_ops_h2);

	lws_callback_on_writable(wsi);

	return wsi;

bail1:
	/*
	 * wsi is not ours to free: the caller still owns it and treats NULL
	 * like the stream limit, it waits to be adopted later.  Only undo
	 * what we did to it here.
	 */
	lws_wsi_mux_sibling_disconnect(wsi);
	wsi->h2.initialized = 0;
	wsi->mux_substream = 0;
#if defined(LWS_WITH_CLIENT)
	wsi->client_mux_substream = 0;
#endif

	return NULL;
}


#if defined(LWS_WITH_CLIENT)
/*
 * The client's transport is up and it is an h2 connection: the preface
 * legitimizes it (transitions us to LRS_H2_WAITING_TO_SEND_HEADERS).  The
 * client_transport_up op.
 */
lws_handling_result_t
lws_h2_client_transport_up(struct lws *wsi, const lws_sockaddr46 *peer)
{
	lwsl_wsi_info(wsi, "doing h2 hello path");

	if (lws_h2_issue_preface(wsi)) {
		lwsl_wsi_info(wsi, "error sending h2 preface");

		return LWS_HPI_RET_PLEASE_CLOSE_ME;
	}

	lws_set_timeout(wsi, PENDING_TIMEOUT_AWAITING_CLIENT_HS_SEND,
			(int)wsi->a.context->timeout_secs);

	return LWS_HPI_RET_HANDLED;
}
#endif

int
lws_h2_issue_preface(struct lws *wsi)
{
	struct lws_h2_netconn *h2n = wsi->h2.h2n;
	struct lws_h2_protocol_send *pps;

	if (!h2n) {
		lwsl_warn("%s: no valid h2n\n", __func__);
		return 1;
	}

	/* the alpn / prior-knowledge role transition left us awaiting it */
	if (lwsi_state(wsi) != LRS_H2_AWAIT_PREFACE)
		return 1;

	lwsl_wsi_debug(wsi, "start");

	/* the preface goes first, the settings after it */
	pps = lws_h2_new_pps(LWS_H2_PPS_PREFACE);
	if (!pps)
		return 1;
	lws_pps_schedule(wsi, pps);

	lws_wsi_event(wsi, LWS_WSIEV_H2_PREFACE_SENT);

	h2n->count = 0;
	wsi->txc.tx_cr = 65535;

	/*
	 * we must send a settings frame
	 */
	pps = lws_h2_new_pps(LWS_H2_PPS_MY_SETTINGS);
	if (!pps)
		return 1;
	lws_pps_schedule(wsi, pps);
	lwsl_info("%s: h2 client sending settings\n", __func__);

	return 0;
}

void
lws_pps_schedule(struct lws *wsi, struct lws_h2_protocol_send *pps)
{
	struct lws *nwsi = lws_get_network_wsi(wsi);
	struct lws_h2_netconn *h2n = nwsi->h2.h2n;

	if (!h2n) {
		lwsl_warn("%s: null h2n\n", __func__);
		lws_free(pps);
		return;
	}

	if (pps->type != LWS_H2_PPS_GOAWAY &&
	    lws_dll2_count(&h2n->pps_owner) >= 50) {
		lwsl_warn("%s: too many pending protocol sends (%u), dropping conn\n",
			  __func__, (unsigned int)lws_dll2_count(&h2n->pps_owner));
		lws_free(pps);
		if (lws_h2_goaway(nwsi, H2_ERR_ENHANCE_YOUR_CALM,
				  "too many pending pps"))
			lwsl_warn("%s: and no room to queue the GOAWAY\n",
				  __func__);

		return;
	}

	lws_dll2_add_head(&pps->list, &h2n->pps_owner);
	lws_rx_flow_control(wsi, LWS_RXFLOW_REASON_APPLIES_DISABLE |
				 LWS_RXFLOW_REASON_H2_PPS_PENDING);

	/*
	 * The frame goes out on the connection.  A stream that is closing,
	 * eg, sending the RST_STREAM for itself, can't ask for writeable any
	 * more, so the connection must ask, or the frame waits until
	 * something else writes, perhaps not until the connection times out
	 */
	if (lws_callback_on_writable(wsi) <= 0 && wsi != nwsi)
		lws_callback_on_writable(nwsi);
}

int
lws_h2_goaway(struct lws *wsi, uint32_t err, const char *reason)
{
	struct lws_h2_netconn *h2n = wsi->h2.h2n;
	struct lws_h2_protocol_send *pps;

	/*
	 * Whatever frame we are in the middle of, the rest of it is ignored,
	 * whether this is the call that queues the GOAWAY or one already did.
	 * A frame found wrong at its header before the parser looked at
	 * goaway_queued, eg, one on an even stream id, otherwise goes on to be
	 * acted on as its type, with h2n->swsi still the network wsi: DATA is
	 * then fed to the network wsi as if it were a stream, and closing it
	 * as one frees the h2n we are parsing with.
	 */
	if (h2n->frame_state == LWS_H2_FRAME_HEADER_LENGTH)
		h2n->type = LWS_H2_FRAME_TYPE_COUNT; /* ie, IGNORE */

	/*
	 * The connection is already dead, and its GOAWAY queued.  This is the
	 * latch, not the parser's h2n->type: that is the type of the frame
	 * being parsed, which an ignored frame leaves at COUNT afterwards for
	 * reasons that have nothing to do with us.
	 */
	if (h2n->goaway_queued)
		return 0;

	/*
	 * A GOAWAY is only ever issued for a connection error, and the pps
	 * handler closes the connection as soon as it has written it.  But
	 * that's at the next POLLOUT: we may be in the middle of parsing an rx
	 * buffer that may contain many more frames.
	 *
	 * Until the GOAWAY actually goes out, we must not keep acting on the
	 * peer's frames.  Otherwise a peer can, eg, have us reject a broken
	 * header block and then continue feeding the connection-scoped hpack
	 * decoder from frames that follow it in the same buffer, decoding
	 * what's left of the old field line into a different stream's ah.
	 *
	 * Latch "this connection is dead, stop acting on the peer's frames"
	 * before anything that can fail.  If we can't even allocate the pps to
	 * tell him why, that is all the more reason not to carry on parsing
	 * what he sends us.  The frames that follow are ignored at their
	 * headers for goaway_queued (lws_h2_parse_frame_header()); the rest of
	 * a frame whose payload is coming in is ignored above, whichever
	 * stream it is for, and whether we are called from the parser about it
	 * or from outside the parser, eg, at POLLOUT: the connection is dead
	 * either way.
	 */

	h2n->goaway_queued = 1;

	pps = lws_h2_new_pps(LWS_H2_PPS_GOAWAY);
	if (!pps)
		return 1;

	lwsl_wsi_info(wsi, "%s: TX GOAWAY: err=0x%x, '%s'", __func__,
			(unsigned int)err, reason);

	pps->u.ga.err = err;
	pps->u.ga.highest_sid = h2n->highest_sid;
	lws_strncpy(pps->u.ga.str, reason, sizeof(pps->u.ga.str));
	lws_pps_schedule(wsi, pps);

	return 0;
}

/*
 * A stream of a server connection ended before we were done answering it,
 * reset by the peer or by us: spend one of the connection's reset budget,
 * and if that is the last straw, end the connection.  The concurrent stream
 * limit counts only live streams, so it is this that stops a peer resetting
 * each request once it is dispatched and sending the next one, for as long
 * as it likes (G-646, CVE-2023-44487).
 */
static int
lws_h2_reset_budget_spend(struct lws *nwsi)
{
	struct lws_h2_netconn *h2n = nwsi->h2.h2n;

	if (!h2n || lwsi_role_client(nwsi) ||
	    !lws_mux_reset_budget_spend(nwsi, &h2n->reset_budget))
		return 0;

	return lws_h2_goaway(nwsi, H2_ERR_ENHANCE_YOUR_CALM,
			     "too many streams reset");
}

int
lws_h2_rst_stream(struct lws *wsi, uint32_t err, const char *reason)
{
	struct lws *nwsi = lws_get_network_wsi(wsi);
	struct lws_h2_netconn *h2n = nwsi->h2.h2n;
	struct lws_h2_protocol_send *pps;

	if (!h2n)
		return 0;

	/*
	 * The stream's own latch: one we reset already gets no other.  (Not
	 * the parser's h2n->type, the type of the frame being parsed, which
	 * an ignored frame leaves at COUNT afterwards.)
	 */
	if (wsi->h2.rst_queued)
		return 0;

	/*
	 * As for lws_h2_goaway(): latch the decision before anything that can
	 * fail.  Moving the stream to CLOSED is what makes http2_rx_validity[]
	 * reject the peer's further HEADERS / CONTINUATION / DATA for it in
	 * the window before the RST_STREAM is actually written -- if we can't
	 * even queue the RST_STREAM, we need that rejection more, not less.
	 *
	 * The parser's frame is left alone.  Callers in the parser reset
	 * streams at the end of a frame, when none of it is left, and a
	 * stream closing outside the parser, eg, at POLLOUT, may do it while
	 * a frame for another stream, or for the connection, is half
	 * received: the rest of that frame is still to be parsed as usual.
	 * If it is this stream's, its close deals with it (the rest of a
	 * header block goes to the hpack sink, DATA for a stream that is gone
	 * is consumed).
	 */

	wsi->h2.rst_queued = 1;
	lws_h2_state(wsi, LWS_H2_STATE_CLOSED);

	pps = lws_h2_new_pps(LWS_H2_PPS_RST_STREAM);
	if (!pps)
		return 1;

	lwsl_info("%s: RST_STREAM 0x%x, sid %llu, REASON '%s'\n", __func__,
		  (int)err, (unsigned long long)wsi->mux.my_sid, reason);

	pps->u.rs.sid = (uint32_t)wsi->mux.my_sid;
	pps->u.rs.err = err;

	lws_pps_schedule(wsi, pps);

	/*
	 * Only an answered stream is reset with NO_ERROR, eg, one the peer
	 * had not finished sending on: anything else counts against the
	 * connection
	 */
	if (err != H2_ERR_NO_ERROR && lwsi_role_server(wsi))
		return lws_h2_reset_budget_spend(nwsi);

	return 0;
}

int
lws_h2_settings(struct lws *wsi, struct http2_settings *settings,
		unsigned char *buf, int len)
{
	struct lws *nwsi = lws_get_network_wsi(wsi);
	unsigned int a, b;

	if (!len)
		return 0;

	if (len < LWS_H2_SETTINGS_LEN)
		return 1;

	while (len >= LWS_H2_SETTINGS_LEN) {
		a = (unsigned int)((buf[0] << 8) | buf[1]);
		if (!a || a >= H2SET_COUNT)
			goto skip;
		b = lws_ser_ru32be(buf + 2);

		switch (a) {
		case H2SET_HEADER_TABLE_SIZE:
			break;
		case H2SET_ENABLE_PUSH:
			if (b > 1) {
				if (lws_h2_goaway(nwsi, H2_ERR_PROTOCOL_ERROR,
					      "ENABLE_PUSH invalid arg"))
					lwsl_info("%s: GOAWAY not queued\n",
						  __func__);
				return 1;
			}
			break;
		case H2SET_MAX_CONCURRENT_STREAMS:
			break;
		case H2SET_INITIAL_WINDOW_SIZE:
			if (b > 0x7fffffff) {
				if (lws_h2_goaway(nwsi, H2_ERR_FLOW_CONTROL_ERROR,
					      "Initial Window beyond max"))
					lwsl_info("%s: GOAWAY not queued\n",
						  __func__);
				return 1;
			}

#if defined(LWS_WITH_CLIENT)
#if defined(LWS_AMAZON_RTOS) || defined(LWS_AMAZON_LINUX)
			if (
#else
			if (wsi->flags & LCCSCF_H2_QUIRK_OVERFLOWS_TXCR &&
#endif
			    b == 0x7fffffff) {
				b >>= 4;

				break;
			}
#endif

			/*
			 * In addition to changing the flow-control window for
			 * streams that are not yet active, a SETTINGS frame
			 * can alter the initial flow-control window size for
			 * streams with active flow-control windows (that is,
			 * streams in the "open" or "half-closed (remote)"
			 * state).  When the value of
			 * SETTINGS_INITIAL_WINDOW_SIZE changes, a receiver
			 * MUST adjust the size of all stream flow-control
			 * windows that it maintains by the difference between
			 * the new value and the old value.
			 */

			lws_start_foreach_dll(struct lws_dll2 *, d,
					     lws_dll2_get_head(&nwsi->mux.child_list_owner)) {
				struct lws *w = lws_container_of(d, struct lws,
								 mux.sibling_list);
				/*
				 * Do the adjustment in 64-bit: the stream
				 * window may already be at 2^31 - 1 from
				 * WINDOW_UPDATE, and adding a positive delta
				 * to that overflows int32 (UB).  RFC 7540
				 * 6.9.2 requires a change that takes any
				 * window past the maximum to be a connection
				 * error of type FLOW_CONTROL_ERROR.  Going
				 * negative is legal and handled by
				 * lws_h2_tx_cr_get() clamping to zero.
				 */
				int64_t cr = (int64_t)w->txc.tx_cr +
					     (int64_t)b -
					     (int64_t)settings->s[a];

				lwsl_info("%s: adi child tc cr %d +%d -> %lld",
					  __func__, (int)w->txc.tx_cr,
					  b - (unsigned int)settings->s[a],
					  (long long)cr);
				if (cr > 0x7fffffffll || cr < -0x80000000ll) {
					if (lws_h2_goaway(nwsi,
						      H2_ERR_FLOW_CONTROL_ERROR,
						      "Initial Window delta overflow"))
						lwsl_info("%s: GOAWAY not "
							  "queued\n", __func__);
					return 1;
				}
				w->txc.tx_cr = (int32_t)cr;
				if (w->txc.tx_cr > 0 &&
				    w->txc.tx_cr <=
						  (int32_t)(b - settings->s[a]))

					lws_callback_on_writable(w);
			} lws_end_foreach_dll(d);

			break;
		case H2SET_MAX_FRAME_SIZE:
			if (b < wsi->a.vhost->h2.set.s[H2SET_MAX_FRAME_SIZE]) {
				if (lws_h2_goaway(nwsi, H2_ERR_PROTOCOL_ERROR,
					      "Frame size < initial"))
					lwsl_info("%s: GOAWAY not queued\n",
						  __func__);
				return 1;
			}
			if (b > 0x00ffffff) {
				if (lws_h2_goaway(nwsi, H2_ERR_PROTOCOL_ERROR,
					      "Settings Frame size above max"))
					lwsl_info("%s: GOAWAY not queued\n",
						  __func__);
				return 1;
			}
			break;
		case H2SET_MAX_HEADER_LIST_SIZE:
			break;
		}
		settings->s[a] = b;
		lwsl_info("http2 settings %d <- 0x%x\n", a, b);
skip:
		len -= LWS_H2_SETTINGS_LEN;
		buf += LWS_H2_SETTINGS_LEN;
	}

	if (len)
		return 1;

	lws_h2_dump_settings(settings);

	return 0;
}

/* RFC7640 Sect 6.9
 *
 * The WINDOW_UPDATE frame can be specific to a stream or to the entire
 * connection.  In the former case, the frame's stream identifier
 * indicates the affected stream; in the latter, the value "0" indicates
 * that the entire connection is the subject of the frame.
 *
 * ...
 *
 * Two flow-control windows are applicable: the stream flow-control
 * window and the connection flow-control window.  The sender MUST NOT
 * send a flow-controlled frame with a length that exceeds the space
 * available in either of the flow-control windows advertised by the
 * receiver.  Frames with zero length with the END_STREAM flag set (that
 * is, an empty DATA frame) MAY be sent if there is no available space
 * in either flow-control window.
 */

int
lws_h2_tx_cr_get(struct lws *wsi)
{
	int c = wsi->txc.tx_cr;
	struct lws *nwsi = lws_get_network_wsi(wsi);

	if (!wsi->mux_substream && !lws_wsi_is_mux_nwsi(nwsi))
		return ~0x80000000;

	lwsl_info ("%s: %s: own tx credit %d: nwsi credit %d\n",
		     __func__, lws_wsi_tag(wsi), c, (int)nwsi->txc.tx_cr);

	if (nwsi->txc.tx_cr < c)
		c = nwsi->txc.tx_cr;

	if (c < 0)
		return 0;

	return c;
}

void
lws_h2_tx_cr_consume(struct lws *wsi, int consumed)
{
	struct lws *nwsi = lws_get_network_wsi(wsi);

	wsi->txc.tx_cr -= consumed;

	if (nwsi != wsi)
		nwsi->txc.tx_cr -= consumed;
}

int lws_h2_frame_write(struct lws *wsi, int type, int flags,
		       unsigned int sid, unsigned int len, unsigned char *buf)
{
	struct lws *nwsi = lws_get_network_wsi(wsi);
	int n;

	//if (wsi->h23_stream_carries_ws)
	// lwsl_hexdump_level(LLL_NOTICE, buf, len);

	lws_h2_frame_header(&buf[-LWS_H2_FRAME_HEADER_LENGTH], type, flags,
			    sid, len);

	lwsl_debug("%s: %s (eff %s). typ %d, fl 0x%x, sid=%d, len=%d, "
		   "txcr=%d, nwsi->txcr=%d\n", __func__, lws_wsi_tag(wsi),
		   lws_wsi_tag(nwsi), type, flags,
		   sid, len, (int)wsi->txc.tx_cr, (int)nwsi->txc.tx_cr);

	if (type == LWS_H2_FRAME_TYPE_DATA) {
#if defined(LWS_ROLE_WS)
		if (wsi->h23_stream_carries_ws &&
		    (wsi->buflist_out ||
		     lws_h2_tx_cr_get(wsi) < (int)len)) {
			/*
			 * ws-over-h2 (RFC 8441): not enough h2 flow-control
			 * credit for this DATA frame (or earlier frames are
			 * already parked and must keep their order).  Sending
			 * DATA past the peer's advertised window is a
			 * connection-fatal FLOW_CONTROL_ERROR, and unlike the
			 * http file-serving path the ws user API has no seat
			 * at the flow-control table -- so park the whole
			 * frame (header included) on the stream's buflist and
			 * send it from the POLLOUT servicing loop once
			 * WINDOW_UPDATE restores credit (which re-arms every
			 * mux child).  Credit is consumed at drain time.
			 */
			if (lws_buflist_append_segment(&wsi->buflist_out,
					&buf[-LWS_H2_FRAME_HEADER_LENGTH],
					len + LWS_H2_FRAME_HEADER_LENGTH) < 0)
				return -1;

			lws_callback_on_writable(wsi);

			return (int)len;
		}
#endif
		if (wsi->txc.tx_cr < (int)len)

			lwsl_info("%s: %s: sending payload len %d"
				 " but tx_cr only %d!\n", __func__,
				 lws_wsi_tag(wsi), len, (int)wsi->txc.tx_cr);
				lws_h2_tx_cr_consume(wsi, (int)len);
	}

	n = lws_io_tx_push(nwsi, &buf[-LWS_H2_FRAME_HEADER_LENGTH],
			  len + LWS_H2_FRAME_HEADER_LENGTH);
	if (n < 0)
		return n;

	if (n >= LWS_H2_FRAME_HEADER_LENGTH)
		return n - LWS_H2_FRAME_HEADER_LENGTH;

	return n;
}

#if defined(LWS_ROLE_WS)
/*
 * Send as much parked ws-over-h2 DATA (see lws_h2_frame_write) as the
 * stream's tx credit allows, oldest first.  Each parked buflist segment is one
 * complete h2 frame: the 9-byte header (carrying the payload length) plus the
 * payload.  h2 DATA is a byte stream, so a frame larger than the available
 * credit is SPLIT: a chunk goes out under a fresh header and the stored
 * header is rewritten in place for the remainder -- the peer's stream window
 * (SETTINGS_INITIAL_WINDOW_SIZE) may be permanently smaller than a parked
 * frame, so waiting for whole-frame credit can deadlock.  Flags (e.g.
 * END_STREAM) are only sent with a frame's final chunk.  Returns <0 on a
 * fatal write error; leftover bytes stay parked until the next WINDOW_UPDATE.
 */
int
lws_h2_ws_drain_parked_tx(struct lws *nwsi, struct lws *wsi)
{
	uint8_t out[LWS_H2_FRAME_HEADER_LENGTH + 4096];

	/*
	 * Test the stream's own buflist directly: lws_has_buffered_out()
	 * additionally reports the nwsi's buffer, which fills up whenever
	 * lws_io_tx_push() below takes a partial socket write and must not
	 * keep us looping after our own parked frames are gone.
	 */
	while (wsi->buflist_out) {
		uint8_t *seg = NULL;
		size_t sl = lws_buflist_next_segment_len(&wsi->buflist_out,
							 &seg);
		unsigned int plen, chunk, rem;
		uint8_t type, flags, sid[4];
		int cr;

		if (!sl || !seg || sl < LWS_H2_FRAME_HEADER_LENGTH)
			return -1;

		plen = ((unsigned int)seg[0] << 16) |
		       ((unsigned int)seg[1] << 8) | seg[2];
		type = seg[3];
		flags = seg[4];
		memcpy(sid, &seg[5], 4);

		if (sl < LWS_H2_FRAME_HEADER_LENGTH + plen)
			return -1;

		cr = lws_h2_tx_cr_get(wsi);
		if (plen && cr <= 0)
			/* still skint; WINDOW_UPDATE will re-arm us */
			return 0;

		chunk = plen;
		if (chunk > (unsigned int)cr)
			chunk = (unsigned int)cr;
		if (chunk > sizeof(out) - LWS_H2_FRAME_HEADER_LENGTH)
			chunk = sizeof(out) - LWS_H2_FRAME_HEADER_LENGTH;

		out[0] = (uint8_t)(chunk >> 16);
		out[1] = (uint8_t)(chunk >> 8);
		out[2] = (uint8_t)chunk;
		out[3] = type;
		out[4] = chunk == plen ? flags : 0;
		memcpy(&out[5], sid, 4);
		memcpy(&out[LWS_H2_FRAME_HEADER_LENGTH],
		       &seg[LWS_H2_FRAME_HEADER_LENGTH], chunk);

		lws_h2_tx_cr_consume(wsi, (int)chunk);

		/*
		 * lws_io_tx_push() either sends the bytes or copies any
		 * remainder onto nwsi's own buflist, so the parked bytes can
		 * be released either way.
		 */
		if (lws_io_tx_push(nwsi, out,
				  LWS_H2_FRAME_HEADER_LENGTH + chunk) < 0)
			return -1;

		if (chunk == plen) {
			lws_buflist_use_segment(&wsi->buflist_out,
					LWS_H2_FRAME_HEADER_LENGTH + plen);
			continue;
		}

		/*
		 * Partial send: stamp a header for the remainder over the
		 * last 9 already-consumed bytes (the sent payload ended at
		 * seg[chunk + 9], so seg[chunk..chunk+8] only covers spent
		 * header/payload bytes for any chunk >= 1), then advance the
		 * segment onto it.
		 */
		rem = plen - chunk;
		seg[chunk + 0] = (uint8_t)(rem >> 16);
		seg[chunk + 1] = (uint8_t)(rem >> 8);
		seg[chunk + 2] = (uint8_t)rem;
		seg[chunk + 3] = type;
		seg[chunk + 4] = flags;
		memcpy(&seg[chunk + 5], sid, 4);
		lws_buflist_use_segment(&wsi->buflist_out, chunk);
	}

	return 0;
}
#endif

static void lws_h2_set_bin(struct lws *wsi, int n, unsigned char *buf)
{
	*buf++ = (uint8_t)(n >> 8);
	*buf++ = (uint8_t)n;
	*buf++ = (uint8_t)(wsi->h2.h2n->our_set.s[n] >> 24);
	*buf++ = (uint8_t)(wsi->h2.h2n->our_set.s[n] >> 16);
	*buf++ = (uint8_t)(wsi->h2.h2n->our_set.s[n] >> 8);
	*buf = (uint8_t)wsi->h2.h2n->our_set.s[n];
}

/* we get called on the network connection */

/* the 9-byte frame header, RFC 7540 4.1 */
void
lws_h2_frame_header(uint8_t *p, int type, int flags, unsigned int sid,
		    unsigned int len)
{
	*p++ = (uint8_t)(len >> 16);
	*p++ = (uint8_t)(len >> 8);
	*p++ = (uint8_t)len;
	*p++ = (uint8_t)type;
	*p++ = (uint8_t)flags;
	*p++ = (uint8_t)(sid >> 24);
	*p++ = (uint8_t)(sid >> 16);
	*p++ = (uint8_t)(sid >> 8);
	*p++ = (uint8_t)sid;
}

/*
 * sansIO tx of the connection's own protocol packets (README.sans-io-split.md,
 * "A content source's tx").  Composes the oldest pending one, header and
 * payload, into buf and hands it back in *ppps for lws_h2_pps_done() once IO
 * has taken the bytes: some packets have consequences that must follow the
 * bytes onto the wire (the SETTINGS ack starts the first response).
 *
 * Returns the frame's length, 0 when nothing is pending, LWS_TX_FAIL when it
 * does not fit.
 */
int
lws_h2_pps_tx(struct lws *wsi, uint8_t *buf, size_t max,
	      struct lws_h2_protocol_send **ppps)
{
	struct lws_h2_netconn *h2n = wsi->h2.h2n;
	struct lws_h2_protocol_send *pps;
	uint8_t *p = buf + LWS_H2_FRAME_HEADER_LENGTH, *q;
	unsigned int sid = LWS_H2_STREAM_ID_MASTER;
	int n, m = 0, flags = 0, type;
	struct lws_dll2 *d;

	*ppps = NULL;
	if (!h2n)
		return 0;

	d = lws_dll2_get_tail(&h2n->pps_owner);
	if (!d)
		return 0;

	if (max < LWS_H2_FRAME_HEADER_LENGTH + 64)
		return LWS_TX_FAIL;

	/* take the oldest pps (they are added at the head) */
	pps = lws_container_of(d, struct lws_h2_protocol_send, list);
	lws_dll2_remove(d);
	*ppps = pps;

	lwsl_info("%s: %s: %d\n", __func__, lws_wsi_tag(wsi), pps->type);

	switch (pps->type) {

	case LWS_H2_PPS_PREFACE:
		/* not a frame: the bytes that say the connection is h2 */
		n = (int)strlen(preface);
		memcpy(buf, preface, (size_t)n);
		return n;

	case LWS_H2_PPS_H2C_101:
		/* not a frame either: http/1.1's answer to the upgrade */
		return lws_snprintf((char *)buf, max,
				    "HTTP/1.1 101 Switching Protocols\x0d\x0a"
				    "Connection: Upgrade\x0d\x0a"
				    "Upgrade: h2c\x0d\x0a\x0d\x0a");

	case LWS_H2_PPS_MY_SETTINGS:
		/*
		 * if any of our settings varies from h2 "default defaults"
		 * then we must inform the peer
		 */
		type = LWS_H2_FRAME_TYPE_SETTINGS;
		for (n = 1; n < H2SET_COUNT; n++)
			if (h2n->our_set.s[n] != lws_h2_defaults.s[n]) {
				lwsl_debug("sending SETTING %d 0x%x\n", n,
					   (unsigned int)
						   wsi->h2.h2n->our_set.s[n]);

				lws_h2_set_bin(wsi, n, &p[m]);
				m += (int)sizeof(h2n->one_setting);
			}
		break;

	case LWS_H2_PPS_SETTINGS_INITIAL_UPDATE_WINDOW:
		type = LWS_H2_FRAME_TYPE_SETTINGS;
		q = p;
		*q++ = (uint8_t)(H2SET_INITIAL_WINDOW_SIZE >> 8);
		*q++ = (uint8_t)(H2SET_INITIAL_WINDOW_SIZE);
		*q++ = (uint8_t)(pps->u.update_window.credit >> 24);
		*q++ = (uint8_t)(pps->u.update_window.credit >> 16);
		*q++ = (uint8_t)(pps->u.update_window.credit >> 8);
		*q = (uint8_t)(pps->u.update_window.credit);
		m = 6;

		lwsl_debug("%s: resetting initial window to %d\n", __func__,
				(int)pps->u.update_window.credit);
		break;

	case LWS_H2_PPS_ACK_SETTINGS:
		/* send ack ... always empty */
		type = LWS_H2_FRAME_TYPE_SETTINGS;
		flags = 1;
		break;

	/*
	 * h2 only has PING... ACK = 0 = ping, ACK = 1 = pong
	 */

	case LWS_H2_PPS_PING:
	case LWS_H2_PPS_PONG:
		type = LWS_H2_FRAME_TYPE_PING;
		if (pps->type == LWS_H2_PPS_PING)
			lwsl_info("sending PING\n");
		else {
			lwsl_info("sending PONG\n");
			flags = LWS_H2_FLAG_SETTINGS_ACK;
		}

		memcpy(p, pps->u.ping.ping_payload, 8);
		m = 8;
		break;

	case LWS_H2_PPS_GOAWAY:
		lwsl_info("LWS_H2_PPS_GOAWAY\n");
		type = LWS_H2_FRAME_TYPE_GOAWAY;
		q = p;
		*q++ = (uint8_t)(pps->u.ga.highest_sid >> 24);
		*q++ = (uint8_t)(pps->u.ga.highest_sid >> 16);
		*q++ = (uint8_t)(pps->u.ga.highest_sid >> 8);
		*q++ = (uint8_t)(pps->u.ga.highest_sid);
		*q++ = (uint8_t)(pps->u.ga.err >> 24);
		*q++ = (uint8_t)(pps->u.ga.err >> 16);
		*q++ = (uint8_t)(pps->u.ga.err >> 8);
		*q++ = (uint8_t)(pps->u.ga.err);
		n = 0;
		while (n < (int)sizeof(pps->u.ga.str) && pps->u.ga.str[n])
			*q++ = (uint8_t)pps->u.ga.str[n++];
		m = lws_ptr_diff(q, p);
		h2n->we_told_goaway = 1;
		break;

	case LWS_H2_PPS_RST_STREAM:
		lwsl_info("LWS_H2_PPS_RST_STREAM\n");
		type = LWS_H2_FRAME_TYPE_RST_STREAM;
		sid = pps->u.rs.sid;
		q = p;
		*q++ = (uint8_t)(pps->u.rs.err >> 24);
		*q++ = (uint8_t)(pps->u.rs.err >> 16);
		*q++ = (uint8_t)(pps->u.rs.err >> 8);
		*q++ = (uint8_t)(pps->u.rs.err);
		m = 4;
		break;

	case LWS_H2_PPS_UPDATE_WINDOW:
		lwsl_info("Issuing LWS_H2_PPS_UPDATE_WINDOW: sid %d: add %d\n",
			    (int)pps->u.update_window.sid,
			    (int)pps->u.update_window.credit);
		type = LWS_H2_FRAME_TYPE_WINDOW_UPDATE;
		sid = pps->u.update_window.sid;
		q = p;
		*q++ = (uint8_t)((pps->u.update_window.credit >> 24) & 0x7f); /* 31b */
		*q++ = (uint8_t)(pps->u.update_window.credit >> 16);
		*q++ = (uint8_t)(pps->u.update_window.credit >> 8);
		*q++ = (uint8_t)(pps->u.update_window.credit);
		m = 4;
		break;

	default:
		/* nothing to send for it; done with it */
		return 0;
	}

	lws_h2_frame_header(buf, type, flags, sid, (unsigned int)m);

	return LWS_H2_FRAME_HEADER_LENGTH + m;
}

/*
 * The protocol packet's bytes are IO's: whatever follows from having sent
 * it.  Frees the pps.  Returns 1 when the connection is finished with (it
 * was our GOAWAY, or the consequences failed), else 0.
 */
int
lws_h2_pps_done(struct lws *wsi, struct lws_h2_protocol_send *pps)
{
	struct lws_h2_netconn *h2n = wsi->h2.h2n;
	struct lws *cwsi;
	int ret = 0;

	if (!pps)
		return 0;

	switch (pps->type) {
	case LWS_H2_PPS_ACK_SETTINGS:
		wsi->h2_acked_settings = 0;
		/* this is the end of the preface dance then? */
		if (lwsi_state(wsi) == LRS_H2_AWAIT_SETTINGS) {
			lws_wsi_event(wsi, LWS_WSIEV_H2_SETTINGS_ACKED);
#if defined(LWS_WITH_FILE_OPS)
			wsi->http.fop_fd = NULL;
#endif
			if (lws_is_ssl(lws_get_network_wsi(wsi)))
				break;

			if (wsi->a.vhost->options &
				LWS_SERVER_OPTION_H2_PRIOR_KNOWLEDGE)
				break;

			/*
			 * we need to treat the headers from the upgrade as the
			 * first job.  So these need to get shifted to sid 1.
			 */

			lws_context_lock(wsi->a.context, "h2 mig");
			lws_vhost_lock(wsi->a.vhost);

			h2n->swsi = __lws_wsi_server_new(wsi->a.vhost, wsi, 1);

			lws_vhost_unlock(wsi->a.vhost);
			lws_context_unlock(wsi->a.context);

			if (!h2n->swsi)
				{ lws_free(pps); return 1; }

			/* pass on the initial headers to SID 1 */
			h2n->swsi->stream.ah = wsi->stream.ah;
			wsi->stream.ah = NULL;

			lwsl_info("%s: inherited headers %p\n", __func__,
				  h2n->swsi->stream.ah);
			/*
			 * __lws_wsi_server_new() already gave sid 1 the peer's
			 * initial window as its tx credit; our own advertised
			 * window is what the peer may send us, not what we may
			 * send it.
			 */
			h2n->swsi->h2.initialized = 1;
			/* demanded by HTTP2 */
			h2n->swsi->h2.END_STREAM = 1;
			/*
			 * RFC 7540 3.2: the upgraded h1 request is stream 1
			 * and is in the half-closed (remote) state.  It never
			 * passes through the HEADERS end-of-frame path; the
			 * action below takes it out of LRS_HEADERS, so a later
			 * HEADERS on sid 1 reads as trailers, not a fresh
			 * request.
			 */
			lws_h2_state(h2n->swsi, LWS_H2_STATE_HALF_CLOSED_REMOTE);
			lwsl_info("servicing initial http request\n");

#if defined(LWS_WITH_SERVER)
			if (lws_http_action(h2n->swsi))
				{ lws_free(pps); return 1; }
#endif
				break;
		}
		break;

	case LWS_H2_PPS_GOAWAY:
		/* we said goodbye: nothing more goes on this connection */
		ret = 1;
		break;

	case LWS_H2_PPS_RST_STREAM:
		cwsi = lws_wsi_mux_from_id(wsi, pps->u.rs.sid);
		if (cwsi) {
			lwsl_debug("%s: closing cwsi %s %s %s (wsi %s)\n",
				   __func__, lws_wsi_tag(cwsi),
				   cwsi->role_ops->name,
				   cwsi->a.protocol->name, lws_wsi_tag(wsi));
			lws_close_free_wsi(cwsi, 0, "reset stream");
		}
		break;

	default:
		break;
	}

	lws_free(pps);

	return ret;
}

static int
lws_h2_parse_end_of_frame(struct lws *wsi);

/*
 * Frames arriving on the network connection let it live a bit longer while
 * streams are active on it... unless it is a client connection being kept
 * warm with no streams, whose keep-warm timeout a PING or WINDOW_UPDATE must
 * not displace.
 *
 * A client waits for the server with the context's timeout_secs, the same as
 * it does for anything else from the server.  The vhost keepalive_timeout is
 * how long a server waits on an idle client: applied to a client it kills a
 * response body after a short gap in its arrival, which on a lossy link with
 * TCP retransmit backoff happens all the time.
 *
 * A short (5s) keepalive timeout on a server affects the reverse proxy if the
 * onward box takes a long time to respond, eg to a POST.  The mount can
 * override the keepalive timeout, eg, to give the right behaviour depending
 * on reverse proxy for a particular server.
 */
static void
lws_h2_nwsi_rx_renew_timeout(struct lws *wsi)
{
	if (wsi->immortal_substream_count || lwsi_state(wsi) == LRS_IDLING)
		return;

	if (lwsi_role_client(wsi))
		lws_set_timeout(wsi, PENDING_TIMEOUT_HTTP_CONTENT,
				(int)wsi->a.context->timeout_secs);
	else
		lws_set_timeout(wsi, PENDING_TIMEOUT_HTTP_KEEPALIVE_IDLE,
				lws_wsi_keepalive_timeout_eff(wsi));
}

int
lws_h2_sid_recently_closed(struct lws_h2_netconn *h2n, uint32_t sid)
{
	int n;

	for (n = 0; n < LWS_H2_RECENT_CLOSED; n++)
		if (sid && h2n->recent_closed_sid[n] == sid)
			return 1;

	return 0;
}

void
lws_h2_sid_closed(struct lws_h2_netconn *h2n, uint32_t sid)
{
	h2n->recent_closed_sid[h2n->recent_closed_next] = sid;
	h2n->recent_closed_next = (uint8_t)((h2n->recent_closed_next + 1) %
					    LWS_H2_RECENT_CLOSED);
}

/*
 * The peer's new stream h2n->swsi can't have an ah now, so we won't serve
 * it: RST_STREAM REFUSED_STREAM, which tells the peer it is safe to retry
 * (RFC 9113 8.7), and the connection and its other streams go on (G-028).
 *
 * The stream is closed now, which also takes it off the ah wait list.  Its
 * header block is still decoded, into the sink, since the hpack dynamic
 * table is the whole connection's, as for a HEADERS for a stream we closed.
 * Its sid is recorded as closed, so whatever else the peer had in flight
 * for it is ignored.  The stream was never given a window, so only the
 * connection window needs anything for DATA it sends meanwhile, and the
 * straggling DATA handling does that.
 *
 * Nonzero only if the connection is failing anyway.
 */
static int
lws_h2_refuse_stream(struct lws *nwsi)
{
	struct lws_h2_netconn *h2n = nwsi->h2.h2n;
	struct lws_h2_protocol_send *pps;
	struct lws *swsi = h2n->swsi;

	lwsl_wsi_notice(swsi, "no ah for new stream, refusing it");

	pps = lws_h2_new_pps(LWS_H2_PPS_RST_STREAM);
	if (!pps)
		return 1;

	pps->u.rs.sid = h2n->sid;
	pps->u.rs.err = H2_ERR_REFUSED_STREAM;

	/*
	 * Not lws_h2_rst_stream(): that ignores the rest of the frame, but
	 * the block in it must still be decoded
	 */
	lws_close_free_wsi(swsi, LWS_CLOSE_STATUS_NOSTATUS, "h2 no ah");
	h2n->swsi = NULL;

	if (lws_h2_hpack_sink_start(nwsi)) {
		lws_free(pps);
		return 1;
	}

	h2n->cont_exp = !(h2n->flags & LWS_H2_FLAG_END_HEADERS);
	h2n->cont_exp_sid = h2n->sid;
	h2n->cont_exp_headers = 1;

	lws_pps_schedule(nwsi, pps);

	/*
	 * Not counted against the connection's reset budget: nothing was
	 * started for the stream, and the connection is meant to go on
	 * (G-028)
	 */

	return 0;
}

/*
 * The frame header part has just completely arrived.
 * Perform actions for header completion.
 */
static int
lws_h2_parse_frame_header(struct lws *wsi)
{
	struct lws_h2_netconn *h2n = wsi->h2.h2n;
	struct lws_h2_protocol_send *pps;
	int n, new_stream = 0;

	/*
	 * We just got the frame header
	 */
	h2n->count = 0;
	h2n->swsi = wsi;
	/* b31 is a reserved bit */
	h2n->sid = h2n->sid & 0x7fffffff;

	if (h2n->sid && !(h2n->sid & 1)) {
		char pes[32];
		lws_snprintf(pes, sizeof(pes), "Even Stream ID 0x%x", (unsigned int)h2n->sid);
		if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR, pes))
			return 1;

		return 0;
	}

	lws_h2_nwsi_rx_renew_timeout(wsi);

	if (h2n->sid)
		h2n->swsi = lws_wsi_mux_from_id(wsi, h2n->sid);

	lwsl_debug("%s (%s): fr hdr: typ 0x%x, fla 0x%x, sid 0x%x, len 0x%x\n",
		  lws_wsi_tag(wsi), lws_wsi_tag(h2n->swsi), h2n->type,
		  h2n->flags, (unsigned int)h2n->sid, (unsigned int)h2n->length);

	if (h2n->we_told_goaway && h2n->sid > h2n->highest_sid)
		h2n->type = LWS_H2_FRAME_TYPE_COUNT; /* ie, IGNORE */

	/*
	 * We already decided the connection is dead and queued the GOAWAY
	 * saying so... consume what the peer sends until it goes out and we
	 * close, but don't act on any of it (see lws_h2_goaway())
	 */

	if (h2n->goaway_queued)
		h2n->type = LWS_H2_FRAME_TYPE_COUNT; /* ie, IGNORE */

	if (h2n->type >= LWS_H2_FRAME_TYPE_COUNT) {
		lwsl_info("%s: ignoring unknown frame type %d (len %d)\n", __func__, h2n->type, (unsigned int)h2n->length);
		/* we MUST ignore frames we don't understand */
		h2n->type = LWS_H2_FRAME_TYPE_COUNT;
	}

	/*
	 * Even if we have decided to logically ignore this frame, we must
	 * consume the correct "frame length" amount of data to retain sync
	 */

	if (h2n->length > h2n->our_set.s[H2SET_MAX_FRAME_SIZE]) {
		/*
		 * peer sent us something bigger than we told
		 * it we would allow
		 */
		lwsl_info("%s: received oversize frame %d\n", __func__,
			  (unsigned int)h2n->length);
		return lws_h2_goaway(wsi, H2_ERR_FRAME_SIZE_ERROR,
			      "Peer ignored our frame size setting");
	}

	if (h2n->swsi)
		lwsl_info("%s: %s, State: %s, received cmd %d\n",
		  __func__, lws_wsi_tag(h2n->swsi),
		  h2_state_names[h2n->swsi->h2.h2_state], h2n->type);
	else {
		/* if it's data, either way no swsi means CLOSED state */
		if (h2n->type == LWS_H2_FRAME_TYPE_DATA) {
			if (h2n->sid <= h2n->highest_sid_opened) {
				/*
				 * The stream went away, but the peer had DATA
				 * for it already queued or in flight: as a
				 * client, the rest of a response we stopped
				 * reading; as a server, the rest of a request
				 * body we answered before it finished, whose
				 * stream we reset (RFC 9113 5.1: frames on a
				 * stream after we reset it are ignored).  The
				 * frame content is consumed and ignored, but
				 * it still consumed connection-level flow
				 * control window: unless the credit is given
				 * back, enough stragglers can wedge the whole
				 * connection for streams that are still
				 * alive.  A stream-level WINDOW_UPDATE for a
				 * closed sid would be a protocol error, so
				 * only the connection window is repaired.
				 */

				wsi->txc.peer_tx_cr_est -= (int)h2n->length;
				if (wsi->txc.peer_tx_cr_est <= 0 &&
				    lws_h2_update_conn_txcredit(wsi,
					65536 + (int)h2n->length))
					return 1;

				if (h2n->flags & LWS_H2_FLAG_END_STREAM)
					lwsl_notice("%s: stragging EOS\n", __func__);
				else {
					lwsl_wsi_notice(wsi, "ignoring straggling "
						"DATA (flags 0x%x, length %d)",
							h2n->flags, (int)h2n->length);
					/* ie, IGNORE */
					h2n->type = LWS_H2_FRAME_TYPE_COUNT;
				}
			} else {
				lwsl_info("%s: received %d bytes data for unknown sid %d, highest known %d\n",
						__func__, (int)h2n->length, (int)h2n->sid, (int)h2n->highest_sid_opened);

				/* idle (never opened): see below */
				if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
					"Data for nonexistent sid"))
					return 1;
				return 0;
			}
		}
		/*
		 * A sid above any we opened is idle, where only HEADERS or
		 * PRIORITY may arrive: anything else is a connection error of
		 * type PROTOCOL_ERROR (RFC 9113 5.1).  It's not STREAM_CLOSED,
		 * the stream never existed to be closed.
		 */
		if (h2n->sid > h2n->highest_sid_opened &&
		    h2n->type != LWS_H2_FRAME_TYPE_HEADERS &&
		    h2n->type != LWS_H2_FRAME_TYPE_PRIORITY) {
			lwsl_info("%s: %s, No child for sid %d, rxcmd %d\n",
			  __func__, lws_wsi_tag(h2n->swsi), (unsigned int)h2n->sid, h2n->type);
			if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
				     "Frame for idle sid"))
				return 1;
			return 0;
		}
	}

	if (h2n->swsi && h2n->sid && h2n->type != LWS_H2_FRAME_TYPE_COUNT &&
	    !(http2_rx_validity[h2n->swsi->h2.h2_state] & (1 << h2n->type))) {
		lwsl_info("%s: %s, State: %s, ILLEGAL cmdrx %d (OK 0x%x)\n",
			  __func__, lws_wsi_tag(h2n->swsi),
			  h2_state_names[h2n->swsi->h2.h2_state], h2n->type,
			  http2_rx_validity[h2n->swsi->h2.h2_state]);

		if (h2n->swsi->h2.h2_state == LWS_H2_STATE_CLOSED ||
		    h2n->swsi->h2.h2_state == LWS_H2_STATE_HALF_CLOSED_REMOTE)
			n = H2_ERR_STREAM_CLOSED;
		else
			n = H2_ERR_PROTOCOL_ERROR;
		if (lws_h2_goaway(wsi, (unsigned int)n, "invalid rx for state"))
			return 1;

		return 0;
	}

	if (h2n->cont_exp && h2n->type != LWS_H2_FRAME_TYPE_COUNT &&
	    (h2n->cont_exp_sid != h2n->sid ||
			      h2n->type != LWS_H2_FRAME_TYPE_CONTINUATION)) {
		lwsl_info("%s: expected cont on sid %u (got %d on sid %u)\n",
			  __func__, (unsigned int)h2n->cont_exp_sid, h2n->type,
			  (unsigned int)h2n->sid);
		h2n->cont_exp = 0;
		if (h2n->cont_exp_headers)
			n = H2_ERR_COMPRESSION_ERROR;
		else
			n = H2_ERR_PROTOCOL_ERROR;
		if (lws_h2_goaway(wsi, (unsigned int)n, "Continuation hdrs State"))
			return 1;

		return 0;
	}

	switch (h2n->type) {
	case LWS_H2_FRAME_TYPE_DATA:
		lwsl_info("seen incoming LWS_H2_FRAME_TYPE_DATA start\n");
		if (!h2n->sid) {
			lwsl_info("DATA: 0 sid\n");
			if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR, "DATA 0 sid"))
				return 1;
			break;
		}
		lwsl_info("Frame header DATA: sid %u, flags 0x%x, len %u\n",
				(unsigned int)h2n->sid, h2n->flags,
				(unsigned int)h2n->length);

		if (!h2n->swsi) {
			lwsl_notice("DATA: NULL swsi\n");
			break;
		}

		lwsl_info("DATA rx on state %d\n", h2n->swsi->h2.h2_state);

		if (
		    h2n->swsi->h2.h2_state == LWS_H2_STATE_HALF_CLOSED_REMOTE ||
		    h2n->swsi->h2.h2_state == LWS_H2_STATE_CLOSED) {
			if (lws_h2_goaway(wsi, H2_ERR_STREAM_CLOSED, "conn closed"))
				return 1;
			break;
		}

#if defined(LWS_WITH_CLIENT)
		/*
		 * RFC 9113 8.1: a response starts with its HEADERS, the final
		 * one after any 1xx, and DATA before them is malformed.  Taken,
		 * it reached the app as body of a response it had no status
		 * or headers for yet.
		 */
		if (h2n->swsi->client_mux_substream &&
		    lwsi_hdrs_pending(h2n->swsi)) {
			if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
					  "DATA before response HEADERS"))
				return 1;
			break;
		}
#endif

		/*
		 * The peer is sending us DATA for a stream it has open: the
		 * connection is valid, as a PING's ack would say.  That ack
		 * can't say it in time while the peer keeps us busy: it waits
		 * behind the DATA already in flight to us, which while we
		 * consume it slowly, eg, writing a download to flash, can
		 * take longer to reach us than the gap between the validity
		 * ping and the hangup.  It's the same as a WINDOW_UPDATE
		 * confirming it when we are the one sending.
		 */
		lws_validity_confirmed(wsi);

		break;

	case LWS_H2_FRAME_TYPE_PRIORITY:
		lwsl_info("LWS_H2_FRAME_TYPE_PRIORITY complete frame\n");
		if (!h2n->sid) {
			if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
				      "Priority has 0 sid"))
				return 1;
			break;
		}
		if (h2n->length != 5) {
			if (lws_h2_goaway(wsi, H2_ERR_FRAME_SIZE_ERROR,
				      "Priority has length other than 5"))
				return 1;
			break;
		}
		break;
	case LWS_H2_FRAME_TYPE_PUSH_PROMISE:
                h2n->cont_count = 0;
                lwsl_info("LWS_H2_FRAME_TYPE_PUSH_PROMISE complete frame\n");
		if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR, "Server only"))
			return 1;
		break;

	case LWS_H2_FRAME_TYPE_GOAWAY:
		lwsl_debug("LWS_H2_FRAME_TYPE_GOAWAY received\n");
		break;

	case LWS_H2_FRAME_TYPE_RST_STREAM:
		if (!h2n->sid)
			return 1;
		if (!h2n->swsi) {
			if (h2n->sid <= h2n->highest_sid_opened)
				break;
			return lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
				      "crazy sid on RST_STREAM");
		}
		if (h2n->length != 4) {
			if (lws_h2_goaway(wsi, H2_ERR_FRAME_SIZE_ERROR,
				      "RST_STREAM can only be length 4"))
				return 1;
			break;
		}
		lws_h2_state(h2n->swsi, LWS_H2_STATE_CLOSED);
		break;

	case LWS_H2_FRAME_TYPE_SETTINGS:
		lwsl_info("LWS_H2_FRAME_TYPE_SETTINGS complete frame\n");
		/* nonzero sid on settings is illegal */
		if (h2n->sid) {
			if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
					 "Settings has nonzero sid"))
				return 1;
			break;
		}

		if (!(h2n->flags & LWS_H2_FLAG_SETTINGS_ACK)) {
			if (h2n->length % 6) {
				if (lws_h2_goaway(wsi, H2_ERR_FRAME_SIZE_ERROR,
						 "Settings length error"))
					return 1;
				break;
			}

			if (h2n->type == LWS_H2_FRAME_TYPE_COUNT)
				return 0;

			if (lws_wsi_is_mux_nwsi(wsi) &&
#if defined(LWS_WITH_CLIENT)
			    (!(wsi->flags & LCCSCF_H2_QUIRK_NGHTTP2_END_STREAM) ||
#else
			    (
#endif
					    !wsi->h2_acked_settings)) {

				pps = lws_h2_new_pps(LWS_H2_PPS_ACK_SETTINGS);
				if (!pps)
					return 1;
				lws_pps_schedule(wsi, pps);
				wsi->h2_acked_settings = 1;
			}
			break;
		}
		/* came to us with ACK set... not allowed to have payload */

		if (h2n->length) {
			if (lws_h2_goaway(wsi, H2_ERR_FRAME_SIZE_ERROR,
				      "Settings with ACK not allowed payload"))
				return 1;
			break;
		}
		break;
	case LWS_H2_FRAME_TYPE_PING:
		if (h2n->sid) {
			if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
				      "Ping has nonzero sid"))
				return 1;
			break;
		}
		if (h2n->length != 8) {
			if (lws_h2_goaway(wsi, H2_ERR_FRAME_SIZE_ERROR,
				      "Ping payload can only be 8"))
				return 1;
			break;
		}
		break;
	case LWS_H2_FRAME_TYPE_CONTINUATION:
		lwsl_info("LWS_H2_FRAME_TYPE_CONTINUATION: sid = %u %d %d\n",
			  (unsigned int)h2n->sid, (int)h2n->cont_exp,
			  (int)h2n->cont_exp_sid);

		if (++h2n->cont_count > 64) {
			return lws_h2_goaway(wsi, H2_ERR_ENHANCE_YOUR_CALM,
				      "CONTINUATION flood");
		}

		if (!h2n->cont_exp ||
		     h2n->cont_exp_sid != h2n->sid ||
		     !h2n->sid ||
		     (!h2n->swsi && !h2n->hpack_no_store)) {
			if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
				      "unexpected CONTINUATION"))
				return 1;
			break;
		}

		if (h2n->hpack_no_store) {
			/* no stream to track END_HEADERS on, cont_exp is it */
			if (h2n->flags & LWS_H2_FLAG_END_HEADERS)
				h2n->cont_exp = 0;
			break;
		}

		if (h2n->swsi->h2.END_HEADERS) {
			if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
				      "END_HEADERS already seen"))
				return 1;
			break;
		}
		/*
		 * END_STREAM is in HEADERS, skip resetting it (enforced at
		 * update_end_headers by the frame type check there)
		 */
		goto update_end_headers;

	case LWS_H2_FRAME_TYPE_HEADERS:
		h2n->hpack_total_hdr_len = 0;
		h2n->cont_count = 0;
		h2n->hpack_no_store = 0;
		h2n->hpack_trailers_oversized = 0;
		lwsl_info("HEADERS: frame header: sid = %u\n",
				(unsigned int)h2n->sid);

		/*
		 * A HEADERS frame always begins a new header block, so the
		 * hpack decoder must be sitting at a field-line boundary.
		 *
		 * The decoder state is connection-wide but the ah it decodes
		 * into is per-stream, so resuming a half-decoded field line
		 * here would apply it to whichever stream this HEADERS names.
		 * Connection-scoped state (hpack, value, hdr_idx, huff...)
		 * and stream-scoped state (ah->parser_state, ah->nfrag,
		 * ah->unk_pos) would then be describing different headers.
		 */

		if (h2n->hpack != HPKS_TYPE) {
			lwsl_info("%s: HEADERS mid hpack field (state %d)\n",
				  __func__, h2n->hpack);
			if (lws_h2_goaway(wsi, H2_ERR_COMPRESSION_ERROR,
				      "HEADERS mid hpack field"))
				return 1;
			break;
		}

		if (!h2n->sid) {
			return lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR, "sid 0");
		}

		if (h2n->swsi && !h2n->swsi->h2.END_STREAM &&
		    h2n->swsi->h2.END_HEADERS &&
		    !(h2n->flags & LWS_H2_FLAG_END_STREAM)) {
			return lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
				      "extra HEADERS together");
		}

		/*
		 * A stream that has moved away from an http role (eg, an
		 * established ws-over-h2 stream, RFC 8441) no longer has an
		 * ah to decode a header block into, and
		 * lws_header_table_attach() asserts on non-http roles.  We
		 * can't ignore the block either, since the hpack dynamic
		 * table is shared by the whole connection, so it's a
		 * connection error.
		 */
		if (h2n->swsi && !lwsi_role_http(h2n->swsi)) {
			if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
				      "HEADERS on non-http stream"))
				return 1;
			break;
		}

#if defined(LWS_WITH_CLIENT)
		if (lwsi_role_client(wsi)) {
			if (h2n->sid) {
				h2n->swsi = lws_wsi_mux_from_id(wsi, h2n->sid);
				lwsl_info("HEADERS: nwsi %s: sid %u mapped "
					  "to wsi %s\n", lws_wsi_tag(wsi),
					  (unsigned int)h2n->sid,
					  lws_wsi_tag(h2n->swsi));
				if (!h2n->swsi) {
					/*
					 * The stream is gone -- typically we
					 * closed it while the peer's HEADERS
					 * for it was already in flight.  We
					 * still have to decode the block: the
					 * hpack dynamic table is shared by the
					 * whole connection, and dropping a
					 * block leaves ours permanently out of
					 * step with the peer's, so every later
					 * indexed field line on the connection
					 * silently resolves to the wrong entry.
					 *
					 * Decode it into the sink instead, and
					 * store nothing.
					 */
					if (lws_h2_hpack_sink_start(wsi))
						return 1;

					h2n->cont_exp = !(h2n->flags &
						     LWS_H2_FLAG_END_HEADERS);
					h2n->cont_exp_sid = h2n->sid;
					h2n->cont_exp_headers = 1;

					break;
				}

				/*
				 * A response on a stream we have not sent a
				 * request on yet (the peer's HEADERS on our
				 * idle sid, RFC 9113 5.1) must be refused here,
				 * before any of its payload reaches hpack.  The
				 * stream's ah still holds the pending request's
				 * headers, which the block would decode over,
				 * leaving their fragment metadata describing
				 * the peer's bytes, or none, when the request
				 * is composed from it later.
				 */
				if (h2n->swsi->client_mux_substream &&
				    lwsi_state(h2n->swsi) ==
					    LRS_H2_WAITING_TO_SEND_HEADERS) {
					if (lws_h2_goaway(wsi,
						  H2_ERR_PROTOCOL_ERROR,
						  "HEADERS on unsent stream"))
						return 1;
					break;
				}
			}
			goto update_end_headers;
		}
#endif

		/*
		 * A stream of the peer's we finished with, its trailers
		 * already on their way when we did.  That's not a new stream
		 * on a lower id than one already opened, a connection error
		 * (RFC 9113 5.1.1), and its block still has to be decoded:
		 * the hpack dynamic table is shared by the whole connection.
		 * Into the sink then, the way a client does for a stream it
		 * closed.
		 */
		if (!h2n->swsi && lws_h2_sid_recently_closed(h2n, h2n->sid)) {
			lwsl_info("%s: HEADERS for closed sid %u, sinking\n",
				  __func__, (unsigned int)h2n->sid);
			if (lws_h2_hpack_sink_start(wsi))
				return 1;

			h2n->cont_exp = !(h2n->flags & LWS_H2_FLAG_END_HEADERS);
			h2n->cont_exp_sid = h2n->sid;
			h2n->cont_exp_headers = 1;

			break;
		}

		if (!h2n->swsi) {
			/* no more children allowed by parent */
			if (lws_wsi_mux_child_count(wsi) + 1 >
			    wsi->h2.h2n->our_set.s[H2SET_MAX_CONCURRENT_STREAMS]) {
				return lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
				"Another stream not allowed");

			}

			/*
			 * The peer has sent us a HEADERS implying the creation
			 * of a new stream
			 */

			lws_context_lock(wsi->a.context, "h2 new str");
			lws_vhost_lock(wsi->a.vhost);

			h2n->swsi = __lws_wsi_server_new(wsi->a.vhost, wsi,
						         h2n->sid);

			lws_vhost_unlock(wsi->a.vhost);
			lws_context_unlock(wsi->a.context);

			if (!h2n->swsi) {
				return lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
					      "OOM");

			}

			if (h2n->sid >= h2n->highest_sid)
				h2n->highest_sid = h2n->sid + 2;

			h2n->swsi->h2.initialized = 1;
			new_stream = 1;
		}

		if (!h2n->swsi->stream.ah && !new_stream &&
		    lwsi_role_server(h2n->swsi) &&
		    !lwsi_hdrs_pending(h2n->swsi)) {
			/*
			 * Trailers, on a stream that gave its ah back after
			 * its dispatch.  Nothing in them is kept, so they
			 * don't take an ah from the pool again, where a full
			 * pool would fail the connection: they are decoded
			 * into the sink, for the dynamic table, and the stream
			 * and their END_STREAM go on as usual (G-028)
			 */
			if (lws_h2_hpack_sink_trailers(h2n->swsi))
				return 1;
		} else if (!h2n->swsi->stream.ah) {
			lws_ah_attach_result_t ar;

			/*
			 * A request the peer has more to send for, eg, a
			 * POST's body, holds its ah until it does: only so
			 * many of those per connection (G-028)
			 */
			if (new_stream &&
			    !(h2n->flags & LWS_H2_FLAG_END_STREAM) &&
			    lws_mux_ah_cap_reached(h2n->swsi))
				return lws_h2_refuse_stream(wsi);

			/*
			 * ah needs attaching to child wsi, even though
			 * we only fill it from network wsi
			 */
			ar = lws_header_table_attach(h2n->swsi, 0);

			if (ar == LWS_AH_ATTACH_WSI_GONE)
				/*
				 * The stream wsi was closed and freed inside
				 * the attach.  We are returning failure on
				 * the *network* wsi, which is still alive,
				 * but h2n->swsi is now dangling and neither
				 * we nor the frame teardown may touch it.
				 */
				h2n->swsi = NULL;

			if (ar == LWS_AH_ATTACH_WAITING)
				/*
				 * No ah for it now (the pool is in use, or
				 * peer limits): that is this request's
				 * problem, not the connection's
				 */
				return lws_h2_refuse_stream(wsi);

			if (ar != LWS_AH_ATTACH_OK) {
				lwsl_err("%s: Failed to get ah\n", __func__);
				return 1;
			}
		}

		/* only a stream we take on gets its window */
		if (new_stream &&
		    lws_h2_update_peer_txcredit(h2n->swsi,
					(unsigned int)h2n->swsi->mux.my_sid,
					LWS_H2_STREAM_RX_CREDIT))
			goto cleanup_wsi_l;

		/*
		 * The first use of a new stream identifier implicitly closes
		 * all streams in the "idle" state that might have been
		 * initiated by that peer with a lower-valued stream identifier.
		 *
		 * For example, if a client sends a HEADERS frame on stream 7
		 * without ever sending a frame on stream 5, then stream 5
		 * transitions to the "closed" state when the first frame for
		 * stream 7 is sent or received.
		 */
		lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				lws_dll2_get_head(&wsi->mux.child_list_owner)) {
			struct lws *w = lws_container_of(d, struct lws,
							 mux.sibling_list);
			if (w->mux.my_sid < h2n->sid &&
			    w->h2.h2_state == LWS_H2_STATE_IDLE)
				lws_close_free_wsi(w, 0, "h2 sid close");
		} lws_end_foreach_dll_safe(d, d1);

		h2n->cont_exp = !(h2n->flags & LWS_H2_FLAG_END_HEADERS);
		h2n->cont_exp_sid = h2n->sid;
		h2n->cont_exp_headers = 1;
	//	lws_header_table_reset(h2n->swsi, 0);

update_end_headers:
		/*
		 * Whatever path brought us here, hpack must have an ah on
		 * the stream to decode into (the client path above does not
		 * attach one, and the ah is dropped on eg, ws upgrade)...
		 * except a server stream's trailers, decoded into the sink
		 */
		if (!h2n->swsi->stream.ah &&
		    (!lwsi_role_server(h2n->swsi) ||
		     lwsi_hdrs_pending(h2n->swsi) || !h2n->hpack_sink)) {
			if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
				      "HEADERS on stream without ah"))
				return 1;
			break;
		}

		/*
		 * RFC 9113 8.1: a trailer block must not carry pseudo-header
		 * fields.  hpack refuses a pseudo-header after a normal one;
		 * a first block made only of pseudo-headers (legal) left that
		 * gate open, so close it explicitly for the trailers.
		 */
		if (!lwsi_hdrs_pending(h2n->swsi))
			h2n->swsi->seen_nonpseudoheader = 1;

		/*
		 * RFC 7540 6.10: the only flag defined on CONTINUATION is
		 * END_HEADERS, all the other bits are undefined and must be
		 * ignored.  h2n->flags is the flags byte of the frame we are
		 * handling right now, so only a HEADERS may be allowed to say
		 * anything about the stream's END_STREAM here -- otherwise a
		 * CONTINUATION whose flags happen to lack b0 silently clears an
		 * END_STREAM the peer already declared in its HEADERS (and one
		 * with b0 set invents one he never sent).
		 */

		if (h2n->type == LWS_H2_FRAME_TYPE_HEADERS) {
			if (lws_check_opt(h2n->swsi->a.vhost->options,
				LWS_SERVER_OPTION_VH_H2_HALF_CLOSED_LONG_POLL)) {

				/*
				 * We don't directly timeout streams that enter
				 * the half-closed remote state, allowing
				 * immortal long poll
				 */
				lws_mux_mark_immortal(h2n->swsi);
				lwsl_info("%s: %s: h2 stream entering long poll\n",
					  __func__, lws_wsi_tag(h2n->swsi));

			} else {
				h2n->swsi->h2.END_STREAM =
					!!(h2n->flags & LWS_H2_FLAG_END_STREAM);
				lwsl_debug("%s: hdr END_STREAM = %d\n",__func__,
					   h2n->swsi->h2.END_STREAM);
			}
		}

		/* no END_HEADERS means CONTINUATION must come */
		h2n->swsi->h2.END_HEADERS =
				!!(h2n->flags & LWS_H2_FLAG_END_HEADERS);
		lwsl_info("%s: %s: END_HEADERS %d\n", __func__, lws_wsi_tag(h2n->swsi),
			  h2n->swsi->h2.END_HEADERS);
		if (h2n->swsi->h2.END_HEADERS)
			h2n->cont_exp = 0;
		lwsl_debug("END_HEADERS %d\n", h2n->swsi->h2.END_HEADERS);
		break;

cleanup_wsi_l:

		return 1;

	case LWS_H2_FRAME_TYPE_WINDOW_UPDATE:
		if (h2n->length != 4) {
			if (lws_h2_goaway(wsi, H2_ERR_FRAME_SIZE_ERROR,
				      "window update frame not 4"))
				return 1;
			break;
		}
		lwsl_info("LWS_H2_FRAME_TYPE_WINDOW_UPDATE\n");
		break;
	case LWS_H2_FRAME_TYPE_COUNT:
		break;
	default:
		lwsl_info("%s: ILLEGAL FRAME TYPE %d\n", __func__, h2n->type);
		h2n->type = LWS_H2_FRAME_TYPE_COUNT; /* ie, IGNORE */
		break;
	}

	return 0;
}

static const char * const method_names[] = {
	"GET", "POST",
#if defined(LWS_WITH_HTTP_UNCOMMON_HEADERS)
	"OPTIONS", "PUT", "PATCH", "DELETE",
#endif
	"CONNECT", "HEAD"
};
static unsigned char method_index[] = {
	WSI_TOKEN_GET_URI,
	WSI_TOKEN_POST_URI,
#if defined(LWS_WITH_HTTP_UNCOMMON_HEADERS)
	WSI_TOKEN_OPTIONS_URI,
	WSI_TOKEN_PUT_URI,
	WSI_TOKEN_PATCH_URI,
	WSI_TOKEN_DELETE_URI,
#endif
	WSI_TOKEN_CONNECT,
	WSI_TOKEN_HEAD_URI,
};

/*
 * The last byte of the whole frame has been handled.
 * Perform actions for frame completion.
 *
 * This is the crunch time for parsing that may have occured on a network
 * wsi with a pending partial send... we may call lws_http_action() to send
 * a response, conflicting with the partial.
 *
 * So in that case we change the wsi state and do the lws_http_action() in the
 * WRITABLE handler as a priority.
 */
#if defined(LWS_WITH_CLIENT)
/* the client's sid 1 gets a copy of the connection's request stash */
static int
lws_h2_client_migrate_stash(struct lws *swsi, struct lws *wsi)
{
	const char *cisin[CIS_COUNT];
	int m;

	for (m = 0; m < CIS_COUNT; m++)
		cisin[m] = wsi->stash->cis[m];
	if (lws_client_stash_create(swsi, cisin))
		return 1;
	swsi->stash->opaque_user_data = wsi->stash->opaque_user_data;

	return 0;
}
#endif

static int
lws_h2_parse_end_of_frame(struct lws *wsi)
{
	struct lws_h2_netconn *h2n = wsi->h2.h2n;
	struct lws *eff_wsi = wsi;
	const char *p;
	int n;

	h2n->frame_state = 0;
	h2n->count = 0;

	if (h2n->sid)
		h2n->swsi = lws_wsi_mux_from_id(wsi, h2n->sid);

	if (h2n->sid > h2n->highest_sid)
		h2n->highest_sid = h2n->sid;

	if (h2n->collected_priority && (h2n->dep & ~(1u << 31)) == h2n->sid) {
		if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR, "depends on own sid"))
			return 1;
		return 0;
	}

	switch (h2n->type) {

	case LWS_H2_FRAME_TYPE_SETTINGS:

#if defined(LWS_WITH_CLIENT)
		if (lwsi_role_client(wsi) && !lws_wsi_client_nwsi_migrated(wsi) &&
		    !(h2n->flags & LWS_H2_FLAG_SETTINGS_ACK)) {
			/*
			 * Migrate the original client ask on to substream 1.
			 *
			 * Until the ask has moved, the connection is still the
			 * user's wsi, and its close tells him the connection
			 * failed.  Once it moved, sid 1 is his, and its close
			 * tells him.  In between, his protocol and pss would
			 * be on one and his request on the other, and neither
			 * close would tell him anything: so everything that
			 * can fail is done first, before anything moves.
			 */
#if defined(LWS_WITH_SECURE_STREAMS)
			if (wsi->for_ss && !lws_get_opaque_user_data(wsi))
				return 1;
#endif
			/*
			 * we need to treat the headers from the upgrade as the
			 * first job.  So these need to get shifted to sid 1.
			 */
			lws_context_lock(wsi->a.context, "h2 mig");
			lws_vhost_lock(wsi->a.vhost);

			h2n->swsi = __lws_wsi_server_new(wsi->a.vhost, wsi, 1);

			lws_vhost_unlock(wsi->a.vhost);
			lws_context_unlock(wsi->a.context);

			if (!h2n->swsi)
				return 1;

			/*
			 * The request's stash, that a digest auth retry takes
			 * its credentials from, and a redirect judges where
			 * they may go by.  A copy: alt-svc still reads the
			 * connection's address and host from its own
			 */
			if (
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
			    lws_fi(&wsi->fic, "h2_client_migrate_oom") ||
#endif
			    (wsi->stash &&
			     lws_h2_client_migrate_stash(h2n->swsi, wsi))) {
				/*
				 * Nothing of the user's is on it: it goes as
				 * lws' own, and the connection's close tells
				 * him
				 */
				h2n->swsi->internal = 1;
				lws_close_free_wsi(h2n->swsi,
						   LWS_CLOSE_STATUS_NOSTATUS,
						   "h2 migration OOM");
				h2n->swsi = NULL;

				return 1;
			}

#if defined(LWS_WITH_FILE_OPS)
			wsi->http.fop_fd = NULL;
#endif
			lwsl_info("%s: migrating\n", __func__);
			lws_wsi_event(wsi, LWS_WSIEV_MUX_MIGRATED);
			h2n->sid = 1;

			assert(lws_wsi_mux_from_id(wsi, 1) == h2n->swsi);

			lws_wsi_event_role(h2n->swsi, LWS_WSIEV_MUX_STREAM_ADOPTED,
					   &role_ops_h2);

			/*
			 * Pass on the initial headers to SID 1.  Do the
			 * pointer handoff atomically: there are failure
			 * paths between here and the end of the migration
			 * (eg, a missing ss binding) that return early,
			 * and both wsis sharing the ah afterwards leads to
			 * a double-detach and use-after-free when the ah is
			 * eventually destroyed.
			 */
			h2n->swsi->stream.ah = wsi->stream.ah;
			wsi->stream.ah = NULL;
			if (h2n->swsi->stream.ah)
				h2n->swsi->stream.ah->wsi = h2n->swsi;
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
			lws_fi_import(&h2n->swsi->fic, &wsi->fic);
#endif
			h2n->swsi->client_mux_substream = 1;
#if defined(LWS_ROLE_WS)
			/*
			 * If the original client ask was a ws connection, the
			 * migrated stream carries it (RFC 8441 extended
			 * CONNECT); without this the h2 client handshake
			 * issues a plain GET and the ws ask is lost.
			 */
			if (wsi->ws) {
				h2n->swsi->ws = wsi->ws;
				wsi->ws = NULL;
				h2n->swsi->do_ws = 1;
			}
#endif
#if defined(LWS_WITH_CLIENT)
			h2n->swsi->flags = wsi->flags;
			/*
			 * The no-follow preference lives in its own bitfield,
			 * it has to be brought over separately or the first
			 * stream on the connection follows redirects the user
			 * code asked not to follow
			 */
			h2n->swsi->client_no_follow_redirect =
					wsi->client_no_follow_redirect;
			/* ... as does whose choice his vhost was */
			h2n->swsi->client_vhost_given =
					wsi->client_vhost_given;
			/*
			 * ... and so does where the request started, if it
			 * has been redirected, which judges where it may take
			 * its credentials (lws_client_redirect_creds_ok())
			 */
			h2n->swsi->cli_redir_origin = wsi->cli_redir_origin;
			wsi->cli_redir_origin = NULL;
			/*
			 * ... and how many times it has been sent round
			 * already, by redirects or auth challenges: each
			 * round restarts the wsi and migrates to a new
			 * stream wsi here, and without the count coming
			 * along lws_client_reset()'s limit is never reached
			 */
			h2n->swsi->redirects = wsi->redirects;
#if defined(LWS_WITH_HTTP_DIGEST_AUTH)
			/*
			 * ... and the answer to a digest challenge, if any,
			 * and that there has been one
			 */
			h2n->swsi->http.digest_auth_hdr =
						wsi->http.digest_auth_hdr;
			wsi->http.digest_auth_hdr = NULL;
			h2n->swsi->client_digest_answered =
						wsi->client_digest_answered;
#endif
#if defined(LWS_WITH_CONMON)
			/* sid1 needs to represent the connection experience
			 * ... we take over responsibility for the DNS list
			 * copy as well
			 */
			h2n->swsi->conmon = wsi->conmon;
			h2n->swsi->conmon_datum = wsi->conmon_datum;
			wsi->conmon.dns_results_copy = NULL;
#endif
#endif /* CLIENT */

#if defined(LWS_WITH_SECURE_STREAMS)
			if (wsi->for_ss) {
				/* its handle was checked before anything moved */
				lws_ss_handle_t *h = (lws_ss_handle_t *)lws_get_opaque_user_data(wsi);

				h2n->swsi->for_ss = 1;
				wsi->for_ss = 0;

				if (h->wsi == wsi)
					h->wsi = h2n->swsi;
			}
#endif

			h2n->swsi->a.protocol = wsi->a.protocol;
			if (h2n->swsi->user_space &&
			    !h2n->swsi->user_space_externally_allocated)
				lws_free(h2n->swsi->user_space);
			h2n->swsi->user_space = wsi->user_space;
			h2n->swsi->user_space_externally_allocated =
					wsi->user_space_externally_allocated;
			/*
			 * The length travels with the user space: the
			 * zombie sul check bounds itself by it when the
			 * stream's wsi is closed, and the stream kept
			 * whatever length its own user space had, which
			 * is not the block it is now holding
			 */
			h2n->swsi->user_space_len = wsi->user_space_len;
			h2n->swsi->a.opaque_user_data = wsi->a.opaque_user_data;
			wsi->a.opaque_user_data = NULL;
			h2n->swsi->txc.manual_initial_tx_credit =
					wsi->txc.manual_initial_tx_credit;
			/*
			 * How long the connection is kept warm is the ask's
			 * too.  Followed on a redirect, the stream is adopted
			 * again (lws_wsi_h2_adopt()) and gives the connection
			 * what it has: without it, 0, which is no keep-warm
			 * timeout at all, and the idle connection stayed
			 * until its validity check hung it up
			 */
			h2n->swsi->keep_warm_secs = wsi->keep_warm_secs;

#if defined(LWS_WITH_TLS)
			lws_strncpy(h2n->swsi->alpn, wsi->alpn,
					sizeof(wsi->alpn));
#endif

			wsi->user_space = NULL;

			lwsl_info("%s: MIGRATING nwsi %s -> swsi %s\n", __func__,
				  lws_wsi_tag(wsi), lws_wsi_tag(h2n->swsi));
			h2n->swsi->txc.tx_cr = (int32_t)
				h2n->peer_set.s[H2SET_INITIAL_WINDOW_SIZE];
			lwsl_info("%s: initial tx credit on %s: %d\n",
				  __func__, lws_wsi_tag(h2n->swsi),
				  (int)h2n->swsi->txc.tx_cr);
			h2n->swsi->h2.initialized = 1;

			/* set our initial window size */
			if (!wsi->h2.initialized) {
				/*
				 * SETTINGS_INITIAL_WINDOW_SIZE applies to stream
				 * windows only: the connection window starts at
				 * 65535 and is only changed by WINDOW_UPDATE
				 * frames.  If we seed it from the peer's stream
				 * setting instead (servers commonly advertise
				 * 0x10000), a legal connection WINDOW_UPDATE of
				 * +0x7fff0000 then computes one past the 2^31-1
				 * cap and we wrongly GOAWAY the server
				 */
				wsi->txc.tx_cr = 65535;
				wsi->h2.initialized = 1;
			}

			lws_callback_on_writable(h2n->swsi);

			/*
			 * Its ack was queued when its frame header came, as
			 * every SETTINGS' is (lws_h2_parse_frame_header()):
			 * not again from here.  One SETTINGS has one ack
			 * (RFC 9113 6.5.3), and this one had two, unless
			 * LCCSCF_H2_QUIRK_NGHTTP2_END_STREAM, while the
			 * first was still queued
			 */

			/* also attach any queued guys */

			lws_wsi_mux_apply_queue(wsi);
		} else
			if (lwsi_role_client(wsi) &&
			    !(h2n->flags & LWS_H2_FLAG_SETTINGS_ACK) &&
			    !lws_dll2_is_empty(&wsi->dll2_cli_txn_queue_owner))
				/*
				 * A later SETTINGS may have raised the peer's
				 * MAX_CONCURRENT_STREAMS: transactions queued
				 * behind the old limit may go now.  Only a
				 * stream closing re-applied the queue before,
				 * and with none open to close that never came
				 */
				lws_wsi_mux_apply_queue(wsi);
#endif
		break;

	case LWS_H2_FRAME_TYPE_CONTINUATION:
	case LWS_H2_FRAME_TYPE_HEADERS:

		if (h2n->hpack_no_store) {
			/*
			 * We sank this block: there is no stream to dispatch
			 * it to, and nothing was stored.  But it still had to
			 * be a well-formed header block, since the dynamic
			 * table it just updated is the whole connection's.
			 */

			if (h2n->last_action_dyntable_resize) {
				if (lws_h2_goaway(wsi, H2_ERR_COMPRESSION_ERROR,
					"dyntable resize last in headers"))
					return 1;
				break;
			}

			if (h2n->cont_exp)
				/* CONTINUATION still to come */
				break;

			if (h2n->hpack != HPKS_TYPE) {
				lwsl_info("%s: sunk hpack incomplete %d\n",
					  __func__, h2n->hpack);
				if (lws_h2_goaway(wsi, H2_ERR_COMPRESSION_ERROR,
					      "hpack incomplete"))
					return 1;
				break;
			}

			h2n->hpack_no_store = 0;
			break;
		}

		if (!h2n->swsi)
			break;

		/* service the http request itself */

		if (h2n->last_action_dyntable_resize) {
			if (lws_h2_goaway(wsi, H2_ERR_COMPRESSION_ERROR,
				"dyntable resize last in headers"))
				return 1;
			break;
		}

		if (!h2n->swsi->h2.END_HEADERS) {
			/* we are not finished yet */
			lwsl_info("withholding http action for continuation\n");
			h2n->cont_exp_sid = h2n->sid;
			h2n->cont_exp = 1;
			break;
		}

		/* confirm the hpack stream state is reasonable for finishing */

		if (h2n->hpack != HPKS_TYPE) {
			/* hpack incomplete */
			lwsl_info("hpack incomplete %d (type %d, len %u)\n",
				  h2n->hpack, h2n->type,
				  (unsigned int)h2n->hpack_len);
			if (lws_h2_goaway(wsi, H2_ERR_COMPRESSION_ERROR,
				      "hpack incomplete"))
				return 1;
			break;
		}

		/* this is the last part of HEADERS */

		/*
		 * h2 carries the request authority in :authority rather than a
		 * Host header, but server-side code asks for the Host it would
		 * have seen on h1 and has nothing else to answer it with -- so
		 * anything composing an absolute URL of its own from the Host
		 * (an oauth redirect_uri, an RFC 9207 iss) silently got nothing
		 * on h2 and fell back to whatever default it had.  h3 already
		 * mirrors the two when it decodes the pseudo-header.
		 *
		 * Do it here, once the whole block is decoded, and only when no
		 * Host arrived: per-header is not safe, because lws_frag_start()
		 * *chains* a second fragment onto a token that already has one,
		 * so a real Host arriving after :authority would append to the
		 * mirrored copy and lws_hdr_copy() would then hand out the two
		 * joined with a comma.
		 *
		 * Alias it rather than copy it: a request whose headers just
		 * fit the ah must not be refused over a Host the peer never
		 * sent.
		 */
		if (lwsi_hdrs_pending(h2n->swsi) &&
		    !lws_hdr_extant(h2n->swsi, WSI_TOKEN_HOST) &&
		    lws_hdr_alias(h2n->swsi, WSI_TOKEN_HOST,
				  WSI_TOKEN_HTTP_COLON_AUTHORITY) &&
		    /* the only way it fails: no frag left for it */
		    lws_h2_hdrs_oversize(h2n->swsi))
			return 1;

		switch (h2n->swsi->h2.h2_state) {
		case LWS_H2_STATE_IDLE:
			lws_h2_state(h2n->swsi, LWS_H2_STATE_OPEN);
			break;
		case LWS_H2_STATE_RESERVED_REMOTE:
			lws_h2_state(h2n->swsi, LWS_H2_STATE_HALF_CLOSED_LOCAL);
			break;
		}

		if (!lwsi_hdrs_pending(h2n->swsi)) {
			/*
			 * We already processed a complete header block on
			 * this stream, so this second block is trailers
			 * (RFC 7540 8.1; the frame header stage only lets it
			 * in with END_STREAM).  hpack already decoded it into
			 * the ah, which keeps the connection's dynamic table
			 * in step with the peer.
			 *
			 * The request (or response) was dispatched from the
			 * first block: we must NOT re-read content-length,
			 * re-run the pseudoheader checks or re-enter
			 * LRS_DEFERRING_ACTION, all of which would dispatch
			 * the same request a second time on the same stream
			 * (freeing and re-creating the user's per-session
			 * state, or spawning a second CGI, underneath the
			 * first dispatch).  Only the END_STREAM it carries
			 * has any effect, handled the same way as END_STREAM
			 * on a DATA frame.
			 *
			 * hpack decodes trailer fields only to keep its
			 * dynamic table in step: lws_h2_hpack_no_store() gates
			 * every store into the ah, so nothing in the trailers
			 * joins the header set the application, the access log
			 * or any onward h1 leg reads.  The connection-specific
			 * header checks below are kept as a backstop in case
			 * that gating ever changes.
			 */

			/*
			 * Trailers bigger than the header list size we told
			 * the peer: hpack decoded them to the end to stay in
			 * step, keeping none of them, and left the request's
			 * own headers alone.  Fail the stream now the block
			 * is done, the way a request block that size is
			 * refused.
			 */
			if (h2n->hpack_trailers_oversized) {
				if (lws_h2_rst_stream(h2n->swsi,
						  H2_ERR_ENHANCE_YOUR_CALM,
						  "Trailers over list size"))
					return 1;
				break;
			}

			if (lws_hdr_extant(h2n->swsi, WSI_TOKEN_CONNECTION)) {
				if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
					      "Connection hdr in trailers"))
					return 1;
				break;
			}

			/*
			 * ...nor Transfer-Encoding, refused in the first block
			 * for the same downgrade-smuggling reason: it can only
			 * be here because the trailers brought it (RFC 9110
			 * 6.5.1 forbids framing fields in trailers anyway)
			 */
			if (lws_hdr_extant(h2n->swsi,
					   WSI_TOKEN_HTTP_TRANSFER_ENCODING)) {
				if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
					      "Transfer-Encoding in trailers"))
					return 1;
				break;
			}

			if (lws_hdr_extant(h2n->swsi, WSI_TOKEN_TE)) {
				n = lws_hdr_total_length(h2n->swsi,
							 WSI_TOKEN_TE);

				if (n != 8 ||
				    !lws_hdr_simple_ptr(h2n->swsi,
							WSI_TOKEN_TE) ||
				    strncmp(lws_hdr_simple_ptr(h2n->swsi,
							       WSI_TOKEN_TE),
					    "trailers", (unsigned int)n)) {
					if (lws_h2_goaway(wsi,
						      H2_ERR_PROTOCOL_ERROR,
						      "Illegal TE in trailers"))
						return 1;
					break;
				}
			}

			/*
			 * As for the same check on DATA below: only the server
			 * side keeps rx_content_remain in step here, and while
			 * the stream is still deferring its action its body is
			 * stashed on its own buflist and has not been counted
			 * against rx_content_remain yet
			 */

			if (lwsi_role_server(h2n->swsi) &&
			    lwsi_state(h2n->swsi) != LRS_DEFERRING_ACTION &&
			    /* not the ah: it may be released by now */
			    h2n->swsi->http.content_length_given &&
			    h2n->swsi->h2.END_STREAM &&
			    h2n->swsi->http.rx_content_length &&
			    h2n->swsi->http.rx_content_remain) {
				if (lws_h2_rst_stream(h2n->swsi,
						  H2_ERR_PROTOCOL_ERROR,
						  "Not enough rx content"))
					return 1;
				break;
			}

			/*
			 * The trailers were decoded into a table attached for
			 * them; a dispatched server stream has no further use
			 * for it (nothing delivers trailers to user code), so
			 * it goes back now rather than at the stream's close.
			 * One still reading its body keeps it to the body
			 * completion, which releases it.
			 */
#if defined(LWS_WITH_SERVER)
			if (lwsi_role_server(h2n->swsi))
				lws_http_ah_release_after_dispatch(h2n->swsi, 0);
#endif

			if (!h2n->swsi->h2.END_STREAM)
				break;

			if (h2n->swsi->h2.h2_state == LWS_H2_STATE_OPEN)
				lws_h2_state(h2n->swsi,
					     LWS_H2_STATE_HALF_CLOSED_REMOTE);
			else if (h2n->swsi->h2.h2_state ==
						LWS_H2_STATE_HALF_CLOSED_LOCAL)
				lws_h2_state(h2n->swsi, LWS_H2_STATE_CLOSED);

#if defined(LWS_WITH_CLIENT)
			if (h2n->swsi->client_mux_substream) {
				if (lws_h2_rst_stream(h2n->swsi, H2_ERR_NO_ERROR,
						  "client done"))
					return 1;

				if (lws_http_transaction_completed_client(
								h2n->swsi))
					lwsl_debug("tx completed returned close\n");
			}
#endif
			break;
		}

		lwsl_info("http req, %s, h2n->swsi=%s\n", lws_wsi_tag(wsi),
				lws_wsi_tag(h2n->swsi));

#if defined(LWS_WITH_CLIENT)
		/*
		 * A HEADERS on a stream still waiting to send its request was
		 * refused at its frame header, before its block could decode
		 * over the request's headers in the ah
		 */
		if (h2n->swsi->client_mux_substream &&
		    lws_client_interpret_server_handshake(h2n->swsi) !=
							LWS_HPI_RET_HANDLED) {
			/*
			 * This is more complicated than it looks, one exit from
			 * interpret_server_handshake() is to do a close that
			 * turns into a redirect.
			 *
			 * In that case, the wsi survives having being reset
			 * and detached from any h2 identity.  We need to get
			 * our parents out from touching it any more
			 */
			lwsl_info("%s: cli int serv hs closed, or redir\n", __func__);
			return 2;
		}
#endif

		if (lws_hdr_extant(h2n->swsi, WSI_TOKEN_HTTP_CONTENT_LENGTH)) {
			const char *simp = lws_hdr_simple_ptr(h2n->swsi,
					      WSI_TOKEN_HTTP_CONTENT_LENGTH);

			if (!simp) /* coverity */
				return 1;
			{
				uint64_t cl_val;

				/*
				 * The same strict parse h1 and the request
				 * body framing use: atoll() took "12abc" as 12
				 * and wrapped what does not fit
				 */
				if (lws_http_parse_content_length(simp, &cl_val))
					return 1;
				h2n->swsi->http.rx_content_length = cl_val;
			}
			h2n->swsi->http.rx_content_remain =
					h2n->swsi->http.rx_content_length;
			h2n->swsi->http.content_length_given = 1;
			/*
			 * As for h1: an explicit zero means "no body", so
			 * the POST bind path completes the body at once
			 * instead of waiting for DATA that must not come
			 */
			h2n->swsi->http.content_length_explicitly_zero =
					!h2n->swsi->http.rx_content_length;
			lwsl_info("setting rx_content_length %lld\n",
				  (long long)h2n->swsi->http.rx_content_length);
		}

#if (_LWS_ENABLED_LOGS & LLL_INFO)
		{
			int n = 0, len, m;
			char buf[256];
			const unsigned char *c;

			do {
				c = lws_token_to_string((enum lws_token_indexes)n);
				if (!c) {
					n++;
					continue;
				}

				len = lws_hdr_total_length(h2n->swsi, (enum lws_token_indexes)n);
				if (!len) {
					n++;
					continue;
				}

				m = lws_hdr_copy(h2n->swsi, buf, sizeof buf,
						 (enum lws_token_indexes)n);
				/* keep the diagnostic, lose any credential */
				lwsl_info("    %s = %s (len %d)\n", (char *)c,
					  m < 0 ? "!oversize!" :
					  lws_http_hdr_log_value(h2n->swsi, buf,
						sizeof(buf), n, NULL, 0, buf,
						(size_t)m), len);
				n++;
			} while (c);
		}
#endif

		if (h2n->swsi->h2.h2_state == LWS_H2_STATE_HALF_CLOSED_REMOTE ||
		    h2n->swsi->h2.h2_state == LWS_H2_STATE_CLOSED) {
			if (lws_h2_goaway(wsi, H2_ERR_STREAM_CLOSED,
				      "Banning service on CLOSED_REMOTE"))
				return 1;
			break;
		}

		switch (h2n->swsi->h2.h2_state) {
		case LWS_H2_STATE_IDLE:
			lws_h2_state(h2n->swsi, LWS_H2_STATE_OPEN);
			break;
		case LWS_H2_STATE_OPEN:
			if (h2n->swsi->h2.END_STREAM)
				lws_h2_state(h2n->swsi,
					     LWS_H2_STATE_HALF_CLOSED_REMOTE);
			break;
		case LWS_H2_STATE_HALF_CLOSED_LOCAL:
			if (h2n->swsi->h2.END_STREAM)
				/*
				 * action the END_STREAM
				 */
				lws_h2_state(h2n->swsi, LWS_H2_STATE_CLOSED);
			break;
		}

#if defined(LWS_WITH_CLIENT)

		/* content-length was taken above */
		lws_client_mux_hdrs_done(h2n->swsi);

		/*
		 * If we already had the END_STREAM along with the END_HEADERS,
		 * the peer's sending side is done and we are not going to be
		 * hearing anything further on this stream.
		 *
		 * That is always the case when we were HALF_CLOSED_LOCAL (the
		 * state machine above moved us to CLOSED).  But it is also the
		 * case for a headers-only response (eg, a redirect or a HEAD
		 * response) received while we are still OPEN: by default the
		 * lws client does not put END_STREAM on bodyless request
		 * HEADERS, so the stream moves to HALF_CLOSED_REMOTE instead
		 * and will never reach CLOSED by itself.  In both cases,
		 * handle the transaction completion and finalize the stream
		 * for the peer now, rather than leaving it to time out.
		 */

		if (h2n->swsi->client_mux_substream &&
		    (h2n->swsi->h2.h2_state == LWS_H2_STATE_CLOSED ||
		     (h2n->swsi->h2.h2_state == LWS_H2_STATE_HALF_CLOSED_REMOTE &&
		      h2n->swsi->h2.END_STREAM))) {

			if (lws_h2_rst_stream(h2n->swsi, H2_ERR_NO_ERROR,
				"client done"))
				return 1;

			if (lws_http_transaction_completed_client(h2n->swsi))
				lwsl_debug("tx completed returned close\n");
			break;
		}

		if (h2n->swsi->client_mux_substream) {
			lwsl_info("%s: %s: headers: client path (h2 state %s)\n",
				  __func__, lws_wsi_tag(wsi),
				  h2_state_names[h2n->swsi->h2.h2_state]);
			break;
		}
#endif

		if (h2n->swsi->h2.hdrs_oversized) {
			/*
			 * The block did not fit and we kept none of it: there
			 * is nothing to check, just let the action answer 431
			 */
			lws_wsi_event(h2n->swsi, LWS_WSIEV_REQ_HDRS_COMPLETE);
			lws_callback_on_writable(h2n->swsi);
			break;
		}

		if (!lws_hdr_total_length(h2n->swsi, WSI_TOKEN_HTTP_COLON_PATH) ||
		    !lws_hdr_total_length(h2n->swsi, WSI_TOKEN_HTTP_COLON_METHOD) ||
		    !lws_hdr_total_length(h2n->swsi, WSI_TOKEN_HTTP_COLON_SCHEME) ||
		     lws_hdr_total_length(h2n->swsi, WSI_TOKEN_HTTP_COLON_STATUS) ||
		     lws_hdr_extant(h2n->swsi, WSI_TOKEN_CONNECTION)) {
			if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
				      "Pseudoheader checks"))
				return 1;
			break;
		}

		/*
		 * RFC 9113 8.2.2: "Connection-specific header fields" -- the
		 * list is Connection, Proxy-Connection, Keep-Alive,
		 * Transfer-Encoding and Upgrade -- "MUST NOT be used in
		 * HTTP/2".  h2 does its own framing, so a transfer-encoding is
		 * not merely useless here, it is the classic h2 -> h1
		 * downgrade request-smuggling primitive if we let it through to
		 * an onward h1 leg.  (Connection is refused just above, and TE
		 * -- which is allowed, but only as "trailers" -- just below.
		 * Lws has no token for Keep-Alive or Proxy-Connection: they
		 * are kept only as custom headers, which lws never acts on.)
		 */

		if (lws_hdr_extant(h2n->swsi,
				   WSI_TOKEN_HTTP_TRANSFER_ENCODING)) {
			if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
				      "Transfer-Encoding in h2 request"))
				return 1;
			break;
		}

		/*
		 * ... and Upgrade: an h2 ws upgrade is an extended CONNECT
		 * (RFC 8441), never this.  It is more than useless: lws reads
		 * "Upgrade: websocket" as an h1 ws upgrade, and once let a
		 * request carrying it pass a no_ws_upgrades mount over and be
		 * served by the mount around it.
		 */
		if (lws_hdr_extant(h2n->swsi, WSI_TOKEN_UPGRADE)) {
			if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
				      "Upgrade in h2 request"))
				return 1;
			break;
		}

		if (lws_hdr_extant(h2n->swsi, WSI_TOKEN_TE)) {
			n = lws_hdr_total_length(h2n->swsi, WSI_TOKEN_TE);

			if (n != 8 ||
			    !lws_hdr_simple_ptr(h2n->swsi, WSI_TOKEN_TE) ||
			    strncmp(lws_hdr_simple_ptr(h2n->swsi, WSI_TOKEN_TE),
				  "trailers", (unsigned int)n)) {
				if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
					      "Illegal TE"))
					return 1;
				break;
			}
		}

		/*
		 * RFC 9113 8.3.1: a Host that names another authority than
		 * :authority makes the request malformed (8.1.1, a stream
		 * error).  We route on :authority, but redirects, origin
		 * checks, the proxy and user code read Host: the two must not
		 * be able to say different things about one request.  A
		 * missing Host was aliased to :authority above.
		 */
		if (lws_http_host_authority_disagree(h2n->swsi)) {
			if (lws_h2_rst_stream(h2n->swsi, H2_ERR_PROTOCOL_ERROR,
					      "Host disagrees with :authority"))
				return 1;
			break;
		}

		p = lws_hdr_simple_ptr(h2n->swsi, WSI_TOKEN_HTTP_COLON_METHOD);
		/*
		 * duplicate :path into the individual method uri header
		 * index, so that it looks the same as h1 in the ah
		 */
		for (n = 0; n < (int)LWS_ARRAY_SIZE(method_names); n++)
			if (p && !strcasecmp(p, method_names[n])) {
				h2n->swsi->stream.ah->frag_index[method_index[n]] =
						h2n->swsi->stream.ah->frag_index[
				                     WSI_TOKEN_HTTP_COLON_PATH];
				break;
			}

		{
			lwsl_debug("%s: setting DEF_ACT from 0x%x\n", __func__,
				   (unsigned int)h2n->swsi->wsistate);
			lws_wsi_event(h2n->swsi, LWS_WSIEV_REQ_HDRS_COMPLETE);
			lws_callback_on_writable(h2n->swsi);
		}
		break;

	case LWS_H2_FRAME_TYPE_DATA:
		lwsl_info("%s: DATA flags 0x%x\n", __func__, h2n->flags);
		if (!h2n->swsi)
			break;

		/*
		 * Belt-and-braces for the latch in the payload loop: it is
		 * only reached if the frame had at least one body byte, so a
		 * zero-length DATA with END_STREAM (the normal way to end a
		 * body-bearing request), or one that was all pad-length byte
		 * and padding, arrives here with nothing latched yet.
		 */

		if ((h2n->flags & LWS_H2_FLAG_END_STREAM) &&
		    !h2n->swsi->h2.END_STREAM) {
			lws_h2_peer_ended_stream(h2n->swsi);

			/*
			 * Nothing in the frame was body, so nothing took the
			 * END_STREAM as the end of a body with no
			 * content-length: that is still to be done.  The
			 * stream's body before it all went in the frames
			 * before, which we parsed in order.
			 */
			if (h2n->swsi->h2.END_STREAM &&
			    lwsi_role_server(h2n->swsi) &&
			    !h2n->swsi->h23_stream_carries_ws &&
			    !h2n->swsi->http.content_length_given &&
			    (lwsi_state(h2n->swsi) == LRS_BODY ||
			     lwsi_state(h2n->swsi) == LRS_DISCARD_BODY) &&
			    lws_read_h1(h2n->swsi, NULL, 0, 1) < 0) {
				if (lws_h2_rst_stream(h2n->swsi,
						      H2_ERR_INTERNAL_ERROR,
						      "body completion failed"))
					return 1;
				break;
			}
		}

		/*
		 * He ended his side of the stream owing us body he promised in
		 * his content-length.
		 *
		 * Only the server side is in a position to say so here: the h2
		 * client hands DATA straight to the user callback without
		 * touching rx_content_remain, and a stream still in
		 * LRS_DEFERRING_ACTION has its body stashed on its own buflist,
		 * not accounted against rx_content_remain until
		 * lws_h2_bind_for_post_before_action() drains it (which makes
		 * the same check there).
		 */

		if (lwsi_role_server(h2n->swsi) &&
		    lwsi_state(h2n->swsi) != LRS_DEFERRING_ACTION &&
		    /* not the ah: it may be released by now */
		    h2n->swsi->http.content_length_given &&
		    h2n->swsi->h2.END_STREAM &&
		    h2n->swsi->http.rx_content_length &&
		    h2n->swsi->http.rx_content_remain) {
			if (lws_h2_rst_stream(h2n->swsi, H2_ERR_PROTOCOL_ERROR,
					  "Not enough rx content"))
				return 1;
			break;
		}

		if (h2n->swsi->h2.END_STREAM &&
		    h2n->swsi->h2.h2_state == LWS_H2_STATE_OPEN)
			lws_h2_state(h2n->swsi,
				     LWS_H2_STATE_HALF_CLOSED_REMOTE);

		if (h2n->swsi->h2.END_STREAM &&
		    h2n->swsi->h2.h2_state == LWS_H2_STATE_HALF_CLOSED_LOCAL)
			lws_h2_state(h2n->swsi, LWS_H2_STATE_CLOSED);

#if defined(LWS_WITH_CLIENT)
		/*
		 * client... remote END_STREAM implies we weren't going to
		 * send anything else anyway.
		 */

		if (h2n->swsi->client_mux_substream &&
		    (h2n->flags & LWS_H2_FLAG_END_STREAM)) {
			lwsl_info("%s: %s: DATA: end stream\n",
				  __func__, lws_wsi_tag(h2n->swsi));

			if (h2n->swsi->h2.h2_state == LWS_H2_STATE_OPEN) {
				lws_h2_state(h2n->swsi,
					     LWS_H2_STATE_HALF_CLOSED_REMOTE);
		//		lws_h2_rst_stream(h2n->swsi, H2_ERR_NO_ERROR,
		//				  "client done");

		//		if (lws_http_transaction_completed_client(h2n->swsi))
		//			lwsl_debug("tx completed returned close\n");
			}

			//if (h2n->swsi->h2.h2_state == LWS_H2_STATE_HALF_CLOSED_LOCAL)
			{
				lws_h2_state(h2n->swsi, LWS_H2_STATE_CLOSED);

				if (lws_h2_rst_stream(h2n->swsi, H2_ERR_NO_ERROR,
						  "client done"))
					return 1;

				if (lws_http_transaction_completed_client(h2n->swsi))
					lwsl_debug("tx completed returned close\n");
			}
		}
#endif
		break;

	case LWS_H2_FRAME_TYPE_PING:
		if (h2n->flags & LWS_H2_FLAG_SETTINGS_ACK)
			lws_validity_confirmed(wsi);
		else {
			/* they're sending us a ping request */
			struct lws_h2_protocol_send *pps =
					lws_h2_new_pps(LWS_H2_PPS_PONG);
			if (!pps)
				return 1;

			lwsl_info("rx ping, preparing pong\n");

			memcpy(pps->u.ping.ping_payload, h2n->ping_payload, 8);
			lws_pps_schedule(wsi, pps);
		}

		break;

	case LWS_H2_FRAME_TYPE_WINDOW_UPDATE:
		/*
		 * We only have an unsigned 31-bit (positive) increment possible
		 */
		h2n->hpack_e_dep &= ~(1u << 31);
		lwsl_info("WINDOW_UPDATE: sid %u %u (0x%x)\n",
			  (unsigned int)h2n->sid,
			  (unsigned int)h2n->hpack_e_dep,
			  (unsigned int)h2n->hpack_e_dep);

		if (h2n->sid)
			eff_wsi = h2n->swsi;

		if (!eff_wsi) {
			if (h2n->sid > h2n->highest_sid_opened)
				if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
					      "alien sid"))
					return 1;
			break; /* ignore */
		}

		/*
		 * tx_cr may legitimately be negative (the peer is allowed to
		 * shrink SETTINGS_INITIAL_WINDOW_SIZE below what a stream
		 * already consumed), so the sum must be done as signed
		 * 64-bit: casting a negative int32 to uint64 sign-extends
		 * and made every later WINDOW_UPDATE on the stream look like
		 * an overflow, leaving it permanently unsendable.
		 */
		if (eff_wsi->a.vhost->options &
		        LWS_SERVER_OPTION_H2_JUST_FIX_WINDOW_UPDATE_OVERFLOW &&
		    (int64_t)eff_wsi->txc.tx_cr + (int64_t)h2n->hpack_e_dep >
		    0x7fffffffll)
			h2n->hpack_e_dep = (uint32_t)(0x7fffffff - eff_wsi->txc.tx_cr);

		if ((int64_t)eff_wsi->txc.tx_cr + (int64_t)h2n->hpack_e_dep >
		    0x7fffffffll) {
			lwsl_warn("%s: WINDOW_UPDATE 0x%llx + 0x%llx = 0x%llx, too high\n",
					__func__, (unsigned long long)eff_wsi->txc.tx_cr,
					(unsigned long long)h2n->hpack_e_dep,
					(unsigned long long)eff_wsi->txc.tx_cr + (unsigned long long)h2n->hpack_e_dep);
			if (h2n->sid) {
				if (lws_h2_rst_stream(h2n->swsi,
						H2_ERR_FLOW_CONTROL_ERROR,
						"Flow control exceeded max"))
					return 1;
			} else
				if (lws_h2_goaway(wsi, H2_ERR_FLOW_CONTROL_ERROR,
					      "Flow control exceeded max"))
					return 1;
			break;
		}

		if (!h2n->hpack_e_dep) {
			if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
				      "Zero length window update"))
				return 1;
			break;
		}
		/*
		 * The peer only gives credit back for DATA it has consumed, so
		 * what we sent reached it: the connection is valid, as a PING's
		 * ack would say.  That ack can't say it in time while we keep
		 * the peer busy: our PING waits behind the DATA already queued
		 * for it, which over a slow link can take longer to drain than
		 * the gap between the validity ping and the hangup.
		 */
		lws_validity_confirmed(wsi);

		n = eff_wsi->txc.tx_cr;
		eff_wsi->txc.tx_cr += (int32_t)h2n->hpack_e_dep;

		lws_wsi_txc_report_manual_txcr_in(eff_wsi,
						  (int32_t)h2n->hpack_e_dep);

		lws_wsi_txc_describe(&eff_wsi->txc, "WINDOW_UPDATE in",
				     eff_wsi->mux.my_sid);

		if (n <= 0 && eff_wsi->txc.tx_cr <= 0)
			/* it helps, but won't change sendability for anyone */
			break;

		/*
		 * It may have changed sendability (depends on SID 0 tx credit
		 * too)... for us and any children waiting on us... reassess
		 * blockage for all children first
		 */
		lws_start_foreach_dll(struct lws_dll2 *, d,
				lws_dll2_get_head(&wsi->mux.child_list_owner)) {
			struct lws *w = lws_container_of(d, struct lws,
							 mux.sibling_list);
			lws_callback_on_writable(w);
		} lws_end_foreach_dll(d);

		if (eff_wsi->txc.skint &&
		    !lws_wsi_txc_check_skint(&eff_wsi->txc,
					     lws_h2_tx_cr_get(eff_wsi)))
			/*
			 * This one became un-skint, schedule a writeable
			 * callback
			 */
			lws_callback_on_writable(eff_wsi);

		break;

	case LWS_H2_FRAME_TYPE_GOAWAY:
		lwsl_wsi_info(wsi, "RX GOAWAY: last sid %u, error 0x%08X, string '%s'",
			  (unsigned int)h2n->goaway_last_sid,
			  (unsigned int)h2n->goaway_err, h2n->goaway_str);

		return 1;

	case LWS_H2_FRAME_TYPE_RST_STREAM:
		lwsl_info("LWS_H2_FRAME_TYPE_RST_STREAM: sid %u: reason 0x%x\n",
			  (unsigned int)h2n->sid,
			  (unsigned int)h2n->hpack_e_dep);
		if (h2n->swsi) {
			/*
			 * Did he reset it before we were done answering it?
			 * Then it counts against his connection (G-646).
			 * Afterwards, eg, an lws client telling us it is done
			 * with a stream it never ended, it doesn't.
			 */
			int spend = lwsi_role_server(h2n->swsi) &&
				    !h2n->swsi->h2.send_END_STREAM;

			/*
			 * Stash the peer's error code on the stream before
			 * closing it, so user code can retrieve it from the
			 * close callbacks via lws_h2_get_peer_rst_status().
			 */
			h2n->swsi->h2.peer_rst_status = h2n->hpack_e_dep;
			/*
			 * Nothing more may go out on a reset stream (RFC 9113
			 * 6.4): no flush and no ws Close, which would only
			 * fail and leave the stream waiting for the close to
			 * time out
			 */
			lwsi_set_skt_unusable(h2n->swsi, 1);
			lws_close_free_wsi(h2n->swsi, LWS_CLOSE_STATUS_NOSTATUS,
					   "peer RST_STREAM");
			h2n->swsi = NULL;

			if (spend && lws_h2_reset_budget_spend(wsi))
				return 1;
		}
		break;

	case LWS_H2_FRAME_TYPE_COUNT: /* IGNORING FRAME */
		break;
	}

	return 0;
}

/*
 * This may want to send something on the network wsi, which may be in the
 * middle of a partial send.  PPS sends are OK because they are queued to
 * go through the WRITABLE handler already.
 *
 * The read parser for the network wsi has no choice but to parse its stream
 * anyway, because otherwise it will not be able to get tx credit window
 * messages.
 *
 * Therefore if we will send non-PPS, ie, lws_http_action() for a stream
 * wsi, we must change its state and handle it as a priority in the
 * POLLOUT handler instead of writing it here.
 *
 * About closing... for the main network wsi, it should return nonzero to
 * close it all.  If it needs to close an swsi, it can do it here.
 */
int
lws_h2_parser(struct lws *wsi, unsigned char *in, lws_filepos_t _inlen,
	      lws_filepos_t *inused)
{
	struct lws_h2_netconn *h2n = wsi->h2.h2n;
	struct lws_h2_protocol_send *pps;
	unsigned char c, *oldin = in, *iend = in + (size_t)_inlen;
	int n, m, offered;

	if (!h2n)
		goto fail;

	while (in < iend) {

		c = *in++;

		switch (lwsi_state(wsi)) {
		case LRS_H2_AWAIT_PREFACE:
			if (preface[h2n->count++] != c)
				goto fail;

			if (preface[h2n->count])
				break;

			lwsl_info("http2: %s: established\n", lws_wsi_tag(wsi));
			lws_wsi_event(wsi, LWS_WSIEV_H2_PREFACE_RX);
			lws_validity_confirmed(wsi);
			h2n->count = 0;
			wsi->txc.tx_cr = 65535;

			/*
			 * we must send a settings frame -- empty one is OK...
			 * that must be the first thing sent by server
			 * and the peer must send a SETTINGS with ACK flag...
			 */
			pps = lws_h2_new_pps(LWS_H2_PPS_MY_SETTINGS);
			if (!pps)
				goto fail;
			lws_pps_schedule(wsi, pps);
			break;

		case LRS_H2_WAITING_TO_SEND_HEADERS:
		case LRS_ESTABLISHED:
		case LRS_H2_AWAIT_SETTINGS:
		/*
		 * a client connection kept warm with no stream left: still
		 * a live connection, whose PING, SETTINGS and GOAWAY come
		 * all the same, and whose framing and hpack state must
		 * keep in step for its next stream.  Here, they were all
		 * dropped unparsed.
		 */
		case LRS_IDLING:

			if (h2n->frame_state != LWS_H2_FRAME_HEADER_LENGTH)
				goto try_frame_start;

			/*
			 * post-header, preamble / payload / padding part
			 */
			h2n->count++;

			if (h2n->type == LWS_H2_FRAME_TYPE_COUNT) { /* IGNORING FRAME */
				//lwsl_debug("%s: consuming for ignored %u %u\n", __func__, (unsigned int)h2n->count, (unsigned int)h2n->length);
				goto frame_end;
			}


			/*
			 * RFC 7540 4.1: flags that have no defined semantics
			 * for a particular frame type MUST be ignored.  PADDED
			 * (0x8) is only defined for DATA, HEADERS and
			 * PUSH_PROMISE, and PRIORITY (0x20) only for HEADERS.
			 *
			 * Acting on them for other frame types let a peer make
			 * us silently eat a chosen prefix (up to 1 + 5 bytes)
			 * and suffix (up to 255 bytes) of any frame's payload,
			 * while still treating the frame as well-formed... eg,
			 * a DATA frame's body then disagrees with its framed
			 * length without tripping the content-length check, and
			 * a SETTINGS payload is parsed one byte out of phase.
			 */

			if ((h2n->flags & LWS_H2_FLAG_PADDED) &&
			    (h2n->type == LWS_H2_FRAME_TYPE_DATA ||
			     h2n->type == LWS_H2_FRAME_TYPE_HEADERS ||
			     h2n->type == LWS_H2_FRAME_TYPE_PUSH_PROMISE) &&
			    !h2n->pad_length) {
				/*
				 * Get the padding count... actual padding is
				 * at the end of the frame.
				 */
				h2n->padding = c;
				h2n->pad_length = 1;
				h2n->preamble++;

				if (h2n->padding > h2n->length - 1)
					if (lws_h2_goaway(wsi,
						      H2_ERR_PROTOCOL_ERROR,
						      "execssive padding"))
						return 1;
				break; /* we consumed this */
			}

			if ((h2n->flags & LWS_H2_FLAG_PRIORITY) &&
			    h2n->type == LWS_H2_FRAME_TYPE_HEADERS &&
			    !h2n->collected_priority) {
				/* going to be 5 preamble bytes */

				lwsl_debug("PRIORITY FLAG:  0x%x\n", c);

				if (h2n->preamble++ - h2n->pad_length < 4) {
					h2n->dep = ((h2n->dep) << 8) | c;
					break; /* we consumed this */
				}
				h2n->weight_temp = c;
				h2n->collected_priority = 1;
				lwsl_debug("PRI FL: dep 0x%x, weight 0x%02X\n",
					   (unsigned int)h2n->dep,
					   h2n->weight_temp);
				break; /* we consumed this */
			}
			if (h2n->padding && h2n->count >
			    (h2n->length - h2n->padding)) {
				if (c) {
					if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
						      "nonzero padding"))
						return 1;
					break;
				}
				goto frame_end;
			}

			/* applies to wsi->h2.swsi which may be wsi */
			switch(h2n->type) {

			case LWS_H2_FRAME_TYPE_SETTINGS:
				n = (int)(h2n->count - 1u - h2n->preamble) %
				     LWS_H2_SETTINGS_LEN;
				h2n->one_setting[n] = c;
				if (n != LWS_H2_SETTINGS_LEN - 1)
					break;
				lws_h2_settings(wsi, &h2n->peer_set,
						h2n->one_setting,
						LWS_H2_SETTINGS_LEN);
				break;

			case LWS_H2_FRAME_TYPE_CONTINUATION:
			case LWS_H2_FRAME_TYPE_HEADERS:
				if (!h2n->swsi && !h2n->hpack_no_store)
					break;
				if (lws_hpack_interpret(h2n->hpack_no_store ?
							wsi : h2n->swsi, c)) {
					lwsl_info("%s: hpack failed\n",
						  __func__);
					/*
					 * If it failed by deciding the
					 * connection is dead, it queued the
					 * GOAWAY telling the peer why.  Ignore
					 * the rest of what he sent while that
					 * goes out: the pps handler closes us
					 * once it has.  Failing out here closed
					 * the connection before it was sent.
					 */
					if (h2n->goaway_queued) {
						h2n->type =
						    LWS_H2_FRAME_TYPE_COUNT;
						break;
					}
					goto fail;
				}
				break;

			case LWS_H2_FRAME_TYPE_GOAWAY:
				switch (h2n->inside++) {
				case 0:
				case 1:
				case 2:
				case 3:
					h2n->goaway_last_sid <<= 8;
					h2n->goaway_last_sid |= c;
					h2n->goaway_str[0] = '\0';
					break;

				case 4:
				case 5:
				case 6:
				case 7:
					h2n->goaway_err <<= 8;
					h2n->goaway_err |= c;
					break;

				default:
					if (h2n->inside - 9 <
					    sizeof(h2n->goaway_str) - 1)
						h2n->goaway_str[
						           h2n->inside - 9] = (char)c;
					h2n->goaway_str[
					    sizeof(h2n->goaway_str) - 1] = '\0';
					break;
				}
				break;

			case LWS_H2_FRAME_TYPE_DATA:

			//	lwsl_info("%s: LWS_H2_FRAME_TYPE_DATA: fl 0x%x\n",
			//		  __func__, h2n->flags);

				/*
				 * our frame may take a long time to chew
				 * through
				 */
				lws_h2_nwsi_rx_renew_timeout(wsi);

				if (!h2n->swsi || lwsi_skt_unusable(h2n->swsi))
					break;

				if (lws_buflist_next_segment_len(
						&h2n->swsi->buflist, NULL))
					lwsl_info("%s: substream has pending\n",
						  __func__);

				/*
				 * in + length may cover multiple frames, we
				 * can only consider the length of the DATA
				 * in front of us
				 */

				/*
				 * Only the frame payload between the preamble
				 * (pad length byte) and the trailing padding is
				 * body; h2n->inside counts the body bytes of
				 * this frame we already delivered.
				 */
				m = (int)h2n->length;
				if ((uint32_t)m > h2n->preamble + h2n->padding)
					m -= (int)(h2n->preamble + h2n->padding);
				else
					m = 0;

				/*
				 * A request whose body is over, its completion
				 * delivered or dispatched with none, has no
				 * more of it (RFC 9113 8.1.1).  Taken as body,
				 * it put the stream back in LRS_BODY from
				 * ESTABLISHED, where its body completion left
				 * it, and had the completion delivered again.
				 * What says so is on the wsi: the stream gave
				 * its ah back at dispatch or completion.
				 */
				if (m && lwsi_role_http(h2n->swsi) &&
				    lwsi_role_server(h2n->swsi) &&
				    lwsi_state(h2n->swsi) == LRS_ESTABLISHED &&
				    h2n->swsi->http.rx_body_done) {
					if (lws_h2_goaway(wsi,
						      H2_ERR_PROTOCOL_ERROR,
						      "DATA after the request body"))
						return 1;
					break;
				}

				if (lwsi_role_http(h2n->swsi) &&
				    (lwsi_state(h2n->swsi) == LRS_ESTABLISHED ||
				     lwsi_state(h2n->swsi) == LRS_HEADERS)) {
					lws_wsi_event(h2n->swsi, LWS_WSIEV_BODY_BEGIN);
					lwsl_info("%s: %s to LRS_BODY\n",
							__func__, lws_wsi_tag(h2n->swsi));
				}

				/*
				 * This also catches DATA payload on a stream
				 * whose Content-Length was 0 (remain 0 <
				 * payload), which used to be stashed and
				 * delivered as body after the request had
				 * already been completed as bodyless.
				 *
				 * While the stream is still deferring its
				 * action, the body already taken is stashed on
				 * its buflist and not yet counted against
				 * rx_content_remain, so it is counted here:
				 * otherwise two DATA frames each within the
				 * content-length stash more than it, and the
				 * excess outlives the dispatch that drains the
				 * stash, left parked on the stream for the
				 * service loop to offer it every pass
				 */
				{
					lws_filepos_t rem =
						h2n->swsi->http.rx_content_remain;

					if (lwsi_state(h2n->swsi) ==
							LRS_DEFERRING_ACTION) {
						size_t st = lws_buflist_total_len(
							&h2n->swsi->buflist);

						rem = st >= rem ? 0 :
						      rem - (lws_filepos_t)st;
					}

				/*
				 * From the wsi's snapshot of the framing, not
				 * the ah, which the stream may have given back
				 */
				if (h2n->swsi->http.content_length_given &&
				    rem + h2n->inside < (lws_filepos_t)m && /* last */
				    h2n->inside < h2n->length) {

					lwsl_warn("%s: rx.cl: %lu, rx.content_remain: %lu, buf left: %lu, "
						  "h2->inside: %lu, h2->length: %lu\n", __func__,
						  (unsigned long)h2n->swsi->http.rx_content_length,
						  (unsigned long)h2n->swsi->http.rx_content_remain,
						  (unsigned long)(lws_ptr_diff_size_t(iend, in) + 1),
						  (unsigned long)h2n->inside, (unsigned long)h2n->length);

					/* unread data in frame */
					if (lws_h2_goaway(wsi,
						      H2_ERR_PROTOCOL_ERROR,
					    "More rx than content_length told"))
						return 1;
					break;
				}
				}

				/*
				 * We operate on a frame.  The RX we have at
				 * hand may exceed the current frame.
				 */

				/*
				 * Also stop short of any trailing padding: it
				 * is not body, and clipping here is what lets
				 * the per-byte padding check above see (and
				 * validate) the pad bytes at all.
				 */
				n = (int)lws_ptr_diff_size_t(iend, in)  + 1;
				if (h2n->count + h2n->padding > h2n->length)
					goto close_swsi_and_return;
				m = (int)(h2n->length - h2n->padding -
					  h2n->count) + 1;
				if (n > m) {
					n = m;
					lwsl_debug("---- restricting len to %d "
						   "\n", n);
				}

				/*
				 * If this DATA frame carries END_STREAM and
				 * the chunk we are about to hand on ends
				 * exactly at the frame's last body byte (m is
				 * the count of body bytes left in the frame
				 * including the current one, so n == m means
				 * this chunk finishes it), then the peer is
				 * done sending on this stream.
				 *
				 * It has to be latched here rather than at
				 * end-of-frame, because the consumers below --
				 * lws_read_h1() inline, and the deferred-action
				 * stash that
				 * lws_h2_bind_for_post_before_action() drains
				 * later -- decide body completion from it.
				 * Any trailing padding is not body and is
				 * consumed after this.
				 */

				if ((h2n->flags & LWS_H2_FLAG_END_STREAM) &&
				    n == m)
					lws_h2_peer_ended_stream(h2n->swsi);
#if defined(LWS_WITH_CLIENT)
				/*
				 * A client stream carrying ws (RFC 8441) is
				 * NOT http body: its DATA is ws framing that
				 * must go through the ws parser via the
				 * lws_read_h1() path below, like the server
				 * side of the same situation.
				 */
				if (h2n->swsi->client_mux_substream &&
				    !h2n->swsi->h23_stream_carries_ws) {
					uint32_t rest;

					h2n->swsi->txc.peer_tx_cr_est -= n;
					wsi->txc.peer_tx_cr_est -= n;

					if (!h2n->swsi->a.protocol) {
						lwsl_err("%s: %p doesn't have protocol\n",
							 __func__, lws_wsi_tag(h2n->swsi));
						m = 1;
					} else {
						lws_wsi_txc_describe(&h2n->swsi->txc,
							__func__,
							h2n->swsi->mux.my_sid);
					m = user_callback_handle_rxflow(
						h2n->swsi->a.protocol->callback,
						h2n->swsi,
					  LWS_CALLBACK_RECEIVE_CLIENT_HTTP_READ,
						h2n->swsi->user_space,
						in - 1, (unsigned int)n);
					}

					in += n - 1;
					h2n->inside += (unsigned int)n;
					h2n->count += (unsigned int)n - 1;

					if (!m)
						goto do_windows;

					lwsl_info("RECEIVE_CLIENT_HTTP closed it\n");

					/*
					 * The stream is going away, but the
					 * frame we were reading for it may go
					 * on past what we hold, eg, the rest of
					 * a big DATA frame, or its padding.
					 * Starting on a frame header now would
					 * parse the rest of its body as frames,
					 * losing sync on the connection, which
					 * then stalls every stream on it.  So
					 * the rest of the frame is ignored as
					 * it arrives, the same as when a server
					 * stream gives up mid-frame.
					 *
					 * Both this chunk and the rest of the
					 * frame used connection window, that
					 * the stream that's going won't give
					 * back: do it here, or enough streams
					 * closing like this leave the peer
					 * unable to send on any stream.
					 */

					rest = h2n->length - h2n->count;
					wsi->txc.peer_tx_cr_est -= (int32_t)rest;
					if (lws_h2_update_conn_txcredit(wsi,
							n + (int)rest))
						goto fail;

					if (!rest)
						goto close_swsi_and_return;

					lws_close_free_wsi(h2n->swsi, 0,
							   "close_swsi_midframe");
					h2n->swsi = NULL;
					h2n->type = LWS_H2_FRAME_TYPE_COUNT;
					*inused = (lws_filepos_t)
						lws_ptr_diff_size_t(in, oldin);

					return 2;
				}
#endif
				if (lwsi_state(h2n->swsi) == LRS_DEFERRING_ACTION) {
					/*
					 * The stash has to stay inside the
					 * window we granted the stream, like
					 * delivered body does: unaccounted, a
					 * peer that kept the action deferred (a
					 * PING per pass) grew it without bound.
					 *
					 * That is the WINDOW_UPDATE the stream
					 * got when it opened, not the SETTINGS
					 * initial window, which we advertise as
					 * 0 so we can manage it this way
					 */
					if (lws_buflist_total_len(&h2n->swsi->buflist) +
					    (size_t)n > LWS_H2_STREAM_RX_CREDIT) {
						if (lws_h2_goaway(wsi,
							      H2_ERR_FLOW_CONTROL_ERROR,
							      "deferred body over window"))
							lwsl_info("%s: GOAWAY not queued\n", __func__);
						return 1;
					}
					m = lws_buflist_append_segment(
						&h2n->swsi->buflist, in - 1, (unsigned int)n);
					if (m < 0)
						return -1;
					h2n->swsi->txc.peer_tx_cr_est -= n;
					wsi->txc.peer_tx_cr_est -= n;

					/*
					 * Since we're in an open-ended
					 * DEFERRING_ACTION, don't add this swsi
					 * to the pt list of wsi holding buflist
					 * content yet, we are not in a position
					 * to consume it until we get out of
					 * DEFERRING_ACTION.
					 */

					in += n - 1;
					h2n->inside += (unsigned int)n;
					h2n->count += (unsigned int)n - 1;

					lwsl_debug("%s: deferred %d\n", __func__, n);
					goto do_windows;
				}

				/*
				 * choose the length for this go so that we end at
				 * the frame boundary, in the case there is already
				 * more waiting leave it for next time around.
				 *
				 * If the read fails, we close the connection below
				 * ourselves: it must not close the stream
				 */

				offered = n;
				n = lws_read_h1(h2n->swsi, in - 1, (unsigned int)n,
						1);
				/*
				 * can return 0 in POST body with
				 * content len exhausted somehow.
				 */
				if (n < 0 ||
				    (!n && h2n->swsi->http.content_length_given && !lws_buflist_next_segment_len(
						    &wsi->buflist, NULL))) {
					lwsl_info("%s: lws_read_h1 told %d %u / %u\n",
						__func__, n,
						(unsigned int)h2n->count,
						(unsigned int)h2n->length);

					/*
					 * The stream is going away, so the rest
					 * of this DATA frame is to be dropped.
					 * But we may only hold part of the
					 * frame: we must never advance past the
					 * end of the rx buffer, or we report
					 * consuming more than we were given
					 * (asserting in buflist on the buffered
					 * path) and lose frame sync on the
					 * connection.  If the frame is not all
					 * here, swallow what we have and mark
					 * the frame ignored so the remainder is
					 * discarded byte by byte as it arrives.
					 *
					 * A stream that answered with a status
					 * page (eg, from its BODY_COMPLETION,
					 * which lws_http_transaction_completed()
					 * then has fail on a stream) is not
					 * closed here though: its HEADERS went,
					 * its page body goes on its next
					 * POLLOUT, which then closes it with
					 * END_STREAM, the same as after a
					 * deferred action that answered that
					 * way.  Closing it now loses the body
					 * and leaves the peer waiting on a
					 * stream that is gone.
					 */
					m = lws_ptr_diff(iend, in);
					if ((uint32_t)m >=
						     h2n->length - h2n->count) {
						in += h2n->length - h2n->count;
						h2n->inside = h2n->length;
						h2n->count = h2n->length - 1;

						if (h2n->swsi->h2.pending_status_code)
							goto done_with_swsi_and_return;

						goto close_swsi_and_return;
					}

					in = iend;
					h2n->count += (uint32_t)m;
					h2n->inside = h2n->count;
					h2n->type = LWS_H2_FRAME_TYPE_COUNT;

					if (!h2n->swsi->h2.pending_status_code)
						lws_close_free_wsi(h2n->swsi, 0,
								"close_swsi_partial");
					h2n->swsi = NULL;
					*inused = (lws_filepos_t)
						lws_ptr_diff_size_t(in, oldin);

					return 2;
				}

				lwsl_info("%s: lws_read_h1 telling %d %u / %u\n",
						__func__, n,
						(unsigned int)h2n->count,
						(unsigned int)h2n->length);

				if (n < offered && h2n->swsi->h23_stream_carries_ws) {
					/*
					 * The ws parser stops short once it has
					 * done its share of an rx extension drain
					 * for this pass: the rest of this DATA,
					 * from the first byte it did not take, is
					 * still to be parsed, after the drain.
					 * The stream has nothing that would bring
					 * it back, so stop right here: what is
					 * left of our read is parked on this
					 * connection and parsed again from here
					 * on its next pass, which also moves the
					 * drain on.
					 */
					in += n - 1;
					h2n->inside += (unsigned int)n;
					h2n->count = h2n->count + (unsigned int)n - 1u;

					h2n->swsi->txc.peer_tx_cr_est -= n;
					wsi->txc.peer_tx_cr_est -= n;

					*inused = (lws_filepos_t)
						lws_ptr_diff_size_t(in, oldin);

					return 2;
				}

				if (n) {
					in += (unsigned int)n - 1;
					h2n->inside += (unsigned int)n;
					h2n->count += (unsigned int)n - 1;

					h2n->swsi->txc.peer_tx_cr_est -= n;
					wsi->txc.peer_tx_cr_est -= n;
				}

do_windows:

#if defined(LWS_WITH_CLIENT)
				if (!(h2n->swsi->flags & LCCSCF_H2_MANUAL_RXFLOW))
#endif
				{
					/*
					 * The default behaviour is we just keep
					 * cranking the other side's tx credit
					 * back up, for simple bulk transfer as
					 * fast as we can take it
					 */

					m = n  + 65536;

					/* update both the stream and nwsi */

					lws_h2_update_peer_txcredit_thresh(h2n->swsi,
								    h2n->sid, m, m);
				}
#if defined(LWS_WITH_CLIENT)
				else {
					/*
					 * If he's handling it himself, only
					 * repair the nwsi credit but allow the
					 * stream credit to run down until the
					 * user code deals with it
					 */
					lws_h2_update_conn_txcredit(wsi, n);
					h2n->swsi->txc.manual = 1;
				}
#endif
				break;

			case LWS_H2_FRAME_TYPE_PRIORITY:
				if (h2n->count <= 4) {
					h2n->dep <<= 8;
					h2n->dep |= c;
					break;
				}
				h2n->weight_temp = c;
				lwsl_info("PRIORITY: dep 0x%x, weight 0x%02X\n",
					  (unsigned int)h2n->dep, h2n->weight_temp);

				if ((h2n->dep & ~(1u << 31)) == h2n->sid) {
					if (lws_h2_goaway(wsi, H2_ERR_PROTOCOL_ERROR,
						      "cant depend on own sid"))
						return 1;
					break;
				}
				break;

			case LWS_H2_FRAME_TYPE_RST_STREAM:
				h2n->hpack_e_dep <<= 8;
				h2n->hpack_e_dep |= c;
				break;

			case LWS_H2_FRAME_TYPE_PUSH_PROMISE:
				break;

			case LWS_H2_FRAME_TYPE_PING:
				if (h2n->flags & LWS_H2_FLAG_SETTINGS_ACK) { // ack
				} else { /* they're sending us a ping request */
					if (h2n->count > 8)
						return 1;
					h2n->ping_payload[h2n->count - 1] = c;
				}
				break;

			case LWS_H2_FRAME_TYPE_WINDOW_UPDATE:
				h2n->hpack_e_dep <<= 8;
				h2n->hpack_e_dep |= c;
				break;

			case LWS_H2_FRAME_TYPE_COUNT: /* IGNORING FRAME */
				//lwsl_debug("%s: consuming for ignored %u %u\n", __func__, (unsigned int)h2n->count, (unsigned int)h2n->length);
				h2n->count++;
				break;

			default:
				lwsl_notice("%s: unhandled frame type %d\n",
					    __func__, h2n->type);

				goto fail;
			}

frame_end:
			if (h2n->count > h2n->length) {
				lwsl_notice("%s: count > length %u %u (type %d)\n",
					    __func__, (unsigned int)h2n->count,
					    (unsigned int)h2n->length, h2n->type);

			} else
				if (h2n->count != h2n->length)
					break;

			/*
			 * end of frame just happened
			 */
			n = lws_h2_parse_end_of_frame(wsi);
			if (n == 2) {
				*inused = (lws_filepos_t)lws_ptr_diff_size_t(in, oldin);

				return 2;
			}
			if (n)
				goto fail;

			break;

try_frame_start:
			if (h2n->frame_state <= 8) {

				switch (h2n->frame_state++) {
				case 0:
					h2n->pad_length = 0;
					h2n->collected_priority = 0;
					h2n->padding = 0;
					h2n->preamble = 0;
					h2n->length = c;
					h2n->inside = 0;
					break;
				case 1:
				case 2:
					h2n->length <<= 8;
					h2n->length |= c;
					break;
				case 3:
					h2n->type = c;
					break;
				case 4:
					h2n->flags = c;
					break;

				case 5:
				case 6:
				case 7:
				case 8:
					h2n->sid <<= 8;
					h2n->sid |= c;
					break;
				}
			}

			if (h2n->frame_state != LWS_H2_FRAME_HEADER_LENGTH)
				break;

			if (lws_h2_parse_frame_header(wsi))
				goto fail;

			if (h2n->length)
				break;

			/*
			 * No payload byte is coming to take a frame with none
			 * to frame_end above, so it ends here.  Every type
			 * must get its end of frame: an empty HEADERS or
			 * CONTINUATION ending the block, an empty SETTINGS...
			 * only DATA and ignored frames used to, which left an
			 * empty HEADERS' stream holding its ah, never served.
			 */
			n = lws_h2_parse_end_of_frame(wsi);
			if (n == 2) {
				*inused = (lws_filepos_t)lws_ptr_diff_size_t(in, oldin);

				return 2;
			}
			if (n)
				goto fail;
			break;

		default:
			if (h2n->type == LWS_H2_FRAME_TYPE_COUNT) { /* IGNORING FRAME */
				//lwsl_debug("%s: consuming for ignored %u %u\n", __func__, (unsigned int)h2n->count, (unsigned int)h2n->length);
				h2n->count++;
			}
			break;
		}
	}

	*inused = (lws_filepos_t)lws_ptr_diff_size_t(in, oldin);

	return 0;

close_swsi_and_return:

	lws_close_free_wsi(h2n->swsi, 0, "close_swsi_and_return");

done_with_swsi_and_return:
	h2n->swsi = NULL;
	h2n->frame_state = 0;
	h2n->count = 0;

// already_closed_swsi:
	*inused = (lws_filepos_t)lws_ptr_diff_size_t(in, oldin);

	return 2;

fail:
	*inused = (lws_filepos_t)lws_ptr_diff_size_t(in, oldin);

	return 1;
}

#if defined(LWS_WITH_CLIENT)
static int
lws_h2_client_handshake_composed(struct lws *wsi)
{
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
	uint8_t *buf, *start, *p, *p1, *end;
	char *meth = lws_hdr_simple_ptr(wsi, _WSI_TOKEN_CLIENT_METHOD),
	     *uri = lws_hdr_simple_ptr(wsi, _WSI_TOKEN_CLIENT_URI), v6[64];
	struct lws *nwsi = lws_get_network_wsi(wsi);
	const char *path = "/", *scheme, *simp;
	int n, m;
	/*
	 * The identifier of a newly established stream MUST be numerically
	 * greater than all streams that the initiating endpoint has opened or
	 * reserved.  This governs streams that are opened using a HEADERS frame
	 * and streams that are reserved using PUSH_PROMISE.  An endpoint that
	 * receives an unexpected stream identifier MUST respond with a
	 * connection error (Section 5.4.1) of type PROTOCOL_ERROR.
	 */
	unsigned int sid = (unsigned int)wsi->mux.my_sid;

	/*
	 * If this stream was already bound to a sid (the first client stream is
	 * bound to sid 1 at the h2 upgrade), keep it.  Only streams that don't
	 * yet have a sid get one allocated here, at header-send time, so that
	 * concurrently-opening streams still get monotonically-increasing sids.
	 * Without this guard the first stream's sid 1 was overwritten with
	 * highest_sid_opened + 2 (= 3), which strict servers (e.g. Google's GFE)
	 * reject with PROTOCOL_ERROR since the first client stream must be 1.
	 */
	if (!sid)
		sid = nwsi->h2.h2n->highest_sid_opened + 2;

	lwsl_debug("%s\n", __func__);

	/*
	 * We MUST allocate our sid here at the point we're about to send the
	 * stream open.  It's because we don't know the order in which multiple
	 * open streams will send their headers... in h2, sending the headers
	 * is the point the stream is opened.  The peer requires that we only
	 * open streams in ascending sid order
	 */

	wsi->mux.my_sid = sid;
	if (sid > nwsi->h2.h2n->highest_sid_opened)
		nwsi->h2.h2n->highest_sid_opened = sid;
	lwsl_info("%s: %s: assigning SID %d at header send\n", __func__,
			lws_wsi_tag(wsi), sid);


	lwsl_info("%s: CLIENT_WAITING_TO_SEND_HEADERS: pollout (sid %llu)\n",
			__func__, (unsigned long long)wsi->mux.my_sid);

	p = start = buf = pt->compose_buf + LWS_PRE;
	end = start + (wsi->a.context->pt_serv_buf_size / 2) - LWS_PRE - 1;

	/* Reset the per-HEADERS duplicate-pseudoheader tracker (hpack.c) */
	wsi->h2.h2_pseudo_seen = 0;

	/* it's time for us to send our client stream headers */

	if (wsi->do_ws)
		meth = "CONNECT";
	else if (!meth)
		meth = "GET";

	/* h2 pseudoheaders must be in a bunch at the start */

	if (lws_add_http_header_by_token(wsi,
				WSI_TOKEN_HTTP_COLON_METHOD,
				(unsigned char *)meth,
				(int)strlen(meth), &p, end))
		goto fail_length;

	if (wsi->do_ws) {
		if (lws_add_http_header_by_token(wsi,
					WSI_TOKEN_COLON_PROTOCOL,
					(unsigned char *)"websocket", 9,
					&p, end))
			goto fail_length;
	}

	/*
	 * The scheme the connection really has: an h2 prior-knowledge
	 * connection in the clear is "http" (RFC 9113 8.3.1), and a server
	 * may refuse, or route differently, a request that says otherwise.
	 */
	scheme = lws_is_ssl(nwsi) ? "https" : "http";
	if (lws_add_http_header_by_token(wsi,
				WSI_TOKEN_HTTP_COLON_SCHEME,
				(unsigned char *)scheme,
				(int)strlen(scheme), &p, end))
		goto fail_length;


	n = lws_hdr_total_length(wsi, _WSI_TOKEN_CLIENT_URI);
	if (n)
		path = uri;
	else
		if (wsi->stash && wsi->stash->cis[CIS_PATH]) {
			path = wsi->stash->cis[CIS_PATH];
			n = (int)strlen(path);
		} else
			n = 1;

	if (n > 1 && path[0] == '/' && path[1] == '/') {
		path++;
		n--;
	}

	// lwsl_hexdump_notice(path, (size_t)n);

	if (n && lws_add_http_header_by_token(wsi,
				WSI_TOKEN_HTTP_COLON_PATH,
				(unsigned char *)path, n, &p, end))
		goto fail_length;

	n = lws_hdr_total_length(wsi, _WSI_TOKEN_CLIENT_HOST);
	simp = lws_hdr_simple_ptr(wsi, _WSI_TOKEN_CLIENT_HOST);
	/*
	 * A mux child carries the request in the stash, not in ah tokens, so
	 * the authority has to come from there.  Prefer the host the caller
	 * gave us over the bare address: on a non-default port the host is
	 * "name:port" and the address is just "name", and servers compose
	 * absolute URLs of their own from the authority we send -- a
	 * redirect_uri, an RFC 9207 iss -- so dropping the port makes them name
	 * somewhere unreachable.
	 */
	if (!n && wsi->stash && wsi->stash->cis[CIS_HOST]) {
		n = (int)strlen(wsi->stash->cis[CIS_HOST]);
		simp = wsi->stash->cis[CIS_HOST];
	}
	if (!n && wsi->stash && wsi->stash->cis[CIS_ADDRESS]) {
		n = (int)strlen(wsi->stash->cis[CIS_ADDRESS]);
		simp = wsi->stash->cis[CIS_ADDRESS];
	}

	/*
	 * h2 carries the request authority in the :authority pseudo-header,
	 * not a Host header (RFC 7540 8.1.2.3).  Sending only Host (as this
	 * path used to) makes strict servers such as Google's GFE reject the
	 * stream with PROTOCOL_ERROR; :authority is accepted by all h2 servers.
	 */
	if (n && simp) {
		simp = lws_http_client_authority(simp, v6, sizeof(v6));
		n = (int)strlen(simp);
	}
	if (n && simp && lws_add_http_header_by_token(wsi,
				WSI_TOKEN_HTTP_COLON_AUTHORITY,
				(unsigned char *)simp, n, &p, end))
		goto fail_length;

	/* as on h1, after every pseudo-header: :authority was the last */
	{
		char ob[256];

		n = lws_http_client_origin(wsi, lws_is_ssl(nwsi), ob,
					   sizeof(ob));
		if (n < 0 || (n && lws_add_http_header_by_token(wsi,
					WSI_TOKEN_ORIGIN, (unsigned char *)ob,
					n, &p, end)))
			goto fail_length;
	}

#if defined(LWS_ROLE_WS)
	if (wsi->do_ws) {
		/*
		 * These are regular headers, so they must come after every
		 * pseudo-header (:authority is the last one above), or strict
		 * peers fail the stream with "pseudoheader after normal hdrs".
		 * The requested subprotocol list rides in the same header as
		 * for h1 upgrades (RFC 8441 Sect 5).
		 */
		const char *prot = lws_hdr_simple_ptr(wsi,
					_WSI_TOKEN_CLIENT_SENT_PROTOCOLS);

		if (lws_add_http_header_by_token(wsi, WSI_TOKEN_VERSION,
					(unsigned char *)"13", 2, &p, end))
			goto fail_length;

		if (!prot && wsi->stash && wsi->stash->cis[CIS_PROTOCOL])
			prot = wsi->stash->cis[CIS_PROTOCOL];

		if (prot) {
			if (lws_add_http_header_by_token(wsi, WSI_TOKEN_PROTOCOL,
						(unsigned char *)prot, (int)strlen(prot), &p, end))
				goto fail_length;
		}

#if !defined(LWS_WITHOUT_EXTENSIONS)
		{
			/*
			 * Offer the vhost's extensions the same way the h1
			 * upgrade does (RFC 8441 Sect 5 carries the ws
			 * headers unchanged): without this the client can
			 * never negotiate eg, permessage-deflate over h2.
			 */
			const struct lws_extension *ext =
						wsi->a.vhost->ws.extensions;
			char eb[256];
			int el = 0;

			while (ext && ext->callback) {
				if (wsi->a.vhost->protocols[0].callback(wsi,
				    LWS_CALLBACK_CLIENT_CONFIRM_EXTENSION_SUPPORTED,
				    wsi->user_space, (char *)ext->name, 0)) {
					ext++;
					continue;
				}
				el += lws_snprintf(eb + (size_t)el,
						   sizeof(eb) - (size_t)el,
						   "%s%s", el ? "," : "",
						   ext->client_offer);
				ext++;
			}
			if (el &&
			    lws_add_http_header_by_token(wsi,
					WSI_TOKEN_EXTENSIONS,
					(unsigned char *)eb, el, &p, end))
				goto fail_length;
		}
#endif

		wsi->h23_stream_carries_ws = 1;
	}
#endif

	if (wsi->flags & LCCSCF_HTTP_MULTIPART_MIME) {
		p1 = lws_http_multipart_headers(wsi, p, end);
		if (!p1)
			goto fail_length;
		p = p1;
	}

	if (wsi->flags & LCCSCF_HTTP_X_WWW_FORM_URLENCODED) {
		if (lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_CONTENT_TYPE,
			   (unsigned char *)"application/x-www-form-urlencoded",
			   33, &p, end))
			goto fail_length;
		lws_client_http_body_pending(wsi, 1);
	}

	/* give userland a chance to append, eg, cookies */

#if defined(LWS_WITH_CACHE_NSCOOKIEJAR) && defined(LWS_WITH_CLIENT)
	if ((wsi->flags & LCCSCF_CACHE_COOKIES) &&
	    lws_cookie_send_cookies(wsi, (char **)&p, (char *)end)) {
		lwsl_wsi_err(wsi, "cookie jar attach failed");
		goto fail_length;
	}
#endif

#if defined(LWS_WITH_HTTP_DIGEST_AUTH)
	/* the answer to a digest challenge, as the h1 composer sends it */
	if (wsi->http.digest_auth_hdr) {
		n = lws_add_http_header_by_token(wsi,
				WSI_TOKEN_HTTP_AUTHORIZATION,
				(unsigned char *)wsi->http.digest_auth_hdr,
				(int)strlen(wsi->http.digest_auth_hdr), &p, end);
		lws_free_set_NULL(wsi->http.digest_auth_hdr);
		if (n)
			goto fail_length;
	}
#endif

	/*
	 * p can be sitting exactly on end if a header did not fit, in which
	 * case - 12 underflows and we would be telling the callback it has
	 * ~unbounded room past the end of the buffer
	 */

	if (lws_ptr_diff(end, p) <= 12)
		goto fail_length;

	if (wsi->a.protocol->callback(wsi,
				LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER,
				wsi->user_space, &p, lws_ptr_diff_size_t(end, p) - 12))
		goto fail_length;

	if (lws_finalize_http_header(wsi, &p, end))
		goto fail_length;

	m = LWS_WRITE_HTTP_HEADERS;
#if defined(LWS_WITH_CLIENT)
	/*
	 * RFC 9113 8.1: a request with no body must set END_STREAM on the
	 * HEADERS frame.  Without it, spec-conformant servers wait for a
	 * request body that never comes, while we wait for the response.
	 * Historically this was only done behind the nghttp2 compat quirk
	 * flag, so bodyless requests to most h2 servers wedged both ways
	 */
	if (!wsi->do_ws &&
	    !(wsi->client_http_body_pending || lws_has_buffered_out(wsi)))
		m |= LWS_WRITE_H2_STREAM_END;
#endif

	// lwsl_hexdump_notice(start, p - start);

	n = lws_write(wsi, start, lws_ptr_diff_size_t(p, start), (enum lws_write_protocol)m);

	if (n != lws_ptr_diff(p, start)) {
		lwsl_err("_write returned %d from %ld\n", n,
			 (long)(p - start));
		return -1;
	}

	/*
	 * Normally let's charge up the peer tx credit a bit.  But if
	 * MANUAL_REFLOW is set, just set it to the initial credit given in
	 * the client create info
	 */

	n = LWS_H2_STREAM_RX_CREDIT;
	if (wsi->flags & LCCSCF_H2_MANUAL_RXFLOW) {
		n = wsi->txc.manual_initial_tx_credit;
		wsi->txc.manual = 1;
	}

	if (lws_h2_update_peer_txcredit(wsi, (unsigned int)wsi->mux.my_sid, n))
		return 1;

	lws_h2_state(wsi, LWS_H2_STATE_OPEN);

	if (wsi->mux.my_sid == 1) {
		lws_start_foreach_dll(struct lws_dll2 *, d,
				lws_dll2_get_head(&nwsi->mux.child_list_owner)) {
			struct lws *w1 = lws_container_of(d, struct lws,
							  mux.sibling_list);
			if (w1 != wsi && lwsi_state(w1) == LRS_H2_WAITING_TO_SEND_HEADERS)
				lws_callback_on_writable(w1);
		} lws_end_foreach_dll(d);
	}

	if (wsi->flags & LCCSCF_HTTP_MULTIPART_MIME)
		lws_callback_on_writable(wsi);

	/*
	 * If the request carries a body (the user set body-pending from
	 * LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER, eg a form-urlencoded
	 * POST), drive the body write through LRS_ISSUE_HTTP_BODY -- the same
	 * state machine h1 uses (client-http.c:~307) and h3 has natively
	 * (ops-h3.c:~481).  rops_handle_POLLOUT_h2 already maps
	 * LRS_ISSUE_HTTP_BODY to LWS_HP_RET_USER_SERVICE which delivers
	 * CLIENT_HTTP_WRITEABLE on this stream.
	 *
	 * Without this, a plain (non-multipart) h2 client POST relies on the
	 * user's writable arming being picked up by the next POLLOUT walk pass;
	 * if the peer closes in the gap between the HEADERS frame and that next
	 * pass (the server sees Content-Length but no DATA and tears the
	 * connection down), CLIENT_HTTP_WRITEABLE never fires and the body is
	 * never sent.  Moving to LRS_ISSUE_HTTP_BODY here makes the body write
	 * part of the same transaction state, so it's delivered as soon as the
	 * stream has tx credit / POLLOUT, before the event loop ticks.
	 */
	if (wsi->client_http_body_pending) {
		lws_wsi_event(wsi, LWS_WSIEV_REQ_HDRS_SENT_BODY);
		lws_set_timeout(wsi, PENDING_TIMEOUT_CLIENT_ISSUE_PAYLOAD,
				(int)wsi->a.context->timeout_secs);
		lws_callback_on_writable(wsi);

		return 0;
	}

	/*
	 * Bodyless request: the headers went with END_STREAM and the response
	 * is pending, which is LRS_WAITING_SERVER_REPLY on the h1 and h3
	 * clients too.  Staying in LRS_ESTABLISHED here read as "response in
	 * flight" before there was one, and a stream whose reply never came
	 * had no timeout at all.  lws_client_interpret_server_handshake()
	 * clears the timeout and moves to LRS_ESTABLISHED on the response.
	 */
	lws_wsi_event(wsi, LWS_WSIEV_REQ_HDRS_SENT);
	lws_set_timeout(wsi, PENDING_TIMEOUT_AWAITING_SERVER_RESPONSE,
			(int)wsi->a.context->timeout_secs);

	return 0;

fail_length:
	lwsl_err("Client hdrs too long: incr context info.pt_serv_buf_size\n");

	return -1;
}

int
lws_h2_client_handshake(struct lws *wsi)
{
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
	int sb = lws_servbuf_claim(pt, pt->compose_buf + LWS_PRE,
				   (wsi->a.context->pt_serv_buf_size / 2) - LWS_PRE,
				   "lws_h2_client_handshake");
	int r = lws_h2_client_handshake_composed(wsi);

	lws_servbuf_release(pt, sb);

	return r;
}
#endif

#if defined(LWS_ROLE_WS) && defined(LWS_WITH_SERVER)
int
lws_h2_ws_handshake(struct lws *wsi)
{
	uint8_t buf[LWS_PRE + 2048], *p = buf + LWS_PRE, *start = p,
		*end = &buf[sizeof(buf) - 1];
	const struct lws_http_mount *hit;
	const char * uri_ptr;
	size_t m;
	int n;

	if (lws_add_http_header_status(wsi, HTTP_STATUS_OK, &p, end))
		return -1;

	if (lws_hdr_total_length(wsi, WSI_TOKEN_PROTOCOL) > 64)
		return -1;

	if (wsi->proxied_ws_parent && lws_get_child(wsi)) {
		if (lws_hdr_simple_ptr(wsi, WSI_TOKEN_PROTOCOL)) {
			if (lws_add_http_header_by_token(wsi, WSI_TOKEN_PROTOCOL,
				(uint8_t *)lws_hdr_simple_ptr(wsi,
							   WSI_TOKEN_PROTOCOL),
				(int)strlen(lws_hdr_simple_ptr(wsi,
							   WSI_TOKEN_PROTOCOL)),
						 &p, end))
				return -1;
		}
	} else {

		/* we can only return the protocol header if:
		 *  - one came in, and ... */
		if (lws_hdr_total_length(wsi, WSI_TOKEN_PROTOCOL) &&
		    /*  - it is not an empty string */
		    wsi->a.protocol->name && wsi->a.protocol->name[0]) {

#if defined(LWS_WITH_SECURE_STREAMS) && defined(LWS_WITH_SERVER)

		/*
		 * This is the h2 version of server-ws.c understanding that it
		 * did the ws upgrade on a ss server object, therefore it needs
		 * to pass back to the peer the policy ws-protocol name, not
		 * the generic ss-ws.c protocol name
		 */

		if (wsi->a.vhost && wsi->a.vhost->ss_handle &&
		    wsi->a.vhost->ss_handle->policy->u.http.u.ws.subprotocol) {
			lws_ss_handle_t *h =
				(lws_ss_handle_t *)wsi->a.opaque_user_data;
			lws_ss_state_return_t r;

			lwsl_notice("%s: Server SS %s .wsi %s switching to ws protocol\n",
					__func__, lws_ss_tag(h), lws_wsi_tag(h->wsi));

			wsi->a.protocol = &protocol_secstream_ws;

			/*
			 * inform the SS user code that this has done a one-way
			 * upgrade to some other protocol... it will likely
			 * want to treat subsequent payloads differently
			 */

			r = lws_ss_event_helper(h, LWSSSCS_SERVER_UPGRADE);
			if (r != LWSSSSRET_OK) {
				_lws_ss_handle_state_ret_CAN_DESTROY_HANDLE(r,
								wsi, &h);
				return -1;
			}

			lws_mux_mark_immortal(wsi);

			if (lws_add_http_header_by_token(wsi, WSI_TOKEN_PROTOCOL,
				(unsigned char *)wsi->a.vhost->ss_handle->policy->
						u.http.u.ws.subprotocol,
				(int)strlen(wsi->a.vhost->ss_handle->policy->
						u.http.u.ws.subprotocol), &p, end))
					return -1;
		} else
#endif

			if (lws_add_http_header_by_token(wsi, WSI_TOKEN_PROTOCOL,
				(unsigned char *)wsi->a.protocol->name,
				(int)strlen(wsi->a.protocol->name), &p, end))
					return -1;
		}
	}

#if !defined(LWS_WITHOUT_EXTENSIONS)
        /*
         * Figure out which extensions the client has that we want to
         * enable on this connection, and give him back the list.
         *
         * Give him a limited write bugdet
         */
        if (lws_extension_server_handshake(wsi, (char **)&p, 192))
               return -1;
#endif

	{
		struct lws_process_html_args args;

		args.p = (char *)p;
		args.max_len = lws_ptr_diff(end, p);
		if (user_callback_handle_rxflow(wsi->a.protocol->callback, wsi,
						LWS_CALLBACK_ADD_HEADERS,
						wsi->user_space, &args, 0))
			return -1;

		p = (uint8_t *)args.p;
	}

	if (lws_finalize_http_header(wsi, &p, end))
		return -1;

	m = lws_ptr_diff_size_t(p, start);
	// lwsl_hexdump_notice(start, m);
	n = lws_write(wsi, start, m, LWS_WRITE_HTTP_HEADERS);
	if (n != (int)m) {
		lwsl_err("_write returned %d from %d\n", n, (int)m);

		return -1;
	}

	/* the caller's role transition to ws follows; the nwsi does the h2 */

	wsi->lws_rx_parse_state = 0; // ==LWS_RXPS_NEW;

	uri_ptr = lws_hdr_simple_ptr(wsi, WSI_TOKEN_HTTP_COLON_PATH);
	n = lws_hdr_total_length(wsi, WSI_TOKEN_HTTP_COLON_PATH);
	hit = lws_find_mount(wsi, uri_ptr, n);

	if (hit && hit->cgienv &&
	    wsi->a.protocol->callback(wsi, LWS_CALLBACK_HTTP_PMO, wsi->user_space,
				    (void *)hit->cgienv, 0))
		return 1;

	lws_validity_confirmed(wsi);

	return 0;
}
#endif

int
lws_read_h2(struct lws *wsi, unsigned char *buf, lws_filepos_t len)
{
	unsigned char *oldbuf = buf;

	// lwsl_notice("%s: h2 path: wsistate 0x%x len %d\n", __func__,
	//		wsi->wsistate, (int)len);

	/*
	 * wsi here is always the network connection wsi, not a stream
	 * wsi.  Once we unpicked the framing we will find the right
	 * swsi and make it the target of the frame.
	 *
	 * If it's ws over h2, the nwsi will get us here to do the h2
	 * processing, and that will call us back with the swsi +
	 * ESTABLISHED state for the inner payload, handled in a later
	 * case.
	 */
	while (len) {
		lws_filepos_t body_chunk_len = 0;
		int m;

		/*
		 * we were accepting input but now we stopped doing so
		 */
		if (lws_is_flowcontrolled(wsi)) {
			lws_rxflow_cache(wsi, buf, 0, (size_t)len);
			buf += len;
			break;
		}

		/*
		 * lws_h2_parser() may send something; when it gets the
		 * whole frame, it will want to perform some action
		 * involving a reply.  But we may be in a partial send
		 * situation on the network wsi...
		 *
		 * Even though we may be in a partial send and unable to
		 * send anything new, we still have to parse the network
		 * wsi in order to gain tx credit to send, which is
		 * potentially necessary to clear the old partial send.
		 *
		 * ALL network wsi-specific frames are sent by PPS
		 * already, these are sent as a priority on the writable
		 * handler, and so respect partial sends.  The only
		 * problem is when a stream wsi wants to send an, eg,
		 * reply headers frame in response to the parsing
		 * we will do now... the *stream wsi* must stall in a
		 * different state until it is able to do so from a
		 * priority on the WRITABLE callback, same way that
		 * file transfers operate.
		 */

		m = lws_h2_parser(wsi, buf, len, &body_chunk_len);

               body_chunk_len &= 0xffffffff; /* attempt workaround for finding len=7167 --> len = 0xffffffff00001bff on lws.org */

		/*
		 * The parser must never claim to have used more than it was
		 * given; if it did, the caller would advance its buflist past
		 * the end of the segment.  Clamp so a parser accounting slip
		 * costs sync on this connection only, not memory safety.
		 */
		if (body_chunk_len > len)
			body_chunk_len = len;

		if (m && m != 2) {
			/* the connection is finished with: the caller closes it */
			lwsl_debug("%s: http2_parser bail: %d\n", __func__, m);

			return -1;
		}
		if (m == 2) {
			/* swsi has been closed, or is done with */
			buf += body_chunk_len;
			break;
		}

		buf += body_chunk_len;
		len -= body_chunk_len;
	}

	return lws_ptr_diff(buf, oldbuf);
}

int
lws_h2_client_stream_long_poll_rxonly(struct lws *wsi)
{

	if (!wsi->mux_substream)
		return 1;

	/*
	 * Elect to send an empty DATA with END_STREAM, to force the stream
	 * into HALF_CLOSED LOCAL
	 */
	wsi->h2.long_poll = 1;
	wsi->h2.send_END_STREAM = 1;

	// lws_header_table_detach(wsi, 0);

	lws_callback_on_writable(wsi);

	return 0;
}
