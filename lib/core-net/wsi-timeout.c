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
 *
 * wsi-timeout.c: a connection's deadlines, its timeout and its hrtimer, and
 * what happens when one passes.  Neither half's (see
 * READMEs/README.sans-io-split.md): they are set on the timer lists both
 * halves schedule into (sorted-usec-list.c), by sansIO and by IO.
 */

#include "private-lib-core.h"

/*
 * hrtimer
 */

static void
lws_sul_hrtimer_cb(lws_sorted_usec_list_t *sul)
{
	struct lws *wsi = lws_container_of(sul, struct lws, sul_hrtimer);

	if (wsi->a.protocol &&
	    wsi->a.protocol->callback(wsi, LWS_CALLBACK_TIMER,
				    wsi->user_space, NULL, 0))
		__lws_close_free_wsi(wsi, LWS_CLOSE_STATUS_NOSTATUS,
				     "hrtimer cb errored");
}

void
__lws_set_timer_usecs(struct lws *wsi, lws_usec_t us)
{
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];

	wsi->sul_hrtimer.cb = lws_sul_hrtimer_cb;
	__lws_sul_insert_us(pt, LWSSULLI_MISS_IF_SUSPENDED,
			    &wsi->sul_hrtimer, us);
}

void
lws_set_timer_usecs(struct lws *wsi, lws_usec_t usecs)
{
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];

	if ((int64_t)usecs == (int64_t)LWS_SET_TIMER_USEC_CANCEL) {
		lws_sul_cancel(&wsi->sul_hrtimer);
		return;
	}

	lws_pt_lock(pt, __func__);
	__lws_set_timer_usecs(wsi, usecs);
	lws_pt_unlock(pt);
}

/*
 * wsi timeout
 */

static void
lws_sul_wsitimeout_cb(lws_sorted_usec_list_t *sul)
{
	struct lws *wsi = lws_container_of(sul, struct lws, sul_timeout);
	struct lws_context *cx = wsi->a.context;
	struct lws_context_per_thread *pt = &cx->pt[(int)wsi->tsi];

#if defined(LWS_ROLE_H2) || defined(LWS_ROLE_MQTT) || defined(LWS_ROLE_QUIC)
	/*
	 * keepalive_timeout is how long a server waits on an idle client.  A
	 * network connection whose client is waiting on a stream we have not
	 * finished answering, eg, a reverse proxy's slow onward server, or a
	 * plugin building the response on a thread, is not idle: the peer has
	 * no reason to send anything meanwhile.  Closing it would fail every
	 * stream on it.  The busy stream's own timeout bounds the wait; look
	 * again after another keepalive period.
	 */
	if (!wsi->close_decided &&
	    wsi->pending_timeout == PENDING_TIMEOUT_HTTP_KEEPALIVE_IDLE &&
	    !wsi->mux_substream && lws_wsi_mux_has_busy_child(wsi)) {
		lws_set_timeout(wsi, PENDING_TIMEOUT_HTTP_KEEPALIVE_IDLE,
				lws_wsi_keepalive_timeout_eff(wsi));
		return;
	}
#endif

	/* the close is happening now, its own timeouts can be set again */
	wsi->close_decided = 0;

#if defined(LWS_ROLE_QUIC)
	/*
	 * A stream that timed out sending its close, waiting for the peer's
	 * answer to it, or flushing what it sent before it closes, or a
	 * connection timing out with streams like that: say what they were
	 * stuck on
	 */
	if ((wsi->quic.qs &&
	     (wsi->pending_timeout == PENDING_TIMEOUT_CLOSE_SEND ||
	      wsi->pending_timeout == PENDING_TIMEOUT_CLOSE_ACK ||
	      wsi->pending_timeout == PENDING_FLUSH_STORED_SEND_BEFORE_CLOSE)) ||
	    wsi->quic.qn)
		lws_quic_dump_stalled(wsi);
#endif

#if defined(LWS_WITH_HTTP_PROXY)
	/*
	 * The onward side of a proxied transaction timing out: say how far
	 * each side got.  The client-facing side says it as it is closed.
	 */
	if (wsi->http.proxy_clientside)
		lws_http_proxy_dump_stalled(wsi, "onward timed out");
#endif

	/* no need to log normal idle keepalive timeout */
//		if (wsi->pending_timeout != PENDING_TIMEOUT_HTTP_KEEPALIVE_IDLE)
	if (wsi->pending_timeout == PENDING_TIMEOUT_HTTP_RESPONSE &&
	    (lwsi_state(wsi) == LRS_ISSUING_FILE || lws_has_buflist_out(wsi)))
		/*
		 * The response had more to send, but the peer stopped taking
		 * it for longer than the vhost's http_response_stall_secs
		 */
		lwsl_wsi_notice(wsi, "HTTP response stalled: peer stopped "
				"reading it, uri=\"%s\"",
				lws_wsi_request_uri(wsi) ?
				lws_wsi_request_uri(wsi) : "");
	else if (wsi->pending_timeout == PENDING_TIMEOUT_HTTP_RESPONSE)
		/*
		 * We started sending the response (response headers went out)
		 * but never completed it: under h2 / h3 no END_STREAM was sent
		 * on a HEADERS frame, or the response body was never finished.
		 * The usual cause is a headers-only response written without
		 * LWS_WRITE_H2_STREAM_END -- the stream then hangs open with no
		 * further write ever closing it.  Call out the reason explicitly
		 * since this is a user-code bug, not a network condition.
		 */
		lwsl_wsi_warn(wsi, "HTTP response started but never completed "
			      "(no END_STREAM); user code likely wrote a "
			      "headers-only response without "
			      "LWS_WRITE_H2_STREAM_END, protocol=%s, uri=\"%s\"",
			      wsi->a.protocol ? wsi->a.protocol->name : "none",
			      lws_wsi_request_uri(wsi) ?
			      lws_wsi_request_uri(wsi) : "");
#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2)
	else if (wsi->pending_timeout != PENDING_TIMEOUT_USER_OK)
		lwsl_wsi_info(wsi, "TIMEDOUT WAITING %d, dhdr %d, ah %p, wl %d",
				   wsi->pending_timeout,
				   lwsi_hdrs_pending(wsi), wsi->stream.ah,
				   pt->http.ah_wait_list_length);
#if defined(LWS_WITH_CGI)
	if (wsi->http.cgi)
		lwsl_wsi_notice(wsi, "CGI timeout: %s", wsi->http.cgi->summary);
#endif
#else
	if (wsi->pending_timeout != PENDING_TIMEOUT_USER_OK)
		lwsl_wsi_info(wsi, "TIMEDOUT WAITING on %d ",
				   wsi->pending_timeout);
#endif
	/* cgi timeout */
	if (wsi->pending_timeout != PENDING_TIMEOUT_HTTP_KEEPALIVE_IDLE &&
	    wsi->pending_timeout != PENDING_TIMEOUT_CLIENT_CONN_IDLE &&
	    wsi->pending_timeout != PENDING_TIMEOUT_UDP_IDLE)
		/*
		 * Since he failed a timeout, he already had a chance to
		 * do something and was unable to... that includes
		 * situations like half closed connections.  So process
		 * this "failed timeout" close as a violent death and
		 * don't try to do protocol cleanup like flush partials.
		 *
		 * The idle timeouts are the exception: a keep-alive or
		 * kept-warm connection that nothing used is closed in good
		 * order, it did nothing wrong.  So is a QUIC server
		 * connection reaped by its keepalive with UDP_IDLE (see
		 * lws_quic_server_idle_check()): the peer still has it open,
		 * and must hear CONNECTION_CLOSE, or it goes on sending to
		 * it, eg, a request we never got, until its PTOs give up.
		 */
		lwsi_set_skt_unusable(wsi, 1);
#if defined(LWS_WITH_CLIENT)
	/*
	 * lwsi_transport() sees the phase under a close in progress, where
	 * the lwsi_state() read this replaced did not: a connection already
	 * closing is not told it failed to connect on top of that
	 */
	if (lwsi_transport(wsi) == LTS_WAITING_SSL &&
	    lwsi_close(wsi) == LCS_NONE)
		lws_inform_client_conn_fail(wsi,
			(void *)"Timed out waiting SSL", 21);
	if (lwsi_state(wsi) == LRS_WAITING_SERVER_REPLY)
		lws_inform_client_conn_fail(wsi,
			(void *)"Timed out waiting server reply", 30);
	/*
	 * A transaction still queued on another connection never got a stream
	 * of its own to send on: it failed to connect, not to transact, so
	 * the app hears CLIENT_CONNECTION_ERROR rather than a CLOSED for a
	 * connection it was never told it had
	 */
	if (!lws_dll2_is_detached(&wsi->dll2_cli_txn_queue))
		lws_inform_client_conn_fail(wsi,
			(void *)"Timed out queued for a stream", 29);
#endif

	lws_context_lock(cx, __func__);
	lws_pt_lock(pt, __func__);
	lws_wsi_close_cause_set(wsi, "timed out, pending timeout",
				(int)wsi->pending_timeout);
	__lws_close_free_wsi(wsi, LWS_CLOSE_STATUS_NOSTATUS, "timeout");
	lws_pt_unlock(pt);
	lws_context_unlock(cx);
}

void
__lws_set_timeout(struct lws *wsi, enum pending_timeout reason, int secs)
{
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];

	/*
	 * Once the wsi's close has been decided, eg, a route to its peer is
	 * gone, whatever the wsi does next, such as its connect moving on to
	 * the next phase with a timeout of its own, must not undo it: it may
	 * have lost what it needs to do its job.  The close stands.
	 */
	if (wsi->close_decided) {
		lwsl_wsi_debug(wsi, "close decided, ignoring reason %d", reason);
		return;
	}

	if (reason == PENDING_TIMEOUT_HTTP_KEEPALIVE_IDLE && secs > 0) {
		if (wsi->immortal_substream_count > 0) {
			lwsl_wsi_info(wsi, "Refusing to set idle keepalive timeout because it has %d immortal substreams", wsi->immortal_substream_count);
			return;
		}
	}
	wsi->sul_timeout.cb = lws_sul_wsitimeout_cb;
	__lws_sul_insert_us(pt, LWSSULLI_MISS_IF_SUSPENDED,
			    &wsi->sul_timeout,
			    ((lws_usec_t)secs) * LWS_US_PER_SEC);

	lwsl_wsi_debug(wsi, "%d secs, reason %d\n", secs, reason);

	wsi->pending_timeout = (char)reason;
}

/*
 * The timeout is armed on the wsi's own pt.  When we are another of the
 * context's service threads, eg, a listener's, accepting onto the idlest pt,
 * or one retiring a resolver socket another pt services, that pt only sees
 * the new deadline when it next wakes: wake it now, or a LWS_TO_KILL_ASYNC
 * waits on whatever it was blocked on.
 */

static void
lws_set_timeout_wake_owner(struct lws *wsi)
{
#if LWS_MAX_SMP > 1
	struct lws_context *cx = wsi->a.context;

	if (lws_pthread_self_to_tsi(cx) != wsi->tsi &&
	    cx->pt[(int)wsi->tsi].pipe_wsi)
		lws_plat_pipe_signal(cx, wsi->tsi);
#else
	(void)wsi;
#endif
}

void
lws_set_timeout(struct lws *wsi, enum pending_timeout reason, int secs)
{
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];

	lws_context_lock(pt->context, __func__);

	/*
	 * Everything of the wsi's we look at or change here is under its pt's
	 * lock, so another of the context's service threads may set its
	 * timeout as well as its own one, see the api docs
	 */
	lws_pt_lock(pt, __func__);

	/* a decided close stands, see __lws_set_timeout() */
	if (wsi->close_decided && secs != LWS_TO_KILL_SYNC) {
		lwsl_wsi_debug(wsi, "close decided, ignoring reason %d", reason);
		goto bail;
	}

	/*
	 * Whatever was armed goes.  With no new one, the reason goes with it:
	 * code that asks what the wsi waits on, eg, to refresh it on rx, must
	 * not find a deadline that no longer exists, and arm it again
	 */
	lws_dll2_remove(&wsi->sul_timeout.list);
	if (!secs) {
		wsi->pending_timeout = NO_PENDING_TIMEOUT;
		goto bail;
	}

	if (secs == LWS_TO_KILL_SYNC) {
		lwsl_wsi_debug(wsi, "TO_KILL_SYNC");
		lws_pt_unlock(pt);
		lws_context_unlock(pt->context);
		lws_close_free_wsi(wsi, LWS_CLOSE_STATUS_NOSTATUS,
				   "to sync kill");
		return;
	}

	if (secs == LWS_TO_KILL_ASYNC)
		secs = 0;

	if (reason == PENDING_TIMEOUT_HTTP_KEEPALIVE_IDLE && secs > 0 &&
	    wsi->immortal_substream_count > 0) {
		lwsl_wsi_info(wsi, "Refusing to set idle keepalive timeout because it has %d immortal substreams", wsi->immortal_substream_count);
		goto bail;
	}

	/*
	 * An immortal stream (eg, ws over h2) must not be timed out for being
	 * idle, but once its close has started, bounding how long the close
	 * may take is exactly right
	 */
	if (secs && wsi->mux_stream_immortal && lwsi_close(wsi) == LCS_NONE)
		lwsl_wsi_err(wsi, "on immortal stream %d %d", reason, secs);

	__lws_set_timeout(wsi, reason, secs);
	if (!secs)
		/* LWS_TO_KILL_ASYNC */
		wsi->close_decided = 1;

	lws_pt_unlock(pt);
	lws_set_timeout_wake_owner(wsi);
	lws_context_unlock(pt->context);

	return;

bail:
	lws_pt_unlock(pt);
	lws_context_unlock(pt->context);
}

void
lws_set_timeout_us(struct lws *wsi, enum pending_timeout reason, lws_usec_t us)
{
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];

	/* all under the pt lock, as lws_set_timeout() */
	lws_pt_lock(pt, __func__);

	/* a decided close stands, see __lws_set_timeout() */
	if (wsi->close_decided) {
		lwsl_wsi_debug(wsi, "close decided, ignoring reason %d", reason);
		goto bail;
	}

	/* with none armed in its place, it waits on nothing, as above */
	lws_dll2_remove(&wsi->sul_timeout.list);
	if (!us) {
		wsi->pending_timeout = NO_PENDING_TIMEOUT;
		goto bail;
	}

	/*
	 * Arm the callback like __lws_set_timeout() does... a wsi that never
	 * went through lws_set_timeout() still has a NULL cb here, and a sul
	 * on the pt list with a NULL cb stalls that pt's whole timer wheel
	 */
	wsi->sul_timeout.cb = lws_sul_wsitimeout_cb;
	__lws_sul_insert_us(pt, LWSSULLI_MISS_IF_SUSPENDED,
			    &wsi->sul_timeout, us);

	lwsl_wsi_info(wsi, "%llu us, reason %d",
			     (unsigned long long)us, reason);

	wsi->pending_timeout = (char)reason;
	lws_pt_unlock(pt);
	lws_set_timeout_wake_owner(wsi);

	return;

bail:
	lws_pt_unlock(pt);
}



