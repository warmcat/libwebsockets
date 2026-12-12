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

/* max individual proxied header payload size */
#define MAXHDRVAL 1024

/* most repeats of one repeatable header (eg, Set-Cookie) we will forward */
#define MAXHDRFRAGS 32

/* see the commentary at the prototype in private-lib-core-net.h */

int
lws_client_hdr_append_room_bad(struct lws *wsi, unsigned char **p, size_t len)
{
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
	size_t sbs = wsi->a.context->pt_serv_buf_size;

	if (!p || !*p || !pt->compose_buf)
		return 1;

	/*
	 * len is checked first so that the *p + len below cannot itself
	 * overflow on a bogus len
	 */

	return len > sbs || *p < pt->compose_buf || *p + len > pt->compose_buf + sbs;
}

#if defined(LWS_WITH_HTTP_PROXY)
/*
 * Copy one fragment (frag >= 0) or the whole, aggregated value (frag < 0) of
 * header `index` from the parent (or onward client) wsi ah into the headers
 * being serialized at *p.
 *
 * The caller passes a fixed stack temp for the common case; headers can be
 * legitimately longer than any fixed buffer we could afford on the stack (eg,
 * a 1KB+ SSO cookie chain), so rather than drop them, oversize values get a
 * right-sized heap temp.  n is bounded by the ah's own data limit, since the
 * parent side already had to accept and store the header.
 */
static int
proxy_header_frag(struct lws *wsi, struct lws *par, unsigned char *temp,
		  int temp_len, int index, int frag, unsigned char **p,
		  unsigned char *end)
{
	enum lws_token_indexes h = (enum lws_token_indexes)index;
	unsigned char *heap = NULL;
	int n, r = -1;

	n = frag < 0 ? lws_hdr_total_length(par, h) :
		       lws_hdr_fragment_length(par, h, frag);

	if (n < 1) {
		lwsl_wsi_debug(wsi, "no index %d:", index);

		return 0;
	}

	if (n >= temp_len) {
		heap = lws_malloc((size_t)n + 1, __func__);
		if (!heap) {
			lwsl_wsi_notice(wsi, "oom par hdr idx %d (len %d)",
					      index, n);

			return -1;
		}
		temp = heap;
		temp_len = n + 1;
	}

	if ((frag < 0 ? lws_hdr_copy(par, (char *)temp, temp_len, h) :
			lws_hdr_copy_fragment(par, (char *)temp, temp_len, h,
					      frag)) < 0) {
		lwsl_wsi_notice(wsi, "unable to copy par hdr idx %d (len %d)",
				      index, n);

		goto bail;
	}

	lwsl_wsi_debug(wsi, "index %d: %s", index, (char *)temp);

	if (lws_add_http_header_by_token(wsi, h, temp, n, p, end)) {
		lwsl_wsi_notice(wsi, "unable to append par hdr idx %d (len %d)",
				     index, n);

		goto bail;
	}

	r = 0;

bail:
	lws_free(heap);

	return r;
}

static int
proxy_header(struct lws *wsi, struct lws *par, unsigned char *temp,
	     int temp_len, int index, unsigned char **p, unsigned char *end)
{
	return proxy_header_frag(wsi, par, temp, temp_len, index, -1, p, end);
}

/*
 * Repeatable headers arrive as a chain of fragments on the ah, and
 * lws_hdr_copy() flattens the chain into a single joined value.  For
 * Set-Cookie that is destructive: joined with ';', the second and later
 * cookies become *attributes* of the first, so every cookie but the first is
 * silently lost and the first inherits their HttpOnly / Secure / SameSite.
 * Emit one header per fragment instead, so the client sees what the backend
 * sent.
 */
static int
proxy_header_each_frag(struct lws *wsi, struct lws *par, unsigned char *temp,
		       int temp_len, int index, unsigned char **p,
		       unsigned char *end)
{
	int frag = 0;

	while (frag < MAXHDRFRAGS &&
	       lws_hdr_fragment_length(par, (enum lws_token_indexes)index,
				       frag) > 0) {
		if (proxy_header_frag(wsi, par, temp, temp_len, index, frag, p,
				      end))
			return -1;

		frag++;
	}

	return 0;
}

/*
 * Forward any interceptor-injected "extra onward headers" the parent (browser-
 * side) wsi has accumulated in ->http.extra_onward_headers onto the onward
 * (proxied-to-backend) request.
 *
 * Both the ws and the http proxy handshakes use the *p/end cursor API, so we
 * can't raw-append; we parse the "Name: value\r\n" lines the injector (and
 * lws_http_proxy_start()'s snapshot of the forwarded request headers) wrote
 * and feed each via lws_add_http_header_by_name(), which is role-agnostic
 * (h1/h2/h3).
 *
 * The field is NULL-terminated and formatted one header per
 * "Name: value\r\n" line by the interceptor (see lws_interceptor_inject_header
 * and friends), so splitting on "\r\n" and the first ": " is safe.  Anti-spoof
 * handling (lws_http_zap_header before inject) is the interceptor's job.
 *
 * Returns nonzero if any of them could not be added: the caller fails the
 * onward handshake rather than send it without them.
 */
#if defined(LWS_WITH_HTTP_PROXY)
static int
proxy_extra_onward_headers(struct lws *wsi, unsigned char **p,
			   unsigned char *end)
{
	const char *eoh, *line, *nl, *colon, *next_line;
	char name[64];

	if (!wsi->parent)
		return 0;

	eoh = wsi->parent->http.extra_onward_headers;
	if (!eoh)
		return 0;

	line = eoh;
	while (line && *line) {
		nl = strstr(line, "\r\n");
		next_line = nl ? nl + 2 : NULL;

		/* isolate a single "Name: value" line */
		colon = strchr(line, ':');
		if (colon && (!nl || colon < nl)) {
			size_t nlen = (size_t)(colon - line);
			const char *v = colon + 1;
			size_t vlen;

			while (v < (nl ? (const char *)nl : line + strlen(line)) &&
			       (*v == ' ' || *v == '\t'))
				v++;
			vlen = nl ? (size_t)(nl - v) : strlen(v);

			/*
			 * The value goes through by pointer and length: no
			 * copy, so no size limit on it... a browser's Cookie
			 * header is routinely far longer than any fixed
			 * scratch buffer, and dropping it silently here is
			 * exactly the kind of failure the proxy must not
			 * have.  Only the name needs NUL termination.
			 */
			if (!nlen || nlen >= sizeof(name) || vlen >= INT_MAX)
				goto bail;

			memcpy(name, line, nlen);
			name[nlen] = '\0';

			/*
			 * A header we were asked to forward and cannot is not
			 * something to carry on past: the request would go on
			 * without it (a Cookie, an interceptor's auth state),
			 * so the onward request fails instead (C-699, and
			 * C-290 before it)
			 */
			if (lws_add_http_header_by_name(wsi,
					(const unsigned char *)name,
					(const unsigned char *)v,
					(int)vlen, p, end))
				goto bail;
		}

		if (!next_line)
			break;
		line = next_line;
	}

	return 0;

bail:
	lwsl_wsi_notice(wsi, "unable to forward onward header");

	return 1;
}
#endif

#if defined(LWS_WITH_HTTP_PROXY) && (_LWS_ENABLED_LOGS & LLL_NOTICE)
void
lws_http_proxy_dump_stalled(struct lws *wsi, const char *why)
{
	struct lws *par, *onw;

	if (wsi->http.proxy_clientside) {
		onw = wsi;
		par = lws_get_parent(wsi);
	} else {
		par = wsi;
		onw = lws_get_child(wsi);
		if (!onw || !onw->http.proxy_clientside)
			return;
	}

	lwsl_wsi_notice(wsi, "proxy %s: onward %s: state 0x%x, response %s, "
			"%llu of %llu body left to read, %llu relayed", why,
			lws_wsi_tag(onw), (unsigned int)lwsi_state(onw),
			onw->http.proxy_onward_completed ? "complete" :
							   "incomplete",
			(unsigned long long)onw->http.rx_content_remain,
			(unsigned long long)onw->http.rx_content_length,
			(unsigned long long)onw->http.proxy_relayed);

	if (!par)
		return;

	lwsl_wsi_notice(wsi, "proxy %s: client-facing %s: state 0x%x, "
			"%s, pending 0x%x, ended %d, buffered out %d, request "
			"body complete %d, ended %d, %llu held", why,
			lws_wsi_tag(par), (unsigned int)lwsi_state(par),
			par->mux_substream ? "stream" : "h1",
			(unsigned int)(unsigned char)par->reason_bf,
			par->http.did_stream_close, lws_has_buffered_out(par),
			par->http.proxy_body_complete,
			par->http.proxy_body_ended,
			(unsigned long long)par->http.buflist_post_body_len);
}
#endif

static int
stream_close(struct lws *wsi)
{
	char buf[LWS_PRE + 6], *out = buf + LWS_PRE;

	if (wsi->http.did_stream_close)
		return 0;

	wsi->http.did_stream_close = 1;
#if defined(LWS_WITH_HTTP_PROXY)
	wsi->http.proxy_relaying = 0;
#endif

	if (wsi->mux_substream) {
		if (lws_write(wsi, (unsigned char *)buf + LWS_PRE, 0,
			      LWS_WRITE_HTTP_FINAL) < 0)
			goto bail;

		return 0;
	}

	/*
	 * We only put the parent response into chunked framing when the
	 * backend gave no content-length (prh_content_length stays
	 * (size_t)-1 then).  A parent response with a known content-length
	 * is already complete after the body; writing the chunk terminator
	 * there sends stray bytes to the client after the end of the
	 * message.
	 */

	if (wsi->http.prh_content_length == (size_t)-1) {
		*out++ = '0';
		*out++ = '\x0d';
		*out++ = '\x0a';
		*out++ = '\x0d';
		*out++ = '\x0a';

		if (lws_write(wsi, (unsigned char *)buf + LWS_PRE, 5,
			      LWS_WRITE_HTTP_FINAL) < 0)
			goto bail;

		return 0;
	}

	/* non-chunked: just mark the response complete */

	if (lws_write(wsi, (unsigned char *)buf + LWS_PRE, 0,
		      LWS_WRITE_HTTP_FINAL) < 0)
		goto bail;

	return 0;

bail:
	lwsl_wsi_info(wsi, "h2 fin wr failed");

	return -1;
}

#endif

/*
 * Both directions of a proxied ws connection queue whole frames on the
 * far-side wsi until it is writeable.  The source is read at serv_buf
 * granularity every service iteration, while the sink drains one queued frame
 * per POLLOUT, so without backpressure a fast peer talking to a slow one grows
 * the queue without bound.
 *
 * Above _HI we stop reading the source, and resume below _LO; _MAX is a
 * backstop for cases rx flow control cannot cover (eg, a muxed parent), where
 * we drop the connection rather than the process.
 */
#define LWS_WS_PROXY_BUFFERED_MAX	(10 * 1024 * 1024)
#define LWS_WS_PROXY_BUFFERED_HI	(256 * 1024)
#define LWS_WS_PROXY_BUFFERED_LO	(64 * 1024)

struct lws_proxy_pkt {
	struct lws_dll2 pkt_list;
	size_t len;
	char binary;
	char first;
	char final;

	/* data follows */
};

#if defined(LWS_WITH_HTTP_PROXY) && defined(LWS_ROLE_WS)
int
lws_callback_ws_proxy(struct lws *wsi, enum lws_callback_reasons reason,
			void *user, void *in, size_t len)
{
	struct lws_proxy_pkt *pkt;
	struct lws_dll2 *dll;
	struct lws *child;

	switch (reason) {

	/* h1 ws proxying... child / client / onward */

	case LWS_CALLBACK_CLIENT_ESTABLISHED:
		if (!wsi->h1_ws_proxied || !wsi->parent)
			break;

		/*
		 * If the parent has started to close, in any way, don't try
		 * to upgrade it, just let it go.
		 */
		if (lwsi_close(wsi->parent) != LCS_NONE)
			return -1;

		if (lws_process_ws_upgrade2(wsi->parent))
			return -1;

#if defined(LWS_WITH_HTTP2)
		if (wsi->parent->mux_substream)
			lwsl_wsi_info(wsi, "proxied h2 -> h1 ws established");
#endif
		break;

	case LWS_CALLBACK_CLIENT_CONFIRM_EXTENSION_SUPPORTED:
		return 1;

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
	case LWS_CALLBACK_CLIENT_CLOSED:
		lwsl_wsi_info(wsi, "client closed: parent %s",
				   lws_wsi_tag(wsi->parent));
		if (!wsi->parent)
			break;

		if (!wsi->parent->ws &&
		    !wsi->parent->http.sent_response_headers &&
		    lwsi_close(wsi->parent) == LCS_NONE) {
			/*
			 * The onward leg is over before the client's upgrade
			 * was answered (the parent gets its ws object when it
			 * is upgraded): it never connected, or the upstream
			 * refused or dropped the upgrade.  Answer the client's
			 * upgrade with the failure instead of dropping it.  On
			 * a stream, the status page body goes on its next
			 * writeable, which then ends the stream, without
			 * taking the connection down
			 */
			lwsl_wsi_notice(wsi->parent, "ws proxy: no upstream "
						     "upgrade: 502");
			if (lws_return_http_status(wsi->parent,
					HTTP_STATUS_BAD_GATEWAY, NULL) ||
			    !wsi->parent->mux_substream)
				/* h1: closing flushes the answer first */
				lws_set_timeout(wsi->parent, 1,
						LWS_TO_KILL_ASYNC);
			break;
		}

		lws_set_timeout(wsi->parent, 1, LWS_TO_KILL_ASYNC);
		break;

	case LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER:
	{
		unsigned char **p = (unsigned char **)in, *end;
		char peer[64];

		if (!wsi->parent)
			break;

		/*
		 * We are about to copy the client's own headers in here, so
		 * do not take the composer's word for how much room there is
		 */

		if (lws_client_hdr_append_room_bad(wsi, p, len)) {
			lwsl_wsi_err(wsi, "bad append-header room");

			return -1;
		}

		end = (*p) + len;

		/*
		 * The request headers we forward (Accept-Language, Cookie...
		 * only request headers, never the client's own Set-Cookie)
		 * were snapshotted onto the parent's extra onward headers by
		 * lws_http_proxy_start() while its ah was attached; they are
		 * replayed below with the interceptor-injected ones, so this
		 * handler never reads the parent's ah (C-460).
		 */

		lws_io_peer_address(wsi->parent, peer, sizeof(peer));

		/*
		 * Our own X-Forwarded-For goes before the headers we replay
		 * for the client, and failing either fails the handshake
		 * (C-699)
		 */
		if (lws_add_http_header_by_token(wsi, WSI_TOKEN_X_FORWARDED_FOR,
						 (uint8_t *)peer, (int)strlen(peer), p, end)) {
			lwsl_wsi_notice(wsi, "unable to append forwarded_for");

			return -1;
		}

		/*
		 * Forward interceptor-injected headers (eg cooked auth state
		 * from lws-login) so the proxied backend app can read them
		 * without doing its own auth.  Same field the HTTP proxy path
		 * forwards verbatim.
		 */
		if (proxy_extra_onward_headers(wsi, p, end))
			return -1;

		break;
	}

	case LWS_CALLBACK_CLIENT_RECEIVE:
		if (!wsi->parent || !wsi->parent->ws) {
			lwsl_wsi_warn(wsi, "Proxy client side RX: no parent ws");
			break;
		}

		if (wsi->parent->ws->proxy_buffered + len >
						LWS_WS_PROXY_BUFFERED_MAX) {
			lwsl_wsi_err(wsi, "proxied ws connection "
					  "excessive buffering: dropping");
			return -1;
		}

		pkt = lws_zalloc(sizeof(*pkt) + LWS_PRE + len, __func__);
		if (!pkt)
			return -1;

		pkt->len = len;
		pkt->first = (char)lws_is_first_fragment(wsi);
		pkt->final = (char)lws_is_final_fragment(wsi);
		pkt->binary = (char)lws_frame_is_binary(wsi);

		memcpy(((uint8_t *)&pkt[1]) + LWS_PRE, in, len);

		wsi->parent->ws->proxy_buffered += len;
		lws_dll2_add_tail(&pkt->pkt_list, &wsi->parent->ws->proxy_owner);
		lws_callback_on_writable(wsi->parent);

		if (wsi->parent->ws->proxy_buffered > LWS_WS_PROXY_BUFFERED_HI)
			/* stop reading the backend until the client catches up */
			lws_rx_flow_control(wsi, 0);
		break;

	case LWS_CALLBACK_CLIENT_WRITEABLE:
		dll = lws_dll2_get_head(&wsi->ws->proxy_owner);
		if (!dll)
			break;

		pkt = (struct lws_proxy_pkt *)dll;
		if (lws_write(wsi, ((unsigned char *)&pkt[1]) +
			      LWS_PRE, pkt->len, lws_write_ws_flags(
				pkt->binary ? LWS_WRITE_BINARY : LWS_WRITE_TEXT,
					pkt->first, pkt->final)) < 0)
			return -1;

		if (wsi->ws->proxy_buffered >= pkt->len)
			wsi->ws->proxy_buffered -= pkt->len;

		lws_dll2_remove(dll);
		lws_free(pkt);

		if (wsi->parent &&
		    wsi->ws->proxy_buffered < LWS_WS_PROXY_BUFFERED_LO)
			/* we have room again, let the client talk */
			lws_rx_flow_control(wsi->parent, 1);

		if (lws_dll2_get_head(&wsi->ws->proxy_owner))
			lws_callback_on_writable(wsi);
		break;

	/* h1 ws proxying... parent / server / incoming */

	case LWS_CALLBACK_CONFIRM_EXTENSION_OKAY:
		return 1;

	case LWS_CALLBACK_CLOSED:
		lwsl_wsi_info(wsi, "closed");
		return -1;

	case LWS_CALLBACK_RECEIVE:
		child = lws_get_child(wsi);

		if (!child) {
			lwsl_wsi_warn(wsi, "Proxy Srv side RX: no child");
			break;
		}
		if (!child->ws) {
			lwsl_wsi_warn(wsi, "Proxy Srv side RX: child does not have ws");
			break;
		}

		/*
		 * This direction queues on the child, so it is the child's
		 * proxy_buffered that accounts for it
		 */

		if (child->ws->proxy_buffered + len >
						LWS_WS_PROXY_BUFFERED_MAX) {
			lwsl_wsi_err(wsi, "proxied ws connection "
					  "excessive buffering: dropping");
			return -1;
		}

		pkt = lws_zalloc(sizeof(*pkt) + LWS_PRE + len, __func__);
		if (!pkt)
			return -1;

		pkt->len = len;
		pkt->first = (char)lws_is_first_fragment(wsi);
		pkt->final = (char)lws_is_final_fragment(wsi);
		pkt->binary = (char)lws_frame_is_binary(wsi);

		memcpy(((uint8_t *)&pkt[1]) + LWS_PRE, in, len);

		child->ws->proxy_buffered += len;
		lws_dll2_add_tail(&pkt->pkt_list,
				  &child->ws->proxy_owner);
		lws_callback_on_writable(child);

		if (child->ws->proxy_buffered > LWS_WS_PROXY_BUFFERED_HI)
			/* stop reading the client until the backend catches up */
			lws_rx_flow_control(wsi, 0);
		break;

	case LWS_CALLBACK_SERVER_WRITEABLE:
		dll = lws_dll2_get_head(&wsi->ws->proxy_owner);
		if (!dll)
			break;

		pkt = (struct lws_proxy_pkt *)dll;
		if (lws_write(wsi, ((unsigned char *)&pkt[1]) +
			      LWS_PRE, pkt->len, lws_write_ws_flags(
				pkt->binary ? LWS_WRITE_BINARY : LWS_WRITE_TEXT,
					pkt->first, pkt->final)) < 0)
			return -1;

		if (wsi->ws->proxy_buffered >= pkt->len)
			wsi->ws->proxy_buffered -= pkt->len;

		lws_dll2_remove(dll);
		lws_free(pkt);

		child = lws_get_child(wsi);
		if (child && wsi->ws->proxy_buffered < LWS_WS_PROXY_BUFFERED_LO)
			/* we have room again, let the backend talk */
			lws_rx_flow_control(child, 1);

		if (lws_dll2_get_head(&wsi->ws->proxy_owner))
			lws_callback_on_writable(wsi);
		break;

	default:
		return 0;
	}

	return 0;
}

const struct lws_protocols lws_ws_proxy = {
		"lws-ws-proxy",
		lws_callback_ws_proxy,
		0,
		8192,
		8192, NULL, 0
};

#endif


int
lws_callback_http_dummy(struct lws *wsi, enum lws_callback_reasons reason,
			void *user, void *in, size_t len)
{
	struct lws_ssl_info *si;
#ifdef LWS_WITH_CGI
	struct lws_cgi_args *args;
#endif
#if defined(LWS_WITH_CGI) || defined(LWS_WITH_HTTP_PROXY)
	char buf[LWS_PRE + 32 + 8192];
	int n;
#endif
#if defined(LWS_WITH_HTTP_PROXY)
	unsigned char **p, *end;
	struct lws *parent;
#endif

	switch (reason) {
#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2)
	case LWS_CALLBACK_HTTP:
#if defined(LWS_WITH_SERVER)
		if (lws_return_http_status(wsi, HTTP_STATUS_NOT_FOUND, NULL))
			return -1;

		if (lws_http_transaction_completed(wsi))
#endif
			return -1;
		break;
#if defined(LWS_WITH_SERVER)
	case LWS_CALLBACK_HTTP_BODY_COMPLETION:
#if defined(LWS_WITH_HTTP_PROXY)
		if (lws_get_child(wsi)) {
			lwsl_wsi_info(wsi, "HTTP_BODY_COMPLETION: %d",
					   (int)len);
			/* a chunked onward body can have its last-chunk now */
			wsi->http.proxy_body_complete = 1;
			lws_callback_on_writable(lws_get_child(wsi));
			break;
		}
#endif
		/*
		 * A file is the response, still being served: its own
		 * completion completes the transaction once it has all gone,
		 * the end of the request body must not cut it short
		 */
		if (lwsi_state(wsi) == LRS_ISSUING_FILE ||
		    lwsi_state(wsi) == LRS_AWAITING_FILE_READ)
			break;
		/*
		 * If the user code already responded on this transaction (eg,
		 * it answered the POST when the request headers arrived,
		 * without draining the body first), a further response on the
		 * same stream is a protocol error for muxed http (h2 / h3):
		 * the peer receives a second response header set after the
		 * response it already processed and kills the connection.
		 * Complete the transaction instead of answering again.
		 */
		if (wsi->http.sent_response_headers) {
			if (lws_http_transaction_completed(wsi))
				return -1;
			break;
		}
		if (lws_return_http_status(wsi, 200, NULL))
			return -1;
		break;

		/* fallthru */
	case LWS_CALLBACK_HTTP_FILE_COMPLETION:
		if (lws_http_transaction_completed(wsi))
			return -1;
		break;
#endif

#if defined(LWS_WITH_HTTP_PROXY)
	case LWS_CALLBACK_HTTP_BODY:
		if (lws_get_child(wsi)) {
			/*
			 * A POST with "Content-Length: 0" (fetch() with no
			 * body) is delivered as one empty HTTP_BODY so user
			 * code sees the body phase happen; there is nothing to
			 * stash for the onward leg, whose body-pending flag was
			 * decided from the same content length when it was
			 * created.  Stashing a NULL segment failed and closed
			 * the browser side without the request ever going on.
			 */
			if (!len)
				break;

			/*
			 * The onward request was framed for the body when it
			 * was set up (lws_http_proxy_start()): by the
			 * Content-Length we forwarded, or chunked.  Body bytes
			 * for a request framed as having none (eg, an h2 GET
			 * whose DATA we did not expect) must not follow it
			 * onward raw, where the backend would take them for
			 * its next request (C-698)
			 */
			if (!wsi->http.content_length_given &&
			    !wsi->http.proxy_body_chunked) {
				lwsl_wsi_notice(wsi, "proxy: unframed body");
				return -1;
			}

			lwsl_wsi_info(wsi, "HTTP_BODY: stashing %d", (int)len);
			if (lws_buflist_append_segment(
				     &wsi->http.buflist_post_body, in, len) < 0)
				return -1;

			wsi->http.buflist_post_body_len += len;

			lws_client_http_body_pending(lws_get_child(wsi), 1);
			lws_callback_on_writable(lws_get_child(wsi));

			if (wsi->http.buflist_post_body_len <=
					LWS_HTTP_PROXY_BODY_BUFFERED_HI)
				break;

			if (wsi->mux_substream || lwsi_role_h2(wsi)) {
				/*
				 * rx flow control is a NOP on a muxed stream,
				 * so we have no way to make him wait for the
				 * backend... bound the stash and fail the
				 * stream rather than the process
				 */
				if (wsi->http.buflist_post_body_len >
					   LWS_HTTP_PROXY_BODY_BUFFERED_MAX) {
					lwsl_wsi_err(wsi, "proxied body "
						 "excessive buffering: "
						 "dropping");
					return -1;
				}
				break;
			}

			/* stop reading him until the backend catches up */

			lws_rx_flow_control(wsi, 0);
		}
		break;
#endif

	case LWS_CALLBACK_HTTP_WRITEABLE:
		// lwsl_err("%s: LWS_CALLBACK_HTTP_WRITEABLE\n", __func__);
#ifdef LWS_WITH_CGI
		if (wsi->reason_bf & (LWS_CB_REASON_AUX_BF__CGI_HEADERS |
				      LWS_CB_REASON_AUX_BF__CGI)) {
			/*
			 * The relay arranges whatever it needs next itself:
			 * another writeable, the child's stdout watched
			 * again, or nothing until an h2 peer opens its
			 * window.  So what brought us here is cleared first.
			 */
			wsi->reason_bf &= (char)~(LWS_CB_REASON_AUX_BF__CGI_HEADERS |
						  LWS_CB_REASON_AUX_BF__CGI);

			n = lws_io_cgi_stdout_tx(wsi);
			if (n < 0) {
				lwsl_wsi_debug(wsi, "AUX_BF__CGI forcing close");
				return -1;
			}

			if (wsi->http.cgi && wsi->http.cgi->cgi_transaction_over) {
				lwsl_wsi_info(wsi, "txn over");
				return -1;
			}

			break;
		}

		if ((wsi->http.cgi && wsi->http.cgi->cgi_transaction_over) ||
		    (wsi->reason_bf & LWS_CB_REASON_AUX_BF__CGI_CHUNK_END)) {
			if (!wsi->mux_substream) {
				memcpy(buf + LWS_PRE, "0\x0d\x0a\x0d\x0a", 5);
				lwsl_wsi_debug(wsi, "wr chunk term and exiting");
				lws_write(wsi, (unsigned char *)buf +
						   LWS_PRE, 5, LWS_WRITE_HTTP);
			} else
				lws_write(wsi, (unsigned char *)buf +
						   LWS_PRE, 0,
						   LWS_WRITE_HTTP_FINAL);

			/* always close after sending it */
#if defined(LWS_WITH_SERVER)
			if (lws_http_transaction_completed(wsi))
#endif
				return -1;
			return 0;
		}
#endif
#if defined(LWS_WITH_HTTP_PROXY)

		if (wsi->reason_bf & LWS_CB_REASON_AUX_BF__PROXY_HEADERS) {

			wsi->reason_bf &=
				     (char)~LWS_CB_REASON_AUX_BF__PROXY_HEADERS;

			n = LWS_WRITE_HTTP_HEADERS;
			if (!wsi->http.prh_content_length) {
				n |= LWS_WRITE_H2_STREAM_END;
				/*
				 * On a muxed parent a zero-length response is
				 * complete with its headers... remember we
				 * already ended the stream, so the transaction
				 * end does not end it a second time
				 */
				if (wsi->mux_substream) {
					wsi->http.did_stream_close = 1;
					wsi->http.proxy_relaying = 0;
				}
			}

			lwsl_wsi_debug(wsi, "issuing proxy headers: clen %d",
				    (int)wsi->http.prh_content_length);
			n = lws_write(wsi, wsi->http.pending_return_headers +
					   LWS_PRE,
				      wsi->http.pending_return_headers_len,
				      (enum lws_write_protocol)n);

			lws_free_set_NULL(wsi->http.pending_return_headers);

			if (n < 0) {
				lwsl_wsi_err(wsi, "EST_CLIENT_HTTP: wr failed");

				return -1;
			}

			lws_callback_on_writable(wsi);
			break;
		}

		if (wsi->reason_bf & LWS_CB_REASON_AUX_BF__PROXY) {
			char *px = buf + LWS_PRE;
			int lenx = sizeof(buf) - LWS_PRE - 32;

			/*
			 * our sink is writeable and our source has something
			 * to read.  So read a lump of source material of
			 * suitable size to send or what's available, whichever
			 * is the smaller.
			 */
			wsi->reason_bf &= (char)~LWS_CB_REASON_AUX_BF__PROXY;
			if (!lws_get_child(wsi))
				break;

#if defined(LWS_WITH_LATENCY)
			lws_usec_t _proxy_rd_start = lws_now_usecs();
#endif

			/* this causes LWS_CALLBACK_RECEIVE_CLIENT_HTTP_READ */
			if (lws_io_http_client_read(lws_get_child(wsi),
						    &px, &lenx) < 0) {
				lwsl_wsi_info(wsi, "LWS_CB_REASON_AUX_BF__PROXY: "
					   "client closed");

				stream_close(wsi);

				return -1;
			}

#if defined(LWS_WITH_LATENCY)
			{
				unsigned int ms = (unsigned int)((lws_now_usecs() - _proxy_rd_start) / 1000);
				if (ms > 2) {
					struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
					lws_latency_note(pt, _proxy_rd_start, 2000, "proxyrd:%dms", ms);
				}
			}
#endif
			break;
		}

		if (wsi->reason_bf & LWS_CB_REASON_AUX_BF__PROXY_TRANS_END) {
			lwsl_wsi_info(wsi, "PROXY_TRANS_END");

			wsi->reason_bf &= (char)~LWS_CB_REASON_AUX_BF__PROXY_TRANS_END;

			if (!wsi->http.sent_response_headers) {
				/*
				 * The onward leg is over without a response
				 * for us to relay: it never connected, or the
				 * upstream went before its headers came.
				 * Ending our response without headers is a
				 * protocol error, which on h2 kills the whole
				 * connection with every other stream on it,
				 * so answer the failure ourselves.
				 */
				lwsl_wsi_notice(wsi, "proxy: no upstream "
						     "response: 502");
				wsi->http.proxy_relaying = 0;
				if (lws_return_http_status(wsi,
						HTTP_STATUS_BAD_GATEWAY, NULL))
					return -1;
				/*
				 * On a stream the status page body goes on its
				 * next writeable, which then ends the stream:
				 * completing it now would abandon it
				 */
				if (wsi->mux_substream)
					return 0;
#if defined(LWS_WITH_SERVER)
				if (lws_http_transaction_completed(wsi))
#endif
					return -1;

				return 0;
			}

			if (stream_close(wsi))
				return -1;

#if defined(LWS_WITH_SERVER)
			if (lws_http_transaction_completed(wsi))
#endif
				return -1;
		}
#endif
		if (lwsi_state_live(wsi) == LRS_TXN_COMPLETING) {
			unsigned char fin[LWS_PRE + 1];

			/*
			 * a zero-length FINAL still has the role write its
			 * framing before the pointer (the h2 DATA frame header
			 * on a substream), so it needs LWS_PRE like any other
			 */
			lws_write(wsi, fin + LWS_PRE, 0, LWS_WRITE_HTTP_FINAL);
#if defined(LWS_WITH_SERVER)
			if (lws_http_transaction_completed(wsi))
#endif
				return -1;
			return 0;
		}

		break;

#if defined(LWS_WITH_HTTP_PROXY)
	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
		/*
		 * Only the reverse-proxy's own onward streams forward these
		 * reasons through the parent.  They also reach here for
		 * ordinary clients whose callback ignores the response body,
		 * and any h2 / h3 substream has a parent: its network wsi.
		 * So the parent's existence neither asserts nor identifies a
		 * proxy onward stream; proxy_clientside does.
		 */
		if (!wsi->http.proxy_clientside || !lws_get_parent(wsi))
			break;
		lws_get_parent(wsi)->reason_bf |= LWS_CB_REASON_AUX_BF__PROXY;
		lws_callback_on_writable(lws_get_parent(wsi));
		break;

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP_READ: {
		char *out = buf + LWS_PRE;
		size_t total = len;

		if (!wsi->http.proxy_clientside || !lws_get_parent(wsi))
			break;

#if defined(LWS_WITH_LATENCY)
		lws_usec_t _proxy_wr_start = lws_now_usecs();
#endif

		/*
		 * The onward client's rx pointer is only guaranteed LWS_PRE of
		 * headroom for an h1 onward connection (it is in the pt
		 * serv_buf or a buflist segment); on an h2 or h3 onward stream
		 * it points into the middle of the parsed frame.  A parent that
		 * is itself an h2 / h3 stream prepends its frame header in place
		 * before the pointer, so what goes to such a parent, and what
		 * has to be chunk-encoded for an h1 parent, is copied into our
		 * own buffer with LWS_PRE in front, in pieces that fit it.
		 */
		n = 0;
		while (len) {
			size_t chunk = len, o;

			if (chunk > sizeof(buf) - LWS_PRE - 16)
				chunk = sizeof(buf) - LWS_PRE - 16;

			if (wsi->http.proxy_parent_chunked) {
				/*
				 * this only needs dealing with on http/1.1 to
				 * allow pipelining
				 */
				out = buf + LWS_PRE;
				o = (size_t)lws_snprintf(out, 14, "%X\x0d\x0a",
							 (int)chunk);
				memcpy(out + o, in, chunk);
				o += chunk;
				out[o++] = '\x0d';
				out[o++] = '\x0a';
				n = lws_write(lws_get_parent(wsi),
					      (unsigned char *)out, o,
					      LWS_WRITE_HTTP);
			} else if (lws_get_parent(wsi)->mux_substream) {
				out = buf + LWS_PRE;
				memcpy(out, in, chunk);
				n = lws_write(lws_get_parent(wsi),
					      (unsigned char *)out, chunk,
					      LWS_WRITE_HTTP);
			} else {
				/* h1 parent, nothing is written before in */
				chunk = len;
				n = lws_write(lws_get_parent(wsi),
					      (unsigned char *)in, chunk,
					      LWS_WRITE_HTTP);
			}

			if (n < 0)
				break;

			in = (char *)in + chunk;
			len -= chunk;
		}

#if defined(LWS_WITH_LATENCY)
		{
			unsigned int ms = (unsigned int)((lws_now_usecs() - _proxy_wr_start) / 1000);
			if (ms > 2) {
				struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
				lws_latency_note(pt, _proxy_wr_start, 2000, "proxywr:%dms", ms);
			}
		}
#endif

		wsi->http.proxy_relayed += total - len;

		if (n < 0)
			return -1;

		/*
		 * The parent's transaction is still under way while the onward
		 * response flows back through it, but nothing else refreshes
		 * the content timeout the server put on the parent when the
		 * request arrived.  So a long-lived response (a long poll, or
		 * SSE, sending keepalives) was reaped timeout_secs after the
		 * request, however much it was still sending.  Refresh it for
		 * each piece we relay, so the parent only times out if the
		 * response actually stalls that long.  Leave any other kind of
		 * pending timeout alone.
		 */
		parent = lws_get_parent(wsi);
		if (parent->pending_timeout == PENDING_TIMEOUT_HTTP_CONTENT)
			lws_set_timeout(parent, PENDING_TIMEOUT_HTTP_CONTENT,
					(int)wsi->a.context->timeout_secs);
		break; }

	/* h1 http proxying... */

	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP: {
		unsigned char *start, *p, *end;
		char cl;

		/*
		 * We want to proxy these headers, but we are being called
		 * at the point the onward client was established, which is
		 * unrelated to the state or writability of our proxy
		 * connection.
		 *
		 * Therefore produce the headers using the onward client ah
		 * while we have it, and stick them on the output buflist to be
		 * written on the proxy connection as soon as convenient.
		 */

		parent = lws_get_parent(wsi);

		if (!parent)
			return 0;

		start = p = (unsigned char *)buf + LWS_PRE;
		end = p + sizeof(buf) - LWS_PRE - MAXHDRVAL;

		if (lws_add_http_header_status(lws_get_parent(wsi),
				lws_http_client_http_response(wsi), &p, end))
			return 1;

		/*
		 * copy these headers from the client connection to the parent
		 */

		/*
		 * A Content-Length we cannot make sense of decides the framing
		 * of the response we give the client, so an ambiguous one from
		 * the backend is fatal rather than something to guess at: a
		 * second Content-Length header, or one with an empty value
		 * (which lws_hdr_total_length() reports as absent, but
		 * atoll("") would take as 0 and end the response early).
		 */

		n = lws_hdr_total_length(wsi, WSI_TOKEN_HTTP_CONTENT_LENGTH);

		if (lws_hdr_fragment_length(wsi, WSI_TOKEN_HTTP_CONTENT_LENGTH,
					    1) > 0 ||
		    (n < 1 && lws_hdr_extant(wsi, WSI_TOKEN_HTTP_CONTENT_LENGTH))) {
			lwsl_wsi_notice(wsi, "bad upstream content-length");

			return -1;
		}

		/*
		 * The body we relay is framed the way the onward client reads
		 * it.  It validated a Content-Length it goes by, and ignored
		 * one that came with Transfer-Encoding: chunked (RFC 9112 6.3,
		 * C-508), which then says nothing about the body and must not
		 * be passed on to our client either (C-700).  Its length is
		 * the client's parsed one, not a second, laxer parse of the
		 * header here.
		 */

		cl = !wsi->http.rx_chunked && wsi->http.content_length_given;
		if (cl && wsi->http.rx_content_length >=
					(lws_filepos_t)(size_t)-1) {
			lwsl_wsi_notice(wsi, "upstream content-length too large");

			return -1;
		}

		/*
		 * Any of these failing has left the header cursor mid-header,
		 * so the response we would produce is mangled: fail the
		 * transaction instead of sending it
		 */

		if ((cl && proxy_header(parent, wsi, end, MAXHDRVAL,
			     WSI_TOKEN_HTTP_CONTENT_LENGTH, &p, end)) ||
		    proxy_header(parent, wsi, end, MAXHDRVAL,
			     WSI_TOKEN_HTTP_CONTENT_TYPE, &p, end) ||
		    proxy_header(parent, wsi, end, MAXHDRVAL,
			     WSI_TOKEN_HTTP_ETAG, &p, end) ||
		    proxy_header(parent, wsi, end, MAXHDRVAL,
			     WSI_TOKEN_HTTP_ACCEPT_LANGUAGE, &p, end) ||
		    proxy_header(parent, wsi, end, MAXHDRVAL,
			     WSI_TOKEN_HTTP_CONTENT_ENCODING, &p, end) ||
		    proxy_header(parent, wsi, end, MAXHDRVAL,
			     WSI_TOKEN_HTTP_CACHE_CONTROL, &p, end) ||
		    proxy_header_each_frag(parent, wsi, end, MAXHDRVAL,
			     WSI_TOKEN_HTTP_SET_COOKIE, &p, end) ||
		    proxy_header(parent, wsi, end, MAXHDRVAL,
			     WSI_TOKEN_HTTP_LOCATION, &p, end))
			return -1;

		if (!parent->mux_substream)
			if (lws_add_http_header_by_token(parent,
				WSI_TOKEN_CONNECTION, (unsigned char *)"close",
				5, &p, end))
				return -1;

		/*
		 * We proxy using h1 only atm, and strip any chunking so it
		 * can go back out on h2 just fine.
		 *
		 * However if we are actually going out on h1, we need to add
		 * our own chunking since we still don't know the size.
		 */

		if (!parent->mux_substream && !cl) {
			lwsl_wsi_debug(wsi, "downstream parent chunked");
			if (lws_add_http_header_by_token(parent,
					WSI_TOKEN_HTTP_TRANSFER_ENCODING,
					(unsigned char *)"chunked", 7, &p, end))
				return -1;

			wsi->http.proxy_parent_chunked = 1;
		}

		if (lws_finalize_http_header(parent, &p, end))
			return 1;

		/*
		 * Same predicate as the chunking decision above: if we told
		 * the client the response is chunked, prh_content_length must
		 * stay (size_t)-1 so the transaction end emits the chunk
		 * terminator
		 */

		parent->http.prh_content_length = (size_t)-1;
		if (cl)
			parent->http.prh_content_length =
					(size_t)wsi->http.rx_content_length;

		parent->http.pending_return_headers_len = lws_ptr_diff_size_t(p, start);
		parent->http.pending_return_headers =
			lws_malloc(parent->http.pending_return_headers_len +
				    LWS_PRE, "return proxy headers");
		if (!parent->http.pending_return_headers)
			return -1;

		memcpy(parent->http.pending_return_headers + LWS_PRE, start,
		       parent->http.pending_return_headers_len);

		parent->reason_bf |= LWS_CB_REASON_AUX_BF__PROXY_HEADERS;

		lwsl_wsi_debug(wsi, "ESTABLISHED_CLIENT_HTTP: "
			   "prepared %d headers (len %d)",
			   lws_http_client_http_response(wsi),
			   (int)parent->http.prh_content_length);

		/*
		 * so at this point, the onward client connection can bear
		 * traffic.  We might be doing a POST and have pending cached
		 * inbound stuff to send, it can go now.
		 */

		lws_callback_on_writable(parent);

		break; }

	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:
		lwsl_wsi_info(wsi, "COMPLETED_CLIENT_HTTP: (parent %s)",
				   lws_wsi_tag(lws_get_parent(wsi)));
		wsi->http.proxy_onward_completed = 1;
		if (!lws_get_parent(wsi))
			break;
		lws_get_parent(wsi)->reason_bf |=
				LWS_CB_REASON_AUX_BF__PROXY_TRANS_END;
		lws_callback_on_writable(lws_get_parent(wsi));
		break;

	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		if (!lws_get_parent(wsi))
			break;
	//	lwsl_err("%s: LWS_CALLBACK_CLOSED_CLIENT_HTTP\n", __func__);
               lws_set_timeout(lws_get_parent(wsi),
        		       (enum pending_timeout)LWS_TO_KILL_ASYNC,
                               (int)PENDING_TIMEOUT_KILLED_BY_PROXY_CLIENT_CLOSE);
		break;

	case LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER:
		parent = lws_get_parent(wsi);
		if (!parent)
			break;

		p = (unsigned char **)in;

		/*
		 * We are about to copy the client's own headers in here, so
		 * do not take the composer's word for how much room there is
		 */

		if (lws_client_hdr_append_room_bad(wsi, p, len)) {
			lwsl_wsi_err(wsi, "bad append-header room");

			return -1;
		}

		end = (*p) + len;

		/*
		 * The parent's request headers we forward (and the ones a
		 * mount interceptor injected) were snapshotted onto its extra
		 * onward headers by lws_http_proxy_start() while its ah was
		 * attached; replay them from there rather than read the ah
		 * here, which is arbitrarily long after LWS_CALLBACK_HTTP
		 * (C-460).  This also works for an h2 onward leg, which
		 * previously only got them on h1.
		 */

		/*
		 * Our own X-Forwarded-For goes first, as on the ws path, ahead
		 * of the headers the client supplied: however those turn out,
		 * they are not what decides whether it is on the request.  A
		 * header we cannot forward fails the onward request, rather
		 * than letting it go on without it (C-699)
		 */

		buf[0] = '\0';
		lws_io_peer_address(parent, buf, sizeof(buf));
		if (lws_add_http_header_by_token(wsi, WSI_TOKEN_X_FORWARDED_FOR,
				(unsigned char *)buf, (int)strlen(buf), p, end) ||
		    proxy_extra_onward_headers(wsi, p, end))
			return -1;

		break;
#endif

#ifdef LWS_WITH_CGI
	/* CGI IO events (POLLIN/OUT) appear here, our default policy is:
	 *
	 *  - POST data goes on subprocess stdin
	 *  - subprocess stdout goes on http via writeable callback
	 *  - subprocess stderr goes to the logs
	 */
	case LWS_CALLBACK_CGI:
		args = (struct lws_cgi_args *)in;
		switch (args->ch) { /* which of stdin/out/err ? */
		case LWS_STDIN:
			/* TBD stdin rx flow control */
			break;
		case LWS_STDOUT:
			if (args->stdwsi[LWS_STDOUT])
				/* quench POLLIN on STDOUT until MASTER got writeable */
				lws_rx_flow_control(args->stdwsi[LWS_STDOUT], 0);
			wsi->reason_bf |= LWS_CB_REASON_AUX_BF__CGI;
			/* when writing to MASTER would not block */
			lws_callback_on_writable(wsi);
			break;
		case LWS_STDERR:
			n = lws_cgi_stderr_read(args->stdwsi[LWS_STDERR], buf,
						sizeof(buf) - 2);
			if (n > 0) {
				if (buf[n - 1] != '\n')
					buf[n++] = '\n';
				buf[n] = '\0';
				lwsl_wsi_notice(wsi, "CGI-stderr: %s", buf);
			}
			break;
		}
		break;

	case LWS_CALLBACK_CGI_TERMINATED:
		if (wsi->http.cgi) {
			lwsl_wsi_debug(wsi, "CGI_TERMINATED: %d %" PRIu64,
				wsi->http.cgi->explicitly_chunked,
				(uint64_t)wsi->http.cgi->content_length);
			if (!(wsi->http.cgi->explicitly_chunked && wsi->mux_substream) &&
			    !wsi->http.cgi->content_length) {
				/* send terminating chunk */
				lwsl_wsi_debug(wsi, "LWS_CALLBACK_CGI_TERMINATED: ending");
				wsi->reason_bf |= LWS_CB_REASON_AUX_BF__CGI_CHUNK_END;
				lws_callback_on_writable(wsi);
				lws_set_timeout(wsi, PENDING_TIMEOUT_CGI, 3);
				break;
			}
			if (wsi->mux_substream && !wsi->cgi_stdout_zero_length)
				lws_write(wsi, (unsigned char *)buf + LWS_PRE, 0,
						      LWS_WRITE_HTTP_FINAL);
		}
#if defined(LWS_WITH_SERVER)
		if (lws_http_transaction_completed(wsi))
			return -1;
#endif
		return 0;

	case LWS_CALLBACK_CGI_STDIN_DATA:  /* POST body for stdin */
		args = (struct lws_cgi_args *)in;
		/*
		 * The data is only consumed using its explicit length
		 * (write() to the stdin pipe)... do not try
		 * to NUL-terminate it here, the buffer it arrives in is not
		 * guaranteed to have a spare byte after the payload.  This
		 * was historically done and comprised a 1-byte OOB write
		 * past the end of pt->serv_buf on the direct-read path.
		 */
		/* as much as the pipe takes now; 0 when it is full */
		n = lws_cgi_stdin_write(args);
		if (n < 0)
			return -1;

		if (n < args->len) {
			lwsl_wsi_notice(wsi, "CGI_STDIN_DATA: "
				    "sent %d only %d went", args->len, n);

			if (wsi->mux_substream || lwsi_role_h2(wsi))
				/*
				 * h2 streams can't use the wsi rxflow
				 * control machinery to stop the body
				 * refeed... fail the stream closed rather
				 * than leave unconsumed body unaccounted
				 */
				return -1;

			/*
			 * Quench further network rx on the transaction wsi
			 * while the stdin pipe is full, so the body tail
			 * stays stashed and is not spun on, and arrange to
			 * be told when the cgi has drained its stdin
			 * enough to take more... the cgi role ops STDIN
			 * POLLOUT path reallows rx on the wsi then.
			 */
			lws_rx_flow_control(wsi,
					LWS_RXFLOW_REASON_USER_BOOL |
					LWS_RXFLOW_REASON_APPLIES_DISABLE |
					LWS_RXFLOW_REASON_FLAG_PROCESS_NOW);
		}

		lwsl_wsi_info(wsi, "proxied %d bytes", n);

		/*
		 * The write above failed if the stdin was gone, so it is
		 * still there
		 */
		if (wsi->http.cgi->post_in_expected && args->stdwsi[LWS_STDIN]) {
			wsi->http.cgi->post_in_expected -= (unsigned int)n;

			if (!wsi->http.cgi->post_in_expected)
				/*
				 * We finished proxying the incoming body from
				 * the net to the STDIN stdwsi... close it so
				 * the child can understand we are done
				 */
				lws_cgi_stdin_body_end(wsi);
		}

		return n;
#endif /* WITH_CGI */
#endif /* ROLE_ H1 / H2 */
	case LWS_CALLBACK_SSL_INFO:
		si = in;

		(void)si;
		lwsl_wsi_notice(wsi, "SSL_INFO: where: 0x%x, ret: 0x%x",
				si->where, si->ret);
		break;

#if LWS_MAX_SMP > 1
	case LWS_CALLBACK_GET_THREAD_ID:
#ifdef __PTW32_H
		/* If we use implementation of PThreads for Win that is
		 * distributed by VCPKG */
		return (int)(lws_intptr_t)(pthread_self()).p;
#else
		return (int)(lws_intptr_t)pthread_self();
#endif // __PTW32_H
#endif

	default:
		break;
	}

	return 0;
}
