/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2021 Andy Green <andy@warmcat.com>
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

#include <private-lib-core.h>

/*
 * In-place str to lower case
 */

static void
strtolower(char *s)
{
	while (*s) {
#ifdef LWS_PLAT_OPTEE
		int tolower_optee(int c);
		*s = tolower_optee((int)*s);
#else
		*s = (char)tolower((int)*s);
#endif
		s++;
	}
}

int
lws_create_client_ws_object(const struct lws_client_connect_info *i,
			    struct lws *wsi)
{
	int v = SPEC_LATEST_SUPPORTED;

	/* allocate the ws struct for the wsi */
	wsi->ws = lws_zalloc(sizeof(*wsi->ws), "client ws struct");
	if (!wsi->ws) {
		lwsl_wsi_notice(wsi, "OOM");
		return 1;
	}

	/* -1 means just use latest supported */
	if (i->ietf_version_or_minus_one != -1 &&
	    i->ietf_version_or_minus_one)
		v = i->ietf_version_or_minus_one;

	wsi->ws->ietf_spec_revision = (uint8_t)v;

	if (i->allow_reserved_bits)
		wsi->ws->allow_reserved_bits = 1;

	if (i->allow_unknown_opcode)
		wsi->ws->allow_unknown_opcode = 1;

	return 0;
}

#if defined(LWS_WITH_CLIENT)

/*
 * Returns either LWS_HPI_RET_PLEASE_CLOSE_ME or LWS_HPI_RET_HANDLED
 */

lws_handling_result_t
lws_ws_handshake_client(struct lws *wsi, unsigned char **buf, size_t len)
{
	const uint8_t **cbuf = (const uint8_t **)buf;

	if ((lwsi_transport(wsi) != LTS_WAITING_PROXY_REPLY) &&
	    (lwsi_state(wsi) != LRS_H1C_ISSUE_HANDSHAKE) &&
	    (lwsi_state(wsi) != LRS_WAITING_SERVER_REPLY) &&
	    !lwsi_role_client(wsi))
		return LWS_HPI_RET_HANDLED;

	lwsl_wsi_debug(wsi, "hs client has %d in", (int)len);

	if (lws_is_flowcontrolled(wsi)) {
		lwsl_wsi_debug(wsi, "caching %ld", (long)len);
		if (lws_rxflow_cache(wsi, *buf, 0, len) == LWSRXFC_TRIMMED) {
			lwsl_wsi_info(wsi, "trimming inside rxflow cache");
			/* we indicate we used nothing, caller will not advance */
		} else {
			*buf += len; /* we indicate we used it all */
		}
		return LWS_HPI_RET_HANDLED;
	}

#if !defined(LWS_WITHOUT_EXTENSIONS)
	if (wsi->ws->rx_draining_ext) {
		lwsl_wsi_info(wsi, "draining ext");
		if (lws_ws_client_rx_sm(wsi, 0) == LWS_HPI_RET_PLEASE_CLOSE_ME)
			return LWS_HPI_RET_PLEASE_CLOSE_ME;
	}
#endif

	if (len) {
		if (lws_ws_client_rx_parser_block(wsi, cbuf, &len) !=
							LWS_HPI_RET_HANDLED) {
			lwsl_wsi_info(wsi, "client_rx_parser exited, closing");
			/*
			 * lws_ws_client_rx_parser_block() already left *buf
			 * pointing at the first byte it did not consume, which
			 * is what the caller uses to compute how much we used
			 */
			return LWS_HPI_RET_PLEASE_CLOSE_ME;
		}
	}

	return LWS_HPI_RET_HANDLED;
}
#endif

#if !defined(LWS_WITHOUT_EXTENSIONS)
/*
 * Compose in buf the comma-separated offers of the vhost's extensions that
 * the protocols[0] callback does not decline with
 * LWS_CALLBACK_CLIENT_CONFIRM_EXTENSION_SUPPORTED, for the client's
 * Sec-WebSocket-Extensions request header, on h1 or in an extended CONNECT.
 *
 * Each one offered is marked in wsi->ws->ext_offered, so the server's answer
 * can be held to accepting only those, once each (RFC 6455 4.1, 9.1).  An
 * offer that does not fit whole in buf is not made, rather than sent cut
 * short.
 *
 * Returns the length of the list in buf, 0 if nothing is offered.
 */
size_t
lws_client_ws_ext_offers(struct lws *wsi, char *buf, size_t len)
{
	const struct lws_extension *ext;
	size_t used = 0, ol;
	unsigned int idx = 0;

	if (!len || !wsi->ws)
		return 0;

	*buf = '\0';
	wsi->ws->ext_offered = 0;

	for (ext = wsi->a.vhost->ws.extensions; ext && ext->callback;
	     ext++, idx++) {

		if (idx >= 8 * sizeof(wsi->ws->ext_offered)) {
			lwsl_wsi_warn(wsi, "only the first %d vhost exts offered",
				      (int)(8 * sizeof(wsi->ws->ext_offered)));
			break;
		}

		/*
		 * zero return from the callback means go ahead and offer the
		 * extension, it's what we get if the callback is unhandled
		 */
		if (wsi->a.vhost->protocols[0].callback(wsi,
				LWS_CALLBACK_CLIENT_CONFIRM_EXTENSION_SUPPORTED,
				wsi->user_space, (char *)ext->name, 0))
			continue;

		ol = strlen(ext->client_offer);
		if (used + (used ? 1 : 0) + ol + 1 > len) {
			lwsl_wsi_warn(wsi, "no room to offer ext %s", ext->name);
			continue;
		}

		if (used)
			buf[used++] = ',';
		memcpy(buf + used, ext->client_offer, ol + 1);
		used += ol;

		wsi->ws->ext_offered |= 1u << idx;
	}

	return used;
}
#endif

char *
lws_generate_client_ws_handshake(struct lws *wsi, char *p, const char *conn1, size_t p_len)
{
	char buf[128], hash[20], key_b64[40], *end = p + p_len;
	size_t s;
#if !defined(LWS_WITHOUT_EXTENSIONS)
	char eb[LWS_WS_CLIENT_EXT_OFFERS_MAX];
#endif

	/*
	 * create the random key
	 */
	if (lws_get_random(wsi->a.context, hash, 16) != 16) {
		lwsl_wsi_err(wsi, "Unable to read from random dev %s",
			 SYSTEM_RANDOM_FILEPATH);
		return NULL;
	}

#if !defined(__COVERITY__)
	lws_b64_encode_string(hash, 16, key_b64, sizeof(key_b64));
#else
	lws_strncpy(key_b64, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", sizeof(key_b64));
#endif

	p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
			  "Upgrade: websocket\x0d\x0a"
			  "Connection: %sUpgrade\x0d\x0a"
			  "Sec-WebSocket-Key: ", conn1);

	if (lws_ptr_diff_size_t(end, p) < strlen(key_b64) + 2 + 128)
		return NULL;

	lws_strncpy(p, key_b64, lws_ptr_diff_size_t(end, p));
	p += strlen(key_b64);
	p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "\x0d\x0a");
	if (lws_hdr_simple_ptr(wsi, _WSI_TOKEN_CLIENT_SENT_PROTOCOLS))
		p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
				  "Sec-WebSocket-Protocol: %s\x0d\x0a",
		     lws_hdr_simple_ptr(wsi,
				     _WSI_TOKEN_CLIENT_SENT_PROTOCOLS));

	/* tell the server what extensions we could support */

#if !defined(LWS_WITHOUT_EXTENSIONS)
	if (lws_client_ws_ext_offers(wsi, eb, sizeof(eb)))
		p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
				  "Sec-WebSocket-Extensions: %s\x0d\x0a", eb);
#endif

	if (wsi->ws->ietf_spec_revision)
		p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
				  "Sec-WebSocket-Version: %d\x0d\x0a",
				  wsi->ws->ietf_spec_revision);

	/* prepare the expected server accept response */

	key_b64[39] = '\0'; /* enforce composed length below buf sizeof */

	s = strlen(key_b64);
	memcpy(buf, key_b64, s);
	memcpy(buf + s, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", 36);
	s += 36;

	lws_SHA1((unsigned char *)buf, (unsigned int)s, (unsigned char *)hash);

	lws_b64_encode_string(hash, 20,
		  wsi->stream.ah->initial_handshake_hash_base64,
		  sizeof(wsi->stream.ah->initial_handshake_hash_base64));

	return p;
}

#if !defined(LWS_WITHOUT_EXTENSIONS)
/*
 * Instantiate the extensions the server's handshake response accepts.  Each
 * must be one we offered and not already accepted (RFC 6455 4.1, 9.1), and
 * must come up with the server's options, or we must fail the connection,
 * since the server goes on as if it was in use.
 *
 * Returns 0 if all are instantiated, else nonzero with *cce set.  Extensions
 * already instantiated are destroyed by the close.
 */
static int
lws_client_ws_ext_accept(struct lws *wsi, const char **cce)
{
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
	char *sb = (char *)pt->compose_buf;
	const struct lws_ext_options *opts;
	const struct lws_extension *ext;
	char ext_name[128], ignore;
	const char *c, *a;
	unsigned int idx;
	int n, more = 1;
	void *eu;

	/*
	 * break down the list of server accepted extensions
	 * and go through matching them or identifying bogons
	 */

	if (lws_hdr_copy(wsi, sb, (int)wsi->a.context->pt_serv_buf_size,
			 WSI_TOKEN_EXTENSIONS) < 0) {
		lwsl_wsi_warn(wsi, "ext list from server failed to copy");
		*cce = "HS: EXT: list too big";
		return 1;
	}
	n = lws_servbuf_claim(pt, sb, strlen(sb) + 1, "ws client ext list");
	lws_servbuf_release(pt, n);

	c = sb;
	n = 0;
	ignore = 0;
	a = NULL;
	while (more) {

		if (*c && (*c != ',' && *c != '\t')) {
			if (*c == ';') {
				ignore = 1;
				if (!a)
					a = c + 1;
			}
			if (ignore || *c == ' ') {
				c++;
				continue;
			}

			ext_name[n] = *c++;
			if (n < (int)sizeof(ext_name) - 1)
				n++;
			continue;
		}
		ext_name[n] = '\0';
		ignore = 0;
		if (!*c)
			more = 0;
		else {
			c++;
			if (!n)
				continue;
		}

		lwsl_wsi_notice(wsi, "checking client ext %s", ext_name);

		/*
		 * it must be one of the vhost's extensions that we offered,
		 * and that the server did not already accept
		 */

		ext = wsi->a.vhost->ws.extensions;
		for (idx = 0; ext && ext->callback; ext++, idx++)
			if (!strcmp(ext_name, ext->name))
				break;

		if (!ext || !ext->callback ||
		    idx >= 8 * sizeof(wsi->ws->ext_offered) ||
		    !(wsi->ws->ext_offered & (1u << idx))) {
			lwsl_wsi_warn(wsi, "server accepted ext '%s' we did "
					   "not offer", ext_name);
			*cce = "HS: EXT: not offered";
			return 1;
		}
		wsi->ws->ext_offered &= ~(1u << idx);

		lwsl_wsi_notice(wsi, "instantiating client ext %s", ext_name);

		if (wsi->ws->count_act_ext >= LWS_MAX_EXTENSIONS_ACTIVE) {
			lwsl_wsi_notice(wsi, "too many extensions");
			*cce = "HS: EXT: too many extensions";
			return 1;
		}

		/* instantiate the extension on this conn */

		wsi->ws->active_extensions[wsi->ws->count_act_ext] = ext;

		/* allow him to construct his ext instance */

		if (ext->callback(lws_get_context(wsi), ext, wsi,
			   LWS_EXT_CB_CLIENT_CONSTRUCT,
			   (void *)&wsi->ws->act_ext_user[
						wsi->ws->count_act_ext],
			   (void *)&opts, 0)) {
			/*
			 * the server is using it now, we can't go on
			 * without it
			 */
			lwsl_wsi_warn(wsi, "ext %s failed construction",
				      ext_name);
			*cce = "HS: EXT: failed construction";
			return 1;
		}

		/*
		 * It is active from here: if the handshake fails from
		 * now on, the close destroys it with any others
		 */
		eu = wsi->ws->act_ext_user[wsi->ws->count_act_ext++];

		/*
		 * allow the user code to override ext defaults if it
		 * wants to
		 */
		ext_name[0] = '\0';
		if (user_callback_handle_rxflow(wsi->a.protocol->callback,
				wsi, LWS_CALLBACK_WS_EXT_DEFAULTS,
				(char *)ext->name, ext_name,
				sizeof(ext_name))) {
			*cce = "HS: EXT: failed setting defaults";
			return 1;
		}

		if (ext_name[0] &&
		    lws_ext_parse_options(ext, wsi, eu, opts, ext_name,
					  (int)strlen(ext_name))) {
			lwsl_wsi_err(wsi, "unable to parse user defaults '%s'",
				     ext_name);
			*cce = "HS: EXT: failed parsing defaults";
			return 1;
		}

		/*
		 * give the extension the server options
		 */
		if (a && lws_ext_parse_options_from(ext, wsi, eu, opts, a,
						    lws_ptr_diff(c, a), 1)) {
			lwsl_wsi_err(wsi, "unable to parse remote def '%s'", a);
			*cce = "HS: EXT: failed parsing options";
			return 1;
		}

		if (ext->callback(lws_get_context(wsi), ext, wsi,
				LWS_EXT_CB_OPTION_CONFIRM, eu, NULL, 0)) {
			lwsl_wsi_err(wsi, "ext %s rejects server options %s",
				     ext->name, a);
			*cce = "HS: EXT: Rejects server options";
			return 1;
		}

		a = NULL;
		n = 0;
	}

	return 0;
}
#endif

int
lws_client_ws_upgrade(struct lws *wsi, const char **cce)
{
	struct lws_context *context = wsi->a.context;
	struct lws_tokenize ts;
	int n, len, okay = 0;
	lws_tokenize_elem e;
	char *p, buf[64];
	const char *pc;

	if (wsi->client_mux_substream) {
		if (wsi->stream.ah->http_response != 200) {
			lwsl_wsi_warn(wsi, "got bad HTTP response '%ld'",
				      (long)wsi->stream.ah->http_response);
			*cce = "HS: ws upgrade response not 200";
			goto bail3;
		}
	} else {
		if (wsi->stream.ah->http_response != 101) {
			lwsl_wsi_warn(wsi, "got bad HTTP response '%ld'",
				      (long)wsi->stream.ah->http_response);
			*cce = "HS: ws upgrade response not 101";
			goto bail3;
		}

		if (lws_hdr_total_length(wsi, WSI_TOKEN_ACCEPT) == 0) {
			lwsl_wsi_info(wsi, "no ACCEPT");
			*cce = "HS: ACCEPT missing";
			goto bail3;
		}

		p = lws_hdr_simple_ptr(wsi, WSI_TOKEN_UPGRADE);
		if (!p) {
			lwsl_wsi_info(wsi, "no UPGRADE");
			*cce = "HS: UPGRADE missing";
			goto bail3;
		}
		strtolower(p);
		if (strcmp(p, "websocket")) {
			lwsl_wsi_warn(wsi, "got bad Upgrade header '%s'", p);
			*cce = "HS: Upgrade to something other than websocket";
			goto bail3;
		}

		/* connection: must have "upgrade" */

		lws_tokenize_init(&ts, buf, LWS_TOKENIZE_F_COMMA_SEP_LIST |
					    LWS_TOKENIZE_F_MINUS_NONTERM);
		n = lws_hdr_copy(wsi, buf, sizeof(buf) - 1, WSI_TOKEN_CONNECTION);
		if (n <= 0) { /* won't fit, or absent */
			lwsl_wsi_info(wsi, "malformed connection '%s'", buf);
			*cce = "HS: UPGRADE malformed";
			goto bail3;
		}
		ts.len = (unsigned int)n;

		do {
			e = lws_tokenize(&ts);
			switch (e) {
			case LWS_TOKZE_TOKEN:
				if (!strncasecmp(ts.token, "upgrade", ts.token_len))
					e = LWS_TOKZE_ENDED;
				break;

			case LWS_TOKZE_DELIMITER:
				break;

			default: /* includes ENDED found by the tokenizer itself */
				lwsl_wsi_info(wsi, "malformed connection '%s'", buf);
				*cce = "HS: UPGRADE malformed";
				goto bail3;
			}
		} while (e > 0);
	}

	pc = lws_hdr_simple_ptr(wsi, _WSI_TOKEN_CLIENT_SENT_PROTOCOLS);
	/* a mux client stream may carry its request in the stash instead */
	if (!pc && wsi->stash && wsi->stash->cis[CIS_PROTOCOL])
		pc = wsi->stash->cis[CIS_PROTOCOL];
#if (_LWS_ENABLED_LOGS & LLL_PARSER)
	if (!pc)
		lwsl_wsi_parser(wsi, "lws_client_int_s_hs: no protocol list");
	else {
		char lv[128];

		/* an offer can carry a token: only our protocols in clear */
		lwsl_wsi_parser(wsi, "lws_client_int_s_hs: protocol list '%s'",
				lws_http_hdr_log_value(wsi, lv, sizeof(lv),
						WSI_TOKEN_PROTOCOL, NULL, 0,
						pc, strlen(pc)));
	}
#endif

	/*
	 * confirm the protocol the server wants to talk was in the list
	 * of protocols we offered
	 */

	len = lws_hdr_total_length(wsi, WSI_TOKEN_PROTOCOL);
	if (!len) {
		lwsl_wsi_info(wsi, "WSI_TOKEN_PROTOCOL is null");
		/*
		 * no protocol name to work from, if we don't already have one
		 * default to first protocol
		 */

		if (wsi->a.protocol) {
			p = (char *)wsi->a.protocol->name;
			goto identify_protocol;
		}

		/* no choice but to use the default protocol */

		n = 0;
		wsi->a.protocol = &wsi->a.vhost->protocols[0];
		goto check_extensions;
	}

	p = lws_hdr_simple_ptr(wsi, WSI_TOKEN_PROTOCOL);
	len = (int)strlen(p);

	while (pc && *pc && !okay) {
		if (!strncmp(pc, p, (unsigned int)len) &&
		    (pc[len] == ',' || pc[len] == '\0')) {
			okay = 1;
			continue;
		}
		while (*pc && *pc != ',')
			pc++;
		if (*pc == ',')
			pc++;
		while (*pc == ' ')
			pc++;
	}

	if (!okay) {
#if (_LWS_ENABLED_LOGS & LLL_INFO)
		char lv[128];

		lwsl_wsi_info(wsi, "got bad protocol %s",
			      lws_http_hdr_log_value(wsi, lv, sizeof(lv),
					WSI_TOKEN_PROTOCOL, NULL, 0, p,
					(size_t)len));
#endif
		*cce = "HS: PROTOCOL malformed";
		goto bail2;
	}

identify_protocol:

#if defined(LWS_WITH_HTTP_PROXY)
	lws_strncpy(wsi->ws->actual_protocol, p,
		    sizeof(wsi->ws->actual_protocol));
#endif

	/*
	 * identify the selected protocol struct and set it
	 */
	n = 0;
	/* keep client connection pre-bound protocol */
	if (!lwsi_role_client(wsi))
		wsi->a.protocol = NULL;

	while (n < wsi->a.vhost->count_protocols) {
		if (!wsi->a.protocol &&
		    strcmp(p, wsi->a.vhost->protocols[n].name) == 0) {
			wsi->a.protocol = &wsi->a.vhost->protocols[n];
			break;
		}
		n++;
	}

	if (n == wsi->a.vhost->count_protocols) { /* no match */
		/* if server, that's already fatal */
		if (!lwsi_role_client(wsi)) {
#if (_LWS_ENABLED_LOGS & LLL_INFO)
			char lv[128];

			lwsl_wsi_info(wsi, "fail protocol %s",
				      lws_http_hdr_log_value(wsi, lv,
					sizeof(lv), WSI_TOKEN_PROTOCOL, NULL,
					0, p, strlen(p)));
#endif
			*cce = "HS: Cannot match protocol";
			goto bail2;
		}

		/* for client, find the index of our pre-bound protocol */

		n = 0;
		while (wsi->a.vhost->protocols[n].callback) {
			if (wsi->a.protocol && strcmp(wsi->a.protocol->name,
				   wsi->a.vhost->protocols[n].name) == 0) {
				wsi->a.protocol = &wsi->a.vhost->protocols[n];
				break;
			}
			n++;
		}

		if (!wsi->a.vhost->protocols[n].callback) {
			if (wsi->a.protocol)
				lwsl_wsi_err(wsi, "Failed to match protocol %s",
						wsi->a.protocol->name);
			else
				lwsl_wsi_err(wsi, "No protocol on client");
			*cce = "ws protocol no match";
			goto bail2;
		}
	}

	lwsl_wsi_debug(wsi, "Selected protocol %s", wsi->a.protocol ?
					     wsi->a.protocol->name : "no pcol");

check_extensions:
	/*
	 * stitch protocol choice into the vh protocol linked list
	 * We always insert ourselves at the start of the list
	 *
	 * X <-> B
	 * X <-> pAn <-> pB
	 */

	lws_same_vh_protocol_insert(wsi, n);

	/*
	 * RFC 6455 4.1 (the client's 5th check of the server's handshake) and
	 * 9.1: the server may accept only extensions we offered, or we must
	 * fail the connection
	 */
	if (lws_hdr_total_length(wsi, WSI_TOKEN_EXTENSIONS)) {
#if defined(LWS_WITHOUT_EXTENSIONS)
		/* built without extension support, we offered none */
		lwsl_wsi_warn(wsi, "server accepted ext we did not offer");
		*cce = "HS: EXT: not offered";
		goto bail2;
#else
		if (lws_client_ws_ext_accept(wsi, cce))
			goto bail2;
#endif
	}

	/*
	 * Confirm his accept token is the one we precomputed.  An extended
	 * CONNECT reply (ws-over-h2, RFC 8441) has no key exchange and so no
	 * accept token; p is NULL there and there is nothing to check.
	 */

	p = lws_hdr_simple_ptr(wsi, WSI_TOKEN_ACCEPT);
	if (!wsi->client_mux_substream &&
	    (!p || strcmp(p, wsi->stream.ah->initial_handshake_hash_base64))) {
		lwsl_wsi_warn(wsi, "lws_client_int_s_hs: accept '%s' wrong vs '%s'",
				  p ? p : "(null)",
				  wsi->stream.ah->initial_handshake_hash_base64);
		*cce = "HS: Accept hash wrong";
		goto bail2;
	}

	/* allocate the per-connection user memory (if any) */
	if (lws_ensure_user_space(wsi)) {
		lwsl_wsi_err(wsi, "Problem allocating wsi user mem");
		*cce = "HS: OOM";
		goto bail2;
	}

	/*
	 * we seem to be good to go, give client last chance to check
	 * headers and OK it
	 */
	if (wsi->a.protocol->callback(wsi,
				    LWS_CALLBACK_CLIENT_FILTER_PRE_ESTABLISH,
				    wsi->user_space, NULL, 0)) {
		*cce = "HS: Rejected by filter cb";
		goto bail2;
	}

	/* clear his proxy connection timeout */
	lws_set_timeout(wsi, NO_PENDING_TIMEOUT, 0);

	/* free up his parsing allocations */
	lws_header_table_detach(wsi, 0);

	/*
	 * A ws stream carried inside an h2 connection (RFC 8441) must keep
	 * the encapsulation visible in its role, like the server side does:
	 * writes, writable requests and tx credit all route via the h2
	 * parent based on lwsi_role_h2_ENCAPSULATION().
	 */
	lws_wsi_event(wsi, LWS_WSIEV_WS_UPGRADED);
	lws_validity_confirmed(wsi);

	wsi->rxflow_change_to = LWS_RXFLOW_ALLOW;

	/*
	 * create the frame buffer for this connection according to the
	 * size mentioned in the protocol definition.  If 0 there, then
	 * use a big default for compatibility
	 */
	n = (int)wsi->a.protocol->rx_buffer_size;
	if (!n)
		n = (int)context->pt_serv_buf_size;
	n += LWS_PRE;
	wsi->ws->rx_ubuf = lws_malloc((unsigned int)n + 4 /* 0x0000ffff zlib */,
				"client frame buffer");
	if (!wsi->ws->rx_ubuf) {
		lwsl_wsi_err(wsi, "OOM allocating rx buffer %d", n);
		*cce = "HS: OOM";
		goto bail2;
	}
	wsi->ws->rx_ubuf_alloc = (unsigned int)n;

	lwsl_wsi_debug(wsi, "handshake OK for protocol %s", wsi->a.protocol->name);

	/* call him back to inform him he is up */

	if (wsi->a.protocol->callback(wsi, LWS_CALLBACK_CLIENT_ESTABLISHED,
				    wsi->user_space, NULL, 0)) {
		*cce = "HS: Rejected at CLIENT_ESTABLISHED";
		goto bail3;
	}

	return 0;

bail3:
	return 3;

bail2:
	return 2;
}
