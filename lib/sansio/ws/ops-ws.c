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

#include <private-lib-core.h>

#if defined(LWS_WITH_HTTP_PROXY)
static void
lws_ws_proxy_est_cb(lws_sorted_usec_list_t *sul)
{
	struct lws *wsi = lws_container_of(sul, struct lws, sul_ws_proxy_est);

	/* ws established since the upgrade; only the callback was held back */

	if (wsi->a.protocol->callback)
		if (wsi->a.protocol->callback(wsi, LWS_CALLBACK_ESTABLISHED,
					    wsi->user_space,
#ifdef LWS_WITH_TLS
					    lws_tls_session_ptr(wsi),
#else
					    NULL,
#endif
					    wsi->h23_stream_carries_ws))
			lws_wsi_close(wsi, LWS_TO_KILL_ASYNC);
}
#endif

#define LWS_CPYAPP(ptr, str) { strcpy(ptr, str); ptr += strlen(str); }

/*
 * Common to the server and client rx parsers: are the RSV bits of the frame
 * header just parsed into wsi->ws->rsv / opcode something we agreed to?
 *
 * No RSV bit has a meaning unless an extension we negotiated gives it one.
 * The only one we have, permessage-deflate, uses RSV1 alone, and only on the
 * first frame of a data message (RFC7692 6.1): never on a continuation or a
 * control frame.  A client may opt out of all of this for testing with
 * allow_reserved_bits.
 */

/*
 * The peer sent a CLOSE that we answer, with its own payload (RFC 6455
 * 5.5.1), either role.  The answer is kept where a close we start keeps
 * its payload, not with a pong the peer may still be owed.  Nothing the
 * peer sends after its CLOSE means anything, so we stop reading, and give
 * the answer as long to go out as a close we start gets.
 *
 * Returns nonzero if the connection should just be closed.
 */

/*
 * A CLOSE that arrives while we are already past the polite phases (draining
 * towards the close, either because the close drains first or because a live
 * connection is to close once its tx has gone, staged shutdown, socket known
 * dead) is not answered: there is no polite close to return to from there,
 * and an unusable socket must not enter one.  The phases are named rather
 * than compared by their order, so a phase added later is not answered until
 * somebody decides it should be.
 */
int
lws_ws_peer_close_answerable(struct lws *wsi)
{
	if (lwsi_skt_unusable(wsi))
		return 0;

	switch (lwsi_close(wsi)) {
	case LCS_NONE:
	case LCS_CLOSING:
	case LCS_WAITING_TO_SEND_CLOSE:
	case LCS_RETURNED_CLOSE:
	case LCS_AWAITING_CLOSE_ACK:
		return 1;
	default:
		return 0;
	}
}

/*
 * Whether what the peer sends as text has to be UTF-8 (RFC 6455 8.1), either
 * role: it does, unless the context or the vhost opted out.
 */
int
lws_ws_rx_validates_utf8(struct lws *wsi)
{
	return !lws_check_opt(wsi->a.context->options,
			      LWS_SERVER_OPTION_DISABLE_UTF8_VALIDATION) &&
	       !(wsi->a.vhost &&
		 lws_check_opt(wsi->a.vhost->options,
			       LWS_SERVER_OPTION_DISABLE_UTF8_VALIDATION));
}

/*
 * Whether a Close frame may say this status, either role, sending or
 * receiving (RFC 6455 7.4, and its IANA registry).  1004 is reserved; 1005,
 * 1006 and 1015 are for an endpoint to tell its own app why there was no
 * close frame, or no connection, and must not be set in one; and nothing
 * else under 3000 is assigned.
 */
int
lws_ws_close_status_sendable(unsigned int status)
{
	return (status >= 1000 && status <= 1003) ||
	       (status >= 1007 && status <= 1014) || status >= 3000;
}

/*
 * The payload of the peer's CLOSE, len bytes at pp, is what the app is told
 * of and what our answer echoes (RFC 6455 5.5.1), so it has to be something
 * that may be said.  If it has anything, it starts with a status a Close
 * frame may carry, or the peer's close becomes status 1002 alone.  And the
 * reason after the status is text: if it is not whole, valid UTF-8, the
 * close becomes status 1007 alone.
 *
 * Returns the length of the close payload to go on with; pp has room for
 * the two bytes of a status.
 */
size_t
lws_ws_peer_close_check(struct lws *wsi, uint8_t *pp, size_t len)
{
	unsigned int status = LWS_CLOSE_STATUS_PROTOCOL_ERR;
	unsigned char state = 0;

	if (!len)
		return 0;

	if (len >= 2 &&
	    lws_ws_close_status_sendable((unsigned int)((pp[0] << 8) | pp[1]))) {
		if (len == 2 || !lws_ws_rx_validates_utf8(wsi) ||
		    (!lws_check_utf8(&state, pp + 2, len - 2) && !state))
			return len;

		status = LWS_CLOSE_STATUS_INVALID_PAYLOAD;
	}

	lwsl_wsi_info(wsi, "peer's close is not valid: taken as %u", status);
	pp[0] = (uint8_t)(status >> 8);
	pp[1] = (uint8_t)(status & 0xff);

	return 2;
}

int
lws_ws_answer_peer_close(struct lws *wsi, const uint8_t *pp, size_t len)
{
	/* the parsers only take a control frame up to 125 bytes */
	if (len > sizeof(wsi->ws->ping_payload_buf) - LWS_PRE)
		return 1;

	memcpy(&wsi->ws->ping_payload_buf[LWS_PRE], pp, len);
	wsi->ws->close_in_ping_buffer_len = (uint8_t)len;

	__lws_io_want_read(wsi, 0);
	lws_wsi_event(wsi, LWS_WSIEV_WS_PEER_CLOSE);
	lws_set_timeout(wsi, PENDING_TIMEOUT_CLOSE_SEND, 5);
	lws_callback_on_writable(wsi);

	return 0;
}

#if defined(LWS_ROLE_H2) || defined(LWS_ROLE_QUIC)
/*
 * A ws stream carried on a mux connection (RFC 8441 over h2, RFC 9220 over
 * h3) has its turn to write in the connection's walk of its streams.  What
 * the ws role itself owes the peer goes before the app hears it may write:
 * the close we started, a validity ping, a pong owed for a ping that came
 * before any close of the peer's, then our answer to the peer's close, after
 * which the stream is done with (its end of stream goes with the answer).
 *
 * Returns 0 if nothing was owed, so the app gets the writeable; 1 if the
 * stream's turn is over, w maybe closed; -1 if the connection must close.
 */
int
lws_ws_mux_child_pollout(struct lws *w)
{
	int n;

	/* Notify peer that we decided to close */

	if (lwsi_close(w) == LCS_WAITING_TO_SEND_CLOSE) {
		lwsl_debug("sending close packet\n");
		n = lws_write(w, &w->ws->ping_payload_buf[LWS_PRE],
			      w->ws->close_in_ping_buffer_len,
			      LWS_WRITE_CLOSE);
		if (n >= 0) {
			/* we initiated it: wait for his ack */
			lws_wsi_event(w, LWS_WSIEV_WS_CLOSE_SENT);
			lws_set_timeout(w, PENDING_TIMEOUT_CLOSE_ACK, 5);
			lwsl_debug("sent close frame, awaiting ack\n");
		}

		return 1;
	}

	if (w->ws->send_check_ping) {
		lwsl_info("%s: issuing ping on wsi %s: %s %s mux: %d\n",
			  __func__, lws_wsi_tag(w), w->role_ops->name,
			  w->a.protocol->name, w->mux_substream);

		w->ws->send_check_ping = 0;
		n = lws_write(w, &w->ws->ping_payload_buf[LWS_PRE],
			      8, LWS_WRITE_PING);
		if (n < 0)
			return -1;

		lws_callback_on_writable(w);
		w->mux.requested_POLLOUT = 1;

		return 1;
	}

	/*
	 * A pong owed for a ping that came before any close of the
	 * peer's goes first, then our answer to that close, as on h1
	 */
	if (w->ws->pong_pending_flag) {
		w->ws->pong_pending_flag = 0;
		if (!lwsi_close_started(w) ||
		    lwsi_close(w) == LCS_RETURNED_CLOSE) {
			n = lws_write(w, &w->ws->pong_payload_buf[LWS_PRE],
				      w->ws->pong_payload_len,
				      LWS_WRITE_PONG);
			if (n < 0)
				return -1;
		}

		lws_callback_on_writable(w);
		w->mux.requested_POLLOUT = 1;

		/* otherwise for PING, leave POLLOUT active both ways */
		return 1;
	}

	if (lwsi_close(w) == LCS_RETURNED_CLOSE) {
		/*
		 * our answer to his CLOSE, his own payload, which
		 * lws_ws_answer_peer_close() kept where our own close
		 * would be: after it, we are done
		 */
		n = lws_write(w, &w->ws->ping_payload_buf[LWS_PRE],
			      w->ws->close_in_ping_buffer_len,
			      LWS_WRITE_CLOSE | LWS_WRITE_H2_STREAM_END);
		if (n < 0)
			return -1;

		lwsl_debug("Ack'd peer's close packet\n");
		if (w->buflist_out) {
			/*
			 * The stream's window did not have room for it, so the
			 * mux role parked it: the stream closes once it has
			 * gone, or when the flush times out
			 */
			lws_wsi_event(w, LWS_WSIEV_CLOSE_FLUSH);
			lws_set_timeout(w,
				PENDING_FLUSH_STORED_SEND_BEFORE_CLOSE, 5);

			return 1;
		}
		lws_close_free_wsi(w, LWS_CLOSE_STATUS_NOSTATUS,
				   "returned close packet");

		return 1;
	}

	return 0;
}
#endif

int
lws_ws_rsv_valid(struct lws *wsi)
{
	if (!wsi->ws->rsv || wsi->ws->allow_reserved_bits)
		return 1;

#if !defined(LWS_WITHOUT_EXTENSIONS)
	return wsi->ws->count_act_ext &&
	       wsi->ws->rsv == 0x40 &&
	       (wsi->ws->opcode == LWSWSOPC_TEXT_FRAME ||
		wsi->ws->opcode == LWSWSOPC_BINARY_FRAME);
#else
	return 0;
#endif
}

/*
 * client-parser.c: lws_ws_client_rx_sm() needs to be roughly kept in
 *   sync with changes here, esp related to ext draining
 *
 * Notice this returns either LWS_HPI_RET_HANDLED or LWS_HPI_RET_PLEASE_CLOSE_ME
 */

lws_handling_result_t
lws_ws_rx_sm(struct lws *wsi, char already_processed, unsigned char c)
{
	lws_handling_result_t ret = LWS_HPI_RET_HANDLED;
	int callback_action = LWS_CALLBACK_RECEIVE;
	struct lws_ext_pm_deflate_rx_ebufs pmdrx;
	unsigned char *pp;
	int n = 0;
#if !defined(LWS_WITHOUT_EXTENSIONS)
	int rx_draining_ext = 0;
	int lin;
#endif

	pmdrx.eb_in.token = NULL;
	pmdrx.eb_in.len = 0;
	pmdrx.eb_out.token = NULL;
	pmdrx.eb_out.len = 0;

	switch (wsi->lws_rx_parse_state) {
	case LWS_RXPS_NEW:
#if !defined(LWS_WITHOUT_EXTENSIONS)
		if (wsi->ws->rx_draining_ext) {
			pmdrx.eb_in.token = NULL;
			pmdrx.eb_in.len = 0;
			pmdrx.eb_out.token = NULL;
			pmdrx.eb_out.len = 0;
			lws_remove_wsi_from_draining_ext_list(wsi);
			rx_draining_ext = 1;
			lwsl_debug("%s: doing draining flow\n", __func__);

			goto drain_extension;
		}
#endif
		switch (wsi->ws->ietf_spec_revision) {
		case 13:
			/*
			 * no prepended frame key any more
			 */
			wsi->ws->all_zero_nonce = 1;
			goto handle_first;

		default:
			lwsl_warn("lws_ws_rx_sm: unknown spec version %d\n",
				  wsi->ws->ietf_spec_revision);
			break;
		}
		break;
	case LWS_RXPS_04_mask_1:
		wsi->ws->mask[1] = c;
		if (c)
			wsi->ws->all_zero_nonce = 0;
		wsi->lws_rx_parse_state = LWS_RXPS_04_mask_2;
		break;
	case LWS_RXPS_04_mask_2:
		wsi->ws->mask[2] = c;
		if (c)
			wsi->ws->all_zero_nonce = 0;
		wsi->lws_rx_parse_state = LWS_RXPS_04_mask_3;
		break;
	case LWS_RXPS_04_mask_3:
		wsi->ws->mask[3] = c;
		if (c)
			wsi->ws->all_zero_nonce = 0;

		/*
		 * start from the zero'th byte in the XOR key buffer since
		 * this is the start of a frame with a new key
		 */

		wsi->ws->mask_idx = 0;

		wsi->lws_rx_parse_state = LWS_RXPS_04_FRAME_HDR_1;
		break;

	/*
	 *  04 logical framing from the spec (all this is masked when incoming
	 *  and has to be unmasked)
	 *
	 * We ignore the possibility of extension data because we don't
	 * negotiate any extensions at the moment.
	 *
	 *    0                   1                   2                   3
	 *    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
	 *   +-+-+-+-+-------+-+-------------+-------------------------------+
	 *   |F|R|R|R| opcode|R| Payload len |    Extended payload length    |
	 *   |I|S|S|S|  (4)  |S|     (7)     |             (16/63)           |
	 *   |N|V|V|V|       |V|             |   (if payload len==126/127)   |
	 *   | |1|2|3|       |4|             |                               |
	 *   +-+-+-+-+-------+-+-------------+ - - - - - - - - - - - - - - - +
	 *   |     Extended payload length continued, if payload len == 127  |
	 *   + - - - - - - - - - - - - - - - +-------------------------------+
	 *   |                               |         Extension data        |
	 *   +-------------------------------+ - - - - - - - - - - - - - - - +
	 *   :                                                               :
	 *   +---------------------------------------------------------------+
	 *   :                       Application data                        :
	 *   +---------------------------------------------------------------+
	 *
	 *  We pass payload through to userland as soon as we get it, ignoring
	 *  FIN.  It's up to userland to buffer it up if it wants to see a
	 *  whole unfragmented block of the original size (which may be up to
	 *  2^63 long!)
	 */

	case LWS_RXPS_04_FRAME_HDR_1:
handle_first:

		wsi->ws->opcode = c & 0xf;
		wsi->ws->rsv = c & 0x70;
		wsi->ws->final = !!((c >> 7) & 1);
		wsi->ws->defeat_check_utf8 = 0;

		if (((wsi->ws->opcode) & 8) && !wsi->ws->final) {
			lws_close_reason(wsi, LWS_CLOSE_STATUS_PROTOCOL_ERR,
					(uint8_t *)"frag ctl", 8);
			goto ret_asking_close;
		}

		switch (wsi->ws->opcode) {
		case LWSWSOPC_TEXT_FRAME:
			wsi->ws->check_utf8 =
				!!lws_ws_rx_validates_utf8(wsi);
			/* fallthru */
		case LWSWSOPC_BINARY_FRAME:
			if (wsi->ws->opcode == LWSWSOPC_BINARY_FRAME)
				wsi->ws->check_utf8 = 0;
			if (wsi->ws->continuation_possible) {
				lws_close_reason(wsi,
					LWS_CLOSE_STATUS_PROTOCOL_ERR,
					(uint8_t *)"bad cont", 8);
				goto ret_asking_close;
			}
			wsi->ws->rsv_first_msg = (c & 0x70);
#if !defined(LWS_WITHOUT_EXTENSIONS)
			/*
			 *  set the expectation that we will have to
			 * fake up the zlib trailer to the inflator for this
			 * frame
			 */
			wsi->ws->pmd_trailer_application = !!(c & 0x40);
#endif
			wsi->ws->frame_is_binary =
			     wsi->ws->opcode == LWSWSOPC_BINARY_FRAME;
			wsi->ws->first_fragment = 1;
			wsi->ws->continuation_possible = !wsi->ws->final;
			break;
		case LWSWSOPC_CONTINUATION:
			if (!wsi->ws->continuation_possible) {
				lws_close_reason(wsi,
					LWS_CLOSE_STATUS_PROTOCOL_ERR,
					(uint8_t *)"bad cont", 8);
				goto ret_asking_close;
			}
			break;
		case LWSWSOPC_PING:
		case LWSWSOPC_PONG:
			wsi->ws->defeat_check_utf8 = 1;
			break;
		case LWSWSOPC_CLOSE:
			wsi->ws->check_utf8 = 0;
			wsi->ws->utf8 = 0;
			break;
		case 3:
		case 4:
		case 5:
		case 6:
		case 7:
		case 0xb:
		case 0xc:
		case 0xd:
		case 0xe:
		case 0xf:
			lws_close_reason(wsi, LWS_CLOSE_STATUS_PROTOCOL_ERR,
					(uint8_t *)"bad opc", 7);
			lwsl_info("illegal opcode\n");
			goto ret_asking_close;
		}

		if (wsi->ws->owed_a_fin &&
		    (wsi->ws->opcode == LWSWSOPC_TEXT_FRAME ||
		     wsi->ws->opcode == LWSWSOPC_BINARY_FRAME)) {
			lwsl_info("hey you owed us a FIN\n");
			lws_close_reason(wsi, LWS_CLOSE_STATUS_PROTOCOL_ERR,
					(uint8_t *)"bad fin", 7);
			goto ret_asking_close;
		}
		if ((!(wsi->ws->opcode & 8)) && wsi->ws->final) {
			wsi->ws->continuation_possible = 0;
			wsi->ws->owed_a_fin = 0;
		}

		if (!wsi->ws->final)
			wsi->ws->owed_a_fin = 1;

		wsi->lws_rx_parse_state = LWS_RXPS_04_FRAME_HDR_LEN;
		if (!lws_ws_rsv_valid(wsi)) {
			lws_close_reason(wsi, LWS_CLOSE_STATUS_PROTOCOL_ERR,
					 (uint8_t *)"rsv bits", 8);
			goto ret_asking_close;
		}
		break;

	case LWS_RXPS_04_FRAME_HDR_LEN:

		wsi->ws->this_frame_masked = !!(c & 0x80);

#if defined(LWS_WITH_SERVER)
		if (lwsi_role_server(wsi) && !wsi->ws->this_frame_masked) {
			lws_close_reason(wsi, LWS_CLOSE_STATUS_PROTOCOL_ERR,
					 (uint8_t *)"client unmasked", 15);
			goto ret_asking_close;
		}
#endif

		switch (c & 0x7f) {
		case 126:
			/* control frames are not allowed to have big lengths */
			if (wsi->ws->opcode & 8)
				goto illegal_ctl_length;

			wsi->lws_rx_parse_state = LWS_RXPS_04_FRAME_HDR_LEN16_2;
			break;
		case 127:
			/* control frames are not allowed to have big lengths */
			if (wsi->ws->opcode & 8)
				goto illegal_ctl_length;

			wsi->lws_rx_parse_state = LWS_RXPS_04_FRAME_HDR_LEN64_8;
			break;
		default:
			wsi->ws->rx_packet_length = c & 0x7f;


			if (wsi->ws->this_frame_masked)
				wsi->lws_rx_parse_state =
						LWS_RXPS_07_COLLECT_FRAME_KEY_1;
			else
				if (wsi->ws->rx_packet_length) {
					wsi->lws_rx_parse_state =
					LWS_RXPS_WS_FRAME_PAYLOAD;
				} else {
					wsi->lws_rx_parse_state = LWS_RXPS_NEW;
					goto spill;
				}
			break;
		}
		break;

	case LWS_RXPS_04_FRAME_HDR_LEN16_2:
		wsi->ws->rx_packet_length = (size_t)(c << 8);
		wsi->lws_rx_parse_state = LWS_RXPS_04_FRAME_HDR_LEN16_1;
		break;

	case LWS_RXPS_04_FRAME_HDR_LEN16_1:
		wsi->ws->rx_packet_length |= c;
		if (wsi->ws->this_frame_masked)
			wsi->lws_rx_parse_state =
					LWS_RXPS_07_COLLECT_FRAME_KEY_1;
		else {
			wsi->lws_rx_parse_state =
				LWS_RXPS_WS_FRAME_PAYLOAD;
		}
		break;

	case LWS_RXPS_04_FRAME_HDR_LEN64_8:
		if (c & 0x80) {
			lwsl_warn("b63 of length must be zero\n");
			lws_close_reason(wsi, LWS_CLOSE_STATUS_PROTOCOL_ERR,
					 (uint8_t *)"bad len", 7);
			goto ret_asking_close;
		}
#if defined __LP64__
		wsi->ws->rx_packet_length = ((size_t)c) << 56;
#else
		/*
		 * size_t cannot hold the high bytes here: rather than drop
		 * them (and then parse the rest of a >4GB frame as new
		 * frame headers), refuse a frame that needs them
		 */
		if (c)
			goto huge_frame;
		wsi->ws->rx_packet_length = 0;
#endif
		wsi->lws_rx_parse_state = LWS_RXPS_04_FRAME_HDR_LEN64_7;
		break;

	case LWS_RXPS_04_FRAME_HDR_LEN64_7:
#if defined __LP64__
		wsi->ws->rx_packet_length |= ((size_t)c) << 48;
#else
		if (c)
			goto huge_frame;
#endif
		wsi->lws_rx_parse_state = LWS_RXPS_04_FRAME_HDR_LEN64_6;
		break;

	case LWS_RXPS_04_FRAME_HDR_LEN64_6:
#if defined __LP64__
		wsi->ws->rx_packet_length |= ((size_t)c) << 40;
#else
		if (c)
			goto huge_frame;
#endif
		wsi->lws_rx_parse_state = LWS_RXPS_04_FRAME_HDR_LEN64_5;
		break;

	case LWS_RXPS_04_FRAME_HDR_LEN64_5:
#if defined __LP64__
		wsi->ws->rx_packet_length |= ((size_t)c) << 32;
#else
		if (c)
			goto huge_frame;
#endif
		wsi->lws_rx_parse_state = LWS_RXPS_04_FRAME_HDR_LEN64_4;
		break;

	case LWS_RXPS_04_FRAME_HDR_LEN64_4:
		wsi->ws->rx_packet_length |= ((size_t)c) << 24;
		wsi->lws_rx_parse_state = LWS_RXPS_04_FRAME_HDR_LEN64_3;
		break;

	case LWS_RXPS_04_FRAME_HDR_LEN64_3:
		wsi->ws->rx_packet_length |= ((size_t)c) << 16;
		wsi->lws_rx_parse_state = LWS_RXPS_04_FRAME_HDR_LEN64_2;
		break;

	case LWS_RXPS_04_FRAME_HDR_LEN64_2:
		wsi->ws->rx_packet_length |= ((size_t)c) << 8;
		wsi->lws_rx_parse_state = LWS_RXPS_04_FRAME_HDR_LEN64_1;
		break;

#if !defined __LP64__
huge_frame:
		lwsl_err("ws frame length exceeds size_t\n");
		lws_close_reason(wsi, LWS_CLOSE_STATUS_MESSAGE_TOO_LARGE,
				 (uint8_t *)"huge frame", 10);
		goto ret_asking_close;
#endif
	case LWS_RXPS_04_FRAME_HDR_LEN64_1:
		wsi->ws->rx_packet_length |= ((size_t)c);
		if (wsi->ws->rx_packet_length > LWS_WS_MAX_RX_FRAME_LEN) {
			lwsl_err("huge ws frame\n");
			lws_close_reason(wsi, LWS_CLOSE_STATUS_MESSAGE_TOO_LARGE,
					 (uint8_t *)"huge frame", 10);
			goto ret_asking_close;
		}
		if (wsi->ws->this_frame_masked)
			wsi->lws_rx_parse_state =
					LWS_RXPS_07_COLLECT_FRAME_KEY_1;
		else
			wsi->lws_rx_parse_state = LWS_RXPS_WS_FRAME_PAYLOAD;
		break;

	case LWS_RXPS_07_COLLECT_FRAME_KEY_1:
		wsi->ws->mask[0] = c;
		if (c)
			wsi->ws->all_zero_nonce = 0;
		wsi->lws_rx_parse_state = LWS_RXPS_07_COLLECT_FRAME_KEY_2;
		break;

	case LWS_RXPS_07_COLLECT_FRAME_KEY_2:
		wsi->ws->mask[1] = c;
		if (c)
			wsi->ws->all_zero_nonce = 0;
		wsi->lws_rx_parse_state = LWS_RXPS_07_COLLECT_FRAME_KEY_3;
		break;

	case LWS_RXPS_07_COLLECT_FRAME_KEY_3:
		wsi->ws->mask[2] = c;
		if (c)
			wsi->ws->all_zero_nonce = 0;
		wsi->lws_rx_parse_state = LWS_RXPS_07_COLLECT_FRAME_KEY_4;
		break;

	case LWS_RXPS_07_COLLECT_FRAME_KEY_4:
		wsi->ws->mask[3] = c;
		if (c)
			wsi->ws->all_zero_nonce = 0;
		wsi->lws_rx_parse_state = LWS_RXPS_WS_FRAME_PAYLOAD;
		wsi->ws->mask_idx = 0;
		if (wsi->ws->rx_packet_length == 0) {
			wsi->lws_rx_parse_state = LWS_RXPS_NEW;
			goto spill;
		}
		break;


	case LWS_RXPS_WS_FRAME_PAYLOAD:
		assert(wsi->ws->rx_ubuf);

		if (wsi->ws->rx_ubuf_head + LWS_PRE >= wsi->ws->rx_ubuf_alloc) {
			lwsl_err("Attempted overflow \n");
			goto ret_asking_close;
		}
		if (!(already_processed & ALREADY_PROCESSED_IGNORE_CHAR)) {
			if (wsi->ws->all_zero_nonce)
				wsi->ws->rx_ubuf[LWS_PRE +
				                 (wsi->ws->rx_ubuf_head++)] = c;
			else
				wsi->ws->rx_ubuf[LWS_PRE +
				                 (wsi->ws->rx_ubuf_head++)] =
				   c ^ wsi->ws->mask[(wsi->ws->mask_idx++) & 3];

			--wsi->ws->rx_packet_length;
		}

		if (!wsi->ws->rx_packet_length) {
			lwsl_debug("%s: ws fragment length exhausted\n",
				   __func__);
			/* spill because we have the whole frame */
			wsi->lws_rx_parse_state = LWS_RXPS_NEW;
			goto spill;
		}
#if !defined(LWS_WITHOUT_EXTENSIONS)
		if (wsi->ws->rx_draining_ext) {
			/*
			 * As the drain entry at LWS_RXPS_NEW: off the list
			 * unless the ext says it still has more, so a drain
			 * that gives nothing ends instead of coming back for
			 * ever while the frame can never complete
			 */
			lwsl_debug("%s: UNTIL_EXHAUSTED draining\n", __func__);
			lws_remove_wsi_from_draining_ext_list(wsi);
			rx_draining_ext = 1;

			goto drain_extension;
		}
#endif
		/*
		 * if there's no protocol max frame size given, we are
		 * supposed to default to context->pt_serv_buf_size
		 */
		if (!wsi->a.protocol->rx_buffer_size &&
		    wsi->ws->rx_ubuf_head != wsi->a.context->pt_serv_buf_size)
			break;

		if (wsi->a.protocol->rx_buffer_size &&
		    wsi->ws->rx_ubuf_head != wsi->a.protocol->rx_buffer_size)
			break;

		/* spill because we filled our rx buffer */
spill:
		/*
		 * is this frame a control packet we should take care of at this
		 * layer?  If so service it and hide it from the user callback
		 */

		lwsl_parser("spill on %s\n", wsi->a.protocol->name);

		switch (wsi->ws->opcode) {
		case LWSWSOPC_CLOSE:

			/* a second CLOSE from him changes nothing */
			if (lwsi_close(wsi) == LCS_RETURNED_CLOSE)
				break;

			if (!lws_ws_peer_close_answerable(wsi))
				return LWS_HPI_RET_PLEASE_CLOSE_ME;

			pp = &wsi->ws->rx_ubuf[LWS_PRE];

			/* is this an acknowledgment of our close? */
			if (lwsi_close(wsi) == LCS_AWAITING_CLOSE_ACK) {
				/*
				 * fine he has told us he is closing too, let's
				 * finish our close
				 */
				lwsl_parser("seen client close ack\n");
				goto ret_asking_close;
			}

			/* he started the close: that's why it's ending */
			if (wsi->ws->rx_ubuf_head >= 2)
				lws_wsi_close_cause_set(wsi,
					"peer sent ws close, status",
					(pp[0] << 8) | pp[1]);
			else
				lws_wsi_close_cause_set(wsi,
					"peer sent ws close", 0);
			wsi->ws->rx_ubuf_head = (uint32_t)
				lws_ws_peer_close_check(wsi, pp,
						wsi->ws->rx_ubuf_head);

			if (user_callback_handle_rxflow(
					wsi->a.protocol->callback, wsi,
					LWS_CALLBACK_WS_PEER_INITIATED_CLOSE,
					wsi->user_space,
					&wsi->ws->rx_ubuf[LWS_PRE],
					wsi->ws->rx_ubuf_head))
				goto ret_asking_close;

			lwsl_parser("server sees client close packet\n");
			if (lws_ws_answer_peer_close(wsi, pp,
						     wsi->ws->rx_ubuf_head))
				goto ret_asking_close;
			wsi->ws->rx_ubuf_head = 0;

			return LWS_HPI_RET_HANDLED;

		case LWSWSOPC_PING:
			lwsl_info("received %d byte ping, sending pong\n",
						 (int)wsi->ws->rx_ubuf_head);

			if (wsi->ws->pong_pending_flag) {
				/*
				 * there is already a pending pong payload
				 * we should just log and drop
				 */
				lwsl_parser("DROP PING since one pending\n");
				goto ping_drop;
			}
			/* control packets can only be < 128 bytes long */
			if (wsi->ws->rx_ubuf_head > 128 - 3) {
				lwsl_parser("DROP PING payload too large\n");
				goto ping_drop;
			}

			/* stash the pong payload */
			memcpy(wsi->ws->pong_payload_buf + LWS_PRE,
			       &wsi->ws->rx_ubuf[LWS_PRE],
				wsi->ws->rx_ubuf_head);

			wsi->ws->pong_payload_len = (uint8_t)wsi->ws->rx_ubuf_head;
			wsi->ws->pong_pending_flag = 1;

			/* get it sent as soon as possible */
			lws_callback_on_writable(wsi);
ping_drop:
			wsi->ws->rx_ubuf_head = 0;

			return LWS_HPI_RET_HANDLED;

		case LWSWSOPC_PONG:
			lwsl_info("received pong\n");
			lwsl_hexdump(&wsi->ws->rx_ubuf[LWS_PRE],
			             wsi->ws->rx_ubuf_head);

			lws_validity_confirmed(wsi);

			/* issue it */
			callback_action = LWS_CALLBACK_RECEIVE_PONG;
			break;

		case LWSWSOPC_TEXT_FRAME:
		case LWSWSOPC_BINARY_FRAME:
		case LWSWSOPC_CONTINUATION:
			break;

		default:
			lwsl_parser("unknown opc %x\n", wsi->ws->opcode);

			goto ret_asking_close;
		}

		/*
		 * No it's real payload, pass it up to the user callback.
		 *
		 * We have been statefully collecting it in the
		 * LWS_RXPS_WS_FRAME_PAYLOAD clause above.
		 *
		 * It's nicely buffered with the pre-padding taken care of
		 * so it can be sent straight out again using lws_write.
		 *
		 * However, now we have a chunk of it, we want to deal with it
		 * all here.  Since this may be input to permessage-deflate and
		 * there are block limits on that for input and output, we may
		 * need to iterate.
		 */

		pmdrx.eb_in.token = &wsi->ws->rx_ubuf[LWS_PRE];
		pmdrx.eb_in.len = (int)wsi->ws->rx_ubuf_head;

		/* for the non-pm-deflate case */

		pmdrx.eb_out = pmdrx.eb_in;

		if (wsi->ws->opcode == LWSWSOPC_PONG && !pmdrx.eb_in.len)
			goto already_done;
#if !defined(LWS_WITHOUT_EXTENSIONS)
drain_extension:
#endif

		do {

//			lwsl_notice("%s: pmdrx.eb_in.len: %d\n", __func__,
//					(int)pmdrx.eb_in.len);

			if (lwsi_close(wsi) == LCS_RETURNED_CLOSE ||
			    lwsi_close(wsi) == LCS_WAITING_TO_SEND_CLOSE ||
			    lwsi_close(wsi) == LCS_AWAITING_CLOSE_ACK) {
				/*
				 * Once a close is under way (the peer's, or
				 * ours: from a callback in this very loop,
				 * maybe) nobody takes what the inflater still
				 * holds any more, so there is no drain to come
				 * back for: a drain entered mid-frame did not
				 * take us off the list, and staying on it has
				 * the loop fake our POLLIN and not wait, while
				 * the rx policy drains nothing and reads
				 * nothing.  The client's parser stops the same
				 */
				lws_remove_wsi_from_draining_ext_list(wsi);
				goto already_done;
			}

			n = PMDR_DID_NOTHING;

#if !defined(LWS_WITHOUT_EXTENSIONS)
			lin = pmdrx.eb_in.len;
			//if (lin)
			//	lwsl_hexdump_notice(ebuf.token, ebuf.len);
			lwsl_ext("%s: +++ passing %d %p to ext\n", __func__,
					pmdrx.eb_in.len, pmdrx.eb_in.token);

			n = lws_ext_cb_active(wsi, LWS_EXT_CB_PAYLOAD_RX, &pmdrx, 0);
			lwsl_debug("%s: ext says %d / ebuf.len %d\n", __func__,
				   n, pmdrx.eb_out.len);
			/*
			 * A drain entry already took us off the draining list,
			 * so wsi->ws->rx_draining_ext alone no longer says we
			 * are draining: without the local flag, inflated output
			 * reached here from the bulk path with NO_CB was lost
			 */
			if (rx_draining_ext || wsi->ws->rx_draining_ext)
				already_processed &= (char)~ALREADY_PROCESSED_NO_CB;
#endif

			/*
			 * ebuf may be pointing somewhere completely different
			 * now, it's the output
			 */
#if !defined(LWS_WITHOUT_EXTENSIONS)
			if (n < 0) {
				/*
				 * we may rely on this to get RX, just drop
				 * connection
				 */
				lwsi_set_skt_unusable(wsi, 1);

				goto ret_asking_close;
			}
			if (n == PMDR_DID_NOTHING)
				/* ie, not PMDR_NOTHING_WE_SHOULD_DO */
				break;
#endif
			lwsl_debug("%s: post ext ret %d, ebuf in %d / out %d\n",
				    __func__, n, pmdrx.eb_in.len,
				    pmdrx.eb_out.len);

#if !defined(LWS_WITHOUT_EXTENSIONS)
			if (rx_draining_ext && !pmdrx.eb_out.len) {
				lwsl_debug("   --- ending drain on 0 read\n");
				goto already_done;
			}

			if (n == PMDR_HAS_PENDING)
				/*
				 * extension had more...
				 * main loop will come back
				 */
				lws_add_wsi_to_draining_ext_list(wsi);
			else
				lws_remove_wsi_from_draining_ext_list(wsi);

			rx_draining_ext = wsi->ws->rx_draining_ext;
#endif

			if (pmdrx.eb_out.len &&
			    wsi->ws->check_utf8 && !wsi->ws->defeat_check_utf8) {
				if (lws_check_utf8(&wsi->ws->utf8,
						   pmdrx.eb_out.token,
						   (unsigned int)pmdrx.eb_out.len)) {
					lws_close_reason(wsi,
						LWS_CLOSE_STATUS_INVALID_PAYLOAD,
						(uint8_t *)"bad utf8", 8);
					lwsl_notice("utf8 error\n");
					lwsl_hexdump_notice(pmdrx.eb_out.token,
							    (size_t)pmdrx.eb_out.len);

					return LWS_HPI_RET_PLEASE_CLOSE_ME;
				}

				/* we are ending partway through utf-8 character? */
				if (!wsi->ws->rx_packet_length &&
				    wsi->ws->final && wsi->ws->utf8
#if !defined(LWS_WITHOUT_EXTENSIONS)
				    /*
				     * ie, the inflater has nothing more for
				     * this message...  if ext not negotiated,
				     * going to be UNKNOWN; if negotiated but
				     * this frame is not compressed, it's
				     * NOTHING_WE_SHOULD_DO
				     */
				    && (n == PMDR_EMPTY_FINAL ||
					n == PMDR_UNKNOWN ||
					n == PMDR_NOTHING_WE_SHOULD_DO)
#endif
				) {
					lwsl_info("FINAL utf8 error\n");
					lws_close_reason(wsi,
						LWS_CLOSE_STATUS_INVALID_PAYLOAD,
						(uint8_t *)"partial utf8", 12);
					lwsl_notice("utf8 error\n");
					lwsl_hexdump_notice(pmdrx.eb_out.token,
							    (size_t)pmdrx.eb_out.len);

					return LWS_HPI_RET_PLEASE_CLOSE_ME;
				}
			}

			/* if pmd not enabled, in == out */

			if (n == PMDR_DID_NOTHING
#if !defined(LWS_WITHOUT_EXTENSIONS)
					||
			    n == PMDR_NOTHING_WE_SHOULD_DO ||
			    n == PMDR_UNKNOWN
#endif
			    )
				pmdrx.eb_in.len -= pmdrx.eb_out.len;

	if (!lwsi_close_started(wsi) &&
			    (pmdrx.eb_out.len >= 0 ||
			     callback_action == LWS_CALLBACK_RECEIVE_PONG ||
						       n == PMDR_EMPTY_FINAL)) {
				if (pmdrx.eb_out.len)
					pmdrx.eb_out.token[pmdrx.eb_out.len] = '\0';

				if (wsi->a.protocol->callback &&
				    !(already_processed & ALREADY_PROCESSED_NO_CB)) {
					int _ret;

					if (callback_action ==
						      LWS_CALLBACK_RECEIVE_PONG)
						lwsl_info("Doing pong callback\n");

					_ret = user_callback_handle_rxflow(
						wsi->a.protocol->callback, wsi,
						(enum lws_callback_reasons)
							     callback_action,
						wsi->user_space,
						pmdrx.eb_out.token,
						(size_t)pmdrx.eb_out.len);

					if (_ret) {
						/*
						 * The callback asked to close:
						 * do not keep draining the rest
						 * of this (possibly inflated)
						 * message into it
						 */
						ret = LWS_HPI_RET_PLEASE_CLOSE_ME;
						goto already_done;
					}
				}
				wsi->ws->first_fragment = 0;
			}

#if !defined(LWS_WITHOUT_EXTENSIONS)
			if (!lin)
				break;
#endif

		} while (pmdrx.eb_in.len
#if !defined(LWS_WITHOUT_EXTENSIONS)
				|| rx_draining_ext
#endif
		);

already_done:
		wsi->ws->rx_ubuf_head = 0;
		break;
	}

	return ret;

illegal_ctl_length:

	lwsl_warn("Control frame with xtended length is illegal\n");
	lws_close_reason(wsi, LWS_CLOSE_STATUS_PROTOCOL_ERR,
			 (uint8_t *)"ctl len", 7);

ret_asking_close:

	/* kill the connection */

	return LWS_HPI_RET_PLEASE_CLOSE_ME;
}


size_t
lws_remaining_packet_payload(struct lws *wsi)
{
	return wsi->ws->rx_packet_length;
}

int lws_frame_is_binary(struct lws *wsi)
{
	return wsi->ws->frame_is_binary;
}

void
lws_add_wsi_to_draining_ext_list(struct lws *wsi)
{
#if !defined(LWS_WITHOUT_EXTENSIONS)
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];

	if (wsi->ws->rx_draining_ext)
		return;

	lwsl_debug("%s: RX EXT DRAINING: Adding to list\n", __func__);

	wsi->ws->rx_draining_ext = 1;
	wsi->ws->rx_draining_ext_list = pt->ws.rx_draining_ext_list;
	pt->ws.rx_draining_ext_list = wsi;
#endif
}

void
lws_remove_wsi_from_draining_ext_list(struct lws *wsi)
{
#if !defined(LWS_WITHOUT_EXTENSIONS)
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
	struct lws **w = &pt->ws.rx_draining_ext_list;

	if (!wsi->ws->rx_draining_ext)
		return;

	lwsl_debug("%s: RX EXT DRAINING: Removing from list\n", __func__);

	wsi->ws->rx_draining_ext = 0;

	/* remove us from context draining ext list */
	while (*w) {
		if (*w == wsi) {
			/* if us, point it instead to who we were pointing to */
			*w = wsi->ws->rx_draining_ext_list;
			break;
		}
		w = &((*w)->ws->rx_draining_ext_list);
	}
	wsi->ws->rx_draining_ext_list = NULL;
#endif
}

/*
 * The tx extension drain is over, or will never be done: the flag and the
 * pt's list go together, a wsi still on the list once it is freed would be
 * walked by the next removal
 */
void
lws_remove_wsi_from_tx_draining_ext_list(struct lws *wsi)
{
#if !defined(LWS_WITHOUT_EXTENSIONS)
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
	struct lws **w = &pt->ws.tx_draining_ext_list;

	if (!wsi->ws || !wsi->ws->tx_draining_ext)
		return;

	lwsl_ext("%s: CLEARING tx_draining_ext\n", __func__);

	wsi->ws->tx_draining_ext = 0;

	while (*w) {
		if (*w == wsi) {
			*w = wsi->ws->tx_draining_ext_list;
			break;
		}
		w = &((*w)->ws->tx_draining_ext_list);
	}
	wsi->ws->tx_draining_ext_list = NULL;
#endif
}

static int
lws_0405_frame_mask_generate(struct lws *wsi)
{
	size_t n;
	/* fetch the per-frame nonce */

	n = lws_get_random(lws_get_context(wsi), wsi->ws->mask, 4);
	if (n != 4) {
		lwsl_parser("Unable to read from random device %s %d\n",
			    SYSTEM_RANDOM_FILEPATH, (int)n);
		return 1;
	}

	/* start masking from first byte of masking key buffer */
	wsi->ws->mask_idx = 0;

	return 0;
}

int
lws_server_init_wsi_for_ws(struct lws *wsi)
{
	int n;

	/*
	 * create the frame buffer for this connection according to the
	 * size mentioned in the protocol definition.  If 0 there, use
	 * a big default for compatibility
	 */

	n = (int)wsi->a.protocol->rx_buffer_size;
	if (!n)
		n = (int)wsi->a.context->pt_serv_buf_size;
	n += LWS_PRE;
	wsi->ws->rx_ubuf = lws_malloc((unsigned int)n + 4 /* 0x0000ffff zlib */, "rx_ubuf");
	if (!wsi->ws->rx_ubuf) {
		lwsl_err("Out of Mem allocating rx buffer %d\n", n);
		return 1;
	}
	wsi->ws->rx_ubuf_alloc = (uint32_t)n;

	/* notify user code that we're ready to roll */

	if (wsi->a.protocol->callback) {
#if defined(LWS_WITH_HTTP_PROXY)
		if (wsi->proxied_ws_parent) {
			lws_sul_schedule(wsi->a.context, wsi->tsi,
					 &wsi->sul_ws_proxy_est,
					 lws_ws_proxy_est_cb, 5000);
			goto validity;
		}
#endif
		if (wsi->a.protocol->callback(wsi, LWS_CALLBACK_ESTABLISHED,
					    wsi->user_space,
#ifdef LWS_WITH_TLS
					    lws_tls_session_ptr(wsi),
#else
					    NULL,
#endif
					    wsi->h23_stream_carries_ws))
			return 1;
	}
#if defined(LWS_WITH_HTTP_PROXY)
validity:
#endif

	lws_validity_confirmed(wsi);
	lwsl_debug("ws established\n");

	return 0;
}


int
lws_ws_sending_multifragment(struct lws *wsi)
{
	return wsi->ws->last_valid && !wsi->ws->last_fin;
}

int
lws_is_final_fragment(struct lws *wsi)
{
#if !defined(LWS_WITHOUT_EXTENSIONS)
	lwsl_debug("%s: final %d, rx pk length %ld, draining %ld\n", __func__,
		   wsi->ws->final, (long)wsi->ws->rx_packet_length,
		   (long)wsi->ws->rx_draining_ext);
	return wsi->ws->final && !wsi->ws->rx_packet_length &&
	       !wsi->ws->rx_draining_ext;
#else
	return wsi->ws->final && !wsi->ws->rx_packet_length;
#endif
}

int
lws_is_first_fragment(struct lws *wsi)
{
	return wsi->ws->first_fragment;
}

unsigned char
lws_get_reserved_bits(struct lws *wsi)
{
	return wsi->ws->rsv;
}

uint8_t
lws_get_opcode(struct lws *wsi)
{
	return wsi->ws->opcode;
}

int
lws_get_close_length(struct lws *wsi)
{
	return wsi->ws->close_in_ping_buffer_len;
}

unsigned char *
lws_get_close_payload(struct lws *wsi)
{
	return &wsi->ws->ping_payload_buf[LWS_PRE];
}

void
lws_close_reason(struct lws *wsi, enum lws_close_status status,
		 unsigned char *buf, size_t len)
{
	unsigned char *p, *start;
	int budget = sizeof(wsi->ws->ping_payload_buf) - LWS_PRE;

	assert(lwsi_role_ws(wsi));

	start = p = &wsi->ws->ping_payload_buf[LWS_PRE];

	/* lws or the app is closing it, eg, the peer broke the protocol */
	lws_wsi_close_cause_set(wsi, "closing with ws status", (int)status);

	/*
	 * ...but statuses there are that a Close frame must not carry, eg,
	 * 1006 or 1015: the peer is told we hit something unexpected
	 */
	if (!lws_ws_close_status_sendable((unsigned int)status))
		status = LWS_CLOSE_STATUS_UNEXPECTED_CONDITION;

	*p++ = (uint8_t)((((int)status) >> 8) & 0xff);
	*p++ = (uint8_t)(((int)status) & 0xff);

	if (buf)
		while (len-- && p < start + budget)
			*p++ = *buf++;

	wsi->ws->close_in_ping_buffer_len = (uint8_t)lws_ptr_diff(p, start);
}


/*
 * sansIO rx for a ws connection: the h1 (ws) or h2 parser takes what it can,
 * extensions included, and says how much.  len 0 is the peer closing.
 */
static lws_handling_result_t
rops_rx_ws(struct lws *wsi, const uint8_t *buf, size_t len, int from_transport,
	   size_t *used)
{
	int n;

	(void)from_transport;
	*used = 0;

	if (!len) {
		lwsl_wsi_info(wsi, "zero length read");

		return LWS_HPI_RET_PLEASE_CLOSE_ME;
	}

	{
#if defined(LWS_WITH_LATENCY)
		lws_usec_t _ws_read_start = lws_now_usecs();
#endif
#if defined(LWS_ROLE_H2)
		if (lwsi_role_h2(wsi) && lwsi_state(wsi) != LRS_BODY &&
		    lwsi_state(wsi) != LRS_DISCARD_BODY)
			n = lws_read_h2(wsi, (unsigned char *)buf,
					(unsigned int)len);
		else
#endif
			n = lws_read_h1(wsi, (unsigned char *)buf,
					(unsigned int)len, 1);
#if defined(LWS_WITH_LATENCY)
		{
			unsigned int ms = (unsigned int)((lws_now_usecs() -
						_ws_read_start) / 1000);
			if (ms > 2)
				lws_latency_note(&wsi->a.context->pt[(int)wsi->tsi],
						 _ws_read_start, 2000,
						 "wsrd:%dms", ms);
		}
#endif
	}
	if (n < 0) /* the read failed: IO closes it */
		return LWS_HPI_RET_PLEASE_CLOSE_ME;

	/*
	 * Bytes taken as ws: the handshake's header table is done with.  A
	 * client stream inside h2 keeps its ah for the stream's headers.
	 */
	if (n && wsi->stream.ah &&
	    !(lwsi_role_client(wsi) && lwsi_role_h2_ENCAPSULATION(wsi))) {
		lwsl_wsi_info(wsi, "detaching ah");
		lws_header_table_detach(wsi, 0);
	}

	*used = (size_t)n;

	return LWS_HPI_RET_HANDLED;
}

/*
 * How a ws connection is read (README.sans-io-split.md, "Who calls rx").
 * Not during the handshake or a client's transport phases, nor while rx is
 * flow-controlled (the handler turns the read off): those are the handler's.
 * The rx extension is drained first, our share of it, and if it still holds
 * inflated output we do not read.  Then: a client not yet established is
 * offered only what is parked; a pass is bounded by the protocol's rx
 * buffer; and it goes on while tls holds more.
 */
static int
rops_rx_policy_ws(struct lws *wsi, int *flags, size_t *max)
{
	*flags = 0;
	*max = 0;

	if (!wsi->ws) {
		lwsl_err("ws role wsi with no ws\n");

		return LWS_RXPOL_CLOSE;
	}

	/*
	 * something went wrong with parsing the handshake, and we ended up
	 * back in the event loop without completing it
	 */
	if (lwsi_state(wsi) == LRS_H1_UPGRADE) {
		lwsi_set_skt_unusable(wsi, 1);

		return LWS_RXPOL_CLOSE;
	}

	/*
	 * In these close phases nothing more is read until our own tx has
	 * gone, which needs the socket writeable, and may never happen if the
	 * peer does not read: a level-armed POLLIN would spin meanwhile, so
	 * each drops it.
	 *
	 *  - after the peer's CLOSE, nothing it sends means anything, whichever
	 *    role we are: only our answer to it is left to do, from the
	 *    writeable (lws_ws_answer_peer_close() already stopped reading)
	 *
	 *  - our CLOSE frame is waiting to go out: it goes before we take more
	 *    in, else the peer's CLOSE read first ends the connection without
	 *    ours ever being sent.  Sending it reads again, for the ack.
	 *
	 *  - the close waits for our buffered tx to drain: lws_read_h1() takes
	 *    nothing meanwhile, what was read would only be parked
	 *
	 * We stopped caring about anything except control frames: tx
	 * draining is defeated.
	 */
	switch (lwsi_close(wsi)) {
	case LCS_RETURNED_CLOSE:
	case LCS_WAITING_TO_SEND_CLOSE:
		lws_remove_wsi_from_tx_draining_ext_list(wsi);
		/* fallthru */
	case LCS_FLUSHING_BEFORE_CLOSE:
	case LCS_CLOSE_WHEN_FLUSHED:
		if (__lws_io_want_read(wsi, 0))
			return LWS_RXPOL_CLOSE;

		return LWS_RXPOL_HOLD;
	default:
		break;
	}

	if (lws_is_flowcontrolled(wsi)) {
		/* We cannot deal with any kind of new RX: stop being told */
		if (__lws_io_want_read(wsi, 0))
			return LWS_RXPOL_CLOSE;

		return LWS_RXPOL_ROLE;
	}

#if !defined(LWS_WITHOUT_EXTENSIONS)
	if (wsi->ws->tx_draining_ext) {
		/*
		 * New rx would trample the buffer the tx drain still needs:
		 * the drain goes on through the writeable (it must go through
		 * the event loop to avoid blocking), which we insist on.
		 * Nothing is read until the drain is done, which may be never
		 * if the peer does not read: a level-armed POLLIN would spin
		 * meanwhile, so drop it.  The writeable that ends the drain
		 * gives it back.
		 */
		if (__lws_io_want_read(wsi, 0))
			return LWS_RXPOL_CLOSE;

		*flags = LWS_RXPOL_F_POLLOUT;
		lws_callback_on_writable(wsi);

		return LWS_RXPOL_ROLE;
	}
	if (wsi->ws->rx_draining_ext) {
		int drains = LWS_WS_RX_EXT_DRAIN_BUDGET;

		/*
		 * The RX extension needs to be drained before the next read,
		 * but the peer decides how much inflated output one small
		 * compressed frame turns into, so we may only do our share of
		 * it here before going back to the event loop.  Either role
		 * may decide we must close on the way: the inflater failed,
		 * the inflated content was not valid utf-8, the user callback
		 * returned nonzero.
		 */
		while (wsi->ws->rx_draining_ext && drains--) {
			lws_handling_result_t hr;

#if defined(LWS_WITH_CLIENT)
			if (lwsi_role_client(wsi))
				hr = lws_ws_client_rx_sm(wsi, 0);
			else
#endif
				hr = lws_ws_rx_sm(wsi,
						  ALREADY_PROCESSED_IGNORE_CHAR, 0);
			if (hr == LWS_HPI_RET_PLEASE_CLOSE_ME)
				return LWS_RXPOL_CLOSE;
		}
		if (wsi->ws->rx_draining_ext)
			return LWS_RXPOL_HOLD;
	}
#endif

	/*
	 * A client reads only once established, while awaiting a close ack,
	 * or as an h2 stream waiting to send its headers: in any other state
	 * only what is parked is offered
	 */
	if (lwsi_role_client(wsi) && lwsi_state(wsi) != LRS_ESTABLISHED &&
	    lwsi_close(wsi) != LCS_AWAITING_CLOSE_ACK &&
	    lwsi_state(wsi) != LRS_H2_WAITING_TO_SEND_HEADERS)
		*flags |= LWS_RXP_NO_READ;

	/*
	 * In case we are going to react to this rx by scheduling writes,
	 * restrict the amount of rx to the size the protocol reported for
	 * its rx buffer: otherwise we may have to absorb a lot of reads
	 * before we get a chance to drain them by writing them, eg, with
	 * echo type tests in autobahn.
	 */
	*max = lwsi_role_ws(wsi) ? wsi->ws->rx_ubuf_alloc : 0;

	return LWS_RXPOL_PUMP_LOOP;
}



lws_handling_result_t
rops_handle_POLLOUT_ws(struct lws *wsi)
{
#if !defined(LWS_WITHOUT_EXTENSIONS)
	struct lws_ext_pm_deflate_rx_ebufs pmdrx;
	int ret, m;
#endif
	int n;

#if !defined(LWS_WITHOUT_EXTENSIONS)
	lwsl_debug("%s: %s: wsi->ws->tx_draining_ext %d\n", __func__,
			wsi->a.protocol->name, wsi->ws->tx_draining_ext);
#endif

	/* Priority 3: pending control packets (pong or close)
	 *
	 * 3a: close notification packet requested from close api
	 */

	if (lwsi_close(wsi) == LCS_WAITING_TO_SEND_CLOSE) {
		lwsl_debug("sending close packet\n");
		lwsl_hexdump_debug(&wsi->ws->ping_payload_buf[LWS_PRE],
				   wsi->ws->close_in_ping_buffer_len);
		n = lws_write(wsi, &wsi->ws->ping_payload_buf[LWS_PRE],
			      wsi->ws->close_in_ping_buffer_len,
			      LWS_WRITE_CLOSE);
		if (n >= 0) {
			/* we initiated it: wait for his ack */
			lws_wsi_event(wsi, LWS_WSIEV_WS_CLOSE_SENT);
			lws_set_timeout(wsi, PENDING_TIMEOUT_CLOSE_ACK, 5);
			/*
			 * His ack is all that is left to read, whatever rx
			 * flow control the app had on: the rx policy stopped
			 * our reading while our CLOSE waited, read again
			 */
			lws_rx_flow_control(wsi, 1);
			if (lws_io_read_after_drain(wsi))
				return LWS_HP_RET_BAIL_DIE;
			lwsl_debug("sent close, await ack\n");

			return LWS_HP_RET_BAIL_OK;
		}

		return LWS_HP_RET_BAIL_DIE;
	}

	/*
	 * 3b: a pong owed for a ping the peer sent.  It goes even when the
	 * peer has closed since, as long as the ping came first (RFC 6455
	 * 5.5.2), ahead of our answer to the close; if we started the close,
	 * it is forgotten
	 */

	if (lwsi_role_ws(wsi) && wsi->ws->pong_pending_flag) {
		wsi->ws->pong_pending_flag = 0;
		if (lwsi_close_started(wsi) &&
		    lwsi_close(wsi) != LCS_RETURNED_CLOSE)
			return LWS_HP_RET_BAIL_OK;

		lwsl_info("issuing pong %d on %s\n",
			  wsi->ws->pong_payload_len, lws_wsi_tag(wsi));
		n = lws_write(wsi, &wsi->ws->pong_payload_buf[LWS_PRE],
			      wsi->ws->pong_payload_len, LWS_WRITE_PONG);
		if (n < 0)
			return LWS_HP_RET_BAIL_DIE;

		/* the close answer, if any, on the next writeable */
		if (lwsi_close(wsi) == LCS_RETURNED_CLOSE)
			lws_callback_on_writable(wsi);

		/* otherwise for PING, leave POLLOUT active either way */
		return LWS_HP_RET_BAIL_OK;
	}

	/*
	 * 3c: our answer to the peer's close, with its own payload, which
	 * lws_ws_answer_peer_close() put where our own close would be.  After
	 * it, we are done.
	 */

	if (lwsi_close(wsi) == LCS_RETURNED_CLOSE) {
		lws_write(wsi, &wsi->ws->ping_payload_buf[LWS_PRE],
			  wsi->ws->close_in_ping_buffer_len, LWS_WRITE_CLOSE);

		return LWS_HP_RET_BAIL_DIE;
	}

	/* a ping asked for before a close began is not sent after it */
	if (wsi->ws->send_check_ping && lwsi_close(wsi) != LCS_NONE)
		wsi->ws->send_check_ping = 0;

	if (!lwsi_skt_unusable(wsi) &&
	    wsi->ws->send_check_ping) {

		lwsl_info("%s: issuing ping on wsi %s: %s %s h2: %d\n", __func__,
				lws_wsi_tag(wsi),
				wsi->role_ops->name, wsi->a.protocol->name,
				wsi->mux_substream);

		wsi->ws->send_check_ping = 0;
		n = lws_write(wsi, &wsi->ws->ping_payload_buf[LWS_PRE],
			      8, LWS_WRITE_PING);
		if (n < 0)
			return LWS_HP_RET_BAIL_DIE;

		return LWS_HP_RET_BAIL_OK;
	}

	/* Priority 4: if we are closing, not allowed to send more data frags
	 *	       which means user callback or tx ext flush banned now
	 */
	if (lwsi_close(wsi) == LCS_RETURNED_CLOSE)
		return LWS_HP_RET_USER_SERVICE;

#if !defined(LWS_WITHOUT_EXTENSIONS)
	/* Priority 5: Tx path extension with more to send
	 *
	 *	       These are handled as new fragments each time around
	 *	       So while we must block new writeable callback to enforce
	 *	       payload ordering, but since they are always complete
	 *	       fragments control packets can interleave OK.
	 */
	if (wsi->ws->tx_draining_ext) {
		lwsl_ext("SERVICING TX EXT DRAINING\n");
		if (lws_write(wsi, NULL, 0, LWS_WRITE_CONTINUATION) < 0)
			return LWS_HP_RET_BAIL_DIE;
		/*
		 * That was the end of the drain: the rx policy stopped our
		 * reading while it held for it, so read again (unless rx flow
		 * control keeps it off)
		 */
		if (!wsi->ws->tx_draining_ext && lws_io_read_after_drain(wsi))
			return LWS_HP_RET_BAIL_DIE;
		/* leave POLLOUT active */
		return LWS_HP_RET_BAIL_OK;
	}

	/* Priority 6: extensions
	 */
	if (!wsi->ws->extension_data_pending && !wsi->ws->tx_draining_ext) {
		lwsl_ext("%s: !wsi->ws->extension_data_pending\n", __func__);
		return LWS_HP_RET_USER_SERVICE;
	}

	/*
	 * Check in on the active extensions, see if they had pending stuff to
	 * spill... they need to get the first look-in otherwise sequence will
	 * be disordered.
	 *
	 * coming here with a NULL, zero-length ebuf means just spill pending
	 */

	ret = 1;
	if (wsi->role_ops == &role_ops_raw_skt || wsi->role_ops->file_handle)
		ret = 0;

	while (ret == 1) {

		/* default to nobody has more to spill */

		ret = 0;
		pmdrx.eb_in.token = NULL;
		pmdrx.eb_in.len = 0;

		/* give every extension a chance to spill */

		m = lws_ext_cb_active(wsi, LWS_EXT_CB_PACKET_TX_PRESEND,
				      &pmdrx, 0);
		if (m < 0) {
			lwsl_err("ext reports fatal error\n");
			return LWS_HP_RET_BAIL_DIE;
		}
		if (m)
			/*
			 * at least one extension told us he has more
			 * to spill, so we will go around again after
			 */
			ret = 1;

		/* assuming they gave us something to send, send it */

		if (pmdrx.eb_in.len) {
			n = lws_io_tx_push(wsi, (unsigned char *)pmdrx.eb_in.token,
					(unsigned int)pmdrx.eb_in.len);
			if (n < 0) {
				lwsl_info("closing from POLLOUT spill\n");
				return LWS_HP_RET_BAIL_DIE;
			}
			/*
			 * Keep amount spilled small to minimize chance of this
			 */
			if (n != pmdrx.eb_in.len) {
				lwsl_err("Unable to spill ext %d vs %d\n",
						pmdrx.eb_in.len, n);
				return LWS_HP_RET_BAIL_DIE;
			}
		} else
			continue;

		/* no extension has more to spill */

		if (!ret)
			continue;

		/*
		 * There's more to spill from an extension, but we just sent
		 * something... did that leave the pipe choked?
		 */

		if (!lws_send_pipe_choked(wsi))
			/* no we could add more */
			continue;

		lwsl_info("choked in POLLOUT service\n");

		/*
		 * Yes, he's choked.  Leave the POLLOUT masked on so we will
		 * come back here when he is unchoked.  Don't call the user
		 * callback to enforce ordering of spilling, he'll get called
		 * when we come back here and there's nothing more to spill.
		 */

		return LWS_HP_RET_BAIL_OK;
	}

	wsi->ws->extension_data_pending = 0;
#endif

	return LWS_HP_RET_USER_SERVICE;
}

/* the pass's reading is done: nothing parked means a pending rx flow change can go */
static lws_handling_result_t
rops_rx_done_ws(struct lws *wsi)
{
	if (!lws_buflist_next_segment_len(&wsi->buflist, NULL))
		/*
		 * Its result is deliberately ignored, the same as it was when
		 * it was taken into a variable to be ignored.
		 */
		__lws_rx_flow_control(wsi);

	return LWS_HPI_RET_HANDLED;
}

static int
rops_service_flag_pending_ws(struct lws_context *context, int tsi)
{
#if !defined(LWS_WITHOUT_EXTENSIONS)
	struct lws_context_per_thread *pt = &context->pt[tsi];
	struct lws *wsi;
	int forced = 0;

	/* POLLIN faking (the pt lock is taken by the parent) */

	/*
	 * 1) For all guys with already-available ext data to drain, if they are
	 * not flowcontrolled, fake their POLLIN status
	 */
	wsi = pt->ws.rx_draining_ext_list;
	while (wsi) {
		if (lws_io_flag_pending_rx(wsi))
			forced = 1;

		wsi = wsi->ws->rx_draining_ext_list;
	}

	return forced;
#else
	return 0;
#endif
}

static int
rops_close_via_role_protocol_ws(struct lws *wsi, enum lws_close_status reason)
{
	if (!wsi->ws)
		return 0;

	/*
	 * A failed ws upgrade (eg, no Sec-Websocket-Key) is discovered after
	 * the role transition to ws, but before we sent the 101 and before
	 * lws_server_init_wsi_for_ws() gave us the rx buffer.  The peer never
	 * saw a 101, so he is not speaking ws: a Close frame would just be
	 * garbage in his http response, and taking over the close would leave
	 * us in the ws role rx path with no rx_ubuf.  Just drop him.
	 */

	if (!wsi->ws->rx_ubuf)
		return 0;

	/*
	 * Context destroy is the one case we drop the socket without a
	 * Close frame.  Otherwise, even if nobody prepared a close reason,
	 * RFC 6455 7.1.1 wants us to send one before closing, so the peer
	 * sees a 1000 rather than an abnormal 1006.
	 */
	if (!wsi->ws->close_in_ping_buffer_len && /* already a reason */
	    reason == LWS_CLOSE_STATUS_NOSTATUS_CONTEXT_DESTROY)
		return 0;

	lwsl_debug("%s: sending close indication...\n", __func__);

	/* if no prepared close reason, use 1000 and no aux data */

	if (!wsi->ws->close_in_ping_buffer_len) {
		if (reason == LWS_CLOSE_STATUS_NOSTATUS)
			reason = LWS_CLOSE_STATUS_NORMAL;
		/* eg, 1006: why we close, but not for a Close frame to say */
		if (!lws_ws_close_status_sendable((unsigned int)reason))
			reason = LWS_CLOSE_STATUS_UNEXPECTED_CONDITION;
		wsi->ws->close_in_ping_buffer_len = 2;
		wsi->ws->ping_payload_buf[LWS_PRE] =
					(uint8_t)((reason >> 8) & 0xff);
		wsi->ws->ping_payload_buf[LWS_PRE + 1] =
					(uint8_t)(reason & 0xff);
	}

	/*
	 * Once the close has started, no more rx reaches the user, so an rx
	 * extension drain left pending (eg, the user callback closing on the
	 * first part of a compressed message) will never be done: forget it,
	 * or its list keeps the loop from waiting until the close times out.
	 * No more data frames go out either, so a tx drain is over too.
	 */
	lws_remove_wsi_from_draining_ext_list(wsi);
	lws_remove_wsi_from_tx_draining_ext_list(wsi);

	lws_wsi_event(wsi, LWS_WSIEV_WS_CLOSE_INITIATED);
	__lws_set_timeout(wsi, PENDING_TIMEOUT_CLOSE_SEND, 5);

	lws_callback_on_writable(wsi);

	return 1;
}

static int
rops_close_role_ws(struct lws_context_per_thread *pt, struct lws *wsi)
{
	if (!wsi->ws)
		return 0;

	(void)pt;
	lws_remove_wsi_from_draining_ext_list(wsi);
	lws_remove_wsi_from_tx_draining_ext_list(wsi);

	lws_free_set_NULL(wsi->ws->rx_ubuf);

	wsi->ws->pong_payload_len = 0;
	wsi->ws->pong_pending_flag = 0;

	/* deallocate any active extension contexts */

	if (lws_ext_cb_active(wsi, LWS_EXT_CB_DESTROY, NULL, 0) < 0)
		lwsl_warn("extension destruction failed\n");

	return 0;
}

/*
 * The ws frame header (2 + 8 for a 64-bit length) plus the client mask (4)
 * is written in place before the caller's buffer, and for ws-over-h2 the
 * 9-byte h2 DATA frame header goes before that (rops_write_role_protocol_h2
 * -> lws_h2_frame_write).  Both have to fit in the headroom LWS_PRE promises.
 */
typedef char lws_pre_covers_ws_and_h2_headers[(LWS_PRE >= 10 + 4 + 9) ? 1 : -1];

static int
rops_write_role_protocol_ws(struct lws *wsi, unsigned char *buf, size_t len,
			    enum lws_write_protocol *wp)
{
#if !defined(LWS_WITHOUT_EXTENSIONS)
	struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];
	enum lws_write_protocol wpt;
#endif
	struct lws_ext_pm_deflate_rx_ebufs pmdrx;
	int masked7 = lwsi_role_client(wsi);
	unsigned char is_masked_bit = 0;
	unsigned char *dropmask = NULL;
	size_t orig_len = len;
	int pre = 0, n = 0;

	// lwsl_err("%s: wp 0x%x len %d\n", __func__, *wp, (int)len);
#if !defined(LWS_WITHOUT_EXTENSIONS)
	if (wsi->ws->tx_draining_ext) {
		lws_remove_wsi_from_tx_draining_ext_list(wsi);

		wpt = *wp;
		*wp = (wsi->ws->tx_draining_stashed_wp & 0xc0) |
				LWS_WRITE_CONTINUATION;

		/*
		 * When we are just flushing (len == 0), we can trust the
		 * stashed wp info completely.  Otherwise adjust it to the
		 * FIN status of the incoming packet.
		 */

		if (!(wpt & LWS_WRITE_NO_FIN) && len)
			*wp &= (enum lws_write_protocol)~LWS_WRITE_NO_FIN;

		lwsl_ext("FORCED draining wp to 0x%02X "
			 "(stashed 0x%02X, incoming 0x%02X)\n", *wp,
			 wsi->ws->tx_draining_stashed_wp, wpt);
		// assert(0);
	}
#endif

	if (((*wp) & 0x1f) == LWS_WRITE_HTTP ||
	    ((*wp) & 0x1f) == LWS_WRITE_HTTP_FINAL ||
	    ((*wp) & 0x1f) == LWS_WRITE_HTTP_HEADERS_CONTINUATION ||
	    ((*wp) & 0x1f) == LWS_WRITE_HTTP_HEADERS)
		goto send_raw;



	/* if we are continuing a frame that already had its header done */

	if (wsi->ws->inside_frame) {
		lwsl_debug("INSIDE FRAME\n");
		goto do_more_inside_frame;
	}

	wsi->ws->clean_buffer = 1;

	/*
	 * give a chance to the extensions to modify payload
	 * the extension may decide to produce unlimited payload erratically
	 * (eg, compression extension), so we require only that if he produces
	 * something, it will be a complete fragment of the length known at
	 * the time (just the fragment length known), and if he has
	 * more we will come back next time he is writeable and allow him to
	 * produce more fragments until he's drained.
	 *
	 * This allows what is sent each time it is writeable to be limited to
	 * a size that can be sent without partial sends or blocking, allows
	 * interleaving of control frames and other connection service.
	 */

	pmdrx.eb_in.token = buf;
	pmdrx.eb_in.len = (int)len;

	/* for the non-pm-deflate case */

	pmdrx.eb_out = pmdrx.eb_in;

	switch ((int)*wp) {
	case LWS_WRITE_PING:
	case LWS_WRITE_PONG:
	case LWS_WRITE_CLOSE:
		break;
	default:
#if !defined(LWS_WITHOUT_EXTENSIONS)
		n = lws_ext_cb_active(wsi, (int)LWS_EXT_CB_PAYLOAD_TX, &pmdrx, (int)*wp);
		if (n < 0)
			return -1;
		lwsl_ext("%s: defl ext ret %d, ext in remaining %d, "
			    "out %d compressed (wp 0x%x)\n", __func__, n,
			    (int)pmdrx.eb_in.len, (int)pmdrx.eb_out.len, *wp);

		if (n == PMDR_HAS_PENDING) {
			lwsl_ext("%s: HAS PENDING: write drain len %d "
				    "(wp 0x%x) SETTING tx_draining_ext "
				    "(remaining in %d)\n", __func__,
				    (int)pmdrx.eb_out.len, *wp,
				    (int)pmdrx.eb_in.len);
			/* extension requires further draining */
			wsi->ws->tx_draining_ext = 1;
			wsi->ws->tx_draining_ext_list =
					pt->ws.tx_draining_ext_list;
			pt->ws.tx_draining_ext_list = wsi;
			/* we must come back to do more */
			lws_callback_on_writable(wsi);
			/*
			 * keep a copy of the write type for the overall
			 * action that has provoked generation of these
			 * fragments, so the last guy can use its FIN state.
			 */
			wsi->ws->tx_draining_stashed_wp = (uint8_t)*wp;
			/*
			 * Despite what we may have thought, this is definitely
			 * NOT the last fragment, because the extension asserted
			 * he has more coming.  For example, the extension may
			 * be compressing, and has saved up everything until the
			 * end, where the output is larger than one chunk.
			 *
			 * Make sure this intermediate one doesn't actually
			 * go out with a FIN.
			 */
			*wp |= LWS_WRITE_NO_FIN;
		}
#endif
		if (pmdrx.eb_out.len && wsi->ws->stashed_write_pending) {
			wsi->ws->stashed_write_pending = 0;
			*wp = (unsigned int)(((*wp) & 0xc0) | (unsigned int)wsi->ws->stashed_write_type);
		}
	}

	/*
	 * an extension did something we need to keep... for example, if
	 * compression extension, it has already updated its state according
	 * to this being issued
	 */
	if (buf != pmdrx.eb_out.token) {
		/*
		 * ext might eat it, but not have anything to issue yet.
		 * In that case we have to follow his lead, but stash and
		 * replace the write type that was lost here the first time.
		 */
		if (len && !pmdrx.eb_out.len) {
			if (!wsi->ws->stashed_write_pending)
				wsi->ws->stashed_write_type =
						(char)(*wp) & 0x3f;
			wsi->ws->stashed_write_pending = 1;
			return (int)len;
		}
		/*
		 * extension recreated it:
		 * need to buffer this if not all sent
		 */
		wsi->ws->clean_buffer = 0;
	}

	buf = pmdrx.eb_out.token;
	len = (unsigned int)pmdrx.eb_out.len;

	if (!buf) {
		lwsl_err("null buf (%d)\n", (int)len);
		return -1;
	}

	switch (wsi->ws->ietf_spec_revision) {
	case 13:
		if (masked7) {
			pre += 4;
			dropmask = &buf[0 - pre];
			is_masked_bit = 0x80;
		}

		switch ((*wp) & 0xf) {
		case LWS_WRITE_TEXT:
			n = LWSWSOPC_TEXT_FRAME;
			if (wsi->ws->last_valid && !wsi->ws->last_fin) {
				lwsl_wsi_err(wsi, "Sending TEXT after previous frame that lacked FIN");
				assert(0);
			}
			wsi->ws->last_valid = 1;
			wsi->ws->last_fin = !((*wp) & LWS_WRITE_NO_FIN);
			break;
		case LWS_WRITE_BINARY:
			n = LWSWSOPC_BINARY_FRAME;
			if (wsi->ws->last_valid && !wsi->ws->last_fin) {
				lwsl_wsi_err(wsi, "Sending BINARY after previous frame that lacked FIN");
				assert(0);
			}
			wsi->ws->last_valid = 1;
			wsi->ws->last_fin = !((*wp) & LWS_WRITE_NO_FIN);
			break;
		case LWS_WRITE_CONTINUATION:
			n = LWSWSOPC_CONTINUATION;
			if (wsi->ws->last_valid && wsi->ws->last_fin) {
				lwsl_wsi_err(wsi, "Sending CONTINUATION after previous frame that had FIN");
				assert(0);
			}
			if (!wsi->ws->last_valid) {
				lwsl_wsi_err(wsi, "Sending CONTINUATION as first frame");
				assert(0);
			}
			wsi->ws->last_valid = 1;
			wsi->ws->last_fin = !((*wp) & LWS_WRITE_NO_FIN);
			break;

		case LWS_WRITE_CLOSE:
			n = LWSWSOPC_CLOSE;
			break;
		case LWS_WRITE_PING:
			n = LWSWSOPC_PING;
			break;
		case LWS_WRITE_PONG:
			n = LWSWSOPC_PONG;
			break;
		default:
			lwsl_warn("lws_write: unknown write opc / wp\n");
			return -1;
		}

		if (!((*wp) & LWS_WRITE_NO_FIN))
			n |= 1 << 7;

		if (len < 126) {
			pre += 2;
			buf[-pre] = (uint8_t)n;
			buf[-pre + 1] = (unsigned char)(len | is_masked_bit);
		} else {
			if (len < 65536) {
				pre += 4;
				buf[-pre] = (uint8_t)n;
				buf[-pre + 1] = (uint8_t)(126 | is_masked_bit);
				buf[-pre + 2] = (unsigned char)(len >> 8);
				buf[-pre + 3] = (unsigned char)len;
			} else {
				pre += 10;
				buf[-pre] = (uint8_t)n;
				buf[-pre + 1] = (uint8_t)(127 | is_masked_bit);
#if defined __LP64__
					buf[-pre + 2] = (len >> 56) & 0x7f;
					buf[-pre + 3] = (uint8_t)(len >> 48);
					buf[-pre + 4] = (uint8_t)(len >> 40);
					buf[-pre + 5] = (uint8_t)(len >> 32);
#else
					buf[-pre + 2] = 0;
					buf[-pre + 3] = 0;
					buf[-pre + 4] = 0;
					buf[-pre + 5] = 0;
#endif
				buf[-pre + 6] = (unsigned char)(len >> 24);
				buf[-pre + 7] = (unsigned char)(len >> 16);
				buf[-pre + 8] = (unsigned char)(len >> 8);
				buf[-pre + 9] = (unsigned char)len;
			}
		}
		break;
	}

do_more_inside_frame:

	/*
	 * Deal with masking if we are in client -> server direction and
	 * the wp demands it
	 */

	if (masked7) {
		if (!wsi->ws->inside_frame)
			if (lws_0405_frame_mask_generate(wsi)) {
				lwsl_err("frame mask generation failed\n");
				return -1;
			}

		/*
		 * in v7, just mask the payload
		 */
		if (dropmask) { /* never set if already inside frame */
			for (n = 4; n < (int)len + 4; n++)
				dropmask[n] = dropmask[n] ^ wsi->ws->mask[
					(wsi->ws->mask_idx++) & 3];

			/* copy the frame nonce into place */
			memcpy(dropmask, wsi->ws->mask, 4);
		}
	}

	if (lwsi_role_h2_ENCAPSULATION(wsi)) {
		struct lws *encap = lws_get_network_wsi(wsi);

		assert(encap != wsi);

#if !defined(LWS_WITHOUT_EXTENSIONS)
		/*
		 * The h1 path fires LWS_EXT_CB_PACKET_TX_PRESEND from
		 * lws_ws_ext_tx_push(); this encapsulated path used to
		 * bypass it, so permessage-deflate never got to set RSV1 (or
		 * fix up the first-frame opcode) on the compressed frame it
		 * already produced above -- peers then treated the deflated
		 * payload as plain text.  Give active extensions the same
		 * look at the assembled frame here.
		 */
		{
			struct lws_tokens ebuf;

			ebuf.token = buf - pre;
			ebuf.len = (int)(len + (unsigned int)pre);

			if (lws_ext_cb_active(wsi, LWS_EXT_CB_PACKET_TX_PRESEND,
					      &ebuf, 0) < 0)
				return -1;
		}
#endif

		{
			const struct lws_role_ops *wr = encap->role_ops;

#if defined(LWS_ROLE_H3)
			/*
			 * Over h3 (RFC 9220) the ws frames go in the stream's
			 * h3 DATA frames, which the h3 role makes, not raw on
			 * the connection's quic stream
			 */
			if (wr == &role_ops_quic || wr == &role_ops_h3)
				wr = &role_ops_h3;
#endif
			n = lws_rops_func_fidx(wr, LWS_ROPS_write_role_protocol).
					write_role_protocol(wsi, buf - pre,
							    len + (unsigned int)pre, wp);
		}
		if (n < 0)
			return n;

		/*
		 * The lws_write() contract is to report how much of the
		 * CALLER's payload was accepted.  len here is the
		 * post-extension (eg, permessage-deflate compressed) frame
		 * size, which is routinely SMALLER than what the caller
		 * passed in -- returning it (as this path used to) makes
		 * well-behaved callers conclude the write failed short and
		 * kill the connection.  The h1 path returns orig_len for
		 * exactly this reason; do the same.
		 */
		return (int)orig_len;
	}

	switch ((*wp) & 0x1f) {
	case LWS_WRITE_TEXT:
	case LWS_WRITE_BINARY:
	case LWS_WRITE_CONTINUATION:
		if (!wsi->h23_stream_carries_ws) {

			/*
			 * give any active extensions a chance to munge the
			 * buffer before send.  We pass in a pointer to an
			 * lws_tokens struct prepared with the default buffer
			 * and content length that's in there.  Rather than
			 * rewrite the default buffer, extensions that expect
			 * to grow the buffer can adapt .token to point to their
			 * own per-connection buffer in the extension user
			 * allocation.  By default with no extensions or no
			 * extension callback handling, just the normal input
			 * buffer is used then so it is efficient.
			 *
			 * callback returns 1 in case it wants to spill more
			 * buffers
			 *
			 * This takes care of holding the buffer if send is
			 * incomplete, ie, if wsi->ws->clean_buffer is 0
			 * (meaning an extension meddled with the buffer).  If
			 * wsi->ws->clean_buffer is 1, it will instead return
			 * to the user code how much OF THE USER BUFFER was
			 * consumed.
			 */

			n = lws_ws_ext_tx_push(wsi, buf - pre, len + (unsigned int)pre);
			wsi->ws->inside_frame = 1;
			if (n <= 0)
				return n;

			if (n == (int)len + pre) {
				/* everything in the buffer was handled
				 * (or rebuffered...) */
				wsi->ws->inside_frame = 0;
				return (int)orig_len;
			}

			/*
			 * it is how many bytes of user buffer got sent... may
			 * be < orig_len in which case callback when writable
			 * has already been arranged and user code can call
			 * lws_write() again with the rest later.
			 */

			return n - pre;
		}
		break;
	default:
		break;
	}

send_raw:
	return lws_io_tx_push(wsi, (unsigned char *)buf - pre, len + (unsigned int)pre);
}

static int
rops_close_kill_connection_ws(struct lws *wsi, enum lws_close_status reason)
{
#if defined(LWS_ROLE_H3)
	/*
	 * ws over h3 (RFC 9220): the h3 role ends the stream, a RESET_STREAM
	 * if our side never sent its FIN, a STOP_SENDING if the peer's never
	 * came, and frees the stream's quic state
	 */
	if (wsi->mux_substream && wsi->h23_stream_carries_ws && wsi->quic.qs)
		return lws_rops_func_fidx(&role_ops_h3,
				   LWS_ROPS_close_kill_connection).
				close_kill_connection(wsi, reason);
#endif

	/* deal with ws encapsulation in h2 */
#if defined(LWS_WITH_HTTP2)
	if (wsi->mux_substream && wsi->h23_stream_carries_ws)
		return lws_rops_func_fidx(&role_ops_h2,
				   LWS_ROPS_close_kill_connection).
				close_kill_connection(wsi, reason);

	return 0;
#else
	return 0;
#endif
}

static int
rops_callback_on_writable_ws(struct lws *wsi)
{
#if defined(LWS_WITH_HTTP2)
	if (lwsi_role_h2_ENCAPSULATION(wsi)) {
		/* we know then that it has an h2 parent */
		struct lws *enc = lws_rops_func_fidx(&role_ops_h2,
						     LWS_ROPS_encapsulation_parent).
						     encapsulation_parent(wsi);

		assert(enc);
		if (!enc)
			/*
			 * Mid-teardown: close_kill_connection already unlinked
			 * us from the h2 parent (the close callback fires
			 * after that).  Nothing can be scheduled any more; on
			 * release builds the assert above is compiled out and
			 * this used to segfault.
			 */
			return 1;
		if (lws_rops_func_fidx(enc->role_ops,
				       LWS_ROPS_callback_on_writable).
						callback_on_writable(wsi))
			return 1;
	}
#endif
	return 0;
}

static int
rops_tx_credit_ws(struct lws *wsi, char peer_to_us, int add)
{
#if defined(LWS_WITH_HTTP2)
	/*
	 * ws-over-h2: flow control belongs to the encapsulating h2 stream.
	 * Delegate so lws_get_peer_write_allowance() reports the stream's
	 * real tx window and so lws_wsi_tx_credit() can grant manual rx
	 * credit (LCCSCF_H2_MANUAL_RXFLOW) on a ws-upgraded stream.
	 */
	if (lwsi_role_h2_ENCAPSULATION(wsi))
		return lws_rops_func_fidx(&role_ops_h2, LWS_ROPS_tx_credit).
					tx_credit(wsi, peer_to_us, add);
#endif
	(void)peer_to_us;
	(void)add;

	return -1; /* no guidance, like the rops being absent */
}

static int
rops_init_vhost_ws(struct lws_vhost *vh,
		   const struct lws_context_creation_info *info)
{
#if !defined(LWS_WITHOUT_EXTENSIONS)
#ifdef LWS_WITH_PLUGINS
	struct lws_plugin *plugin;
	int m;

	if (vh->context->plugin_extension_count) {

		m = 0;
		while (info->extensions && info->extensions[m].callback)
			m++;

		/*
		 * give the vhost a unified list of extensions including the
		 * ones that came from plugins
		 */
		vh->ws.extensions = lws_zalloc(sizeof(struct lws_extension) *
				     (unsigned int)(m + vh->context->plugin_extension_count + 1),
				     "extensions");
		if (!vh->ws.extensions)
			return 1;

		memcpy((struct lws_extension *)vh->ws.extensions, info->extensions,
		       sizeof(struct lws_extension) * (unsigned int)m);
		plugin = vh->context->plugin_list;
		while (plugin) {
			const lws_plugin_protocol_t *plpr =
				(const lws_plugin_protocol_t *)plugin->hdr;

			memcpy((struct lws_extension *)&vh->ws.extensions[m],
				plpr->extensions,
			       sizeof(struct lws_extension) *
			       (unsigned int)plpr->count_extensions);
			m += plpr->count_extensions;
			plugin = plugin->list;
		}
	} else
#endif
		vh->ws.extensions = info->extensions;
#endif

	return 0;
}

static int
rops_destroy_vhost_ws(struct lws_vhost *vh)
{
#ifdef LWS_WITH_PLUGINS
#if !defined(LWS_WITHOUT_EXTENSIONS)
	if (vh->context->plugin_extension_count)
		lws_free((void *)vh->ws.extensions);
#endif
#endif

	return 0;
}

#if defined(LWS_WITH_HTTP_PROXY)
static int
ws_destroy_proxy_buf(struct lws_dll2 *d, void *user)
{
	lws_free(d);

	return 0;
}
#endif

static int
rops_destroy_role_ws(struct lws *wsi)
{
	/* the role can be set before wsi->ws is allocated (OOM at upgrade) */
	if (!wsi->ws)
		return 0;
#if defined(LWS_WITH_HTTP_PROXY)
	lws_dll2_foreach_safe(&wsi->ws->proxy_owner, NULL, ws_destroy_proxy_buf);
#endif

	lws_free_set_NULL(wsi->ws);

	return 0;
}

static int
rops_issue_keepalive_ws(struct lws *wsi, int isvalid)
{
	uint64_t us;


	if (isvalid) {
		lwsl_wsi_info(wsi, "confirming validity");
		_lws_validity_confirmed_role(wsi);
	} else {
		/*
		 * Once a close has begun, the CLOSE we send (ours, or our
		 * answer to the peer's) is kept where the ping payload goes,
		 * and nothing but that CLOSE may go out: no validity ping
		 */
		if (lwsi_close(wsi) != LCS_NONE)
			return 0;

		us = (uint64_t)lws_wsi_now(wsi);
		memcpy(&wsi->ws->ping_payload_buf[LWS_PRE], &us, 8);
		wsi->ws->send_check_ping = 1;
		lwsl_wsi_info(wsi, "requesting send ping on ws");

		lws_callback_on_writable(wsi);
	}

	return 0;
}

/*
 * What IO buffered of our last write has all gone: whatever frame that was
 * the start of has been sent as far as it was given to us, and the next
 * write starts a new one
 */
static int
rops_tx_drained_ws(struct lws *wsi)
{
	if (wsi->ws)
		wsi->ws->inside_frame = 0;

	return 0;
}

static const lws_rops_t rops_table_ws[] = {
	/*  1 */ { .init_vhost		    = rops_init_vhost_ws },
	/*  2 */ { .destroy_vhost	    = rops_destroy_vhost_ws },
	/*  3 */ { .service_flag_pending    = rops_service_flag_pending_ws },
	/*  4 */ { .rx_done		    = rops_rx_done_ws },
	/*  5 */ { .handle_POLLOUT	    = rops_handle_POLLOUT_ws },
	/*  6 */ { .callback_on_writable    = rops_callback_on_writable_ws },
	/*  7 */ { .write_role_protocol	    = rops_write_role_protocol_ws },
	/*  8 */ { .close_via_role_protocol = rops_close_via_role_protocol_ws },
	/*  9 */ { .close_role		    = rops_close_role_ws },
	/* 10 */ { .close_kill_connection   = rops_close_kill_connection_ws },
	/* 11 */ { .destroy_role	    = rops_destroy_role_ws },
	/* 12 */ { .issue_keepalive	    = rops_issue_keepalive_ws },
	/* 13 */ { .tx_credit		    = rops_tx_credit_ws },
	/* 14 */ { .rx			    = rops_rx_ws },
	/* 15 */ { .rx_policy		    = rops_rx_policy_ws },
	/* 16 */ { .tx_drained		    = rops_tx_drained_ws },
};

const struct lws_role_ops role_ops_ws = {
	/* role name */			"ws",
	/* alpn id */			NULL,

	/* rops_table */		rops_table_ws,
	/* rops_idx */			{
	  /* LWS_ROPS_check_upgrades */
	  /* LWS_ROPS_pt_init_destroy */		0x00, 0x00,
	  /* LWS_ROPS_init_vhost */
	  /* LWS_ROPS_destroy_vhost */			0x01, 0x02,
	  /* LWS_ROPS_service_flag_pending */
	  /* LWS_ROPS_handle_POLLIN */			0x03, 0x00,
	  /* LWS_ROPS_handle_POLLOUT */
	  /* LWS_ROPS_perform_user_POLLOUT */		0x05, 0x00,
	  /* LWS_ROPS_callback_on_writable */
	  /* LWS_ROPS_tx_credit */			0x06, 0x0D,
	  /* LWS_ROPS_write_role_protocol */
	  /* LWS_ROPS_encapsulation_parent */		0x07, 0x00,
	  /* LWS_ROPS_alpn_negotiated */
	  /* LWS_ROPS_close_via_role_protocol */	0x00, 0x08,
	  /* LWS_ROPS_close_role */
	  /* LWS_ROPS_close_kill_connection */		0x09, 0x0A,
	  /* LWS_ROPS_destroy_role */
	  /* LWS_ROPS_adoption_bind */			0x0B, 0x00,
	  /* LWS_ROPS_client_bind */
	  /* LWS_ROPS_issue_keepalive */		0x00, 0x0C,
	  /* LWS_ROPS_client_transport_up */
	  /* LWS_ROPS_rx */				0x00, 0x0E,
	  /* LWS_ROPS_rx_dgram */
	  /* LWS_ROPS_rx_policy */			0x00, 0x0F,
	  /* LWS_ROPS_rx_done */			0x04,
	  /* LWS_ROPS_tx */
	  /* LWS_ROPS_tx_sent */			0x00, 0x00,
	  /* LWS_ROPS_tx_drained */			0x10,
					},
	/* adoption_cb clnt, srv */	{ LWS_CALLBACK_SERVER_NEW_CLIENT_INSTANTIATED,
					  LWS_CALLBACK_SERVER_NEW_CLIENT_INSTANTIATED },
	/* rx_cb clnt, srv */		{ LWS_CALLBACK_CLIENT_RECEIVE,
					  LWS_CALLBACK_RECEIVE },
	/* writeable cb clnt, srv */	{ LWS_CALLBACK_CLIENT_WRITEABLE,
					  LWS_CALLBACK_SERVER_WRITEABLE },
	/* close cb clnt, srv */	{ LWS_CALLBACK_CLIENT_CLOSED,
					  LWS_CALLBACK_CLOSED },
	/* protocol_bind cb c, srv */	{ LWS_CALLBACK_WS_CLIENT_BIND_PROTOCOL,
					  LWS_CALLBACK_WS_SERVER_BIND_PROTOCOL },
	/* protocol_unbind cb c, srv */	{ LWS_CALLBACK_WS_CLIENT_DROP_PROTOCOL,
					  LWS_CALLBACK_WS_SERVER_DROP_PROTOCOL },
	/* file_handle */		0,
	/* child_stdio */		0,
};
