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

#include "private-lib-core.h"

/*
 * parsers.c: lws_ws_rx_sm() needs to be roughly kept in
 *   sync with changes here, esp related to ext draining
 *
 *
 * We return eithe LWS_HPI_RET_PLEASE_CLOSE_ME if we identified
 * a situation that requires the stream to close now, or
 * LWS_HPI_RET_HANDLED if we can continue okay.
 */

static lws_handling_result_t
_lws_ws_client_rx_payload_passthrough(struct lws *wsi, const uint8_t *buf,
				      size_t len)
{
	struct lws_ext_pm_deflate_rx_ebufs pmdrx;
	int n, m;
#if !defined(LWS_WITHOUT_EXTENSIONS)
	int lin;
#endif

	/*
	 * Once a close is under way nothing more reaches the user: the
	 * payload is not inflated, and no drain is left to come back for
	 * (staying on the drain list would keep the loop from waiting)
	 */
	if (lwsi_close(wsi) == LCS_RETURNED_CLOSE ||
	    lwsi_close(wsi) == LCS_WAITING_TO_SEND_CLOSE ||
	    lwsi_close(wsi) == LCS_AWAITING_CLOSE_ACK) {
		lws_remove_wsi_from_draining_ext_list(wsi);

		return LWS_HPI_RET_HANDLED;
	}

	pmdrx.eb_in.token = (uint8_t *)buf;
	pmdrx.eb_in.len = (int)len;

	/* for the non-pm-deflate case */

	pmdrx.eb_out = pmdrx.eb_in;

	do {
		n = PMDR_DID_NOTHING;

#if !defined(LWS_WITHOUT_EXTENSIONS)
		lin = pmdrx.eb_in.len;
		n = lws_ext_cb_active(wsi, LWS_EXT_CB_PAYLOAD_RX, &pmdrx, 0);
		if (n < 0) {
			lwsi_set_skt_unusable(wsi, 1);
			return LWS_HPI_RET_PLEASE_CLOSE_ME;
		}
		if (n == PMDR_DID_NOTHING)
			break;

		/*
		 * We only go round again for input the ext did not take yet:
		 * if it took none and gave nothing, it never will here.  What
		 * it holds is left to the drain.
		 */
		if (n == PMDR_HAS_PENDING && pmdrx.eb_in.len == lin &&
		    !pmdrx.eb_out.len) {
			lws_add_wsi_to_draining_ext_list(wsi);
			break;
		}

		/*
		 * We want the user callback done with the draining state set
		 * if the extension still has pending output, because
		 * lws_is_final_fragment() hides that it was final until the
		 * last chunk of the inflated message has been delivered
		 */
		if (n == PMDR_HAS_PENDING)
			lws_add_wsi_to_draining_ext_list(wsi);
		else
			lws_remove_wsi_from_draining_ext_list(wsi);
#endif

		if (wsi->ws->check_utf8 && !wsi->ws->defeat_check_utf8) {

			if (lws_check_utf8(&wsi->ws->utf8,
					   pmdrx.eb_out.token,
					   (unsigned int)pmdrx.eb_out.len)) {
				lws_close_reason(wsi,
					LWS_CLOSE_STATUS_INVALID_PAYLOAD,
					(uint8_t *)"bad utf8", 8);
				return LWS_HPI_RET_PLEASE_CLOSE_ME;
			}

			/*
			 * The message ends with this, partway through a
			 * character?  Then the app is not given this last of
			 * it, as lws_ws_client_rx_sm() does not give it.  Our
			 * caller took this payload off rx_packet_length
			 * already; what only the inflater knows the end of
			 * is left to the caller's check after us.
			 */
			if (!wsi->ws->rx_packet_length && wsi->ws->final &&
			    wsi->ws->utf8
#if !defined(LWS_WITHOUT_EXTENSIONS)
			    && (n == PMDR_EMPTY_FINAL || n == PMDR_UNKNOWN ||
				n == PMDR_NOTHING_WE_SHOULD_DO)
#endif
			   ) {
				lws_close_reason(wsi,
					LWS_CLOSE_STATUS_INVALID_PAYLOAD,
					(uint8_t *)"partial utf8", 12);
				return LWS_HPI_RET_PLEASE_CLOSE_ME;
			}
		}

		if (n == PMDR_DID_NOTHING
#if !defined(LWS_WITHOUT_EXTENSIONS)
		    || n == PMDR_NOTHING_WE_SHOULD_DO
		    || n == PMDR_UNKNOWN
#endif
		)
			pmdrx.eb_in.len -= pmdrx.eb_out.len;

		m = wsi->a.protocol->callback(wsi, LWS_CALLBACK_CLIENT_RECEIVE,
					    wsi->user_space, pmdrx.eb_out.token,
					    (unsigned int)pmdrx.eb_out.len);

		wsi->ws->first_fragment = 0;

		if (m)
			return LWS_HPI_RET_PLEASE_CLOSE_ME;

	} while (pmdrx.eb_in.len);

	return LWS_HPI_RET_HANDLED;
}

lws_handling_result_t
lws_ws_client_rx_parser_block(struct lws *wsi, const uint8_t **buf, size_t *len)
{
	lws_handling_result_t hpr = LWS_HPI_RET_HANDLED;
	const uint8_t *bufin = *buf;
#if !defined(LWS_WITHOUT_EXTENSIONS)
	int drains = LWS_WS_RX_EXT_DRAIN_BUDGET;
#endif
	size_t chunk_len;

	while (*len) {

		/*
		 * After the peer's CLOSE nothing it sends means anything: an
		 * h2 stream is given its DATA as it comes, and what follows
		 * the CLOSE in the same read would still be acted on
		 */
		if (lwsi_close(wsi) == LCS_RETURNED_CLOSE) {
			*buf += *len;
			*len = 0;

			return LWS_HPI_RET_HANDLED;
		}

		/*
		 * The user code may have asked us to stop accepting rx, eg,
		 * from inside the RECEIVE callback we just returned from...
		 * cache what is left and stop delivering it to him.
		 */

		if (lws_is_flowcontrolled(wsi)) {
			lwsl_wsi_info(wsi, "doing rxflow, caching %d",
					   (int)*len);

			if (lws_rxflow_cache(wsi, (unsigned char *)*buf, 0,
					     *len) == LWSRXFC_TRIMMED)
				/*
				 * What is left is already the head of our
				 * buflist, and has been trimmed to be just the
				 * part we did not use... so we must report we
				 * consumed nothing of it.
				 */
				*buf = bufin;
			else
				/* it's cached now, so we "consumed" it */
				*buf += *len;

			*len = 0;

			return LWS_HPI_RET_HANDLED;
		}

#if !defined(LWS_WITHOUT_EXTENSIONS)
		/*
		 * The rx ext (eg, permessage-deflate) may still owe us output
		 * from input we already gave it, and it must all come out
		 * before we may look at any more input... draining consumes no
		 * input byte, which is the invariant lws_ws_client_rx_sm()
		 * asserts on entry when the drain flag is set.
		 */

		if (wsi->ws->rx_draining_ext) {
			if (!drains--)
				/*
				 * We already did our share of draining for
				 * this service slot... we are still on the
				 * pt's rx_draining_ext_list, so the faked
				 * POLLIN from rops_service_flag_pending_ws()
				 * brings us straight back, and the input we
				 * did not consume goes on the wsi buflist.
				 */
				return LWS_HPI_RET_HANDLED;

			hpr = lws_ws_client_rx_sm(wsi, 0);
			if (hpr != LWS_HPI_RET_HANDLED)
				return hpr;

			continue;
		}
#endif

		/*
		 * We can process headers and control frames byte-by-byte
		 * using the original state machine.
		 */
		if (wsi->lws_rx_parse_state != LWS_RXPS_WS_FRAME_PAYLOAD ||
		    (wsi->ws->opcode & 8)) {
			hpr = lws_ws_client_rx_sm(wsi, *(*buf));
			if (hpr != LWS_HPI_RET_HANDLED)
				return hpr;

			(*buf)++;
			(*len)--;
			continue;
		}

		/*
		 * We are in a payload state. We can process a block of
		 * payload directly from the input buffer.
		 */

		chunk_len = *len;
		if (chunk_len > wsi->ws->rx_packet_length)
			chunk_len = (size_t)wsi->ws->rx_packet_length;

		if (chunk_len) {
			wsi->ws->rx_packet_length -= chunk_len;

			hpr = _lws_ws_client_rx_payload_passthrough(wsi, *buf,
								    chunk_len);
			if (hpr != LWS_HPI_RET_HANDLED)
				return hpr;

			*buf += chunk_len;
			*len -= chunk_len;
		}

		/*
		 * If we finished the frame, go back to parsing headers
		 */
		if (wsi->ws->rx_packet_length == 0) {
			wsi->lws_rx_parse_state = LWS_RXPS_NEW;

			if (wsi->ws->final &&
			    wsi->ws->check_utf8 && !wsi->ws->defeat_check_utf8 &&
#if !defined(LWS_WITHOUT_EXTENSIONS)
			    /*
			     * The raw ws frame may be finished while the
			     * message is not, ie, the rest of it is still
			     * inside the inflater... then a partial utf8
			     * character here is not the end of anything, the
			     * drain will complete it (and do this same check
			     * on the last chunk).  It's the same notion of
			     * "final" that lws_is_final_fragment() uses.
			     */
			    !wsi->ws->rx_draining_ext &&
#endif
			    wsi->ws->utf8) {
				lws_close_reason(wsi,
					LWS_CLOSE_STATUS_INVALID_PAYLOAD,
					(uint8_t *)"partial utf8", 12);

				return LWS_HPI_RET_PLEASE_CLOSE_ME;
			}
		}
	}

	return LWS_HPI_RET_HANDLED;
}

lws_handling_result_t
lws_ws_client_rx_sm(struct lws *wsi, unsigned char c)
{
	int callback_action = LWS_CALLBACK_CLIENT_RECEIVE;
	struct lws_ext_pm_deflate_rx_ebufs pmdrx;
	unsigned short close_code;
	unsigned char *pp;
	int handled, m, n;
#if !defined(LWS_WITHOUT_EXTENSIONS)
	int rx_draining_ext = 0, lin;
#endif

	pmdrx.eb_in.token = NULL;
	pmdrx.eb_in.len = 0;
	pmdrx.eb_out.token = NULL;
	pmdrx.eb_out.len = 0;

#if !defined(LWS_WITHOUT_EXTENSIONS)
	if (wsi->ws->rx_draining_ext) {
		assert(!c);

		lws_remove_wsi_from_draining_ext_list(wsi);
		rx_draining_ext = 1;
		lwsl_wsi_debug(wsi, "doing draining flow");

		goto drain_extension;
	}
#endif

	switch (wsi->lws_rx_parse_state) {
	case LWS_RXPS_NEW:
		/* control frames (PING) may interrupt checkable sequences */
		wsi->ws->defeat_check_utf8 = 0;

		switch (wsi->ws->ietf_spec_revision) {
		case 13:
			wsi->ws->opcode = c & 0xf;
			/* revisit if an extension wants them... */
			switch (wsi->ws->opcode) {
			case LWSWSOPC_TEXT_FRAME:
				wsi->ws->rsv_first_msg = (c & 0x70);
#if !defined(LWS_WITHOUT_EXTENSIONS)
				/*
				 * set the expectation that we will have to
				 * fake up the zlib trailer to the inflator for
				 * this frame
				 */
				wsi->ws->pmd_trailer_application = !!(c & 0x40);
#endif
				wsi->ws->continuation_possible = 1;
				wsi->ws->check_utf8 =
					!!lws_ws_rx_validates_utf8(wsi);
				wsi->ws->utf8 = 0;
				wsi->ws->first_fragment = 1;
				break;
			case LWSWSOPC_BINARY_FRAME:
				wsi->ws->rsv_first_msg = (c & 0x70);
#if !defined(LWS_WITHOUT_EXTENSIONS)
				/*
				 * set the expectation that we will have to
				 * fake up the zlib trailer to the inflator for
				 * this frame
				 */
				wsi->ws->pmd_trailer_application = !!(c & 0x40);
#endif
				wsi->ws->check_utf8 = 0;
				wsi->ws->continuation_possible = 1;
				wsi->ws->first_fragment = 1;
				break;
			case LWSWSOPC_CONTINUATION:
				if (!wsi->ws->continuation_possible) {
					lwsl_wsi_info(wsi, "disordered continuation");
					lws_close_reason(wsi,
						LWS_CLOSE_STATUS_PROTOCOL_ERR,
						(uint8_t *)"bad cont", 8);
					return LWS_HPI_RET_PLEASE_CLOSE_ME;
				}
				wsi->ws->first_fragment = 0;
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
				if (wsi->ws->allow_unknown_opcode)
					break;
				lwsl_wsi_info(wsi, "illegal opcode");
				lws_close_reason(wsi,
					LWS_CLOSE_STATUS_PROTOCOL_ERR,
					(uint8_t *)"bad opc", 7);
				return LWS_HPI_RET_PLEASE_CLOSE_ME;
			default:
				wsi->ws->defeat_check_utf8 = 1;
				break;
			}
			wsi->ws->rsv = (c & 0x70);
			if (!lws_ws_rsv_valid(wsi)) {
				lwsl_wsi_info(wsi, "illegal rsv bits set");
				lws_close_reason(wsi,
					LWS_CLOSE_STATUS_PROTOCOL_ERR,
					(uint8_t *)"rsv bits", 8);
				return LWS_HPI_RET_PLEASE_CLOSE_ME;
			}
			wsi->ws->final = !!((c >> 7) & 1);
			lwsl_wsi_ext(wsi, "    This RX frame Final %d",
				 wsi->ws->final);

			if (wsi->ws->owed_a_fin &&
			    (wsi->ws->opcode == LWSWSOPC_TEXT_FRAME ||
			     wsi->ws->opcode == LWSWSOPC_BINARY_FRAME)) {
				lwsl_wsi_info(wsi, "hey you owed us a FIN");
				lws_close_reason(wsi,
					LWS_CLOSE_STATUS_PROTOCOL_ERR,
					(uint8_t *)"bad fin", 7);
				return LWS_HPI_RET_PLEASE_CLOSE_ME;
			}
			if ((!(wsi->ws->opcode & 8)) && wsi->ws->final) {
				wsi->ws->continuation_possible = 0;
				wsi->ws->owed_a_fin = 0;
			}

			if ((wsi->ws->opcode & 8) && !wsi->ws->final) {
				lwsl_wsi_info(wsi, "control msg can't be fragmented");
				lws_close_reason(wsi,
					LWS_CLOSE_STATUS_PROTOCOL_ERR,
					(uint8_t *)"frag ctl", 8);
				return LWS_HPI_RET_PLEASE_CLOSE_ME;
			}
			if (!wsi->ws->final)
				wsi->ws->owed_a_fin = 1;

			switch (wsi->ws->opcode) {
			case LWSWSOPC_TEXT_FRAME:
			case LWSWSOPC_BINARY_FRAME:
				wsi->ws->frame_is_binary = wsi->ws->opcode ==
						 LWSWSOPC_BINARY_FRAME;
				break;
			}
			wsi->lws_rx_parse_state = LWS_RXPS_04_FRAME_HDR_LEN;
			break;

		default:
			lwsl_wsi_err(wsi, "unknown spec version %02d",
				 wsi->ws->ietf_spec_revision);
			break;
		}
		break;

	case LWS_RXPS_04_FRAME_HDR_LEN:

		wsi->ws->this_frame_masked = !!(c & 0x80);
		if (wsi->ws->this_frame_masked)
			goto server_cannot_mask;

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
			else {
				if (wsi->ws->rx_packet_length) {
					wsi->lws_rx_parse_state =
					LWS_RXPS_WS_FRAME_PAYLOAD;
				} else {
					wsi->lws_rx_parse_state = LWS_RXPS_NEW;
					goto spill;
				}
			}
			break;
		}
		break;

	case LWS_RXPS_04_FRAME_HDR_LEN16_2:
		wsi->ws->rx_packet_length = (size_t)((unsigned int)c << 8);
		wsi->lws_rx_parse_state = LWS_RXPS_04_FRAME_HDR_LEN16_1;
		break;

	case LWS_RXPS_04_FRAME_HDR_LEN16_1:
		wsi->ws->rx_packet_length |= c;
		if (wsi->ws->this_frame_masked)
			wsi->lws_rx_parse_state = LWS_RXPS_07_COLLECT_FRAME_KEY_1;
		else {
			if (wsi->ws->rx_packet_length)
				wsi->lws_rx_parse_state =
					LWS_RXPS_WS_FRAME_PAYLOAD;
			else {
				wsi->lws_rx_parse_state = LWS_RXPS_NEW;
				goto spill;
			}
		}
		break;

	case LWS_RXPS_04_FRAME_HDR_LEN64_8:
		if (c & 0x80) {
			lwsl_wsi_warn(wsi, "b63 of length must be zero");
			lws_close_reason(wsi, LWS_CLOSE_STATUS_PROTOCOL_ERR,
					 (uint8_t *)"bad len", 7);
			return LWS_HPI_RET_PLEASE_CLOSE_ME;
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
		lwsl_wsi_warn(wsi, "ws frame length exceeds size_t");
		lws_close_reason(wsi, LWS_CLOSE_STATUS_MESSAGE_TOO_LARGE,
				 (uint8_t *)"huge frame", 10);
		return LWS_HPI_RET_PLEASE_CLOSE_ME;
#endif
	case LWS_RXPS_04_FRAME_HDR_LEN64_1:
		wsi->ws->rx_packet_length |= (size_t)c;
		if (wsi->ws->rx_packet_length > LWS_WS_MAX_RX_FRAME_LEN) {
			lwsl_wsi_warn(wsi, "huge ws frame");
			lws_close_reason(wsi, LWS_CLOSE_STATUS_MESSAGE_TOO_LARGE,
					 (uint8_t *)"huge frame", 10);
			return LWS_HPI_RET_PLEASE_CLOSE_ME;
		}
		if (wsi->ws->this_frame_masked)
			wsi->lws_rx_parse_state =
					LWS_RXPS_07_COLLECT_FRAME_KEY_1;
		else {
			if (wsi->ws->rx_packet_length)
				wsi->lws_rx_parse_state =
					LWS_RXPS_WS_FRAME_PAYLOAD;
			else {
				wsi->lws_rx_parse_state = LWS_RXPS_NEW;
				goto spill;
			}
		}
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

		if (wsi->ws->rx_packet_length)
			wsi->lws_rx_parse_state =
					LWS_RXPS_WS_FRAME_PAYLOAD;
		else {
			wsi->lws_rx_parse_state = LWS_RXPS_NEW;
			goto spill;
		}
		break;

	case LWS_RXPS_WS_FRAME_PAYLOAD:

		assert(wsi->ws->rx_ubuf);
#if !defined(LWS_WITHOUT_EXTENSIONS)
		if (wsi->ws->rx_draining_ext)
			goto drain_extension;
#endif
		if (wsi->ws->this_frame_masked && !wsi->ws->all_zero_nonce)
			c ^= wsi->ws->mask[(wsi->ws->mask_idx++) & 3];

		/*
		 * unmask and collect the payload body in
		 * rx_ubuf_head + LWS_PRE
		 */

		wsi->ws->rx_ubuf[LWS_PRE + (wsi->ws->rx_ubuf_head++)] = c;

		if (--wsi->ws->rx_packet_length == 0) {
			/* spill because we have the whole frame */
			wsi->lws_rx_parse_state = LWS_RXPS_NEW;
			lwsl_wsi_debug(wsi, "spilling as we have the whole frame");
			goto spill;
		}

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

		lwsl_wsi_debug(wsi, "spilling as we filled our rx buffer");
spill:

		handled = 0;

		/*
		 * is this frame a control packet we should take care of at this
		 * layer?  If so service it and hide it from the user callback
		 */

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
				lwsl_wsi_parser(wsi, "seen server's close ack");
				return LWS_HPI_RET_PLEASE_CLOSE_ME;
			}

			/* he started the close: that's why it's ending */
			if (wsi->ws->rx_ubuf_head >= 2)
				lws_wsi_close_cause_set(wsi,
					"peer sent ws close, status",
					(pp[0] << 8) | pp[1]);
			else
				lws_wsi_close_cause_set(wsi,
					"peer sent ws close", 0);

			lwsl_wsi_parser(wsi, "client sees server close len = %d",
						 (int)wsi->ws->rx_ubuf_head);
			if (wsi->ws->rx_ubuf_head >= 2) {
				close_code = (unsigned short)((pp[0] << 8) | pp[1]);
				if (close_code < 1000 ||
				    close_code == 1004 ||
				    close_code == 1005 ||
				    close_code == 1006 ||
				    (close_code >= 1016 && close_code < 3000)
				) {
					pp[0] = (LWS_CLOSE_STATUS_PROTOCOL_ERR >> 8) & 0xff;
					pp[1] = LWS_CLOSE_STATUS_PROTOCOL_ERR & 0xff;
				}
			}
			wsi->ws->rx_ubuf_head = (uint32_t)
				lws_ws_peer_close_reason_check(wsi, pp,
						wsi->ws->rx_ubuf_head);
			if (user_callback_handle_rxflow(
					wsi->a.protocol->callback, wsi,
					LWS_CALLBACK_WS_PEER_INITIATED_CLOSE,
					wsi->user_space, pp,
					wsi->ws->rx_ubuf_head))
				return LWS_HPI_RET_PLEASE_CLOSE_ME;

			/* we are the responder: answer his close */
			lwsl_wsi_info(wsi, "scheduling return close as ack");
			if (lws_ws_answer_peer_close(wsi, pp,
						     wsi->ws->rx_ubuf_head))
				return LWS_HPI_RET_PLEASE_CLOSE_ME;
			wsi->ws->rx_ubuf_head = 0;
			handled = 1;
			break;

		case LWSWSOPC_PING:
			lwsl_wsi_info(wsi, "received %d byte ping, sending pong",
				  (int)wsi->ws->rx_ubuf_head);

			/* he set a close reason on this guy, ignore PING */
			if (wsi->ws->close_in_ping_buffer_len)
				goto ping_drop;

			if (wsi->ws->pong_pending_flag) {
				/*
				 * there is already a pending pong payload
				 * we should just log and drop
				 */
				lwsl_wsi_parser(wsi, "DROP PING since one pending");
				goto ping_drop;
			}

			/* control packets can only be < 128 bytes long */
			if (wsi->ws->rx_ubuf_head > 128 - 3) {
				lwsl_wsi_parser(wsi, "DROP PING payload too large");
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
			handled = 1;
			break;

		case LWSWSOPC_PONG:
			lwsl_wsi_info(wsi, "Received pong");
			lwsl_hexdump_wsi_debug(wsi, &wsi->ws->rx_ubuf[LWS_PRE],
				     wsi->ws->rx_ubuf_head);

			lws_validity_confirmed(wsi);
			/* issue it */
			callback_action = LWS_CALLBACK_CLIENT_RECEIVE_PONG;
			break;

		case LWSWSOPC_CONTINUATION:
		case LWSWSOPC_TEXT_FRAME:
		case LWSWSOPC_BINARY_FRAME:
			break;

		default:
			/* not handled or failed */
			lwsl_wsi_ext(wsi, "Unhandled ext opc 0x%x", wsi->ws->opcode);
			wsi->ws->rx_ubuf_head = 0;

			return LWS_HPI_RET_PLEASE_CLOSE_ME;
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
		if (handled)
			goto already_done;

		pmdrx.eb_in.token = &wsi->ws->rx_ubuf[LWS_PRE];
		pmdrx.eb_in.len = (int)wsi->ws->rx_ubuf_head;

		/* for the non-pm-deflate case */

		pmdrx.eb_out = pmdrx.eb_in;

		lwsl_wsi_debug(wsi, "starting disbursal of %d deframed rx",
				(int)wsi->ws->rx_ubuf_head);

#if !defined(LWS_WITHOUT_EXTENSIONS)
drain_extension:
#endif
		do {

		//	lwsl_wsi_notice("pmdrx.eb_in.len: %d",
		//		    (int)pmdrx.eb_in.len);

			/*
			 * Once a close is under way nothing more reaches the
			 * user, so there is nothing to inflate it for, and no
			 * drain to come back for: the drain entry took us off
			 * the list, a mid-message close must too
			 */
			if (lwsi_close(wsi) == LCS_RETURNED_CLOSE ||
			    lwsi_close(wsi) == LCS_WAITING_TO_SEND_CLOSE ||
			    lwsi_close(wsi) == LCS_AWAITING_CLOSE_ACK) {
				lws_remove_wsi_from_draining_ext_list(wsi);
				goto already_done;
			}

			n = PMDR_DID_NOTHING;

#if !defined(LWS_WITHOUT_EXTENSIONS)
			lwsl_wsi_ext(wsi, "+++ passing %d %p to ext",
				 pmdrx.eb_in.len, pmdrx.eb_in.token);

			lin = pmdrx.eb_in.len;
			n = lws_ext_cb_active(wsi, LWS_EXT_CB_PAYLOAD_RX,
					      &pmdrx, 0);
			lwsl_wsi_ext(wsi, "Ext RX returned %d", n);
			if (n < 0) {
				lwsi_set_skt_unusable(wsi, 1);
				return LWS_HPI_RET_PLEASE_CLOSE_ME;
			}
			if (n == PMDR_DID_NOTHING)
				/* ie, not PMDR_NOTHING_WE_SHOULD_DO */
				break;
#endif
			lwsl_wsi_ext(wsi, "post inflate ebuf in len %d / out len %d",
				    pmdrx.eb_in.len, pmdrx.eb_out.len);

#if !defined(LWS_WITHOUT_EXTENSIONS)
			if (rx_draining_ext && !pmdrx.eb_out.len) {
				lwsl_wsi_debug(wsi, "   --- ending drain on 0 read result");
				goto already_done;
			}

			if (n == PMDR_HAS_PENDING) {	/* 1 means stuff to drain */
				/* extension had more... main loop will come back */
				lwsl_wsi_ext(wsi, "adding to draining ext list");
				lws_add_wsi_to_draining_ext_list(wsi);
			} else {
				lwsl_wsi_ext(wsi, "removing from draining ext list");
				lws_remove_wsi_from_draining_ext_list(wsi);
			}
			rx_draining_ext = wsi->ws->rx_draining_ext;
#endif

			if (wsi->ws->check_utf8 && !wsi->ws->defeat_check_utf8) {

				if (lws_check_utf8(&wsi->ws->utf8,
						   pmdrx.eb_out.token,
						   (unsigned int)pmdrx.eb_out.len)) {
					lws_close_reason(wsi,
						LWS_CLOSE_STATUS_INVALID_PAYLOAD,
						(uint8_t *)"bad utf8", 8);
					goto utf8_fail;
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
					lwsl_wsi_info(wsi, "FINAL utf8 error");
					lws_close_reason(wsi,
						LWS_CLOSE_STATUS_INVALID_PAYLOAD,
						(uint8_t *)"partial utf8", 12);
utf8_fail:
					lwsl_wsi_info(wsi, "utf8 error");
					lwsl_hexdump_wsi_info(wsi, pmdrx.eb_out.token,
							  (unsigned int)pmdrx.eb_out.len);

					return LWS_HPI_RET_PLEASE_CLOSE_ME;
				}
			}

			if (pmdrx.eb_out.len < 0 &&
			    callback_action != LWS_CALLBACK_CLIENT_RECEIVE_PONG)
				goto already_done;

			if (!pmdrx.eb_out.token)
				goto already_done;

			pmdrx.eb_out.token[pmdrx.eb_out.len] = '\0';

			if (!wsi->a.protocol->callback)
				goto already_done;

			if (callback_action == LWS_CALLBACK_CLIENT_RECEIVE_PONG)
				lwsl_wsi_info(wsi, "Client doing pong callback");

#if !defined(LWS_WITHOUT_EXTENSIONS)
			if (n == PMDR_HAS_PENDING)
				/* extension had more... main loop will come back
				 * we want callback to be done with this set, if so,
				 * because lws_is_final() hides it was final until the
				 * last chunk
				 */
				lws_add_wsi_to_draining_ext_list(wsi);
			else
				lws_remove_wsi_from_draining_ext_list(wsi);
#endif

			/* if pmd not enabled, in == out */

			if (n == PMDR_DID_NOTHING
#if !defined(LWS_WITHOUT_EXTENSIONS)
			    || n == PMDR_NOTHING_WE_SHOULD_DO
			    || n == PMDR_UNKNOWN
#endif
			)
				pmdrx.eb_in.len -= pmdrx.eb_out.len;

			m = wsi->a.protocol->callback(wsi,
					(enum lws_callback_reasons)callback_action,
					wsi->user_space, pmdrx.eb_out.token,
					(unsigned int)pmdrx.eb_out.len);

			wsi->ws->first_fragment = 0;

			lwsl_wsi_debug(wsi, "bulk ws rx: inp used %d, output %d",
				    (int)wsi->ws->rx_ubuf_head,
				    (int)pmdrx.eb_out.len);

			/* if user code wants to close, let caller know */
			if (m)
				return LWS_HPI_RET_PLEASE_CLOSE_ME;

#if !defined(LWS_WITHOUT_EXTENSIONS)
			/*
			 * A drain gives one chunk per call, as on the server:
			 * the caller's budget counts calls, and the peer
			 * decides how many chunks its message inflates to
			 */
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
	default:
		lwsl_wsi_err(wsi, "client rx illegal state");
		return LWS_HPI_RET_PLEASE_CLOSE_ME;
	}

	return LWS_HPI_RET_HANDLED;

illegal_ctl_length:
	lwsl_wsi_warn(wsi, "Control frame asking for extended length is illegal");
	lws_close_reason(wsi, LWS_CLOSE_STATUS_PROTOCOL_ERR,
			 (uint8_t *)"ctl len", 7);

	return LWS_HPI_RET_PLEASE_CLOSE_ME;

server_cannot_mask:
	lws_close_reason(wsi,
			LWS_CLOSE_STATUS_PROTOCOL_ERR,
			(uint8_t *)"srv mask", 8);

	lwsl_wsi_warn(wsi, "Server must not mask");

	/* kill the connection */
	return LWS_HPI_RET_PLEASE_CLOSE_ME;
}


