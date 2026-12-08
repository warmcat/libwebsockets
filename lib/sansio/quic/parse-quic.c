/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2026 Andy Green <andy@warmcat.com>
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
#include "sansio/quic/private-lib-roles-quic.h"

/*
 * Safely parse a QUIC Variable-Length Integer (RFC 9000, Section 16).
 * Returns the number of bytes consumed (1, 2, 4, or 8), or 0 if the buffer
 * is too small (truncated). The parsed value is written to *val.
 */
size_t
lws_quic_parse_varint(const uint8_t *buf, size_t len, uint64_t *val)
{
	uint8_t type;

	if (len < 1)
		return 0;

	type = buf[0] >> 6;
	switch (type) {
	case 0:
		*val = buf[0] & 0x3f;
		return 1;
	case 1:
		if (len < 2) return 0;
		*val = ((uint64_t)(buf[0] & 0x3f) << 8) | buf[1];
		return 2;
	case 2:
		if (len < 4) return 0;
		*val = ((uint64_t)(buf[0] & 0x3f) << 24) |
		       ((uint64_t)buf[1] << 16) |
		       ((uint64_t)buf[2] << 8) | buf[3];
		return 4;
	case 3:
		if (len < 8) return 0;
		*val = ((uint64_t)(buf[0] & 0x3f) << 56) |
		       ((uint64_t)buf[1] << 48) |
		       ((uint64_t)buf[2] << 40) |
		       ((uint64_t)buf[3] << 32) |
		       ((uint64_t)buf[4] << 24) |
		       ((uint64_t)buf[5] << 16) |
		       ((uint64_t)buf[6] << 8) | buf[7];
		return 8;
	}
	return 0;
}

/*
 * A long header's packet type, as v1 numbers them (LWS_QUIC_PT_*): v2 numbers
 * them one on (RFC 9369 3.2).  pkt must have its first 5 bytes.  Versions we
 * don't know are taken as v1 numbers them.
 */
uint8_t
lws_quic_lh_type(const uint8_t *pkt)
{
	uint8_t type = (uint8_t)((pkt[0] >> 4) & 3);

	if (lws_ser_ru32be(pkt + 1) == LWS_QUIC_VERSION_2)
		type = (uint8_t)((type + 3) & 3);

	return type;
}

/* the type bits of a long header's first byte, for a packet type in version */
uint8_t
lws_quic_lh_type_bits(uint32_t version, uint8_t type)
{
	if (version == LWS_QUIC_VERSION_2)
		type = (uint8_t)((type + 1) & 3);

	return (uint8_t)(type << 4);
}

/*
 * Does this ClientHello offer us version in its QUIC transport parameters'
 * version_information (RFC 9368 3)?  msg is the whole handshake message,
 * its 4-byte header first.  The ClientHello is the peer's: everything in it
 * is bounded against what came, and anything that doesn't fit is no offer.
 */
int
lws_quic_client_hello_offers(const uint8_t *msg, size_t len, uint32_t version)
{
	size_t pos = 4, end, ext_end, tp_end, c;
	uint64_t id, vlen;
	uint16_t et, el;

	if (len < 4 || msg[0] != 1 /* client_hello */)
		return 0;
	end = 4 + (((size_t)msg[1] << 16) | ((size_t)msg[2] << 8) | msg[3]);
	if (end > len)
		return 0;

	/* legacy_version and random */
	pos += 2 + 32;
	/* legacy_session_id <0..32> */
	if (pos + 1 > end)
		return 0;
	pos += 1 + (size_t)msg[pos];
	/* cipher_suites <2..2^16-2> */
	if (pos + 2 > end)
		return 0;
	pos += 2 + (size_t)lws_ser_ru16be(msg + pos);
	/* legacy_compression_methods <1..2^8-1> */
	if (pos + 1 > end)
		return 0;
	pos += 1 + (size_t)msg[pos];
	/* extensions <8..2^16-1> */
	if (pos + 2 > end)
		return 0;
	ext_end = pos + 2 + (size_t)lws_ser_ru16be(msg + pos);
	pos += 2;
	if (ext_end > end)
		return 0;

	while (pos + 4 <= ext_end) {
		et = lws_ser_ru16be(msg + pos);
		el = lws_ser_ru16be(msg + pos + 2);
		pos += 4;
		if (el > ext_end - pos)
			return 0;

		if (et != 0x39 /* quic_transport_parameters */) {
			pos += el;
			continue;
		}

		tp_end = pos + el;
		while (pos < tp_end) {
			c = lws_quic_parse_varint(msg + pos, tp_end - pos, &id);
			if (!c)
				return 0;
			pos += c;
			c = lws_quic_parse_varint(msg + pos, tp_end - pos,
						  &vlen);
			if (!c || vlen > tp_end - pos - c)
				return 0;
			pos += c;

			if (id == 0x11 /* version_information */) {
				size_t o;

				if (vlen < 4 || vlen % 4)
					return 0;
				/* past the Chosen Version, what it offers */
				for (o = 4; o < vlen; o += 4)
					if (lws_ser_ru32be(msg + pos + o) ==
								version)
						return 1;
				return 0;
			}
			pos += (size_t)vlen;
		}

		return 0;
	}

	return 0;
}

/*
 * Calculates the exact offset of the Packet Number field and the payload length.
 * Returns the offset in bytes, or 0 if the packet is malformed/truncated.
 */
size_t
lws_quic_get_pn_offset(const uint8_t *buf, size_t len, size_t *payload_len, size_t dcid_len)
{
	size_t pos = 1;
	uint64_t token_len, p_len;
	size_t consumed;
	uint8_t type, scid_len;

	if (len < 6)
		return 0;

	if (!(buf[0] & 0x80)) {
		/* Short Header: pn_offset immediately follows the 1-byte header + DCID */
		if (len < 1 + dcid_len) return 0;
		*payload_len = len - (1 + dcid_len);
		return 1 + dcid_len;
	}

	/* Long Header (Form = 1) */
	type = lws_quic_lh_type(buf);

	/* Skip Version (4 bytes) */
	pos += 4;

	/* DCID */
	dcid_len = buf[pos++];
	if (pos + dcid_len > len) return 0;
	pos += dcid_len;

	/* SCID */
	if (pos >= len) return 0;
	scid_len = buf[pos++];
	if (pos + scid_len > len) return 0;
	pos += scid_len;

	if (type == LWS_QUIC_PT_INITIAL) {
		consumed = lws_quic_parse_varint(&buf[pos], len - pos, &token_len);
		if (!consumed) return 0;
		pos += consumed;
		if (token_len > len - pos) return 0;
		pos += (size_t)token_len;
	}

	/* Length field (covers Packet Number + Payload) */
	consumed = lws_quic_parse_varint(&buf[pos], len - pos, &p_len);
	if (!consumed) return 0;
	pos += consumed;

	if (p_len > len - pos) return 0; /* Packet is truncated based on stated length */

	*payload_len = (size_t)p_len;
	return pos; /* This is the exact offset where the Packet Number begins */
}

/*
 * Serialize a value into a QUIC Variable-Length Integer.
 * Returns the number of bytes written, or 0 if the buffer is too small.
 */
size_t
lws_quic_write_varint(uint8_t *buf, size_t len, uint64_t val)
{
	if (val <= 0x3f) {
		if (len < 1) return 0;
		buf[0] = (uint8_t)val;
		return 1;
	}
	if (val <= 0x3fff) {
		if (len < 2) return 0;
		buf[0] = 0x40 | (uint8_t)(val >> 8);
		buf[1] = (uint8_t)(val);
		return 2;
	}
	if (val <= 0x3fffffff) {
		if (len < 4) return 0;
		buf[0] = 0x80 | (uint8_t)(val >> 24);
		buf[1] = (uint8_t)(val >> 16);
		buf[2] = (uint8_t)(val >> 8);
		buf[3] = (uint8_t)(val);
		return 4;
	}
	if (val <= 0x3fffffffffffffffULL) {
		if (len < 8) return 0;
		buf[0] = 0xc0 | (uint8_t)(val >> 56);
		buf[1] = (uint8_t)(val >> 48);
		buf[2] = (uint8_t)(val >> 40);
		buf[3] = (uint8_t)(val >> 32);
		buf[4] = (uint8_t)(val >> 24);
		buf[5] = (uint8_t)(val >> 16);
		buf[6] = (uint8_t)(val >> 8);
		buf[7] = (uint8_t)(val);
		return 8;
	}
	return 0; /* Value too large for QUIC varint */
}

/*
 * Release the charge for out-of-order data we stop holding, whether because
 * it was delivered, trimmed or discarded.  nwsi may have been swapped by an
 * ALPN migration during delivery, so the netconn is looked up fresh.
 */
static void
lws_quic_rx_held_uncharge(struct lws *nwsi, struct lws_quic_rx_held *h,
			  int is_crypto, size_t bytes)
{
	struct lws_quic_netconn *qn = nwsi ? nwsi->quic.qn : NULL;

	h->charged -= bytes > h->charged ? h->charged : bytes;

	if (!is_crypto && qn)
		qn->rx_stream_buffered -= bytes > qn->rx_stream_buffered ?
						qn->rx_stream_buffered : bytes;
}

/* Free the chunk at the head of the held vector, delivered or stale */
static void
lws_quic_rx_held_pop(struct lws *nwsi, struct lws_quic_rx_held *h,
		     int is_crypto)
{
	struct lws_quic_rx_chunk *c = h->v[h->head];

	lws_quic_rx_held_uncharge(nwsi, h, is_crypto,
				  c->len + LWS_QUIC_RX_CHUNK_OVERHEAD);
	lws_free(c);

	if (++h->head == h->count)
		h->head = h->count = 0;
}

/*
 * Free everything held.  The caller settles any connection-level charge
 * (rx_stream_buffered) itself, since the netconn may be going too.
 */
void
lws_quic_rx_held_destroy(struct lws_quic_rx_held *h)
{
	uint32_t n;

	for (n = h->head; n < h->count; n++)
		lws_free(h->v[n]);

	lws_free(h->v);
	memset(h, 0, sizeof(*h));
}

/*
 * Index of the first held chunk starting after offset.  The chunks are
 * disjoint and sorted, so the one before that index is the only one that can
 * contain offset.
 */
static uint32_t
lws_quic_rx_held_after(const struct lws_quic_rx_held *h, uint64_t offset)
{
	uint32_t lo = h->head, hi = h->count;

	while (lo < hi) {
		uint32_t mid = lo + ((hi - lo) / 2);

		if (h->v[mid]->offset <= offset)
			lo = mid + 1;
		else
			hi = mid;
	}

	return lo;
}

/*
 * Hold a chunk lying beyond the next offset we can deliver, until the gap in
 * front of it fills.
 *
 * What we hold already is cut out of it: only the held chunk before it can
 * overlap its head, and only the first one starting inside it and running
 * past its end can overlap its tail.  Held chunks lying wholly inside it are
 * replaced by it, and it is merged with a small neighbour it touches, so the
 * held set stays disjoint and sorted, and tiny frames in sequence behind one
 * gap become one chunk.
 *
 * The charge for a chunk is its length plus LWS_QUIC_RX_CHUNK_OVERHEAD, so the
 * budgets bound what the chunks really cost, whatever size the peer slices
 * the data into.  A peer holding more than that, or more chunks than it has
 * paid for in data (RFC 9000 21.7), has the connection closed.
 *
 * If it's within the budgets but there's no heap to hold it, the packet
 * carrying it isn't acknowledged, as if it never came: the peer finds it lost
 * and sends the data again, and its congestion control slows it meanwhile.
 *
 * Returns 0 if held, already held or left for the peer to send again, or -1 if
 * the connection is closing.
 */
static int
lws_quic_rx_hold(struct lws *nwsi, struct lws_quic_stream *qs,
		 struct lws_quic_rx_held *h, int is_crypto, uint64_t offset,
		 const uint8_t *buf, size_t len)
{
	struct lws_quic_netconn *qn = nwsi->quic.qn;
	struct lws_quic_rx_chunk *c, *prev = NULL, *next = NULL;
	size_t freed = 0, total, charged, conn = 0;
	uint32_t i, j, n, live, cap;
	uint8_t *p;

	i = lws_quic_rx_held_after(h, offset);

	if (i > h->head) {
		uint64_t pend = h->v[i - 1]->offset + h->v[i - 1]->len;

		if (pend >= offset + len)
			return 0; /* we hold all of it already */

		if (pend > offset) {
			size_t ov = (size_t)(pend - offset);

			buf += ov;
			offset += ov;
			len -= ov;
		}

		if (pend == offset &&
		    h->v[i - 1]->len + len <= LWS_QUIC_RX_CHUNK_MERGE)
			prev = h->v[--i];
	}

	/* held chunks from i start at or after offset now */

	for (j = i + (prev ? 1u : 0u); j < h->count &&
			h->v[j]->offset + h->v[j]->len <= offset + len; j++)
		; /* wholly inside the new chunk, it replaces them */

	if (j < h->count && h->v[j]->offset < offset + len) {
		/* this one has the rest of our tail already */
		len = (size_t)(h->v[j]->offset - offset);
		if (!len)
			return 0;
	}

	total = len + (prev ? prev->len : 0);

	if (j < h->count && h->v[j]->offset == offset + len &&
	    total + h->v[j]->len <= LWS_QUIC_RX_CHUNK_MERGE) {
		next = h->v[j++];
		total += next->len;
	}

	/* [i, j) goes, one chunk of total bytes comes */

	for (n = i; n < j; n++)
		freed += h->v[n]->len + LWS_QUIC_RX_CHUNK_OVERHEAD;

	live = h->count - h->head - (j - i) + 1;
	charged = (h->charged > freed ? h->charged - freed : 0) +
					total + LWS_QUIC_RX_CHUNK_OVERHEAD;

	if (is_crypto) {
		cap = LWS_QUIC_RX_CRYPTO_CHUNKS_MAX;
		if (live > cap || charged > LWS_QUIC_CRYPTO_RX_MAX) {
			lwsl_wsi_notice(nwsi, "QUIC RX: CRYPTO reassembly buffer exceeded");
			lws_quic_enter_closing_state(nwsi,
				LWS_QUIC_ERR_CRYPTO_BUFFER_EXCEEDED, 0, 0);
			return -1;
		}
	} else {
		/*
		 * The flow control window bounds the data, the same again
		 * is allowed for the chunks' overhead: a peer sending frames
		 * at least as big as the overhead never meets it
		 */
		uint64_t scap = qs->rx_window_size ? qs->rx_window_size :
						LWS_QUIC_DEFAULT_WINDOW,
			 ccap = qn && qn->rx_window_size ? qn->rx_window_size :
						LWS_QUIC_DEFAULT_WINDOW;

		if (qn)
			conn = (qn->rx_stream_buffered > freed ?
					qn->rx_stream_buffered - freed : 0) +
					total + LWS_QUIC_RX_CHUNK_OVERHEAD;

		if ((uint64_t)charged > 2 * scap || (uint64_t)conn > 2 * ccap) {
			lwsl_wsi_notice(nwsi, "QUIC RX: buffered out-of-order stream data exceeds window");
			lws_quic_enter_closing_state(nwsi,
				LWS_QUIC_ERR_FLOW_CONTROL_ERROR, 0, 0);
			return -1;
		}

		cap = LWS_QUIC_RX_CHUNKS_MAX;
		if (live > cap || live > LWS_QUIC_RX_CHUNKS_FREE +
				   charged / LWS_QUIC_RX_CHUNK_FRAG_UNIT) {
			lwsl_wsi_notice(nwsi, "QUIC RX: stream data too fragmented to hold (%u chunks)",
					(unsigned int)live);
			lws_quic_enter_closing_state(nwsi,
				LWS_QUIC_ERR_INTERNAL_ERROR, 0, 0);
			return -1;
		}
	}

	if (i == j && h->count == h->alloc) {
		/* we need one more slot in the vector */
		if (h->head) {
			memmove(h->v, &h->v[h->head],
				(h->count - h->head) * sizeof(*h->v));
			h->count -= h->head;
			i -= h->head;
			j -= h->head;
			h->head = 0;
		} else {
			struct lws_quic_rx_chunk **nv;
			uint32_t na = h->alloc ? h->alloc * 2 : 8;

			if (na > cap)
				na = cap;
			nv = lws_realloc(h->v, na * sizeof(*h->v),
					 "quic rx held");
			if (!nv)
				goto oom;
			h->v = nv;
			h->alloc = na;
		}
	}

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	/* as if there was no heap for the chunk */
	if (!is_crypto && lws_fi(&nwsi->fic, "quic_rx_hold_oom"))
		goto oom;
#endif

	c = lws_malloc(sizeof(*c) + total, "quic rx chunk");
	if (!c)
		goto oom;

	c->offset = prev ? prev->offset : offset;
	c->len = total;
	c->data = (uint8_t *)&c[1];
	p = c->data;
	if (prev) {
		memcpy(p, prev->data, prev->len);
		p += prev->len;
	}
	memcpy(p, buf, len);
	p += len;
	if (next)
		memcpy(p, next->data, next->len);

	for (n = i; n < j; n++)
		lws_free(h->v[n]);

	memmove(&h->v[i + 1], &h->v[j], (h->count - j) * sizeof(*h->v));
	h->v[i] = c;
	h->count = h->count - (j - i) + 1;

	h->charged = charged;
	if (!is_crypto && qn)
		qn->rx_stream_buffered = conn;

	return 0;

oom:
	/*
	 * The packet carrying it isn't acknowledged yet: when its frames are
	 * all parsed, it's taken out of what we will acknowledge, so the peer
	 * sends what it carried again.  What else it carried, that we did
	 * take, comes again too, which the peer may do at any time anyway.
	 */
	lwsl_wsi_notice(nwsi, "QUIC RX: no heap to hold %u B out of order, "
			"leaving it for the peer to send again",
			(unsigned int)len);
	if (qn)
		qn->rx_pkt_unacked = 1;

	return 0;
}

/*
 * Deliver a chunk of in-order stream data to a non-h3 protocol callback.
 *
 * Returns 0 if the stream is still there and wants more, nonzero if the
 * caller must stop touching wsi_child / qs: either the callback returned
 * nonzero (the lws way to ask for the stream to be closed, honoured after
 * this rx pass completes via close_after_rx) or the callback closed the
 * stream itself synchronously, in which case qs and any buffered chunks
 * are already freed.
 */
static int
lws_quic_rx_deliver_protocol(struct lws *nwsi, struct lws *wsi_child,
			     struct lws_quic_stream *qs, uint8_t *buf,
			     size_t len)
{
	enum lws_callback_reasons reason =
		wsi_child->role_ops->rx_cb[lwsi_role_server(wsi_child)] ?
		(enum lws_callback_reasons)wsi_child->role_ops->rx_cb[lwsi_role_server(wsi_child)] :
		(lwsi_role_client(wsi_child) ?
		 LWS_CALLBACK_QT_CLIENT_RECEIVE : LWS_CALLBACK_QT_SERVER_RECEIVE);
	uint64_t sid = qs->stream_id;
	int n;

	n = wsi_child->a.protocol->callback(wsi_child, reason,
					    wsi_child->user_space, buf, len);

	/*
	 * Re-validate the stream before dereferencing anything under it: the
	 * child list is the only thing that survives a synchronous close.
	 */
	if (lws_quic_stream_find(nwsi, sid) != wsi_child)
		return 1;

	if (n) {
		lwsl_wsi_info(wsi_child, "QUIC RX: protocol asked to close stream");
		qs->close_after_rx = 1;
		qs->abandon = 1;
		return 1;
	}

	/* the protocol had all of it */
	lws_quic_rx_consumed(wsi_child, len, len);

	return 0;
}

#if defined(LWS_ROLE_H3)
/*
 * Is the stream's data h3 frames?  An h3 stream's is, and so is a ws stream
 * upgraded from one (RFC 9220), whose DATA frames carry the ws connection
 */
static int
lws_quic_stream_is_h3(const struct lws *wsi_child)
{
	if (wsi_child->role_ops == &role_ops_h3)
		return 1;

#if defined(LWS_ROLE_WS)
	return lwsi_role_ws(wsi_child) && wsi_child->h23_stream_carries_ws;
#else
	return 0;
#endif
}

/*
 * h3 returned nonzero for what we handed it on a stream.  That means either
 * the h3 layer closed the stream (or whole connection) itself, or the
 * http-level callback refused the data and wants the stream closed, the same
 * as the raw-protocol case above: it must be honoured via
 * close_after_rx, not just dropped, or an SS returning DISCONNECT_ME from
 * its rx on an h3 stream never sees DISCONNECTED.
 */
int
lws_quic_rx_h3_wants_close(struct lws *nwsi, struct lws *wsi_child,
			   struct lws_quic_stream *qs, uint64_t sid)
{
	if (!qs || lws_quic_stream_find(nwsi, sid) != wsi_child)
		/* already gone */
		return 1;

	if (nwsi->quic.qn && nwsi->quic.qn->is_closing)
		/*
		 * h3 took the whole connection down (eg, H3_MESSAGE_ERROR):
		 * a stream-level RESET / STOP_SENDING queued now would go
		 * out ahead of the CONNECTION_CLOSE and hide its error code
		 */
		return 1;

	lwsl_wsi_info(wsi_child, "QUIC RX: h3 asked to close stream");
	qs->close_after_rx = 1;
	qs->abandon = 1;

	return 1;
}

/*
 * Deliver in-order stream data to h3
 */
static int
lws_quic_rx_deliver_h3(struct lws *nwsi, struct lws *wsi_child,
		       struct lws_quic_stream *qs, const uint8_t *buf,
		       size_t len)
{
	uint64_t sid = qs ? qs->stream_id : 0;

	if (!lws_h3_rx_stream_data(wsi_child, buf, len))
		return 0;

	return lws_quic_rx_h3_wants_close(nwsi, wsi_child, qs, sid);
}

#if defined(LWS_WITH_SERVER)
/*
 * The peer's FIN came after all it sent on a server request stream, and that
 * has all been through h3 now: it may be what ends the request body
 */
static int
lws_quic_rx_fin_h3_server(struct lws *nwsi, struct lws *wsi_child,
			  struct lws_quic_stream *qs)
{
	uint64_t sid = qs->stream_id;

	if (!lws_h3_rx_fin_server(wsi_child))
		return 0;

	return lws_quic_rx_h3_wants_close(nwsi, wsi_child, qs, sid);
}
#endif

/*
 * The peer's FIN came after all it sent on an h3 request stream.  Once that
 * has all been through h3, the client's transaction is complete, and the
 * server's request body may end with it.  If the stream is blocked waiting
 * for qpack inserts, what it sent is still held: h3 does this when it has
 * processed it.  Nonzero means the wsi is gone or going.
 */
int
lws_quic_rx_fin_h3(struct lws *nwsi, struct lws *wsi_child,
		   struct lws_quic_stream *qs)
{
	if (lws_h3_rx_fin_deferred(wsi_child))
		return 0;

	if (lwsi_role_client(wsi_child)) {
#if defined(LWS_WITH_CLIENT)
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
		/*
		 * As if what came after the response broke the connection: it
		 * is still closing when the app hears the response
		 */
		if (lws_fi(&wsi_child->fic, "h3_conn_close_on_reply"))
			lws_quic_enter_closing_state(nwsi, LWS_H3_INTERNAL_ERROR,
						     0, 1);
#endif
		wsi_child->client_mux_substream = 1;
		if (lws_http_transaction_completed_client(wsi_child))
			lwsl_info("Transaction completed and wsi closed\n");
		else {
			lwsl_wsi_info(wsi_child, "Transaction completed! "
					         "Closing QUIC stream WSI");
			lws_close_free_wsi(wsi_child, LWS_CLOSE_STATUS_NOSTATUS,
					   "quic client stream fin");
		}

		return 1;
#endif
	}

#if defined(LWS_WITH_CLIENT)
	wsi_child->client_mux_substream = 0;
#endif
#if defined(LWS_WITH_SERVER)
	return lws_quic_rx_fin_h3_server(nwsi, wsi_child, qs);
#else
	return 0;
#endif
}

/*
 * RFC 9114 6.2.1, RFC 9204 4.2: the peer may not finish its control stream,
 * nor either qpack stream
 */
static int
lws_quic_rx_fin_h3_critical(struct lws *nwsi, struct lws *wsi_child)
{
	if (!wsi_child->h3.type_set || (wsi_child->h3.stream_type != 0x00 &&
					wsi_child->h3.stream_type != 0x02 &&
					wsi_child->h3.stream_type != 0x03))
		return 0;

	lws_quic_enter_closing_state(nwsi, LWS_H3_CLOSED_CRITICAL_STREAM, 0, 1);

	return 1;
}
#endif

/*
 * The peer's FIN has been delivered on a stream owned by a raw quic or a
 * WebTransport protocol.  Only the peer's half is finished: a unidi stream,
 * or a bidi stream whose own half we already finished, is done and closes,
 * otherwise the bidi stream stays open until we finish ours.
 *
 * The exception is a WebTransport session's CONNECT stream: its FIN ends the
 * session (draft-ietf-webtrans-http3, "Session Termination"), whether or not
 * we finished ours.  Closing it sends our own FIN and takes the session's
 * streams with it.
 */
static void
lws_quic_rx_fin_raw(struct lws *wsi, struct lws_quic_stream *qs)
{
	if (!qs->is_unidirectional && !qs->sent_fin
#if defined(LWS_ROLE_WT)
	    && !wsi->wt.is_session
#endif
	) {
		lwsl_wsi_info(wsi, "peer finished its half, staying open");
		return;
	}

	lwsl_wsi_info(wsi, "stream finished, closing after rx");
	qs->close_after_rx = 1;
}

/*
 * QUIC RX Reassembly Engine
 *
 * Takes an incoming chunk of data, buffers it if it's out of order, or
 * delivers it immediately if it's sequential. If delivery fills a gap,
 * it will also flush any previously buffered contiguous chunks.
 */
void
lws_quic_rx_reassemble(struct lws *nwsi, struct lws *wsi_child, struct lws_quic_stream *qs,
		       uint64_t offset, uint8_t *buf, size_t len, int is_crypto, int level)
{
	struct lws_quic_rx_held *h;
	uint64_t *expected_offset;

	if (is_crypto) {
		if (nwsi && !nwsi->quic.qn)
			nwsi = lws_get_quic_network_wsi(nwsi);
		if (!nwsi || !nwsi->quic.qn)
			return;
		expected_offset = &nwsi->quic.qn->rx_crypto_offset[level];
		h = &nwsi->quic.qn->rx_crypto_held[level];
	} else {
		if (!qs)
			return;
		expected_offset = &qs->rx_offset;
		h = &qs->rx_held;
	}

	/* 1. If it's a past or overlapping frame, ignore it (simple version) */
	if (offset + len <= *expected_offset && !(len == 0 && offset == *expected_offset))
		return;

	if (offset < *expected_offset) {
		/* Partial overlap - trim it */
		size_t overlap = (size_t)(*expected_offset - offset);
		buf += overlap;
		len -= overlap;
		offset += overlap;
	}

	/* 2. If it's the exact expected piece, deliver it immediately! */
	if (offset == *expected_offset) {
		if (is_crypto) {
			if (lws_tls_quic_rx_crypto(nwsi, level, buf, len) < 0) {
				lwsl_wsi_notice(nwsi, "QUIC RX: TLS Crypto processing failed");
				lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_PROTOCOL_VIOLATION, 0, 0);
				return;
			}
			if (!nwsi->quic.qn) {
				nwsi = lws_get_quic_network_wsi(nwsi);
				if (!nwsi || !nwsi->quic.qn)
					return;
				expected_offset = &nwsi->quic.qn->rx_crypto_offset[level];
				h = &nwsi->quic.qn->rx_crypto_held[level];
			}
		} else if (wsi_child) {
			int is_final = (wsi_child && qs && qs->fin_received && *expected_offset + len == qs->rx_final_size && !qs->fin_delivered);
			if (is_final) {
				qs->fin_delivered = 1;
			}

#if defined(LWS_ROLE_H3)
			lwsl_wsi_info(wsi_child, "QUIC RX: rx_reassemble for stream ID, role_ops=%p, role_ops_h3=%p, len=%d", wsi_child ? wsi_child->role_ops : NULL, &role_ops_h3, (int)len);
			if (wsi_child && lws_quic_stream_is_h3(wsi_child)) {
				lwsl_wsi_info(wsi_child, "QUIC RX: Delivering %d bytes to H3!", (int)len);
				if (lws_quic_rx_deliver_h3(nwsi, wsi_child, qs,
							   buf, len))
					wsi_child = NULL;
			} else
#endif
			if (wsi_child && wsi_child->a.protocol && wsi_child->a.protocol->callback) {
				/* Application Stream Data */
				if (lws_quic_rx_deliver_protocol(nwsi, wsi_child, qs, buf, len))
					wsi_child = NULL;
			}

			if (is_final && wsi_child) {
#if defined(LWS_ROLE_H3)
				if (wsi_child->role_ops == &role_ops_h3) {
					if (qs->is_unidirectional &&
					    lws_quic_rx_fin_h3_critical(nwsi, wsi_child))
						return;
					if (!qs->is_unidirectional &&
					    lws_quic_rx_fin_h3(nwsi, wsi_child, qs))
						wsi_child = NULL;
				}
#endif
				if (wsi_child && wsi_child->role_ops && (!strcmp(wsi_child->role_ops->name, "wt") || !strcmp(wsi_child->role_ops->name, "quic")))
					lws_quic_rx_fin_raw(wsi_child, qs);
                        }
		}

		if (!is_crypto && !wsi_child)
			return;

		*expected_offset += len;

		/* 3. Deliver the held chunks this has made contiguous */
		while (h->head < h->count) {
			struct lws_quic_rx_chunk *c = h->v[h->head];

			if (c->offset > *expected_offset)
				break;

			if (c->offset + c->len <= *expected_offset) {
				/* all of it came in order already */
				lws_quic_rx_held_pop(nwsi, h, is_crypto);
				continue;
			}

			if (c->offset < *expected_offset) {
				/* trim what came in order already */
				size_t overlap = (size_t)(*expected_offset - c->offset);

				c->data += overlap;
				c->len -= overlap;
				c->offset = *expected_offset;
				lws_quic_rx_held_uncharge(nwsi, h, is_crypto, overlap);
			}

			if (is_crypto) {
				if (lws_tls_quic_rx_crypto(nwsi, level, c->data, c->len) < 0) {
					lwsl_wsi_notice(nwsi, "QUIC RX: TLS Crypto processing failed");
					lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_PROTOCOL_VIOLATION, 0, 0);
					return;
				}
				if (!nwsi->quic.qn) {
					nwsi = lws_get_quic_network_wsi(nwsi);
					if (!nwsi || !nwsi->quic.qn)
						return;
					expected_offset = &nwsi->quic.qn->rx_crypto_offset[level];
					h = &nwsi->quic.qn->rx_crypto_held[level];
				}
			} else if (wsi_child) {
#if defined(LWS_ROLE_H3)
				if (lws_quic_stream_is_h3(wsi_child)) {
					lwsl_wsi_info(wsi_child, "QUIC RX: Delivering chunk %d bytes to H3!", (int)c->len);
					if (lws_quic_rx_deliver_h3(nwsi, wsi_child, qs,
								   c->data, c->len))
						wsi_child = NULL;
				} else
#endif
				if (wsi_child->a.protocol && wsi_child->a.protocol->callback) {
					if (lws_quic_rx_deliver_protocol(nwsi, wsi_child, qs, c->data, c->len))
						wsi_child = NULL;
				}

				if (wsi_child && qs && qs->fin_received && *expected_offset + c->len == qs->rx_final_size && !qs->fin_delivered) {
					qs->fin_delivered = 1;
#if defined(LWS_ROLE_H3)
					if (wsi_child->role_ops == &role_ops_h3) {
						if (qs->is_unidirectional &&
						    lws_quic_rx_fin_h3_critical(nwsi,
								    wsi_child))
							return;
						if (!qs->is_unidirectional &&
						    lws_quic_rx_fin_h3(nwsi, wsi_child,
								       qs))
							wsi_child = NULL;
					}
#endif
					if (wsi_child && wsi_child->role_ops && (!strcmp(wsi_child->role_ops->name, "wt") || !strcmp(wsi_child->role_ops->name, "quic")))
						lws_quic_rx_fin_raw(wsi_child, qs);
				}
			}

			if (!is_crypto && !wsi_child)
				/*
				 * The wsi was closed and freed (its cleanup
				 * freed everything held, including c), or is
				 * flagged close_after_rx.  Either way we must
				 * not touch c, qs or h any more.
				 */
				return;

			*expected_offset += c->len;
			lws_quic_rx_held_pop(nwsi, h, is_crypto);
		}

		return;
	}

	/*
	 * 4. It's in the future, hold it until the gap before it fills.  A
	 * zero-length one only carries a FIN, and the frame parser recorded
	 * the final size already: the chunk reaching it delivers the FIN.
	 */
	if (len)
		lws_quic_rx_hold(nwsi, qs, h, is_crypto, offset, buf, len);
}

/*
 * The tx credit a new stream starts with, from the peer's transport
 * parameters (RFC 9000 18.2): for a bidi stream the peer opened, its
 * initial_max_stream_data_bidi_local, for one we opened, its
 * initial_max_stream_data_bidi_remote, and for a uni stream (which can only
 * be one we opened, if we are to send on it), initial_max_stream_data_uni.
 *
 * The values are up to 2^62 - 1 and saturate at INT32_MAX.  A value of 0 is
 * taken as the parameter having been absent, which gets 65535.
 */
int32_t
lws_quic_peer_initial_stream_cr(const struct lws_quic_netconn *qn, int bidi,
				int locally_initiated)
{
	uint64_t val;

	if (!bidi)
		val = qn->peer_initial_max_stream_data_uni;
	else
		val = locally_initiated ?
			qn->peer_initial_max_stream_data_bidi_remote :
			qn->peer_initial_max_stream_data_bidi_local;

	if (!val)
		return 65535;

	return lws_txc_limit_to_cr(val, 0);
}

/*
 * Finds a child WSI for a given QUIC Stream ID, or returns NULL.
 */
struct lws *
lws_quic_stream_find(struct lws *nwsi, uint64_t stream_id)
{
	struct lws_quic_netconn *qn = nwsi ? nwsi->quic.qn : NULL;

	if (!qn) {
		if (nwsi) {
			lws_start_foreach_dll(struct lws_dll2 *, d,
					lws_dll2_get_head(&nwsi->mux.child_list_owner)) {
				struct lws *w = lws_container_of(d, struct lws,
								 mux.sibling_list);
				if (w->quic.qs && w->quic.qs->stream_id == stream_id)
					return w;
				if ((uint64_t)w->mux.my_sid == stream_id)
					return w;
			}
			lws_end_foreach_dll(d);
		}
		return NULL;
	}

	if (qn->nwsi) {
		lws_start_foreach_dll(struct lws_dll2 *, d,
				lws_dll2_get_head(&qn->nwsi->mux.child_list_owner)) {
			struct lws *w = lws_container_of(d, struct lws,
							 mux.sibling_list);
			if (w->quic.qs && w->quic.qs->stream_id == stream_id)
				return w;
			if ((uint64_t)w->mux.my_sid == stream_id)
				return w;
		}
		lws_end_foreach_dll(d);
	}

	return NULL;
}

/*
 * The ranges only split where there is a stream index below the highest one
 * opened that hasn't been, and the stream limit leaves at most its window of
 * those, so a peer can't make this big.  The cap is a backstop.
 */
#define LWS_QUIC_IDTR_MAX_RANGES 4096

/* the first range starting above idx, or count if none does */

static uint32_t
lws_quic_idtr_after(const struct lws_quic_idtr *t, uint64_t idx)
{
	uint32_t lo = 0, hi = t->count;

	while (lo < hi) {
		uint32_t m = lo + ((hi - lo) / 2);

		if (t->r[m].lo > idx)
			hi = m;
		else
			lo = m + 1;
	}

	return lo;
}

int
lws_quic_idtr_is_opened(const struct lws_quic_idtr *t, uint64_t idx)
{
	uint32_t n = lws_quic_idtr_after(t, idx);

	return n && idx < t->r[n - 1].hi;
}

uint64_t
lws_quic_idtr_end(const struct lws_quic_idtr *t)
{
	return t->count ? t->r[t->count - 1].hi : 0;
}

/* 0, or -1 if it couldn't be recorded */

int
lws_quic_idtr_open(struct lws_quic_idtr *t, uint64_t idx)
{
	uint32_t n = lws_quic_idtr_after(t, idx);
	int join_prev = n && t->r[n - 1].hi == idx,
	    join_next = n < t->count && t->r[n].lo == idx + 1;

	if (n && idx < t->r[n - 1].hi)
		return 0; /* already */

	if (join_prev && join_next) {
		/* idx was the gap between them: they become one */
		t->r[n - 1].hi = t->r[n].hi;
		memmove(&t->r[n], &t->r[n + 1],
			(t->count - n - 1) * sizeof(t->r[0]));
		t->count--;
		return 0;
	}
	if (join_prev) {
		t->r[n - 1].hi = idx + 1;
		return 0;
	}
	if (join_next) {
		t->r[n].lo = idx;
		return 0;
	}

	if (t->count == t->alloc) {
		uint32_t na = t->alloc ? t->alloc * 2 : 8;
		void *nr;

		if (t->alloc >= LWS_QUIC_IDTR_MAX_RANGES)
			return -1;
		if (na > LWS_QUIC_IDTR_MAX_RANGES)
			na = LWS_QUIC_IDTR_MAX_RANGES;
		nr = lws_realloc(t->r, na * sizeof(t->r[0]), "quic idtr");
		if (!nr)
			return -1;
		t->r = nr;
		t->alloc = na;
	}

	memmove(&t->r[n + 1], &t->r[n], (t->count - n) * sizeof(t->r[0]));
	t->r[n].lo = idx;
	t->r[n].hi = idx + 1;
	t->count++;

	return 0;
}

void
lws_quic_idtr_destroy(struct lws_quic_idtr *t)
{
	lws_free_set_NULL(t->r);
	t->count = 0;
	t->alloc = 0;
}

/*
 * Queue our answer to a PATH_CHALLENGE, to go to where it came from.  If an
 * answer to the same place is still waiting to go, it is given this one's
 * data instead: the peer only needs the latest.  Answers are added at the
 * head of pending, and what goes to a destination of its own waits there to
 * start a packet, so a waiting one is in the run of such frames at the head.
 */
static void
lws_quic_queue_path_response(struct lws *nwsi, const uint8_t *data,
			     const lws_sockaddr46 *sa46)
{
	struct lws_quic_netconn *qn = nwsi->quic.qn;
	struct lws_quic_tx_frame *f;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			lws_dll2_get_head(&qn->pending_tx[LWS_QUIC_LEVEL_APP])) {
		f = lws_container_of(d, struct lws_quic_tx_frame, list);

		if (!f->has_dest && f->type != LWS_QUIC_FT_PATH_RESPONSE)
			break;

		if (f->type == LWS_QUIC_FT_PATH_RESPONSE &&
		    (sa46 ? f->has_dest &&
			    lws_quic_sa46_same_path(&f->dest_sa46, sa46) :
			    !f->has_dest)) {
			memcpy(f->data, data, 8);
			goto queued;
		}
	} lws_end_foreach_dll(d);

	f = lws_zalloc(sizeof(*f) + 8, "quic path_resp");
	if (!f)
		return;

	f->type = LWS_QUIC_FT_PATH_RESPONSE;
	f->len = 8;
	f->data = (uint8_t *)&f[1];
	memcpy(f->data, data, 8);
	if (sa46) {
		f->dest_sa46 = *sa46;
		f->has_dest = 1;
	}
	lws_dll2_add_head(&f->list, &qn->pending_tx[LWS_QUIC_LEVEL_APP]);

queued:
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	if (lws_fi(&nwsi->fic, "quic_stats")) {
		uint32_t n = 0;
		int l;

		for (l = 0; l < 2; l++) {
			lws_dll2_owner_t *o = l ?
				&qn->in_flight[LWS_QUIC_LEVEL_APP] :
				&qn->pending_tx[LWS_QUIC_LEVEL_APP];

			lws_start_foreach_dll(struct lws_dll2 *, d,
					      lws_dll2_get_head(o)) {
				f = lws_container_of(d,
					struct lws_quic_tx_frame, list);
				if (f->type == LWS_QUIC_FT_PATH_RESPONSE)
					n++;
			} lws_end_foreach_dll(d);
		}
		if (n > qn->fi_stats.path_responses_peak)
			qn->fi_stats.path_responses_peak = n;
	}
#endif
	lws_callback_on_writable(nwsi);
}

/*
 * An ACK frame at payload[*pos], after its type.  ACK frames describe packet
 * numbers we sent.  Each one is checked in full, but we only act on the first
 * in a packet (act): a peer has no use for more, and each costs a walk of the
 * in-flight lists.  That walk, lws_quic_ack_begin() .. lws_quic_ack_end(),
 * looks at each frame in flight once whatever the number of ranges (up to
 * 1024, and no more than the frame's length allows) or how wide they are (an
 * attacker-controlled range of up to 2^62 PNs is the F1/F2 issue #3651
 * class).
 */
static int
lws_quic_parse_ack(struct lws *nwsi, struct lws_quic_netconn *qn, int level,
		   uint64_t type, const uint8_t *payload, size_t payload_len,
		   size_t *ppos, int act)
{
	uint64_t largest_ack, ack_delay, ack_range_count, first_ack_range;
	uint64_t actual_ack_delay_us, ack_delay_cap;
	unsigned int ade = (unsigned int)qn->peer_ack_delay_exponent;
	struct lws_quic_ack_walk aw;
	size_t consumed, pos = *ppos;
	int begun = 0;

	/* 1. Largest Acknowledged */
	consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &largest_ack);
	if (!consumed) goto bail;
	pos += consumed;

	/* 2. ACK Delay */
	consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &ack_delay);
	if (!consumed) goto bail;
	pos += consumed;

	/*
	 * RFC 9002 5.3: the peer's ack_delay is scaled by its
	 * ack_delay_exponent.  Unclamped, a hostile value shifted by up
	 * to 20 bits overflows int64 and, as lws_usec_t in the RTT
	 * estimator, goes negative: then smoothed_rtt goes negative, the
	 * PTO never fires and every in-flight frame is declared lost on
	 * each ACK.  Saturate the shift and clamp before it is used
	 * anywhere.
	 *
	 * Once the handshake is confirmed, it may not exceed the peer's
	 * max_ack_delay (25ms if it did not send TP 0x0b).  Before then
	 * the max_ack_delay is ignored (RFC 9002 5.3 SHOULD): a server
	 * holds 1-RTT packets that overtook the client's Finished until
	 * its handshake completes, and reports the wait as ack_delay
	 * (RFC 9000 13.2.5).  Cut to 25ms, an RTT sample of the whole
	 * wait, seconds when the Finished was lost, backs the PTO off by
	 * as much, and a request lost in the same flight isn't sent
	 * again until the server gave up on the connection.  The RTT
	 * estimator never takes a sample below min_rtt for it, so a
	 * peer claiming more than it waited gains nothing past that.
	 * Initial ACKs, from before anything is authenticated, have it
	 * ignored (RFC 9002 5.3 MAY): ours report none.
	 */
	ack_delay_cap = qn->peer_max_ack_delay_us ?
			(uint64_t)qn->peer_max_ack_delay_us :
			(uint64_t)(25 * LWS_US_PER_MS);
	if (level == LWS_QUIC_LEVEL_INITIAL)
		actual_ack_delay_us = 0;
	else if (ack_delay > (LWS_QUIC_ACK_DELAY_MAX_US >> ade))
		actual_ack_delay_us = LWS_QUIC_ACK_DELAY_MAX_US;
	else
		actual_ack_delay_us = ack_delay << ade;
	if (qn->handshake_confirmed && actual_ack_delay_us > ack_delay_cap)
		actual_ack_delay_us = ack_delay_cap;

	/* 3. ACK Range Count */
	consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &ack_range_count);
	if (!consumed) goto bail;
	pos += consumed;

	/*
	 * F2: largest_ack must refer to a packet we actually sent.
	 * keys[level]->pn_tx is the next PN to be sent, so the highest
	 * PN ever sent at this level is pn_tx - 1 (when pn_tx == 0 we
	 * have sent nothing and any ACK is bogus).  Reject ACKs for PNs
	 * we never transmitted rather than walking in_flight for them.
	 */
	if (qn->keys[level]) {
		uint64_t highest_sent = qn->keys[level]->pn_tx ?
				qn->keys[level]->pn_tx - 1 : 0;
		if (qn->keys[level]->pn_tx == 0 ||
		    largest_ack > highest_sent) {
			lwsl_wsi_notice(nwsi, "QUIC RX: ACK largest %llu "
				"exceeds highest sent PN %llu",
				(unsigned long long)largest_ack,
				(unsigned long long)highest_sent);
			lws_quic_enter_closing_state(nwsi,
				LWS_QUIC_ERR_FRAME_ENCODING_ERROR, type, 0);
			goto bail;
		}
	}

	/* 4. First ACK Range */
	consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &first_ack_range);
	if (!consumed) goto bail;
	pos += consumed;

	lwsl_wsi_info(nwsi, "QUIC RX TELEMETRY: Parsed ACK frame! Largest = %llu, First Range = %llu",
		(unsigned long long)largest_ack, (unsigned long long)first_ack_range);

	/* Process the First ACK Range */
	uint64_t pn = largest_ack;
	if (first_ack_range > pn) {
		lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FRAME_ENCODING_ERROR, type, 0);
		goto bail;
	}
	if (act) {
		lws_quic_fi_stat_max(qn, ack_delay_rx_max, actual_ack_delay_us);
		lws_quic_ack_begin(nwsi, &aw, level, actual_ack_delay_us);
		begun = 1;
		lws_quic_ack_range(nwsi, &aw, pn - first_ack_range, pn);
	}
	/*
	 * RFC 9000 19.3.1: a further range when this one already
	 * reaches PN 0 cannot describe any packet (and would
	 * wrap pn below).
	 */
	if (ack_range_count && first_ack_range == pn) {
		lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FRAME_ENCODING_ERROR, type, 0);
		goto bail;
	}
	pn -= (first_ack_range + 1);

	/*
	 * 5. Additional ACK Ranges.
	 *
	 * F3: guard pos > payload_len explicitly before the unsigned
	 * subtraction payload_len - pos, so a future change that
	 * advanced pos past the end cannot turn this bound into a
	 * no-op via wraparound.
	 */
	if (ack_range_count > 1024 ||
	    pos > payload_len ||
	    ack_range_count > (payload_len - pos) / 2) {
		lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FRAME_ENCODING_ERROR, type, 0);
		goto bail;
	}

	for (uint64_t r = 0; r < ack_range_count; r++) {
		uint64_t gap, ack_range;

		consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &gap);
		if (!consumed) goto bail;
		pos += consumed;

		consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &ack_range);
		if (!consumed) goto bail;
		pos += consumed;

		if (gap + 1 > pn) {
			lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FRAME_ENCODING_ERROR, type, 0);
			goto bail;
		}
		pn -= gap + 1;

		if (ack_range > pn ||
		    (r + 1 < ack_range_count && ack_range == pn)) {
			lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FRAME_ENCODING_ERROR, type, 0);
			goto bail;
		}
		if (act)
			lws_quic_ack_range(nwsi, &aw, pn - ack_range, pn);
		pn -= (ack_range + 1);
	}

	/* 6. ECN Counts (if type == 0x03) */
	if (type == LWS_QUIC_FT_ACK_ECN) {
		uint64_t ect0, ect1, ecn_ce;
		consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &ect0);
		if (!consumed) goto bail;
		pos += consumed;
		consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &ect1);
		if (!consumed) goto bail;
		pos += consumed;
		consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &ecn_ce);
		if (!consumed) goto bail;
		pos += consumed;

		/* F-61: React to ECN-CE increase as a congestion event */
		if (act && ecn_ce > qn->ecn_tx_ce) {
			qn->ecn_tx_ce = ecn_ce;
			if (qn->cc_ops && qn->cc_ops->on_loss) {
				/* RFC 9002 §7.3.1: ECN-CE is treated identically to packet loss */
				qn->cc_ops->on_loss(nwsi, 0); 
			}
		}
	}
	*ppos = pos;
	if (!act) {
		lws_quic_fi_stat(qn, ack_ignored, 1);
		return 0;
	}

	lws_quic_ack_end(nwsi, &aw);
	/* once per packet, since we act on one ACK frame per packet */
	lws_quic_detect_loss(nwsi, level, largest_ack);

	return 0;

bail:
	/* what was acked before the frame went bad is still accounted */
	if (begun)
		lws_quic_ack_end(nwsi, &aw);

	return -1;
}

/*
 * Parses QUIC frames from a decrypted payload and routes them.
 */
/*
 * Whether a frame of this type may come in packets of this level: RFC 9000
 * 12.4, Table 3, and 12.5.  Initial and Handshake packets carry only
 * PADDING, PING, ACK, CRYPTO and QUIC's own CONNECTION_CLOSE; 0-RTT packets
 * everything but ACK, CRYPTO, HANDSHAKE_DONE, NEW_TOKEN, PATH_RESPONSE and
 * RETIRE_CONNECTION_ID; 1-RTT packets everything.  So QUIC's own
 * CONNECTION_CLOSE comes in any, and a PATH_CHALLENGE in 0-RTT too.
 *
 * A type we don't know is let through here, to be refused as one unknown,
 * with FRAME_ENCODING_ERROR (12.4), where the frames are taken apart.
 */
static int
lws_quic_frame_permitted(uint64_t type, int level)
{
	if (level == LWS_QUIC_LEVEL_APP)
		return 1;

	switch (type) {
	case LWS_QUIC_FT_PADDING:
	case LWS_QUIC_FT_PING:
	case LWS_QUIC_FT_CONNECTION_CLOSE:
		return 1;
	case LWS_QUIC_FT_ACK:
	case LWS_QUIC_FT_ACK_ECN:
	case LWS_QUIC_FT_CRYPTO:
		return level != LWS_QUIC_LEVEL_EARLY;
	case LWS_QUIC_FT_NEW_TOKEN:
	case LWS_QUIC_FT_PATH_RESPONSE:
	case LWS_QUIC_FT_RETIRE_CONNECTION_ID:
	case LWS_QUIC_FT_HANDSHAKE_DONE:
		return 0;
	default:
		break;
	}

	/* the rest of the types we know go in 0-RTT and 1-RTT */
	if (type <= LWS_QUIC_FT_HANDSHAKE_DONE ||
	    type == LWS_QUIC_FT_DATAGRAM || type == LWS_QUIC_FT_DATAGRAM + 1)
		return level == LWS_QUIC_LEVEL_EARLY;

	return 1;
}

/*
 * Returns < 0 for an error, 0 for a packet with nothing ack-eliciting, 1 for
 * one whose ack-eliciting frames are all PING, and 2 for one carrying more
 */
int
lws_quic_parse_frames(struct lws *nwsi, int level, uint8_t *payload, size_t payload_len, const lws_sockaddr46 *sa46)
{
	size_t pos = 0;
	uint64_t type, offset, len;
	size_t consumed;
	int ack_eliciting = 0, carries = 0, acks = 0, pc_seen = 0;
	uint8_t pc_data[8] = { 0 }; /* only read if pc_seen */

	while (pos < payload_len) {
		struct lws_quic_netconn *qn;
		/* ALPN negotiation during a previous frame might have migrated the network WSI! */
		if (nwsi && !nwsi->quic.qn) {
			nwsi = lws_get_quic_network_wsi(nwsi);
		}
		qn = nwsi ? nwsi->quic.qn : NULL;
		
		if (!nwsi || !qn)
			return -1;


		if (qn && qn->is_closing) {
			/* If the connection is closing (e.g. critical stream closed), stop parsing frames */
			return -1;
		}

		/* Parse Frame Type */
		consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &type);
		if (!consumed) return -1;
		pos += consumed;

		/* Track non-probing frames (RFC 9000 Section 9.1) */
		if (qn && type != LWS_QUIC_FT_PADDING &&
		    type != LWS_QUIC_FT_PATH_CHALLENGE &&
		    type != LWS_QUIC_FT_PATH_RESPONSE &&
		    type != LWS_QUIC_FT_NEW_CONNECTION_ID) {
			qn->rx_has_non_probing = 1;
		}

		/* Which packets the frame may come in (RFC 9000 12.4, 12.5) */
		int is_allowed = lws_quic_frame_permitted(type, level);
		if (!is_allowed) {
			lwsl_wsi_notice(nwsi, "QUIC RX: Frame type 0x%x not allowed in encryption level %d", (unsigned int)type, level);
			lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_PROTOCOL_VIOLATION, type, 0);
			return -1;
		}

		switch (type) {
		case LWS_QUIC_FT_PADDING:
			/* Padding frame is exactly 1 byte. Just continue. */
			break;

		case LWS_QUIC_FT_CRYPTO:
			/* 1. Offset */
			consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &offset);
			if (!consumed) return -1;
			pos += consumed;

			/* 2. Length */
			consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &len);
			if (!consumed) return -1;
			pos += consumed;

			/* 3. Validation */
			if (len > payload_len - pos) {
				lwsl_wsi_notice(nwsi, "QUIC RX: Truncated CRYPTO frame");
				return -1;
			}

			if (offset + len > LWS_QUIC_CRYPTO_RX_MAX) {
				lwsl_wsi_notice(nwsi, "QUIC RX: CRYPTO frame exceeds maximum buffer size");
				lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_CRYPTO_BUFFER_EXCEEDED, type, 0);
				return -1;
			}

			lwsl_wsi_info(nwsi, "QUIC RX: Parsed CRYPTO frame! level %d, offset %llu, len %llu",
				level, (unsigned long long)offset, (unsigned long long)len);

			/* 4. Action: Pass the TLS handshake data to the OpenSSL QUIC method */
			lws_quic_rx_reassemble(nwsi, NULL, NULL,
					       offset, &payload[pos], (size_t)len, 1, level);

			pos += (size_t)len;
			break;

		case LWS_QUIC_FT_ACK:
		case LWS_QUIC_FT_ACK_ECN:
			if (lws_quic_parse_ack(nwsi, qn, level, type, payload,
					       payload_len, &pos, !acks++))
				return -1;
			break;

		case LWS_QUIC_FT_PING:
			lwsl_wsi_info(nwsi, "QUIC RX: Parsed PING frame!");
			break;

		case LWS_QUIC_FT_RESET_STREAM: {
			uint64_t stream_id, app_err_code, final_size;
			int over = 0;
			consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &stream_id);
			if (!consumed) return -1;
			
			int is_peer_initiated = (stream_id & 1) != (qn->is_server ? 1 : 0);
			int is_unidirectional = (stream_id & 2);
			struct lws *wsi_child = lws_quic_stream_find(nwsi, stream_id);
			
			if (is_peer_initiated) {
				if (lws_quic_peer_stream_over_limit(qn, stream_id)) {
					lwsl_wsi_notice(nwsi, "QUIC RX: Stream ID %llu exceeds limit", (unsigned long long)stream_id);
					lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_STREAM_LIMIT_ERROR, type, 0);
					return -1;
				}
			}

			if (!is_peer_initiated) {
				if (is_unidirectional) {
					lwsl_wsi_notice(nwsi, "QUIC RX: Invalid RESET_STREAM on stream ID %llu", (unsigned long long)stream_id);
					lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_STREAM_STATE_ERROR, type, 0);
					return -1;
				}
				if (!wsi_child) {
					/* It could be a stream we already closed and freed, or one we never created.
					 * Check if we created it by comparing with next_stream_id. */
					uint64_t next_id = is_unidirectional ? qn->next_stream_id_unidi_local : qn->next_stream_id_bidi_local;
					if (stream_id >= next_id) {
						lwsl_wsi_notice(nwsi, "QUIC RX: RESET_STREAM on uncreated stream ID %llu", (unsigned long long)stream_id);
						lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_STREAM_STATE_ERROR, type, 0);
						return -1;
					}
				}
			}
			pos += consumed;
			consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &app_err_code);
			if (!consumed) return -1;
			pos += consumed;
			consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &final_size);
			if (!consumed) return -1;
			pos += consumed;
			lwsl_wsi_info(nwsi, "QUIC RX: Parsed RESET_STREAM! stream_id %llu, err %llu, final_size %llu",
				(unsigned long long)stream_id, (unsigned long long)app_err_code, (unsigned long long)final_size);
			
			/*
			 * A peer's stream reset before any of it reached us is
			 * as finished as one we closed: what it sent before
			 * the reset may still arrive, and must not open it
			 */
			if (is_peer_initiated && !wsi_child &&
			    lws_quic_idtr_open(&qn->peer_opened[
					is_unidirectional ? 1 : 0], stream_id >> 2)) {
				lws_quic_enter_closing_state(nwsi,
					LWS_QUIC_ERR_INTERNAL_ERROR, type, 0);
				return -1;
			}

			if (wsi_child && wsi_child->quic.qs) {
				if (wsi_child->quic.qs->fin_received && wsi_child->quic.qs->rx_final_size != final_size) {
					lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FINAL_SIZE_ERROR, type, 0);
					return -1;
				}
				wsi_child->quic.qs->fin_received = 1;
				wsi_child->quic.qs->rx_final_size = final_size;
				
				if (final_size > wsi_child->quic.qs->rx_max_data) {
					lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FLOW_CONTROL_ERROR, type, 0);
					return -1;
				}
				if (final_size > wsi_child->quic.qs->highest_rx_offset) {
					uint64_t diff = final_size - wsi_child->quic.qs->highest_rx_offset;
					wsi_child->quic.qs->highest_rx_offset = final_size;
					nwsi->quic.qn->highest_rx_offset += diff;
					if (nwsi->quic.qn->highest_rx_offset > nwsi->quic.qn->rx_max_data) {
						lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FLOW_CONTROL_ERROR, type, 0);
						return -1;
					}
				}
			}

			lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
					lws_dll2_get_head(&nwsi->mux.child_list_owner)) {
				struct lws *child = lws_container_of(d, struct lws,
								     mux.sibling_list);
				if ((uint64_t)child->mux.my_sid == stream_id) {
					lwsl_wsi_notice(child, "QUIC RX: Stream closed by peer via RESET_STREAM");
#if defined(LWS_ROLE_H3)
					if (child->role_ops == &role_ops_h3 && child->quic.qs && child->quic.qs->is_unidirectional) {
						if (child->h3.type_set && (child->h3.stream_type == 0x00 || child->h3.stream_type == 0x02 || child->h3.stream_type == 0x03)) {
							lws_quic_enter_closing_state(nwsi, 0x0104 /* LWS_H3_CLOSED_CRITICAL_STREAM */, 0, 1);
							return -1;
						}
					}
#endif
					/*
					 * A request reset before we answered
					 * it counts against the connection
					 * (G-647)
					 */
					over = lws_quic_reset_budget_spend(nwsi, child);
					lws_close_free_wsi(child, LWS_CLOSE_STATUS_ABNORMAL_CLOSE, "quic reset stream");
					break;
				}
			} lws_end_foreach_dll_safe(d, d1);
			if (over)
				/* closing with H3_EXCESSIVE_LOAD */
				return -1;
			break;
		}

		case 0x1c: /* CONNECTION_CLOSE */
		case 0x1d: { /* CONNECTION_CLOSE (Application) */
			uint64_t err_code, frame_type = 0, reason_len;
			consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &err_code);
			if (!consumed) return -1;
			pos += consumed;
			if (type == 0x1c) {
				consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &frame_type);
				if (!consumed) return -1;
				pos += consumed;
			}
			consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &reason_len);
			if (!consumed) return -1;
			pos += consumed;
			if (reason_len > payload_len - pos) return -1;
#if (_LWS_ENABLED_LOGS & (LLL_NOTICE | LLL_INFO))
			{
				/* the reason phrase is the peer's to choose */
				char reason[128];
				int in = (int)reason_len;

				reason[0] = '\0';
				if (in)
					lws_json_purify(reason, (const char *)&payload[pos],
							(int)sizeof(reason), &in);

				/* NO_ERROR is how a peer ends a connection normally */
				if (err_code)
					lwsl_wsi_notice(nwsi, "QUIC RX: CONNECTION_CLOSE "
						"(err=%llu, frame_type=%llu) \"%s\"",
						(unsigned long long)err_code,
						(unsigned long long)frame_type, reason);
				else
					lwsl_wsi_info(nwsi, "QUIC RX: CONNECTION_CLOSE "
						"(frame_type=%llu) \"%s\"",
						(unsigned long long)frame_type, reason);
			}
#endif

			pos += (size_t)reason_len;
			(void)pos;
			lws_quic_trace(qn, LQTE_PEER_CLOSE, 0, err_code, 0);

			/*
			 * The peer's "no error": the transport's, or the
			 * application's, which for h3 is H3_NO_ERROR
			 */
			if (!err_code
#if defined(LWS_ROLE_H3)
			    || (type == 0x1d && nwsi->h3.h3n &&
				err_code == LWS_H3_NO_ERROR)
#endif
			   )
				qn->peer_gone_graceful = 1;

			return -3; /* Terminate parsing and connection cleanly (Peer closed) */
		}

		case LWS_QUIC_FT_STOP_SENDING: {
			uint64_t stream_id, app_err_code;
			int over = 0;
			consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &stream_id);
			if (!consumed) return -1;
			
			int is_peer_initiated = (stream_id & 1) != (qn->is_server ? 1 : 0);
			int is_unidirectional = (stream_id & 2);
			struct lws *wsi_child = lws_quic_stream_find(nwsi, stream_id);
			
			if (is_peer_initiated) {
				if (lws_quic_peer_stream_over_limit(qn, stream_id)) {
					lwsl_wsi_notice(nwsi, "QUIC RX: Stream ID %llu exceeds limit", (unsigned long long)stream_id);
					lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_STREAM_LIMIT_ERROR, type, 0);
					return -1;
				}
			}

			if (!is_peer_initiated) {
				if (!wsi_child) {
					/* It could be a stream we already closed and freed, or one we never created.
					 * Check if we created it by comparing with next_stream_id. */
					uint64_t next_id = is_unidirectional ? qn->next_stream_id_unidi_local : qn->next_stream_id_bidi_local;
					if (stream_id >= next_id) {
						lwsl_wsi_notice(nwsi, "QUIC RX: STOP_SENDING on uncreated stream ID %llu", (unsigned long long)stream_id);
						lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_STREAM_STATE_ERROR, type, 0);
						return -1;
					}
					// Ignore STOP_SENDING for closed streams
				}
			} else {
				if (is_unidirectional) {
					lwsl_wsi_notice(nwsi, "QUIC RX: STOP_SENDING on receive-only stream ID %llu", (unsigned long long)stream_id);
					lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_STREAM_STATE_ERROR, type, 0);
					return -1;
				}
			}
			pos += consumed;
			consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &app_err_code);
			if (!consumed) return -1;
			pos += consumed;
			lwsl_wsi_info(nwsi, "QUIC RX: Parsed STOP_SENDING! stream_id %llu", (unsigned long long)stream_id);
			lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
					lws_dll2_get_head(&nwsi->mux.child_list_owner)) {
				struct lws *child = lws_container_of(d, struct lws,
								     mux.sibling_list);
				if ((uint64_t)child->mux.my_sid == stream_id) {
					lwsl_wsi_notice(child, "QUIC RX: Stream closed by peer via STOP_SENDING");
					/*
					 * Our queued frames for the stream
					 * count as buffered out, so a normal
					 * close would flush before closing:
					 * sending the peer, ahead of every
					 * later stream's frames, up to a whole
					 * flow control window of data it just
					 * told us it doesn't want.  Close it
					 * without the flush, so the cleanup
					 * purges them and sends RESET_STREAM
					 */
					lwsi_set_skt_unusable(child, 1);
					/* as for RESET_STREAM (G-647) */
					over = lws_quic_reset_budget_spend(nwsi, child);
					lws_close_free_wsi(child, LWS_CLOSE_STATUS_ABNORMAL_CLOSE, "quic stop sending");
					break;
				}
			} lws_end_foreach_dll_safe(d, d1);
			if (over)
				/* closing with H3_EXCESSIVE_LOAD */
				return -1;
			break;
		}

		case LWS_QUIC_FT_MAX_STREAMS_BIDI:
		case LWS_QUIC_FT_MAX_STREAMS_UNIDI:
		case LWS_QUIC_FT_STREAMS_BLOCKED_BIDI:
		case LWS_QUIC_FT_STREAMS_BLOCKED_UNIDI: {
			uint64_t max_streams;
			consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &max_streams);
			if (!consumed) return -1;
			pos += consumed;
			if (max_streams > (1ULL << 60)) {
				lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FRAME_ENCODING_ERROR, type, 0);
				return -1;
			}
			lwsl_wsi_debug(nwsi, "QUIC RX: MAX/BLOCKED STREAMS max_streams %llu", (unsigned long long)max_streams);
			if (qn) {
				if (type == LWS_QUIC_FT_MAX_STREAMS_BIDI) {
					if (max_streams > qn->max_streams_bidi_remote) {
						qn->max_streams_bidi_remote = max_streams;
#if defined(LWS_WITH_CLIENT)
						lws_wsi_mux_apply_queue(nwsi);
#endif
					}
				} else if (type == LWS_QUIC_FT_MAX_STREAMS_UNIDI) {
					if (max_streams > qn->max_streams_unidi_remote) {
						qn->max_streams_unidi_remote = max_streams;
#if defined(LWS_WITH_CLIENT)
						lws_wsi_mux_apply_queue(nwsi);
#endif
                                        }
                                } else if (type == LWS_QUIC_FT_STREAMS_BLOCKED_BIDI ||
					   type == LWS_QUIC_FT_STREAMS_BLOCKED_UNIDI) {
					int unidi = type == LWS_QUIC_FT_STREAMS_BLOCKED_UNIDI;

					/*
					 * The peer waits on a limit we have
					 * credit held back from, returned in
					 * batches: give it what we have now
					 */
					if ((unidi ? qn->max_streams_unidi_local :
						     qn->max_streams_bidi_local) >
					    (unidi ? qn->max_streams_unidi_adv :
						     qn->max_streams_bidi_adv))
						lws_quic_queue_max_streams(nwsi, unidi);
				}
					}
			break;
		}

		case LWS_QUIC_FT_NEW_CONNECTION_ID: {
			uint64_t seq, retire_prior_to;
			consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &seq);
			if (!consumed) return -1;
			pos += consumed;
			consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &retire_prior_to);
			if (!consumed) return -1;
			pos += consumed;
			if (retire_prior_to > seq) {
				lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FRAME_ENCODING_ERROR, type, 0);
				return -1;
			}
			if (pos >= payload_len) return -1;
			uint8_t cid_len = payload[pos++];
			if (cid_len == 0 || cid_len > 20) {
				lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FRAME_ENCODING_ERROR, type, 0);
				return -1;
			}
			if (pos + cid_len + 16 > payload_len) return -1;

			/* see cid-quic.c */
			if (qn && lws_quic_rx_new_cid(nwsi, seq,
					retire_prior_to, &payload[pos],
					cid_len, &payload[pos + cid_len]))
				return -1;

			pos += cid_len + 16;
			break;
		}

		case LWS_QUIC_FT_RETIRE_CONNECTION_ID: {
			uint64_t seq;
			consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &seq);
			if (!consumed) return -1;
			pos += consumed;
			/* see cid-quic.c */
			if (qn && lws_quic_rx_retire_cid(nwsi, seq))
				return -1;
			break;
		}

		case LWS_QUIC_FT_PATH_CHALLENGE:
		case LWS_QUIC_FT_PATH_RESPONSE: {
			/* lws_quic_frame_permitted() kept a response to 1-RTT */
			if (pos + 8 > payload_len) return -1;
			uint8_t path_data[8];
			memcpy(path_data, &payload[pos], 8);
			pos += 8;
			lwsl_wsi_info(nwsi, "QUIC RX: Parsed PATH_CHALLENGE/RESPONSE!");

			if (type == LWS_QUIC_FT_PATH_CHALLENGE && nwsi->quic.qn) {
				/* answered once the packet is parsed */
				memcpy(pc_data, path_data, sizeof(pc_data));
				pc_seen = 1;
			} else if (type == LWS_QUIC_FT_PATH_RESPONSE && nwsi->quic.qn) {
				if (nwsi->quic.qn->path_challenge_pending && !memcmp(nwsi->quic.qn->path_challenge, path_data, 8)) {
					/*
					 * RFC 9000 8.2.2: a PATH_RESPONSE only validates
					 * the path it was received on.  A server probing
					 * a new peer address must see the response come
					 * from that address; the same data from the old
					 * path (or from anywhere else) proves nothing
					 * about the new one and must not commit it.
					 */
					if (nwsi->quic.qn->is_server &&
					    nwsi->quic.qn->probing_sa46_valid &&
					    (!sa46 || !lws_quic_sa46_same_path(sa46,
						&nwsi->quic.qn->probing_sa46))) {
						lwsl_wsi_notice(nwsi, "QUIC RX: PATH_RESPONSE not from probed path, ignoring");
						break;
					}

					lwsl_wsi_notice(nwsi, "QUIC RX: Path validated via PATH_RESPONSE!");
					nwsi->quic.qn->address_validated = 1;
					nwsi->quic.qn->path_challenge_pending = 0;

					if (nwsi->quic.qn->probing_sa46_valid) {
						/*
						 * A pending path probe succeeded.
						 *
						 * Server side (peer-address-change / NAT
						 * rebinding): adopt the new peer address.
						 *
						 * Client side (preferred_address, RFC 9000
						 * §9.6): the socket was already re-targeted
						 * at the preferred address by the probe
						 * helper, so path_sa46 is already correct;
						 * we just finalize and reset the path state.
						 */
						if (nwsi->quic.qn->is_server) {
							nwsi->quic.qn->path_sa46 =
								nwsi->quic.qn->probing_sa46;
							lws_sul_cancel(&nwsi->quic.qn->path_probe_sul);
							nwsi->quic.qn->probe_bytes_received = 0;
							nwsi->quic.qn->probe_bytes_sent = 0;
							nwsi->quic.qn->probe_fails = 0;
						}
						nwsi->quic.qn->probing_sa46_valid = 0;
						nwsi->quic.qn->prefaddr_active = 0;
						nwsi->quic.qn->prefaddr_committed = 1;
						lws_sul_cancel(&nwsi->quic.qn->prefaddr_sul);
						lwsl_wsi_notice(nwsi,
							"QUIC: PATH_RESPONSE validated, %s migration committed",
							nwsi->quic.qn->is_server ?
								"server" :
								"preferred_address");

						/*
						 * Commit the path to IO, so its
						 * route tracking (netlink
						 * route-teardown culling,
						 * routability) and what it reports
						 * as the peer follow the path we
						 * are actually using now, not the
						 * pre-migration one.  path_sa46
						 * holds the committed peer address
						 * for both sides.
						 */
						lws_io_path(nwsi, LWS_IOPATH_COMMIT,
							    &nwsi->quic.qn->path_sa46);

						/* Reset CC / RTT / PMTUD (RFC 9000 9.3.3) */
						if (nwsi->quic.qn->cc_ops &&
						    nwsi->quic.qn->cc_ops->init) {
							nwsi->quic.qn->cc_ops->init(nwsi);
						}
						nwsi->quic.qn->smoothed_rtt = 0;
						nwsi->quic.qn->rttvar = 0;
						nwsi->quic.qn->latest_rtt = 0;
						nwsi->quic.qn->rtt_sample_us = 0;
						lws_quic_pmtud_reset(nwsi->quic.qn);
					}

					/*
					 * The path it came on is validated
					 * (RFC 9000 8.2.2): a newly committed one
					 * is hearsay until now, and may be a
					 * new peer's, already at its limit
					 */
					if (lws_quic_peer_proven(nwsi, sa46,
						LWS_PEER_CRED_ROUTABLE)) {
						lws_quic_enter_closing_state(nwsi,
							LWS_QUIC_ERR_CONNECTION_REFUSED,
							0, 0);
						return -1;
					}
				} else {
					lwsl_wsi_notice(nwsi, "QUIC RX: Spurious or mismatched PATH_RESPONSE, ignoring");
				}
			}
			break;
		}

		case 0x1e: /* HANDSHAKE_DONE */
			lwsl_wsi_info(nwsi, "QUIC RX: Parsed HANDSHAKE_DONE!");
			if (nwsi->quic.qn && nwsi->quic.qn->is_server) {
				/* Clients SHOULD NOT send HANDSHAKE_DONE. Server MUST treat as PROTOCOL_VIOLATION */
				lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_PROTOCOL_VIOLATION, type, 0);
				return -1;
			} else {
				lws_quic_discard_keys(nwsi, LWS_QUIC_LEVEL_HANDSHAKE);

				if (nwsi->quic.qn &&
				    !nwsi->quic.qn->handshake_confirmed) {
					nwsi->quic.qn->handshake_confirmed = 1;
					/* see what the path takes, beyond 1200 */
					lws_quic_pmtud_kick(nwsi->quic.qn);
					/* give the server more CIDs of ours */
					if (lws_quic_loc_cid_issue(nwsi))
						return -1;
				}

				/*
				 * Now that the server confirmed handshake completion,
				 * both sides have APP keys — safe to execute a deferred
				 * preferred_address migration.
				 */
				if (nwsi->quic.qn && nwsi->quic.qn->prefaddr_pending)
					lws_quic_client_probe_preferred_address(nwsi,
						&nwsi->quic.qn->probing_sa46,
						&nwsi->quic.qn->prefaddr_rem_cid,
						nwsi->quic.qn->prefaddr_rem_token);
			}
			break;

		case LWS_QUIC_FT_NEW_TOKEN: {
			uint64_t token_len;
			consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &token_len);
			if (!consumed) return -1;
			pos += consumed;
			if (token_len > payload_len - pos) return -1;
			pos += (size_t)token_len;
			lwsl_wsi_info(nwsi, "QUIC RX: Parsed NEW_TOKEN! length %llu", (unsigned long long)token_len);
			if (nwsi->quic.qn && nwsi->quic.qn->is_server) {
				/* Server MUST treat NEW_TOKEN from client as PROTOCOL_VIOLATION */
				lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_PROTOCOL_VIOLATION, type, 0);
				return -1;
			}
			break;
		}

		case LWS_QUIC_FT_DATAGRAM:
		case LWS_QUIC_FT_DATAGRAM + 1: {
			uint64_t datagram_len;
			if (type & 1) { /* with LEN */
				consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &datagram_len);
				if (!consumed) return -1;
				pos += consumed;
			} else {
				datagram_len = payload_len - pos;
			}
			if (datagram_len > payload_len - pos) {
				lwsl_wsi_notice(nwsi, "QUIC RX: Truncated DATAGRAM frame");
				return -1;
			}
			lwsl_wsi_notice(nwsi, "QUIC RX: Parsed DATAGRAM! len %llu", (unsigned long long)datagram_len);

			/* Parse Quarter Session ID for WebTransport */
			uint64_t qsid = 0;
			size_t qsid_len = lws_quic_parse_varint(&payload[pos], (size_t)datagram_len, &qsid);
			lwsl_wsi_notice(nwsi, "QUIC RX: datagram qsid=%llu, qsid_len=%zu", (unsigned long long)qsid, qsid_len);
			if (qsid_len > 0 && qsid_len <= (size_t)datagram_len) {
				uint64_t sid = qsid * 4;
				struct lws *wsi_session = lws_quic_stream_find(nwsi, sid);
				lwsl_wsi_notice(nwsi, "QUIC RX: wsi_session found=%p (is_session=%d)", wsi_session, wsi_session ? wsi_session->wt.is_session : 0);
				if (wsi_session && wsi_session->wt.is_session && wsi_session->a.protocol && wsi_session->a.protocol->callback) {
					int n;

					/* Route the datagram payload to the WebTransport session's callback */
					n = wsi_session->a.protocol->callback(wsi_session, LWS_CALLBACK_RECEIVE,
						wsi_session->user_space, &payload[pos + qsid_len], (size_t)(datagram_len - qsid_len));

					/*
					 * Same rule as the STREAM path
					 * (lws_quic_rx_deliver_protocol): the
					 * callback may have closed the session
					 * synchronously, so re-find it before
					 * touching it again, and a nonzero
					 * return asks for the session stream
					 * to close after this rx pass.
					 */
					if (lws_quic_stream_find(nwsi, sid) != wsi_session)
						wsi_session = NULL;

					if (n && wsi_session) {
						lwsl_wsi_info(wsi_session, "QUIC RX: protocol asked to close WT session");
						if (wsi_session->quic.qs)
							wsi_session->quic.qs->close_after_rx = 1;
					}
				}
			}

			pos += (size_t)datagram_len;
			break;
		}

		default:
			if ((type & 0xf8) == LWS_QUIC_FT_STREAM) {
				uint64_t stream_id;
				consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &stream_id);
				if (!consumed) return -1;
				pos += consumed;

				int is_peer_initiated = (stream_id & 1) != (qn->is_server ? 1 : 0);
				int is_unidirectional = (stream_id & 2);
				if (is_peer_initiated) {
					if (lws_quic_peer_stream_over_limit(qn, stream_id)) {
						lwsl_wsi_notice(nwsi, "QUIC RX: Stream ID %llu exceeds limit", (unsigned long long)stream_id);
						lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_STREAM_LIMIT_ERROR, type, 0);
						return -1;
					}
				}

				if (type & 0x04) { /* OFF */
					consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &offset);
					if (!consumed) return -1;
					pos += consumed;
				} else {
					offset = 0;
				}

				if (type & 0x02) { /* LEN */
					consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &len);
					if (!consumed) return -1;
					pos += consumed;
				} else {
					len = payload_len - pos;
				}

				if (len > payload_len - pos) {
					lwsl_wsi_notice(nwsi, "QUIC RX: Truncated STREAM frame");
					return -1;
				}



				int fin = (type & 0x01) ? 1 : 0;
				lwsl_wsi_info(nwsi, "QUIC RX: Parsed STREAM! id %llu, off %llu, len %llu, fin %d",
					(unsigned long long)stream_id, (unsigned long long)offset, (unsigned long long)len, fin);

				is_unidirectional = (stream_id & 2);

				struct lws *wsi_child = lws_quic_stream_find(nwsi, stream_id);

				int is_locally_initiated = lwsi_role_client(nwsi) ? !(stream_id & 1) : (stream_id & 1);

				if (is_locally_initiated) {
					uint64_t next_sid = is_unidirectional ? qn->next_stream_id_unidi_local : qn->next_stream_id_bidi_local;

					if (is_unidirectional || (!wsi_child && stream_id >= next_sid)) {
						lwsl_wsi_notice(nwsi, "QUIC RX: Invalid STREAM frame on stream ID %llu (is_locally_initiated=1)", (unsigned long long)stream_id);
						/* RFC 9000 19.8: A receiver MUST terminate the connection with STREAM_STATE_ERROR if it receives a STREAM frame for a locally-initiated stream that has not yet been created, or for a send-only stream */
						lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_STREAM_STATE_ERROR, type, 0);
						return -1;
					}

					/* If wsi_child is NULL, it means the stream was already closed!
					 * We should ignore the frame! */
					if (!wsi_child) {
						/* Skip payload */
						pos += len;
						ack_eliciting = carries = 1;
						continue;
					}
				}

				/*
				 * A stream of the peer's we have, however it
				 * came to be (the connection's first one is
				 * made with it), is opened now
				 */
				if (wsi_child && is_peer_initiated &&
				    !lws_quic_idtr_is_opened(&qn->peer_opened[
						is_unidirectional ? 1 : 0],
						stream_id >> 2)) {
					if (lws_quic_idtr_open(&qn->peer_opened[
						is_unidirectional ? 1 : 0],
						stream_id >> 2)) {
						lws_quic_enter_closing_state(nwsi,
							LWS_QUIC_ERR_INTERNAL_ERROR,
							type, 0);
						return -1;
					}
					/*
					 * stream 0 is a request stream from
					 * now: the connection is not idle
					 */
					lws_quic_server_idle_check(nwsi);
				}

				if (!wsi_child) {
					struct lws_quic_idtr *t = &qn->peer_opened[
							is_unidirectional ? 1 : 0];

					/* Enforce MAX_STREAMS limit before creating a new stream */
					if (lws_quic_peer_stream_over_limit(qn, stream_id)) {
						lwsl_wsi_notice(nwsi, "QUIC RX: Stream ID %llu exceeds limit", (unsigned long long)stream_id);
						lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_STREAM_LIMIT_ERROR, type, 0);
						return -1;
					}

					/*
					 * One of the peer's we opened, and have
					 * closed since: this is late, eg, a
					 * retransmission of what we already
					 * had.  A new stream for it would act
					 * on its request again.
					 */
					if (lws_quic_idtr_is_opened(t, stream_id >> 2)) {
						lwsl_wsi_info(nwsi, "QUIC RX: STREAM for "
							      "closed stream %llu",
							      (unsigned long long)stream_id);
						pos += len;
						ack_eliciting = carries = 1;
						continue;
					}

					if (lws_quic_idtr_open(t, stream_id >> 2)) {
						lws_quic_enter_closing_state(nwsi,
							LWS_QUIC_ERR_INTERNAL_ERROR, type, 0);
						return -1;
					}

#if defined(LWS_ROLE_H3)
					/*
					 * An h3 server may not open a request
					 * stream on its client, only one of a
					 * WebTransport session's streams
					 */
					if (nwsi->h3.h3n && !is_unidirectional &&
					    !lws_h3_peer_bidi_allowed(nwsi)) {
						lwsl_wsi_notice(nwsi, "QUIC RX: h3 "
							"server opened bidi "
							"stream %llu",
							(unsigned long long)stream_id);
						lws_quic_enter_closing_state(nwsi,
							LWS_H3_STREAM_CREATION_ERROR,
							0, 1);
						return -1;
					}
#endif

					/* Peer initiated a new stream. We must create a child WSI! */
					wsi_child = lws_create_new_server_wsi(nwsi->a.vhost, nwsi->tsi, LWSLCG_WSI_MUX, "quic stream");
					if (!wsi_child) return -1;
					
					lws_wsi_mux_insert(wsi_child, nwsi, stream_id);
					wsi_child->mux.my_sid = stream_id;
					
					/* Inherit the role from the network WSI, but use H3 role if H3 ALPN was negotiated */
#if defined(LWS_ROLE_H3)
					lws_wsi_event_role(wsi_child, LWS_WSIEV_STREAM_OPENED,
							   nwsi->h3.h3n ? &role_ops_h3 : nwsi->role_ops);
#else
					lws_wsi_event_role(wsi_child, LWS_WSIEV_STREAM_OPENED, nwsi->role_ops);
#endif
					
					wsi_child->quic.qs = lws_zalloc(sizeof(*wsi_child->quic.qs), "quic stream");
					if (wsi_child->quic.qs) {
						wsi_child->quic.qs->wsi = wsi_child;
						wsi_child->quic.qs->stream_id = stream_id;
						wsi_child->quic.qs->is_unidirectional = (uint8_t)((stream_id & 0x02) != 0 ? 1 : 0);
						wsi_child->quic.qs->is_server_initiated = (uint8_t)((stream_id & 0x01) != 0 ? 1 : 0);
						lws_quic_stream_flow_init(wsi_child, nwsi);
					} else {
						lws_close_free_wsi(wsi_child, LWS_CLOSE_STATUS_NOSTATUS, "quic stream oom");
						return -1;
					}

					/* a new request stream means we are not idle */
					lws_quic_server_idle_check(nwsi);
					
#if defined(LWS_ROLE_H3)
					wsi_child->h3.h3n = nwsi->h3.h3n;
					wsi_child->h3.qpack_tx_encoder = nwsi->h3.qpack_tx_encoder;
#endif

					if (lwsi_role_client(nwsi)) {
#if defined(LWS_WITH_CLIENT)
						if (lwsi_role_client(wsi_child))
							wsi_child->client_mux_substream = 1;
						else
							wsi_child->client_mux_substream = 0;
#endif
					} else
						wsi_child->mux_substream = 1;
					
					/*
					 * Bind to protocol.  This takes care of
					 * allocating the per-session user space
					 * and the protocol bind callback, so the
					 * adoption callback below is delivered
					 * the same way as on other roles.
					 */
					if (nwsi->a.protocol &&
					    lws_bind_protocol(wsi_child, nwsi->a.protocol, __func__))
						return -1;

					if (wsi_child->a.protocol && wsi_child->a.protocol->callback) {
						wsi_child->a.protocol->callback(wsi_child, LWS_CALLBACK_SERVER_NEW_CLIENT_INSTANTIATED, wsi_child->user_space, NULL, 0);
					}

				}

				/* Dynamic Flow Control Enforcement */
				if (wsi_child && wsi_child->quic.qs) {
					uint64_t new_highest = offset + len;
					
					/* Enforce Stream Limit */
					if (new_highest > wsi_child->quic.qs->rx_max_data || new_highest < offset) {
						lwsl_wsi_notice(nwsi, "QUIC RX: Stream offset %llu + len %llu exceeds dynamic stream flow control limit (%llu)", 
							(unsigned long long)offset, (unsigned long long)len, (unsigned long long)wsi_child->quic.qs->rx_max_data);
						lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FLOW_CONTROL_ERROR, type, 0);
						return -1;
					}

					/* Enforce Connection Limit */
					if (new_highest > wsi_child->quic.qs->highest_rx_offset) {
						uint64_t diff = new_highest - wsi_child->quic.qs->highest_rx_offset;
						wsi_child->quic.qs->highest_rx_offset = new_highest;
						
						nwsi->quic.qn->highest_rx_offset += diff;
						if (nwsi->quic.qn->highest_rx_offset > nwsi->quic.qn->rx_max_data) {
							lwsl_wsi_notice(nwsi, "QUIC RX: Total bytes (%llu) exceeds dynamic connection flow control limit (%llu)", 
								(unsigned long long)nwsi->quic.qn->highest_rx_offset, (unsigned long long)nwsi->quic.qn->rx_max_data);
							lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FLOW_CONTROL_ERROR, type, 0);
							return -1;
						}
						lws_quic_rx_est_sync(wsi_child, nwsi);
					}
				}

				/* Deliver stream data via Reassembly Buffer */
				if (wsi_child && wsi_child->quic.qs) {
					if (fin) {
						if (wsi_child->quic.qs->fin_received && wsi_child->quic.qs->rx_final_size != offset + len) {
							lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FINAL_SIZE_ERROR, type, 0);
							return -1;
						}
						wsi_child->quic.qs->fin_received = 1;
						wsi_child->quic.qs->rx_final_size = offset + len;
					} else {
						if (wsi_child->quic.qs->fin_received && offset + len > wsi_child->quic.qs->rx_final_size) {
							lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FINAL_SIZE_ERROR, type, 0);
							return -1;
						}
					}
					/*
					 * A stream whose protocol asked for it to be
					 * closed (nonzero callback return) gets no
					 * more deliveries; it is closed once this rx
					 * pass completes.
					 */
					if ((len || fin) && !wsi_child->quic.qs->close_after_rx) {
						lws_quic_rx_reassemble(nwsi, wsi_child, wsi_child->quic.qs,
							       offset, &payload[pos], (size_t)len, 0, level);
					}
				}

				pos += (size_t)len;
				break;
			} else if (type == LWS_QUIC_FT_MAX_DATA || type == LWS_QUIC_FT_DATA_BLOCKED) {
				uint64_t max_data;
				consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &max_data);
				if (!consumed) return -1;
				pos += consumed;

				lwsl_wsi_info(nwsi, "QUIC RX: Parsed %s frame! max_data %llu",
					type == LWS_QUIC_FT_MAX_DATA ? "MAX_DATA" : "DATA_BLOCKED", (unsigned long long)max_data);

				if (type == LWS_QUIC_FT_MAX_DATA) {
					/* max_data is absolute, up to 2^62 - 1 */
					int32_t delta = lws_txc_limit_raise(nwsi->txc.tx_cr,
							max_data, nwsi->quic.qn->tx_conn_offset);

					if (delta)
						lws_wsi_tx_credit(nwsi, LWSTXCR_US_TO_PEER, delta);
				}
				break;
			} else if (type == LWS_QUIC_FT_MAX_STREAM_DATA || type == LWS_QUIC_FT_STREAM_DATA_BLOCKED) {
				uint64_t stream_id, max_stream_data;
				consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &stream_id);
				if (!consumed) return -1;
				pos += consumed;
				consumed = lws_quic_parse_varint(&payload[pos], payload_len - pos, &max_stream_data);
				if (!consumed) return -1;
				pos += consumed;

				int is_peer_initiated = (stream_id & 1) != (qn->is_server ? 1 : 0);
				int is_unidirectional = (stream_id & 2);
				struct lws *wsi_child = lws_quic_stream_find(nwsi, stream_id);

				if (is_peer_initiated) {
					if (lws_quic_peer_stream_over_limit(qn, stream_id)) {
						lwsl_wsi_notice(nwsi, "QUIC RX: Stream ID %llu exceeds limit", (unsigned long long)stream_id);
						lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_STREAM_LIMIT_ERROR, type, 0);
						return -1;
}
				}

				if (!is_peer_initiated) {
					if (!wsi_child) {
						uint64_t next_id = is_unidirectional ? qn->next_stream_id_unidi_local : qn->next_stream_id_bidi_local;
						if (stream_id >= next_id) {
							lwsl_wsi_notice(nwsi, "QUIC RX: %s on never-created stream ID %llu", 
								type == LWS_QUIC_FT_MAX_STREAM_DATA ? "MAX_STREAM_DATA" : "STREAM_DATA_BLOCKED",
								(unsigned long long)stream_id);
							lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_STREAM_STATE_ERROR, type, 0);
							return -1;
						}
						lwsl_wsi_info(nwsi, "QUIC RX: Ignoring %s on already closed stream ID %llu",
							type == LWS_QUIC_FT_MAX_STREAM_DATA ? "MAX_STREAM_DATA" : "STREAM_DATA_BLOCKED",
							(unsigned long long)stream_id);
						break;
					}
					if (is_unidirectional && type == LWS_QUIC_FT_STREAM_DATA_BLOCKED) {
						lwsl_wsi_notice(nwsi, "QUIC RX: STREAM_DATA_BLOCKED on receive-only stream ID %llu",
							(unsigned long long)stream_id);
						lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_STREAM_STATE_ERROR, type, 0);
						return -1;
					}
				} else {
					if (is_unidirectional && type == LWS_QUIC_FT_MAX_STREAM_DATA) {
						lwsl_wsi_notice(nwsi, "QUIC RX: MAX_STREAM_DATA on receive-only stream ID %llu",
							(unsigned long long)stream_id);
						lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_STREAM_STATE_ERROR, type, 0);
						return -1;
					}
				}

				lwsl_wsi_info(nwsi, "QUIC RX: Parsed %s frame! stream_id %llu, max_stream_data %llu",
					type == LWS_QUIC_FT_MAX_STREAM_DATA ? "MAX_STREAM_DATA" : "STREAM_DATA_BLOCKED",
					(unsigned long long)stream_id, (unsigned long long)max_stream_data);

				if (type == LWS_QUIC_FT_MAX_STREAM_DATA) {
					struct lws *child = lws_quic_stream_find(nwsi, stream_id);
					if (child) {
						int32_t delta = lws_txc_limit_raise(child->txc.tx_cr,
							max_stream_data, child->quic.qs ?
								child->quic.qs->tx_offset : 0);

						if (delta)
							lws_wsi_tx_credit(child, LWSTXCR_US_TO_PEER, delta);
					}
				}
				break;
			}

                        lwsl_wsi_notice(nwsi, "QUIC RX: Unhandled frame type 0x%x, aborting parse of packet",
                                      (unsigned int)type);
                        /* RFC 9000 12.4: If a frame of an unknown type is received, the endpoint MUST
                         * respond with a connection error of type FRAME_ENCODING_ERROR. */
                        lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_FRAME_ENCODING_ERROR, type, 0);
                        return -1;
		}
		if (type != LWS_QUIC_FT_PADDING && type != LWS_QUIC_FT_ACK && type != LWS_QUIC_FT_ACK_ECN && type != 0x1c && type != 0x1d) {
			ack_eliciting = 1;
			if (type != LWS_QUIC_FT_PING)
				carries = 1;
		}
	}

	/*
	 * RFC 9000 8.2.2: a PATH_CHALLENGE is answered with a PATH_RESPONSE.
	 * A packet's challenges all came from the same place, so only its
	 * last is answered, and that replaces any answer still waiting to go
	 * there: otherwise each 9-byte challenge has us keep a frame, in
	 * pending and then in flight, until it is acked or lost
	 */
	if (pc_seen) {
		if (nwsi && !nwsi->quic.qn)
			nwsi = lws_get_quic_network_wsi(nwsi);
		if (nwsi && nwsi->quic.qn && !nwsi->quic.qn->is_closing)
			lws_quic_queue_path_response(nwsi, pc_data, sa46);
	}

	return ack_eliciting ? 1 + carries : 0;
}

int
lws_quic_parse_transport_parameters(struct lws *wsi, const uint8_t *buf, size_t len)
{
	struct lws_quic_netconn *qn = wsi->quic.qn;
	size_t pos = 0, consumed;
	uint64_t param_id, param_len, val = 0;
	uint64_t seen_params[64];
	size_t num_seen = 0;

	if (!qn)
		return -1;

	int seen_initial_source_cid = 0, seen_odcid = 0, seen_rscid = 0;

	while (pos < len) {
		consumed = lws_quic_parse_varint(&buf[pos], len - pos, &param_id);
		if (!consumed) return -1;
		pos += consumed;

		consumed = lws_quic_parse_varint(&buf[pos], len - pos, &param_len);
		if (!consumed) return -1;
		pos += consumed;

		if (param_len > len - pos)
			return -1;

		lwsl_wsi_info(wsi, "QUIC TP: ID 0x%llx, len %llu", (unsigned long long)param_id, (unsigned long long)param_len);
			if (param_id >= 4 && param_id <= 7) {
				uint64_t v = 0;
				if (lws_quic_parse_varint(&buf[pos], param_len, &v) == param_len)
					lwsl_wsi_info(wsi, "QUIC TP FLOW CONTROL param 0x%llx = %llu", (unsigned long long)param_id, (unsigned long long)v);
			}

		/* Check for duplicates */
		for (size_t i = 0; i < num_seen; i++) {
			if (seen_params[i] == param_id) {
						lwsl_wsi_err(wsi, "QUIC TP error: Duplicate parameter ID %llu", (unsigned long long)param_id);
				return -1;
			}
		}
		if (num_seen >= LWS_ARRAY_SIZE(seen_params)) {
			lwsl_wsi_err(wsi, "QUIC TP error: Too many transport parameters");
			return -1;
		}
		seen_params[num_seen++] = param_id;

		switch (param_id) {
		case 0x11: { /* version_information */
			uint32_t chosen;

			if (param_len < 4 || (param_len % 4) != 0) {
				lwsl_wsi_err(wsi, "QUIC TP error: version_information bad length");
				return -1;
			}
			/*
			 * RFC 9368 4: its Chosen Version is the version the
			 * peer was in when it sent it: the client's first
			 * Initial's, or the one the server chose, which we
			 * moved to on its first Initial.  The handshake
			 * authenticates it, so a version changed on the path
			 * shows here.  (A server chose before the ClientHello
			 * reached TLS, see lws_tls_quic_rx_crypto().)
			 */
			chosen = lws_ser_ru32be(&buf[pos]);
			if (chosen != (qn->is_server ? qn->original_version :
						       qn->version)) {
				lwsl_wsi_err(wsi, "QUIC TP error: chosen version "
					     "0x%08x is not ours, 0x%08x",
					     (unsigned int)chosen,
					     (unsigned int)qn->version);
				return LWS_QUIC_TP_ERR_VERSION;
			}
			break;
		}
		/*
		 * RFC 9000 7.3: the connection IDs the handshake used are
		 * repeated in the transport parameters, which the handshake
		 * authenticates, so a peer (or anyone who injected or
		 * rewrote Initials on the path) that disagrees with what we
		 * saw is refused
		 */
		case 0x0f: /* initial_source_connection_id */
			if (!qn->peer_iscid_set ||
			    param_len != qn->peer_iscid.len ||
			    (param_len && memcmp(&buf[pos], qn->peer_iscid.id,
						 (size_t)param_len))) {
				lwsl_wsi_err(wsi, "QUIC TP error: initial_source_connection_id mismatch");
				return -1;
			}
			seen_initial_source_cid = 1;
			break;
		case 0x00: /* original_destination_connection_id */
			if (qn->is_server) {
				/* Client cannot send this */
				lwsl_wsi_err(wsi, "QUIC TP error: Client sent original_destination_connection_id");
				return -1;
			}
			if (param_len != qn->orig_dcid.len ||
			    (param_len && memcmp(&buf[pos], qn->orig_dcid.id,
						 (size_t)param_len))) {
				lwsl_wsi_err(wsi, "QUIC TP error: original_destination_connection_id mismatch");
				return -1;
			}
			seen_odcid = 1;
			break;
		case 0x01: /* max_idle_timeout (milliseconds, 0 for none) */
			if (lws_quic_parse_varint(&buf[pos], param_len, &val) != param_len)
				return -1;
			/* RFC 9000 10.1: the shorter of both sides' applies */
			qn->peer_max_idle_timeout_ms = val;
			break;
		case 0x03: /* max_udp_payload_size */
			if (lws_quic_parse_varint(&buf[pos], param_len, &val) == param_len) {
				if (val < 1200) {
					lwsl_wsi_err(wsi, "QUIC TP error: max_udp_payload_size %llu < 1200", (unsigned long long)val);
					return -1;
				}
				/* it bounds the PMTUD search's ceiling */
				qn->peer_max_udp_payload = val > 65527 ? 65527 :
							   (uint32_t)val;
			} else return -1;
			break;
		case 0x04: /* initial_max_data */
			if (lws_quic_parse_varint(&buf[pos], param_len, &val) == param_len) {
				struct lws *nwsi = qn->nwsi ? qn->nwsi : wsi;

				qn->peer_initial_max_data = val;
				/*
				 * The connection's tx credit is what's left of
				 * this absolute limit (up to 2^62 - 1), after
				 * anything we already sent as 0-RTT.  It's what
				 * we may send, so it says nothing about what the
				 * peer may send us, peer_tx_cr_est.
				 */
				nwsi->txc.tx_cr = lws_txc_limit_to_cr(val,
							qn->tx_conn_offset);
			} else return -1;
			break;
		case 0x05: /* initial_max_stream_data_bidi_local */
			if (lws_quic_parse_varint(&buf[pos], param_len, &val) == param_len) {
				qn->peer_initial_max_stream_data_bidi_local = val; 
			} else return -1;
			break;
		case 0x06: /* initial_max_stream_data_bidi_remote */
			if (lws_quic_parse_varint(&buf[pos], param_len, &val) == param_len) {
				qn->peer_initial_max_stream_data_bidi_remote = val;
			} else return -1;
			break;
		case 0x07: /* initial_max_stream_data_uni */
			if (lws_quic_parse_varint(&buf[pos], param_len, &val) == param_len) {
				qn->peer_initial_max_stream_data_uni = val;
			} else return -1;
			break;
		case 0x08: /* initial_max_streams_bidi */
			if (lws_quic_parse_varint(&buf[pos], param_len, &val) == param_len) {
				/*
				 * Q-9: RFC 9000 §18.2 caps initial_max_streams at
				 * 2^60.  Without this, a malicious peer advertises
				 * an enormous value and later stream-creation
				 * checks against max_streams_*_remote let it open
				 * unlimited streams (memory-exhaustion DoS).  The
				 * MAX_STREAMS *frame* path already caps at 2^60;
				 * mirror that here.  Caller closes with
				 * TRANSPORT_PARAMETER_ERROR on our -1.
				 */
				if (val > (1ULL << 60)) {
					lwsl_wsi_err(wsi, "QUIC TP error: "
						     "initial_max_streams_bidi %llu > 2^60",
						     (unsigned long long)val);
					return -1;
				}
				qn->max_streams_bidi_remote = val;
			} else return -1;
			break;
		case 0x09: /* initial_max_streams_uni */
			if (lws_quic_parse_varint(&buf[pos], param_len, &val) == param_len) {
				if (val > (1ULL << 60)) {
					lwsl_wsi_err(wsi, "QUIC TP error: "
						     "initial_max_streams_uni %llu > 2^60",
						     (unsigned long long)val);
					return -1;
				}
				qn->max_streams_unidi_remote = val;
			} else return -1;
			break;
		case 0x0a: /* ack_delay_exponent */
			if (lws_quic_parse_varint(&buf[pos], param_len, &val) == param_len) {
				if (val > 20) {
					lwsl_wsi_err(wsi, "QUIC TP error: ack_delay_exponent %llu > 20", (unsigned long long)val);
					return -1;
				}
				qn->peer_ack_delay_exponent = val;
			} else return -1;
			break;
		case 0x20: /* max_datagram_frame_size */
			if (lws_quic_parse_varint(&buf[pos], param_len, &val) == param_len) {
				qn->peer_max_datagram_frame_size = val;
			} else return -1;
			break;
		case 0x0b: /* max_ack_delay (milliseconds, RFC 9000 §18.2) */
			if (lws_quic_parse_varint(&buf[pos], param_len, &val) == param_len) {
				if (val >= 16384) { /* 2^14 */
					lwsl_wsi_err(wsi, "QUIC TP error: max_ack_delay %llu >= 16384", (unsigned long long)val);
					return -1;
				}
				/*
				 * Bound our own delayed-ACK dwell time by what the peer
				 * advertises it is willing to wait (RFC 9000 §13.2.1).
				 * Stored in microseconds; defaults to 25ms if omitted.
				 */
				qn->peer_max_ack_delay_us = (lws_usec_t)val * LWS_US_PER_MS;
			} else return -1;
			break;
		case 0x0e: /* active_connection_id_limit */
			if (lws_quic_parse_varint(&buf[pos], param_len, &val) == param_len) {
				if (val < 2) {
					lwsl_wsi_err(wsi, "QUIC TP error: active_connection_id_limit %llu < 2", (unsigned long long)val);
					return -1;
				}
				/* how many of our CIDs it holds at once */
				qn->peer_cid_limit = val;
			} else return -1;
			break;
		case 0x10: /* retry_source_connection_id */
			if (qn->is_server) {
				/* Client cannot send these */
				lwsl_wsi_err(wsi, "QUIC TP error: Client sent server-only parameter %llu", (unsigned long long)param_id);
				return -1;
			}
			/* only present, and matching, if we followed a Retry */
			if (!qn->retry_scid.len ||
			    param_len != qn->retry_scid.len ||
			    memcmp(&buf[pos], qn->retry_scid.id, (size_t)param_len)) {
				lwsl_wsi_err(wsi, "QUIC TP error: retry_source_connection_id mismatch");
				return -1;
			}
			seen_rscid = 1;
			break;
		case 0x02: /* stateless_reset_token */
			if (qn->is_server) {
				/* Client cannot send these */
				lwsl_wsi_err(wsi, "QUIC TP error: Client sent server-only parameter %llu", (unsigned long long)param_id);
				return -1;
			}
			                        if (param_len != 16) {
                                lwsl_wsi_err(wsi, "QUIC TP error: stateless_reset_token length %llu != 16", (unsigned long long)param_len);
                                return -1;
                        }
                        memcpy(qn->rem_stateless_reset_token, &buf[pos], 16);
                        break;
#if defined(LWS_WITH_CLIENT)
		case 0x0d: /* preferred_address */
			if (qn->is_server) {
				/* Client cannot send these */
				lwsl_wsi_err(wsi, "QUIC TP error: Client sent server-only parameter %llu", (unsigned long long)param_id);
				return -1;
			}
			/*
			 * RFC 9000 §18.2 layout: 4 IPv4 + 2 v4 port + 16 IPv6
			 * + 2 v6 port + 1 cid-len + cid + 16 stateless-reset.
			 * An all-zero IPv4 address means "no IPv4 advertised".
			 */
			if (param_len >= 4 + 2 + 16 + 2 + 1) {
				lws_sockaddr46 pref;
				struct lws_quic_cid pcid;
				uint8_t token[16];
				uint16_t port;
				const uint8_t *v4 = &buf[pos];
				size_t off = pos + 4 + 2 + 16 + 2;
				int have_cid = 0;

				memset(&pref, 0, sizeof(pref));
				memset(&pcid, 0, sizeof(pcid));

				/*
				 * An all-zero address of a family means "not
				 * advertised".  When both are advertised, prefer
				 * the family the connection is already using:
				 * migrating across families mid-connection is
				 * legal but needs the server to handle the new
				 * path on the other family, and keeping to the
				 * current family matches what the server
				 * accepted us on.
				 */
				{
					int have_v4 = (v4[0] | v4[1] | v4[2] | v4[3]) != 0;
#if defined(LWS_WITH_IPV6)
					const uint8_t *v6 = &buf[pos + 6];
					uint16_t v6port = (uint16_t)((buf[pos + 22] << 8) |
								buf[pos + 23]);
					int have_v6 = 0, i;

					for (i = 0; i < 16; i++)
						if (v6[i])
							have_v6 = 1;
					have_v6 = have_v6 && v6port;

					if (have_v6 && (!have_v4 ||
					    (qn->nwsi &&
					     qn->path_sa46.sa4.sin_family
								== AF_INET6))) {
						pref.sa6.sin6_family = AF_INET6;
						memcpy(&pref.sa6.sin6_addr, v6, 16);
						port = v6port;
					} else
#endif
					if (have_v4) {
						pref.sa4.sin_family = AF_INET;
						memcpy(&pref.sa4.sin_addr.s_addr, v4, 4);
						port = (uint16_t)((v4[4] << 8) | v4[5]);
					} else {
#if defined(LWS_WITH_IPV6)
						/* nothing advertised we can use */
						break;
#else
						lwsl_wsi_notice(wsi,
							"QUIC TP: preferred_address IPv6-only but no IPV6 build");
						break;
#endif
					}
				}
				sa46_sockport(&pref, htons(port));

				if (off < pos + param_len) {
					uint8_t clen = buf[off++];
					if (clen && clen <= LWS_QUIC_MAX_CID_LEN &&
					    off + clen + 16 <= pos + param_len) {
						pcid.len = clen;
						memcpy(pcid.id, &buf[off], clen);
						memcpy(token, &buf[off + clen], 16);
						have_cid = 1;
					}
				}

				if (port && qn->nwsi)
					lws_quic_client_probe_preferred_address(
						qn->nwsi, &pref,
						have_cid ? &pcid : NULL,
						have_cid ? token : NULL);
			}
			break;
#endif
		default:
			break;
		}

		pos += param_len;
	}

	if (pos != len) {
		lwsl_wsi_err(wsi, "QUIC TP error: buffer not fully consumed");
		return -1;
	}

	if (!seen_initial_source_cid) {
		lwsl_wsi_err(wsi, "QUIC TP error: initial_source_connection_id is missing");
		return -1;
	}

	if (!qn->is_server && !seen_odcid) {
		lwsl_wsi_err(wsi, "QUIC TP error: original_destination_connection_id is missing");
		return -1;
	}

	if (!qn->is_server && qn->retry_scid.len && !seen_rscid) {
		lwsl_wsi_err(wsi, "QUIC TP error: retry_source_connection_id is missing after a Retry");
		return -1;
	}

	return 0;
}
