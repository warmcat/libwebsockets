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
 *
 * QUIC connection IDs (RFC 9000 5.1)
 *
 * Each end gives the other CIDs to send to it with, each with a sequence
 * number, in NEW_CONNECTION_ID frames, the one of the handshake being 0 and
 * a server's preferred_address one 1.  An end holds no more of the other's
 * than the active_connection_id_limit it advertised, and says when it stops
 * using one with RETIRE_CONNECTION_ID, so the other can give it another.
 *
 * Ours are in qn->loc_cids: only a packet to one of them reaches the
 * connection.  We keep the peer topped up to its limit, or ours.
 *
 * Of the peer's, we send to qn->rem_cid, and hold the rest in qn->rem_spare
 * for when we need another: when the peer's Retire Prior To leaves it behind,
 * or when the peer moved to a new path with a new one of ours, so the new
 * path doesn't see the CID of the old one (RFC 9000 9.5).  We go only up the
 * sequence numbers, so anything below the one we use is retired, by us or
 * by the peer.
 */

#include "private-lib-core.h"
#include "sansio/quic/private-lib-roles-quic.h"

/* RETIRE_CONNECTION_ID frames we may have queued and not sent (RFC 5.1.2) */
#define LWS_QUIC_RETIRES_UNSENT_MAX	(2 * LWS_QUIC_REM_CIDS)

/* the peer's active_connection_id_limit, 2 if it gave none (RFC 18.2) */
static uint64_t
lws_quic_peer_cid_limit(const struct lws_quic_netconn *qn)
{
	return qn->peer_cid_limit < 2 ? 2 : qn->peer_cid_limit;
}

/*
 * The vhost whose secret the Stateless Reset tokens of our CIDs are made
 * with: a server connection's listener's, as the listener resets for CIDs it
 * doesn't know with its own (lws_quic_stateless_reset_token()), whatever
 * vhost the connection is bound to since
 */
static struct lws_vhost *
lws_quic_cid_token_vh(struct lws *nwsi)
{
	if (nwsi->quic.qn->is_server && nwsi->mux.parent_wsi &&
	    nwsi->mux.parent_wsi->a.vhost)
		return nwsi->mux.parent_wsi->a.vhost;

	return nwsi->a.vhost;
}

int
lws_quic_loc_cid_add(struct lws_quic_netconn *qn,
		     const struct lws_quic_cid *cid, uint64_t seq)
{
	size_t n;

	if (!cid->len)
		return 1;

	for (n = 0; n < LWS_ARRAY_SIZE(qn->loc_cids); n++)
		if (!qn->loc_cids[n].cid.len) {
			qn->loc_cids[n].cid = *cid;
			qn->loc_cids[n].seq = seq;
			if (seq >= qn->loc_cid_seq_next)
				qn->loc_cid_seq_next = seq + 1;

			return 0;
		}

	return 1;
}

const struct lws_quic_loc_cid *
lws_quic_loc_cid_find(const struct lws_quic_netconn *qn, const uint8_t *id,
		      size_t len)
{
	size_t n;

	if (!len)
		return NULL;

	for (n = 0; n < LWS_ARRAY_SIZE(qn->loc_cids); n++)
		if (qn->loc_cids[n].cid.len == len &&
		    !memcmp(qn->loc_cids[n].cid.id, id, len))
			return &qn->loc_cids[n];

	return NULL;
}

static int
lws_quic_queue_retire(struct lws *nwsi, uint64_t seq)
{
	struct lws_quic_netconn *qn = nwsi->quic.qn;
	struct lws_quic_tx_frame *f;

	/*
	 * A peer giving us CIDs only to retire, faster than we can say so,
	 * would have us queue frames without bound (RFC 9000 5.1.2)
	 */
	if (qn->rem_retires_unsent >= LWS_QUIC_RETIRES_UNSENT_MAX) {
		lwsl_wsi_notice(nwsi, "QUIC: too many CIDs to retire");
		lws_quic_enter_closing_state(nwsi,
				LWS_QUIC_ERR_CONNECTION_ID_LIMIT_ERROR,
				LWS_QUIC_FT_NEW_CONNECTION_ID, 0);
		return -1;
	}

	f = lws_zalloc(sizeof(*f), "quic retire cid");
	if (!f)
		return -1;

	f->type		= LWS_QUIC_FT_RETIRE_CONNECTION_ID;
	f->stream_id	= seq;
	f->limit	= 1; /* counted in rem_retires_unsent until it goes */
	qn->rem_retires_unsent++;

	lws_dll2_add_tail(&f->list, &qn->pending_tx[LWS_QUIC_LEVEL_APP]);
	lws_callback_on_writable(nwsi);

	return 0;
}

/*
 * Give the peer CIDs of ours until it holds as many as it lets us, or as we
 * keep.  Only once 1-RTT can carry them, with the peer's transport
 * parameters known.
 */
int
lws_quic_loc_cid_issue(struct lws *nwsi)
{
	struct lws_quic_netconn *qn = nwsi->quic.qn;
	uint64_t limit, active = 0;
	size_t n;

	if (!qn || qn->is_closing || !qn->handshake_confirmed)
		return 0;

	limit = lws_quic_peer_cid_limit(qn);
	if (limit > LWS_ARRAY_SIZE(qn->loc_cids))
		limit = LWS_ARRAY_SIZE(qn->loc_cids);

	for (n = 0; n < LWS_ARRAY_SIZE(qn->loc_cids); n++)
		if (qn->loc_cids[n].cid.len)
			active++;

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	/* one more than the peer allows, which it must refuse */
	if (lws_fi(&nwsi->fic, "quic_cid_over_limit"))
		limit = lws_quic_peer_cid_limit(qn) + 1;
#endif

	while (active < limit) {
		struct lws_quic_tx_frame *f;
		struct lws_quic_cid cid;
		uint8_t *p;

		cid.len = LWS_QUIC_CID_LEN;
		if (lws_get_random(nwsi->a.context, cid.id, cid.len) !=
								cid.len)
			return -1;

		f = lws_zalloc(sizeof(*f) + 1 + cid.len + LWS_QUIC_SR_TOKEN_LEN,
			       "quic new cid");
		if (!f)
			return -1;

		/* the serializer writes seq and Retire Prior To, 0 */
		f->type		= LWS_QUIC_FT_NEW_CONNECTION_ID;
		f->stream_id	= qn->loc_cid_seq_next;
		f->len		= 1u + cid.len + LWS_QUIC_SR_TOKEN_LEN;
		f->data		= (uint8_t *)&f[1];
		p		= f->data;
		*p++		= cid.len;
		memcpy(p, cid.id, cid.len);
		if (lws_quic_stateless_reset_token(lws_quic_cid_token_vh(nwsi),
						   cid.id, cid.len,
						   p + cid.len)) {
			lws_free(f);
			return -1;
		}

		if (lws_quic_loc_cid_add(qn, &cid, qn->loc_cid_seq_next)) {
			/*
			 * Our table is full: only fault injection asks for
			 * more than we keep, so the CID goes out unrouted
			 */
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
			if (!lws_fi(&nwsi->fic, "quic_cid_over_limit"))
#endif
			{
				lws_free(f);
				break;
			}
			qn->loc_cid_seq_next++;
		}

		lwsl_wsi_info(nwsi, "QUIC: issuing CID seq %llu",
			      (unsigned long long)f->stream_id);

		lws_dll2_add_tail(&f->list, &qn->pending_tx[LWS_QUIC_LEVEL_APP]);
		active++;
	}

	lws_callback_on_writable(nwsi);

	return 0;
}

/*
 * The peer stops using one of our CIDs (RFC 9000 19.16): forget it, so it
 * no longer reaches the connection, and give the peer another.
 */
int
lws_quic_rx_retire_cid(struct lws *nwsi, uint64_t seq)
{
	struct lws_quic_netconn *qn = nwsi->quic.qn;
	size_t n;

	/* we never issued it */
	if (seq >= qn->loc_cid_seq_next) {
		lwsl_wsi_notice(nwsi, "QUIC: peer retires CID seq %llu we "
			        "never issued", (unsigned long long)seq);
		goto violation;
	}

	/* nor may it retire the one the packet carrying this came to */
	if (seq == qn->rx_loc_seq) {
		lwsl_wsi_notice(nwsi, "QUIC: peer retires the CID it sent "
			        "the retirement to");
		goto violation;
	}

	for (n = 0; n < LWS_ARRAY_SIZE(qn->loc_cids); n++)
		if (qn->loc_cids[n].cid.len && qn->loc_cids[n].seq == seq) {
			lwsl_wsi_info(nwsi, "QUIC: peer retired our CID seq "
				      "%llu", (unsigned long long)seq);
			memset(&qn->loc_cids[n], 0, sizeof(qn->loc_cids[n]));

			return lws_quic_loc_cid_issue(nwsi);
		}

	/* retired already: a retransmission */

	return 0;

violation:
	lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_PROTOCOL_VIOLATION,
				     LWS_QUIC_FT_RETIRE_CONNECTION_ID, 0);
	return -1;
}

/* the spare with the lowest sequence number, or NULL */
static struct lws_quic_rem_cid *
lws_quic_rem_spare_lowest(struct lws_quic_netconn *qn)
{
	struct lws_quic_rem_cid *lo = NULL;
	size_t n;

	for (n = 0; n < LWS_ARRAY_SIZE(qn->rem_spare); n++)
		if (qn->rem_spare[n].cid.len &&
		    (!lo || qn->rem_spare[n].seq < lo->seq))
			lo = &qn->rem_spare[n];

	return lo;
}

/*
 * Send to the peer's spare CID with the lowest sequence number from now,
 * retiring the one we used.  Returns 1 if there is no spare, -1 if the
 * connection is closing.
 */
int
lws_quic_rem_cid_rotate(struct lws *nwsi)
{
	struct lws_quic_netconn *qn = nwsi->quic.qn;
	struct lws_quic_rem_cid *sp = lws_quic_rem_spare_lowest(qn);
	uint64_t old = qn->rem_cid_seq;

	if (!sp)
		return 1;

	qn->rem_cid	= sp->cid;
	qn->rem_cid_seq	= sp->seq;
	memcpy(qn->rem_stateless_reset_token, sp->token,
	       sizeof(qn->rem_stateless_reset_token));
	memset(sp, 0, sizeof(*sp));

	lwsl_wsi_info(nwsi, "QUIC: sending to peer CID seq %llu, retiring %llu",
		      (unsigned long long)qn->rem_cid_seq,
		      (unsigned long long)old);

	/* a server's preferred_address CID is 1: its token goes with it */
	if (!qn->is_server && old == 1)
		memset(qn->prefaddr_rem_token, 0,
		       sizeof(qn->prefaddr_rem_token));

	return lws_quic_queue_retire(nwsi, old);
}

/*
 * A NEW_CONNECTION_ID frame from the peer (RFC 9000 19.15), its fields
 * checked for form already
 */
int
lws_quic_rx_new_cid(struct lws *nwsi, uint64_t seq, uint64_t retire_prior_to,
		    const uint8_t *cid, size_t cid_len, const uint8_t *token)
{
	struct lws_quic_netconn *qn = nwsi->quic.qn;
	struct lws_quic_rem_cid *free_slot = NULL;
	size_t n;

	/* a peer whose CID is empty may give us no others */
	if (!qn->rem_cid.len) {
		lwsl_wsi_notice(nwsi, "QUIC: NEW_CONNECTION_ID from a peer "
				      "with an empty CID");
		goto violation;
	}

	/* one we have already: it must be the same */
	if (seq == qn->rem_cid_seq) {
		if (cid_len != qn->rem_cid.len ||
		    memcmp(cid, qn->rem_cid.id, cid_len))
			goto violation;
		return 0;
	}
	for (n = 0; n < LWS_ARRAY_SIZE(qn->rem_spare); n++) {
		struct lws_quic_rem_cid *sp = &qn->rem_spare[n];

		if (!sp->cid.len) {
			free_slot = sp;
			continue;
		}
		if (sp->seq == seq) {
			if (cid_len != sp->cid.len ||
			    memcmp(cid, sp->cid.id, cid_len) ||
			    memcmp(token, sp->token, sizeof(sp->token)))
				goto violation;
			return 0;
		}
	}

	if (retire_prior_to > qn->rem_retire_prior_to) {
		qn->rem_retire_prior_to = retire_prior_to;

		/* the spares it leaves behind */
		for (n = 0; n < LWS_ARRAY_SIZE(qn->rem_spare); n++) {
			struct lws_quic_rem_cid *sp = &qn->rem_spare[n];

			if (!sp->cid.len || sp->seq >= retire_prior_to)
				continue;
			if (lws_quic_queue_retire(nwsi, sp->seq))
				return -1;
			memset(sp, 0, sizeof(*sp));
			if (!free_slot)
				free_slot = sp;
		}
	}

	/*
	 * Below what we use, or what the peer retired: we never go back down,
	 * so it has been retired, or never used and must be now
	 */
	if (seq < qn->rem_cid_seq || seq < qn->rem_retire_prior_to)
		return lws_quic_queue_retire(nwsi, seq);

	/*
	 * Counting the one we use, it may hold us to no more than we said
	 * (RFC 9000 5.1.1)
	 */
	if (!free_slot) {
		lwsl_wsi_notice(nwsi, "QUIC: peer gave more CIDs than our "
				      "active_connection_id_limit");
		lws_quic_enter_closing_state(nwsi,
				LWS_QUIC_ERR_CONNECTION_ID_LIMIT_ERROR,
				LWS_QUIC_FT_NEW_CONNECTION_ID, 0);
		return -1;
	}

	free_slot->cid.len = (uint8_t)cid_len;
	memcpy(free_slot->cid.id, cid, cid_len);
	free_slot->seq = seq;
	memcpy(free_slot->token, token, sizeof(free_slot->token));

	lwsl_wsi_info(nwsi, "QUIC: peer gave CID seq %llu",
		      (unsigned long long)seq);

	/* the one we use is retired now: move on */
	if (qn->rem_cid_seq < qn->rem_retire_prior_to)
		return lws_quic_rem_cid_rotate(nwsi) < 0 ? -1 : 0;

	return 0;

violation:
	lws_quic_enter_closing_state(nwsi, LWS_QUIC_ERR_PROTOCOL_VIOLATION,
				     LWS_QUIC_FT_NEW_CONNECTION_ID, 0);
	return -1;
}
