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

#ifndef _LWS_PRIVATE_LIB_ROLES_QUIC
#define _LWS_PRIVATE_LIB_ROLES_QUIC

extern const struct lws_role_ops role_ops_quic;

/* the largest datagram we will assemble, whatever IO's buffer holds */
#define LWS_QUIC_MAX_DGRAM 2048
#define LWS_QUIC_MAX_CID_LEN 20
/*
 * The longest Retry token a client keeps: a Retry with a longer one is
 * dropped as if it never came.  Fault injection quic_retry_token_pad has a
 * server send one that much longer
 */
#define LWS_QUIC_RETRY_TOKEN_MAX	128
#define LWS_QUIC_FI_RETRY_TOKEN_PAD	LWS_QUIC_RETRY_TOKEN_MAX

/*
 * The most frames a connection has in flight, over all levels, before it holds
 * back new ones as it would for the congestion window.  What it costs is the
 * frames' memory, and the walks of in_flight per ACK; the congestion window
 * alone does not bound it, since it grows without limit in slow start and small
 * frames share packets
 */
#define LWS_QUIC_IN_FLIGHT_MAX		4096

/*
 * Fault injection quic_ack_ranges: each ACK we send in the app PN space has,
 * past the first range, up to this many more one-PN ranges, of PNs more than
 * 64 below the Largest Acknowledged, and goes this many times in the packet
 */
#define LWS_QUIC_FI_ACK_RANGES		96
#define LWS_QUIC_FI_ACK_COPIES		3
/* ... and every other one stops this far below the largest PN we got */
#define LWS_QUIC_FI_ACK_LAG		16
/*
 * Fault injection quic_ack_late: app PN space ACKs go every this many
 * ack-eliciting packets, or at max_ack_delay, instead of every second one
 */
#define LWS_QUIC_FI_ACK_LATE		32
/*
 * Fault injection quic_path_challenge_flood: each app PN space packet we send
 * with frames in it has this many PATH_CHALLENGE frames added
 */
#define LWS_QUIC_FI_PATH_CHALLENGES	16
/*
 * Fault injection quic_initial_split: a server's Initial packet takes at most
 * this much CRYPTO data
 */
#define LWS_QUIC_FI_INITIAL_SPLIT	64

/* counts what fault injection quic_stats logs, see fi_stats */
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
#define lws_quic_fi_stat(_qn, _m, _n)	((_qn)->fi_stats._m += (_n))
#define lws_quic_fi_stat_max(_qn, _m, _v) do { \
		if ((uint64_t)(_v) > (_qn)->fi_stats._m) \
			(_qn)->fi_stats._m = (uint64_t)(_v); } while (0)
#else
#define lws_quic_fi_stat(_qn, _m, _n)
#define lws_quic_fi_stat_max(_qn, _m, _v) do { } while (0)
#endif


#define LWS_QUIC_VERSION_1 0x1
#define LWS_QUIC_VERSION_2 0x6b3343cf

/*
 * The receive window we give each stream, and the connection, unless the
 * context creation info's .quic_rx_window says otherwise.  The peer may send
 * all of it before we consume any, so on small devices it is small.
 */
#if defined(LWS_PLAT_FREERTOS)
#define LWS_QUIC_DEFAULT_WINDOW (32 * 1024)
#else
#define LWS_QUIC_DEFAULT_WINDOW (1024 * 1024)
#endif
#define LWS_QUIC_MAX_WINDOW     (16 * 1024 * 1024)

/*
 * What a client advertises as initial_max_stream_data_bidi_local, the window
 * each request stream it opens starts with.  It can't be taken back, and a
 * stream under manual rx flow control (LCCSCF_H2_MANUAL_RXFLOW) may want to
 * give the peer less than the usual window, so it starts small, and a
 * MAX_STREAM_DATA after the stream's first STREAM frame opens it to what the
 * stream really gets, as h2 follows HEADERS with a WINDOW_UPDATE.  It's not 0
 * so a peer that missed that, eg, because it saw it before the stream, can
 * still send something, and get a later one.
 */
#define LWS_QUIC_CLIENT_STREAM_INITIAL_WINDOW 1024

/*
 * Most CRYPTO stream bytes we will hold per encryption level, whether as the
 * contiguous TLS buffer or as out-of-order chunks waiting for a gap to fill
 * (RFC 9000 7.5 suggests 4KB minimum; we allow a lot more for large certs).
 */
#define LWS_QUIC_CRYPTO_RX_MAX	262144

/*
 * Bounds on the out-of-order chunks held for reassembly (RFC 9000 21.7).
 *
 * A CRYPTO level only ever needs a flight's worth of packets held, so its
 * count is small.  A stream may hold up to LWS_QUIC_RX_CHUNKS_MAX, but only
 * LWS_QUIC_RX_CHUNKS_FREE of them for free: past that, each chunk must be
 * paid for by LWS_QUIC_RX_CHUNK_FRAG_UNIT of the charge held, so a stream of
 * packet-sized chunks is never limited by count, while one sliced into tiny
 * disjoint pieces is.  Adjacent small chunks are merged up to
 * LWS_QUIC_RX_CHUNK_MERGE, so tiny frames in sequence behind one gap cost one
 * chunk, not one each.
 */
#if defined(LWS_WITH_FREERTOS)
#define LWS_QUIC_RX_CHUNKS_MAX		16
#define LWS_QUIC_RX_CRYPTO_CHUNKS_MAX	16
#else
#define LWS_QUIC_RX_CHUNKS_MAX		4096
#define LWS_QUIC_RX_CRYPTO_CHUNKS_MAX	48
#endif
#define LWS_QUIC_RX_CHUNKS_FREE		32
#define LWS_QUIC_RX_CHUNK_FRAG_UNIT	256
#define LWS_QUIC_RX_CHUNK_MERGE		1024

/*
 * A server connection is created by an Initial from an address nothing has
 * validated, and holds no fd, so max_fds does not bound how many there are
 * (RFC 9000 8.1, 21.1).  Until their handshakes complete, a service thread
 * holds at most LWS_QUIC_HALFOPEN_MAX, evicting the oldest to make room for a
 * new one: a legitimate handshake takes a few round trips, so under a flood
 * of spoofed Initials it still completes unless the flood replaces the whole
 * set in that time.  At most LWS_QUIC_HALFOPEN_PER_PREFIX come from any one
 * IPv4 /24 or IPv6 /64, further Initials from there are dropped, so a sender
 * using its real addresses cannot evict everyone else's.
 */
#if defined(LWS_WITH_FREERTOS)
#define LWS_QUIC_HALFOPEN_MAX		4
#define LWS_QUIC_HALFOPEN_PER_PREFIX	2
#else
#define LWS_QUIC_HALFOPEN_MAX		1024
#define LWS_QUIC_HALFOPEN_PER_PREFIX	64
#endif

struct lws_quic_cid {
	uint8_t		id[LWS_QUIC_MAX_CID_LEN];
	uint8_t		len;
};

/*
 * Connection IDs (RFC 9000 5.1).  Ours are all LWS_QUIC_CID_LEN long, so a
 * short header's DCID can be read before we know whose it is.  We let the
 * peer hold up to LWS_QUIC_LOC_CIDS of ours at once, and hold up to
 * LWS_QUIC_REM_CIDS of the peer's, which is the active_connection_id_limit
 * we advertise.
 */
#define LWS_QUIC_CID_LEN		8
#define LWS_QUIC_LOC_CIDS		4
#define LWS_QUIC_REM_CIDS		4
/* a datagram that came to none of our CIDs by sequence number */
#define LWS_QUIC_CID_SEQ_NONE		(~(uint64_t)0)

/* one of our CIDs the peer may use: a cid len of 0 is an unused slot */
struct lws_quic_loc_cid {
	struct lws_quic_cid	cid;
	uint64_t		seq;
};

/* one of the peer's CIDs we hold, unused yet: a cid len of 0 is no CID */
struct lws_quic_rem_cid {
	struct lws_quic_cid	cid;
	uint64_t		seq;
	uint8_t			token[16]; /* its Stateless Reset token */
};

/* QUIC encryption levels / Packet Number Spaces */
enum lws_quic_level {
	LWS_QUIC_LEVEL_INITIAL = 0,
	LWS_QUIC_LEVEL_EARLY,
	LWS_QUIC_LEVEL_HANDSHAKE,
	LWS_QUIC_LEVEL_APP,

	LWS_QUIC_LEVEL_COUNT
};

/*
 * Crypto state for a specific QUIC encryption level.
 * Allocated on demand to save memory, and freed immediately when the
 * connection drops the protection level (e.g., Initial keys dropped during Handshake).
 */
struct lws_quic_keys {
	/*
	 * Opaque pointers to lws_genaes_ctx or lws_genchacha_ctx.
	 * We use void* to avoid pulling in full crypto headers here, and to
	 * allow polymorphic AES-GCM / ChaChaPoly without union bloat.
	 */
	void		*aead_rx;
	void		*aead_tx;
	void		*hp_rx; /* Header Protection */
	void		*hp_tx;

	struct lws_gencrypto_keyelem el_aead_rx;
	struct lws_gencrypto_keyelem el_aead_tx;
	struct lws_gencrypto_keyelem el_hp_rx;
	struct lws_gencrypto_keyelem el_hp_tx;

	uint8_t		key_aead_rx[32];
	uint8_t		key_aead_tx[32];
	uint8_t		key_hp_rx[32];
	uint8_t		key_hp_tx[32];

	uint8_t		secret_rx[48];
	uint8_t		secret_tx[48];
	size_t		secret_len;

	uint8_t		iv_rx[12];
	uint8_t		iv_tx[12];

	uint64_t	pn_rx_largest;
	uint64_t	pn_tx;

	/*
	 * The QUIC version whose labels made these keys from their secrets
	 * (RFC 9369 3.3.2), and whose long headers their packets go in
	 */
	uint32_t	version;

	/* 0 = AES-GCM (HP is AES-ECB), 1 = ChaCha20-Poly1305 (HP is ChaCha20) */
	uint8_t		cipher_type;
	uint8_t		valid:1;
	uint8_t		app_rx_installed:1; /**< APP-level rx secret has been
					   *  derived once; ignore later re-fires
					   *  of the application secret callback */
	uint8_t		app_tx_installed:1; /**< APP-level tx secret has been
					   *  derived once; ignore later re-fires
					   *  of the application secret callback */
};

/* QUIC Long Header Packet Types (RFC 9000, Section 17.2) */
#define LWS_QUIC_PT_INITIAL		0
#define LWS_QUIC_PT_0RTT		1
#define LWS_QUIC_PT_HANDSHAKE		2
#define LWS_QUIC_PT_RETRY		3

/* QUIC Frame Types (RFC 9000) */
enum lws_quic_frame_type {
	LWS_QUIC_FT_PADDING			= 0x00,
	LWS_QUIC_FT_PING			= 0x01,
	LWS_QUIC_FT_ACK				= 0x02,
	LWS_QUIC_FT_ACK_ECN			= 0x03,
	LWS_QUIC_FT_RESET_STREAM		= 0x04,
	LWS_QUIC_FT_STOP_SENDING		= 0x05,
	LWS_QUIC_FT_CRYPTO			= 0x06,
	LWS_QUIC_FT_NEW_TOKEN			= 0x07,
	LWS_QUIC_FT_STREAM			= 0x08, /* 0x08 - 0x0f are STREAM frames */
	LWS_QUIC_FT_MAX_DATA			= 0x10,
	LWS_QUIC_FT_MAX_STREAM_DATA		= 0x11,
	LWS_QUIC_FT_MAX_STREAMS_BIDI		= 0x12,
	LWS_QUIC_FT_MAX_STREAMS_UNIDI		= 0x13,
	LWS_QUIC_FT_DATA_BLOCKED		= 0x14,
	LWS_QUIC_FT_STREAM_DATA_BLOCKED		= 0x15,
	LWS_QUIC_FT_STREAMS_BLOCKED_BIDI	= 0x16,
	LWS_QUIC_FT_STREAMS_BLOCKED_UNIDI	= 0x17,
	LWS_QUIC_FT_NEW_CONNECTION_ID		= 0x18,
	LWS_QUIC_FT_RETIRE_CONNECTION_ID	= 0x19,
	LWS_QUIC_FT_PATH_CHALLENGE		= 0x1a,
	LWS_QUIC_FT_PATH_RESPONSE		= 0x1b,
	LWS_QUIC_FT_CONNECTION_CLOSE		= 0x1c,
	LWS_QUIC_FT_CONNECTION_CLOSE_APP	= 0x1d,
	LWS_QUIC_FT_HANDSHAKE_DONE		= 0x1e,
	LWS_QUIC_FT_DATAGRAM			= 0x30, /* 0x30 and 0x31 (with LEN) */
};

/* QUIC Transport Error Codes (RFC 9000, Section 20.1) */
#define LWS_QUIC_ERR_NO_ERROR                 0x00
#define LWS_QUIC_ERR_INTERNAL_ERROR           0x01
#define LWS_QUIC_ERR_CONNECTION_REFUSED       0x02
#define LWS_QUIC_ERR_FLOW_CONTROL_ERROR       0x03
#define LWS_QUIC_ERR_STREAM_LIMIT_ERROR       0x04
#define LWS_QUIC_ERR_STREAM_STATE_ERROR       0x05
#define LWS_QUIC_ERR_FINAL_SIZE_ERROR         0x06
#define LWS_QUIC_ERR_FRAME_ENCODING_ERROR     0x07
#define LWS_QUIC_ERR_TRANSPORT_PARAMETER_ERROR 0x08
#define LWS_QUIC_ERR_CONNECTION_ID_LIMIT_ERROR 0x09
#define LWS_QUIC_ERR_PROTOCOL_VIOLATION       0x0a
#define LWS_QUIC_ERR_INVALID_TOKEN            0x0b
#define LWS_QUIC_ERR_APPLICATION_ERROR        0x0c
#define LWS_QUIC_ERR_CRYPTO_BUFFER_EXCEEDED   0x0d
#define LWS_QUIC_ERR_KEY_UPDATE_ERROR         0x0e
#define LWS_QUIC_ERR_AEAD_LIMIT_REACHED       0x0f
#define LWS_QUIC_ERR_NO_VIABLE_PATH           0x10
/* RFC 9368 10.2 */
#define LWS_QUIC_ERR_VERSION_NEGOTIATION      0x11

/*
 * lws_quic_parse_transport_parameters() found the peer's version_information
 * names another version than the one it was in (RFC 9368 4)
 */
#define LWS_QUIC_TP_ERR_VERSION			(-2)

/*
 * Packets that fail authentication are not from the peer, and change nothing
 * about the connection, with one exception RFC 9001 6.6 requires: past the
 * AEAD's integrity limit, the number of forgeries over the life of the
 * connection that an attacker gets to try before one may succeed, the
 * connection is closed with AEAD_LIMIT_REACHED.  2^52 for AES-GCM, 2^36 for
 * ChaCha20-Poly1305.
 *
 * LWS_QUIC_PN_FORWARD_JUMP_LIMIT: largest acceptable jump of a freshly
 *	decoded packet number ahead of highest_rx_pn.  QUIC senders do not gap
 *	PNs by hundreds for no reason; a decode that lands far ahead is almost
 *	always a corrupted truncated PN, and committing it would wreck the
 *	receive bitmask and ACK accounting.  We drop the packet instead.
 */
#define LWS_QUIC_AEAD_INTEGRITY_LIMIT_GCM	(1ull << 52)
#define LWS_QUIC_AEAD_INTEGRITY_LIMIT_CHACHA	(1ull << 36)
#define LWS_QUIC_PN_FORWARD_JUMP_LIMIT	1024u

/*
 * The tx bundler's fit margins: a frame goes in the packet only if the
 * packet so far, LWS_QUIC_FRAME_HDR_MAX for the frame's type and length
 * fields, the frame's data and LWS_QUIC_FIT_SLACK (the AEAD tag and room to
 * spare) fit the datagram.  The smallest datagram that carries a lone
 * PATH_CHALLENGE follows from them and the packet's own header; below that,
 * what a path probe has queued is dropped rather than left spinning in
 * pending_tx, and the probe waits for an answer to what it already sent.
 */
#define LWS_QUIC_FRAME_HDR_MAX		(1u + 8u + 8u)
#define LWS_QUIC_FIT_SLACK		32u
#define LWS_QUIC_PATH_CHALLENGE_LEN	8u

/*
 * DPLPMTUD (RFC 9000 14.3, RFC 8899).  The mtus are IP MTUs: a datagram on a
 * path whose mtu is m carries at most m - LWS_QUIC_PMTU_OVERHEAD, room for the
 * IPv6 and UDP headers.  The search starts from the base every path must
 * carry, probes LWS_QUIC_PMTU_FIRST_PROBE, then up in steps to the ceiling, an
 * Ethernet MTU, or less if the peer's max_udp_payload_size is smaller.  A size
 * that lost LWS_QUIC_PMTUD_MAX_PROBES probes is too big, and the search
 * settles on the size it has, and tries the size it settled under again after
 * LWS_QUIC_PMTUD_RAISE_US (RFC 8899 5.1.1 PMTU_RAISE_TIMER), since the path
 * may carry it by then.
 */
#define LWS_QUIC_PMTU_BASE		1280u
#define LWS_QUIC_PMTU_FIRST_PROBE	1380u
#define LWS_QUIC_PMTU_STEP		100u
#define LWS_QUIC_PMTU_CEILING		1500u
#define LWS_QUIC_PMTU_OVERHEAD		48u
#define LWS_QUIC_PMTUD_MAX_PROBES	3u

/*
 * Black hole detection (RFC 8899 4.3): once LWS_QUIC_PMTUD_BH_LOSSES packets
 * bigger than the base were lost with no bigger packet sent after them getting
 * through, the path's MTU may have fallen.  The connection goes back to the
 * base at once, as RFC 8899 5.2 says, and a probe of the base size confirms
 * small packets still get through.  It can't wait for that before going back:
 * the peer's ack of the probe may only come in its own big packets, and if the
 * black hole is in both directions, neither side's would ever arrive.
 *
 * If a big packet sent before going back is acked after all, it was loss,
 * not a black hole, and the connection goes back to the size it had.  If the
 * base probe is lost too, everything is being lost, eg, the path is down for
 * a while: it is probed again until one gets through.
 *
 * The base getting through only says the path is up again, not that big
 * packets don't get through: after a short outage of everything, nothing big
 * was sent since going back, so nothing big could be acked.  So then a probe
 * of the size from before confirms it (RFC 8899 4.3): if it is acked, it was
 * an outage, and the connection goes back to that size.  Like a search probe,
 * one given up for lost may only be late, eg, queued behind a slow link while
 * smaller packets sent after it were acked: its ack coming after all says the
 * same, and another is sent, until LWS_QUIC_PMTUD_MAX_PROBES of them are lost.
 * Then the search starts again from the base (RFC 8899 5.2, BASE to
 * SEARCHING), and settles on the size the path carries now.  An ack of any
 * of those lost probes coming before then says it was no black hole.
 *
 * A black hole says the path's MTU fell, not that a size bigger than the one
 * from before got through after all: probes of the size the search was on
 * that were lost before it started again still count against that size, so
 * the new search loses no more of them than LWS_QUIC_PMTUD_MAX_PROBES in all,
 * and settles under it at once if the old one had.  The confirming probes'
 * acks may only be late too, and then the search starting again costs probes
 * of sizes the path carries, but none it can't.  Until LWS_QUIC_PMTUD_RAISE_US is up, which tries every size again.
 *
 * A search probe sent before going back is still the search's while the
 * black hole is unconfirmed: its loss counts against its size, and no other
 * probe of that size is sent while it is out.  If it was no black hole, the
 * search goes on with it, as if it had never gone back.
 */
#define LWS_QUIC_PMTUD_BH_LOSSES	3u
#define LWS_QUIC_PMTUD_RAISE_US		(600 * LWS_US_PER_SEC)

/*
 * A logical frame queued for transmission or in-flight waiting for ACK.
 */
struct lws_quic_tx_frame {
	lws_dll2_t		list; /* membership in pending_tx or in_flight */

	uint8_t			type; /* enum lws_quic_frame_type */

	/* For STREAM and CRYPTO frames */
	uint64_t		stream_id;
	uint64_t		offset;

	/* Flow Control Fields */
	uint64_t		limit;


	/* The raw payload data for this frame (allocated alongside this struct) */
	uint8_t			*data;
	size_t			len;

	/* If in-flight, which packet number it was sent in (to match against ACKs) */
	uint64_t		sent_in_pn;
	lws_usec_t		sent_time_us;
	/*
	 * When its data was first sent, kept when it is sent again, so a PTO
	 * sends again what has waited longest, see lws_quic_pto_requeue_app()
	 */
	lws_usec_t		first_sent_us;
	size_t			wire_len;
	uint16_t		packet_size;
	/*
	 * In flight, its packet's number among the ack-eliciting packets sent
	 * at its level, with no gaps for packets of only ACKs, which are not in
	 * flight: so lost packets with numbers next to each other had none
	 * acked between
	 */
	uint32_t		ae_seq;
	lws_sockaddr46		dest_sa46;
	uint8_t			has_dest;
	/* a PING that is a PMTUD probe, see lws_quic_pmtud_kick() */
#define LWS_QUIC_PMTUD_PROBE_SEARCH	1 /* of probed_mtu */
#define LWS_QUIC_PMTUD_PROBE_BASE	2 /* of the base, black hole check */
#define LWS_QUIC_PMTUD_PROBE_FROM	3 /* of pmtud_bh_from_mtu, confirming
					   * a black hole */
	uint8_t			pmtud_probe;
};

struct lws_quic_rx_chunk {
	uint64_t		offset;

	size_t			len;
	uint8_t			*data; /* allocated directly after the struct */
};

/*
 * Out-of-order rx data held until the gap in front of it fills, for one
 * stream or one CRYPTO level.  The chunks are disjoint and sorted by offset,
 * indexed by a vector so that where a new chunk goes, and whether we hold its
 * data already, is a binary search rather than a walk of everything held;
 * v[head..count) are live, delivery pops from head.
 *
 * What a chunk costs is charged as its bytes plus LWS_QUIC_RX_CHUNK_OVERHEAD,
 * so the budgets bound the memory really used however finely the peer slices
 * the data.
 */
struct lws_quic_rx_held {
	struct lws_quic_rx_chunk	**v;
	size_t				charged;
	uint32_t			head;
	uint32_t			count;
	uint32_t			alloc;
};

#define LWS_QUIC_RX_CHUNK_OVERHEAD (sizeof(struct lws_quic_rx_chunk) + \
				    (2 * sizeof(void *)) + 16)

/*
 * Represents a single QUIC stream (unidirectional or bidirectional).
 * Maps 1:1 with a child WSI.
 */
/*
 * The peer's stream ids of one type we have opened a stream for, as sorted,
 * disjoint ranges of stream index (stream id >> 2), [lo, hi).  Opening a
 * stream id implicitly opens all the lower ones of its type (RFC 9000 2.1),
 * whose first frames may still be on their way, so a stream id with no
 * stream below the highest one seen is not necessarily one we closed: this
 * is what says.
 */
struct lws_quic_idtr_range {
	uint64_t		lo;
	uint64_t		hi;
};

struct lws_quic_idtr {
	struct lws_quic_idtr_range	*r;
	uint32_t			count;
	uint32_t			alloc;
};

struct lws_quic_stream {
	struct lws		*wsi; /* The child WSI representing this stream */
	uint64_t		stream_id;

	uint64_t		rx_offset;
	struct lws_quic_rx_held	rx_held; /* out-of-order data */

	uint64_t		tx_offset;
	/* Frames wait in the nwsi's pending_tx list, not here.
	 * But we might need to track flow control per stream here. */
	
	uint64_t		tx_max_data;
	uint64_t		rx_max_data;
	uint64_t		advertised_rx_max_data;
	uint64_t		rx_window_size;
	uint64_t		highest_rx_offset;
	uint64_t		rx_credited; /* bytes of ours the app consumed
					      * and we credited back to the
					      * connection window */
	lws_usec_t		last_rx_update_us;
	
	uint64_t		rx_final_size;
	uint64_t		close_app_err;	/* the application error code
						 * our RESET_STREAM /
						 * STOP_SENDING at close give,
						 * eg H3_REQUEST_REJECTED */
	uint8_t			fin_received:1;
	uint8_t			fin_delivered:1;
	
	uint8_t			is_unidirectional:1;
	uint8_t			is_server_initiated:1;
	uint8_t			opted_into_early_data:1;
	uint8_t			close_after_rx:1;
	uint8_t			abandon:1; /* the app refused the stream: close
					    * it without waiting for our own
					    * in-flight frames to be acked */
	uint8_t			sent_fin:1;
	/* its end counted against the connection's reset budget already */
	uint8_t			reset_counted:1;

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	/*
	 * quic_stream_replay: our first STREAM frame, sent once more a little
	 * after the stream closes, as a retransmission whose ack was lost,
	 * arriving after the peer finished with the stream, would be
	 */
	struct lws_quic_tx_frame *fi_replay;
#endif
};


/* the packet IO has in hand between our tx and its send (lws_quic_packet_tx) */
struct lws_quic_tx_pkt {
	lws_sockaddr46	dest;		/* where it goes, if has_dest */
	uint64_t	pn;
	size_t		len;		/* bytes in the buffer, tag included */
	/* an App space ACK in it: held what it acks since then, or 0 */
	lws_usec_t	ack_since_us;
	int		level;
	uint8_t		has_dest;
	uint8_t		to_probe_path;
	uint8_t		has_ack;	/* it carries an ACK for level's space */
	uint8_t		has_close;	/* our CONNECTION_CLOSE */
	uint8_t		eliciting;	/* it has an ack-eliciting frame */
	/*
	 * Asked of lws_quic_packet_tx(): the bytes of the datagram before this
	 * packet, the size it pads the packet out to, if it is short of it,
	 * to build it only at tp->level, and to build one of only padding
	 */
	size_t		dgram_used;
	size_t		pad_to;
	uint8_t		one_level;
	uint8_t		pad_only;
	uint8_t		ack_skipped;	/* an ACK we owe waits for the next */
};

/*
 * A datagram answered from a listener without a connection (version
 * negotiation, retry), waiting for the listener's tx
 */
struct lws_quic_reply {
	lws_dll2_t		list;
	lws_sockaddr46		dest;
	size_t			len;
	/* the datagram follows */
};

#define LWS_QUIC_MAX_QUEUED_REPLIES 16

/*
 * A server connection that ends closing or draining (RFC 9000 10.2) leaves
 * this on its listener for three PTOs, its own state freed: a packet to one
 * of its CIDs in that time is answered with the packets that carried our
 * CONNECTION_CLOSE (closing, 10.2.1) or with nothing (draining, 10.2.2),
 * instead of being taken for a new connection or answered with a Stateless
 * Reset.  A listener keeps at most LWS_QUIC_CLOSING_MAX of them, the oldest
 * going first.  A client's connection closes its socket with it: there is
 * nothing left to send a late packet to.
 */
#if defined(LWS_WITH_FREERTOS)
#define LWS_QUIC_CLOSING_MAX		4
#else
#define LWS_QUIC_CLOSING_MAX		256
#endif
/* its CIDs, and the client's first Initial's DCID and our Initial keys' */
#define LWS_QUIC_CLOSING_CIDS		(LWS_QUIC_LOC_CIDS + 2)
/* the packets that carried our CONNECTION_CLOSE, coalesced */
#define LWS_QUIC_CLOSING_PKTS_MAX	1500

struct lws_quic_closing {
	lws_dll2_t		list;	/* on its listener's quic.closing */
	lws_sorted_usec_list_t	sul;	/* its end */
	struct lws_quic_cid	cids[LWS_QUIC_CLOSING_CIDS];
	uint32_t		rx;	/* packets that came to it */
	size_t			len;	/* of the packets, 0 if draining */
	/* the packets follow */
};

/*
 * RFC 9000 10.3: a Stateless Reset is no shorter than 21 bytes, 5 that look
 * like a short header and the token, and lws sends one no longer than 43, the
 * size the RFC has it shrink below, nor more than LWS_QUIC_SR_PER_SEC a
 * second from a listener
 */
#define LWS_QUIC_SR_TOKEN_LEN	16
#define LWS_QUIC_SR_MIN		21
#define LWS_QUIC_SR_MAX		43
#define LWS_QUIC_SR_PER_SEC	32

/*
 * A 1-RTT packet that reached a server before its handshake completed, kept
 * still protected until it does (RFC 9001 5.7 allows a server to hold them,
 * RFC 9001 4.1.4 to buffer what arrives early).  The datagram's peer, ECN and
 * arrival time go with it, for when it is processed: the ACK Delay of its ACK
 * counts the wait from when it came (RFC 9000 13.2.5), or the client takes
 * the wait for its RTT.  A connection holds at most
 * LWS_QUIC_EARLY_PKTS_MAX; any more are dropped as before, for the client's
 * loss recovery to send again.
 */
struct lws_quic_early_pkt {
	lws_dll2_t		list;
	lws_sockaddr46		peer;
	size_t			len;
	lws_usec_t		rx_us;
	uint8_t			ecn;
	/* the packet follows */
};

#define LWS_QUIC_EARLY_PKTS_MAX 4

/* the most ACK Delay, in us, taken from a peer: fits lws_usec_t arithmetic */
#define LWS_QUIC_ACK_DELAY_MAX_US ((uint64_t)0x7fffffff)

/* what the quic_ack_delay_over fault adds to the ACK Delay we report, in us */
#define LWS_QUIC_FI_ACK_DELAY_OVER_US (10 * LWS_US_PER_MS)

#if defined(LWS_WITH_QUIC_TRACE)
/*
 * LWS_WITH_QUIC_TRACE: each connection keeps a ring of what it did last, so
 * when it goes wrong, lws_quic_dump() can say what happened when, in a build
 * whose info and debug logs are compiled out.  Each entry is when, since the
 * connection's first entry, and what.
 */
enum lws_quic_trace_ev {
	LQTE_TX,		/* a packet sent: level, pn, bytes */
	LQTE_TX_ACK_ONLY,	/* ... one with nothing to retransmit in it */
	LQTE_TX_HELD,		/* the socket couldn't take it: level, pn */
	LQTE_RX,		/* a packet taken: level, pn, bytes */
	LQTE_RX_DUP,		/* a packet dropped as seen before: level, pn */
	LQTE_PTO,		/* PTO fired: count, ms after it was due */
	LQTE_HS_DONE,		/* the handshake completed */
	LQTE_PATH,		/* the path is to: ip version, port */
	LQTE_CLOSING,		/* entered closing: error code */
	LQTE_PEER_CLOSE,	/* the peer's CONNECTION_CLOSE: error code */
	LQTE_UNANSWERED,	/* a request closed before its answer: id, rx */
	LQTE_RETRY,		/* ... and is sent again, elsewhere: id */
};

struct lws_quic_trace_ent {
	uint32_t		us;	/* since the first entry, saturating */
	uint32_t		val;	/* pn, PTO count, error code */
	uint16_t		len;	/* bytes, or ms late for PTO, saturating */
	uint8_t			ev;	/* enum lws_quic_trace_ev */
	uint8_t			level;
};

#define LWS_QUIC_TRACE_ENTS	64

struct lws_quic_trace {
	lws_usec_t		start;
	lws_usec_t		pto_due;	/* the sul's us is gone by its cb */
	struct lws_quic_trace_ent ent[LWS_QUIC_TRACE_ENTS];
	uint32_t		count;	/* all ever added, the ring keeps the last */
	uint8_t			sent:1;	/* it sent anything */
	uint8_t			dump:1;	/* a request went unanswered, or again */
};

struct lws_quic_netconn;

void
lws_quic_trace_add(struct lws_quic_netconn *qn, enum lws_quic_trace_ev ev,
		   int level, uint64_t val, size_t len);
void
lws_quic_trace_unanswered(struct lws *wsi, enum lws_close_status reason);
#define lws_quic_trace(_qn, _ev, _level, _val, _len) \
		lws_quic_trace_add(_qn, _ev, _level, _val, _len)
/* the sin_port of either family is in the same place */
#define lws_quic_trace_path(_qn, _sa46) \
		lws_quic_trace_add(_qn, LQTE_PATH, \
			(_sa46)->sa4.sin_family == AF_INET ? 4 : 6, \
			ntohs((_sa46)->sa4.sin_port), 0)
#else
#define lws_quic_trace(_qn, _ev, _level, _val, _len)
#define lws_quic_trace_path(_qn, _sa46)
#define lws_quic_trace_unanswered(_wsi, _reason)
#endif

struct lws_quic_netconn {
	struct lws		*nwsi; /* the parent UDP network wsi */
#if defined(LWS_WITH_FOOTPRINT)
	lws_footprint_t		fp; /* "quic conn" participant */
#endif
	/*
	 * a server connection is on the pt's quic_halfopen while its handshake
	 * is not done, then on its quic_established
	 */
	lws_dll2_t		pt_list;
#if defined(LWS_WITH_PEER_LIMITS)
	/*
	 * a server connection counts against this peer, the unproven one
	 * until its address is proven, lws_quic_peer_account()
	 */
	struct lws_peer		*peer;
#endif

	/* this tx pass (IO's, README.sans-io-split.md "Sending is a pull") */
	struct lws_quic_tx_pkt	tx_pkt;	/* the one IO is sending */
	/* the packet coalesced after it in the datagram, if tx_co */
	struct lws_quic_tx_pkt	tx_pkt_co;
	uint8_t			tx_co:1;
	int			tx_level; /* the level we got to this pass */
	uint8_t			tx_in_pass:1; /* a listener's pass reached us */
	uint8_t			tx_held:1; /* our limits held what we have */
	uint8_t			tx_full:1; /* the transport could not take it */
	uint8_t			tx_failed:1; /* producing or sending failed */

	/*
	 * Our CID of the handshake, sequence number 0, in our long headers
	 * and our initial_source_connection_id
	 */
	struct lws_quic_cid	loc_cid;
	/*
	 * Every CID of ours the peer may use, the handshake's too until it is
	 * retired: only these reach the connection after its handshake
	 */
	struct lws_quic_loc_cid	loc_cids[LWS_QUIC_LOC_CIDS];
	uint64_t		loc_cid_seq_next; /* the next one we issue */
	uint64_t		peer_cid_limit; /* its active_connection_id_limit */
	/* which of ours this datagram came to, LWS_QUIC_CID_SEQ_NONE if long */
	uint64_t		rx_loc_seq;
	/* which of ours the peer last used on the path we send on */
	uint64_t		path_loc_seq;

	/* the peer's CID we send to, its sequence number and reset token */
	struct lws_quic_cid	rem_cid;
	uint64_t		rem_cid_seq;
	uint8_t                 rem_stateless_reset_token[16];
	/* the peer's CIDs we hold for when we need another */
	struct lws_quic_rem_cid	rem_spare[LWS_QUIC_REM_CIDS - 1];
	/* the largest Retire Prior To it sent: we use none below it */
	uint64_t		rem_retire_prior_to;
	/* RETIRE_CONNECTION_ID frames queued and not sent yet */
	uint8_t			rem_retires_unsent;
	struct lws_quic_cid	orig_dcid; /* the client's first Initial's DCID */
	/*
	 * What our Initial keys are made from: the client's first Initial's
	 * DCID, or after a Retry, the CID the server chose in it (RFC 9001
	 * 5.2).  A server takes the client's Initials to it as its own.
	 */
	struct lws_quic_cid	initial_dcid;
	/*
	 * The SCID of the peer's first Initial, which its
	 * initial_source_connection_id transport parameter must repeat
	 * (RFC 9000 7.3)
	 */
	struct lws_quic_cid	peer_iscid;
	uint8_t			peer_iscid_set;

	/* Array of pointers to lazily allocated key material */
	struct lws_quic_keys	*keys[LWS_QUIC_LEVEL_COUNT];
	/*
	 * Initial keys of the version we are not in, while Initials may still
	 * come in it after a compatible version negotiation (RFC 9369 4.1),
	 * see lws_quic_initial_rx_keys()
	 */
	struct lws_quic_keys	*keys_initial_other;
	/* the next 1-RTT key phase's read keys, see lws_quic_rx_next_keys() */
	struct lws_quic_keys	*rx_next;

	uint64_t		crypto_tx_offset[LWS_QUIC_LEVEL_COUNT];
	uint64_t		tx_conn_offset;

	/*
	 * The stream limits we give the peer: _local is what we will tell it
	 * next, raised as its streams end; _adv is what we told it last, in
	 * our transport parameters or a MAX_STREAMS that went out, and is the
	 * limit its streams are held to (RFC 9000 4.6); _window is the
	 * initial limit, which returned credit is batched against.
	 */
	uint64_t		max_streams_bidi_local;
	uint64_t		max_streams_bidi_adv;
	uint64_t		max_streams_bidi_window;
	uint64_t		max_streams_bidi_remote;
	uint64_t		max_streams_unidi_local;
	uint64_t		max_streams_unidi_adv;
	uint64_t		max_streams_unidi_window;
	uint64_t		max_streams_unidi_remote;
#if defined(LWS_ROLE_H3)
	/* h3 request streams ended before we answered them (G-647) */
	lws_mux_reset_budget_t	reset_budget;
#endif

	uint64_t		peer_initial_max_data;
	uint64_t		peer_initial_max_stream_data_bidi_local;
	uint64_t		peer_initial_max_stream_data_bidi_remote;
	uint64_t		peer_initial_max_stream_data_uni;
	uint64_t		peer_max_datagram_frame_size;
	uint64_t		peer_ack_delay_exponent;
	/* peer's max_idle_timeout (TP 0x01) in ms, 0 if it has none */
	uint64_t		peer_max_idle_timeout_ms;

	uint64_t		rx_max_data;
	uint64_t		advertised_rx_max_data;
	uint64_t		rx_window_size;
	uint64_t		highest_rx_offset;
	lws_usec_t		last_rx_update_us;
	/* the initial_max_stream_data_bidi_local we advertise */
	uint64_t		rx_initial_bidi_local;

	uint64_t		next_stream_id_bidi_local;
	uint64_t		next_stream_id_unidi_local;
	/* the peer's streams we opened, [0] bidi, [1] unidi */
	struct lws_quic_idtr	peer_opened[2];

	/* Frames waiting to be bundled into outgoing packets */
	lws_dll2_owner_t	pending_tx[LWS_QUIC_LEVEL_COUNT];

	/*
	 * Frames that have been sent but are unacknowledged.  Each list is in
	 * the order the frames were sent, so by packet number and by sent
	 * time: frames only ever join at the tail, as their packet is built,
	 * and anything sent again goes in a new packet.  ACK processing and
	 * loss detection rely on it to stop walking early, see
	 * lws_quic_ack_range().  At most LWS_QUIC_IN_FLIGHT_MAX frames are in
	 * flight over all the levels, see lws_quic_in_flight_full().
	 */
	lws_dll2_owner_t	in_flight[LWS_QUIC_LEVEL_COUNT];

	/* Received frames tracking state */
	uint64_t		highest_rx_pn[LWS_QUIC_LEVEL_COUNT];
	uint64_t		rx_pn_bitmask[LWS_QUIC_LEVEL_COUNT];
	uint8_t			needs_ack[LWS_QUIC_LEVEL_COUNT];

	/*
	 * Received packets that failed authentication over the life of the
	 * connection, under any key, for the AEAD integrity limit (RFC 9001
	 * 6.6).  Nothing else about a packet that failed may change the
	 * connection: anyone who sees its DCID can send them.
	 */
	uint64_t		rx_auth_fail;

	/* a server's 1-RTT packets that came before its handshake completed */
	lws_dll2_owner_t	early_pkts;

	/* RX Crypto Reassembly Buffers (Streams are handled by child WSIs) */
	uint64_t		rx_crypto_offset[LWS_QUIC_LEVEL_COUNT];
	struct lws_quic_rx_held	rx_crypto_held[LWS_QUIC_LEVEL_COUNT];
	/*
	 * What all the streams' out-of-order chunks are charged, summed.  The
	 * flow control window only bounds the highest offset the peer may
	 * send; without charging what we really buffer, chunks at distinct
	 * offsets could pin memory far beyond the advertised window.
	 */
	size_t			rx_stream_buffered;

	/* Probe Timeout timer for packet loss detection */
	lws_sorted_usec_list_t	pto_sul;

	/*
	 * Transport idle timeout (RFC 9000 10.1), armed when the handshake
	 * completes.  idle_restart_us is when the idle period last restarted:
	 * a packet from the peer was processed, or we sent the first
	 * ack-eliciting packet since then.  idle_sul is not moved on every
	 * packet, it looks at idle_restart_us when it fires and goes again
	 * for whatever is left.
	 */
	lws_sorted_usec_list_t	idle_sul;
	lws_usec_t		idle_restart_us;
	/*
	 * when a server's handshake must have completed by, so the deadline
	 * goes with the connection if the ALPN migration comes first (0-RTT)
	 */
	lws_usec_t		hs_deadline_us;

#if defined(LWS_WITH_QUIC_TRACE)
	struct lws_quic_trace	trace;
#endif

	/* Congestion Control Ops */
	const struct lws_cc_ops	*cc_ops;
	void			*cc_state;         /* Algorithm-specific state (e.g., NewReno state) */

	/* Pacing Timer */
	lws_sorted_usec_list_t	pacer_sul;

	/*
	 * Delayed ACK coalescing (RFC 9000 §13.2.1)
	 *
	 * Endpoints SHOULD delay 1-RTT ACKs by ~RTT/8 (capped at the advertised
	 * max_ack_delay) and SHOULD send an ACK immediately on every 2nd
	 * ack-eliciting packet, so that a burst of N packets generates ~N/2 ACKs
	 * instead of N.  Initial/Handshake ACKs and packets carrying
	 * CONNECTION_CLOSE are always sent immediately (§13.2.1 rule 3).
	 */
	lws_sorted_usec_list_t	ack_delay_sul;	/* fires to send a deferred App-space ACK */
	lws_usec_t		ack_delay_us;		/* configured max ACK delay (def 25ms) */
	lws_usec_t		peer_max_ack_delay_us;	/* peer's advertised max_ack_delay (TP 0x0b) */
	lws_usec_t		rx_ack_eliciting_since_us; /* time of 1st un-ACK'd eliciting App pkt */
	lws_usec_t		rx_app_largest_us;	/* when the largest App PN came */
	uint8_t			rx_ack_eliciting_count;    /* eliciting pkts since last App ACK sent */
	uint8_t			ack_delay_armed;	    /* ack_delay_sul is currently scheduled */
	uint8_t			rx_app_carried;	    /* an App pkt we owe an ACK held more than PING */

	/* RTT Tracking */
	lws_usec_t		smoothed_rtt;
	lws_usec_t		rttvar;
	lws_usec_t		min_rtt;
	lws_usec_t		latest_rtt;
	/*
	 * when the path's first RTT sample came: persistent congestion is only
	 * of packets sent after it (RFC 9002 7.6.2), see lws_quic_pc_lost()
	 */
	lws_usec_t		rtt_sample_us;
	/*
	 * each level's last ack-eliciting packet's number among them, see
	 * ae_seq: per level, as loss detection follows runs of lost packets
	 * in each level's in_flight list
	 */
	uint32_t		ae_seq_tx[LWS_QUIC_LEVEL_COUNT];

	uint64_t		bytes_received;
	uint64_t		bytes_sent;

	uint32_t		version;
	uint32_t		original_version;

	uint64_t                conn_close_err;
		/*
		 * Q-19: was sized with a bare [4] while every sibling array in
		 * this struct uses [LWS_QUIC_LEVEL_COUNT].  If the level enum
		 * ever grows these would silently go undersized while every
		 * consumer indexes them with the enum constant.
		 */
		size_t                  crypto_rx_expected_msg_len[LWS_QUIC_LEVEL_COUNT];
		uint8_t                 *crypto_rx_buf[LWS_QUIC_LEVEL_COUNT];
		size_t                  crypto_rx_buf_len[LWS_QUIC_LEVEL_COUNT];
		size_t                  crypto_rx_buf_alloc[LWS_QUIC_LEVEL_COUNT];
	uint8_t                 highest_rx_level;
	uint8_t			pto_count;

	/* Key Update Tracking */
	uint64_t		tx_packets_since_update;
	uint64_t		rx_packets_since_update;

	/* DPLPMTUD (RFC 9000 Section 14, RFC 8899) */
	uint32_t		current_mtu;
	uint32_t		probed_mtu;
	/*
	 * PN of the packet currently in flight as a PMTUD probe.  Any PN,
	 * including 0, can be a probe's, so "no probe in flight" needs its own
	 * out-of-band sentinel rather than 0.
	 */
#define LWS_QUIC_PMTUD_PROBE_NONE	((uint64_t)~0ull)
	uint64_t		pmtud_probe_pn;
	/* PN of the base size probe in flight checking for a black hole */
	uint64_t		pmtud_bh_probe_pn;
	/* PN of the probe of the size from before, confirming the black hole */
	uint64_t		pmtud_bh_from_probe_pn;
	/*
	 * PNs of those given up for lost so far, pmtud_bh_from_fails of them:
	 * if the ack of any comes after all, it was only late, and it was no
	 * black hole.  There are never more than LWS_QUIC_PMTUD_MAX_PROBES,
	 * since that many lost confirms the black hole.
	 */
	uint64_t		pmtud_bh_from_late_pn[LWS_QUIC_PMTUD_MAX_PROBES];
	/*
	 * PN and size of the last search probe given up for lost: if its ack
	 * comes after all, it was only late, and the path carries its size
	 */
	uint64_t		pmtud_late_probe_pn;
	uint32_t		pmtud_late_probe_mtu;
	/* after a black hole, when the search starts again */
	lws_usec_t		pmtud_raise_at;
	/* the peer's max_udp_payload_size transport parameter, 0 if none */
	uint32_t		peer_max_udp_payload;
	/*
	 * 1 + the PN of the newest packet bigger than the base that was acked,
	 * or 0 if none was: a big packet lost before that one says nothing
	 * about the path's MTU
	 */
	uint64_t		pmtud_big_acked_pn1;
	/*
	 * While a black hole is suspected, not confirmed yet, the mtu and
	 * pmtud_state from before it, to go back to if it was a false alarm;
	 * pmtud_bh_from_mtu is 0 otherwise
	 */
	uint32_t		pmtud_bh_from_mtu;
	/* the size pmtud_held_fails is of */
	uint32_t		pmtud_held_mtu;
	/* packets bigger than the base lost since one of them got through */
	uint16_t		consecutive_mtu_losses;
	uint8_t			pmtud_state; /* 0=BASE, 1=SEARCHING, 2=SEARCH_COMPLETE */
	uint8_t			pmtud_bh_from_state;
	/* probes of probed_mtu lost so far */
	uint8_t			pmtud_probe_fails;
	/* probes of pmtud_bh_from_mtu lost so far, confirming a black hole */
	uint8_t			pmtud_bh_from_fails;
	/*
	 * Probes of pmtud_held_mtu the search lost before a black hole
	 * started it again, which still count against that size when the
	 * search gets there; 0 if none
	 */
	uint8_t			pmtud_held_fails;
	/* a probe's PING is in pending_tx, not sent yet */
	uint8_t			pmtud_probe_queued:1;
	uint8_t			pmtud_bh_probe_queued:1;
	uint8_t			pmtud_bh_from_probe_queued:1;

	/* Path Validation (RFC 9000 Section 8.2) */
	uint8_t			path_challenge[8];
	uint8_t			path_challenge_pending:1;
	/* the committed path's peer: where our packets go, what IO is told */
	lws_sockaddr46		path_sa46;
	/*
	 * where our first Initial went: for a server, the peer the connection
	 * was born from, for a client, the server it dialled.  A packet
	 * protected by the Handshake keys proves this address (RFC 9000 8.1),
	 * whatever source the datagram carrying it claims
	 */
	lws_sockaddr46		initial_sa46;
	lws_sockaddr46		probing_sa46;
	uint8_t			probing_sa46_valid:1;
	uint8_t			rx_has_non_probing:1;
	/*
	 * Server-side peer migration (RFC 9000 9.3): while probing_sa46 is
	 * unvalidated we keep sending on the committed path (path_sa46) and
	 * only PATH_CHALLENGE / PATH_RESPONSE go to the new address, limited
	 * to 3x the bytes we received from it (9.3.1 / 8.1).  path_probe_sul
	 * sends the PATH_CHALLENGE again each PTO (8.2.1), and abandons the
	 * probe if no matching PATH_RESPONSE came from that address by
	 * probe_deadline (8.2.4).
	 */
	uint64_t		probe_bytes_received;
	uint64_t		probe_bytes_sent;
	lws_sorted_usec_list_t	path_probe_sul;
	lws_usec_t		probe_deadline;
	lws_usec_t		probe_pto;
	/*
	 * An address whose probes keep failing, eg, one an off-path attacker
	 * forwards copies of the peer's packets from, or a middlebox's, would
	 * otherwise have each packet from it start another probe: after a
	 * failure we don't probe it again until probe_holdoff_until, a wait
	 * that doubles with each failure in a row, probe_fails
	 */
	lws_usec_t		probe_holdoff_until;
	uint8_t			probe_fails;

	/*
	 * Client preferred_address active migration (RFC 9000 Section 9.5/9.6).
	 *
	 * The client migrates onto the server's preferred address using a NEW
	 * source socket (so the server observes a second client 4-tuple) and
	 * the new DCID the server advertised in the preferred_address TP.  We
	 * save the original peer address + DCID so a failed path validation can
	 * revert cleanly.
	 */
	lws_sockaddr46		prefaddr_original_sa46;
	struct lws_quic_cid	prefaddr_original_rem_cid;
	uint64_t		prefaddr_original_rem_cid_seq;
	struct lws_quic_cid	prefaddr_rem_cid;	/* new DCID from TP */
	uint8_t			prefaddr_rem_token[16];/* stateless reset token */
	lws_sockfd_type		prefaddr_sockfd;	/* new probe socket */
	uint8_t			prefaddr_active:1;
	uint8_t			prefaddr_committed:1;	/* PATH_RESPONSE done */
	uint8_t			prefaddr_pending:1;	/* deferred until handshake done */
	lws_sorted_usec_list_t	prefaddr_sul;

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	/* quic_stream_replay frames of closed streams, waiting to go again */
	lws_dll2_owner_t	fi_replays;
	lws_sorted_usec_list_t	fi_replay_sul;
	/* how many times quic_cid_rotate moved us to another of the peer's */
	uint8_t			fi_cid_rotations;

	/*
	 * quic_stats: what the peer's ACKs cost us, logged when the netconn
	 * goes (lws_quic_netconn_destroy()), so a test can bound it
	 */
	struct {
		uint64_t	ack_frames;	/* ACK frames acted on */
		uint64_t	ack_ignored;	/* a packet's second and later */
		uint64_t	ack_ranges;	/* ranges in them */
		uint64_t	ack_acked;	/* frames they freed */
		uint64_t	ack_visits;	/* in-flight frames looked at by
						 * ACK processing and loss
						 * detection */
		uint32_t	in_flight_peak;	/* frames, over all levels */
		/*
		 * the ACK frame being processed: what it looked at beyond
		 * one per range and two per frame in flight when it came,
		 * the most of that over the connection
		 */
		uint64_t	cur_visits;
		uint64_t	cur_ranges;
		uint64_t	cur_in_flight;
		uint64_t	excess_max;
		/* PATH_RESPONSEs waiting and in flight, the most at once */
		uint32_t	path_responses_peak;
		/* packets with frames sent while congestion control held */
		uint64_t	cc_bypassed;
		/*
		 * the longest a 1-RTT packet that came before the handshake
		 * completed was held, the longest the last of those held
		 * together was, the most ACK Delay we sent, the most we took
		 * from the peer's ACKs, and the most of that the RTT
		 * estimator took off a sample, all in us
		 */
		uint64_t	early_held_max;
		uint64_t	early_held_newest_max;
		uint64_t	ack_delay_tx_max;
		uint64_t	ack_delay_rx_max;
		uint64_t	ack_delay_rtt_max;
		/* the most smoothed_rtt was after an ACK, in us */
		uint64_t	srtt_max;
		/*
		 * the times loss detection found persistent congestion, and
		 * packets that took stream data for the first time only as a
		 * PTO's probe, past a full congestion window
		 */
		uint64_t	persistent_congestion;
		uint64_t	pto_fresh;
	} fi_stats;
	/* quic_ack_ranges: the next ACK we send is a full one */
	uint8_t			fi_ack_lag;
#endif

	/* ECN (Explicit Congestion Notification) */
	uint64_t		ecn_rx_ect0;
	uint64_t		ecn_rx_ect1;
	uint64_t		ecn_rx_ce;
	uint64_t		ecn_tx_ce; /* Track peer's reported ECN-CE to detect increases */

	uint8_t			is_server:1;
	uint8_t			handshake_done:1;
	/*
	 * RFC 9001 4.1.2: a server's handshake is confirmed when it completes,
	 * a client's when it gets HANDSHAKE_DONE
	 */
	uint8_t			handshake_confirmed:1;
	uint8_t			tp_parsed:1;
	/*
	 * a server sets its transport parameters once the ClientHello came,
	 * since the version they name may be one it offers (RFC 9368)
	 */
	uint8_t			tp_set:1;
	uint8_t			alpn_migrated:1;
	uint8_t			pto_probe_needed:2;
	uint8_t			address_validated:1;
	uint8_t			is_closing:1;
	/* our CONNECTION_CLOSE is queued, and went */
	uint8_t			close_queued:1;
	uint8_t			close_sent:1;
	/* closing after an error: the connection goes once it has gone */
	uint8_t			close_when_sent:1;
	/* close_pkts ends with a 1-RTT packet, which nothing may follow */
	uint8_t			close_pkts_short:1;
	/*
	 * the packet being parsed had stream data we had no heap to hold: it
	 * is taken out of what we acknowledge, so the peer sends it again
	 */
	uint8_t			rx_pkt_unacked:1;
	/* server: the peer opened a request stream, see idle_check */
	uint8_t			had_request:1;
	/*
	 * client: the peer ended the connection without an error, or forgot
	 * it (a Stateless Reset): a request it did not answer may go again
	 */
	uint8_t			peer_gone_graceful:1;
	/* we sent an ack-eliciting packet since the peer's last one */
	uint8_t			idle_tx_since_rx:1;

	uint8_t			early_data_status; /* enum lws_0rtt_status */
	
	uint8_t			rx_key_phase:1;
	uint8_t			tx_key_phase:1;
	uint8_t			key_update_pending:1;

	/* QUIC Stateless Retry */
	uint8_t			retry_token[LWS_QUIC_RETRY_TOKEN_MAX];
	size_t			retry_token_len;
	struct lws_quic_cid	retry_scid;

	/*
	 * A server's packets that carried our CONNECTION_CLOSE, as they went,
	 * coalesced, for its closing record (struct lws_quic_closing)
	 */
	uint8_t			*close_pkts;
	size_t			close_pkts_len;

	/*
	 * 0-RTT accounting (debug-only): on a client that attempted 0-RTT,
	 * track every frame queued for Application-level (1-RTT) TX so the
	 * QUIC-Interop-Runner "zerortt" check (which fails the test if the
	 * client emits more than ~half the request byte budget in 1-RTT
	 * packets) can be diagnosed.  Frames counted here end up in short-
	 * header packets protected by CLIENT_TRAFFIC_SECRET_0 and so are
	 * counted against the 1-RTT budget by the runner's pcap scorer.
	 */
	uint64_t		dbg_1rtt_frames;
	uint64_t		dbg_1rtt_bytes;
	uint64_t		dbg_1rtt_pre_hs_frames; /* queued before handshake_done */
	uint64_t		dbg_1rtt_pre_hs_bytes;
};

struct lws_quic_cc_newreno {
	size_t			cwnd;
	size_t			ssthresh;
	size_t			bytes_in_flight;
	lws_usec_t		congestion_recovery_start_time;

	lws_usec_t		last_pacing_time;
	size_t			pacing_credit;
};

extern const struct lws_cc_ops lws_cc_ops_newreno;

int
lws_quic_derive_initial_keys(struct lws *wsi, const struct lws_quic_cid *dcid);

struct lws_quic_keys *
lws_quic_initial_rx_keys(struct lws *nwsi, uint32_t version);

int
lws_quic_set_version(struct lws *nwsi, uint32_t version);

int
lws_quic_version_known(uint32_t version);

uint8_t
lws_quic_lh_type(const uint8_t *pkt);

uint8_t
lws_quic_lh_type_bits(uint32_t version, uint8_t type);

int
lws_quic_client_hello_offers(const uint8_t *msg, size_t len,
			     uint32_t version);

#if defined(LWS_WITH_SERVER)
int
lws_quic_server_set_tp(struct lws *nwsi);
#endif

int
lws_quic_set_keys(struct lws *wsi, enum lws_tls_quic_secret_type type, const uint8_t *secret, size_t secret_len);

void
lws_quic_keys_destroy(struct lws_quic_keys *keys);

void
lws_quic_netconn_destroy(struct lws_quic_netconn **pqn);

#if defined(LWS_WITH_FOOTPRINT)
void
lws_quic_netconn_fp_register(struct lws_quic_netconn *qn);
#else
#define lws_quic_netconn_fp_register(_qn)
#endif

void
lws_quic_queue_path_challenge(struct lws *nwsi);

/*
 * Client preferred_address active migration (RFC 9000 Section 9.5/9.6):
 * open a new source socket toward the server's preferred address, swap to the
 * new DCID the server advertised, and validate the new path with
 * PATH_CHALLENGE / PATH_RESPONSE.  On success the connection moves onto the
 * new socket; on timeout it reverts.  pref_cid/pref_token may be NULL.
 * Returns 0 on success.
 */
int
lws_quic_client_probe_preferred_address(struct lws *nwsi,
					const lws_sockaddr46 *pref_sa46,
					const struct lws_quic_cid *pref_cid,
					const uint8_t *pref_token);

void lws_quic_keys_free(struct lws_quic_keys *keys);

void lws_quic_keys_release_aead_rx(struct lws_quic_keys *keys);
void lws_quic_keys_release_aead_tx(struct lws_quic_keys *keys);

int
lws_quic_update_keys(struct lws_quic_keys *k, int is_rx);

struct lws_quic_keys *
lws_quic_rx_next_keys(struct lws_quic_netconn *qn);

void
lws_quic_rx_next_commit(struct lws_quic_netconn *qn);

void
lws_quic_rx_next_discard(struct lws_quic_netconn *qn);

int
lws_quic_unmask_header(struct lws_quic_keys *keys, uint8_t *packet, size_t packet_len, size_t pn_offset);

int
lws_quic_decrypt_payload(struct lws_quic_keys *keys, uint8_t *packet, size_t packet_len,
			 size_t pn_offset, uint8_t pn_len, uint64_t full_pn);

int
lws_quic_encrypt_payload(struct lws_quic_keys *keys, uint8_t *packet, size_t packet_len,
			 size_t pn_offset, uint8_t pn_len, uint64_t full_pn);

size_t
lws_quic_parse_varint(const uint8_t *buf, size_t len, uint64_t *val);

int
lws_quic_long_hdr_cids(const uint8_t *p, size_t len, struct lws_quic_cid *dcid,
		       struct lws_quic_cid *scid);
struct lws *
lws_quic_find_child_by_dcid(struct lws *listener,
			    const struct lws_quic_cid *dcid);

/* a CRYPTO frame from lws_quic_initial_crypto_peek() */
typedef void (*lws_quic_crypto_peek_cb_t)(void *user, uint64_t offset,
					  const uint8_t *buf, size_t len);

int
lws_quic_initial_crypto_peek(const uint8_t *dgram, size_t len,
			     lws_quic_crypto_peek_cb_t cb, void *user);
int
lws_quic_dgram_cids(const uint8_t *dgram, size_t len, struct lws_quic_cid *dcid,
		    struct lws_quic_cid *scid, int *initial);

size_t
lws_quic_get_pn_offset(const uint8_t *buf, size_t len, size_t *payload_len, size_t dcid_len);

size_t
lws_quic_write_varint(uint8_t *buf, size_t len, uint64_t val);

int
lws_quic_parse_frames(struct lws *nwsi, int level, uint8_t *payload, size_t payload_len, const lws_sockaddr46 *sa46);

/* cid-quic.c: connection IDs, RFC 9000 5.1 */
int
lws_quic_loc_cid_add(struct lws_quic_netconn *qn,
		     const struct lws_quic_cid *cid, uint64_t seq);
const struct lws_quic_loc_cid *
lws_quic_loc_cid_find(const struct lws_quic_netconn *qn, const uint8_t *id,
		      size_t len);
int
lws_quic_loc_cid_issue(struct lws *nwsi);
int
lws_quic_rx_retire_cid(struct lws *nwsi, uint64_t seq);
int
lws_quic_rx_new_cid(struct lws *nwsi, uint64_t seq, uint64_t retire_prior_to,
		    const uint8_t *cid, size_t cid_len, const uint8_t *token);
int
lws_quic_rem_cid_rotate(struct lws *nwsi);

/*
 * One ACK frame's walk of the in-flight lists.  The frame's ranges come in
 * descending order, and the lists are in ascending packet number order, so one
 * cursor per list moves down from the tail over the whole frame: each frame in
 * flight is looked at once per ACK frame, whatever the number of ranges.
 *
 * lws_quic_ack_begin() starts it, lws_quic_ack_range() takes each range
 * [pn_lo, pn_hi] in the order they are in the frame, the first one being the
 * one with the Largest Acknowledged, and lws_quic_ack_end() does what is done
 * once for the frame: the RTT sample, congestion control, the PTO timer.  It
 * must be called once begin was, even if the frame turned out to be bad, so
 * what was acked is accounted.  ack_delay is in microseconds, already clamped.
 */
struct lws_quic_ack_walk {
	struct lws_dll2		*cur[2];	/* next frame to look at, of the
						 * level and, for the app PN
						 * space, the 0-RTT one */
	lws_usec_t		now;
	lws_usec_t		rtt;		/* of the newest frame acked */
	lws_usec_t		rtt_largest;	/* of the Largest Acknowledged,
						 * if it was newly acked */
	uint64_t		ack_delay;
	size_t			bytes_acked;
	int			level;
	uint8_t			ranges;		/* any range was taken yet */
	/*
	 * any frame was acked: a PMTUD probe's ack is one, though its
	 * bytes were never in flight, see lws_quic_packet_sent()
	 */
	uint8_t			acked;
};

/* fi_stats bookkeeping at the start and end of each ACK frame acted on */
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
void
lws_quic_fi_stat_ack_start(struct lws_quic_netconn *qn);
void
lws_quic_fi_stat_ack_done(struct lws_quic_netconn *qn);
#else
#define lws_quic_fi_stat_ack_start(_qn)
#define lws_quic_fi_stat_ack_done(_qn)
#endif

void
lws_quic_ack_begin(struct lws *nwsi, struct lws_quic_ack_walk *aw, int level,
		   uint64_t ack_delay);
void
lws_quic_ack_range(struct lws *nwsi, struct lws_quic_ack_walk *aw,
		   uint64_t pn_lo, uint64_t pn_hi);
void
lws_quic_ack_end(struct lws *nwsi, struct lws_quic_ack_walk *aw);

/*
 * Full 4-tuple comparison of two peer addresses (family, address and port),
 * unlike lws_sa46_compare_ads() which ignores the port.  A NAT rebinding
 * changes only the port, so path identity must include it.  Returns nonzero
 * if they are the same path.
 */
int
lws_quic_sa46_same_path(const lws_sockaddr46 *a, const lws_sockaddr46 *b);

/*
 * Abandon any server-side path probe (RFC 9000 8.2.4), continuing on the
 * committed path.  Safe to call when no probe is active.
 */
void
lws_quic_path_probe_abandon(struct lws *nwsi, const char *failed);

void
lws_quic_detect_loss(struct lws *nwsi, int level, uint64_t largest_acked);

void
lws_quic_pmtud_reset(struct lws_quic_netconn *qn);

void
lws_quic_pmtud_kick(struct lws_quic_netconn *qn);


void
lws_quic_discard_keys(struct lws *nwsi, int level);

void
lws_quic_early_tx_to_app(struct lws_quic_netconn *qn);

void
lws_quic_rx_reassemble(struct lws *nwsi, struct lws *wsi_child, struct lws_quic_stream *qs,
		       uint64_t offset, uint8_t *buf, size_t len, int is_crypto, int level);
void
lws_quic_rx_held_destroy(struct lws_quic_rx_held *h);

void
lws_quic_stream_cleanup(struct lws *wsi);

/* tell the peer the stream limit _local we will give it now */
void
lws_quic_queue_max_streams(struct lws *nwsi, int unidi);

/* nonzero if the peer's stream_id is beyond the limit we advertised it */
int
lws_quic_peer_stream_over_limit(const struct lws_quic_netconn *qn,
				uint64_t stream_id);

/*
 * An h3 request stream of a server connection is ending before we answered
 * it: spend one of the connection's reset budget, once per stream.  Nonzero
 * if that overflowed it, and the connection is now closing with
 * H3_EXCESSIVE_LOAD.
 */
int
lws_quic_reset_budget_spend(struct lws *nwsi, struct lws *child);

struct lws *
lws_quic_stream_find(struct lws *nwsi, uint64_t stream_id);

#if defined(LWS_ROLE_H3)
/*
 * h3 returned nonzero for data delivered on a stream: honour it.  Nonzero
 * means the wsi is gone or going.
 */
int
lws_quic_rx_h3_wants_close(struct lws *nwsi, struct lws *wsi_child,
			   struct lws_quic_stream *qs, uint64_t sid);

/*
 * Act on the peer's FIN on an h3 request stream, after everything it sent
 * before it has been through h3.  Nonzero means the wsi is gone or going.
 */
int
lws_quic_rx_fin_h3(struct lws *nwsi, struct lws *wsi_child,
		   struct lws_quic_stream *qs);
#endif

int32_t
lws_quic_peer_initial_stream_cr(const struct lws_quic_netconn *qn, int bidi,
				int locally_initiated);

/* the context's receive window, see LWS_QUIC_DEFAULT_WINDOW */
uint64_t
lws_quic_rx_window(const struct lws_context *cx);

void
lws_quic_stream_flow_init(struct lws *wsi, struct lws *nwsi);

void
lws_quic_rx_est_sync(struct lws *wsi, struct lws *nwsi);

void
lws_quic_rx_consumed(struct lws *wsi, size_t len, size_t user_len);

int
lws_quic_idtr_is_opened(const struct lws_quic_idtr *t, uint64_t idx);

int
lws_quic_idtr_open(struct lws_quic_idtr *t, uint64_t idx);

/* the index after the highest one opened, 0 if none was */
uint64_t
lws_quic_idtr_end(const struct lws_quic_idtr *t);

void
lws_quic_idtr_destroy(struct lws_quic_idtr *t);

struct lws *
lws_get_quic_network_wsi(struct lws *wsi);

void
lws_quic_dump_stalled(struct lws *wsi);

void
lws_quic_enter_closing_state(struct lws *wsi, uint64_t err_code, uint64_t frame_type, int is_app_error);

void
lws_quic_server_idle_check(struct lws *nwsi);

void
lws_quic_idle_start(struct lws_quic_netconn *qn);

void
lws_quic_idle_restart(struct lws_quic_netconn *qn, int tx);
#if defined(LWS_WITH_SERVER)
int
lws_quic_server_admit_established(struct lws *nwsi);
#endif
int
lws_quic_peer_proven(struct lws *nwsi, const lws_sockaddr46 *seen,
		     lws_peer_cred_t cred);
int
lws_quic_peer_account(struct lws *nwsi);

int
lws_quic_parse_transport_parameters(struct lws *wsi, const uint8_t *buf, size_t len);

#define LWS_QUIC_DEFAULT_PTO_US 500000 /* 500ms baseline PTO for early dev */
/* the most packets a PTO's probe sends again, see lws_quic_pto_requeue_app() */
#define LWS_QUIC_PTO_RESEND_PACKETS	4
/* RFC 9002 6.1.2 kGranularity, the least loss time threshold */
#define LWS_QUIC_GRANULARITY_US	1000
/* the wait before probing an address again doubles from this to 64x it */
#define LWS_QUIC_PROBE_HOLDOFF_US	LWS_US_PER_SEC
#define LWS_QUIC_PROBE_HOLDOFF_MAX_SHIFT 6

struct _lws_quic_related {
        struct lws_quic_netconn *qn; /* malloc'd for root net conn */
        struct lws_quic_stream *qs; /* malloc'd for stream child wsi */

        lws_usec_t quic_race_start_us;

	/* a listener's tx pass: its replies, then its connections' packets */
	lws_dll2_owner_t tx_replies;
	struct lws *tx_cur; /* the connection whose packet IO has in hand */
	/* a listener's Stateless Resets in this second, from sr_window_us */
	lws_usec_t sr_window_us;
	uint16_t sr_sent;
	/* a listener's connections that ended closing or draining */
	lws_dll2_owner_t closing;

        uint8_t initialized:1;
        uint8_t tx_blocked_sent:1;
	uint8_t tx_is_reply:1; /* IO has the head of tx_replies in hand */
};


int
lws_quic_stateless_reset_token(struct lws_vhost *vh, const uint8_t *cid,
			       size_t cid_len, uint8_t *token);

int
lws_quic_validate_retry_tag(uint32_t version,
			    const uint8_t *orig_dcid, size_t orig_dcid_len,
			    const uint8_t *pkt, size_t len, const uint8_t *tag);

int
lws_quic_create_retry_token(struct lws *wsi,
                            const uint8_t *client_dcid, size_t dcid_len,
                            const uint8_t *retry_scid, size_t rscid_len,
                            const uint8_t *client_ip, size_t ip_len,
                            uint8_t *out_token, size_t *out_token_len);

int
lws_quic_validate_retry_token(struct lws *wsi, const uint8_t *token, size_t token_len,
                              const uint8_t *client_ip, size_t ip_len,
                              struct lws_quic_cid *orig_dcid,
                              struct lws_quic_cid *retry_scid);
int
lws_quic_create_retry_tag(uint32_t version,
			  const uint8_t *client_dcid, size_t dcid_len,
                          const uint8_t *pkt, size_t len, uint8_t *tag_out);

#endif
