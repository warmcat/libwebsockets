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

extern const struct lws_role_ops role_ops_h2;
#define lwsi_role_h2(wsi) (wsi->role_ops == &role_ops_h2)



enum lws_h2_wellknown_frame_types {
	LWS_H2_FRAME_TYPE_DATA,
	LWS_H2_FRAME_TYPE_HEADERS,
	LWS_H2_FRAME_TYPE_PRIORITY,
	LWS_H2_FRAME_TYPE_RST_STREAM,
	LWS_H2_FRAME_TYPE_SETTINGS,
	LWS_H2_FRAME_TYPE_PUSH_PROMISE,
	LWS_H2_FRAME_TYPE_PING,
	LWS_H2_FRAME_TYPE_GOAWAY,
	LWS_H2_FRAME_TYPE_WINDOW_UPDATE,
	LWS_H2_FRAME_TYPE_CONTINUATION,

	LWS_H2_FRAME_TYPE_COUNT /* always last */
};

enum lws_h2_flags {
	LWS_H2_FLAG_END_STREAM = 1,
	LWS_H2_FLAG_END_HEADERS = 4,
	LWS_H2_FLAG_PADDED = 8,
	LWS_H2_FLAG_PRIORITY = 0x20,

	LWS_H2_FLAG_SETTINGS_ACK = 1,
};

/*
 * HTTP/2 error codes are defined publicly in lws-http.h (enum lws_h2_errors,
 * RFC 7540 section 11.4) so they can be returned to user code by
 * lws_h2_get_peer_rst_status(); the H2_ERR_* names are kept unchanged.
 */

enum lws_h2_states {
	LWS_H2_STATE_IDLE,
	/*
	 * Send PUSH_PROMISE    -> LWS_H2_STATE_RESERVED_LOCAL
	 * Recv PUSH_PROMISE    -> LWS_H2_STATE_RESERVED_REMOTE
	 * Send HEADERS         -> LWS_H2_STATE_OPEN
	 * Recv HEADERS         -> LWS_H2_STATE_OPEN
	 *
	 *  - Only PUSH_PROMISE + HEADERS valid to send
	 *  - Only HEADERS or PRIORITY valid to receive
	 */
	LWS_H2_STATE_RESERVED_LOCAL,
	/*
	 * Send RST_STREAM      -> LWS_H2_STATE_CLOSED
	 * Recv RST_STREAM      -> LWS_H2_STATE_CLOSED
	 * Send HEADERS         -> LWS_H2_STATE_HALF_CLOSED_REMOTE
	 *
	 * - Only HEADERS, RST_STREAM, or PRIORITY valid to send
	 * - Only RST_STREAM, PRIORITY, or WINDOW_UPDATE valid to receive
	 */
	LWS_H2_STATE_RESERVED_REMOTE,
	/*
	 * Send RST_STREAM      -> LWS_H2_STATE_CLOSED
	 * Recv RST_STREAM      -> LWS_H2_STATE_CLOSED
	 * Recv HEADERS         -> LWS_H2_STATE_HALF_CLOSED_LOCAL
	 *
	 *  - Only RST_STREAM, WINDOW_UPDATE, or PRIORITY valid to send
	 *  - Only HEADERS, RST_STREAM, or PRIORITY valid to receive
	 */
	LWS_H2_STATE_OPEN,
	/*
	 * Send RST_STREAM      -> LWS_H2_STATE_CLOSED
	 * Recv RST_STREAM      -> LWS_H2_STATE_CLOSED
	 * Send END_STREAM flag -> LWS_H2_STATE_HALF_CLOSED_LOCAL
	 * Recv END_STREAM flag -> LWS_H2_STATE_HALF_CLOSED_REMOTE
	 */
	LWS_H2_STATE_HALF_CLOSED_REMOTE,
	/*
	 * Send RST_STREAM      -> LWS_H2_STATE_CLOSED
	 * Recv RST_STREAM      -> LWS_H2_STATE_CLOSED
	 * Send END_STREAM flag -> LWS_H2_STATE_CLOSED
	 *
	 *  - Any frame valid to send
	 *  - Only WINDOW_UPDATE, PRIORITY, or RST_STREAM valid to receive
	 */
	LWS_H2_STATE_HALF_CLOSED_LOCAL,
	/*
	 * Send RST_STREAM      -> LWS_H2_STATE_CLOSED
	 * Recv RST_STREAM      -> LWS_H2_STATE_CLOSED
	 * Recv END_STREAM flag -> LWS_H2_STATE_CLOSED
	 *
	 *  - Only WINDOW_UPDATE, PRIORITY, and RST_STREAM valid to send
	 *  - Any frame valid to receive
	 */
	LWS_H2_STATE_CLOSED,
	/*
	 *  - Only PRIORITY, WINDOW_UPDATE (IGNORE) and RST_STREAM (IGNORE)
	 *     may be received
	 *
	 *  - Only PRIORITY valid to send
	 */
};

void
lws_h2_state(struct lws *wsi, enum lws_h2_states s);

#define LWS_H2_STREAM_ID_MASTER 0
#define LWS_H2_SETTINGS_LEN 6
/*
 * Our SETTINGS advertise an initial window of 0 (lws_h2_stock_settings):
 * instead, each stream is granted this much rx credit by WINDOW_UPDATE when
 * it opens, and it is topped back up as body is taken
 */
#define LWS_H2_STREAM_RX_CREDIT (4 * 65536)
#define LWS_H2_FLAG_SETTINGS_ACK 1

enum http2_hpack_state {
	HPKS_TYPE,

	HPKS_IDX_EXT,

	HPKS_HLEN,
	HPKS_HLEN_EXT,

	HPKS_DATA,
};

/*
 * lws general parsimonious header strategy is only store values from known
 * headers, and refer to them by index.
 *
 * That means if we can't map the peer header name to one that lws knows, we
 * will drop the content but track the indexing with associated_lws_hdr_idx =
 * LWS_HPACK_IGNORE_ENTRY.
 */

enum http2_hpack_type {
	HPKT_INDEXED_HDR_7,		/* 1xxxxxxx: just "header field" */
	HPKT_INDEXED_HDR_6_VALUE_INCR,  /* 01xxxxxx: NEW indexed hdr with value */
	HPKT_LITERAL_HDR_VALUE_INCR,	/* 01000000: NEW literal hdr with value */
	HPKT_INDEXED_HDR_4_VALUE,	/* 0000xxxx: indexed hdr with value */
	HPKT_INDEXED_HDR_4_VALUE_NEVER,	/* 0001xxxx: indexed hdr with value NEVER NEW */
	HPKT_LITERAL_HDR_VALUE,		/* 00000000: literal hdr with value */
	HPKT_LITERAL_HDR_VALUE_NEVER,	/* 00010000: literal hdr with value NEVER NEW */
	HPKT_SIZE_5
};

#define LWS_HPACK_IGNORE_ENTRY 0xffff
/*
 * A dynamic table entry added while decoding an oversized header block (see
 * hdrs_oversized): we could not keep its value.  Unlike an ignored entry it
 * may be a header lws knows, so a later block that refers to it cannot be
 * served as if the peer had not sent it, and is answered with 431 too.
 */
#define LWS_HPACK_LOST_ENTRY 0xfffe
/*
 * A dynamic table entry for a header lws has no token for, kept with its name
 * so a field that refers to it later reaches the application as the custom
 * header it is, as it would have if the peer had sent it literally
 */
#define LWS_HPACK_CUSTOM_ENTRY 0xfffd


struct hpack_dt_entry {
	/*
	 * malloc'd.  For an LWS_HPACK_CUSTOM_ENTRY, its name_len bytes of name
	 * come first, then the value_len bytes of its value
	 */
	char *value;
	uint16_t value_len;
	uint16_t name_len;
	/*
	 * virtual, for accounting.  A literal header name can run to the
	 * whole header block (~1MB with CONTINUATION), so this must hold the
	 * same width that is added to virtual_payload_usage at insert, or the
	 * eviction subtracts less than was added and the usage drifts
	 * upwards forever, taking our dynamic table out of step with the
	 * peer's.
	 */
	uint32_t hdr_len;
	uint16_t lws_hdr_idx; /* LWS_HPACK_IGNORE_ENTRY = IGNORE */
};

struct hpack_dynamic_table {
	struct hpack_dt_entry *entries; /* malloc'd */
	uint32_t virtual_payload_usage;
	uint32_t virtual_payload_max;
	uint16_t pos;
	uint16_t used_entries;
	uint16_t num_entries;
};

enum lws_h2_protocol_send_type {
	LWS_PPS_NONE,
	LWS_H2_PPS_MY_SETTINGS,
	LWS_H2_PPS_ACK_SETTINGS,
	LWS_H2_PPS_PING,
	LWS_H2_PPS_PONG,
	LWS_H2_PPS_GOAWAY,
	LWS_H2_PPS_RST_STREAM,
	LWS_H2_PPS_UPDATE_WINDOW,
	LWS_H2_PPS_SETTINGS_INITIAL_UPDATE_WINDOW,
	LWS_H2_PPS_PREFACE,	/* a client's connection preface, RFC 9113 3.4 */
	LWS_H2_PPS_H2C_101,	/* the http/1.1 answer switching to h2c */
};

struct lws_h2_protocol_send {
	lws_dll2_t list; /* member of h2n->pps_owner */
	enum lws_h2_protocol_send_type type;

	union uu {
		struct {
			char		str[32];
			uint32_t	highest_sid;
			uint32_t	err;
		} ga;
		struct {
			uint32_t	sid;
			uint32_t	err;
		} rs;
		struct {
			uint8_t		ping_payload[8];
		} ping;
		struct {
			uint32_t	sid;
			uint32_t	credit;
		} update_window;
	} u;
};

/*
 * http/2 connection info that is only used by the root connection that has
 * the network connection.
 *
 * h2 tends to spawn many child connections from one network connection, so
 * it's necessary to make members only needed by the network connection
 * distinct and only malloc'd on network connections.
 *
 * There's only one HPACK parser per network connection.
 *
 * But there is an ah per logical child connection... the network connection
 * fills it but it belongs to the logical child.
 */
struct lws_h2_netconn {
	struct http2_settings our_set;
	struct http2_settings peer_set;
	struct hpack_dynamic_table hpack_dyn_table;
	uint8_t	ping_payload[8];
	uint8_t one_setting[LWS_H2_SETTINGS_LEN];
	char goaway_str[32]; /* for rx */
	struct lws *swsi;
	lws_dll2_owner_t pps_owner; /* protocol sends to issue, oldest at tail */
	struct lws_h2_protocol_send *pps_tx; /* the one IO is writing */
	/* streams ended before they were answered, see G-646 */
	lws_mux_reset_budget_t reset_budget;
	uint8_t pps_tx_budget; /* left to send this tx pass */
	uint8_t pps_tx_pass:1; /* the tx pass sent protocol packets */

	enum http2_hpack_state hpack;
	enum http2_hpack_type hpack_type;

	/*
	 * Stands in for the stream ah while we are decoding a header block
	 * that has no stream to be stored for, so the connection-wide
	 * dynamic table stays in step with the peer (RFC 9113 5.1).  Only
	 * allocated if a peer actually makes us do it.
	 */
	struct allocated_headers *hpack_sink;

	/*
	 * The value of a field line that is being added to the dynamic table,
	 * as the peer sent it, when the ah doesn't have it: a :path, which the
	 * ah gets percent-decoded, normalised and split into urlargs, or any
	 * field of a block decoded without storing (see
	 * lws_hpack_dyn_val_start())
	 */
	char *dyn_val;
	uint16_t dyn_val_len;
	uint16_t dyn_val_max;

	/*
	 * The literal name of a field in a block decoded without storing,
	 * kept to know its token for its dynamic table entry.  The longest
	 * name lws has a token for is far shorter: a longer one is no header
	 * lws knows.
	 */
#define LWS_H2_SINK_NAME_MAX 48
	char sink_name[LWS_H2_SINK_NAME_MAX];
	uint8_t sink_name_len;

	unsigned int dyn_val_on:1;
	unsigned int dyn_val_lost:1;
	unsigned int sink_name_lost:1;
	unsigned int huff:1;
	unsigned int value:1;
	unsigned int unknown_header:1;
	/* the field's name is a custom header's dynamic table entry */
	unsigned int custom_name:1;
	unsigned int cont_exp:1;
	unsigned int cont_exp_headers:1;
	unsigned int we_told_goaway:1;
	unsigned int goaway_queued:1;
	unsigned int hpack_no_store:1;
	/* the trailer block being decoded is over MAX_HEADER_LIST_SIZE */
	unsigned int hpack_trailers_oversized:1;
	unsigned int pad_length:1;
	unsigned int collected_priority:1;
	unsigned int is_first_header_char:1;
	unsigned int zero_huff_padding:1;
	unsigned int last_action_dyntable_resize:1;
	/* a field has begun in the header block being decoded */
	unsigned int hpack_block_field:1;
	/* the dynamic table size updates that block has had so far */
	unsigned int hpack_block_resizes:2;

	uint32_t hdr_idx;
	uint32_t hpack_len;
	uint32_t hpack_e_dep;
	uint32_t count;
	uint32_t preamble;
	uint32_t length;
	uint32_t sid;
	uint32_t inside;
	uint32_t highest_sid;
	uint32_t highest_sid_opened;
	/*
	 * The peer's streams we finished with last, whose HEADERS (trailers
	 * on their way when we did) are dropped, not a new stream's going
	 * down: see lws_h2_sid_recently_closed()
	 */
#define LWS_H2_RECENT_CLOSED 8
	uint32_t recent_closed_sid[LWS_H2_RECENT_CLOSED];
	uint8_t recent_closed_next;
	uint32_t cont_exp_sid;
	uint8_t cont_count;
	uint32_t dep;
	uint32_t goaway_last_sid;
	uint32_t goaway_err;
	uint32_t hpack_hdr_len;
	uint32_t hpack_total_hdr_len;

	uint16_t hpack_pos;

	uint8_t frame_state;
	uint8_t type;
	uint8_t flags;
	uint8_t padding;
	uint8_t weight_temp;
	uint8_t huff_pad;
	char first_hdr_char;
	uint8_t hpack_m;
	uint8_t ext_count;
};

/* a status page on a stream: the body follows its HEADERS on the next writeable */
int
lws_http_status_page_send_pending(struct lws *wsi);
void
lws_http_status_page_drop_pending(struct lws *wsi);

struct _lws_h2_related {

	struct lws_h2_netconn	*h2n; /* malloc'd for root net conn */

	/*
	 * A status page on a stream goes out as two frames, HEADERS then
	 * DATA, and the second may not fit the writeability that took the
	 * first: the body follows on the next writeable, regenerated from the
	 * code, plus a bounded copy of any text the caller gave, held only
	 * while it is pending.
	 */
	char			*pending_status_text;
	uint16_t		pending_status_code;

	/*
	 * On a stream wsi, stashed copy of the error code from a peer-sent
	 * RST_STREAM (RFC 7540 section 11.4), captured in the rx path before
	 * the stream is closed, so the user code can retrieve it via
	 * lws_h2_get_peer_rst_status() from the close callbacks.  Zero (ie
	 * H2_ERR_NO_ERROR) when the stream was not reset by the peer.
	 */
	uint32_t		peer_rst_status;

	uint8_t			h2_state; /* RFC7540 state of the connection */

	uint8_t			END_STREAM:1;
	uint8_t			END_HEADERS:1;
	uint8_t			send_END_STREAM:1;
	uint8_t			long_poll:1;
	uint8_t			initialized:1;
	/*
	 * The request's header block did not fit: the rest of it is decoded
	 * into the sink, to keep the connection's hpack state in step, and
	 * the request is answered with 431 instead of being acted on
	 */
	uint8_t			hdrs_oversized:1;
	/* we said a write came after the stream ended, don't repeat it */
	uint8_t			told_write_after_end:1;
	/* our RST_STREAM for it is queued or sent: it gets no other */
	uint8_t			rst_queued:1;
	/*
	 * Transmit-side duplicate-pseudoheader detection.  Reset to 0 at the
	 * start of each HEADERS block build; each pseudo-header add sets its
	 * bit.  If a bit is already set on add, we are emitting a duplicate
	 * pseudo-header (an lws bug) -- assert at the construction site so it
	 * is caught in seconds under gdb instead of surfacing months later as
	 * a peer GOAWAY "Duplicated pseudoheader".  Bits:
	 *   0=:method 1=:path 2=:scheme 3=:authority 4=:protocol 5=:status
	 */
	uint8_t			h2_pseudo_seen;
};

#define HTTP2_IS_TOPLEVEL_WSI(wsi) (!wsi->mux.parent_wsi)

/*
 * Both of these declare the connection (or the stream) dead and queue the
 * notification for the next POLLOUT.  They latch that decision before they
 * can fail, so a caller that only drains afterwards is safe -- but a nonzero
 * return means we could not queue the notification at all, ie, there is
 * nothing to flush and nothing to wait for.  Don't discard it.
 */
int LWS_WARN_UNUSED_RESULT
lws_h2_rst_stream(struct lws *wsi, uint32_t err, const char *reason);
struct lws * lws_h2_get_nth_child(struct lws *wsi, int n);
void lws_h2_init(struct lws *wsi);
int
lws_h2_settings(struct lws *nwsi, struct http2_settings *settings,
		unsigned char *buf, int len);
int
lws_h2_parser(struct lws *wsi, unsigned char *in, lws_filepos_t inlen,
	      lws_filepos_t *inused);
void
lws_h2_frame_header(uint8_t *p, int type, int flags, unsigned int sid,
		    unsigned int len);
int
lws_h2_pps_tx(struct lws *wsi, uint8_t *buf, size_t max,
	      struct lws_h2_protocol_send **ppps);
int
lws_h2_pps_done(struct lws *wsi, struct lws_h2_protocol_send *pps);
int
lws_h2_frame_write(struct lws *wsi, int type, int flags, unsigned int sid,
		   unsigned int len, unsigned char *buf);
#if defined(LWS_ROLE_WS)
int
lws_h2_ws_drain_parked_tx(struct lws *nwsi, struct lws *wsi);
#endif
struct lws *
lws_wsi_mux_from_id(struct lws *wsi, unsigned int sid);
int
lws_hpack_interpret(struct lws *wsi, unsigned char c);
int
lws_add_http2_header_by_name(struct lws *wsi,
			     const unsigned char *name,
			     const unsigned char *value, int length,
			     unsigned char **p, unsigned char *end);
int
lws_add_http2_header_by_token(struct lws *wsi,
			      enum lws_token_indexes token,
			      const unsigned char *value, int length,
			      unsigned char **p, unsigned char *end);
int
lws_add_http2_header_status(struct lws *wsi,
			    unsigned int code, unsigned char **p,
			    unsigned char *end);
void
lws_hpack_destroy_dynamic_header(struct lws *wsi);
int
lws_hpack_dynamic_size(struct lws *wsi, int size);
int LWS_WARN_UNUSED_RESULT
lws_h2_goaway(struct lws *wsi, uint32_t err, const char *reason);
int
lws_h2_hpack_sink_start(struct lws *wsi);
int
lws_h2_hpack_sink_trailers(struct lws *wsi);

/* whether sid is one of the peer's streams we finished with last */
int
lws_h2_sid_recently_closed(struct lws_h2_netconn *h2n, uint32_t sid);

/* the peer's stream sid is done with */
void
lws_h2_sid_closed(struct lws_h2_netconn *h2n, uint32_t sid);
void
lws_h2_hpack_sink_destroy(struct lws *wsi);
int
lws_h2_hdrs_oversize(struct lws *wsi);
int
lws_h2_tx_cr_get(struct lws *wsi);
void
lws_h2_tx_cr_consume(struct lws *wsi, int consumed);
int
lws_hdr_extant(struct lws *wsi, enum lws_token_indexes h);
void
lws_pps_schedule(struct lws *wsi, struct lws_h2_protocol_send *pss);

extern const struct http2_settings lws_h2_defaults;
int
lws_h2_ws_handshake(struct lws *wsi);
int lws_h2_issue_preface(struct lws *wsi);
lws_handling_result_t
lws_h2_client_transport_up(struct lws *wsi, const lws_sockaddr46 *peer);
int
lws_h2_client_handshake(struct lws *wsi);
struct lws *
lws_wsi_h2_adopt(struct lws *parent_wsi, struct lws *wsi);
int
lws_handle_POLLOUT_event_h2(struct lws *wsi);
/* returns how much of buf was used, or -1: the caller closes the wsi */
int
lws_read_h2(struct lws *wsi, unsigned char *buf, lws_filepos_t len);
struct lws_h2_protocol_send *
lws_h2_new_pps(enum lws_h2_protocol_send_type type);
