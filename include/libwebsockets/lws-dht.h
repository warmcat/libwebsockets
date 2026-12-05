/*
 * Copyright (c) 2009-2011 by Juliusz Chroboczek
 * Copyright (c) 2026 Andy Green <andy@warmcat.com>
 *  Adaptation for lws, cleaning, modernization
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#if !defined(__LWS_DHT_H__)
#define __LWS_DHT_H__

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <libwebsockets/lws-genhash.h>

/*! \defgroup dht Distributed Hash Table
 * ## Distributed Hash Table (DHT) API
 *
 * Lws provides a Mainline DHT implementation that can be used to track
 * external IP addresses and find nodes/peers in a P2P network.
 */
///@{

struct lws_dht_ctx;

extern const struct lws_protocols lws_dht_protocol;

/**
 * struct lws_dht_hash - DHT hash/ID structure
 *
 * \param type: LWS_DHT_HASH_TYPE_...
 * \param len: length of the ID in bytes
 * \param id: the ID bytes
 */
typedef struct lws_dht_hash {
	uint8_t			type; /* LWS_DHT_HASH_TYPE_... */
	uint8_t			len;
	uint8_t			id[];
} lws_dht_hash_t;

enum {
	LWS_DHT_HASH_TYPE_UNKNOWN	= 0,
	LWS_DHT_HASH_TYPE_SHA1		= 0x11, /* 20 bytes */
	LWS_DHT_HASH_TYPE_SHA256	= 0x12, /* 32 bytes */
	LWS_DHT_HASH_TYPE_SHA512	= 0x13, /* 64 bytes */
	LWS_DHT_HASH_TYPE_BLAKE3	= 0x1e, /* 32 bytes */
};

#define LWS_DHT_SHA1_HASH_LEN 20

/**
 * lws_dht_hash_create() - Create a DHT hash from data
 *
 * \param type: LWS_DHT_HASH_TYPE_...
 * \param len: length of data
 * \param data: the data to hash or use as ID
 *
 * This creates a new lws_dht_hash_t object on the heap.
 *
 * \return pointer to the new hash, or NULL on failure.
 */
LWS_VISIBLE LWS_EXTERN lws_dht_hash_t *
lws_dht_hash_create(int type, int len, const uint8_t *data);

/**
 * lws_dht_hash_destroy() - Destroy a DHT hash
 *
 * \param p: pointer to the hash pointer to destroy
 *
 * Frees the hash and sets the pointer to NULL.
 */
LWS_VISIBLE LWS_EXTERN void
lws_dht_hash_destroy(lws_dht_hash_t **p);

/**
 * lws_dht_callback_t() - DHT event callback
 *
 * \param closure: user-defined closure pointer
 * \param event: LWS_DHT_EVENT_...
 * \param info_hash: the hash related to the event
 * \param data: event-specific data
 * \param data_len: length of event-specific data
 */
typedef void
lws_dht_callback_t(void *closure, int event, const lws_dht_hash_t *info_hash, const void *data, size_t data_len, const struct sockaddr *from, size_t fromlen);

struct lws_dht_msg {
	char verb[16];
	char hash[LWS_GENHASH_LARGEST * 2 + 1];
	unsigned long long offset;
	unsigned long long len;
	const void *payload;
	size_t payload_len;
};

typedef enum {
	LWS_DHT_VERB_RESULT_PROCEED = 0,
	LWS_DHT_VERB_RESULT_DROP_OLDER = 1,    /* The incoming object is older than what we have; reject it. */
	LWS_DHT_VERB_RESULT_REPLACE_OLDER = 2, /* The incoming object is newer; accept and replace. */
	LWS_DHT_VERB_RESULT_PENDING_ASYNC = 3, /* Validation is asynchronous; hold off on core DHT actions. */
	LWS_DHT_VERB_RESULT_PASS = 4,          /* Pass to the next registered plugin handler */
	LWS_DHT_VERB_RESULT_ERROR = -1
} lws_dht_verb_result_t;

#define LWS_DHT_STAT_BUCKETS 48

/**
 * struct lws_dht_stats - tracking metrics for DHT operation volumes
 */
struct lws_dht_stats {
	uint32_t tx_ping;
	uint32_t tx_pong;
	uint32_t tx_find_node;
	uint32_t tx_get_peers;
	uint32_t tx_announce_peer;
	uint32_t tx_put;
	uint32_t tx_get;

	uint32_t rx_ping;
	uint32_t rx_pong;
	uint32_t rx_find_node;
	uint32_t rx_get_peers;
	uint32_t rx_announce_peer;
	uint32_t rx_put;
	uint32_t rx_get;

	uint32_t rx_drops;
	uint32_t peer_count;
};

/**
 * lws_dht_get_stats() - Retrieve current and historical DHT metrics
 *
 * \param vh: the vhost the DHT is running on
 * \param current: Pointer to store current un-rotated metrics, or NULL
 * \param history: Pointer to receive the internal history array pointer
 * \param head: Receives the index of the oldest history frame (next to be overwritten)
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_get_stats(struct lws_vhost *vh, struct lws_dht_stats *current,
		  const struct lws_dht_stats **history, int *head);

struct lws_dht_verb_dispatch_args {
	struct lws_dht_ctx *ctx;
	const struct lws_dht_msg *msg;
	const struct sockaddr *from;
	size_t fromlen;

	lws_dht_verb_result_t out_precedence;
};

/**
 * lws_dht_send_subscribe() - ask a node for a token to subscribe to a hash
 *
 * \param ctx: the DHT
 * \param sa: the node's address
 * \param salen: length of \p sa
 * \param infohash: the hash to subscribe to
 * \param want: 0, or the address families wanted in the reply's nodes
 * \param confirm: unused
 *
 * The node answers like a get_peers, with nodes and a token.  The library
 * chooses the transaction id itself and remembers it, and \p infohash, with
 * \p sa, so it can route that reply: the token surfaces as
 * LWS_DHT_EVENT_TOKEN with \p infohash as its info_hash, to be returned in
 * lws_dht_send_subscribe_confirm() for that hash.  Only the one reply to this
 * request, from \p sa and within the ping timeout, produces the event; a
 * token in any other reply is not reported.  A node can only have a few
 * subscribes awaiting their reply at once: the oldest one gives way.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_send_subscribe(struct lws_dht_ctx *ctx, const struct sockaddr *sa, size_t salen,
		       const lws_dht_hash_t *infohash, int want, int confirm);

LWS_VISIBLE LWS_EXTERN int
lws_dht_send_subscribe_confirm(struct lws_dht_ctx *ctx, const struct sockaddr *sa, size_t salen,
		               uint8_t *tid, size_t tid_len, const lws_dht_hash_t *infohash,
		               uint8_t *token, size_t token_len, const uint8_t *sha256, int confirm);

LWS_VISIBLE LWS_EXTERN int
lws_dht_send_ack(struct lws_dht_ctx *ctx, const struct sockaddr *sa, size_t salen,
		 const uint8_t *tid, size_t tid_len);

LWS_VISIBLE LWS_EXTERN int
lws_dht_send_notify(struct lws_dht_ctx *ctx, const struct sockaddr *sa, size_t salen,
		    const uint8_t *tid, size_t tid_len,
		    const lws_dht_hash_t *infohash, const uint8_t *sha256,
		    const uint8_t *payload, size_t payload_len);


/**
 * lws_dht_msg_parse() - Parse a raw DHT message
 *
 * \param in: raw message buffer
 * \param len: length of raw message
 * \param out: struct to populate with parsed data
 *
 * Safe parsing of DHT command messages.  The hash token must be 2 - 128
 * lowercase hex chars, otherwise the message is rejected.
 *
 * \return 0 on success, non-zero on error
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_msg_parse(const char *in, size_t len, struct lws_dht_msg *out);

/**
 * lws_dht_valid_domain_name() - Check a domain string is a safe DNS name
 *
 * \param domain: NUL-terminated domain string
 *
 * F-052: domain strings arriving on DHT NOTIFY datagrams are later
 * composed into filesystem paths (zone cache paths, lws_dir walks), so
 * they must be restricted to presentation-format DNS names: 1 - 253
 * chars of [A-Za-z0-9._-] split into non-empty labels of at most 63
 * chars, with an optional single trailing root dot.  Anything else
 * (path separators, "..", empty labels, junk bytes) is refused.
 *
 * \return 1 if the name is safe, 0 otherwise
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_valid_domain_name(const char *domain);

/**
 * lws_dht_msg_gen() - Generate a raw DHT message
 *
 * \param out: buffer to write message to
 * \param verb: e.g. "PUT", "GET", "REPLICATE"
 * \param hash: the hex SHA1 associated
 * \param offset: the byte offset
 * \param len_val: the length val
 *
 * Generate a complete DHT payload with a space separated verb schema.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_msg_gen(char *out, size_t len, const char *verb, const char *hash, unsigned long long offset, unsigned long long len_val);

/**
 * lws_dht_register_verbs() - Register custom verb handlers
 *
 * \param ctx: DHT context
 * \param verbs: array of verb string names
 * \param count: number of verbs in array
 * \param protocol: the unified protocol handler owning these verbs
 *
 * \return 0 on success, non-zero on error
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_register_verbs(struct lws_dht_ctx *ctx, const char **verbs, int count, const struct lws_protocols *protocol);

/**
 * lws_dht_notify_subscribers() - Notify subscribers of a hash change
 *
 * \param ctx: DHT context
 * \param hash: the hash that changed
 * \param sha256: the new sha256 of the content
 *
 * \return number of subscribers notified, or negative on error
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_notify_subscribers(struct lws_dht_ctx *ctx, const lws_dht_hash_t *hash, const uint8_t *sha256, const uint8_t *payload, size_t payload_len);

/**
 * lws_dht_blacklist_cb_t() - DHT blacklist check callback
 *
 * \param sa: sockaddr to check
 * \param salen: length of sockaddr
 *
 * \return 0 if the address is allowed, non-zero if it is blacklisted.
 */
typedef int
lws_dht_blacklist_cb_t(const struct sockaddr *sa, size_t salen);

/**
 * lws_dht_hash_cb_t() - Custom hash function for DHT
 *
 * \param hash_return: where to store the hash result
 * \param hash_size: size of the hash result buffer
 * \param v1: first data chunk
 * \param len1: length of first chunk
 * \param v2: second data chunk (optional)
 * \param len2: length of second chunk
 * \param v3: third data chunk (optional)
 * \param len3: length of third chunk
 */
typedef void
lws_dht_hash_cb_t(void *hash_return, int hash_size,
		  const void *v1, int len1,
		  const void *v2, int len2,
		  const void *v3, int len3);

/**
 * lws_dht_capture_announce_cb_t() - Captured announce callback
 *
 * \param ctx: DHT context
 * \param hash: the announced hash
 * \param fromaddr: where the announce came from
 * \param prt: the port announced
 */
typedef void
lws_dht_capture_announce_cb_t(struct lws_dht_ctx *ctx, lws_dht_hash_t *hash,
			      const struct sockaddr *fromaddr,
			      unsigned short prt);

/* The maximum number of peers we store for a given hash. */
#define DHT_MAX_PEERS 2048

/* The maximum number of hashes we're willing to track. */
#define DHT_MAX_HASHES 16384

/*
 * By default, how many of those one source host (an IPv4 address or an IPv6
 * /64) may have us start tracking, by announce_peer or subscribe_confirm
 */
#define DHT_MAX_HASHES_PER_SOURCE (DHT_MAX_HASHES / 16)

/* The maximum number of searches we keep data about. */
#define DHT_MAX_SEARCHES 1024

/* The time after which we consider a search to be expirable. */
#define DHT_SEARCH_EXPIRE_TIME (62 * 60)

/**
 * enum lws_dht_event_t - DHT events reported via callback
 */
typedef enum {
	LWS_DHT_EVENT_NONE,
	LWS_DHT_EVENT_VALUES,		/**< Peers for requested hash found */
	LWS_DHT_EVENT_VALUES6,		/**< IPv6 peers for requested hash found */
	LWS_DHT_EVENT_SEARCH_DONE,	/**< Search operation completed */
	LWS_DHT_EVENT_SEARCH_DONE6,	/**< IPv6 search operation completed */
	LWS_DHT_EVENT_EXTERNAL_ADDR,	/**< External IPv4 address determined */
	LWS_DHT_EVENT_EXTERNAL_ADDR6,	/**< External IPv6 address determined */
	LWS_DHT_EVENT_DATA,		/**< Arbitrary data payload received */
	LWS_DHT_EVENT_WRITE_COMPLETED,	/**< Reliable write successful */
	LWS_DHT_EVENT_WRITE_FAILED,	/**< Reliable write failed */
	LWS_DHT_EVENT_NOTIFY,		/**< Notification received */
	LWS_DHT_EVENT_TOKEN,		/**< Security token received from a peer,
					  * in reply to our subscribe or get_peers
					  * request to it; info_hash is the hash
					  * that request was for */
	LWS_DHT_EVENT_ERROR,		/**< A peer answered a query of ours with
					  * a BEP 5 error reply; `data` is a
					  * struct lws_dht_error_info */
	LWS_DHT_EVENT_WRITEABLE,	/**< lws_dht_send_data() to the peer at
					  * `from` returned LWS_DHT_SEND_BUSY,
					  * and it has since acknowledged enough
					  * that there is room: send again */
} lws_dht_event_t;

/**
 * struct lws_dht_consensus_info - Passed as `data` for LWS_DHT_EVENT_EXTERNAL_ADDR(6)
 */
struct lws_dht_consensus_info {
	struct sockaddr_storage ss;
	size_t sslen;
	int num_peers;
	struct sockaddr_storage peer_ss[8];
};

/**
 * struct lws_dht_error_info - Passed as `data` for LWS_DHT_EVENT_ERROR
 *
 * A peer's "y":"e" reply to something we sent it: the BEP 5 code (eg, 203,
 * protocol error) and the peer's description of what it refused.  The tid
 * and message point into the datagram being processed, are not
 * NUL-terminated, and are only valid during the callback.  The sender is the
 * callback's `from`, which is as unauthenticated as any datagram source.
 */
struct lws_dht_error_info {
	const uint8_t	*tid;		/**< tid of the query being refused */
	size_t		tid_len;
	const char	*message;	/**< the peer's description */
	size_t		message_len;
	int		code;		/**< BEP 5 error code */
};

/**
 * struct lws_dht_info - Initialization parameters for DHT
 *
 * \param vhost: vhost to attach UDP wsi to
 * \param cb: callback for DHT events
 * \param closure: user-defined closure for cb
 * \param id: DHT ID (optional, NULL = random)
 * \param v: version string (optional, NULL = default)
 * \param port: UDP port to listen on
 * \param ipv6: enable IPv6
 * \param legacy: if set, on wire: no multihash, 20-byte assumed
 * \param allow_private_ads: if set, peers at private, loopback or link-local
 *	addresses (see lws_sa46_scope()) are admitted to the routing table and
 *	exempt from the BEP42 id check, and ones at documentation addresses
 *	count as public, since tests use those for public hosts that are never
 *	reached (for a LAN deployment, or tests on loopback); by default all of
 *	those are refused, as any node on the public internet should
 * \param aux: 0 (sha1), or MULTIHASH_TYPE_...
 * \param iface: interface to bind to
 * \param blacklist_cb: (optional) user blacklist cb
 * \param hash_cb: (optional) user hash cb
 * \param capture_announce_cb: (optional) user capture announce cb
 * \param max_hashes_per_source: 0 for the default, DHT_MAX_HASHES_PER_SOURCE,
 *	or how many info hashes one source host (an IPv4 address or an IPv6
 *	/64) may have us start storing peers or subscribers for.  Hashes that
 *	are already stored take anybody's announce or subscription; this
 *	stops one host filling the DHT_MAX_HASHES table so no new hash can be
 *	stored for anyone else.
 * \param blacklist_secs: 0 for the default, 600, or how many seconds an
 *	endpoint the DHT blacklists itself stays blacklisted.  It does that to
 *	a peer that proved it receives from us and then broke the protocol,
 *	eg, acknowledged data we never sent.  This does not affect what
 *	blacklist_cb decides.
 */
typedef struct lws_dht_info {
	struct lws_vhost		*vhost;
	lws_dht_callback_t		*cb;
	void				*closure;
	const lws_dht_hash_t		*id;
	const char			*v;
	const char			*name;
	int				port;
	uint8_t				ipv6:1;
	uint8_t				legacy:1;
	uint8_t				allow_private_ads:1;
	uint8_t				aux;
	const char			*iface;
	const char			*fallback_nodes_path;
	lws_dht_blacklist_cb_t		*blacklist_cb;
	lws_dht_hash_cb_t		*hash_cb;
	lws_dht_capture_announce_cb_t	*capture_announce_cb;
	unsigned int			max_hashes_per_source;
	unsigned int			blacklist_secs;
} lws_dht_info_t;

/**
 * lws_dht_create() - Create a DHT context
 *
 * \param info: initialization parameters
 *
 * A vhost has at most one dht: creating another on a vhost that has one
 * fails.  Use a vhost of its own for each dht, or have the other protocols
 * that want to use the vhost's dht share it with lws_dht_attach().
 *
 * The dht belongs to the vhost from then on, and goes when the vhost does if
 * nothing destroyed it before.
 *
 * \return pointer to DHT context or NULL on failure.
 */
LWS_VISIBLE LWS_EXTERN struct lws_dht_ctx *
lws_dht_create(const lws_dht_info_t *info);

/**
 * lws_dht_attach() - share the dht a vhost already has
 *
 * \param vhost: the vhost whose dht to share
 * \param cb: the attaching protocol's own event callback
 * \param closure: its closure for \p cb, also naming it to lws_dht_detach()
 *
 * Several protocols can run over one dht, each registering its own verbs.  The
 * dht is created by one of them, with its lws_dht_info_t deciding the port,
 * id and policy; the others attach to it.  The dht's events then go to the
 * creator's callback and to every attached one, each with its own closure.
 * VALUES events for a search go only to the callback given to
 * lws_dht_search(), or to everybody if it was given none.
 *
 * Attaching needs no detach: the attachment goes with the dht.
 *
 * \return the vhost's dht, or NULL if it has none or there is no memory
 */
LWS_VISIBLE LWS_EXTERN struct lws_dht_ctx *
lws_dht_attach(struct lws_vhost *vhost, lws_dht_callback_t *cb, void *closure);

/**
 * lws_dht_detach() - stop sharing a dht
 *
 * \param pctx: the dht pointer lws_dht_attach() gave, set to NULL
 * \param closure: the closure given to lws_dht_attach()
 *
 * The protocol's callback is told of no more events, including those of the
 * searches it started with it.
 */
LWS_VISIBLE LWS_EXTERN void
lws_dht_detach(struct lws_dht_ctx **pctx, void *closure);

/**
 * lws_dht_get_closure() - Get the user closure pointer
 *
 * \param ctx: DHT context
 *
 * \return the closure pointer given to lws_dht_create(), not one given to
 *	   lws_dht_attach()
 */
LWS_VISIBLE LWS_EXTERN void *
lws_dht_get_closure(struct lws_dht_ctx *ctx);

/**
 * lws_dht_get_myid() - Get the local node's DHT ID hash
 *
 * \param ctx: DHT context
 *
 * \return the local node's ID hash
 */
LWS_VISIBLE LWS_EXTERN const lws_dht_hash_t *
lws_dht_get_myid(struct lws_dht_ctx *ctx);

/**
 * lws_dht_destroy() - Destroy a DHT context
 *
 * \param pctx: pointer to the DHT context pointer to destroy
 */
LWS_VISIBLE LWS_EXTERN void
lws_dht_destroy(struct lws_dht_ctx **pctx);

/**
 * lws_dht_get_by_name() - Get a specific DHT context by name
 *
 * \param vhost: vhost the DHT is bound to
 * \param name: name to match against
 *
 * \return pointer to DHT context or NULL on failure.
 */
LWS_VISIBLE LWS_EXTERN struct lws_dht_ctx *
lws_dht_get_by_name(struct lws_vhost *vhost, const char *name);

/**
 * lws_dht_insert_node() - Manually insert a node into the DHT
 *
 * \param ctx: DHT context
 * \param id: ID of the node
 * \param sa: sockaddr of the node
 * \param salen: length of sockaddr
 *
 * \return 1 if successful, 0 if it already exists, or -1 on error.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_insert_node(struct lws_dht_ctx *ctx, const lws_dht_hash_t *id,
		    struct sockaddr *sa, size_t salen);

/**
 * lws_dht_ping_node() - Ping a node to verify it is alive
 *
 * \param ctx: DHT context
 * \param sa: sockaddr of the node
 * \param salen: length of sockaddr
 *
 * \return number of bytes sent on success, or -1 on error.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_ping_node(struct lws_dht_ctx *ctx, struct sockaddr *sa, size_t salen);

/**
 * lws_dht_test_external_ips() - actively trigger IP verification probes to routing table
 *
 * \param ctx: the dht context
 *
 * The dht does this by itself every ten minutes, and for an address family
 * that has no agreed external address yet, after 5s, doubling to every 60s,
 * until it has one.  Call this when you know something that makes now a good
 * time to ask, eg, that a search just completed.
 */
LWS_VISIBLE LWS_EXTERN void
lws_dht_test_external_ips(struct lws_dht_ctx *ctx);

/**
 * enum lws_dht_send_result - what became of a message given to
 *			      lws_dht_send_data()
 */
enum lws_dht_send_result {
	LWS_DHT_SEND_QUEUED	= 0,
	/**< taken: it is sent reliably, and the session ends with
	 * LWS_DHT_EVENT_WRITE_COMPLETED or _FAILED */
	LWS_DHT_SEND_REFUSED	= 1,
	/**< it can't be sent to that peer: it is blacklisted, the address
	 * family is unusable, or no sequencer can be had for it */
	LWS_DHT_SEND_BUSY	= 2,
	/**< not taken for now: the peer has not acknowledged enough of what
	 * we already sent it to leave room.  LWS_DHT_EVENT_WRITEABLE for that
	 * peer comes when there is, or LWS_DHT_EVENT_WRITE_FAILED if the
	 * session fails first */
};

/**
 * lws_dht_send_data() - send a message to a peer reliably
 *
 * \param ctx: the dht context
 * \param dest: the peer's address
 * \param data: the message
 * \param len: its length
 *
 * The message is given to the reliable transport for the peer, which keeps it
 * until the peer acknowledges it.  How much it keeps for one peer is bounded,
 * so a peer that doesn't acknowledge, or a sender that outruns it, gets
 * LWS_DHT_SEND_BUSY: the caller must keep the message, and send it again on
 * LWS_DHT_EVENT_WRITEABLE for that peer.  A caller that sends only replies to
 * the peer's requests may instead drop it, if the peer asks again when its
 * request goes unanswered.
 *
 * Returns an enum lws_dht_send_result.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_send_data(struct lws_dht_ctx *ctx, const struct sockaddr *dest, const void *data, size_t len);

/**
 * lws_dht_send_data_at() - send a message at a stream offset to a peer
 *
 * \param ctx: the dht context
 * \param dest: the peer's address
 * \param offset: the offset in the stream to the peer to send it at
 * \param data: the message
 * \param len: its length
 *
 * As lws_dht_send_data(), at a given offset.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_send_data_at(struct lws_dht_ctx *ctx, const struct sockaddr *dest, uint64_t offset, const void *data, size_t len);

LWS_VISIBLE LWS_EXTERN struct lws_transport_sequencer *
lws_dht_get_ts(struct lws_dht_ctx *ctx, const struct sockaddr *dest, size_t salen, int create);

/**
 * lws_dht_search() - Perform an asynchronous search for a hash
 *
 * \param ctx: DHT context
 * \param id: hash to search for
 * \param port: port to search on
 * \param af: address family (AF_INET, AF_INET6, or 0 for both)
 * \param callback: search completion/result callback
 * \param closure: closure for \p callback
 *
 * This performs an iterative, asynchronous search for the requested hash. If
 * \p port is non-zero, it also announces our availability for this hash.
 *
 * Results (peers/values) are delivered to the \p callback as they are found via
 * `LWS_DHT_EVENT_VALUES` or `LWS_DHT_EVENT_VALUES6` events.
 *
 * The \p callback is also called with event `LWS_DHT_EVENT_SEARCH_DONE` (or
 * `LWS_DHT_EVENT_SEARCH_DONE6`) when the search operation has exhausted all
 * potential nodes or reached a timeout.  A search completes at the latest
 * five minutes after it was started, on the nodes that answered it by then.
 *
 * \return 1 if search started successfully, 0 if answered locally (callback still called), or -1 on error.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_search(struct lws_dht_ctx *ctx, const lws_dht_hash_t *id, int port, int af,
	       lws_dht_callback_t *callback, void *closure);

/**
 * lws_dht_nodes() - Get statistics about DHT nodes
 *
 * \param ctx: DHT context
 * \param af: address family (AF_INET, AF_INET6)
 * \param good_return: count of known good nodes
 * \param dubious_return: count of dubious nodes
 * \param cached_return: count of cached nodes
 * \param incoming_return: count of incoming nodes
 *
 * \return total number of good + dubious nodes.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_nodes(struct lws_dht_ctx *ctx, int af, int *good_return, int *dubious_return,
	      int *cached_return, int *incoming_return);

/**
 * struct lws_dht_node_info - one routing table entry, for lws_dht_foreach_node()
 *
 * \param id: the node id it uses
 * \param sa: the endpoint we know it at
 * \param salen: length of \p sa
 * \param heard: seconds since anything came from it, or -1 if nothing has
 * \param replied: seconds since it last answered something we sent it, or -1
 *		  if it never has
 * \param pinged: how many requests we have sent it since it last answered
 * \param good: whether it counts as good, eg, for lws_dht_get_nodes()
 * \param bep42_ok: whether its id is bound to its address as BEP42 says (or
 *		   its address is private)
 *
 * Everything pointed to is only valid during the callback.
 */
typedef struct lws_dht_node_info {
	const lws_dht_hash_t		*id;
	const struct sockaddr		*sa;
	size_t				salen;
	long				heard;
	long				replied;
	int				pinged;
	uint8_t				good:1;
	uint8_t				bep42_ok:1;
} lws_dht_node_info_t;

typedef int (*lws_dht_node_cb_t)(void *user, const lws_dht_node_info_t *ni);

/**
 * lws_dht_foreach_node() - visit each node in a routing table
 *
 * \param ctx: DHT context
 * \param af: which table, AF_INET or AF_INET6
 * \param cb: called with each node, return nonzero to stop
 * \param user: passed to \p cb
 *
 * Lets the application see, eg, why a node it expects to be good is not.
 * The table must not be changed from \p cb.
 *
 * \return how many nodes \p cb was called with.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_foreach_node(struct lws_dht_ctx *ctx, int af, lws_dht_node_cb_t cb,
		     void *user);

/**
 * lws_dht_foreach_search_node() - visit the candidates of a search
 *
 * \param ctx: DHT context
 * \param target: the id the search is for, as given to lws_dht_search()
 * \param af: the search's address family, AF_INET or AF_INET6
 * \param cb: called with each candidate, return nonzero to stop
 * \param user: passed to \p cb
 *
 * Visits the nodes a search is querying, or has queried, closest to
 * \p target first, so the application can see where a lookup went.  In the
 * lws_dht_node_info_t, \p heard and \p replied are the seconds since the
 * node answered this search (-1 if it has not), \p pinged is how many
 * requests this search sent it that are unanswered, \p good is whether it
 * answered this search, and \p bep42_ok is as for lws_dht_foreach_node().
 * The search must not be changed from \p cb.
 *
 * \return how many candidates \p cb was called with, or -1 if there is no
 * search for \p target in \p af.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_foreach_search_node(struct lws_dht_ctx *ctx,
			    const lws_dht_hash_t *target, int af,
			    lws_dht_node_cb_t cb, void *user);

/**
 * lws_dht_dump_tables() - Log the state of DHT routing tables
 *
 * \param ctx: DHT context
 */
LWS_VISIBLE LWS_EXTERN void
lws_dht_dump_tables(struct lws_dht_ctx *ctx);

/**
 * lws_dht_get_nodes() - Get a list of known nodes
 *
 * \param ctx: DHT context
 * \param sin: buffer for IPv4 nodes
 * \param num: in/out count for IPv4 nodes
 * \param sin6: buffer for IPv6 nodes
 * \param num6: in/out count for IPv6 nodes
 *
 * \return total number of nodes filled (v4 + v6).
 */
struct sockaddr_in6; /* opaque here, and absent on v4-only stacks */

LWS_VISIBLE LWS_EXTERN int
lws_dht_get_nodes(struct lws_dht_ctx *ctx, struct sockaddr_in *sin, int *num,
		  struct sockaddr_in6 *sin6, int *num6);

/**
 * lws_dht_get_external_addr() - Get our external IP and port as determined by STUN
 *
 * \param ctx: DHT context
 * \param ss: buffer for external address and port
 * \param sslen: length of buffer/written address
 *
 * \return 0 on success, or -1 if the address and port are not yet determined.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_get_external_addr(struct lws_dht_ctx *ctx, struct sockaddr_storage *ss, size_t *sslen);

/**
 * lws_dht_bep42_id() - make a node id bound to an address (BEP42)
 *
 * \param cx: the lws context (its randomness is used)
 * \param sa: the node's public address (AF_INET or AF_INET6)
 * \param rand: the random byte that ends the id (BEP42's "r")
 * \param type: LWS_DHT_HASH_TYPE_... of the id to make
 * \param len: the id length in bytes for that type (20 for sha1)
 *
 * BEP42 ties a node id to the node's IP: the first 21 bits are the CRC32C of
 * the masked address with three bits of \p rand folded in, the last byte is
 * \p rand, the rest is random.  A peer can then check the id it is told
 * against the address it hears it from, which is what stops one host
 * choosing ids to fill a bucket.  lws applies the rule to the first three
 * and last byte of an id of any length.
 *
 * \return a new id to free with lws_dht_hash_destroy(), or NULL
 */
LWS_VISIBLE LWS_EXTERN lws_dht_hash_t *
lws_dht_bep42_id(struct lws_context *cx, const struct sockaddr *sa,
		 uint8_t rand, int type, int len);

/**
 * lws_dht_same_host() - are two addresses the same host, as the DHT counts
 *
 * \param a: one address
 * \param b: the other address
 *
 * The DHT gives each source host its share of what it limits (request
 * admission, routing table and search entries, storage, votes): a host is an
 * IPv4 address or an IPv6 /64, whatever the port, since one machine can use
 * any number of ports and any number of addresses in its prefix.  Protocols
 * running over the DHT should account to the same notion of a host.
 *
 * \return 1 if \p a and \p b are the same host, else 0
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_same_host(const struct sockaddr *a, const struct sockaddr *b);

/**
 * lws_dht_bep42_check() - does a node id conform to BEP42 for its address
 *
 * \param id: the node id the peer claims
 * \param sa: the address the claim came from
 *
 * \return 1 if the id's first 21 bits are the BEP42 derivation for \p sa and
 *	   the id's last byte, 0 if not (or the family is unknown)
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_bep42_check(const lws_dht_hash_t *id, const struct sockaddr *sa);

/**
 * lws_dht_get_fallback_node() - Retrieves a default DHT node from the system installation
 *
 * \param cx: lws_context to seed the randomizer
 * \param result: buffer to write the randomly chosen fallback node IP:port
 * \param result_len: size of the output buffer
 *
 * \return 0 on success, or -1 if the fallback file could not be read.
 */
LWS_VISIBLE LWS_EXTERN int
lws_dht_get_fallback_node(struct lws_context *cx, const char *custom_path, char *result, size_t result_len);

#endif /* __LWS_DHT_H__ */

///@}
