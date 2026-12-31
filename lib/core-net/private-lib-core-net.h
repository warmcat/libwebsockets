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

#if !defined(__LWS_CORE_NET_PRIVATE_H__)
#define __LWS_CORE_NET_PRIVATE_H__

#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200112L
#endif

/*
 * Generic pieces needed to manage muxable stream protocols like h2
 */

struct lws_muxable {
	struct lws		*parent_wsi;

	/* mux child/sibling list: parent owns child_list_owner, each child
	 * composes a sibling_list node.  All mutation goes through the
	 * lws_wsi_mux_* helpers + the lws_dll2 primitives; the link pointers
	 * must not be hand-edited. */
	lws_dll2_owner_t	 child_list_owner;
	lws_dll2_t		 sibling_list;

	/*
	 * Q-8: was unsigned int.  H2 stream IDs are 32-bit, but QUIC stream IDs
	 * are 62-bit; a 32-bit field silently truncated them, so streams with
	 * ids >= 2^32 were mis-looked-up and got frames emitted with the wrong
	 * (truncated) id.  uint64_t holds both with room to spare.
	 */
	uint64_t		my_sid;

	uint32_t		highest_sid;

	uint8_t			requested_POLLOUT;
};

#include "private-lib-sansio.h"
#if defined(LWS_ROLE_WT)
#include "wt/private-lib-roles-wt.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Schedule sul on the pt's timer list idx (LWSSULLI_...) _us from now.  An IO
 * that wants to hear of a new earliest deadline (lws-io-ops.h deadline) does,
 * from __lws_sul_insert_pt(), as it does for lws_sul2_schedule()
 */
#define __lws_sul_insert_us(pt, idx, sul, _us) \
	do { \
		(sul)->us = lws_pt_now(pt) + (lws_usec_t)(_us); \
		__lws_sul_insert_pt(pt, idx, sul); \
	} while (0)


/*
 *
 *  ------ roles ------
 *
 */

/*
 * null-terminated array of pointers to the protocol roles lws was built with,
 * sansIO's (lib/core-net/roles.c); IO's transport adapter roles are its own
 * list, lws_io_roles, and IO walks both (LWS_FOR_EVERY_ROLE_START)
 */
extern const struct lws_role_ops * const available_roles[];

#define LWS_FOR_EVERY_AVAILABLE_ROLE_START(xx) { \
		const struct lws_role_ops * const *ppxx = available_roles; \
		while (*ppxx) { \
			const struct lws_role_ops *xx = *ppxx++;

#define LWS_FOR_EVERY_AVAILABLE_ROLE_END }}


#define lws_vh_pinit_get(vh, n) \
	((vh)->protocol_init && \
	 ((vh)->protocol_init[(n) >> 3] & (uint8_t)(1 << ((n) & 7))))
/*
 *
 *  ------ event_loop ops ------
 *
 */

/* enums of socks version */
enum socks_version {
	SOCKS_VERSION_4 = 4,
	SOCKS_VERSION_5 = 5
};

/* enums of subnegotiation version */
enum socks_subnegotiation_version {
	SOCKS_SUBNEGOTIATION_VERSION_1 = 1,
};

/* enums of socks commands */
enum socks_command {
	SOCKS_COMMAND_CONNECT = 1,
	SOCKS_COMMAND_BIND = 2,
	SOCKS_COMMAND_UDP_ASSOCIATE = 3
};

/* enums of socks address type */
enum socks_atyp {
	SOCKS_ATYP_IPV4 = 1,
	SOCKS_ATYP_DOMAINNAME = 3,
	SOCKS_ATYP_IPV6 = 4
};

/* enums of socks authentication methods */
enum socks_auth_method {
	SOCKS_AUTH_NO_AUTH = 0,
	SOCKS_AUTH_GSSAPI = 1,
	SOCKS_AUTH_USERNAME_PASSWORD = 2
};

/* enums of subnegotiation status */
enum socks_subnegotiation_status {
	SOCKS_SUBNEGOTIATION_STATUS_SUCCESS = 0,
};

/* enums of socks request reply */
enum socks_request_reply {
	SOCKS_REQUEST_REPLY_SUCCESS = 0,
	SOCKS_REQUEST_REPLY_FAILURE_GENERAL = 1,
	SOCKS_REQUEST_REPLY_CONNECTION_NOT_ALLOWED = 2,
	SOCKS_REQUEST_REPLY_NETWORK_UNREACHABLE = 3,
	SOCKS_REQUEST_REPLY_HOST_UNREACHABLE = 4,
	SOCKS_REQUEST_REPLY_CONNECTION_REFUSED = 5,
	SOCKS_REQUEST_REPLY_TTL_EXPIRED = 6,
	SOCKS_REQUEST_REPLY_COMMAND_NOT_SUPPORTED = 7,
	SOCKS_REQUEST_REPLY_ATYP_NOT_SUPPORTED = 8
};

/* enums used to generate socks messages */
enum socks_msg_type {
	/* greeting */
	SOCKS_MSG_GREETING,
	/* credential, user name and password */
	SOCKS_MSG_USERNAME_PASSWORD,
	/* connect command */
	SOCKS_MSG_CONNECT
};

enum {
	LWS_RXFLOW_ALLOW = (1 << 0),
	LWS_RXFLOW_PENDING_CHANGE = (1 << 1),
};

typedef enum lws_parser_return {
	LPR_TOO_LARGE	= -3, /* didn't fit, and nobody has answered it yet */
	LPR_REFUSED	= -2, /* on a server, already answered with a status */
	LPR_FAIL	= -1,
	LPR_OK		= 0,
	LPR_DO_FALLBACK = 2,
} lws_parser_return_t;

enum pmd_return {
	PMDR_UNKNOWN,
	PMDR_DID_NOTHING,
	PMDR_HAS_PENDING,
	PMDR_EMPTY_NONFINAL,
	PMDR_EMPTY_FINAL,
	PMDR_NOTHING_WE_SHOULD_DO,

	PMDR_FAILED = -1
};

#if defined(LWS_WITH_PEER_LIMITS)
struct lws_peer {
	lws_dll2_t hash_list;	/* member of context->pl_hash_table[hash] */
	lws_dll2_t wait_list;	/* member of context->peer_wait_owner */

	lws_sockaddr46	sa46;

	time_t time_created;
	time_t time_closed_all;

	uint32_t hash;
	uint32_t count_wsi;
	uint32_t total_wsi;

#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3)
	struct lws_peer_role_http http;
#endif
};
#endif

#ifdef LWS_WITH_IPV6
#define LWS_IPV6_ENABLED(vh) \
	(!lws_check_opt(vh->context->options, LWS_SERVER_OPTION_DISABLE_IPV6) && \
	 !lws_check_opt(vh->options, LWS_SERVER_OPTION_DISABLE_IPV6))
#else
#define LWS_IPV6_ENABLED(context) (0)
#endif

#if defined(LWS_WITH_IPV4)
#define LWS_IPV4_ENABLED(vh) \
	(!lws_check_opt(vh->context->options, LWS_SERVER_OPTION_DISABLE_IPV4) && \
	 !lws_check_opt(vh->options, LWS_SERVER_OPTION_DISABLE_IPV4))
#else
#define LWS_IPV4_ENABLED(context) (0)
#endif


#if defined(LWS_WITH_IPV6)
/*
 * lws_v6only_opt() - the IPV6_V6ONLY socketopt value for a v6 listener
 *
 * Dual builds default the v6 listener to v6-only and create a separate
 * AF_INET listener for v4, so both families are served by their own
 * sockets.
 *
 * In an IPv6-only build no AF_INET listener can exist, so the default is
 * instead dual-stack: v4 peers can still reach us as v4-mapped
 * addresses, consistent with the v4-mapped handling of client dests and
 * DNS results in these builds.  Explicitly setting
 * LWS_SERVER_OPTION_IPV6_V6ONLY_MODIFY|_VALUE still forces v6-only.
 */
static inline int
lws_v6only_opt(uint64_t options)
{
#if defined(LWS_WITH_IPV4)
	return !(options & LWS_SERVER_OPTION_IPV6_V6ONLY_MODIFY) ||
	       !!(options & LWS_SERVER_OPTION_IPV6_V6ONLY_VALUE);
#else
	return !!(options & LWS_SERVER_OPTION_IPV6_V6ONLY_MODIFY) &&
	       !!(options & LWS_SERVER_OPTION_IPV6_V6ONLY_VALUE);
#endif
}
#endif

#ifdef LWS_WITH_UNIX_SOCK
#define LWS_UNIX_SOCK_ENABLED(vhost) \
	(vhost->options & LWS_SERVER_OPTION_UNIX_SOCK)
#else
#define LWS_UNIX_SOCK_ENABLED(vhost) (0)
#endif

enum uri_path_states {
	URIPS_IDLE,
	URIPS_SEEN_SLASH,
	URIPS_SEEN_SLASH_DOT,
	URIPS_SEEN_SLASH_DOT_DOT,
};

enum uri_esc_states {
	URIES_IDLE,
	URIES_SEEN_PERCENT,
	URIES_SEEN_PERCENT_H1,
};

#if defined(LWS_WITH_CLIENT)

enum {
	CIS_ADDRESS,
	CIS_PATH,
	CIS_HOST,
	CIS_ORIGIN,
	CIS_PROTOCOL,
	CIS_METHOD,
	CIS_IFACE,
	CIS_ALPN,
	CIS_LOCALPORT,
	CIS_USERNAME,
	CIS_PASSWORD,

	CIS_COUNT
};

struct client_info_stash {
	char *cis[CIS_COUNT];
	void *opaque_user_data; /* not allocated or freed by lws */
};
#endif

#if defined(LWS_WITH_UDP)
#define lws_wsi_is_udp(___wsi) (!!(___wsi)->io->udp)
#endif

/*
 * The connection's peer address stack: the transport's own peer, and with
 * TLS passthrough, one claim above it (a PROXY v2 header is exactly one)
 */
#if defined(LWS_WITH_TLS_PASSTHROUGH)
#define LWS_PEER_STACK_MAX 2
#else
#define LWS_PEER_STACK_MAX 1
#endif

#if defined(LWS_WITH_CLIENT)
#define LWS_MAX_PARALLEL_CONNS 3
struct lws_client_parallel_conn {
	lws_sock_file_fd_type	desc;
	int			position_in_fds_table;
	lws_sockaddr46		sa46_peer; /* who this racer is connecting to */
	lws_usec_t		connect_start;
#if defined(LWS_WITH_ROUTING)
	lws_route_uidx_t	route_uidx; /* ... and its route */
#endif
	uint8_t			is_valid;
};
#endif

#define LWS_H2_FRAME_HEADER_LENGTH 9


/*
 * lws_async_dns
 */

typedef struct lws_async_dns_server {
	lws_dll2_t		list;
	lws_sockaddr46 		sa46; /* nameserver */

	struct lws_adapt	*adapt; /* tracks ping latency */
	lws_usec_t		last_queried_us;
	lws_usec_t		last_responded_us;

	/*
	 * How many times user code added it and did not remove it again.
	 * While any nameserver has these, only those that do are listed: the
	 * platform's, which have none, are listed when nobody added any.
	 */
	uint32_t		pins;

	time_t			time_set_server;
	uint8_t			seen:1; /* the platform listed it just now */
	uint8_t			rtt_known:1; /* adapt has had an rtt */
} lws_async_dns_server_t;

/*
 * Everything in here, and the queries, cache entries and sockets hanging off
 * it, is guarded by the context lock; see private-lib-async-dns.h for how a
 * query belongs to one service thread.
 */

typedef struct lws_async_dns {
	lws_dll2_owner_t	nameservers; /* lws_async_dns_server_t */
	lws_dll2_owner_t	cached;
	lws_dll2_owner_t	waiting; /* queries waiting for a server */
	/*
	 * queries that are over, waiting for their own service thread to tell
	 * their requesters (lws_adns_q_finish())
	 */
	lws_dll2_owner_t	finishing;
	/*
	 * lws_adns_sock_t: the UDP sockets the queries ask the nameservers
	 * from, while they can still be used
	 */
	lws_dll2_owner_t	socks;

	struct lws_context	*cx;

	lws_usec_t		time_last_reload;
	uint8_t			in_parse; /* inside lws_adns_parse_udp() */

	/*
	 * The platform resolver's search list, the domains a name with fewer
	 * than ndots dots is tried under, as NUL-terminated domains one after
	 * another; reloaded with the nameservers
	 */
#define LWS_ADNS_SEARCH_BUF	256
	char			search[LWS_ADNS_SEARCH_BUF];
	uint8_t			search_count;
	uint8_t			ndots;

	/*
	 * Platform DNS server change detection + publication on SMD.
	 *
	 * The watcher side (in async-dns.c) acquires the platform's current
	 * server list via lws_plat_asyncdns_get_server(), flattens it into a
	 * deterministic string and compares against watch_last; on change it
	 * publishes the list on SMD class LWSSMDCL_DNS.  The SMD message is a
	 * trigger for the single lws-side listener to requery the platform
	 * and apply the result, and an event for user observers.
	 */

#define LWS_ASYNCDNS_WATCH_BUF	384 /* sized to fit LWS_SMD_MAX_PAYLOAD */

#if defined(LWS_WITH_SYS_SMD)
	struct lws_smd_peer	*smd_peer;
#endif
	lws_sorted_usec_list_t	sul_watch;	/* poll fallback cadence */
	lws_sorted_usec_list_t	sul_gate;	/* boot gate retry, while denying */
	lws_usec_t		time_gate_first;/* us of first LWS_SYSTATE_DNS deny */
	lws_mutex_t		lock_watch;	/* guards watch_last */
	void			*plat_watch;	/* platform push watcher state */
	char			watch_last[LWS_ASYNCDNS_WATCH_BUF];
	uint8_t			watch_started:1;

	uint8_t			dnssec_mode; /* lws_async_dns_dnssec_mode_t */

	/* lws_async_dns_query_direct() queries in flight */
	lws_dll2_owner_t	direct;

#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)
	/*
	 * Zones whose DNSKEY RRset we authenticated down a chain of DS from
	 * the root trust anchors, or are in the middle of authenticating
	 * (see dnssec.c)
	 */
	lws_dll2_owner_t	dnssec_zones;
	/* root trust anchors as DS RDATA records, NULL = the built-in ones */
	uint8_t			*dnssec_anchors;
	size_t			dnssec_anchors_len;
#endif
} lws_async_dns_t;

#define lws_async_dns_from_server(_s) ((lws_async_dns_t *)lws_dll2_owner(&_s->list))

typedef enum {
	LADNS_CONF_SERVER_UNKNOWN				= -1,
	LADNS_CONF_SERVER_SAME,
	LADNS_CONF_SERVER_CHANGED
} lws_async_dns_server_check_t;

#if defined(LWS_WITH_SYS_ASYNC_DNS)
void
lws_aysnc_dns_completed(struct lws *wsi, void *sa, size_t salen,
			lws_async_dns_retcode_t ret);
#endif


/*
 * so we can have n connections being serviced simultaneously,
 * these things need to be isolated per-thread.
 */

/*
 * One of a pt's sul lists.  Knowing the pt from the list a sul is on lets
 * lws_sul_cancel(), which is only given the sul, find the pt whose lock
 * covers that list
 */

struct lws_pt_sul_owner {
	lws_dll2_owner_t		owner;
	struct lws_context_per_thread	*pt;
};

struct lws_context_per_thread {
#if LWS_MAX_SMP > 1
	pthread_mutex_t lock_stats;
	struct lws_mutex_refcount mr;
	pthread_t self;
#endif
	struct lws_dll2_owner dll_buflist_owner;  /* guys with pending rxflow */
	lws_dll2_owner_t      attach_owner;	/* pending lws_attach */
	lws_dll2_owner_t      handoff_owner;	/* work for our thread to do */
	size_t		      handoff_user_queued; /* lws_wsi_handoff()s' */
	lws_mutex_t	      handoff_lock;	/* leaf lock of handoff_owner */

#if defined(LWS_WITH_SECURE_STREAMS)
	lws_dll2_owner_t ss_owner;
#endif
#if defined(LWS_WITH_SECURE_STREAMS_PROXY_API) || \
    defined(LWS_WITH_SECURE_STREAMS_THREAD_API)
	lws_dll2_owner_t ss_dsh_owner;
	lws_dll2_owner_t ss_client_owner;
#endif

	struct lws_pt_sul_owner pt_sul_owner[LWS_COUNT_PT_SUL_OWNERS];

	lws_dll2_owner_t pre_natal_wsi_owner; /* allocated wsi not yet bound to vh
						 are kept on here until bound, so
						 they can be reaped if needed */

#if (defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3)) && defined(LWS_WITH_SERVER)
	lws_sorted_usec_list_t sul_ah_lifecheck;
#endif
#if defined(LWS_WITH_TLS) && defined(LWS_WITH_SERVER)
	lws_sorted_usec_list_t sul_tls;
#endif
#if defined(LWS_PLAT_UNIX)
	lws_sorted_usec_list_t sul_plat;
#endif
#if defined(LWS_ROLE_CGI)
	lws_sorted_usec_list_t sul_cgi;
#endif
#if defined(LWS_WITH_SPAWN) && !defined(WIN32)
	/*
	 * children whose lws_spawn_piped went before they were collected, see
	 * lws_spawn_orphan_adopt()
	 */
	lws_dll2_owner_t	spawn_orphans;
	lws_sorted_usec_list_t	sul_spawn_orphans;
#endif
#if defined(LWS_WITH_PEER_LIMITS)
	lws_sorted_usec_list_t sul_peer_limits;
#endif


#if !defined(LWS_PLAT_FREERTOS)
	struct lws *fake_wsi;   /* used for callbacks where there's no wsi */
#endif

#if defined(WIN32)
#if defined(LWS_WITH_IPV4)
	struct sockaddr_in frt_pipe_si;
#else
	struct sockaddr_in6 frt_pipe_si;
#endif
#endif

#if defined(LWS_WITH_TLS)
	struct lws_pt_tls tls;
#endif
	struct lws_context *context;

	/*
	 * usable by anything in the service code, but only if the scope
	 * does not last longer than the service action (since next service
	 * of any socket can likewise use it and overwrite)
	 */
	unsigned char *serv_buf;
	/*
	 * pt_serv_buf_size more, directly above serv_buf, same scope rule.
	 * The composers build their messages here, never in serv_buf: they
	 * can be reached from a callback delivered while a read's unparsed
	 * tail is still live in serv_buf (a POST answered from
	 * HTTP_BODY_COMPLETION, an mqtt publish from the RX callback).  IO's
	 * reads and the tx pulls keep serv_buf.
	 */
	unsigned char *compose_buf;
#if defined(LWS_WITH_SERVBUF_CHECK)
	/*
	 * Who holds which range of serv_buf and compose_buf (one region over
	 * both) right now: several claims may be live at once if their
	 * ranges do not overlap (the rx pump's, trimmed to what is still
	 * unconsumed, and a composer's), and none may be live when a service
	 * pass starts.  See lws_servbuf_claim().
	 */
	lws_region_t		servbuf_region;
	lws_region_claim_t	servbuf_claims[4];
#endif

	struct lws_pollfd *fds;
	lws_dll2_owner_t	foreign_pfd_owner;

	lws_sockfd_type dummy_pipe_fds[2];
	struct lws *pipe_wsi;

	/* --- role based members --- */

#if defined(LWS_ROLE_WS) && !defined(LWS_WITHOUT_EXTENSIONS)
	struct lws_pt_role_ws ws;
#endif
#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3)
	struct lws_pt_role_http http;
#endif
#if defined(LWS_ROLE_DBUS)
	struct lws_pt_role_dbus dbus;
#endif
#if defined(LWS_ROLE_QUIC) && defined(LWS_WITH_SERVER)
	/* server quic connections still in their handshake, oldest first */
	lws_dll2_owner_t	quic_halfopen;
	/* ... and those whose handshake completed */
	lws_dll2_owner_t	quic_established;
#endif
	/* --- event library based members --- */

	void		*evlib_pt; /* overallocated */

	/* --- */

	unsigned long count_conns;
	unsigned int fds_count;

	/*
	 * set to the Thread ID that's doing the service loop just before entry
	 * to poll indicates service thread likely idling in poll()
	 * volatile because other threads may check it as part of processing
	 * for pollfd event change.
	 */
	volatile int service_tid;
	int service_tid_detected;
#if !defined(LWS_PLAT_FREERTOS)
	int count_event_loop_static_asset_handles;
#endif

#if defined(LWS_PLAT_FREERTOS)
	/* when the service thread last let lower priority tasks run */
	lws_usec_t last_os_yield;
#endif

	volatile unsigned char inside_poll;
	volatile unsigned char foreign_spinlock;
#if defined(LWS_WITH_SERVER)
	volatile unsigned char accept_full;
	/**< our fds table has no room for another accept: written with our
	 * lock held, read by every pt deciding for its listeners */
#if LWS_MAX_SMP > 1
	volatile unsigned char accept_recheck;
	/**< another pt's accept_full changed: decide for our listeners again
	 * (set by that pt, cleared by us) */
#endif
#endif

	unsigned char tid;

	/*
	 * Not bitfields: the pt's own thread writes some on every service,
	 * while other threads read them (now_external, when they schedule
	 * on to us) or write others (destroy)
	 */
	uint8_t inside_service;
	uint8_t inside_lws_service;
	uint8_t event_loop_foreign;
	uint8_t event_loop_destroy_processing_done;
	uint8_t event_loop_pt_unused;
	uint8_t destroy_self;
	uint8_t is_destroyed;
	uint8_t now_external;
	/**< the thread's time is the embedder's input (now_us, now_wall), set
	 * with lws_service_set_now(), not the platform's clock */
	uint8_t accept_pause_warned;
	/**< we logged that a full fds table paused this pt's listeners */

	lws_usec_t now_us;	/* now_external: the monotonic time, and */
	time_t now_wall;	/* the wall time, the embedder last gave */

#if defined(LWS_WITH_LATENCY)
	lws_usec_t latency_cb_start;
	uint32_t latency_idx;
	lws_latency_bucket_t latency_ring[LWS_LATENCY_RING_SIZE];
#endif
};

/*
 * Time is an input to sansIO (README.sans-io-split.md, "Time"): what it
 * decides by the clock, or writes of it, it asks of these, never of the
 * platform clock.  An embedder that runs its own loop gives the thread's
 * time with lws_service_set_now(), and until it gives a newer one that is
 * the time, for whoever asks.  Otherwise it is the platform's clock, read
 * when asked.  Only a measurement of how long lws took (LWS_WITH_LATENCY)
 * reads the clock itself.
 */
static LWS_INLINE lws_usec_t
lws_pt_now(const struct lws_context_per_thread *pt)
{
	return pt->now_external ? pt->now_us : lws_now_usecs();
}

/* the wall time, seconds since 1970, for what is written or compared as it */
static LWS_INLINE time_t
lws_pt_now_wall(const struct lws_context_per_thread *pt)
{
	return pt->now_external ? pt->now_wall : (time_t)lws_now_secs();
}

#define lws_wsi_pt(_wsi)	(&(_wsi)->a.context->pt[(int)(_wsi)->tsi])

/*
 * Work for a pt's own thread to do, queued from any thread (handoff.c).  cb
 * is called on the pt's thread under the context lock, or drop instead if
 * the wsi or vhost it is about goes first.  handoff_lock is a leaf.
 */
typedef void (*lws_pt_handoff_cb_t)(struct lws_context_per_thread *pt,
				    struct lws *wsi, void *buf, size_t len);

int
lws_pt_handoff(struct lws_context_per_thread *pt, struct lws *wsi,
	       struct lws_vhost *vh, lws_pt_handoff_cb_t cb,
	       lws_pt_handoff_cb_t drop, const void *buf, size_t len);
void
lws_pt_handoff_purge(struct lws_context_per_thread *pt, struct lws *wsi,
		     struct lws_vhost *vh);
void
lws_pt_handoff_purge_vhost(struct lws_vhost *vh);
void
lws_pt_handoff_service(struct lws_context_per_thread *pt);
void
lws_pt_handoff_init(struct lws_context_per_thread *pt);
void
lws_pt_handoff_destroy(struct lws_context_per_thread *pt);
void
lws_pt_handoff_lock_destroy(struct lws_context_per_thread *pt);
#define lws_cx_now(_cx, _tsi)	lws_pt_now(&(_cx)->pt[_tsi])
#define lws_wsi_now(_wsi)	lws_pt_now(lws_wsi_pt(_wsi))
#define lws_wsi_now_wall(_wsi)	lws_pt_now_wall(lws_wsi_pt(_wsi))

/*
 * pt->serv_buf is one scratch buffer per service thread that everything
 * piles into to avoid allocations: the rx pump reads into it and the tx
 * pulls produce into it.  pt->compose_buf directly above it is where the
 * composers build response heads and requests, since they can be called
 * from inside an rx whose tail is still live in serv_buf.  That is only safe
 * while whoever is using a range of it is the only user of that range, and
 * only within one service pass (the next pass, of any socket, reuses it).
 *
 * With LWS_WITH_SERVBUF_CHECK each user claims the range it is about to use
 * and releases it when done, in pt->servbuf_region (lws_region, which aborts
 * on a violation naming both parties); a claim that overlaps a live one, or
 * one still held when a pass starts, aborts.  Ownership can be fragmented: a
 * claim may give back its consumed prefix with lws_servbuf_trim() (the rx
 * pump's parsed head, so a composer may use that part while the unparsed tail
 * is still live), and a role that has stashed or finished with the rx bytes
 * releases the pump's claim by any pointer inside it with
 * lws_servbuf_release_containing().  Pointers outside serv_buf (a buflist
 * segment) are ignored by all of these.
 *
 * These are the same on both sides of the sansIO / IO split: they are the
 * core lws_region api on the pt's region.  Without the option they compile
 * to nothing.
 */
#if defined(LWS_WITH_SERVBUF_CHECK)
#define lws_servbuf_claim(pt, p, len, who) \
		lws_region_claim(&(pt)->servbuf_region, p, len, who)
#define lws_servbuf_release(pt, h) \
		lws_region_release(&(pt)->servbuf_region, h)
#define lws_servbuf_release_containing(pt, p) \
		lws_region_release_containing(&(pt)->servbuf_region, p)
#define lws_servbuf_trim(pt, p) \
		lws_region_trim(&(pt)->servbuf_region, p)
#define lws_servbuf_pass_boundary(pt, where) \
		((void)lws_region_idle(&(pt)->servbuf_region, where))
#else
#define lws_servbuf_claim(pt, p, len, who) \
		((void)(pt), (void)(p), (void)(len), (void)(who), \
		 LWS_REGION_NOT_TRACKED)
#define lws_servbuf_release(pt, h) ((void)(pt), (void)(h))
#define lws_servbuf_release_containing(pt, p) ((void)(pt), (void)(p))
#define lws_servbuf_trim(pt, p) ((void)(pt), (void)(p))
#define lws_servbuf_pass_boundary(pt, where) ((void)(pt), (void)(where))
#endif

#if defined(LWS_WITH_LATENCY)
LWS_EXTERN LWS_VISIBLE void
lws_latency_cb_start(struct lws_context_per_thread *pt);
LWS_EXTERN LWS_VISIBLE void
lws_latency_cb_end(struct lws_context_per_thread *pt, const char *pn);

#define lws_latency_note(_pt, _start, _thresh, ...) do { \
	if ((lws_now_usecs() - (_start)) > (_thresh)) { \
		int _slen = (int)strlen((_pt)->latency_ring[(_pt)->latency_idx].req_info); \
		if (_slen < (int)sizeof((_pt)->latency_ring[0].req_info) - 1) { \
			if (_slen && _slen < (int)sizeof((_pt)->latency_ring[0].req_info) - 2) { \
				(_pt)->latency_ring[(_pt)->latency_idx].req_info[_slen++] = ' '; \
				(_pt)->latency_ring[(_pt)->latency_idx].req_info[_slen] = '\0'; \
			} \
			lws_snprintf((_pt)->latency_ring[(_pt)->latency_idx].req_info + _slen, \
				(size_t)((int)sizeof((_pt)->latency_ring[0].req_info) - _slen), __VA_ARGS__); \
		} \
	} \
} while(0)

#define lws_latency_append_annotation(_pt, ...) do { \
	int _slen = (int)strlen((_pt)->latency_ring[(_pt)->latency_idx].annotation); \
	if (_slen < (int)sizeof((_pt)->latency_ring[0].annotation) - 1) { \
		if (_slen && _slen < (int)sizeof((_pt)->latency_ring[0].annotation) - 2) { \
			(_pt)->latency_ring[(_pt)->latency_idx].annotation[_slen++] = ' '; \
			(_pt)->latency_ring[(_pt)->latency_idx].annotation[_slen] = '\0'; \
		} \
		lws_snprintf((_pt)->latency_ring[(_pt)->latency_idx].annotation + _slen, \
			(size_t)((int)sizeof((_pt)->latency_ring[0].annotation) - _slen), __VA_ARGS__); \
	} \
} while(0)

#else
#define lws_latency_cb_start(_pt)
#define lws_latency_cb_end(_pt, _pn)
#define lws_latency_note(_pt, _start, _thresh, ...)
#define lws_latency_append_annotation(_pt, ...)
#endif

/*
 * virtual host -related context information
 *   vhostwide SSL context
 *   vhostwide proxy
 *
 * hierarchy:
 *
 * context -> vhost -> wsi
 *
 * incoming connection non-SSL vhost binding:
 *
 *    listen socket -> wsi -> select vhost after first headers
 *
 * incoming connection SSL vhost binding:
 *
 *    SSL SNI -> wsi -> bind after SSL negotiation
 */

struct lws_vhost {
#if defined(LWS_WITH_FOOTPRINT)
	lws_footprint_t		fp; /* "vhost" participant */
#endif
#if defined(LWS_WITH_CLIENT) && defined(LWS_CLIENT_HTTP_PROXYING)
	char proxy_basic_auth_token[128];
#endif
#if LWS_MAX_SMP > 1
	struct lws_mutex_refcount		mr;
	char					close_flow_vs_tsi[LWS_MAX_SMP];
#endif

#if defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3)
	struct lws_vhost_role_h2 h2;
#endif
#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3)
	struct lws_vhost_role_http http;
#endif
#if defined(LWS_ROLE_WS) && !defined(LWS_WITHOUT_EXTENSIONS)
	struct lws_vhost_role_ws ws;
#endif

	lws_lifecycle_t		lc;
	lws_dll2_t		vh_being_destroyed_list;

#if defined(LWS_WITH_SOCKS5)
	char socks_proxy_address[128];
	char socks_user[96];
	char socks_password[96];
#endif

#if defined(LWS_WITH_TLS_SESSIONS)
	lws_dll2_owner_t	tls_sessions; /* vh lock */
#endif

#if defined(LWS_WITH_EVENT_LIBS)
	void		*evlib_vh; /* overallocated */
#endif
#if defined(LWS_WITH_SYS_METRICS)
	lws_metric_t	*mt_traffic_rx;
	lws_metric_t	*mt_traffic_tx;
#endif

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	lws_fi_ctx_t				fic;
	/**< Fault Injection ctx for the vhost, hierarchy vhost->context */
#endif

	uint64_t options;

	const char *quic_preferred_addresses;

	struct lws_context *context;

	/*
	 * Membership of the context's main vhost list, and after removal
	 * from it, of the pending-destruction list (the two are mutually
	 * exclusive, so one dll2 node serves both).
	 */
	lws_dll2_t			vhost_list;

	const lws_retry_bo_t *retry_policy;

#if defined(LWS_WITH_TLS_JIT_TRUST)
	lws_sorted_usec_list_t		sul_unref; /* grace period after idle */
#endif

#if defined(LWS_WITH_SERVER) && defined(LWS_WITH_SECURE_STREAMS)
	lws_ss_handle_t		*ss_handle; /* ss handle for the server obj */
#endif

	lws_dll2_owner_t	listen_wsi;

	const char *name;
	const char *iface;
	const char *listen_accept_role;
	const char *listen_accept_protocol;
	const char *unix_socket_perms;

	void (*finalize)(struct lws_vhost *vh, void *arg);
	void *finalize_arg;

	const struct lws_protocols *protocols;
	void **protocol_vh_privs;
	char *protocol_self_gated;
	/**< NULL, or per protocol index, nonzero if the protocol vets its own
	 * sessions (lws_vhost_protocol_self_gated()) */
	const struct lws_protocol_vhost_options *pvo;
	const struct lws_protocol_vhost_options *headers;
	struct lws_dll2_owner *same_vh_protocol_owner;
	lws_dll2_t			no_listener_vlist;

#if defined(LWS_WITH_CLIENT)
	struct lws_dll2_owner dll_cli_active_conns_owner;
#endif
	struct lws_dll2_owner vh_awaiting_socket_owner;

#if defined(LWS_WITH_TLS)
	struct lws_vhost_tls tls;
#endif

	void *user;

	int listen_port;
#if !defined(LWS_PLAT_FREERTOS) && !defined(OPTEE_TA) && !defined(WIN32)
	int bind_iface;
#endif

#if defined(LWS_WITH_SOCKS5)
	unsigned int socks_proxy_port;
#endif
	int count_protocols;
	int plugin_protocol_count;
	int plugin_protocol_bind;
	int ka_time;
	int ka_probes;
	int ka_interval;
	int keepalive_timeout;
	int timeout_secs_ah_idle;
	int connect_timeout_secs;
	int fo_listen_queue;

	int count_bound_wsi;

#ifdef LWS_WITH_ACCESS_LOG
	int log_fd;
#endif

#if defined(LWS_WITH_TLS_SESSIONS)
	uint32_t		tls_session_cache_max;
#endif
	uint32_t		quic_mtu;
	uint32_t		quic_max_idle_ms; /* TP max_idle_timeout we send */
#if defined(LWS_ROLE_QUIC)
	/* keys our QUIC Stateless Reset tokens, lws_quic_stateless_reset_token() */
	uint8_t			quic_sr_secret[32];
#endif
	/*
	 * bitmap, one bit per protocol on the vhost, set when that protocol's
	 * PROTOCOL_INIT succeeded; sized for count_protocols (a vhost can carry
	 * far more than 32 protocols, a fixed word was not enough)
	 */
	uint8_t			*protocol_init;
#if defined(LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY) || defined(LWS_WITH_SECURE_STREAMS_CPP)
	int8_t			ss_refcount;
	/**< refcount of number of ss connections with streamtypes using this
	 * trust store */
#endif

	/*
	 * Set under the context lock while every pt services the vhost's wsi
	 * and reads it unlocked, eg, its listeners on each connect: bytes of
	 * their own, so they never share a word with bits set at creation
	 */
	uint8_t being_destroyed;
#if defined(LWS_ROLE_WT)
	uint8_t wt_optin_warned;
	/**< we logged that a protocol was refused a WebTransport session
	 * for lack of its "webtransport" pvo, which is only done once */
#endif

	uint8_t allocated_vhost_protocols:1;
	uint8_t created_vhost_protocols:1;
	uint8_t from_ss_policy:1;
	uint8_t internal:1;
	/**< lws made it for its own use, eg, "system": a peer's connection
	 * may never be moved onto it by a name he sends */
#if defined(LWS_WITH_TLS_JIT_TRUST)
	uint8_t 		grace_after_unref:1;
	/* grace time / autodelete aoplies to us */
#endif

	unsigned char default_protocol_index;
	unsigned char raw_protocol_index;

#if defined(LWS_WITH_TLS_PASSTHROUGH)
	char			*passthrough_host; /* where its tls goes, or NULL */
	uint16_t		passthrough_port;
	uint8_t			passthrough_proxy_v2;
	lws_dll2_owner_t	proxy_v2_trusted; /* lws_proxy_v2_trust_t */
#if defined(LWS_ROLE_QUIC)
	lws_sockaddr46		passthrough_sa46; /* numeric, for quic */
	struct lws		*passthrough_qwsi; /* our udp socket to it */
#endif
#endif

#if defined(LWS_WITH_DHT)
	lws_dll2_owner_t	dht_owner;
#endif
#if defined(LWS_WITH_EMAIL)
	lws_dll2_owner_t	smtpc_owner;	/* every lws_smtpc on the vhost */
	struct lws_smtpc	*smtpc;		/* the vhost's own, if made */
#endif

	uint64_t max_http_body_size;
	uint32_t http_body_min_rate; /* bytes/s, or LWS_HTTP_BODY_MIN_RATE_NONE */
	uint16_t http_body_grace_secs;
	unsigned int http_response_stall_secs; /* 0 = default */
	/* h2 / h3 streams reset per connection, see lws_mux_reset_budget_t */
	uint16_t mux_reset_limit; /* or LWS_MUX_RESET_LIMIT_NONE */
	uint16_t mux_reset_window_secs;
};

#if defined(LWS_WITH_DHT)
void
lws_dht_destroy_all_on_vhost(struct lws_vhost *vh);
#endif

#if defined(LWS_WITH_EMAIL)
void
lws_smtpc_destroy_all_on_vhost(struct lws_vhost *vh);
#endif

#if defined(LWS_WITH_STUB)
void
lws_stub_destroy_all_on_vhost(struct lws_vhost *vh);
#endif

#define mux_to_wsi(_m) lws_container_of(_m, struct lws, mux)

/* Number of mux children on wsi (kept in child_list_owner.count). */
#define lws_wsi_mux_child_count(_wsi) \
	((unsigned int)lws_dll2_count(&(_wsi)->mux.child_list_owner))

void
lws_wsi_mux_insert(struct lws *wsi, struct lws *parent_wsi, uint64_t sid);
int
lws_wsi_mux_has_busy_child(struct lws *parent_wsi);
int
lws_wsi_mux_mark_parents_needing_writeable(struct lws *wsi);
struct lws *
lws_wsi_mux_move_child_to_tail(struct lws *parent_wsi);
int
lws_wsi_mux_action_pending_writeable_reqs(struct lws *wsi);

void
lws_wsi_mux_dump_children(struct lws *wsi);

void
lws_wsi_mux_close_children(struct lws *wsi, int reason);

void
lws_wsi_mux_sibling_disconnect(struct lws *wsi);

void
lws_wsi_mux_dump_waiting_children(struct lws *wsi);

int
lws_wsi_mux_apply_queue(struct lws *wsi);

/*
 * struct lws
 */

#if defined(LWS_WITH_ASYNC_QUEUE)
enum lws_async_job_type {
	LWS_AQ_FILE_READ,
	LWS_AQ_SSL_ACCEPT,
};

struct lws_async_job {
	lws_dll2_t		list;
	struct lws		*wsi;
	enum lws_async_job_type	type;
	uint8_t			handled_by_main;

	union {
		struct {
			lws_fop_fd_t		fop_fd;
			uint8_t			*buf;
			lws_filepos_t		len;
			lws_filepos_t		amount;
		} fs;
#if defined(LWS_WITH_TLS)
		struct {
			void *ssl;
			enum lws_ssl_capable_status status;
		} ssl;
#endif
	} u;
};

#if defined(LWS_WITH_ASYNC_QUEUE)
/* the worker pool (async-queue.c): neither half's, both may hand it work */
void *
lws_async_worker_worker(void *d);
int
lws_async_queue_submit(struct lws_context *cx, struct lws_async_job *job);
void
lws_async_worker_wait_and_reap(struct lws *wsi);
#endif


#endif

/*
 * These pieces are very commonly used (via accessors) in user protocol handlers
 * and have to be valid, even in the case no real wsi is available for the cb.
 *
 * We put all this category of pointers in there and compose it at the top of
 * struct lws, so a dummy wsi providing these only needs to be this big, while
 * still being castable for being a struct wsi *
 */

struct lws_a {
	struct lws_context		*context;
	struct lws_vhost		*vhost;
	const struct lws_protocols	*protocol;
	void				*opaque_user_data;
};

/*
 * For RTOS-class platforms, their code is relatively new, post-minimal examples
 * and tend to not have legacy user protocol handler baggage touching unexpected
 * things in fakewsi unconditionally... we can use an lws_a on the stack and
 * don't need to define the rest of the wsi content, just cast it, this saves
 * a wsi footprint in heap (typ 800 bytes nowadays even on RTOS).
 *
 * For other platforms that have been around for years and have thousands of
 * different user protocol handler implementations, it's likely some of them
 * will be touching the struct lws content unconditionally in the handler even
 * when we are calling back with a non wsi-specific reason, and may react badly
 * to it being garbage.  So continue to implement those as a full, zero-ed down
 * prepared fakewsi on heap at context creation time.
 */

#if defined(LWS_PLAT_FREERTOS)
#define lws_fakewsi_def_plwsa(pt) struct lws_a lwsa, *plwsa = &lwsa
#else
#define lws_fakewsi_def_plwsa(pt) struct lws_a *plwsa = &(pt)->fake_wsi->a
#endif
/* since we reuse the pt version, also correct to zero down the lws_a part */
#define lws_fakewsi_prep_plwsa_ctx(_c) \
		memset(plwsa, 0, sizeof(*plwsa)); plwsa->context = _c

/*
 * IO's half of a connection (README.sans-io-split.md, "The object"): the
 * socket, its place in the fd table, the poll bookkeeping, the event
 * library's handle, what kind of socket it is, the addresses, the tls
 * session, the connect machine.  The connection holds it by pointer: it is
 * allocated with the wsi, after it, at the size the context says
 * (wsi_io_size, which includes the event library's block after it), and
 * IO's created op sets it up.  sansIO never reads it: under
 * LWS_SANSIO_CHECK its type is incomplete, so a sansIO file naming a
 * member of it does not compile, and both halves see the same struct lws.
 */
struct lws_io_adjunct;
#if !defined(LWS_SANSIO_CHECK)
#define LWS_NO_FDS_POS (-1)
struct lws_io_adjunct {
	struct lws			*wsi; /* whose half this is */
#if defined(LWS_WITH_EVENT_LIBS)
	void				*evlib_wsi; /* allocated after us */
#endif
	struct lws_dll2			vh_awaiting_socket;
	lws_sock_file_fd_type		desc; /* .filefd / .sockfd */
	int				position_in_fds_table;

	unsigned int			favoured_pollin:1;
	unsigned int			event_pipe:1;
	unsigned int			shadow:1; /* we do not control fd lifecycle at all */
	unsigned int			pf_packet:1;
	unsigned int			do_broadcast:1;
	unsigned int			do_bind:1;
	unsigned int			random_port:1; /* LWS_CAUDP_RANDOM_PORT */
	unsigned int			unix_skt:1;
#ifdef _WIN32
	unsigned int			sock_send_blocking:1;
#endif
	/* the connection's addresses, family and route */
	lws_sockaddr46			sa46_local;
	/*
	 * Who the peer is, as a stack (lws_peer_walk()): pstack[0] is the
	 * transport's own peer, and a claim about the client, eg a trusted
	 * proxy's PROXY v2 header, is pushed above it.  pstack_count is the
	 * number of entries in use.  Written only by the helpers in
	 * lib/io/peer-stack.c, except that the client connect machine aims
	 * its attempts with pstack[0].sa46.
	 */
	lws_peer_entry_t		pstack[LWS_PEER_STACK_MAX];
	uint8_t				pstack_count;
#if defined(LWS_WITH_TLS_PASSTHROUGH)
	/*
	 * A server connection's first bytes, looked at before its tls or role
	 * sees them (lib/io/passthrough.c): a PROXY v2 header from a trusted
	 * proxy, then the ClientHello's SNI to see if it is passed through
	 */
	lws_sorted_usec_list_t		sul_pre_accept;
	uint8_t				*pa_peek;
	size_t				pa_seen;	/* ClientHello bytes we
							 * last looked at */
	uint8_t				pa_waits;	/* times we waited for
							 * more, for the backoff */
	unsigned int			pre_accept:1;
	unsigned int			pa_tls:1;	/* tls accept after */
	unsigned int			pa_proxy_v2:1;	/* header expected */
	unsigned int			pa_sni:1;	/* passthrough possible */
#if defined(LWS_ROLE_QUIC)
	/*
	 * A server QUIC connection whose client a trusted relay carries: its
	 * listener's port, which with the client keys the relay's entry, and
	 * whether this connection's QUIC proved that entry's relay
	 * (lib/io/passthrough.c)
	 */
	uint16_t			relay_lport;
	unsigned int			relay_proven:1;
#endif
#endif
#if defined(LWS_WITH_ROUTING)
	lws_route_uidx_t		peer_route_uidx;
#endif
	uint8_t				af;
	unsigned int			ipv6:1;
	unsigned int			ipv4:1;
	unsigned int			dns_reachability:1;

#if defined(LWS_WITH_UDP)
	struct lws_udp			*udp; /* the datagram socket's peer state */
#if defined(LWS_WITH_CLIENT)
	/*
	 * a client datagram connection's other addresses for its peer, kept
	 * while it has heard nothing on the one it is aimed at (network.c)
	 */
	struct lws_io_dgram_alt		*dgram_alt;
#endif
	/*
	 * The icmp error a bare POLLERR reported, taken from the socket by
	 * the service loop so poll() stops reporting it, and failing the next
	 * read or write as the syscall would have (service.c, output.c)
	 */
	int				pending_sock_err;
#endif
#if defined(LWS_WITH_TLS)
	/* the tls session: the record layer, the handshake, the library's objects */
	struct lws_lws_tls		tls;
	unsigned int			tls_borrowed:1;
	unsigned int			tls_borrowed_hs:1;
	unsigned int			tls_read_wanted_write:1;
#endif

	/* the client connect machine: dns, racers, timers */
#if defined(LWS_WITH_SYS_ASYNC_DNS)
	struct lws_dll2			adns; /* on adns list of guys to tell result */
	lws_async_dns_cb_t		adns_cb; /* callback with result */
#endif
	lws_sorted_usec_list_t		sul_connect_timeout;
#if defined(WIN32)
	lws_sorted_usec_list_t		win32_sul_connect_async_check;
#endif
#if defined(LWS_WITH_CLIENT)
	lws_dll2_owner_t		dns_sorted_list;
	/*
	 * While racers run, pstack[0] is the latest attempt's: the address
	 * (and route) the attempt on desc is connecting to is kept here
	 */
	lws_sockaddr46			sa46_primary;
#if defined(LWS_WITH_ROUTING)
	lws_route_uidx_t		primary_route_uidx;
#endif
	struct lws_client_parallel_conn *parallel_conns;
	lws_sorted_usec_list_t		sul_happy_eyeballs;
	lws_sorted_usec_list_t		sul_h3_grace;
	uint16_t			retry;
	uint8_t				parallel_count;
#endif

	/* a transport under IO in place of the socket (lws_set_transport) */
	const struct lws_transport_ops	*transport;
	void				*transport_opaque;

	volatile char			handling_pollout;
	volatile char			leave_pollout_active;
	uint8_t				shutdown_tries; /* tls close_notify */

	/* what else only IO acts on */
	unsigned int			listener:1; /* one of our listen sockets */
	unsigned int			skip_fallback:1;
#if defined(LWS_WITH_CLIENT)
	unsigned int			disable_h3_fallback:1;
#if defined(LWS_ROLE_H3) || defined(LWS_ROLE_QUIC)
	/* the quic handshake's server cert was refused (not unreachable) */
	unsigned int			quic_peer_rejected:1;
	/* the restart is to go on quic again, to the jit trust vhost... */
	unsigned int			quic_jit_retry:1;
	/* ...which it only does once */
	unsigned int			quic_jit_retried:1;
#endif
	char				alpn_discovered[8]; /* alpn the origin
							 * negotiated before */
	uint8_t				sys_tls_client_cert;
	uint8_t				c_pri; /* socket priority */
#endif
	uint16_t			conn_port; /* port actually connected:
						    * the http or socks proxy's
						    * when there is one */
	uint8_t				lsp_channel; /* a spawn's stdin/out/err */
#if defined(LWS_WITH_CGI)
	char				hdr_state; /* cgi response headers */
	uint8_t				lsp_eof; /* a read of the pipe found
						  * its end */
#endif
#if LWS_MAX_SMP > 1
	/* volatile to make sure code is aware other thread can change */
	volatile char			undergoing_init_from_other_pt;
#endif
};
#endif

struct lws {

	struct lws_a			a;

	/* structs */

#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3)
	struct _lws_stream_related	stream;
	struct _lws_http_mode_related	http;
#endif
#if defined(LWS_ROLE_H2)
	struct _lws_h2_related		h2;
#endif
#if defined(LWS_ROLE_WS)
	struct _lws_websocket_related	*ws; /* allocated if we upgrade to ws */
#endif
#if defined(LWS_ROLE_DBUS)
	struct _lws_dbus_mode_related	dbus;
#endif
#if defined(LWS_ROLE_MQTT)
	struct _lws_mqtt_related	*mqtt;
#endif
#if defined(LWS_ROLE_QUIC)
	struct _lws_quic_related	quic;
#endif
#if defined(LWS_ROLE_H3)
	struct _lws_h3_related		h3;
#endif
#if defined(LWS_ROLE_WT)
	struct _lws_wt_related		wt;
#endif

#if defined(LWS_ROLE_H2) || defined(LWS_ROLE_MQTT) || defined(LWS_ROLE_QUIC)
	struct lws_muxable		mux;
	struct lws_tx_credit		txc;
#endif

	lws_lifecycle_t			lc;

	/* lifetime members */


	lws_sorted_usec_list_t		sul_timeout;
	lws_sorted_usec_list_t		sul_hrtimer;
	lws_sorted_usec_list_t		sul_validity;
#if defined(LWS_WITH_HTTP_PROXY)
	lws_sorted_usec_list_t		sul_ws_proxy_est;
#endif

	lws_dll2_t			pre_natal;

	struct lws_dll2			dll_buflist; /* guys with pending rxflow */
	struct lws_dll2			same_vh_protocol;
#if defined(LWS_WITH_SERVER)
	struct lws_dll2			listen_list;
#endif
#if defined(LWS_WITH_CLIENT)
	struct lws_dll2			dll_cli_active_conns;
	struct lws_dll2			dll2_cli_txn_queue;
	struct lws_dll2_owner		dll2_cli_txn_queue_owner;

	/**< caliper is reused for tcp, tls and txn conn phases */

	/* wsis: additional connection candidates */
	/* lws_dns_sort_t: dns results wrapped and sorted in a linked-list...
	 * deleted as they are tried, list empty == everything tried */
#endif

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	lws_fi_ctx_t			fic;
	/**< Fault Injection ctx for the wsi, hierarchy wsi->vhost->context */
	lws_sorted_usec_list_t		sul_fault_timedclose;
	/**< used to inject a fault that closes the wsi after a random time */
#endif

#if defined(LWS_WITH_SYS_METRICS)
	lws_metrics_caliper_compose(cal_conn)
#endif


	/* pointers */

#if defined(LWS_WITH_ASYNC_QUEUE)
	struct lws_async_job		*async_worker_job;
#endif

	/*
	 * Parent / child relationship for non-mux adoptions (reverse proxy
	 * onward connections, cgi/spawn stdwsi, raw adopt with parent).  The
	 * parent owns the dll2 list of its children; each child holds the
	 * node and the backpointer to the parent wsi.  Mutations must go via
	 * lws_dll2_add_head()/lws_dll2_remove() on sibling_list, so the
	 * runtime _safe iterator guard and owner count apply.
	 */
	struct lws			*parent; /* points to parent, if any */
	lws_dll2_owner_t		child_list_owner;
	lws_dll2_t			sibling_list;
	const struct lws_role_ops	*role_ops;
	const lws_retry_bo_t		*retry_policy;

	lws_log_cx_t			*log_cx;

#if defined(LWS_WITH_THREADPOOL) && defined(LWS_HAVE_PTHREAD_H)
	lws_dll2_owner_t		tp_task_owner; /* struct lws_threadpool_task */
#endif

#if defined(LWS_WITH_PEER_LIMITS)
	struct lws_peer			*peer;
#endif

#if defined(LWS_WITH_CLIENT)
	struct client_info_stash	*stash;
	char				*cli_hostname_copy;
	/*
	 * The host of the request before its first redirect, whose
	 * credentials it carries (see lws_client_redirect_creds_ok()), and
	 * where the redirect being judged by user code goes, only during
	 * LWS_CALLBACK_CLIENT_HTTP_REDIRECT
	 */
	char				*cli_redir_origin;
	const struct lws_client_redir	*cli_redir_pending;
#if defined(LWS_ROLE_H3) || defined(LWS_ROLE_QUIC)
	uint16_t			quic_alt_port;
	/**< RFC 7838 alt-svc learned h3 port for the origin, 0 = none, so
	 * the QUIC race aims at the advertised endpoint instead of the
	 * origin port */
#endif

	/* the happy-eyeballs racers: allocated only while a race is on */


#if defined(LWS_WITH_CONMON)
	struct lws_conmon		conmon;
	lws_usec_t			conmon_datum;
#endif
#endif /* WITH_CLIENT */
	void				*user_space;
	size_t				user_space_len;
	/**< nonzero only if lws allocated user_space itself: how big it is,
	 * since the size may have come from LWS_CALLBACK_GET_PSS_SIZE and not
	 * from protocol->per_session_data_size */
	void				*opaque_parent_data;
	/*
	 * The first thing known to have ended the connection, a static
	 * string, with close_cause_arg: see lws_wsi_close_cause()
	 */
	const char			*close_cause;

	struct lws_buflist		*buflist; /* input-side buflist */
	struct lws_buflist		*buflist_out; /* output-side buflist */

#if defined(LWS_WITH_TLS)
	/*
	 * What sansIO knows of tls: what the connection asked for (use_ssl,
	 * the LCCSCF_ flags) and what the handshake settled that it acts on
	 * (alpn, tls_session_reused); the session itself is IO's, in the
	 * adjunct
	 */
	unsigned int			use_ssl;
	char				alpn[24];
#endif


	struct lws_io_adjunct		*io; /* IO's half, allocated after us */
	lws_wsi_state_t			wsistate;

	/* ints */

#if defined(LWS_WITH_CLIENT)
	int				flags;
#endif
	unsigned int			cache_secs;
	int				close_cause_arg; /* errno, timeout... */

	/*
	 * LWS_TO_KILL_ASYNC set.  Not a bitfield: it's only accessed under
	 * the pt lock, but lws_set_timeout() may set it from another service
	 * thread, while the owner writes its other bitfields without a lock
	 */
	uint8_t				close_decided;

	unsigned int			mux_substream:1;
	/*
	 * lws' own, carrying nothing the user asked for, so it has nothing to
	 * tell him when it closes: eg, h3's control and qpack streams, and
	 * the quic connection under them
	 */
	unsigned int			internal:1;
	unsigned int			mux_stream_immortal:1;
	unsigned int			h23_stream_carries_ws:1; /* immortal set as well */
	unsigned int			http_carries_sse:1; /* lws_http_mark_sse() */
	unsigned int			h2_acked_settings:1;
	unsigned int			seen_nonpseudoheader:1;
	unsigned int			user_space_externally_allocated:1;
	unsigned int			rxflow_change_to:2;
	unsigned int			conn_stat_done:1;
	unsigned int			cache_reuse:1;
	unsigned int			cache_revalidate:1;
	unsigned int			cache_intermediaries:1;
	unsigned int			cache_no:1;
	unsigned int			sending_chunked:1;
	unsigned int			interpreting:1;
	unsigned int			cgi_stdout_zero_length:1;
	unsigned int			seen_zero_length_recv:1;
	unsigned int			rxflow_will_be_applied:1;
	unsigned int			handling_404:1;
	unsigned int			protocol_bind_balance:1;
	unsigned int			h1_ws_proxied:1;
	unsigned int			proxied_ws_parent:1;
	unsigned int			validity_hup:1;
	unsigned int			conn_validity_wakesuspend:1;
	unsigned int			mount_hit:1;

#if defined(LWS_WITH_SECURE_STREAMS)
	unsigned int			for_ss:1;
	unsigned int			bound_ss_proxy_conn:1;
	unsigned int			client_bound_sspc:1;
	unsigned int			client_proxy_onward:1;
#endif
	unsigned int			redirect_to_https:1;
	unsigned int			plaintext_on_tls_listener:1; /* the tls listener's vhost let him in without tls */
	unsigned int			sni_vh_bound:1; /* the SNI callback bound us to the vhost serving the handshake */
	unsigned int			tried_quic:1;
#if defined(LWS_WITH_SERVER) && defined(LWS_ROLE_QUIC)
	unsigned int			mux_listener:1;
	/**< our mux children are connections sharing our socket, not our
	 * streams: we are not their network wsi.  sansIO's own record of it,
	 * since the listen_list goes before the children at teardown */
#endif

#ifdef LWS_WITH_ACCESS_LOG
	unsigned int			access_log_pending:1;
#endif
#if defined(LWS_WITH_CLIENT)
	unsigned int			do_ws:1; /* whether we are doing http or ws flow */
	unsigned int			client_digest_answered:1; /* our digest
				* auth credentials went with a request already:
				* it survives the wsi restarting for the retry */
	unsigned int			client_http_body_pending:1;
	unsigned int			transaction_from_pipeline_queue:1;
	unsigned int			keepalive_rejected:1;
	unsigned int			redirected_to_get:1;
	unsigned int			client_pipeline:1;
	unsigned int			client_mux_substream:1;
	unsigned int			client_subsequent_mime_part:1;
	unsigned int                    client_no_follow_redirect:1;
	unsigned int			client_vhost_given:1;
	/**< the app chose our vhost (i->vhost, eg an SS policy trust store
	 * vhost): JIT Trust may neither move us nor learn from our verify */
	unsigned int                    client_suppress_CONNECTION_ERROR:1;
	/**< because the client connection creation api is still the parent of
	 * this activity, and will report the failure */
	unsigned int			tls_session_reused:1;
	unsigned int			perf_done:1;
	unsigned int			client_mux_substream_was:1;
	/* the request went once more, after a connection that left it unanswered */
	unsigned int			client_request_retried:1;
#if defined(LWS_CLIENT_HTTP_PROXYING)
	/* where lws_client_tunnel_rx() got to in the proxy's CONNECT reply */
	unsigned int			proxy_reply_status_ok:1;
	unsigned int			proxy_reply_eoh:2; /* of its CRLFCRLF */
#endif
#endif


	uint16_t			c_port; /* the origin's, whatever proxy */
#if defined(LWS_WITH_CLIENT)
	uint16_t			keep_warm_secs;
#endif

	/* chars */

	char lws_rx_parse_state; /* enum lws_rx_parse_state */
	char pending_timeout; /* enum pending_timeout */
	char tsi; /* thread service index we belong to */
	char protocol_interpret_idx;
	char redirects;
#if defined(LWS_WITH_CLIENT)
#endif
	uint16_t rxflow_bitmap; /* LWS_RXFLOW_REASON_ bits b11..b0 */
#if defined(LWS_WITH_CGI) || defined(LWS_WITH_CLIENT)
	char reason_bf; /* internal writeable callback reason bitfield */
#endif
	uint8_t immortal_substream_count;

};

#define lws_is_flowcontrolled(w) (!!((w)->rxflow_bitmap))

#if defined(LWS_WITH_SPAWN)

#if defined(WIN32) || defined(_WIN32)
#else
#include <sys/wait.h>
#include <sys/times.h>
#endif

struct lws_spawn_piped {

	struct lws_spawn_piped_info	info;

	struct lws_dll2			dll;
	lws_sorted_usec_list_t		sul;
	lws_sorted_usec_list_t		sul_reap;

#if defined(__linux__)
	char				cgroup_path[256];
#endif

	struct lws_context		*context;
	struct lws			*stdwsi[3];
	lws_filefd_type			pipe_fds[3][2];
	int				count_log_lines;

	lws_usec_t			created; /* set by lws_spawn_piped() */
	lws_usec_t			reaped;

	lws_spawn_resource_us_t		res;

#if defined(WIN32)
	HANDLE				child_pid;
	HANDLE				hJob;
	lws_sorted_usec_list_t		sul_poll;
	FILETIME			ft_create;
	FILETIME			ft_exit;
	void				*hPC; /* Pseudoconsole */
#else
	pid_t				child_pid;

	siginfo_t			si;
	lws_sorted_usec_list_t		sul_mem; /* samples tree memory */
#endif
	int				reap_retry_budget;

	uint8_t				pipes_alive:2;
	uint8_t				we_killed_him_timeout:1;
	uint8_t				we_killed_him_spew:1;
	uint8_t				ungraceful:1;
	/*
	 * lws_spawn_piped_destroy() is underway on this lsp; a re-entrant call
	 * (eg, from PROTOCOL_DESTROY of a vhost whose deferred destruction
	 * completes when the last stdwsi unbinds during the synchronous stdwsi
	 * closes inside destroy) must leave the outer call to finish and free
	 */
	uint8_t				destroying:1;
};

#if !defined(WIN32)
/* how often the memory of a spawn's process tree is added up while it runs */
#define LWS_SPAWN_TREE_SAMPLE_US	(200 * LWS_US_PER_MS)

void
lws_spawn_orphans_destroy(struct lws_context_per_thread *pt);

int
lws_spawn_tree_rss(struct lws_spawn_piped *lsp, uint64_t *rss);
int
lws_spawn_cgroup_cpu(struct lws_spawn_piped *lsp, uint64_t *us_user,
		     uint64_t *us_sys);
int
lws_spawn_cgroup_oom_kills(struct lws_spawn_piped *lsp, uint64_t *kills);
void
lws_spawn_tree_sample_cb(lws_sorted_usec_list_t *sul);
#endif

#endif

#if defined(LWS_WITH_OTA)

typedef enum {
	LWSOS_IDLE,
	LWSOS_CHECKING, /* we are looking at the manifest, if any */
	LWSOS_AWAITING_MODAL, /* we would like to fetch the update, but we have
			       * to wait for the user code to agree it's entered
			       * an update "mode" where it's not using the heap
			       * for anything else */
	LWSOS_FETCHING,	      /* if we did enter the lws_system MODAL state, we
			       * can proceed with fetching the update we like */
	LWSOS_FETCHING_INITED_GZ,
	LWSOS_FETCHING_INITED_GZ_HASH,
	LWSOS_STARTED,
	LWSOS_WRITING,
	LWSOS_FINALIZING,
	LWSOS_REPORTED,
	LWSOS_FAILED
} lws_ota_state_t;

typedef struct lws_ota {
	char				buf[2048];
	/**< the platform's staging buffer for each write of the image */
	char				*manifest;
	/**< the manifest as it comes, on the heap while it's fetched and
	 * checked; pos is how much of it there is */
	size_t				manifest_alloc;
	struct lws_ss_handle 		*ss;
	void				*opaque_data;
	char				file[128];
	uint8_t				sha512[64];

	lws_flow_t			flow;

	lws_sorted_usec_list_t		sul_drain;

	lws_ota_state_t			state;
	lws_ota_process_t		op;

	struct lws_genhash_ctx		ctx;
	struct inflator_ctx		*inflate;
	const uint8_t			*outring;
	struct lws_context		*cx;

	uint64_t			unixtime;
	lws_usec_t			us_deadline;
	/**< when the stream timeout we set is due, or 0, see ota_timeout() */

	lws_ota_async_t			async_last;
	lws_ota_ret_t			async_r;

	size_t				pos;
	size_t				expected_size;
	size_t				seen;
	size_t				written;
	size_t				buf_len;

	size_t				outringlen;
	size_t				*opl;
	size_t				old_op;
	size_t				*cl;

	uint8_t				last_pc;
	uint8_t				ota_start_done;
	uint8_t				hash_inited;
	uint8_t				modal;
	/**< we moved the system towards MODAL_UPDATING and suspended the
	 * periodic checks: both must be undone however we end */
	uint8_t				plat_active;
	/**< the platform holds this object: from a successful ota_start()
	 * until we take its ABORT or FINALIZE completion */
	uint8_t				abort_wanted;
	/**< we gave up while the platform held us, ABORT is queued as soon
	 * as no other op is in flight */
	uint8_t				final_queued;
	/**< ABORT or FINALIZE was queued, the platform takes no more ops */
	uint8_t				net_done;
	/**< the image connection is gone, no more compressed data will come */

	uint8_t				async_completed;
	uint8_t				manifest_rxed;
	/**< the manifest fetch's body is all in manifest, it's checked if
	 * the server ACKs the transaction */
} lws_ota_t;
#endif


const struct lws_role_ops *
lws_role_by_name(const char *name);


#if defined(LWS_WITH_SYS_FAULT_INJECTION)
void
lws_wsi_fault_timedclose(struct lws *wsi);
#else
#define lws_wsi_fault_timedclose(_w)
#endif

#if defined(LWS_WITH_IPV6)
#endif

void
lws_close_free_wsi(struct lws *wsi, enum lws_close_status, const char *caller);
lws_handling_result_t
_lws_close_free_wsi(struct lws *wsi, enum lws_close_status, const char *caller);
lws_handling_result_t
__lws_close_free_wsi(struct lws *wsi, enum lws_close_status, const char *caller);
void
lws_wsi_close_cause_set(struct lws *wsi, const char *cause, int arg);
int
lws_close_cause_render(char *buf, size_t len, const char *cause, int arg);

void
__lws_free_wsi(struct lws *wsi);

#if LWS_MAX_SMP > 1

static LWS_INLINE void
lws_pt_mutex_init(struct lws_context_per_thread *pt)
{
	lws_mutex_refcount_init(&pt->mr);
	pthread_mutex_init(&pt->lock_stats, NULL);
}

static LWS_INLINE void
lws_pt_mutex_destroy(struct lws_context_per_thread *pt)
{
	pthread_mutex_destroy(&pt->lock_stats);
	lws_mutex_refcount_destroy(&pt->mr);
}

#if defined(_DEBUG)
#define lws_pt_lock(pt, reason) lws_pt_lock_checked(pt, reason)
#else
#define lws_pt_lock(pt, reason) lws_mutex_refcount_lock(&(pt)->mr, reason)
#endif
#define lws_pt_unlock(pt) lws_mutex_refcount_unlock(&(pt)->mr)
#define lws_pt_assert_lock_held(pt) lws_mutex_refcount_assert_held(&(pt)->mr)

static LWS_INLINE void
lws_pt_stats_lock(struct lws_context_per_thread *pt)
{
	pthread_mutex_lock(&pt->lock_stats);
}

static LWS_INLINE void
lws_pt_stats_unlock(struct lws_context_per_thread *pt)
{
	pthread_mutex_unlock(&pt->lock_stats);
}
#endif

/*
 * EXTENSIONS
 */

#if defined(LWS_WITHOUT_EXTENSIONS)
#define lws_any_extension_handled(_a, _b, _c, _d) (0)
#define lws_ext_cb_active(_a, _b, _c, _d) (0)
#define lws_ext_cb_all_exts(_a, _b, _c, _d, _e) (0)
#define lws_ws_ext_tx_push lws_io_tx_push
#define lws_context_init_extensions(_a, _b)
#endif

lws_handling_result_t LWS_WARN_UNUSED_RESULT
lws_client_interpret_server_handshake(struct lws *wsi);

lws_handling_result_t LWS_WARN_UNUSED_RESULT
lws_ws_rx_sm(struct lws *wsi, char already_processed, unsigned char c);

#if !defined(LWS_WITHOUT_EXTENSIONS)
/*
 * With extensions off this name is a macro for lws_io_tx_push(), and the
 * prototype would declare IO's function in the sansIO header behind the
 * back of scripts/sans-io-check.sh
 */
int LWS_WARN_UNUSED_RESULT
lws_ws_ext_tx_push(struct lws *wsi, unsigned char *buf, size_t len);
#endif

void
lws_role_transition(struct lws *wsi, enum lwsi_role role, enum lwsi_state state,
		    const struct lws_role_ops *ops);
/*
 * The network connection of an h2 connection, or of an h3 one over quic:
 * the wsi that owns the connection-level protocol context, as opposed to
 * a stream on it.  Neither is ever a mux substream.
 */
int
lws_wsi_is_mux_nwsi(struct lws *wsi);

/*
 * A client's network connection whose own first transaction has moved to a
 * child stream, leaving it carrying streams only.  For h2 and mqtt that is
 * its carrier being established, which only that migration does; for quic
 * it is h3 having been negotiated on it.
 */
int
lws_wsi_client_nwsi_migrated(struct lws *wsi);

/*
 * The wsi whose socket carries wsi's traffic: the network wsi, except that a
 * server-side quic connection sends and polls through the udp listener it
 * hangs off
 */
struct lws *
lws_wsi_socket_owner(struct lws *wsi);

#if defined(LWS_WITH_CLIENT) && \
    (defined(LWS_ROLE_H2) || defined(LWS_ROLE_MQTT) || defined(LWS_ROLE_QUIC))
void
lws_wsi_mux_client_idle_check(struct lws *nwsi);

/*
 * Give the transactions queued on a client mux connection a deadline while
 * it has no request stream open that could admit them, and take it off them
 * while it has
 */
void
lws_wsi_mux_queue_deadline(struct lws *nwsi);
#endif


/*
 * Insert sul, its us already set, on the pt's timer list idx
 * (LWSSULLI_...), and if it became the earliest deadline there, tell an IO
 * that wants to know (lws-io-ops.h deadline).  Needs the pt lock.
 */
void
__lws_sul_insert_pt(struct lws_context_per_thread *pt, int idx,
		    lws_sorted_usec_list_t *sul);

/* addresses as data (core-net/address.c) */
void
lws_sa46_copy_address(lws_sockaddr46 *sa46a, const void *in, int af);
void
lws_4to6(uint8_t *v6addr, const uint8_t *v4addr);
void
lws_sa46_4to6(lws_sockaddr46 *sa46, const uint8_t *v4addr, uint16_t port);
/*
 * The host sa46 belongs to, as an address, the one lws_sa46_host_key() names
 * and peer limits count against: an IPv4 address (also for IPv4-mapped IPv6)
 * as AF_INET, or an IPv6 address's /64, with the rest of it zero, and no port.
 * Returns how many bytes of the address identify the host, 4 or 8 (so the
 * family is implied), with *bytes pointing to them in *host; or 0 with *host
 * zeroed if sa46 is neither IPv4 nor IPv6.
 */
size_t
lws_sa46_host(const lws_sockaddr46 *sa46, lws_sockaddr46 *host,
	      const uint8_t **bytes);

/* lws_set_timeout(), for callers holding the service thread lock */
void
__lws_set_timeout(struct lws *wsi, enum pending_timeout reason, int secs);

/*
 * The requests sansIO makes of IO (lws-io-ops.h), as sansIO code spells
 * them.  The __ forms are for callers holding the pt lock; the others take
 * it.  IO's own implementation of them is lws_io_ops_default.
 */
extern const lws_io_ops_t lws_io_ops_default;

struct lws_cgi_info;
struct lws_cgi_args;

/*
 * IO's plumbing: requests sansIO makes of features lws' own IO implements
 * for it, a cgi child process and a jit-trust vhost, that are not requests
 * of a transport and that no other IO supplies.  They go through this
 * table, not lws_io_ops_t, so the sansIO objects still reference nothing
 * of IO's, but they are not part of the contract a port implements
 * (README.sans-io-split.md, "The contract").  IO fills it in with
 * lws_io_plumbing_default whatever io_ops the context was given.  Every
 * member is declared in every build and is NULL in a build without its
 * feature; sansIO checks before calling.
 */
typedef struct lws_io_plumbing {
	void (*transport_rebind)(struct lws *wsi);
	/**< the client wsi is restarting on a new address and may belong on
	 * another vhost now, the one whose trust store (jit trust) is for it:
	 * rebind it.  IO's is lws_client_transport_rebind(). */
	void (*quic_path_proven)(struct lws *wsi);
	/**< the client wsi's QUIC handshake has authenticated packets from
	 * the server, so QUIC gets through: whatever it waited on to decide
	 * if it should fall back to TCP is answered.  IO's is
	 * lws_client_quic_path_proven(). */
	void (*vhost_jit_grace)(struct lws_vhost *vh);
	/**< vh, made for a peer trusted just in time, lost its last
	 * connection: keep it a grace period in case another comes, then
	 * destroy it.  Called with the context and vhost locks held.  IO's
	 * is lws_tls_jit_trust_vh_start_grace(). */

	/*
	 * the cgi: an http transaction's cgi is a child process IO runs for
	 * it, its stdio pipes watched by IO's cgi adapter role
	 */

	int (*cgi_start)(struct lws_cgi_info *info);
	/**< start the child info describes for the transaction info->wsi, its
	 * stdio on pipes, as the public lws_cgi_via_info(), which is IO's.
	 * 0 ok, nonzero it could not be started. */
	int (*cgi_stdout_tx)(struct lws *wsi);
	/**< the transaction wsi is writeable and its child has stdout: relay
	 * what it wrote, the response headers it wrote first as headers, as
	 * the public lws_cgi_write_split_stdout_headers(), which is IO's.
	 * <0 the transaction should be closed. */
	int (*cgi_stdin_write)(struct lws_cgi_args *args);
	/**< write args->data of args->len, request body, to the child's stdin
	 * (args->stdwsi[LWS_STDIN], which sansIO knows is there): as much as
	 * the pipe takes now, returning that; 0 when it is full, and the
	 * transaction's rx is let go again when it drains; -1 when it failed. */
	void (*cgi_stdin_body_end)(struct lws *wsi);
	/**< the transaction wsi's request body is complete: close the child's
	 * stdin so it sees the end, leaving the rest of the cgi up. */
	int (*cgi_stderr_read)(struct lws *stdwsi, char *buf, size_t len);
	/**< read what the child wrote on its stderr from its stderr pipe
	 * stdwsi into buf of len, for the log.  Returns what was read, 0 or
	 * -1 as read() does. */
	void (*cgi_remove_and_kill)(struct lws *wsi);
	/**< the transaction wsi is closing with its child still running:
	 * kill the child. */
	void (*cgi_release)(struct lws *wsi);
	/**< the transaction wsi is done with its cgi: release the child, its
	 * pipes and the cgi object. */
} lws_io_plumbing_t;

extern const lws_io_plumbing_t lws_io_plumbing_default;

int
__lws_io_want_write(struct lws *wsi);
int
__lws_io_want_read(struct lws *wsi, int on);
int
__lws_io_close_transport(struct lws *wsi, int phase);
int
lws_buflist_aware_finished_consuming(struct lws *wsi, struct lws_tokens *ebuf,
				     int used, int buffered, const char *hint);
int
lws_io_want_write(struct lws *wsi);
int
lws_io_want_read(struct lws *wsi, int on);
int
lws_io_read_after_drain(struct lws *wsi);
int
lws_io_path(struct lws *wsi, int op, const lws_sockaddr46 *peer);
int
lws_io_transfer(struct lws *from, struct lws *to);

/* sansIO's own, back from the IO header: their content is not IO's */
int
lws_callback_as_writeable(struct lws *wsi);
void
__lws_wsi_remove_from_sul(struct lws *wsi);
void
_lws_validity_confirmed_role(struct lws *wsi);
int
_lws_validity_raw_keepalive(struct lws *wsi, int isvalid);
void
lws_validity_confirmed(struct lws *wsi);
int
lws_rxflow_cache(struct lws *wsi, unsigned char *buf, size_t n, size_t len);
int
lws_get_idlest_tsi(struct lws_context *context, int prefer);
struct lws * LWS_WARN_UNUSED_RESULT
lws_create_new_server_wsi(struct lws_vhost *vhost, int fixed_tsi,
				int group, const char *desc);
#if defined(LWS_WITH_UDP)
/*
 * lws_create_adopt_udp() with the service thread chosen: tsi -1 is the
 * calling service thread, or from elsewhere the least busy one, as
 * lws_create_adopt_udp() does, unless parent_wsi gives its own
 */
struct lws *
lws_create_adopt_udp_tsi(struct lws_vhost *vhost, const char *ads, int port,
			 int flags, const char *protocol_name,
			 const char *ifname, struct lws *parent_wsi, int tsi,
			 void *opaque, const lws_retry_bo_t *retry_policy,
			 const char *fi_wsi_name);
/*
 * ...and with the address and port to bind or connect to in sa46, instead of
 * a string that is looked up: eg, a link-local ipv6 address, whose scope a
 * string can't give
 */
struct lws *
lws_create_adopt_udp_sa46(struct lws_vhost *vhost, const lws_sockaddr46 *sa46,
			  int flags, const char *protocol_name,
			  const char *ifname, struct lws *parent_wsi, int tsi,
			  void *opaque, const lws_retry_bo_t *retry_policy,
			  const char *fi_wsi_name);
#endif
int
lws_client_stash_create(struct lws *wsi, const char **cisin);
void
lws_same_vh_protocol_insert(struct lws *wsi, int n);
void
__lws_same_vh_protocol_remove(struct lws *wsi);
void
lws_same_vh_protocol_remove(struct lws *wsi);

/* lws_rx_pump() flags */
#define LWS_RXP_FORCE_READ	(1 << 0) /* read even with rx parked */
#define LWS_RXP_NO_READ		(1 << 1) /* offer parked rx only */


#if defined(LWS_WITH_UDP)
#endif

/* the event engine's entry: a role change a table row asked for */
void
lws_wsi_role_transition_ev(struct lws *wsi, enum lwsi_role role,
			   enum lwsi_state state,
			   const struct lws_role_ops *ops, const char *ev);

#if defined(LWS_WITH_STATE_TRACE) || defined(LWS_WITH_STATE_CHECK)
/* wsi-state.c: names, transition tables, trace and check */
extern const char * const lws_lrs_names[];
void
lws_wsi_state_changed(struct lws *wsi, const struct lws_role_ops *from_ops,
		      lws_wsi_state_t from, const struct lws_role_ops *to_ops,
		      lws_wsi_state_t to, const char *how, const char *ev);
#endif
void
lws_wsi_state_fmt(const struct lws_role_ops *ops, lws_wsi_state_t s,
		  char *buf, size_t len);

int
lws_http_to_fallback(struct lws *wsi, unsigned char *buf, size_t len);

#if defined(LWS_WITH_TLS_PASSTHROUGH)
/* lib/io/passthrough.c: see the comment at its top */
extern const struct lws_protocols lws_passthrough_protocol;

int
lws_passthrough_vhost_init(struct lws_vhost *vh,
			   const struct lws_context_creation_info *info);
void
lws_passthrough_vhost_destroy(struct lws_vhost *vh);
int
lws_proxy_v2_trusts(struct lws_vhost *lv, const lws_sockaddr46 *peer);
int
lws_pre_accept_wanted(struct lws *wsi, int tls);
int
lws_pre_accept_service(struct lws *wsi);
void
lws_pre_accept_destroy(struct lws *wsi);
#if defined(LWS_ROLE_QUIC)
extern const struct lws_protocols lws_quic_passthrough_protocol;

int
lws_quic_passthrough_rx(struct lws *listener, uint8_t *buf, size_t len,
			const lws_sockaddr46 *peer, uint8_t ecn);
int
lws_relayed_dgram_rx(struct lws *listener, uint8_t **buf, size_t *len,
		     lws_sockaddr46 *peer, lws_peer_entry_t *via);
int
lws_relayed_dgram_tx(struct lws *wsi, struct lws *nwsi, lws_sockfd_type fd,
		     const uint8_t *buf, size_t len,
		     const lws_sockaddr46 *dest, int *sent);
int
lws_qpt_conn_relayed(struct lws *cw, const lws_sockaddr46 *relay);
int
lws_qpt_conn_commit(struct lws *cw, const lws_sockaddr46 *peer);
void
lws_qpt_conn_proven(struct lws *cw, const lws_sockaddr46 *seen);
void
lws_qpt_conn_release(struct lws *cw);
void
lws_qpt_listener_gone(struct lws *lw);
void
lws_quic_passthrough_context_destroy(struct lws_context *cx);
#endif
#endif


int LWS_WARN_UNUSED_RESULT
user_callback_handle_rxflow(lws_callback_function, struct lws *wsi,
			    enum lws_callback_reasons reason, void *user,
			    void *in, size_t len);


#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3)

/*
 * Attach an ah to the wsi.
 *
 * This may not return with the wsi still existing... see
 * lws_ah_attach_result_t in private-lib-roles-http.h for the contract, every
 * caller must handle LWS_AH_ATTACH_WSI_GONE without touching the wsi again.
 */

lws_ah_attach_result_t LWS_WARN_UNUSED_RESULT
lws_header_table_attach(struct lws *wsi, int autoservice);

int
lws_header_table_detach(struct lws *wsi, int autoservice);
int
__lws_header_table_detach(struct lws *wsi, int autoservice);

void
lws_header_table_reset(struct lws *wsi, int autoservice);

/* nonzero if the wsi is on its pt's wait list for an ah */
int
lws_header_table_is_waiting(struct lws *wsi);

/*
 * Give token dst, which must not be present, the value src already has,
 * without copying it: dst gets a fragment of its own over src's bytes, so it
 * costs no header data space.  Returns 0 if done or src is absent, nonzero if
 * dst is already present or the ah has no fragment left for it.
 */
int LWS_WARN_UNUSED_RESULT
lws_hdr_alias(struct lws *wsi, enum lws_token_indexes dst,
	      enum lws_token_indexes src);

/*
 * Contract: with autoservice set, and the wsi in the fds table with pending
 * buffered rx, this services the wsi's fd inline, and so can complete a
 * transaction, close the wsi and free it before it returns.  A caller passing
 * autoservice must either have nothing left to do with the wsi, or find out
 * whether he survived without dereferencing him (lws_header_table_attach()
 * shows the fd re-lookup technique for that).
 */

int
__lws_header_table_reset(struct lws *wsi, int autoservice);

#endif

char * LWS_WARN_UNUSED_RESULT
lws_hdr_simple_ptr(struct lws *wsi, enum lws_token_indexes h);

/*
 * Returns a pointer to the NUL-terminated request URI for a server-side wsi
 * (held in the ah), or NULL if there is no ah / no request URI.  Unlike
 * lws_http_get_uri_and_method() it has no logging side-effects, so it is safe
 * to call from inside another log message.  Valid while the ah stays attached.
 */
const char *
lws_wsi_request_uri(struct lws *wsi);

int LWS_WARN_UNUSED_RESULT
lws_hdr_simple_create(struct lws *wsi, enum lws_token_indexes h, const char *s);
#if defined(LWS_WITH_CLIENT)
int LWS_WARN_UNUSED_RESULT
lws_client_stash_to_headers(struct lws *wsi);
#endif

int LWS_WARN_UNUSED_RESULT
lws_ensure_user_space(struct lws *wsi);


#if defined(LWS_WITH_SERVER)
struct lws_vhost *
 lws_select_vhost(struct lws_vhost *lv, const char *servername);
struct lws_vhost *
 lws_select_vhost_by_name(struct lws_vhost *lv, const char *servername);
int
 lws_http_server_rebind(struct lws *wsi, struct lws_vhost *vh);
int LWS_WARN_UNUSED_RESULT
 lws_parse_ws(struct lws *wsi, unsigned char **buf, size_t len);
void
 lws_server_get_canonical_hostname(struct lws_context *context,
				   const struct lws_context_creation_info *info);
#else
 #define lws_parse_ws(_a, _b, _c) (0)
 #define lws_server_get_canonical_hostname(_a, _b)
#endif


enum {
	LWSRXFC_ERROR = -1,
	LWSRXFC_CACHED = 0,
	LWSRXFC_ADDITIONAL = 1,
	LWSRXFC_TRIMMED = 2,
};


/*
 * What of a wsi's output is still ours, narrowest first:
 *
 *  - buflist: bytes lws holds from a write the transport did not take, on
 *    the wsi or its network wsi; a partial send.  This is what chokes a
 *    writer: a role with its own queue (quic's pending_tx) throttles its
 *    streams through its tx credit instead
 *  - unsent: that, or an h3 stream's frames queued in quic not yet sent
 *  - buffered: that, or an h3 stream's frames in flight, not yet acked:
 *    what a close or a transaction completion waits for
 */
int
lws_has_buflist_out(struct lws *wsi);

int
lws_has_buffered_out(struct lws *wsi);

int
lws_has_unsent_buffered_out(struct lws *wsi);

lws_handling_result_t LWS_WARN_UNUSED_RESULT
lws_ws_client_rx_sm(struct lws *wsi, unsigned char c);

lws_parser_return_t LWS_WARN_UNUSED_RESULT
lws_parse(struct lws *wsi, unsigned char *buf, int *len);

int LWS_WARN_UNUSED_RESULT
lws_parse_urldecode(struct lws *wsi, uint8_t *_c);
void
lws_parse_fail_diag(struct lws *wsi, const unsigned char *buf, int consumed,
		    int len);


int LWS_WARN_UNUSED_RESULT
lws_http_action(struct lws *wsi);

void
__lws_close_free_wsi_final(struct lws *wsi);
lws_handling_result_t
_lws_close_free_wsi_final(struct lws *wsi);

#if defined(LWS_WITH_EVLIB_PLUGINS) || defined(LWS_WITH_PLUGINS) || \
    defined(LWS_WITH_PLUGINS_API)

#endif


/* 0 if wsi is now bound to vh, else nonzero: the move was refused */
int
lws_vhost_bind_wsi(struct lws_vhost *vh, struct lws *wsi);

#if defined(LWS_WITH_TLS)
/* bind from a TLS SNI callback, ie, while the handshake is still being set up */
void
lws_vhost_bind_wsi_sni(struct lws_vhost *vh, struct lws *wsi);
#endif

/* nonzero if wsi's handshake did not satisfy vh's client-cert requirement */
int
lws_vhost_mtls_unsatisfied(struct lws *wsi, struct lws_vhost *vh);

/* nonzero if moving wsi onto vh would bypass vh's client-cert requirement */
int
lws_vhost_rebind_mtls_refused(struct lws *wsi, struct lws_vhost *vh);
void
__lws_vhost_unbind_wsi(struct lws *wsi); /* req cx + vh lock */



int
lws_role_call_client_bind(struct lws *wsi,
			  const struct lws_client_connect_info *i);
void
lws_remove_child_from_any_parent(struct lws *wsi);

char *
lws_generate_client_ws_handshake(struct lws *wsi, char *p, const char *conn1, size_t p_len);
int
lws_client_ws_upgrade(struct lws *wsi, const char **cce);
#if !defined(LWS_WITHOUT_EXTENSIONS)
#define LWS_WS_CLIENT_EXT_OFFERS_MAX 256
size_t
lws_client_ws_ext_offers(struct lws *wsi, char *buf, size_t len);
#endif
int
lws_create_client_ws_object(const struct lws_client_connect_info *i,
			    struct lws *wsi);
int
lws_role_call_alpn_negotiated(struct lws *wsi, const char *alpn);


/* socks */
int
lws_socks5c_generate_msg(struct lws *wsi, enum socks_msg_type type, ssize_t *msg_len);


lws_usec_t
__lws_seq_timeout_check(struct lws_context_per_thread *pt, lws_usec_t usnow);

lws_usec_t
__lws_ss_timeout_check(struct lws_context_per_thread *pt, lws_usec_t usnow);



LWS_VISIBLE struct lws * LWS_WARN_UNUSED_RESULT
lws_client_reset(struct lws **wsi, int ssl, const char *address, int port,
		 const char *path, const char *host, const char *method,
		 char weak);

/* where a redirect's Location takes a client request */
typedef struct lws_client_redir {
	const char	*address;	/* to connect to */
	const char	*host;		/* for the Host: header */
	const char	*path;		/* starts with '/', with any query */
	int		port;
	char		ssl;
} lws_client_redir_t;

lws_client_redir_t * LWS_WARN_UNUSED_RESULT
lws_client_redirect_resolve(struct lws *wsi, const char *loc);

int
lws_client_redirect_creds_ok(struct lws *wsi, const lws_client_redir_t *r,
			     const char *also);


char * LWS_WARN_UNUSED_RESULT
lws_generate_client_handshake(struct lws *wsi, char *pkt, size_t pkt_len);

/*
 * Returns 0 = handled (wsi alive), 1 = caller should close the wsi (alive),
 * or -1 = the wsi has already been synchronously closed and freed (client
 * connect racing paths); callers must not touch or close the wsi again.
 */
int
lws_handle_POLLOUT_event(struct lws *wsi, struct lws_pollfd *pollfd);


struct lws *
__lws_wsi_create_with_role(struct lws_context *context, int tsi,
			 const struct lws_role_ops *ops,
			 lws_log_cx_t *log_cx_template);


/*
 * Sanity-check the (in, len) pair a request-head composer handed to
 * LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER.
 *
 * The h1, h2 and h3 composers all build the request head inside pt->compose_buf
 * and pass the callback a pointer into it plus the room remaining after it.
 * Consumers derive end = *p + len from that and write up to end, so a
 * composer that miscomputes len (C-443 had one that underflowed to ~4GB)
 * silently turns every one of them into an out-of-bounds write.  Consumers
 * inside the library check the pair against the pt compose_buf it must lie
 * inside, so a composer bug cannot arm them again.
 *
 * Returns nonzero if the pair is not credible, in which case the consumer
 * must fail the connection instead of using it.
 */
int
lws_client_hdr_append_room_bad(struct lws *wsi, unsigned char **p, size_t len);


#if defined(LWS_WITH_CLIENT)
int
lws_h1_client_body_rx(struct lws *wsi, uint8_t *buf, size_t len);
lws_handling_result_t
lws_h1_client_rx(struct lws *wsi, const uint8_t *buf, size_t len,
		 int from_transport, size_t *used);

void
lws_client_alt_svc_learn(struct lws *wsi);

void
lws_client_alt_svc_forget(struct lws *wsi);

int LWS_WARN_UNUSED_RESULT
lws_http_transaction_completed_client(struct lws *wsi);

void
lws_client_mux_hdrs_done(struct lws *wsi);
#if !defined(LWS_WITH_TLS)
	#define lws_context_init_client_ssl(_a, _b) (0)
#endif
void
lws_decode_ssl_error(void);
#else
#define lws_context_init_client_ssl(_a, _b) (0)
#endif

int
__lws_rx_flow_control(struct lws *wsi);


#if defined(LWS_WITH_SERVER)
int
lws_handshake_server(struct lws *wsi, unsigned char **buf, size_t len);
#else
#define lws_server_socket_service(_b, _c) (0)
#define lws_handshake_server(_a, _b, _c) (0)
#endif

#ifdef LWS_WITH_ACCESS_LOG
int
lws_access_log(struct lws *wsi);
void
lws_prepare_access_log_info(struct lws *wsi, char *uri_ptr, int len, int meth);
#else
#define lws_access_log(_a)
#endif

#if defined(_DEBUG)
void
lws_wsi_txc_describe(struct lws_tx_credit *txc, const char *at, uint64_t sid);
#else
#define lws_wsi_txc_describe(x, y, z) { (void)x; }
#endif

int
lws_wsi_txc_check_skint(struct lws_tx_credit *txc, int32_t tx_cr);

int
lws_wsi_txc_report_manual_txcr_in(struct lws *wsi, int32_t bump);

void
lws_mux_mark_immortal(struct lws *wsi);
void
lws_http_close_immortal(struct lws *wsi);

int
lws_cgi_kill_terminated(struct lws_context_per_thread *pt);



#if defined(LWS_WITH_SERVER) && defined(LWS_WITH_SECURE_STREAMS)
#endif



void
lws_add_wsi_to_draining_ext_list(struct lws *wsi);
void
lws_remove_wsi_from_draining_ext_list(struct lws *wsi);
void
lws_remove_wsi_from_tx_draining_ext_list(struct lws *wsi);

int
lws_pthread_self_to_tsi(struct lws_context *context);


void
lws_seq_destroy_all_on_pt(struct lws_context_per_thread *pt);

void
lws_addrinfo_clean(struct lws *wsi);


#define LRR_IGNORE_PRI			(1 << 0)
#define LRR_MATCH_SRC			(1 << 1)
#define LRR_MATCH_DST			(1 << 2)
#define LRR_MATCH_DST_LEN		(1 << 3) /* else longer ones match too */
#define LRR_MATCH_GW			(1 << 4) /* else any if robj has none */
#define LRR_MATCH_TABLE			(1 << 5)
#define LRR_IGNORE_GW			(1 << 6)
#define LRR_IGNORE_IF			(1 << 7)
/* the kernel's same route: in the same table, to the same net, the same way */
#define LRR_SAME_ROUTE			(LRR_MATCH_DST | LRR_MATCH_DST_LEN | \
					 LRR_MATCH_GW | LRR_MATCH_TABLE)


int
lws_broadcast(struct lws_context_per_thread *pt, int reason, void *in, size_t len);


#if defined(LWS_WITH_PEER_LIMITS)
void
lws_peer_track_wsi_close(struct lws_context *context, struct lws_peer *peer);
int
lws_peer_confirm_ah_attach_ok(struct lws_context *context,
			      struct lws_peer *peer);
void
lws_peer_track_ah_attach(struct lws_context *context, struct lws_peer *peer);
void
lws_peer_track_ah_detach(struct lws_context *context, struct lws_peer *peer);
void
lws_peer_cull_peer_wait_list(struct lws_context *context);
struct lws_peer *
lws_get_or_create_peer_wsi(struct lws *wsi);
int
lws_peer_move_wsi(struct lws_context *context, struct lws_peer **ppeer,
		  struct lws_peer *peer, lws_sockfd_type sockfd);
struct lws_peer *
lws_get_or_create_peer_sa46(struct lws_vhost *vhost,
			    const lws_sockaddr46 *sa46);
int
lws_peer_wsi_limit_reached(struct lws_context *context, struct lws_peer *peer,
			   lws_sockfd_type sockfd);
void
lws_peer_add_wsi(struct lws_context *context, struct lws_peer *peer,
		 struct lws *wsi);
void
lws_peer_dump_from_wsi(struct lws *wsi);
#endif

#ifdef LWS_WITH_HUBBUB
hubbub_error
html_parser_cb(const hubbub_token *token, void *pw);
#endif

#if defined(_DEBUG)
#else
#define lws_service_assert_loop_thread(_cx, _tsi)
#endif

int
lws_threadpool_tsi_context(struct lws_context *context, int tsi);

void
lws_threadpool_wsi_closing(struct lws *wsi);


void
__lws_reset_wsi(struct lws *wsi);

void
lws_metrics_dump(struct lws_context *ctx);

void
lws_inform_client_conn_fail(struct lws *wsi, void *arg, size_t len);

#if defined(LWS_WITH_SYS_ASYNC_DNS)
#endif

int
lws_protocol_init_vhost(struct lws_vhost *vh, int *any);
int
_lws_generic_transaction_completed_active_conn(struct lws **wsi, char take_vh_lock);

#define ACTIVE_CONNS_SOLO 0
#define ACTIVE_CONNS_MUXED 1
#define ACTIVE_CONNS_QUEUED 2
#define ACTIVE_CONNS_FAILED 3

#if defined(_DEBUG) && !defined(LWS_PLAT_FREERTOS) && !defined(WIN32) && !defined(LWS_PLAT_OPTEE)

#else
static inline int sanity_assert_no_wsi_traces(const struct lws_context *context, struct lws *wsi) { (void)context; (void)wsi; return 0; }
static inline int sanity_assert_no_sockfd_traces(const struct lws_context *context, lws_sockfd_type sfd) { (void)context; (void)sfd; return 0; }
#endif


int
lws_vhost_active_conns(struct lws *wsi, struct lws **nwsi, const char *adsin);

const char *
lws_wsi_client_stash_item(struct lws *wsi, int stash_idx, int hdr_idx);

int
lws_plat_BINDTODEVICE(lws_sockfd_type fd, const char *ifname);

#if defined(LWS_WITH_NETLINK)
int
lws_plat_iface_has_ads(const char *ifname, const lws_sockaddr46 *sa46);
#endif

int
lws_socks5c_ads_server(struct lws_vhost *vh,
		       const struct lws_context_creation_info *info);

int
lws_socks5c_rx(struct lws *wsi, const uint8_t *buf, size_t len,
	       const char **pcce, size_t *used);

/* the client's transport phase is a socks5 leg awaiting the proxy's reply */
#define lwsi_in_socks5_leg(wsi) \
	(lwsi_transport(wsi) == LTS_WAITING_SOCKS_GREETING_REPLY || \
	 lwsi_transport(wsi) == LTS_WAITING_SOCKS_AUTH_REPLY || \
	 lwsi_transport(wsi) == LTS_WAITING_SOCKS_CONNECT_REPLY)

int
lws_socks5c_greet(struct lws *wsi, const char **pcce);


void
__lws_vhost_destroy_pt_wsi_dieback_start(struct lws_vhost *vh);

int
lws_vhost_compare_listen(struct lws_vhost *v1, struct lws_vhost *v2);
#if defined(LWS_WITH_SERVER) && defined(LWS_WITH_UDP)
lws_sockfd_type
lws_vhost_udp_listener_fd(struct lws_vhost *vh, int tsi, int af);
#endif

/* nonzero if a connection that arrived on lv may be moved to v by name */
int
lws_vhost_shares_listener(struct lws_vhost *lv, struct lws_vhost *v);


int
lws_score_dns_results(struct lws_context *ctx,
			     const struct addrinfo **result);

int
lws_wsi_keepalive_timeout_eff(struct lws *wsi);

#if defined(LWS_WITH_SYS_SMD)
#endif


#define lws_netdevs_from_ndi(ni) \
		lws_dll2_owner_container(&(ni)->list, lws_netdevs_t, owner)

#define lws_context_from_netdevs(nd) \
		lws_container_of(nd, struct lws_context, netdevs)

/* get the owner of the ni, then compute the context the owner is embedded in */
#define netdev_instance_to_ctx(ni) \
		lws_container_of(lws_netdevs_from_ndi(ni), \
				 struct lws_context, netdevs)

enum {
	LW5CHS_RET_BAIL3,
	LW5CHS_RET_STARTHS,
	LW5CHS_RET_NOTHING
};


#if defined(LWS_WITH_CLIENT)
#endif

#ifdef __cplusplus
};
#endif

#endif
