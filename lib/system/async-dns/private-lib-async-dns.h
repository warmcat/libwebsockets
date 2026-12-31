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

#ifndef __LWS_PRIVATE_LIB_ASYNC_DNS_H__
#define __LWS_PRIVATE_LIB_ASYNC_DNS_H__

#define DNS_MAX			128	/* Maximum host name		*/
#define DNS_RECURSION_LIMIT	4
#define DNS_PACKET_LEN		1400	/* Buffer size for DNS packet	*/
#define MAX_CACHE_ENTRIES	10	/* Dont cache more than that	*/
#define DNS_QUERY_TIMEOUT	30	/* Query timeout, seconds	*/
#define LWS_ADNS_MAX_PAYLOAD	1500	/* Maximum TCP payload size    */
/*
 * The TTL on the wire isn't covered by any signature, so it's the answerer's
 * choice: cap how long we will keep any answer, as resolvers usually do
 */
#define LWS_ADNS_CACHE_MAX_TTL	86400

/*
 * An address pair one half of which failed is kept only this long, so the
 * missing half is asked about again soon
 */
#define LWS_ADNS_PARTIAL_TTL_S	30

/*
 * The overallocated results area behind lws_adns_cache_t is walked with a
 * per-item stride of struct addrinfo + sockaddr (or lws_adns_rr_t + payload
 * for non-address RRs).  Since eg sizeof(struct addrinfo) + sockaddr_in6 is
 * 4 mod 8 on linux x86_64, round each item's footprint up to an 8-byte
 * boundary so every object placed in the area keeps its natural alignment.
 * The estimation pass has to use the same arithmetic as the storage pass.
 */
#define adns_align_len(n)	(((size_t)(n) + 7) & ~(size_t)7)
#define adns_align_ptr(p)	((void *)(((uintptr_t)(p) + 7) & ~(uintptr_t)7))

#if defined(LWS_WITH_SYS_ASYNC_DNS)

#include "private-lib-system-dnssec-crypto.h"

/*
 * ... when we completed a query then the query object is destroyed and a
 * appended to the allocation
 */

/* deliberately a plain singly-linked payload chain inside cache entries
 * (the cache entries themselves are dll2-managed): walked once while
 * parsing or formatting a response, never mutated mid-walk */
typedef struct lws_adns_rr {
	struct lws_adns_rr	*next;
	adns_query_type_t	type;
	uint16_t		paylen;
	/* payload follows */
} lws_adns_rr_t;

/*
 * The results area behind a cache entry is sized in two independent regions,
 * the addrinfos first and then the other RR types, so that the addrinfo list
 * we publish is contiguous and starts at the head of the area.
 */

typedef struct lws_adns_est {
	size_t			ai;	/* bytes of addrinfo + sockaddr */
	size_t			rr;	/* bytes of lws_adns_rr_t + rdata */
	uint16_t		only_type; /* if nonzero, the only type kept */
} lws_adns_est_t;

typedef struct lws_adns_cache {
	lws_sorted_usec_list_t	sul;	/* for cache TTL management, on pt 0 */
	lws_dll2_t		list;

	struct lws_context	*cx;

	struct lws_adns_cache	*firstcache;
	struct lws_adns_cache	*chain;
	struct addrinfo		*results;
	struct lws_adns_rr	*rr_results; /* For DNSKEY, DS, RRSIG, etc. */
	const char		*name;
	/*
	 * One per requester that was handed our results and has not returned
	 * them with lws_async_dns_freeaddrinfo() yet, plus one for the query
	 * that owns us while it is in flight.  Any number of requesters may
	 * piggyback on one query, so this must be wide enough that it cannot
	 * wrap to 0 and let the entry be trimmed under its holders.
	 */
	uint32_t		refcount;
	uint8_t			flags;	/* b0 = has ipv4, b1 = has ipv6 */
	uint8_t			incomplete;
	uint8_t			nxdomain; /* authoritative: name does not exist */
	/*
	 * Our TTL ran out while somebody still held us: we are no longer
	 * listed in the cache, the last lws_adns_cache_unref() frees us
	 */
	uint8_t			expired;
#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)
	/*
	 * The query that made us validated its results.  A later query that
	 * has to validate may only be served from an entry that has this set,
	 * and is then told LWS_ADNS_DNSSEC_VALID like the original requester
	 */
	uint8_t			dnssec_valid;
#endif
	/* addrinfo, lws_sa46, then name overallocated here */
} lws_adns_cache_t;

/*
 * these objects are used while a query is ongoing...
 */

/*
 * The resolver's UDP sockets
 *
 * A query asks its questions from a UDP socket connect()ed to the nameserver
 * and bound to a port picked from lws_get_random(), so the port is a second
 * secret an off-path spoofer has to guess along with the tid (RFC 5452 9.2),
 * and the socket closes when the last query using it is done.
 *
 * Each pt has sockets of its own, which only its own queries use, so a
 * socket's wsi is only ever touched by the thread that services it (see
 * Threads below).  Each query gets a socket of its own while fewer than
 * lws_adns_socks_max() are open on its pt, which is sized from the pt's fds
 * table, so we can't be made to use up the fds.  Past that, a query shares
 * the least used socket on its pt to its nameserver that has taken fewer than
 * LWS_ADNS_SOCK_MAX_USES queries in its life, so ports keep turning over
 * under load; when every socket has, the least used one regardless, since a
 * query is never failed for want of a socket we already have.  A nameserver
 * with no socket on the pt at all may always have one, so there are never
 * more than lws_adns_socks_max() plus one per nameserver on a pt.
 *
 * An answer is only taken on the socket its query asked from: it must match
 * the port, the tid and the question.
 */

#define LWS_ADNS_SOCKS_MAX	32
#define LWS_ADNS_SOCK_MAX_USES	16

typedef struct lws_adns_sock {
	lws_dll2_t		list;	/* dns->socks, while it can be used */
	struct lws		*wsi;	/* NULL once it can't be used */
	lws_async_dns_server_t	*dsrv;	/* NULL once it can't be used */
	uint16_t		users;	/* queries using it now */
	uint16_t		uses;	/* queries that ever used it */
	uint8_t			tsi;	/* the pt of wsi, and of its queries */
	uint8_t			adopting:1; /* in lws_create_adopt_udp() */
	uint8_t			closed_adopting:1;
} lws_adns_sock_t;

/* a query's use of one socket, to one nameserver */

typedef struct lws_adns_qsock {
	lws_dll2_t		list;	/* q->socks */
	lws_adns_sock_t		*sock;
} lws_adns_qsock_t;

typedef int (*lws_async_dns_find_t)(const char *name, void *opaque,
		uint32_t ttl, adns_query_type_t type, uint16_t rrpaylen,
		const uint8_t *payload);

/*
 * Threads (LWS_MAX_SMP > 1)
 *
 * The resolver's state is context-wide, and guarded by the context lock:
 * every way in, the api, the sockets' callbacks and the sul callbacks (which
 * the event loops call holding it), holds it.
 *
 * Each query belongs to the service thread q->tsi it was asked for, the
 * requester wsi's own thread for a connection's lookup: its suls are on that
 * thread's pt, and only requesters on that thread ride on it.  So are its
 * sockets: they are opened, written, read and retired on that thread, so no
 * thread touches a wsi another thread services.  A query asked for from
 * another thread opens them from its first sul, lws_adns_q_start_cb().  Its
 * answers are taken on its own thread, but a DNSSEC zone it waits on may
 * settle on another: then it finishes through lws_adns_q_finish(), which
 * hands it to its own thread to tell the requesters, so they are only ever
 * called back on the thread they live on.  A nameserver may be removed on any
 * thread, and from anywhere: the queries waiting on it are always handed to
 * their own thread's event loop to fail, so no requester is called back from
 * inside the removal.  Removing a nameserver retires its sockets on every pt
 * from whichever thread removes it: that only needs the context lock and
 * lws_set_timeout(), which may be used on another pt's wsi.
 *
 * A thread touching a sul that may be on another pt's list does it with that
 * pt's lock: lws_sul_schedule() takes it, lws_sul_cancel_tsi() for cancels.
 */

typedef struct lws_adns_q {
	lws_sorted_usec_list_t	sul;	/* per-query write retry timer */
	lws_sorted_usec_list_t	write_sul;	/* fail if unable to write by this time */
	lws_sorted_usec_list_t	deadline_sul;	/* hard limit on the whole query */
	lws_dll2_t		list;

	lws_metrics_caliper_compose(metcal)

	lws_dll2_owner_t	wsi_adns;
	/*
	 * lws_adns_qsock_t: the sockets we ask from, the first one to q->dsrv;
	 * broadsiding, there is one to each nameserver we could get one to
	 */
	lws_dll2_owner_t	socks;
	lws_async_dns_cb_t	standalone_cb;	/* if not associated to wsi */
	struct lws_context	*context;
	void			*opaque;
	struct addrinfo		**last;
	lws_async_dns_t		*dns;
	lws_async_dns_server_t	*dsrv;

	lws_adns_cache_t	*firstcache;

	lws_async_dns_retcode_t	ret;
	/*
	 * The tids of the questions we have outstanding: an address lookup
	 * asks its A question with tid[0] and its AAAA one with tid[1],
	 * anything else only uses tid[0].  Each is a full 16 random bits,
	 * unique among the queries in flight, and both are replaced when the
	 * query asks about a different name, so answers to the old question
	 * stop matching (RFC 5452).
	 */
	uint16_t		tid[2];
	uint16_t		qtype;
	uint16_t		retry;
	uint8_t			tsi;

#if defined(LWS_WITH_IPV6)
	uint8_t			sent[2];
#else
	uint8_t			sent[1];
#endif
	uint8_t			asked;
	uint8_t			responded;
	/*
	 * Of an address pair, the halves (same bits as responded) we got no
	 * usable answer to: the server declined them (SERVFAIL, REFUSED...)
	 * or never answered.  The other half's addresses still stand.
	 */
	uint8_t			failed_halves;

	uint8_t			recursion;
	uint8_t			go_nogo;

	uint8_t			is_retry:1;
	uint8_t			is_synthetic:1; /* test will deliver canned */
	uint8_t			is_tcp:1;
	uint8_t			has_tcp_len:1;
	uint8_t			want_dnssec:1;
	uint8_t			ipv4_only:1;
	uint8_t			ipv6_only:1;
	uint8_t			completing:1; /* in lws_async_dns_complete() */
	uint8_t			finish_found:1; /* finishing with firstcache */
	uint8_t			timed_out:1; /* retransmits ran out */
#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)
	/*
	 * A pending RRSIG validation is a validation context waiting on the
	 * signer's zone to finish being authenticated.  The query owns the
	 * context, and destroying the query unhooks it from the zone.
	 *
	 * An address lookup is a pair of responses (A and AAAA) that each
	 * carry their own RRSIG over their own RRset, so there is one
	 * validation, and one context, per response.
	 */
	struct lws_dnssec_val_ctx *dnssec_vctx_waiting[2]; /* our RRSIGs being validated */

	/*
	 * These three are bitmaps over the responses, using the same bits as
	 * q->responded (b0 = A, b1 = AAAA)
	 */
	uint8_t			dnssec_verify_rrsig; /* validations in flight */
	uint8_t			dnssec_valid_mask; /* responses that validated */
	uint8_t			dnssec_need_mask; /* responses that must validate */

	/*
	 * Unix time the records validated for this query stop being valid:
	 * the earliest, over every RRset we validated (a CNAME we followed
	 * too), of its RRSIG's expiration, its Original TTL from when we
	 * validated it, and the key expiry of the zone that signed it.
	 * 0 until something validated.
	 */
	uint32_t		dnssec_expires;

	uint8_t			dnssec_valid:1;  /* results are verified */
	uint8_t			dnssec_chk_cname:1; /* validating the CNAME we chase */
	uint8_t			lacks_dnssec:1; /* per-query DNSSEC override */
	uint8_t			dnssec_stale:1; /* validated with replaced anchors */
#endif

	struct lws		*wsi_tcp;
	uint8_t			*tcp_rx_buf;
	uint16_t		tcp_rx_len;
	uint16_t		tcp_rx_pos;

	lws_usec_t		issue_time;
	uint8_t			broadsiding;
	/*
	 * Where we are in the search list: the candidate names are the name
	 * under each search domain and the name as given, in the order
	 * lws_adns_q_search_start() decides, and search_step is the one the
	 * working copy of the name currently holds.  search_steps is 0 when
	 * the search list doesn't apply, or is used up
	 */
	uint8_t			search_step;
	uint8_t			search_steps;
	uint8_t			search_bare_first:1;

	/* name overallocated here */
} lws_adns_q_t;

/* an address lookup is a pair of questions, A and AAAA */
static inline int
lws_adns_q_is_addr(const lws_adns_q_t *q)
{
	return q->qtype == LWS_ADNS_RECORD_A ||
	       q->qtype == LWS_ADNS_RECORD_AAAA;
}

/*
 * The RR type response \p resp of q asked for: an address lookup is a pair of
 * queries, response bit 1 is the A half of the pair, bit 2 the AAAA
 */
static inline uint16_t
lws_adns_q_resp_type(const lws_adns_q_t *q, int resp)
{
	if (lws_adns_q_is_addr(q))
		return (resp & 2) ? LWS_ADNS_RECORD_AAAA : LWS_ADNS_RECORD_A;

	return q->qtype;
}

enum {
	DHO_TID,
	DHO_FLAGS = 2,
	DHO_NQUERIES = 4,
	DHO_NANSWERS = 6,
	DHO_NAUTH = 8,
	DHO_NOTHER = 10,

	DHO_SIZEOF = 12 /* last */
};

void
lws_adns_q_destroy(lws_adns_q_t *q);

void
lws_adns_q_finish(lws_adns_q_t *q, lws_adns_cache_t *c);

void
lws_adns_q_sul_cancel(lws_adns_q_t *q, lws_sorted_usec_list_t *sul);

int
lws_adns_tsi_foreign(struct lws_context *cx, int tsi);

void
sul_cb_expire(struct lws_sorted_usec_list *sul);

void
lws_adns_cache_destroy(lws_adns_cache_t *c);

void
lws_adns_cache_unref(lws_adns_cache_t *c);

#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)
void
lws_adns_dnssec_q_destroy(lws_adns_q_t *q);
#endif

lws_async_dns_retcode_t
lws_async_dns_complete(lws_adns_q_t *q, lws_adns_cache_t *c);

lws_adns_cache_t *
lws_adns_get_cache(lws_async_dns_t *dns, const char *name, uint16_t qtype,
		   int need_valid);

/*
 * The query waiting for an answer with tid, or with name NULL, one asking
 * about name that a requester on service thread tsi may ride on
 */
lws_adns_q_t *
lws_adns_get_query(lws_async_dns_t *dns, adns_query_type_t qtype,
		   uint16_t tid, const char *name, int tsi);

void
lws_async_dns_trim_cache(lws_async_dns_t *dns);

int
lws_async_dns_get_new_tid(struct lws_context *context, lws_adns_q_t *q);

int
lws_async_dns_create_tcp_wsi(lws_adns_q_t *q);

/* (re)take q's sockets for the nameservers it asks; nonzero if it has none */
int
lws_adns_q_socks_bind(lws_adns_q_t *q);

/* the socket q asks q->dsrv from, or NULL if it has none that is usable */
struct lws *
lws_adns_q_wsi(lws_adns_q_t *q);

/* q asked on wsi: it's its TCP connection, or one of its sockets */
int
lws_adns_q_uses_wsi(lws_adns_q_t *q, const struct lws *wsi);

/* q has every answer it will get: complete it with them, or fail it */
void
lws_adns_q_conclude(lws_adns_q_t *q);

/* how long dsrv took to answer, or LWS_ADNS_DSRV_NO_ANSWER_US if it didn't */
#define LWS_ADNS_DSRV_NO_ANSWER_US	(20 * LWS_US_PER_SEC)
void
lws_adns_dsrv_rtt(lws_async_dns_server_t *dsrv, lws_usec_t us);



/* require: context lock on this set */

lws_async_dns_server_t *
__lws_async_dns_server_find(lws_async_dns_t *dns, const lws_sockaddr46 *sa46);
lws_async_dns_server_t *
__lws_async_dns_server_add(lws_async_dns_t *dns, const lws_sockaddr46 *sa46);
void
__lws_async_dns_server_remove(lws_async_dns_t *dns, const lws_sockaddr46 *sa46);

#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)
/*
 * \p resp is the bit in q->responded belonging to the response at \p pkt, so
 * the validation state can be tracked per-response.  \p stored is how many
 * records we kept from the response: they must be exactly the RRset that the
 * RRSIG covers.
 */
int
lws_adns_dnssec_verify(lws_adns_q_t *q, const uint8_t *pkt, size_t len,
		       uint8_t resp, int stored);

/*
 * The response at \p pkt answers the queried name with a CNAME to \p target:
 * validate the CNAME, and only if it validates, restart q for the target.
 * Returns < 0 if q must be failed, else q was restarted, or is waiting on the
 * CNAME's zone and will be restarted or failed when that settles.
 */
int
lws_adns_dnssec_cname(lws_adns_q_t *q, const uint8_t *pkt, size_t len,
		      uint8_t resp, const char *target);

/* destroy the authenticated zone store and the trust anchors */
void
lws_adns_dnssec_deinit(lws_async_dns_t *dns);
#endif

int
lws_adns_iterate(lws_adns_q_t *q, const uint8_t *pkt, int len,
		 const char *expname, lws_async_dns_find_t cb, void *opaque,
		 char *cname);

int
lws_adns_iterate_type(uint16_t qtype, int follow, const uint8_t *pkt, int len,
		      const char *expname, lws_async_dns_find_t cb,
		      void *opaque, char *cname);

/* async-dns-direct.c */
int
lws_adns_direct_callback(struct lws *wsi, enum lws_callback_reasons reason,
			 void *in, size_t len);
void
lws_adns_direct_deinit(lws_async_dns_t *dns);

int
lws_adns_q_restart(lws_adns_q_t *q);
int
lws_adns_q_cname_restart(lws_adns_q_t *q, const char *target);
void
lws_adns_q_search_start(lws_adns_q_t *q);
int
lws_adns_q_search_next(lws_adns_q_t *q);

#if defined(LWS_WITH_SYS_SMD)
/*
 * One watcher acquisition pass: pull the platform's current effective DNS
 * server list via lws_plat_asyncdns_get_server(), and if it differs from the
 * last list we published, publish the new one on SMD class LWSSMDCL_DNS.
 *
 * Threadsafe to call from a non-service thread (platform push watchers like
 * the macOS dynamic store dispatch callback do exactly that).
 */
void
lws_adns_watch_trigger(struct lws_context *cx);
#endif

/*
 * Shared /etc/resolv.conf "nameserver" line parser used by the unix resolv
 * implementation, and by the apple one as a fallback where the platform has
 * no native DNS config store api (iOS etc).  Honors the
 * LWS_ASYNCDNS_RESOLV_CONF env override for the file path (for testing).
 */
int
lws_asyncdns_parse_resolv_conf(struct lws_context *context, int index,
			       lws_sockaddr46 *sa46);

#if defined(__APPLE__)
/* native push watch of the dynamic store, macOS only (no-ops elsewhere) */
int
lws_plat_asyncdns_watch_start(struct lws_context *cx);
void
lws_plat_asyncdns_watch_stop(struct lws_context *cx);
#endif

int
lws_async_dns_estimate(const char *name, void *opaque, uint32_t ttl,
			adns_query_type_t type, uint16_t rrpaylen, const uint8_t *payload);

void
lws_adns_parse_udp(lws_async_dns_t *dns, const uint8_t *pkt, size_t len,
		   lws_async_dns_server_t *dsrv);

/*
 * As lws_adns_parse_udp(), for a response that arrived on \p via, one of our
 * sockets: it is only taken as the answer to a query that asked on \p via
 */
void
lws_adns_parse_via(lws_async_dns_t *dns, const uint8_t *pkt, size_t len,
		   lws_async_dns_server_t *dsrv, const struct lws *via);

int
lws_adns_parse_label(const uint8_t *pkt, int len, const uint8_t *ls, int budget,
		     char **dest, size_t dl);

#if defined(_DEBUG)
void
lws_adns_dump(lws_async_dns_t *dns);
#else
#define lws_adns_dump(_d)
#endif

#endif

#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)
/*
 * Does this query's result have to DNSSEC-validate?  Under REQUIRE every
 * query does; a query that asked with LWS_ADNS_WANT_DNSSEC does whatever the
 * context mode is (the DHT DNSSEC plugin's trust anchor lookups); a query
 * marked INDICATE_LACKS_DNSSEC never does.  Only a query that validates and
 * passes reports LWS_ADNS_DNSSEC_VALID: the bit used to be set for every
 * non-REQUIRE query without validating anything, so a consumer failing
 * closed on it was only actually protected under REQUIRE.
 */
static inline int
lws_adns_q_validates(const lws_adns_q_t *q)
{
	return (q->dns->dnssec_mode == LWS_ADNS_DNSSEC_REQUIRE ||
		q->want_dnssec) && !q->lacks_dnssec;
}
#endif

#endif /* __LWS_PRIVATE_LIB_ASYNC_DNS_H__ */
