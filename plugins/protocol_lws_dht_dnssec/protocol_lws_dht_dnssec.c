/*
 * lws-dht-object-store
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * This demonstrates a DHT node that can store and retrieve data/files
 * using the lws-dht UDP data transport, encapsulated as a plugin.
 */

#if !defined(LWS_PLUGIN_STATIC)
#define LWS_DLL
#define LWS_INTERNAL
#include <libwebsockets.h>
#endif

#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <ctype.h>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <sys/statvfs.h>
#endif
#include <sys/stat.h>
#include <errno.h>

#define LWS_DHT_FRAGMENT_SIZE		(1024 * 1024)
#define LWS_DHT_STORE_GENHASH		LWS_GENHASH_TYPE_SHA256
#define LWS_DHT_STORE_HASH_TYPE		LWS_DHT_HASH_TYPE_SHA256


struct dht_upload_job {
	lws_dll2_t list;
	char *jws_filepath;
	char *domain;
	lws_usec_t due;		/* not before this, after a failure */
	unsigned int fails;	/* consecutive failed attempts */
};

/*
 * How long we wait for an answer to a CAP_REQ or PUT chunk before resending
 * it (3 times), and for the last chunk, which the peer only acknowledges
 * after validating the whole zone over DNS.  A failed publication is tried
 * again after the retry time, doubling up to the max.  Tests that build
 * the plugin in may define shorter ones.
 */
#if !defined(DHT_UPLOAD_TIMEOUT_US)
#define DHT_UPLOAD_TIMEOUT_US		(3 * LWS_US_PER_SEC)
#endif
#if !defined(DHT_UPLOAD_VALIDATE_TIMEOUT_US)
#define DHT_UPLOAD_VALIDATE_TIMEOUT_US	(45 * LWS_US_PER_SEC)
#endif
#if !defined(DHT_UPLOAD_RETRY_US)
#define DHT_UPLOAD_RETRY_US		(30 * LWS_US_PER_SEC)
#endif
#if !defined(DHT_UPLOAD_RETRY_MAX_US)
#define DHT_UPLOAD_RETRY_MAX_US		(10 * 60 * LWS_US_PER_SEC)
#endif

/*
 * A token bucket: up to burst at once, then one per refill_us on average,
 * however long the traffic goes on.  A full one is the same as a new one.
 */

struct dht_dnssec_bucket {
	lws_usec_t			last;
	uint16_t			tokens;
};

struct vhd_dht_dnssec {
	struct lws_context		*context;
	struct lws_vhost		*vhost;
	struct lws_dht_ctx		*dht;
	lws_sorted_usec_list_t		sul_bulk;
	/* the routing table check, for the life of the vhost */
	lws_sorted_usec_list_t		sul_bootstrap;
	lws_sorted_usec_list_t		sul_speed;
	lws_sorted_usec_list_t		sul_stats;
	lws_sorted_usec_list_t		sul_timeout;
	lws_sorted_usec_list_t		sul_dump;
	int				put_retries;
	/*
	 * The upload has its own timers and retry count: GETs run alongside
	 * it and reschedule or cancel sul_timeout / sul_bulk as they go
	 */
	lws_sorted_usec_list_t		sul_upload;	/* reply timeout */
	lws_sorted_usec_list_t		sul_upload_tx;	/* next send */
	lws_sorted_usec_list_t		sul_upload_retry; /* queue backoff */
	lws_sorted_usec_list_t		sul_resubscribe;
	int				upload_retries;
	/* the queued publication in progress, it owns cli_put_file */
	struct dht_upload_job		*upload_job;
	lws_xos_t			xos;
	uint64_t			bulk_sent;
	uint64_t			bulk_total;
	uint64_t			last_bulk_sent;
	struct lws_dll2_owner		fragments;
	char				current_fragment_hash[LWS_GENHASH_LARGEST * 2 + 1];
	/* the node current_fragment_hash is being PUT to, for ACK / ERR binding */
	lws_sockaddr46			upload_sa;
	char				policy_resolved_ip[128];

	uint32_t			manifest_fragments_requested;
	uint32_t			manifest_fragments_completed;
	uint64_t			manifest_next_offset;

	uint8_t				bulk_fragment_checking:1;
	uint8_t				bootstrap_resolving:1;
	/* we said the bootstrap seed is only ourselves, don't keep on */
	uint8_t				bootstrap_self_said:1;
	/* a peer has answered us since we started */
	uint8_t				bootstrap_good_seen:1;
	/* ... and then every peer stopped answering */
	uint8_t				bootstrap_lost:1;
	/* we got peers back: ask them our address at the next check */
	uint8_t				bootstrap_reprobe:1;
	lws_dll2_owner_t		owner_domains; /* tracking our lws_dht_dnssec_domain structures */
	uint8_t				cli_bulk:1;
	uint8_t				gen_manifest:1;
	uint8_t				initial_search_done:1;
	int				bulk_fragment_check_retries;

	uint64_t			bulk_heads[4];
	uint64_t			bulk_seq_offset;

	char				manifest_hashes[16][65];
	char				manifest_line[128];
	int				manifest_pos;
	uint32_t			manifest_fragments_total;
	int				bulk_fd;
	int				main_result;
	int				put_started;

	const char			*storage_path;
	const char			*dht_iface;
	uint8_t			allow_private; /* peers on private / loopback ads */
	int				dht_port;
	const char			*target_ip;
	int				target_port;
	const char			*cli_put_file;
	const char			*cli_get_hash;
	const char			*cli_get_domain;
	const char			*cli_domain;

	lws_dht_store_completion_cb_t	cb_completion;
	void				*cb_closure;

	void (*auth_cb)(void *opaque, const char *domain, const char *payload_path);
	void *auth_cb_opaque;

	struct lws_jwk			jwk;
	struct lws_jwk			*trusted_keys;
	const char			*policy_allow;
	const char			*policy_deny;
	const char			*cli_jwk_path;
	char				pending_nonce[16];
	uint64_t			pending_nonce_time;
	int				test_handshake;
	int				cli_receiver;
	lws_dll2_owner_t		fetch_reqs;
	lws_dll2_owner_t		upload_queue;
	lws_dll2_owner_t		subscribed_domains;
	uint8_t				notify_secret[16];
	/*
	 * set while a NOTIFY that passed the NOTC cookie exchange is being
	 * handled: only such a source may be struck for a fetch that then
	 * times out, or jump a zone's NOTIFY rate limit; the bencode NOTIFY
	 * arrives with an unverified source
	 */
	uint8_t				notify_verified;
	uint8_t				notify_secret_prev[16];
	lws_sorted_usec_list_t		sul_notify_rotate;
	lws_dll2_owner_t		notify_strikes;
	lws_dll2_owner_t		notify_ratelimiters;
	/* verified NOTIFYs waiting to be acted on outside the DHT rx path */
	lws_dll2_owner_t		notify_deferred;
	lws_sorted_usec_list_t		sul_notify_deferred;
	lws_dht_hash_t			*myid;
	int				sweep_prefix_idx;

	/* the sponge, see LWS_DHT_DNSSEC_SPONGE_MAX_KB_DEF */
	uint64_t			sponge_max_bytes; /* 0: no sponge */
	uint64_t			sponge_bytes;	/* at the last sweep */
	struct dht_dnssec_bucket	sponge_intake;
	lws_sorted_usec_list_t		sul_sponge;
	uint8_t				sponge_min_free_pct;
	uint8_t				sponge_full;	/* no room at the last sweep */
};

static struct vhd_dht_dnssec *global_dnssec_vhd = NULL;

/*
 * query_serials() in progress, struct dht_dnssec_serial_query, on every vhd:
 * a cancel finds its caller's query here whichever vhd it was made on
 */
static lws_dll2_owner_t serial_queries;

struct lws_dht_dnssec_subscribed_domain {
	lws_dll2_t list;
	struct vhd_dht_dnssec *vhd;
	/* a NOTIFY that came while rate-limited is fetched when it ends */
	lws_sorted_usec_list_t sul_refetch;
	/* the node we last fetched it from and subscribed with, and when */
	lws_sockaddr46 holder;
	time_t subscribed;
	char domain[256];
	uint8_t hash[LWS_GENHASH_LARGEST];
	uint8_t needs_initial_fetch;
	/* a copy we keep for the DHT, not one auth-dns serves */
	uint8_t sponge;
	/* the last sponge sweep found a copy of it in storage */
	uint8_t held;
	time_t created;
	time_t last_notify_fetch;
	uint64_t last_notify_soa;
};

/*
 * A notifier whose NOTIFYs led us to fetches that timed out this many times,
 * each strike forgotten an hour after the last one, is blacklisted in the DHT
 * core until then
 */
#define LWS_DHT_DNSSEC_NOTIFY_STRIKES_BLACKLIST		5
#define LWS_DHT_DNSSEC_NOTIFY_STRIKE_LIFE_SECS		3600

struct notify_strike {
	lws_dll2_t list;
	lws_sockaddr46 sa;
	int count;
	lws_sorted_usec_list_t sul_expire;
};

struct notify_strike_tracking {
	struct vhd_dht_dnssec *vhd;
	lws_sockaddr46 sa;
};

/*
 * A NOTIFY that passed the NOTC cookie exchange, queued to be handled from
 * the event loop instead of the DHT's receive path (G-181).  Few are useful
 * at once: each may fan a fetch out to every good node.
 */

#define DHT_DNSSEC_NOTIFY_DEFERRED_MAX	8

struct notify_deferred {
	lws_dll2_t		list;
	lws_sockaddr46		sa;
	size_t			salen;
	uint8_t			hash[32];
	uint8_t			serial[8];
};

static void
dht_dnssec_bucket_init(struct dht_dnssec_bucket *b, unsigned int burst)
{
	b->last = lws_now_usecs();
	b->tokens = (uint16_t)burst;
}

/* returns nonzero if a token was taken */

static int
dht_dnssec_bucket_take(struct dht_dnssec_bucket *b, unsigned int burst,
		       lws_usec_t refill_us)
{
	lws_usec_t now = lws_now_usecs(), n = 0;

	if (now > b->last)
		n = (now - b->last) / refill_us;

	if (n >= (lws_usec_t)burst - b->tokens) {
		b->tokens = (uint16_t)burst;
		b->last = now;
	} else {
		b->tokens = (uint16_t)(b->tokens + n);
		b->last += n * refill_us;
	}

	if (!b->tokens)
		return 0;

	b->tokens--;

	return 1;
}

/*
 * NOTIFYs about zones we don't track, from one address: what they cost us is
 * a look in the store and maybe a sponge intake.  A node announces every zone
 * it takes, often several together, so it may send this many at once, and
 * then one each ..._REFILL_US.  Zones we track are not limited here: their
 * fetches are, per zone (DHT_DNSSEC_NOTIFY_FETCH_SECS), deferred not lost.
 */
#define LWS_DHT_DNSSEC_NOTIFY_BURST		32
#define LWS_DHT_DNSSEC_NOTIFY_REFILL_US		(5 * LWS_US_PER_SEC)
/* how many addresses' buckets we keep, the least recently used goes */
#define LWS_DHT_DNSSEC_NOTIFY_RATELIMITERS	128


struct notify_ratelimit {
	lws_dll2_t list;
	lws_sockaddr46 sa;
	struct dht_dnssec_bucket bucket;
	lws_sorted_usec_list_t sul_decay;
};

static void
notify_ratelimit_expire_cb(lws_sorted_usec_list_t *sul)
{
	struct notify_ratelimit *nrl = lws_container_of(sul, struct notify_ratelimit, sul_decay);
	char peer_ip[64] = "unknown";
	lws_sa46_write_numeric_address(&nrl->sa, peer_ip, sizeof(peer_ip));
	lwsl_info("%s: DHT NOTIFY ratelimit decayed completely for IP %s\n", __func__, peer_ip);
	lws_dll2_remove(&nrl->list);
	free(nrl);
}

#define LWS_DHT_DNSSEC_NOTIFY_SECRET_ROTATE_SECS	300

/*
 * The NOTC cookie is the only return-routability proof on the NOTIFY path;
 * it is what stops a spoofed source address getting an innocent IP struck and
 * blacklisted.  It must therefore be keyed on a secret the attacker cannot
 * know: rotate it periodically, keeping the previous value acceptable so
 * in-flight challenges are not invalidated, the same way dht.c ages its
 * announce tokens.
 */
static void
notify_secret_rotate_cb(lws_sorted_usec_list_t *sul)
{
	struct vhd_dht_dnssec *vhd = lws_container_of(sul, struct vhd_dht_dnssec,
						      sul_notify_rotate);

	memcpy(vhd->notify_secret_prev, vhd->notify_secret,
	       sizeof(vhd->notify_secret_prev));
	lws_get_random(vhd->context, vhd->notify_secret,
		       sizeof(vhd->notify_secret));

	lws_sul_schedule(vhd->context, 0, &vhd->sul_notify_rotate,
			 notify_secret_rotate_cb,
			 LWS_DHT_DNSSEC_NOTIFY_SECRET_ROTATE_SECS *
							LWS_US_PER_SEC);
}

/*
 * cookie = SHA256(secret || sockaddr)[0..7]
 */
static int
notify_cookie(struct vhd_dht_dnssec *vhd, const uint8_t *secret,
	      const struct sockaddr *from, size_t fromlen, uint8_t *hash)
{
	struct lws_genhash_ctx hctx;

	if (lws_genhash_init(&hctx, LWS_GENHASH_TYPE_SHA256))
		return 1;

	if (lws_genhash_update(&hctx, secret, sizeof(vhd->notify_secret)) ||
	    lws_genhash_update(&hctx, from, fromlen)) {
		lws_genhash_destroy(&hctx, NULL);
		return 1;
	}

	return lws_genhash_destroy(&hctx, hash) ? 1 : 0;
}

static void
notify_strike_expire_cb(lws_sorted_usec_list_t *sul)
{
	struct notify_strike *ns = lws_container_of(sul, struct notify_strike, sul_expire);
	lws_dll2_remove(&ns->list);
	free(ns);
}

static void
add_peer_strike(struct vhd_dht_dnssec *vhd, const lws_sockaddr46 *sa,
		const char *domain)
{
	struct notify_strike *ns = NULL, *oldest = NULL;
	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->notify_strikes)) {
		struct notify_strike *n = lws_container_of(d, struct notify_strike, list);
		if (n->sa.sa4.sin_family == sa->sa4.sin_family) {
			if (n->sa.sa4.sin_family == AF_INET && !memcmp(&n->sa.sa4.sin_addr, &sa->sa4.sin_addr, 4)) {
				ns = n; break;
			} else if (n->sa.sa4.sin_family == AF_INET6 && !lws_sa46_compare_sin6_addr(&n->sa.sa6.sin6_addr, &sa->sa6.sin6_addr)) {
				ns = n; break;
			}
		}
		if (!oldest) oldest = n;
	} lws_end_foreach_dll(d);

	if (ns) {
		ns->count++;
		lws_dll2_remove(&ns->list);
		lws_dll2_add_tail(&ns->list, &vhd->notify_strikes);
		lws_sul_schedule(vhd->context, 0, &ns->sul_expire,
				 notify_strike_expire_cb,
				 LWS_DHT_DNSSEC_NOTIFY_STRIKE_LIFE_SECS *
							LWS_US_PER_SEC);
	} else {
		if (lws_dll2_count(&vhd->notify_strikes) > 64 && oldest) {
			lws_dll2_remove(&oldest->list);
			lws_sul_cancel(&oldest->sul_expire);
			free(oldest);
		}
		ns = malloc(sizeof(*ns));
		if (ns) {
			memset(ns, 0, sizeof(*ns));
			ns->sa = *sa;
			ns->count = 1;
			lws_dll2_add_tail(&ns->list, &vhd->notify_strikes);
			lws_sul_schedule(vhd->context, 0, &ns->sul_expire,
					 notify_strike_expire_cb,
					 LWS_DHT_DNSSEC_NOTIFY_STRIKE_LIFE_SECS *
							LWS_US_PER_SEC);
		}
	}

	if (!ns)
		return;

#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
	{
		char ads[64] = "unknown";

		lws_sa46_write_numeric_address((lws_sockaddr46 *)sa, ads,
					       sizeof(ads));
		if (ns->count == LWS_DHT_DNSSEC_NOTIFY_STRIKES_BLACKLIST)
			lwsl_notice("%s: %s blacklisted for %ds: %d of its "
				    "NOTIFYs led to fetches that timed out, "
				    "latest %s\n", __func__, ads,
				    LWS_DHT_DNSSEC_NOTIFY_STRIKE_LIFE_SECS,
				    ns->count, domain);
		else
			lwsl_notice("%s: %s strike %d/%d: fetch for its "
				    "NOTIFY of %s timed out\n", __func__, ads,
				    ns->count,
				    LWS_DHT_DNSSEC_NOTIFY_STRIKES_BLACKLIST,
				    domain);
	}
#endif
}

static int
dht_dnssec_blacklist_cb(const struct sockaddr *saddr, size_t salen)
{
	if (!global_dnssec_vhd) return 0;
	struct vhd_dht_dnssec *vhd = global_dnssec_vhd;

	const lws_sockaddr46 *sa = (const lws_sockaddr46 *)saddr;

	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->notify_strikes)) {
		struct notify_strike *n = lws_container_of(d, struct notify_strike, list);
		if (n->sa.sa4.sin_family == sa->sa4.sin_family) {
			if (n->sa.sa4.sin_family == AF_INET && !memcmp(&n->sa.sa4.sin_addr, &sa->sa4.sin_addr, 4)) {
				if (n->count >= LWS_DHT_DNSSEC_NOTIFY_STRIKES_BLACKLIST) return 1;
				return 0;
			} else if (n->sa.sa4.sin_family == AF_INET6 && !lws_sa46_compare_sin6_addr(&n->sa.sa6.sin6_addr, &sa->sa6.sin6_addr)) {
				if (n->count >= LWS_DHT_DNSSEC_NOTIFY_STRIKES_BLACKLIST) return 1;
				return 0;
			}
		}
	} lws_end_foreach_dll(d);

	return 0;
}

static void
notify_fetch_completion_cb(void *opaque, const char *domain, int status)
{
	struct notify_strike_tracking *trk = (struct notify_strike_tracking *)opaque;
	if (status == LWS_DHT_DNSSEC_FETCH_TIMEOUT) {
		add_peer_strike(trk->vhd, &trk->sa, domain);
	} else if (status == LWS_DHT_DNSSEC_FETCH_INVALID) {
		lwsl_notice("%s: Fetch for %s failed DNSSEC validation, skipping strike penalty for peer\n", __func__, domain);
	} else if (status == LWS_DHT_DNSSEC_FETCH_OK) {
		lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(
			&trk->vhd->notify_strikes)) {
			struct notify_strike *n = lws_container_of(d, struct notify_strike, list);
			if (n->sa.sa4.sin_family == trk->sa.sa4.sin_family) {
				int match = 0;
				if (n->sa.sa4.sin_family == AF_INET && !memcmp(&n->sa.sa4.sin_addr, &trk->sa.sa4.sin_addr, 4)) match = 1;
				else if (n->sa.sa4.sin_family == AF_INET6 && !lws_sa46_compare_sin6_addr(&n->sa.sa6.sin6_addr, &trk->sa.sa6.sin6_addr)) match = 1;
				if (match) {
					lws_dll2_remove(d);
					lws_sul_cancel(&n->sul_expire);
					free(n);
				}
			}
		} lws_end_foreach_dll_safe(d, d1);
	}
	free(trk);
}

struct dht_fragment {
	lws_dll2_t			list;
	struct lws_genhash_ctx		ctx;
	char				safe_hash[LWS_GENHASH_LARGEST * 2 + 1];
	uint64_t			total_len;
	uint64_t			received_len;
	int				fd;
	int				hash_init_done;
	int				retries;
	int				validation_started;
	/*
	 * An inbound PUT from from_sa, rather than our own fetch: the two
	 * are kept apart, so a PUT can never take over or fail a fetch
	 */
	uint8_t				inbound;
	/*
	 * Our fetch's version of a zone we never took, its signature
	 * confirmed, waiting to be compared with other responders' (G-532)
	 */
	uint8_t				candidate;
	/* the newest of them: take it */
	uint8_t				collected;
	lws_usec_t			created;

	/* DNSSEC and Validation State */
	struct sockaddr_storage		from_sa;
	size_t				from_salen;
	struct lws_dht_ctx		*dht_ctx;
	struct vhd_dht_dnssec		*vhd;

	char				domain[256];
	uint32_t			soa_serial;	/* a candidate's */
	uint32_t			temp_token;
	uint64_t			soa_inception;	/* a candidate's */
	uint64_t			last_offset;
	size_t				last_len;

	uint16_t			key_tag;
	uint8_t				algo;
	uint8_t				digest_type;

	uint8_t				ds_digest[64];
	uint8_t				ds_digest_len;
	uint8_t				payload_hash[32];

	lws_sorted_usec_list_t		sul_stale;
};

/*
 * Nothing else reaps a server-side PUT reassembly, and each one costs an fd
 * and a file in <storage>/tmp: without a cap and a reaper, one 60-byte
 * datagram per unseen hash exhausts the process fd table.  One source host
 * (lws_dht_same_host()) may only have a few of the slots, and a reassembly
 * is reaped when it stops making progress, or at the latest a fixed time
 * after it started, whatever the sender keeps sending: the object is at most
 * 128KiB.
 */
#define LWS_DHT_DNSSEC_MAX_FRAGMENTS		64
#define LWS_DHT_DNSSEC_MAX_FRAGMENTS_PER_SRC	4
#define LWS_DHT_DNSSEC_FRAGMENT_STALE_SECS	60
#define LWS_DHT_DNSSEC_FRAGMENT_MAX_SECS	180

/*
 * The zones auth-dns serves, that it subscribes to through our ops: a
 * subscription is never freed until the vhost goes away, so cap how many can
 * accumulate.
 */
#define LWS_DHT_DNSSEC_MAX_SUBSCRIBED	256

/*
 * The sponge.  A node also keeps copies of zones it does not serve, that it
 * hears of from a NOTIFY, while it has room: up to "dht-sponge-max-kb" of them
 * (0 for none), and only while the filesystem the store is on has more than
 * "dht-sponge-min-free-pct" free.  A copy is served to GETs and announced to
 * our routing table like any other, so a node can bridge a zone to parts of
 * the DHT that would not otherwise find a copy of it.  A copy is kept fresh by
 * the NOTIFYs of the holder we fetched it from, as a subscription is, and when
 * the sponge is over either limit, the copies stored longest ago are evicted
 * first.  The zones auth-dns serves are not counted, nor ever evicted.
 *
 * A NOTIFY's source is not verified, so a sponge fetch only asks the node
 * that sent it, which says it just took the zone: a forged NOTIFY costs one
 * GET to the address it claims, and only that host may answer it.  What it
 * sends is validated like any other zone.
 */
#define LWS_DHT_DNSSEC_SPONGE_MAX_KB_DEF	(64 * 1024)
#define LWS_DHT_DNSSEC_SPONGE_MIN_FREE_PCT_DEF	10
/* zones the sponge tracks for NOTIFYs; more may be held in storage */
#define LWS_DHT_DNSSEC_MAX_SPONGE		256
/* new zones are taken in this many at once, then one each ..._INTAKE_US */
#define LWS_DHT_DNSSEC_SPONGE_INTAKE_BURST	16
#define LWS_DHT_DNSSEC_SPONGE_INTAKE_US		LWS_US_PER_SEC
#define LWS_DHT_DNSSEC_SPONGE_SWEEP_US		(600 * LWS_US_PER_SEC)
/* the first sweep waits for auth-dns to say what it serves */
#define LWS_DHT_DNSSEC_SPONGE_FIRST_SWEEP_US	(120 * LWS_US_PER_SEC)
/* a sweep evicts at most this many, and comes back soon if it must */
#define LWS_DHT_DNSSEC_SPONGE_EVICT_MAX		16
/* a zone tracked with no copy taken this long is forgotten */
#define LWS_DHT_DNSSEC_SPONGE_ORPHAN_SECS	600

/*
 * Every host a fetch's GET goes to takes one of the DHT's 64 transport
 * sequencers until it acknowledges, and zone transfers, uploads and serial
 * queries need them too: a fetch asking the whole routing table at once took
 * them all (G-508).  So a fetch asks a few routing table nodes a round, ones
 * no fetch of the zone asked yet, half from each address family first, plus
 * the bootstrap target, and asks the next few only on its retries.  A host
 * the DHT has no sequencer for now (LWS_DHT_SEND_REFUSED, or BUSY) was not
 * asked: it is asked again in an early round, after the DHT's grace for idle
 * sessions has had a chance to free some, a few times at most.  An early
 * round only asks what is left of its full round's budget, so however many
 * sends are refused, the full rounds together ask no more nodes than
 * LWS_DHT_DNSSEC_FETCH_MAX_ASKED has room for (G-534).
 *
 * The hosts a fetch asked are the only ones whose RSP may open its transfer.
 *
 * A node that never took a zone has no high-water mark to refuse an old
 * version with, and it used to take the version of whichever asked host
 * answered first, any version still in date (G-532).  So up to
 * LWS_DHT_DNSSEC_FETCH_CANDIDATES of the hosts asked may each transfer the
 * zone at once, and while there is no mark, a version whose signature is
 * confirmed is held until that many are, or LWS_DHT_DNSSEC_FETCH_COLLECT_US
 * after the first was, and then the newest of them is taken, by serial (RFC
 * 1982), then signing time.  When the zone's SOA could be had from the DNS,
 * validated, nothing older than the serial published there is taken either.
 */
#define LWS_DHT_DNSSEC_FETCH_CANDIDATES		3
#if !defined(LWS_DHT_DNSSEC_FETCH_COLLECT_US)
#define LWS_DHT_DNSSEC_FETCH_COLLECT_US		(3 * LWS_US_PER_SEC)
#endif
#define LWS_DHT_DNSSEC_FETCH_FANOUT		8
#define LWS_DHT_DNSSEC_FETCH_RETRIES		3
#define LWS_DHT_DNSSEC_FETCH_RETRY_US		(15 * LWS_US_PER_SEC)
#define LWS_DHT_DNSSEC_FETCH_REFUSED_US		(4 * LWS_US_PER_SEC)
#define LWS_DHT_DNSSEC_FETCH_EARLY_MAX		4
#define LWS_DHT_DNSSEC_FETCH_MAX_ASKED		((LWS_DHT_DNSSEC_FETCH_RETRIES + 1) * \
						 (LWS_DHT_DNSSEC_FETCH_FANOUT + 1))

struct lws_dht_dnssec_fetch_req {
	lws_dll2_t			list;
	char				domain[256];
	char				cache_dir[512];
	lws_dht_dnssec_fetch_cb_t	cb;
	void				*opaque;
	char				target_hash[65];
	struct vhd_dht_dnssec		*vhd;
	int				retries;
	lws_sorted_usec_list_t		sul_timeout;
	lws_usec_t			next_retry; /* after any early rounds */
	lws_sockaddr46			asked[LWS_DHT_DNSSEC_FETCH_MAX_ASKED];
	uint8_t				asked_count;
	uint8_t				target_due; /* ask the target this round */
	uint8_t				early_rounds;
	/* routing table nodes the full round and its early ones may yet ask */
	uint8_t				round_left;
	/* the zone's SOA serial in the DNS, DNSSEC-validated, if it was had */
	uint32_t			dns_serial;
	uint8_t				dns_serial_valid;
	/* a sponge fetch asks only this node, the one that notified us */
	lws_sockaddr46			only;
	uint8_t				only_set;
	/* ours, not one asked for through the ops by eg, auth-dns */
	uint8_t				internal;
};

enum {
	DHT_DNSSEC_SWEEP_OLDER = 1,	/* we hold a newer serial */
	DHT_DNSSEC_SWEEP_SAME,		/* we hold this serial, at held */
};

struct lws_dir_args {
	const char *prefix;
	const char *dirpath;
	uint64_t new_serial;
	int is_outdated;
	char held[256];
};

/*
 * A stored zone payload is named <hash>_<ttl expiry>_<sig expiry>_<serial>
 * .payload.  Returns 0 with its RRSIG expiry, or nonzero for a name without
 * those fields.
 */

static int
dht_dnssec_payload_sig_expiry(const char *name, uint64_t *sig_expiry)
{
	size_t nl = strlen(name);
	const char *p;
	int uscore = 0;

	*sig_expiry = 0;

	if (nl <= 9 || strcmp(name + nl - 8, ".payload"))
		return 1;

	for (p = name + nl - 9; p > name; p--)
		if (*p == '_' && ++uscore == 2)
			*sig_expiry = strtoull(p + 1, NULL, 10);

	return uscore < 3;
}

static int
dht_dnssec_sweep_old_payload_cb(const char *dirpath, void *user, struct lws_dir_entry *lde)
{
	struct lws_dir_args *a = (struct lws_dir_args *)user;
	size_t pl = strlen(a->prefix);
	size_t nl = strlen(lde->name);
	if (nl > pl && !strncmp(lde->name, a->prefix, pl) && lde->name[pl] == '_' && nl > 8 && !strcmp(&lde->name[nl-8], ".payload")) {
		/* parse serial from name: hash_ttl_sig_serial.payload */
		char *p = (char *)lde->name + (nl - 9); /* before .payload */
		while (p > lde->name && *(p - 1) != '_') p--;
		if (p > lde->name) {
			uint64_t old_serial = strtoull(p, NULL, 10);
			if ((int32_t)((uint32_t)a->new_serial - (uint32_t)old_serial) < 0) {
				lwsl_notice("%s: Replay detected (new %u < old %u)\n", __func__, (uint32_t)a->new_serial, (uint32_t)old_serial);
				a->is_outdated = DHT_DNSSEC_SWEEP_OLDER;
				return 0;
			} else if (a->new_serial == old_serial) {
				lwsl_notice("%s: Valid zone already cached (new %u == old %u)\n", __func__, (uint32_t)a->new_serial, (uint32_t)old_serial);
				a->is_outdated = DHT_DNSSEC_SWEEP_SAME;
				lws_snprintf(a->held, sizeof(a->held), "%s/%s",
					     dirpath, lde->name);
				return 0;
			}
		}
		char upath[1024];
		/* a truncated path names something else: never unlink it */
		if (lws_snprintf(upath, sizeof(upath), "%s/%s", dirpath,
				 lde->name) >= (int)sizeof(upath))
			return 0;
		unlink(upath);
		lwsl_notice("%s: unlinked old payload %s\n", __func__, upath);
	}
	return 0;
}

/* RFC1982 serial number arithmetic: is a later than b? */

static int
dht_dnssec_serial_gt(uint32_t a, uint32_t b)
{
	return a != b && (int32_t)(a - b) > 0;
}

/*
 * The newest version of a zone we ever accepted, its high-water mark (G-505).
 *
 * The check against our own copy on disk only stops a replay while we still
 * have one: a node that never had the zone, or whose copy was swept, took
 * whichever validly signed version reached it first.  So the serial and
 * signing time (the latest inception of an RRSIG over the SOA) of the newest
 * version we accepted are kept in their own file next to the zone,
 * <hash>.hwm, which outlives the zone's payload, and no version older than it
 * in either is taken again.  It is kept until a week after that version's
 * RRSIGs expired: by then any older version, signed for no longer a period,
 * has expired too and is refused for that.
 *
 * The file is ours, but it is read like anything else from disk: exactly
 * DHT_DNSSEC_HWM_LEN bytes.  Only a mark that is not there (ENOENT) means we
 * never took the zone: one we can't open or read, or of the wrong size,
 * might be holding back a replay, so it fails closed (G-533).  It refuses
 * every version of the zone, is not overwritten, and is not swept, until
 * the operator removes it.  It is written to <hash>.hwm.tmp, synced, and
 * renamed over the mark, so a crash leaves the old mark or the new one,
 * never a short one.
 */

struct dht_dnssec_hwm {
	uint32_t		serial;
	uint64_t		inception;
	uint64_t		expiry;
};

#define DHT_DNSSEC_HWM_LEN		(4 + 8 + 8)
#define DHT_DNSSEC_HWM_KEEP_SECS	(7 * 24 * 3600)
/* a <hash>.hwm.tmp older than this was left by a crash */
#define DHT_DNSSEC_HWM_TMP_STALE_SECS	60

static int
dht_dnssec_hwm_path(const char *storage_path, const char *hash, char *path,
		    size_t len)
{
	return lws_snprintf(path, len, "%s/%.2s/%.2s/%s.hwm", storage_path,
			    hash, hash + 2, hash) >= (int)len;
}

enum {
	DHT_DNSSEC_HWM_UNREADABLE	= -1,
	DHT_DNSSEC_HWM_OK		= 0,
	DHT_DNSSEC_HWM_NONE		= 1,	/* never took the zone */
};

static int
dht_dnssec_hwm_read_path(const char *path, struct dht_dnssec_hwm *hwm)
{
	uint8_t b[DHT_DNSSEC_HWM_LEN + 1];
	ssize_t n;
	int fd;

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		if (errno == ENOENT)
			return DHT_DNSSEC_HWM_NONE;

		lwsl_err("%s: unable to open high-water mark %s, errno %d\n",
			 __func__, path, errno);

		return DHT_DNSSEC_HWM_UNREADABLE;
	}
	n = read(fd, b, sizeof(b));
	close(fd);
	if (n != DHT_DNSSEC_HWM_LEN) {
		lwsl_err("%s: high-water mark %s unreadable (%d bytes): the "
			 "zone is refused until it is removed\n", __func__,
			 path, (int)n);

		return DHT_DNSSEC_HWM_UNREADABLE;
	}

	hwm->serial	= lws_ser_ru32be(b);
	hwm->inception	= lws_ser_ru64be(b + 4);
	hwm->expiry	= lws_ser_ru64be(b + 12);

	return DHT_DNSSEC_HWM_OK;
}

/*
 * DHT_DNSSEC_HWM_OK and the zone's high-water mark, DHT_DNSSEC_HWM_NONE if we
 * never took it, or DHT_DNSSEC_HWM_UNREADABLE
 */

static int
dht_dnssec_hwm_read(const char *storage_path, const char *hash,
		    struct dht_dnssec_hwm *hwm)
{
	char path[512];

	if (dht_dnssec_hwm_path(storage_path, hash, path, sizeof(path)))
		return DHT_DNSSEC_HWM_UNREADABLE;

	return dht_dnssec_hwm_read_path(path, hwm);
}

/*
 * May a version with this serial and signing time be taken, after the
 * newest one we took?  The same version again may (eg, after its payload was
 * swept), but nothing older in serial, or signed before it.
 */

static int
dht_dnssec_hwm_admits(const struct dht_dnssec_hwm *seen, uint32_t serial,
		      uint64_t inception)
{
	if (inception < seen->inception)
		return 0;

	return serial == seen->serial || dht_dnssec_serial_gt(serial,
							      seen->serial);
}

/*
 * Is the version zv of the zone stored under hash older than one we took, or
 * can't we tell?  seen is zeroed unless the mark was read.
 */

static int
dht_dnssec_hwm_refuses(const char *storage_path, const char *hash,
		       const struct lws_auth_dns_zone_validity *zv,
		       struct dht_dnssec_hwm *seen)
{
	memset(seen, 0, sizeof(*seen));

	switch (dht_dnssec_hwm_read(storage_path, hash, seen)) {
	case DHT_DNSSEC_HWM_NONE:
		return 0;
	case DHT_DNSSEC_HWM_OK:
		return !dht_dnssec_hwm_admits(seen, zv->serial,
					      (uint64_t)zv->soa_inception);
	default:
		return 1;
	}
}

/* push what was written to fd to the storage */

static int
dht_dnssec_fsync(int fd)
{
#if defined(WIN32) || defined(_WIN32)
	return _commit(fd);
#else
	return fsync(fd);
#endif
}

/* raise the zone's high-water mark to this version, if it is newer */

static int
dht_dnssec_hwm_update(const char *storage_path, const char *hash,
		      const struct lws_auth_dns_zone_validity *zv)
{
	struct dht_dnssec_hwm seen, nv;
	char path[512], tmp[520];
	uint8_t b[DHT_DNSSEC_HWM_LEN];
	int fd, ok;

	nv.serial	= zv->serial;
	nv.inception	= (uint64_t)zv->soa_inception;
	nv.expiry	= (uint64_t)zv->expiration;

	switch (dht_dnssec_hwm_read(storage_path, hash, &seen)) {
	case DHT_DNSSEC_HWM_NONE:
		break;
	case DHT_DNSSEC_HWM_OK:
		if (!dht_dnssec_serial_gt(nv.serial, seen.serial) &&
		    nv.inception <= seen.inception)
			return 0;
		break;
	default:
		/* a mark we can't read is never replaced by a guess */
		return 1;
	}

	if (dht_dnssec_hwm_path(storage_path, hash, path, sizeof(path)) ||
	    lws_snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
		return 1;

	lws_ser_wu32be(b, nv.serial);
	lws_ser_wu64be(b + 4, nv.inception);
	lws_ser_wu64be(b + 12, nv.expiry);

	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0640);
	if (fd < 0) {
		lwsl_err("%s: unable to create %s, errno %d\n", __func__, tmp,
			 errno);
		return 1;
	}
	/* on the storage before it replaces the old mark */
	ok = write(fd, b, sizeof(b)) == (ssize_t)sizeof(b) &&
	     !dht_dnssec_fsync(fd);
	close(fd);

	if (!ok || rename(tmp, path)) {
		lwsl_err("%s: unable to record %s\n", __func__, path);
		unlink(tmp);
		return 1;
	}

#if !defined(WIN32) && !defined(_WIN32)
	{
		char dir[512], *sl;

		/* ...and the rename too */
		lws_strncpy(dir, path, sizeof(dir));
		sl = strrchr(dir, '/');
		if (sl) {
			*sl = '\0';
			fd = open(dir, O_RDONLY);
			if (fd >= 0) {
				if (fsync(fd))
					lwsl_warn("%s: unable to sync %s, "
						  "errno %d\n", __func__, dir,
						  errno);
				close(fd);
			}
		}
	}
#endif

	return 0;
}

static int
do_fetch_zone(struct lws_context *cx, struct lws_dht_dnssec_fetch_zone_args *args);

static int
dht_dnssec_fetch_zone(struct lws_context *context,
		      struct lws_dht_dnssec_fetch_zone_args *args,
		      const lws_sockaddr46 *only, int internal);

static int
do_notify_peer_outdated(struct lws_vhost *vhost, const char *domain, const lws_sockaddr46 *sa46_peer, uint64_t newer_soa_serial);

static int
do_subscribe_zone(struct lws_vhost *vhost, const char *domain);

static struct vhd_dht_dnssec *
get_dnssec_vhd(struct lws_context *context, struct lws_vhost *preferred_vh);

/*
 * A node serving a zone subscribes to it with the node it fetched it from,
 * so it is told as soon as that node has a new version, rather than when
 * its own copy expires.  The holder forgets a subscriber after an hour, so
 * we renew well inside that, a few at a time since the DHT only keeps a
 * few subscribes awaiting their reply; and we subscribe again whenever a
 * fetch completes, since the zone may have come from another node.
 */
#if !defined(DHT_DNSSEC_RESUBSCRIBE_SECS)
#define DHT_DNSSEC_RESUBSCRIBE_SECS	(20 * 60)
#endif
#define DHT_DNSSEC_RESUBSCRIBE_TICK_US	(10 * LWS_US_PER_SEC)
#define DHT_DNSSEC_RESUBSCRIBE_BATCH	4
/* a domain is fetched at most this often for NOTIFYs... */
#define DHT_DNSSEC_NOTIFY_FETCH_SECS	60
/* ...unless its holder announces a newer serial, but not more than this */
#define DHT_DNSSEC_NOTIFY_FETCH_MIN_SECS 5

static struct lws_dht_dnssec_subscribed_domain *
dht_dnssec_find_sub(struct vhd_dht_dnssec *vhd, const uint8_t *hash,
		    size_t len)
{
	if (len != (size_t)lws_genhash_size(LWS_DHT_STORE_GENHASH))
		return NULL;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->subscribed_domains)) {
		struct lws_dht_dnssec_subscribed_domain *sub =
			lws_container_of(d,
				struct lws_dht_dnssec_subscribed_domain, list);

		if (!memcmp(sub->hash, hash, len))
			return sub;
	} lws_end_foreach_dll(d);

	return NULL;
}

static void
dht_dnssec_sub_subscribe(struct vhd_dht_dnssec *vhd,
			 struct lws_dht_dnssec_subscribed_domain *sub,
			 const struct sockaddr *sa, size_t salen)
{
	uint8_t hbuf[sizeof(lws_dht_hash_t) + LWS_GENHASH_LARGEST];
	lws_dht_hash_t *h = (lws_dht_hash_t *)hbuf;

	if (!vhd->dht || salen > sizeof(sub->holder) ||
	    (sa->sa_family != AF_INET && sa->sa_family != AF_INET6))
		return;

	h->type = LWS_DHT_STORE_HASH_TYPE;
	h->len = (uint8_t)lws_genhash_size(LWS_DHT_STORE_GENHASH);
	memcpy(h->id, sub->hash, h->len);

	memset(&sub->holder, 0, sizeof(sub->holder));
	memcpy(&sub->holder, sa, salen);
	sub->subscribed = time(NULL);

	lwsl_notice("%s: subscribing to %s\n", __func__, sub->domain);
	lws_dht_send_subscribe(vhd->dht, sa, salen, h, 0, 0);
}

/* is from the endpoint sa, address and port? */

static int
dht_dnssec_same_endpoint(const lws_sockaddr46 *sa, const struct sockaddr *from)
{
	uint16_t pf, ps;

	if (!sa->sa4.sin_family || from->sa_family != sa->sa4.sin_family ||
	    lws_sa46_compare_ads(sa, (const lws_sockaddr46 *)from))
		return 0;

	pf = from->sa_family == AF_INET ?
		((const struct sockaddr_in *)from)->sin_port :
		((const struct sockaddr_in6 *)from)->sin6_port;
	ps = sa->sa4.sin_family == AF_INET ? sa->sa4.sin_port :
					     sa->sa6.sin6_port;

	return pf == ps;
}

static int
dht_dnssec_from_holder(const struct lws_dht_dnssec_subscribed_domain *sub,
		       const struct sockaddr *from)
{
	return dht_dnssec_same_endpoint(&sub->holder, from);
}

static void
dht_dnssec_sul_resubscribe_cb(lws_sorted_usec_list_t *sul)
{
	struct vhd_dht_dnssec *vhd = lws_container_of(sul,
				struct vhd_dht_dnssec, sul_resubscribe);
	time_t now = time(NULL);
	int n = 0;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->subscribed_domains)) {
		struct lws_dht_dnssec_subscribed_domain *sub =
			lws_container_of(d,
				struct lws_dht_dnssec_subscribed_domain, list);

		if (n == DHT_DNSSEC_RESUBSCRIBE_BATCH)
			break;
		if (sub->holder.sa4.sin_family &&
		    now - sub->subscribed >= DHT_DNSSEC_RESUBSCRIBE_SECS) {
			dht_dnssec_sub_subscribe(vhd, sub,
					sa46_sockaddr(&sub->holder),
					sa46_socklen(&sub->holder));
			n++;
		}
	} lws_end_foreach_dll(d);

	lws_sul_schedule(vhd->context, 0, &vhd->sul_resubscribe,
			 dht_dnssec_sul_resubscribe_cb,
			 DHT_DNSSEC_RESUBSCRIBE_TICK_US);
}

/*
 * A fetch of ours completed, with a zone we did not have or one we did:
 * either way the node that served it holds it, so subscribe with it
 */

static void
dht_dnssec_frag_subscribe(struct vhd_dht_dnssec *vhd, const char *safe_hash,
			  const struct sockaddr_storage *from, size_t fromlen)
{
	struct lws_dht_dnssec_subscribed_domain *sub;
	uint8_t raw[LWS_GENHASH_LARGEST];
	int n;

	n = lws_hex_to_byte_array(safe_hash, raw, sizeof(raw));
	if (n <= 0)
		return;

	sub = dht_dnssec_find_sub(vhd, raw, (size_t)n);
	if (sub)
		dht_dnssec_sub_subscribe(vhd, sub,
					 (const struct sockaddr *)from, fromlen);
}

static void
dht_dnssec_sul_sub_refetch_cb(lws_sorted_usec_list_t *sul)
{
	struct lws_dht_dnssec_subscribed_domain *sub = lws_container_of(sul,
			struct lws_dht_dnssec_subscribed_domain, sul_refetch);
	struct vhd_dht_dnssec *vhd = sub->vhd;
	struct lws_dht_dnssec_fetch_zone_args args;

	/* a sponge copy is only fetched from its holder */
	if (sub->sponge && !sub->holder.sa4.sin_family)
		return;

	lwsl_notice("%s: fetching %s, notified while rate-limited\n",
		    __func__, sub->domain);

	sub->last_notify_fetch = time(NULL);

	memset(&args, 0, sizeof(args));
	args.vhost = vhd->vhost;
	args.domain = sub->domain;
	args.force_network = 1;

	dht_dnssec_fetch_zone(vhd->context, &args,
			      sub->sponge ? &sub->holder : NULL, 1);
}

/*
 * Only the nodes the DHT holds as good are told of a new zone: say what it
 * holds about each node, so a missing one can be seen and explained
 */

#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
static int
dht_dnssec_log_node_cb(void *user, const lws_dht_node_info_t *ni)
{
	char ads[64], id[16], heard[24], replied[24];
	uint16_t port = ni->sa->sa_family == AF_INET ?
			((const struct sockaddr_in *)ni->sa)->sin_port :
			((const struct sockaddr_in6 *)ni->sa)->sin6_port;

	lws_sa46_write_numeric_address((lws_sockaddr46 *)ni->sa, ads,
				       sizeof(ads));
	lws_hex_from_byte_array(ni->id->id, ni->id->len < 6 ? ni->id->len : 6,
				id, sizeof(id));
	if (ni->heard < 0)
		lws_strncpy(heard, "never", sizeof(heard));
	else
		lws_snprintf(heard, sizeof(heard), "%lds ago", ni->heard);
	if (ni->replied < 0)
		lws_strncpy(replied, "never", sizeof(replied));
	else
		lws_snprintf(replied, sizeof(replied), "%lds ago", ni->replied);

	lwsl_notice("%s:   %s:%u id %s.. %s, heard %s, replied %s, "
		    "%d unanswered, bep42 %s\n", __func__, ads, ntohs(port),
		    id, ni->good ? "good" : "NOT good", heard, replied,
		    ni->pinged, ni->bep42_ok ? "ok" : "no");

	return 0;
}
#endif

static void
dht_dnssec_broadcast_notify(struct vhd_dht_dnssec *vhd, const char *domain, uint64_t soa_serial)
{
	struct sockaddr_in sin[128];
	struct sockaddr_in6 sin6[128];
	int num_v4 = 128, num_v6 = 128, i;

	if (!vhd->dht) return;

	/* Send an unsolicited EVENT_NOTIFY to all known DHT participants to immediately propagate new zonefiles */
	lws_dht_get_nodes(vhd->dht, sin, &num_v4, sin6, &num_v6);

	lwsl_user("%s: Broadcasting SOA %llu for %s to %d IPv4 and %d IPv6 peers\n",
		  __func__, (unsigned long long)soa_serial, domain, num_v4, num_v6);

#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
	lwsl_notice("%s: routing table (only good nodes are told):\n", __func__);
	lws_dht_foreach_node(vhd->dht, AF_INET, dht_dnssec_log_node_cb, NULL);
#if defined(LWS_WITH_IPV6)
	lws_dht_foreach_node(vhd->dht, AF_INET6, dht_dnssec_log_node_cb, NULL);
#endif
#endif

	for (i = 0; i < num_v4; i++) {
		lws_sockaddr46 sa;
		char ip[64];
		memset(&sa, 0, sizeof(sa));
		sa.sa4.sin_family = AF_INET;
		sa.sa4.sin_addr = sin[i].sin_addr;
		sa.sa4.sin_port = sin[i].sin_port;
		lws_sa46_write_numeric_address(&sa, ip, sizeof(ip));
		lwsl_notice("%s: Broadast NOTIFY to %s:%u\n", __func__, ip, ntohs(sa.sa4.sin_port));
		do_notify_peer_outdated(vhd->vhost, domain, &sa, soa_serial);
	}
#if defined(LWS_WITH_IPV6)
	for (i = 0; i < num_v6; i++) {
		lws_sockaddr46 sa;
		char ip[64];
		memset(&sa, 0, sizeof(sa));
		sa.sa6.sin6_family = AF_INET6;
		sa.sa6.sin6_addr = sin6[i].sin6_addr;
		sa.sa6.sin6_port = sin6[i].sin6_port;
		lws_sa46_write_numeric_address(&sa, ip, sizeof(ip));
		lwsl_notice("%s: Broadast NOTIFY to %s:%u\n", __func__, ip, ntohs(sa.sa6.sin6_port));
		do_notify_peer_outdated(vhd->vhost, domain, &sa, soa_serial);
	}
#endif
}

struct lws_dht_dnssec_domain;

/* Represents a single ACME temporary zone string for a given domain */
struct lws_dht_dnssec_temp_record {
	lws_dll2_t				list;
	struct lws_dht_dnssec_domain		*domain;
	lws_sorted_usec_list_t			sul_ttl;
	char					*zone_str;
};

/* Represents a domain that has one or more temporary ACME strings active */
struct lws_dht_dnssec_domain {
	lws_dll2_t				list;
	struct vhd_dht_dnssec			*vhd;
	lws_dll2_owner_t			owner_temp_records;
	char					domain_name[128];
	uint8_t					hash[32];
	time_t					last_notify_fetch;
	uint64_t				last_notify_soa;
};

/* --- Helpers --- */

typedef enum {
	LWS_ADNS_DSA_RSA_MD5			= 1,  /* RFC 2537 */
	LWS_ADNS_DSA_DH				= 2,  /* RFC 2539 */
	LWS_ADNS_DSA_DSA			= 3,  /* RFC 2536 */
	LWS_ADNS_DSA_ECC			= 4,  /* RFC 2536 */
	LWS_ADNS_DSA_RSA_SHA1			= 5,  /* RFC 3110 */
	LWS_ADNS_DSA_DSA_NSEC3_SHA1		= 6,  /* RFC 5155 */
	LWS_ADNS_DSA_RSA_SHA1_NSEC3_SHA1	= 7,  /* RFC 5155 */
	LWS_ADNS_DSA_RSA_SHA256			= 8,  /* RFC 5702 */
	LWS_ADNS_DSA_RSA_SHA512			= 10, /* RFC 5702 */
	LWS_ADNS_DSA_ECC_GOST			= 12, /* RFC 5933 */
	LWS_ADNS_DSA_ECDSAP256SHA256		= 13, /* RFC 6605 */
	LWS_ADNS_DSA_ECDSAP384SHA384		= 14, /* RFC 6605 */
	LWS_ADNS_DSA_ED25519			= 15, /* RFC 8080 */
	LWS_ADNS_DSA_ED448			= 16, /* RFC 8080 */
} lws_dnssec_algo_t;

#define LWS_ADNS_DNSKEY_PROTOCOL_DNSSEC	3

/*
 * A reassembly of our own fetch of hash, from any of its responders,
 * transferring or a candidate, or NULL; of any fetch if hash is NULL
 */

static struct dht_fragment *
dht_dnssec_find_fragment(struct vhd_dht_dnssec *vhd, const char *hash)
{
	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->fragments)) {
		struct dht_fragment *frag = lws_container_of(d, struct dht_fragment, list);
		if (!frag->inbound && (!hash || !strcmp(frag->safe_hash, hash)))
			return frag;
	} lws_end_foreach_dll(d);

	return NULL;
}

/* our fetch's reassembly of hash from the address of from, or NULL */

static struct dht_fragment *
dht_dnssec_find_fetch_fragment(struct vhd_dht_dnssec *vhd, const char *hash,
			       const struct sockaddr *from)
{
	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->fragments)) {
		struct dht_fragment *frag = lws_container_of(d, struct dht_fragment, list);
		if (!frag->inbound && !strcmp(frag->safe_hash, hash) &&
		    !lws_sa46_compare_ads((const lws_sockaddr46 *)&frag->from_sa,
					  (const lws_sockaddr46 *)from))
			return frag;
	} lws_end_foreach_dll(d);

	return NULL;
}

/* how many reassemblies of our fetch of hash there are, besides but */

static int
dht_dnssec_count_fetch_fragments(struct vhd_dht_dnssec *vhd, const char *hash,
				 const struct dht_fragment *but)
{
	int n = 0;

	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->fragments)) {
		struct dht_fragment *frag = lws_container_of(d, struct dht_fragment, list);
		if (frag != but && !frag->inbound &&
		    !strcmp(frag->safe_hash, hash))
			n++;
	} lws_end_foreach_dll(d);

	return n;
}

/*
 * The PUT of hash that from is sending us.  Each sender address has its own
 * reassembly of a hash: the hash is public (SHA256("lws-dnssec-dht-" +
 * domain)), and keyed on it alone, whoever opened one first held it against
 * the real publisher.
 */

static struct dht_fragment *
dht_dnssec_find_put_fragment(struct vhd_dht_dnssec *vhd, const char *hash,
			     const struct sockaddr *from)
{
	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->fragments)) {
		struct dht_fragment *frag = lws_container_of(d, struct dht_fragment, list);
		if (frag->inbound && !strcmp(frag->safe_hash, hash) &&
		    !lws_sa46_compare_ads((const lws_sockaddr46 *)&frag->from_sa,
					  (const lws_sockaddr46 *)from))
			return frag;
	} lws_end_foreach_dll(d);

	return NULL;
}

/*
 * A reassembly failed: our fetches waiting on the same hash fail with it if
 * it was our fetch, and no other responder's transfer of the zone, or version
 * of it waiting to be compared, is left to bring it.  An inbound PUT failing
 * says nothing about them.
 */

static void
dht_dnssec_fragment_fail_fetches(struct dht_fragment *frag)
{
	if (frag->inbound ||
	    dht_dnssec_count_fetch_fragments(frag->vhd, frag->safe_hash, frag))
		return;

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&frag->vhd->fetch_reqs)) {
		struct lws_dht_dnssec_fetch_req *req = lws_container_of(d,
				struct lws_dht_dnssec_fetch_req, list);

		if (!strcmp(req->target_hash, frag->safe_hash)) {
			if (req->cb)
				req->cb(req->opaque, req->domain,
					LWS_DHT_DNSSEC_FETCH_INVALID);
			lws_sul_cancel(&req->sul_timeout);
			lws_dll2_remove(d);
			free(req);
		}
	} lws_end_foreach_dll_safe(d, d1);
}

/*
 * A fragment is handed to lws_async_dns_query() as the `opaque` for the DS
 * lookup (dht_dnssec_ds_cb -> dht_dnssec_dnskey_cb), and the queried name is
 * the $ORIGIN of an unauthenticated payload, so the query can be outstanding
 * for as long as the sender likes.  Meanwhile a NOTIFY, a fetch-request
 * timeout or vhost destruction can free the same fragment.  Every free site
 * must therefore detach any live query first, or the eventual resolver reply
 * dereferences (and frees again) released heap.
 */
static void
dht_dnssec_fragment_free(struct dht_fragment *frag)
{
	if (frag->vhd && frag->vhd->context)
		lws_async_dns_cancel_by_opaque(frag->vhd->context, frag);

	lws_sul_cancel(&frag->sul_stale);
	lws_dll2_remove(&frag->list);
	free(frag);
}

/* drop a reassembly and its temp files, whatever state it is in */

static void
dht_dnssec_fragment_discard(struct dht_fragment *frag)
{
	char path[256];

	if (frag->fd >= 0) {
		close(frag->fd);
		frag->fd = -1;
	}
	if (frag->hash_init_done) {
		lws_genhash_destroy(&frag->ctx, NULL);
		frag->hash_init_done = 0;
	}

	lws_snprintf(path, sizeof(path), "%s/tmp/%s.%08X",
		     frag->vhd->storage_path, frag->safe_hash, frag->temp_token);
	unlink(path);
	lws_snprintf(path, sizeof(path), "%s/tmp/%s.%08X.payload",
		     frag->vhd->storage_path, frag->safe_hash, frag->temp_token);
	unlink(path);

	dht_dnssec_fragment_free(frag);
}

/*
 * Start a fresh fetch of hash: drop our fetch's transfers of it still under
 * way, but not versions of it waiting to be compared, which are complete
 */

static void
dht_dnssec_fetch_fragments_reset(struct vhd_dht_dnssec *vhd, const char *hash)
{
	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhd->fragments)) {
		struct dht_fragment *frag = lws_container_of(d,
					struct dht_fragment, list);

		if (!frag->inbound && !frag->candidate &&
		    !strcmp(frag->safe_hash, hash)) {
			lwsl_notice("%s: dropping fetch transfer of %s\n",
				    __func__, hash);
			dht_dnssec_fragment_discard(frag);
		}
	} lws_end_foreach_dll_safe(d, d1);
}

/*
 * A reassembly that stops making progress must not hold its fd and temp file
 * for the process lifetime.
 */
static void
dht_dnssec_fragment_stale_cb(lws_sorted_usec_list_t *sul)
{
	struct dht_fragment *frag = lws_container_of(sul, struct dht_fragment,
						     sul_stale);
	char path[256];

	lwsl_notice("%s: reaping stalled fragment %s\n", __func__,
		    frag->safe_hash);

	if (frag->fd >= 0) {
		close(frag->fd);
		frag->fd = -1;
	}

	lws_snprintf(path, sizeof(path), "%s/tmp/%s.%08X",
		     frag->vhd->storage_path, frag->safe_hash,
		     frag->temp_token);
	unlink(path);

	if (frag->hash_init_done) {
		lws_genhash_destroy(&frag->ctx, NULL);
		frag->hash_init_done = 0;
	}

	dht_dnssec_fragment_free(frag);
}

/*
 * The reassembly made progress: it may live LWS_DHT_DNSSEC_FRAGMENT_STALE_SECS
 * more, but not past LWS_DHT_DNSSEC_FRAGMENT_MAX_SECS from its start
 */

static void
dht_dnssec_fragment_touch(struct dht_fragment *frag)
{
	lws_usec_t now = lws_now_usecs(),
		   until = now + LWS_DHT_DNSSEC_FRAGMENT_STALE_SECS *
							LWS_US_PER_SEC,
		   end = frag->created + LWS_DHT_DNSSEC_FRAGMENT_MAX_SECS *
							LWS_US_PER_SEC;

	if (until > end)
		until = end;

	lws_sul_schedule(frag->vhd->context, 0, &frag->sul_stale,
			 dht_dnssec_fragment_stale_cb,
			 until > now ? until - now : 1);
}

static struct lws_dht_dnssec_fetch_req *
dht_dnssec_find_fetch_req(struct vhd_dht_dnssec *vhd, const char *hash)
{
	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->fetch_reqs)) {
		struct lws_dht_dnssec_fetch_req *req = lws_container_of(d, struct lws_dht_dnssec_fetch_req, list);
		if (!strcmp(req->target_hash, hash))
			return req;
	} lws_end_foreach_dll(d);

	return NULL;
}

/*
 * Send a fetch's GET to sa, noting the host it went to: only a host one of
 * our GETs for the hash went to may answer it.  The hash is public, so
 * otherwise whoever got an RSP for it to us first, from anywhere, opened
 * (and so owned) our transfer of it ahead of the nodes we asked.  A host,
 * as the DHT counts them (lws_dht_same_host()), not an exact endpoint.
 *
 * Returns what lws_dht_send_data() did with it: unless it was queued, the
 * host was not asked, and is not noted.  A new host is not sent to at all
 * once the list of hosts asked is full: a host taken off it could no longer
 * answer (G-534).
 */

static int
dht_dnssec_fetch_req_send(struct vhd_dht_dnssec *vhd,
			  struct lws_dht_dnssec_fetch_req *req,
			  const struct sockaddr *sa, const char *buf)
{
	size_t salen;
	int n, r;

	switch (sa->sa_family) {
	case AF_INET:
		salen = sizeof(struct sockaddr_in);
		break;
#if defined(LWS_WITH_IPV6)
	case AF_INET6:
		salen = sizeof(struct sockaddr_in6);
		break;
#endif
	default:
		return LWS_DHT_SEND_REFUSED;
	}

	for (n = 0; n < req->asked_count; n++)
		if (lws_dht_same_host((const struct sockaddr *)&req->asked[n],
				      sa))
			break;

	if (n == req->asked_count &&
	    req->asked_count >= LWS_ARRAY_SIZE(req->asked)) {
		lwsl_warn("%s: fetch of %s asked as many hosts as it can\n",
			  __func__, req->domain);

		return LWS_DHT_SEND_REFUSED;
	}

	r = lws_dht_send_data(vhd->dht, sa, buf, strlen(buf));
	if (r != LWS_DHT_SEND_QUEUED || n < req->asked_count)
		return r;

	/* a new host */
	memset(&req->asked[n], 0, sizeof(req->asked[n]));
	memcpy(&req->asked[n], sa, salen);
	req->asked_count++;

	return r;
}

/* did a GET from any fetch of ours for hash go to the host from is? */

static int
dht_dnssec_fetch_asked(struct vhd_dht_dnssec *vhd, const char *hash,
		       const struct sockaddr *from)
{
	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->fetch_reqs)) {
		struct lws_dht_dnssec_fetch_req *req = lws_container_of(d,
				struct lws_dht_dnssec_fetch_req, list);
		int n;

		if (strcmp(req->target_hash, hash))
			continue;

		for (n = 0; n < req->asked_count; n++)
			if (lws_dht_same_host(
				(const struct sockaddr *)&req->asked[n], from))
				return 1;
	} lws_end_foreach_dll(d);

	return 0;
}

static void
dht_dnssec_sul_put_cb(struct lws_sorted_usec_list *sul);

static void
dht_dnssec_sul_get_cb(struct lws_sorted_usec_list *sul);

static void
dht_dnssec_sul_timeout_cb(struct lws_sorted_usec_list *sul);

static void
start_next_dht_upload(struct vhd_dht_dnssec *vhd);

static void
dht_dnssec_upload_finish(struct vhd_dht_dnssec *vhd, int failed);

static int
dht_dnssec_jwk_load_or_gen(struct vhd_dht_dnssec *vhd)
{
	if (!vhd->cli_jwk_path || !*vhd->cli_jwk_path)
		vhd->cli_jwk_path = "dht.jwk";

	if (!lws_jwk_load(&vhd->jwk, vhd->cli_jwk_path, NULL, NULL)) {
		lwsl_vhost_info(vhd->vhost, "Loaded JWK from %s\n", vhd->cli_jwk_path);
		return 0;
	}

	lwsl_notice("Generating new EC JWK to %s\n", vhd->cli_jwk_path);
	if (lws_jwk_generate(vhd->context, &vhd->jwk, LWS_GENCRYPTO_KTY_EC, 256, "P-256")) {
		lwsl_err("JWK generation failed\n");
		return 1;
	}

	if (lws_jwk_save(&vhd->jwk, vhd->cli_jwk_path)) {
		lwsl_err("Unable to save JWK to %s\n", vhd->cli_jwk_path);
		return 1;
	}

	return 0;
}

/*
 * Locate the "jwk" member of a flat JOSE header object, and set *jwk_len
 * to the exact length of its { ... } value.  The scan is string- and
 * nesting-aware: a "jwk" that only appears inside another member's
 * string, a jwk member whose value is not an object, or an unterminated
 * object are all not a match.  Returns the address of the value's '{',
 * or NULL.
 *
 * The header is not assumed to be NUL-terminated; everything is bounded
 * by len, and the exact bounds are what get handed to lws_jwk_import(),
 * so no member that follows the jwk object is offered to the key parser.
 */

static const char *
jose_jwk_object(const char *h, size_t len, size_t *jwk_len)
{
	size_t i = 0, depth;
	int in_str = 0, esc = 0, want_key, jwk_key = 0;

	while (i < len && (h[i] == ' ' || h[i] == '\t' ||
			   h[i] == '\r' || h[i] == '\n'))
		i++;
	if (i >= len || h[i] != '{')
		return NULL;

	i++;
	depth = 1;
	want_key = 1;

	while (i < len) {
		char c = h[i];

		if (in_str) {
			if (esc)
				esc = 0;
			else if (c == '\\')
				esc = 1;
			else if (c == '"')
				in_str = 0;
			i++;
			continue;
		}

		switch (c) {
		case '"':
			/* a string in name position at the top level of the
			 * header is a member name; anything else is a value
			 */
			if (depth == 1 && want_key) {
				jwk_key = len - i >= 5 &&
					  h[i + 1] == 'j' && h[i + 2] == 'w' &&
					  h[i + 3] == 'k' && h[i + 4] == '"';
				want_key = 0;
			} else
				jwk_key = 0;
			in_str = 1;
			i++;
			break;

		case '{':
			if (depth == 1 && jwk_key) {
				/* the jwk member's value: find its matching
				 * close brace, respecting nested strings */
				size_t start = i, d = 0;
				int is = 0, ie = 0;

				for (; i < len; i++) {
					char cc = h[i];

					if (is) {
						if (ie)
							ie = 0;
						else if (cc == '\\')
							ie = 1;
						else if (cc == '"')
							is = 0;
						continue;
					}
					if (cc == '"') {
						is = 1;
						continue;
					}
					if (cc == '{')
						d++;
					if (cc == '}' && !--d) {
						*jwk_len = i + 1 - start;
						return &h[start];
					}
				}

				return NULL; /* unterminated object */
			}
			depth++;
			i++;
			break;

		case '}':
			if (!--depth)
				return NULL; /* end of header, no jwk */
			i++;
			break;

		case ',':
			if (depth == 1)
				want_key = 1;
			i++;
			break;

		default:
			i++;
			break;
		}
	}

	return NULL;
}

/*
 * A JWS payload whose signature was just confirmed against \p domain's keys:
 * the zone auth-dns will install and serve as \p domain.  Which domain was
 * chosen to look the keys up for came from a bounded scan of the payload
 * while it was still unauthenticated; the zone's identity is decided here,
 * with the parser that will serve it, and has to be exactly \p domain: one
 * $ORIGIN, that one, and nothing outside it.  Otherwise a zone signed by the
 * owner of one domain is installed as another (G-117).
 *
 * It also has to be in date.  Nothing else bounds a zone object in time: the
 * JWS has no time in it, and the key it is signed with (the KSK the DS names)
 * lives for years, so every version the owner ever published would verify
 * forever.  The zone's own RRSIGs do carry the signing time and a validity
 * period, under the JWS signature, so a zone is only taken while every RRSIG
 * in it is inside its period, and it must have an RRSIG over its SOA, whose
 * inception says when it was signed (G-505).
 *
 * Returns 0 with the zone's serial and signing times in \p zv and its default
 * TTL, or nonzero if the payload is refused.
 */
static int
dht_dnssec_payload_check(const char *path, const char *domain,
			 struct lws_auth_dns_zone_validity *zv,
			 time_t *default_ttl)
{
	struct auth_dns_zone z;
	struct stat st;
	char *buf = NULL;
	int fd, ret = 1, r;

	memset(zv, 0, sizeof(*zv));
	*default_ttl = 3600;
	memset(&z, 0, sizeof(z));

	fd = open(path, O_RDONLY);
	if (fd < 0)
		return 1;

	if (fstat(fd, &st) || st.st_size <= 0 || st.st_size >= 1024 * 1024)
		goto bail;

	buf = malloc((size_t)st.st_size + 1);
	if (!buf || read(fd, buf, (size_t)st.st_size) != st.st_size)
		goto bail;
	buf[st.st_size] = '\0';

	if (lws_auth_dns_parse_zone_buf(buf, (size_t)st.st_size, &z)) {
		lwsl_err("%s: %s: zone does not parse\n", __func__, domain);
		goto bail;
	}

	if (lws_auth_dns_zone_check_origin(&z, domain)) {
		lwsl_warn("%s: refusing zone signed for %s that is not "
			  "exactly that zone\n", __func__, domain);
		goto bail;
	}

	if (z.default_ttl[0])
		*default_ttl = (time_t)atoi(z.default_ttl);

	r = lws_auth_dns_zone_validity(&z, time(NULL),
				       LWS_AUTH_DNS_RRSIG_SKEW_SECS, zv);
	if (r) {
		lwsl_warn("%s: refusing zone for %s: %s\n", __func__, domain,
			  r == LWS_AUTH_DNS_ZV_NO_SOA ? "no SOA serial" :
			  r == LWS_AUTH_DNS_ZV_UNSIGNED ? "SOA not signed" :
			  r == LWS_AUTH_DNS_ZV_NOT_YET_VALID ?
					"RRSIG not yet valid" :
					"RRSIG expired");
		goto bail;
	}

	/*
	 * The serial is what the replay check and the cached filename are
	 * built on: a signed zone without one is refused
	 */
	if (!zv->serial) {
		lwsl_err("%s: %s: missing or invalid SOA serial\n", __func__,
			 domain);
		goto bail;
	}

	ret = 0;

bail:
	lws_auth_dns_free_zone(&z);
	free(buf);
	close(fd);

	return ret;
}

/*
 * Our fetches of safe_hash are done: the zone is in storage, its payload at
 * payload_path
 */

static void
dht_dnssec_fetches_ok(struct vhd_dht_dnssec *vhd, const char *safe_hash,
		      const char *payload_path)
{
	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&vhd->fetch_reqs)) {
		struct lws_dht_dnssec_fetch_req *req = lws_container_of(d, struct lws_dht_dnssec_fetch_req, list);
		if (!strcmp(req->target_hash, safe_hash)) {
			if (req->cache_dir[0]) {
				char cpath[1024];
				lws_snprintf(cpath, sizeof(cpath), "%s/%s.zone", req->cache_dir, req->domain);
				int fpin = open(payload_path, O_RDONLY);
				if (fpin >= 0) {
					if (mkdir(req->cache_dir, 0770) < 0 && errno != EEXIST)
						lwsl_err("%s: Failed to create cache directory %s\n", __func__, req->cache_dir);
					int fpout = open(cpath, O_WRONLY | O_CREAT | O_TRUNC, 0640);
					if (fpout >= 0) {
						char cbuf[4096];
						ssize_t cn;
						while ((cn = read(fpin, cbuf, sizeof(cbuf))) > 0)
							if (write(fpout, cbuf, (size_t)cn) < 0) break;
						close(fpout);
						lwsl_user("%s: Copied fetched zone to cache %s\n", __func__, cpath);
					} else {
						lwsl_err("%s: Failed to open %s for caching\n", __func__, cpath);
					}
					close(fpin);
				}
			}

			if (req->cb)
				req->cb(req->opaque, req->domain,
					LWS_DHT_DNSSEC_FETCH_OK);

			lws_sul_cancel(&req->sul_timeout);
			lws_dll2_remove(d);
			free(req);
		}
	} lws_end_foreach_dll_safe(d, d1);
}

/* what became of a zone whose signature was confirmed */

enum dht_dnssec_taken {
	DHT_DNSSEC_REFUSED,	/* not taken: the sender gets an ERR */
	DHT_DNSSEC_STORED,	/* a new version, stored and announced */
	DHT_DNSSEC_HELD,	/* the version we hold already */
	DHT_DNSSEC_CANDIDATE,	/* kept, to compare with others' (G-532) */
};

static void
dht_dnssec_collect_cb(lws_sorted_usec_list_t *sul);

/*
 * The newest SOA serial the DNS publishes for the zone our fetches of hash
 * are for, if one of them could get it validated (dht_dnssec_soa_cb())
 */

static int
dht_dnssec_dns_serial(struct vhd_dht_dnssec *vhd, const char *hash,
		      uint32_t *serial)
{
	int found = 0;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->fetch_reqs)) {
		struct lws_dht_dnssec_fetch_req *req = lws_container_of(d,
				struct lws_dht_dnssec_fetch_req, list);

		if (!strcmp(req->target_hash, hash) && req->dns_serial_valid &&
		    (!found || dht_dnssec_serial_gt(req->dns_serial, *serial))) {
			*serial = req->dns_serial;
			found = 1;
		}
	} lws_end_foreach_dll(d);

	return found;
}

/*
 * frag's payload, in its temp files, has had its signature confirmed for
 * frag->domain: take it if it is exactly that domain's zone, in date, and no
 * older than what we hold.  Unless it is refused, the sender has had its ACK.
 *
 * Our fetch's version of a zone we never took is not taken yet, but kept, as
 * a candidate, until the newest of those our fetch's responders sent can be
 * chosen (dht_dnssec_collect_decide()).  Nor is a version our fetch brought
 * that is older than the zone's serial in the DNS.
 */

/*
 * Is a zone we took one for auth-dns: one it subscribed to, as it serves it,
 * or one it asked us to fetch?  A sponge copy is not, until it does.
 */

static int
dht_dnssec_for_auth(struct vhd_dht_dnssec *vhd, const char *safe_hash)
{
	struct lws_dht_dnssec_subscribed_domain *sub;
	uint8_t raw[LWS_GENHASH_LARGEST];
	int n;

	n = lws_hex_to_byte_array(safe_hash, raw, sizeof(raw));
	if (n > 0) {
		sub = dht_dnssec_find_sub(vhd, raw, (size_t)n);
		if (sub && !sub->sponge)
			return 1;
	}

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->fetch_reqs)) {
		struct lws_dht_dnssec_fetch_req *req = lws_container_of(d,
				struct lws_dht_dnssec_fetch_req, list);

		if (!req->internal && !strcmp(req->target_hash, safe_hash))
			return 1;
	} lws_end_foreach_dll(d);

	return 0;
}

static void
dht_dnssec_sponge_sweep_cb(lws_sorted_usec_list_t *sul);

static enum dht_dnssec_taken
dht_dnssec_frag_take(struct vhd_dht_dnssec *vhd, struct dht_fragment *frag)
{
	char tmp_path[256], dir1[256], dir2[256], final_path[256];
	char tmp_ppath[256], final_ppath[256];
	lws_snprintf(tmp_path, sizeof(tmp_path), "%s/tmp/%s.%08X", vhd->storage_path, frag->safe_hash, frag->temp_token);
	lws_snprintf(tmp_ppath, sizeof(tmp_ppath), "%s/tmp/%s.%08X.payload", vhd->storage_path, frag->safe_hash, frag->temp_token);

	lws_snprintf(dir1, sizeof(dir1), "%s/%.2s", vhd->storage_path, frag->safe_hash);
	lws_snprintf(dir2, sizeof(dir2), "%s/%.2s/%.2s", vhd->storage_path, frag->safe_hash, frag->safe_hash + 2);
	lws_snprintf(final_path, sizeof(final_path), "%s/%.2s/%.2s/%s", vhd->storage_path, frag->safe_hash, frag->safe_hash + 2, frag->safe_hash);

	/*
	 * The payload is what auth-dns will install and serve as
	 * frag->domain: decide here, with the parser that will serve
	 * it, that it is exactly that zone, and take its serial (what
	 * the replay check and the cached filename are built on) and
	 * expiries from it.  It is refused unless it is signed and in
	 * date, and unless it is at least as new as the newest version
	 * of it we ever took
	 */
	struct lws_auth_dns_zone_validity zv;
	struct dht_dnssec_hwm hwm;
	time_t default_ttl = 3600;
	uint64_t serial;
	time_t sig_expiry;

	if (dht_dnssec_payload_check(tmp_ppath, frag->domain, &zv,
				     &default_ttl))
		return DHT_DNSSEC_REFUSED;

	serial = zv.serial;
	sig_expiry = zv.expiration;

	if (dht_dnssec_hwm_refuses(vhd->storage_path, frag->safe_hash,
				   &zv, &hwm)) {
		/* not struck, for the reasons a replay is not below */
		lwsl_notice("%s: Dropping zone %s serial %u signed %llu: "
			    "older than serial %u signed %llu we took\n",
			    __func__, frag->domain, zv.serial,
			    (unsigned long long)zv.soa_inception,
			    hwm.serial,
			    (unsigned long long)hwm.inception);
		return DHT_DNSSEC_REFUSED;
	}

	if (!frag->inbound) {
		uint32_t published;

		if (dht_dnssec_dns_serial(vhd, frag->safe_hash, &published) &&
		    dht_dnssec_serial_gt(published, zv.serial)) {
			lwsl_notice("%s: Dropping zone %s serial %u: the DNS "
				    "publishes serial %u\n", __func__,
				    frag->domain, zv.serial, published);
			return DHT_DNSSEC_REFUSED;
		}

		if (!frag->collected &&
		    dht_dnssec_hwm_read(vhd->storage_path, frag->safe_hash,
					&hwm) == DHT_DNSSEC_HWM_NONE) {
			/* a zone we never took: compare it with the others */
			frag->candidate		= 1;
			frag->soa_serial	= zv.serial;
			frag->soa_inception	= (uint64_t)zv.soa_inception;
			if (frag->fd >= 0) {
				close(frag->fd);
				frag->fd = -1;
			}
			lws_sul_schedule(vhd->context, 0, &frag->sul_stale,
					 dht_dnssec_collect_cb,
					 LWS_DHT_DNSSEC_FETCH_COLLECT_US);
			lwsl_notice("%s: zone %s serial %u from a host we asked:"
				    " held to compare\n", __func__,
				    frag->domain, zv.serial);

			return DHT_DNSSEC_CANDIDATE;
		}
	}

	time_t ttl_expiry = time(NULL) + default_ttl;

	lws_snprintf(final_ppath, sizeof(final_ppath), "%s/%.2s/%.2s/%s_%llu_%llu_%llu.payload",
		vhd->storage_path, frag->safe_hash, frag->safe_hash + 2, frag->safe_hash,
		(unsigned long long)ttl_expiry, (unsigned long long)sig_expiry, (unsigned long long)serial);

	if (mkdir(dir1, 0770) < 0 && errno != EEXIST)
		lwsl_err("%s: Failed to create %s\n", __func__, dir1);
	if (mkdir(dir2, 0770) < 0 && errno != EEXIST)
		lwsl_err("%s: Failed to create %s\n", __func__, dir2);

	/* Sweep old payload files for this hash before moving the new one in */
	struct lws_dir_args da;
	memset(&da, 0, sizeof(da));
	da.prefix = frag->safe_hash;
	da.dirpath = dir2;
	da.new_serial = serial;
	lws_dir(dir2, &da, dht_dnssec_sweep_old_payload_cb);

	if (da.is_outdated) {
		if (da.is_outdated == DHT_DNSSEC_SWEEP_OLDER) {
			/*
			 * A validly signed but older serial is not struck
			 * either: the source is as unproven as above, and
			 * a genuine old copy of the zone is public, so
			 * replaying one under a forged source would cost
			 * nothing
			 */
			lwsl_notice("%s: Dropping imported zone %s (serial %llu is a replay)\n", __func__, frag->domain, (unsigned long long)serial);

			return DHT_DNSSEC_REFUSED;
		}

		lwsl_notice("%s: zone %s serial %llu is the one we hold\n",
			    __func__, frag->domain, (unsigned long long)serial);
		/* a copy from before the marks were kept */
		dht_dnssec_hwm_update(vhd->storage_path, frag->safe_hash, &zv);
		/*
		 * Nothing new, but a fetch of ours that the node answered
		 * with the zone: it holds it
		 */
		if (dht_dnssec_find_fetch_req(vhd, frag->safe_hash))
			dht_dnssec_frag_subscribe(vhd, frag->safe_hash,
						  &frag->from_sa,
						  frag->from_salen);

		/*
		 * Not a failure: a publisher putting the version we hold, or
		 * a node answering our fetch with it, wants us to hold just
		 * what we hold.  An ERR made the publisher count it a failed
		 * publication and try it again, and again, for as long as it
		 * ran.  So it gets the ACK a new version gets, and our fetches
		 * of it are done.  There is nothing to store or announce.
		 */
		{
			char ack[128];

			lws_dht_msg_gen(ack, sizeof(ack), "ACK", frag->safe_hash,
					frag->last_offset, frag->last_len);
			lws_dht_send_data(frag->dht_ctx,
					  (struct sockaddr *)&frag->from_sa,
					  ack, strlen(ack));
		}

		if (frag->fd >= 0) {
			close(frag->fd);
			frag->fd = -1;
		}
		unlink(tmp_path);
		unlink(tmp_ppath);

		dht_dnssec_fetches_ok(vhd, frag->safe_hash, da.held);

		return DHT_DNSSEC_HELD;
	}

	/*
	 * Only now, with the signature confirmed and the serial known
	 * not to be a replay, does the sender get its ACK, do we
	 * subscribe to the object, and do our own subscribers hear of
	 * it: before, a replayed object was acknowledged and announced
	 * to them before being dropped.
	 */
	{
		char ack[128];
		lws_dht_msg_gen(ack, sizeof(ack), "ACK", frag->safe_hash, frag->last_offset, frag->last_len);
		lws_dht_send_data(frag->dht_ctx, (struct sockaddr *)&frag->from_sa, ack, strlen(ack));
	}

	/* Store it officially / replace older version */
	lwsl_user("%s: Successfully validated %s\n", __func__, frag->safe_hash);

	if (frag->fd >= 0) {
		close(frag->fd);
		frag->fd = -1;
	}

	/* a zone we fetched: hear of its next version from its holder */
	if (dht_dnssec_find_fetch_req(vhd, frag->safe_hash))
		dht_dnssec_frag_subscribe(vhd, frag->safe_hash,
					  &frag->from_sa,
					  frag->from_salen);

	/*
	 * Notify anyone subscribed to this hash BEFORE we rename the
	 * tmp payload, with the new serial and the domain, as our
	 * broadcast NOTIFY does, so they can tell it is news
	 */
	{
		uint8_t raw_hash[32], pl[8 + 256];
		size_t dl = strlen(frag->domain) + 1;
		int k;

		if (dl > sizeof(pl) - 8)
			dl = 0;
		for (k = 0; k < 8; k++)
			pl[k] = (uint8_t)(serial >> (56 - (8 * k)));
		if (dl)
			memcpy(pl + 8, frag->domain, dl);

		/* returns the count of bytes decoded, or -1; 0 never means OK */
		if (lws_hex_to_byte_array(frag->safe_hash, raw_hash,
					  sizeof(raw_hash)) == (int)sizeof(raw_hash)) {
			lws_dht_hash_t *id = lws_dht_hash_create(LWS_DHT_HASH_TYPE_SHA256, 32, raw_hash);
			if (id) {
				lws_dht_notify_subscribers(frag->dht_ctx, id, frag->payload_hash, pl, 8 + dl);
				lws_dht_hash_destroy(&id);
			}
		}
	}


	if (rename(tmp_path, final_path) < 0) {
		lwsl_err("%s: Failed to rename %s to %s (errno %d)\n", __func__, tmp_path, final_path, errno);
		unlink(tmp_path);
		unlink(tmp_ppath);
	} else {
		lwsl_user("%s: Atomically moved validated zone to %s\n", __func__, final_path);
		if (rename(tmp_ppath, final_ppath) < 0) {
			lwsl_err("%s: Failed to rename %s to %s (errno %d)\n", __func__, tmp_ppath, final_ppath, errno);
			unlink(tmp_ppath);
		} else {
			lwsl_user("%s: Atomically moved decoded payload to %s\n", __func__, final_ppath);

			dht_dnssec_hwm_update(vhd->storage_path,
					      frag->safe_hash, &zv);

			if (vhd->auth_cb &&
			    dht_dnssec_for_auth(vhd, frag->safe_hash))
				vhd->auth_cb(vhd->auth_cb_opaque, frag->domain,
					     final_ppath);

			/* it may be the sponge's, and use up its room */
			if (vhd->sponge_max_bytes)
				lws_sul_schedule(vhd->context, 0,
						 &vhd->sul_sponge,
						 dht_dnssec_sponge_sweep_cb,
						 LWS_US_PER_SEC);

			/* Broadcast the newly accepted zone's SOA over the DHT to force peers to update instantly */
			lwsl_user("%s: Broadcasting fresh SOA serial %llu for %s to DHT nodes\n", __func__, (unsigned long long)serial, frag->domain);
			dht_dnssec_broadcast_notify(vhd, frag->domain, serial);

			dht_dnssec_fetches_ok(vhd, frag->safe_hash, final_ppath);
		}
	}
	return DHT_DNSSEC_STORED;
}

/*
 * frag can't be taken: the sender gets an ERR, and our fetches of the zone
 * fail with it unless another responder may yet bring it
 */

static void
dht_dnssec_frag_reject(struct vhd_dht_dnssec *vhd, struct dht_fragment *frag)
{
	char err[256];

	lwsl_user("%s: dropping invalid or refused %s from its sender\n",
		  __func__, frag->safe_hash);

	lws_dht_msg_gen(err, sizeof(err), "ERR", frag->safe_hash,
			frag->last_offset, 0);
	lws_dht_send_data(frag->dht_ctx, (struct sockaddr *)&frag->from_sa,
			  err, strlen(err));

	if (vhd->cb_completion && !vhd->cli_put_file) {
		lwsl_user("%s: Cancelling stalled context via completion cb\n",
			  __func__);
		vhd->cb_completion(vhd->cb_closure, 1);
	}

	dht_dnssec_fragment_fail_fetches(frag);
	dht_dnssec_fragment_discard(frag);
}

static void
dht_dnssec_collect_decide(struct vhd_dht_dnssec *vhd, const char *hash,
			  int force);

/* frag's signature was confirmed: take it, keep it to compare, or drop it */

static void
dht_dnssec_frag_confirmed(struct vhd_dht_dnssec *vhd, struct dht_fragment *frag)
{
	char hash[sizeof(frag->safe_hash)];

	switch (dht_dnssec_frag_take(vhd, frag)) {
	case DHT_DNSSEC_REFUSED:
		dht_dnssec_frag_reject(vhd, frag);
		return;

	case DHT_DNSSEC_CANDIDATE:
		/* its transfer is complete: no chunk of it to ask again for */
		lws_sul_cancel(&vhd->sul_timeout);
		/* it may be the last the comparison was waiting for */
		lws_strncpy(hash, frag->safe_hash, sizeof(hash));
		dht_dnssec_collect_decide(vhd, hash, 0);
		return;

	default:
		break;
	}

	if (vhd->cb_completion && !vhd->cli_put_file)
		vhd->cb_completion(vhd->cb_closure, 0);

	/* The PUT or GET transaction is complete, cancel any pending timeout */
	lws_sul_cancel(&vhd->sul_timeout);

	dht_dnssec_fragment_free(frag);
}

/* is candidate a newer version of the zone than b: its serial, then signing */

static int
dht_dnssec_candidate_newer(const struct dht_fragment *a,
			   const struct dht_fragment *b)
{
	if (a->soa_serial != b->soa_serial)
		return dht_dnssec_serial_gt(a->soa_serial, b->soa_serial);

	return a->soa_inception > b->soa_inception;
}

/*
 * Our fetch's responders' versions of hash, a zone we never took, that are
 * waiting to be compared (G-532): once LWS_DHT_DNSSEC_FETCH_CANDIDATES of
 * them are, or with force, when the wait is over, the newest is taken and
 * the others dropped.  Responders still sending may yet bring a newer one:
 * the mark the newest leaves lets it in, and keeps an older one out.
 */

static void
dht_dnssec_collect_decide(struct vhd_dht_dnssec *vhd, const char *hash,
			  int force)
{
	struct dht_fragment *best = NULL;
	int n = 0;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->fragments)) {
		struct dht_fragment *f = lws_container_of(d,
					struct dht_fragment, list);

		if (f->candidate && !strcmp(f->safe_hash, hash)) {
			n++;
			if (!best || dht_dnssec_candidate_newer(f, best))
				best = f;
		}
	} lws_end_foreach_dll(d);

	if (!best || (!force && n < LWS_DHT_DNSSEC_FETCH_CANDIDATES))
		return;

	lwsl_notice("%s: taking %s serial %u, the newest of %d versions sent\n",
		    __func__, best->domain, best->soa_serial, n);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhd->fragments)) {
		struct dht_fragment *f = lws_container_of(d,
					struct dht_fragment, list);

		if (f != best && f->candidate && !strcmp(f->safe_hash, hash))
			dht_dnssec_fragment_discard(f);
	} lws_end_foreach_dll_safe(d, d1);

	best->candidate = 0;
	best->collected = 1;
	lws_sul_cancel(&best->sul_stale);

	dht_dnssec_frag_confirmed(vhd, best);
}

/* the wait for other responders' versions is over */

static void
dht_dnssec_collect_cb(lws_sorted_usec_list_t *sul)
{
	struct dht_fragment *frag = lws_container_of(sul, struct dht_fragment,
						     sul_stale);
	char hash[sizeof(frag->safe_hash)];

	/* frag may be dropped deciding */
	lws_strncpy(hash, frag->safe_hash, sizeof(hash));
	dht_dnssec_collect_decide(frag->vhd, hash, 1);
}

static struct lws *
dht_dnssec_dnskey_cb(struct lws *wsi, const char *name, const struct addrinfo *data, int m, void *opaque)
{
	struct dht_fragment *frag = (struct dht_fragment *)opaque;
	struct vhd_dht_dnssec *vhd = frag->vhd;
	struct lws_jws_map map;
	char *temp = NULL;
	int temp_len = 0;
	int valid = 0;
	struct lws_jwk jwk;
	char *jws_buf = NULL;
	int fd;
	struct stat st;
	char tmp_path[256];

	memset(&jwk, 0, sizeof(jwk));

	/* Load the JWS payload */
	lws_snprintf(tmp_path, sizeof(tmp_path), "%s/tmp/%s.%08X", vhd->storage_path, frag->safe_hash, frag->temp_token);
	fd = open(tmp_path, O_RDONLY);
	if (fd < 0 || fstat(fd, &st) < 0) {
		if (fd >= 0) close(fd);
		goto drop;
	}

	jws_buf = calloc(1, (size_t)st.st_size + 1);
	if (!jws_buf) {
		close(fd);
		goto drop;
	}

	if (read(fd, jws_buf, (size_t)st.st_size) != st.st_size) {
		free(jws_buf);
		close(fd);
		goto drop;
	}
	close(fd);

	/* Trim trailing whitespace which breaks base64 decoders */
	while (st.st_size > 0 &&
	      (jws_buf[st.st_size - 1] == '\r' ||
	       jws_buf[st.st_size - 1] == '\n' ||
	       jws_buf[st.st_size - 1] == ' ' ||
	       jws_buf[st.st_size - 1] == '\t')) {
		st.st_size--;
		jws_buf[st.st_size] = '\0';
	}

	/* 1. Decode the JWS compact serialization */
	temp_len = (int)st.st_size + 2048; /* Needs enough space for b64 decoding and maps */
	temp = malloc((size_t)temp_len);
	if (!temp) {
		lwsl_notice("DEBUG: malloc failed for temp buffer (size %d)\n", temp_len);
		free(jws_buf);
		goto drop;
	}

	struct lws_jws_map map_b64;
	int h;

	if (lws_jws_b64_compact_map(jws_buf, (int)st.st_size, &map_b64) < 0) {
		lwsl_notice("DEBUG: lws_jws_b64_compact_map failed\n");
		free(temp);
		free(jws_buf);
		goto drop;
	}

	h = lws_jws_compact_decode(jws_buf, (int)st.st_size, &map, &map_b64, temp, &temp_len);
	if (h != 3) {
		lwsl_notice("DEBUG: lws_jws_compact_decode failed, returned %d (!= 3)\n", h);
		free(temp);
		free(jws_buf);
		goto drop;
	}

	/* 2. Extract the embedded JWK from the JOSE header */
	if (!map.buf[LJWS_JOSE] || map.len[LJWS_JOSE] == 0) {
		lwsl_notice("DEBUG: map.buf[LJWS_JOSE] is NULL or length 0\n");
		free(temp);
		free(jws_buf);
		goto drop;
	}

	/*
	 * Extract the embedded JWK from the JOSE header: locate the jwk
	 * member's object exactly and hand lws_jwk_import() just that.
	 * map.buf[LJWS_JOSE] points into jws_buf and is not
	 * NUL-terminated, but lws_jwk_import() takes explicit bounds.
	 */
	{
		const char *jwk_obj;
		size_t jwk_obj_len;

		jwk_obj = jose_jwk_object(map.buf[LJWS_JOSE],
					  (size_t)map.len[LJWS_JOSE],
					  &jwk_obj_len);
		if (jwk_obj) {
			if (lws_jwk_import(&jwk, NULL, NULL, jwk_obj, jwk_obj_len) == 0) {
	if (jwk.kty == LWS_GENCRYPTO_KTY_EC) {
		lwsl_user("%s: Uploaded JWS embedded key uses curve %s. Public key components:\n", __func__, (const char *)jwk.e[LWS_GENCRYPTO_EC_KEYEL_CRV].buf);
		lwsl_hexdump_user(jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].buf, jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].len);
		lwsl_hexdump_user(jwk.e[LWS_GENCRYPTO_EC_KEYEL_Y].buf, jwk.e[LWS_GENCRYPTO_EC_KEYEL_Y].len);
	}
	int ds_hash_test_worked = 0;
	int live_dnskey_authenticated = 0;

	/*
	 * The DS pre-image only covers key
	 * material for EC and RSA; for any
	 * other kty the digest would bind
	 * nothing but name || flags || proto
	 * || algo, so refuse those outright.
	 */
	if (jwk.kty != LWS_GENCRYPTO_KTY_EC &&
	    jwk.kty != LWS_GENCRYPTO_KTY_RSA) {
		lwsl_notice("%s: refusing JWS whose embedded JWK kty %d cannot be bound by a DS\n",
			    __func__, jwk.kty);
				lws_jwk_destroy(&jwk);
				free(temp);
				free(jws_buf);
				goto drop;
			}

			/* 1. Directly perform the "DS Hash Test" against the embedded JWS JWK */
			/* Assume the JWK acts as the KSK (Flags=257) */
			{
				struct lws_genhash_ctx hash_ctx;
				enum lws_genhash_types hashtype;
				uint8_t wire[256];
				uint8_t digest[64];
				int wire_len = 0;

				/* Convert domain name to wire format */
				const char *p = frag->domain;
				uint8_t *w = wire;
				int wire_ok = 1;

				/* bound the output: each label
				 * costs 1 + len, plus the root
				 * label */
				while (*p && wire_ok) {
					const char *dot = strchr(p, '.');
					if (!dot) dot = p + strlen(p);
					int l = (int)(dot - p);

					if (l > 63 || w + 1 + l >=
					    wire + sizeof(wire)) {
						wire_ok = 0;
						break;
					}

					*w++ = (uint8_t)l;
					for (int i = 0; i < l; i++) {
						*w++ = (uint8_t)tolower((unsigned char)p[i]);
					}
					p = dot;
					if (*p == '.') p++;
				}
				if (!wire_ok)
					goto ds_test_done;
				*w++ = 0;
				wire_len = (int)(w - wire);

				if (frag->digest_type == 1) hashtype = LWS_GENHASH_TYPE_SHA1;
				else if (frag->digest_type == 2) hashtype = LWS_GENHASH_TYPE_SHA256;
				else if (frag->digest_type == 4) hashtype = LWS_GENHASH_TYPE_SHA384;
				else hashtype = (enum lws_genhash_types)0;

				if (hashtype != (enum lws_genhash_types)0 && !lws_genhash_init(&hash_ctx, hashtype)) {
					uint8_t flags_proto_algo[4];
					int hash_ok = 1;

					flags_proto_algo[0] = 257 >> 8; /* Flags (KSK) */
					flags_proto_algo[1] = 257 & 0xff;
					flags_proto_algo[2] = 3; /* Protocol */
					flags_proto_algo[3] = frag->algo; /* Algorithm */

					hash_ok = (lws_genhash_update(&hash_ctx, wire, (size_t)wire_len) == 0) &&
						  (lws_genhash_update(&hash_ctx, flags_proto_algo, 4) == 0);

					if (hash_ok) {
						if (jwk.kty == LWS_GENCRYPTO_KTY_EC) {
							hash_ok = (lws_genhash_update(&hash_ctx, jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].buf, jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].len) == 0) &&
								  (lws_genhash_update(&hash_ctx, jwk.e[LWS_GENCRYPTO_EC_KEYEL_Y].buf, jwk.e[LWS_GENCRYPTO_EC_KEYEL_Y].len) == 0);
						} else if (jwk.kty == LWS_GENCRYPTO_KTY_RSA) {
							uint8_t *e_buf = jwk.e[LWS_GENCRYPTO_RSA_KEYEL_E].buf;
							size_t e_len = jwk.e[LWS_GENCRYPTO_RSA_KEYEL_E].len;

							/* Remove leading zero bytes from E if any */
							while (e_len > 1 && *e_buf == 0) {
								e_buf++;
								e_len--;
							}

							if (e_len <= 255) {
								uint8_t el[1];
								el[0] = (uint8_t)e_len;
								hash_ok = (lws_genhash_update(&hash_ctx, el, 1) == 0);
							} else {
								uint8_t el[3];
								el[0] = 0;
								el[1] = (uint8_t)(e_len >> 8);
								el[2] = (uint8_t)(e_len & 0xff);
								hash_ok = (lws_genhash_update(&hash_ctx, el, 3) == 0);
							}

							if (hash_ok)
								hash_ok = (lws_genhash_update(&hash_ctx, e_buf, e_len) == 0);

							uint8_t *n_buf = jwk.e[LWS_GENCRYPTO_RSA_KEYEL_N].buf;
							size_t n_len = jwk.e[LWS_GENCRYPTO_RSA_KEYEL_N].len;

							/* Remove leading zero bytes from N if any */
							while (n_len > 1 && *n_buf == 0) {
								n_buf++;
								n_len--;
							}

							if (hash_ok)
								hash_ok = (lws_genhash_update(&hash_ctx, n_buf, n_len) == 0);
						}
					}

					if (hash_ok) {
						lws_genhash_destroy(&hash_ctx, digest);

						if (frag->ds_digest_len ==
						      lws_genhash_size(hashtype) &&
						    !lws_timingsafe_bcmp(digest, frag->ds_digest,
									 frag->ds_digest_len)) {
							lwsl_user("%s: DS Hash Test matched the Embedded JWS JWK perfectly!\n", __func__);
							ds_hash_test_worked = 1;
						} else {
							lwsl_user("%s: DS Hash Test failed! Computed vs Fetched (%d bytes):\n", __func__, frag->ds_digest_len);
							lwsl_hexdump_user(digest, frag->ds_digest_len);
							lwsl_hexdump_user(frag->ds_digest, frag->ds_digest_len);
						}
					} else {
						lws_genhash_destroy(&hash_ctx, digest);
					}
				}
ds_test_done:
				;
			}

			/* 2. Check live DNSKEYs from authoritative nameserver (if any) */
			if (data) {
				int live_ds_match = 0;
				int live_zsk_match = 0;
				const uint8_t *rr_ptr = (const uint8_t *)data;

				while (rr_ptr) {
					const uint8_t *next = *(const uint8_t * const *)rr_ptr;
					uint16_t type = *(const uint16_t *)(rr_ptr + sizeof(void *));
					uint16_t paylen = *(const uint16_t *)(rr_ptr + sizeof(void *) + sizeof(uint16_t));

					if (type == LWS_ADNS_RECORD_DNSKEY && paylen >= 4) {
						const uint8_t *kn = rr_ptr + sizeof(void *) + 2 * sizeof(uint16_t);
						uint16_t flags = lws_ser_ru16be(&kn[0]);

						/* Compute Keytag for this DNSKEY (RFC 4034 Appendix B) */
						uint32_t ac = 0;
						int i;
						for (i = 0; i < paylen; ++i)
							ac += (i & 1) ? kn[i] : (uint32_t)kn[i] << 8;
						ac += (ac >> 16) & 0xFFFF;
						uint16_t calc_tag = (uint16_t)(ac & 0xFFFF);

						if (calc_tag == frag->key_tag && flags == 257) {
							live_ds_match = 1; /* Simplification: we assume if the network gives us the KSK keytag, it matches the DS */
						}

						/* Check if this live DNSKEY byte-matches our JWS embedded JWK */
						if (jwk.kty == LWS_GENCRYPTO_KTY_EC) {
							const uint8_t *kdata = &kn[4];
							int kdata_len = paylen - 4;
							if (jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].len + jwk.e[LWS_GENCRYPTO_EC_KEYEL_Y].len == (uint32_t)kdata_len) {
								if (memcmp(kdata, jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].buf, jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].len) == 0 &&
									memcmp(kdata + jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].len, jwk.e[LWS_GENCRYPTO_EC_KEYEL_Y].buf, jwk.e[LWS_GENCRYPTO_EC_KEYEL_Y].len) == 0) {
									live_zsk_match = 1;
								}
							}
						} else if (jwk.kty == LWS_GENCRYPTO_KTY_RSA) {
							const uint8_t *kdata = &kn[4];
							int kdata_len = paylen - 4;

							uint32_t e_len_wire = kdata[0];
							int e_offset = 1;
							if (e_len_wire == 0 && kdata_len >= 3) {
								e_len_wire = (uint32_t)((kdata[1] << 8) | kdata[2]);
								e_offset = 3;
							}

							uint8_t *e_buf = jwk.e[LWS_GENCRYPTO_RSA_KEYEL_E].buf;
							size_t e_len = jwk.e[LWS_GENCRYPTO_RSA_KEYEL_E].len;
							while (e_len > 1 && *e_buf == 0) { e_buf++; e_len--; }

							uint8_t *n_buf = jwk.e[LWS_GENCRYPTO_RSA_KEYEL_N].buf;
							size_t n_len = jwk.e[LWS_GENCRYPTO_RSA_KEYEL_N].len;
							while (n_len > 1 && *n_buf == 0) { n_buf++; n_len--; }

							if ((uint32_t)e_len == e_len_wire && kdata_len >= e_offset + (int)e_len_wire && (uint32_t)n_len == (uint32_t)kdata_len - (uint32_t)e_offset - e_len_wire) {
								if (memcmp(kdata + e_offset, e_buf, e_len) == 0 &&
									memcmp(kdata + e_offset + e_len, n_buf, n_len) == 0) {
									live_zsk_match = 1;
								}
							}
						}
					}
					rr_ptr = next;
				}

				if (live_ds_match && live_zsk_match) {
					lwsl_user("%s: Live DNSKEY verification succeeded (KSK matched DS, and ZSK matched JWK)\n", __func__);
					live_dnskey_authenticated = 1;
				}
			}

			if (ds_hash_test_worked || live_dnskey_authenticated) {
				/* Final step: verify the JWS signature. */
				// lwsl_notice("DEBUG: Proceeding to lws_jws_sig_confirm\n");
				if (lws_jws_sig_confirm(&map_b64, &map, &jwk, vhd->context) >= 0) {
					// lwsl_notice("DEBUG: lws_jws_sig_confirm SUCCESS\n");
					valid = 1;

					/* Extract Payload to raw file */
					if (map.buf[LJWS_PYLD]) {
						char tmp_ppath[256];
						int pfd;

						lws_snprintf(tmp_ppath, sizeof(tmp_ppath), "%s/tmp/%s.%08X.payload", vhd->storage_path, frag->safe_hash, frag->temp_token);
						pfd = open(tmp_ppath, O_RDWR | O_CREAT | O_TRUNC, 0660);
						if (pfd >= 0) {
							if (write(pfd, map.buf[LJWS_PYLD], (size_t)map.len[LJWS_PYLD]) != (ssize_t)map.len[LJWS_PYLD]) {
								lwsl_err("%s: Failed to write payload\n", __func__);
							} else {
								struct lws_genhash_ctx pctx;
								if (!lws_genhash_init(&pctx, LWS_GENHASH_TYPE_SHA256)) {
									if (lws_genhash_update(&pctx, map.buf[LJWS_PYLD], (size_t)map.len[LJWS_PYLD]) == 0)
										lws_genhash_destroy(&pctx, frag->payload_hash);
								}
								lwsl_user("SUCCESS: Validated offline zonefile successfully unwrapped locally to %s\n", tmp_ppath);
							}
							close(pfd);
						} else {
							lwsl_err("%s: Failed to open payload extraction path: %s\n", __func__, tmp_ppath);
						}
					}
				} else {
					lwsl_notice("DEBUG: lws_jws_sig_confirm FAILED\n");
				}
			} else {
				lwsl_notice("DEBUG: BOTH ds_hash_test_worked and live_dnskey_authenticated are FALSE\n");
			}
					lws_jwk_destroy(&jwk);
			} else {
				lwsl_notice("DEBUG: Failed to import embedded JWK: lws_jwk_import returned non-zero\n");
			}
		} else {
			lwsl_notice("DEBUG: JWS header has no embedded 'jwk' object\n");
		}
	}

	free(temp);
	free(jws_buf);

	/*
	 * A failed signature does not strike frag->from_sa.  That is the
	 * source address of the datagram that opened the reassembly (or
	 * answered our GET), copied straight off the wire: nothing on the
	 * PUT or RSP path has shown that the host at that address sent, or
	 * can even receive, anything.  The sequencer's "proven" bit is no
	 * help either, since a sequencer for an address already in our
	 * routing table is born proven, and those are exactly the peers a
	 * forged source would name.  Five strikes blacklist the address in
	 * the DHT core for an hour, so striking here let anyone off-path
	 * evict any honest peer, or the bootstrap seed, with five spoofed
	 * datagrams naming a real DNSSEC zone (the same consequence C-156
	 * closed on the NOTIFY path, where the NOTC cookie round trip
	 * supplies the proof there is none of here).  The NOTIFY fetch path
	 * likewise skips the strike when the fetched zone fails validation
	 * and strikes only for a timeout from a cookie-verified notifier.
	 */
	if (!valid) {
		lwsl_notice("%s: Cryptographic verification of JWS failed for domain %s\n", __func__, frag->domain);
		goto drop;
	}

	lwsl_user("%s: DS record successfully validated simulated JWS for %s\n", __func__, frag->domain);

	dht_dnssec_frag_confirmed(vhd, frag);

	return wsi;

drop:
	dht_dnssec_frag_reject(vhd, frag);

	return wsi;
}

/*
 * Find the zone's name in an as-yet unauthenticated zone file: the argument
 * of its $ORIGIN line.  A bounded scan over lines, nothing is parsed; the
 * caller checks the result with lws_dht_valid_domain_name().
 *
 * This only chooses which domain's DS to check the signature against.  The
 * zone's identity is decided after the signature, by the parser that will
 * serve it (dht_dnssec_payload_check()), and has to come out the same.  So
 * a $ORIGIN is recognised here only where that parser recognises one, at
 * the start of a line, and text with more than one is refused outright:
 * each one changes the origin for what follows, and a zone signed for one
 * domain must not carry another's records.
 *
 * Returns 0 and the name (without the trailing dot), 1 if there is no
 * $ORIGIN, or -1 if the text has to be refused.
 */
static int
dht_dnssec_scan_origin(const char *p, size_t len, char *out, size_t olen)
{
	const char *end = p + len;
	int found = 0;

	out[0] = '\0';

	while (p < end) {
		const char *ls = p, *le, *v, *ve;

		while (p < end && *p != '\n')
			p++;
		le = p;
		if (p < end)
			p++;

		if (le - ls < 8 || strncmp(ls, "$ORIGIN", 7) ||
		    (ls[7] != ' ' && ls[7] != '\t'))
			continue;

		if (found++)
			return -1;

		v = ls + 7;
		while (v < le && (*v == ' ' || *v == '\t'))
			v++;
		ve = v;
		while (ve < le && *ve != ' ' && *ve != '\t' &&
		       *ve != '\r' && *ve != ';')
			ve++;
		if (ve > v && ve[-1] == '.')
			ve--;
		if (ve == v || (size_t)(ve - v) >= olen)
			return -1;
		memcpy(out, v, (size_t)(ve - v));
		out[ve - v] = '\0';
	}

	return !found;
}

static struct lws *
dht_dnssec_ds_cb(struct lws *wsi, const char *ads, const struct addrinfo *result, int n, void *opaque)
{
	struct dht_fragment *frag = (struct dht_fragment *)opaque;

	const uint8_t *ds_payload;
	uint16_t ds_paylen = 0;

	lwsl_user("=== %s: ENTERED CALLBACK === n=%d\n", __func__, n);

	if (n < 0 || (n & ~LWS_ADNS_DNSSEC_VALID) != LADNS_RET_FOUND) {
		lwsl_user("%s: DS record query failed for %s (n=%d)\n", __func__, frag->domain, n);
		goto drop;
	}

#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)
	/*
	 * We are about to make this DS digest the sole trust anchor for the
	 * object, so an answer the resolver could not validate is no use:
	 * fail closed.  The query asked with LWS_ADNS_WANT_DNSSEC, so the
	 * resolver validated it down the chain of DS from the root whatever
	 * the context's dnssec mode is; in a build without
	 * LWS_WITH_SYS_ASYNC_DNS_DNSSEC there is no validation to honour at
	 * all.
	 */
	if (!(n & LWS_ADNS_DNSSEC_VALID)) {
		lwsl_warn("%s: refusing DS for %s that did not DNSSEC-validate\n",
			  __func__, frag->domain);
		goto drop;
	}
#endif

	ds_payload = lws_async_dns_get_rr_cache(frag->vhd->context, frag->domain, LWS_ADNS_RECORD_DS, &ds_paylen);
	if (!ds_payload || ds_paylen < 4) {
		lwsl_user("%s: DS record cache absent or invalid payload for %s\n", __func__, frag->domain);
		goto drop;
	}

	{
		uint16_t key_tag = lws_ser_ru16be(&ds_payload[0]);
		uint8_t algo = ds_payload[2];
		uint8_t digest_type = ds_payload[3];

		lwsl_user("%s: Found DS! key_tag=%u, algo=%u, digest_type=%u\n",
			__func__, key_tag, algo, digest_type);

		frag->key_tag = key_tag;
		frag->algo = algo;
		frag->digest_type = digest_type;

		/*
		 * The digest is compared over whatever length the record
		 * happened to carry, so pin the length to the one the
		 * digest_type mandates: otherwise a DS with digest_type 2 and
		 * a 1-byte digest is "matched" over 1 byte, and a longer
		 * digest than the type produces makes the compare run into
		 * the uninitialised tail of the local digest buffer.
		 */
		int dlen = ds_paylen - 4, want;

		switch (digest_type) {
		case 1: /* SHA-1 */
			want = 20;
			break;
		case 2: /* SHA-256 */
			want = 32;
			break;
		case 4: /* SHA-384 */
			want = 48;
			break;
		default:
			lwsl_warn("%s: unsupported DS digest type %u for %s\n",
				  __func__, digest_type, frag->domain);
			goto drop;
		}

		if (dlen != want) {
			lwsl_warn("%s: DS digest for %s is %d bytes, type %u "
				  "requires %d\n", __func__, frag->domain,
				  dlen, digest_type, want);
			goto drop;
		}

		if (dlen > 0 && dlen <= (int)sizeof(frag->ds_digest)) {
			memcpy(frag->ds_digest, &ds_payload[4], (size_t)dlen);
			frag->ds_digest_len = (uint8_t)dlen;
		} else {
			lwsl_user("%s: Invalid DS digest length %d\n", __func__, dlen);
			goto drop;
		}

		if (result) lws_async_dns_freeaddrinfo(&result);
		return dht_dnssec_dnskey_cb(wsi, frag->domain, NULL, 0, frag);
	}

	return wsi;

drop:
	if (frag->fd >= 0) {
		close(frag->fd);
		frag->fd = -1;
	}
	{
		char tmp_path[256];
		lws_snprintf(tmp_path, sizeof(tmp_path), "%s/tmp/%s.%08X", frag->vhd->storage_path, frag->safe_hash, frag->temp_token);
		unlink(tmp_path);
		lwsl_user("%s: Unlinked invalid/rejected temp payload %s\n", __func__, tmp_path);
	}
	{
		char err[256];
		lws_dht_msg_gen(err, sizeof(err), "ERR", frag->safe_hash, frag->last_offset, 0);
		lwsl_user("%s: Sending ERR packet to client: %s\n", __func__, err);
		lws_dht_send_data(frag->dht_ctx, (struct sockaddr *)&frag->from_sa, err, strlen(err));
	}

	if (frag->vhd->cb_completion && !frag->vhd->cli_put_file)
		frag->vhd->cb_completion(frag->vhd->cb_closure, 1);

	dht_dnssec_fragment_fail_fetches(frag);

	dht_dnssec_fragment_free(frag);
	if (result) lws_async_dns_freeaddrinfo(&result);
	return wsi;
}

/*
 * The publisher derives the object key as SHA256("lws-dnssec-dht-" + domain)
 * (dht_dnssec_sul_put_cb()) and every reader locates it that way
 * (do_fetch_zone(), do_subscribe_zone()).  Nothing checked that the key an
 * object arrived under actually belongs to the origin the object claims, so
 * the owner of any one DNSSEC-signed domain could store a validly-signed zone
 * for their own name under another domain's key.
 *
 * DNS names are case-insensitive and the publish path does not normalise
 * case while do_subscribe_zone() does, so accept either spelling.
 */
static int
dht_dnssec_hash_binds_domain(const char *safe_hash, const char *domain)
{
	char domain_str[16 + 256], hex[LWS_GENHASH_LARGEST * 2 + 1];
	uint8_t hash[LWS_GENHASH_LARGEST];
	struct lws_genhash_ctx ctx;
	int pass;
	size_t n;

	for (pass = 0; pass < 2; pass++) {
		lws_snprintf(domain_str, sizeof(domain_str),
			     "lws-dnssec-dht-%s", domain);

		if (pass)
			for (n = 0; domain_str[n]; n++)
				domain_str[n] = (char)tolower(
						(unsigned char)domain_str[n]);

		if (lws_genhash_init(&ctx, LWS_DHT_STORE_GENHASH) ||
		    lws_genhash_update(&ctx, domain_str, strlen(domain_str)) ||
		    lws_genhash_destroy(&ctx, hash))
			return 0;

		lws_hex_from_byte_array(hash,
				lws_genhash_size(LWS_DHT_STORE_GENHASH),
				hex, sizeof(hex));

		if (!strcmp(hex, safe_hash))
			return 1;
	}

	return 0;
}

static int
dht_dnssec_trigger_validation(struct lws_dht_ctx *ctx, struct vhd_dht_dnssec *vhd, struct dht_fragment *frag, const struct sockaddr *from, size_t fromlen)
{
	struct stat st;
	char *buf;

	if (fstat(frag->fd, &st) < 0) return -1;

	/*
	 * Belt and braces on the receive-path offset checks: whatever they
	 * let through, we never allocate or read more than the documented
	 * 131072-byte object cap for an unauthenticated object.
	 */
	if (st.st_size <= 0 || st.st_size > 131072) {
		lwsl_warn("%s: refusing to validate %s of size %lld\n",
			  __func__, frag->safe_hash, (long long)st.st_size);
		return -1;
	}

	buf = malloc((size_t)st.st_size + 1);
	if (!buf) return -1;

	if (lseek(frag->fd, 0, SEEK_SET) < 0 ||
	    read(frag->fd, buf, (size_t)st.st_size) != st.st_size) {
		free(buf);
		return -1;
	}
	buf[st.st_size] = '\0';

	/* Trim trailing whitespace which breaks base64 decoders */
	while (st.st_size > 0 &&
	      (buf[st.st_size - 1] == '\r' ||
	       buf[st.st_size - 1] == '\n' ||
	       buf[st.st_size - 1] == ' ' ||
	       buf[st.st_size - 1] == '\t')) {
		st.st_size--;
		buf[st.st_size] = '\0';
	}

	/* Parse the JSON */
	{
		struct lws_jws_map map_b64, map;
		char *temp;
		int temp_len = (int)st.st_size;
		int h;

		temp = malloc((size_t)st.st_size);
		if (!temp) {
			lwsl_err("%s: Failed to allocate temp buffer for JWS decode\n", __func__);
			free(buf);
			return -1;
		}

		if (lws_jws_b64_compact_map(buf, (int)st.st_size, &map_b64) < 0) {
			lwsl_notice("%s: compact JWS map failed (st.st_size=%zu)\n", __func__, (size_t)st.st_size);
			free(temp);
			free(buf);
			return -1;
		}

		h = lws_jws_compact_decode(buf, (int)st.st_size, &map, &map_b64, temp, &temp_len);

		if (h != 3) {
			lwsl_notice("%s: compact JWS decode failed (h=%d, st.st_size=%zu)\n", __func__, h, (size_t)st.st_size);
			free(temp);
			free(buf);
			return -1;
		}

		lwsl_notice("%s: JWS Decoded: header_len=%u, payload_len=%u, sig_len=%u\n",
			    __func__, map.len[LJWS_JOSE], map.len[LJWS_PYLD], map.len[LJWS_SIG]);

		/*
		 * Nothing in this payload is trusted yet: the signature can only
		 * be confirmed once the zone's DS and DNSKEY have been looked
		 * up, and that needs the zone's name.  So the only thing taken
		 * from the unauthenticated bytes is that name, by a bounded
		 * scan for its $ORIGIN line, checked as a DNS name below.  The
		 * full zone parser, the zone's identity, the SOA serial and the
		 * replay checks run on the payload only after
		 * lws_jws_sig_confirm() has passed (dht_dnssec_dnskey_cb).
		 */
		frag->domain[0] = '\0';
		frag->soa_serial = 0;
		if (dht_dnssec_scan_origin((const char *)map.buf[LJWS_PYLD],
					   map.len[LJWS_PYLD], frag->domain,
					   sizeof(frag->domain)) < 0) {
			lwsl_warn("%s: rejecting object with ambiguous origin\n",
				  __func__);
			free(temp);
			free(buf);
			return -1;
		}

		if (!frag->domain[0]) {
			if (vhd->cli_get_domain) {
				lws_strncpy(frag->domain, vhd->cli_get_domain, sizeof(frag->domain));
			} else {
				lwsl_err("%s: Could not extract authoritative domain from parsed zone\n", __func__);
				free(temp);
				free(buf);
				return -1;
			}
		}

		/*
		 * frag->domain is the $ORIGIN of an unauthenticated payload,
		 * and from here it is used as a DNS query name, encoded into
		 * a wire-format name buffer and broadcast to every peer, so
		 * it has to be a syntactically valid DNS name first.
		 */
		if (!lws_dht_valid_domain_name(frag->domain)) {
			lwsl_warn("%s: rejecting object with malformed origin\n",
				  __func__);
			free(temp);
			free(buf);
			return -1;
		}

		/*
		 * ...and it must be the origin this key belongs to, otherwise
		 * one domain owner can plant a validly-signed zone of their
		 * own in another domain's bucket, where the serial comparison
		 * then treats the genuine zone as a replay and strikes (and
		 * eventually blacklists) the honest publisher.
		 */
		if (!dht_dnssec_hash_binds_domain(frag->safe_hash, frag->domain)) {
			lwsl_warn("%s: rejecting object for %s offered under "
				  "foreign key %s\n", __func__, frag->domain,
				  frag->safe_hash);
			free(temp);
			free(buf);
			return -1;
		}

		lwsl_user("%s: origin %s from unauthenticated payload, starting DS query\n",
			  __func__, frag->domain);

		/* Keep a reference to the vhost context and sender address in frag for the async callback */
		frag->dht_ctx = ctx;
		memcpy(&frag->from_sa, from, fromlen);
		frag->from_salen = fromlen;

		/*
		 * The DS digest is the only trust anchor in this whole
		 * scheme, so set the DO bit and ask the resolver for the
		 * DNSSEC material rather than taking a bare answer.
		 */
		if (lws_async_dns_query(vhd->context, 0, frag->domain,
					(adns_query_type_t)(LWS_ADNS_RECORD_DS |
							LWS_ADNS_WANT_DNSSEC),
					dht_dnssec_ds_cb, NULL, frag, NULL) == LADNS_RET_FAILED) {
			lwsl_err("%s: async dns query failed to start.\n", __func__);
			free(temp);
			free(buf);
			return -1;
		}

		free(temp);
		free(buf);
		return 0;
	}
}

/* --- Verb Handlers --- */

/*
 * F-051 defense-in-depth: the wire hash token is composed into filesystem
 * paths (tmp files, storage install paths), so only accept exactly what the
 * protocol generates: 2 - 128 lowercase hex chars.  The parser in
 * lws_dht_msg_parse() already enforces this; refuse here too before any
 * path composition in case that gate is ever loosened.
 */
static int
dht_dnssec_hash_token_ok(const char *hash)
{
	size_t i, len = strlen(hash);

	if (len < 2 || len > LWS_GENHASH_LARGEST * 2)
		return 0;

	for (i = 0; i < len; i++) {
		char c = hash[i];
		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
			return 0;
	}

	return 1;
}

static int
verb_put_handler(struct vhd_dht_dnssec *vhd, struct lws_dht_verb_dispatch_args *args)
{
	struct lws_dht_ctx *ctx = args->ctx;
	const struct lws_dht_msg *msg = args->msg;
	const struct sockaddr *from = args->from;
	size_t fromlen = args->fromlen;
	struct dht_fragment *frag;
	char path[256];
	int n;

	lwsl_user("%s: PUT [START] %s offset %llu len %llu payload_len %zu\n", __func__, msg->hash, msg->offset, msg->len, msg->payload_len);

	if (!from || !fromlen)
		/*
		 * The dispatcher always gives us the datagram source, and we
		 * need it both to bind the transfer to one peer and to send
		 * the ACK / ERR... a PUT with no peer has nowhere to go
		 */
		return 0;

	if (!dht_dnssec_hash_token_ok(msg->hash)) {
		lwsl_warn("%s: rejecting PUT with malformed hash token\n", __func__);
		return -1;
	}

	/*
	 * DNSSEC PUT Filter:
	 * We only want to handle this PUT if it looks like a JWS zone file.
	 * If this is the first chunk (offset 0), we peek at the payload.
	 * JWS compact serialization starts with a base64url-encoded header.
	 * If the payload is empty (common for initial connection PUT checks),
	 * or it doesn't look like JWS, we PASS it to the generic object store.
	 */
	if (msg->len > 131072) {
		lwsl_user("%s: Rejecting payload exceeding 131072 bytes (declared %llu)\n", __func__, msg->len);
		args->out_precedence = LWS_DHT_VERB_RESULT_PASS;
		return 0;
	}

	if (msg->offset == 0) {
		if (msg->payload_len == 0) {
			lwsl_user("%s: Empty initial payload. Passing to generic object store.\n", __func__);
			args->out_precedence = LWS_DHT_VERB_RESULT_PASS;
			return 0;
		} else {
			const char *p = (const char *)msg->payload;
			if (p[0] != 'e' && p[0] != '{') {
				lwsl_user("%s: Payload does not look like JWS/DNSSEC. Passing to generic object store.\n", __func__);
				args->out_precedence = LWS_DHT_VERB_RESULT_PASS;
				return 0;
			}
		}
	}

	frag = dht_dnssec_find_put_fragment(vhd, msg->hash, from);
	if (!frag) {
		int from_src = 0;

		if (msg->offset != 0) {
			lwsl_user("%s: Rejecting initial chunk for %s with non-zero offset %llu (likely trailing packets from failed/completed transfer)\n",
				    __func__, msg->hash, msg->offset);
			return 0;
		}

		lws_start_foreach_dll(struct lws_dll2 *, d,
				      lws_dll2_get_head(&vhd->fragments)) {
			struct dht_fragment *f = lws_container_of(d,
						struct dht_fragment, list);

			if (f->inbound && lws_dht_same_host(
					(const struct sockaddr *)&f->from_sa,
					from))
				from_src++;
		} lws_end_foreach_dll(d);

		if (from_src >= LWS_DHT_DNSSEC_MAX_FRAGMENTS_PER_SRC ||
		    lws_dll2_count(&vhd->fragments) >=
					LWS_DHT_DNSSEC_MAX_FRAGMENTS) {
			char err[256];

			lwsl_warn("%s: refusing PUT for %s, %d reassemblies "
				  "from its host, %u in all\n", __func__,
				  msg->hash, from_src,
				  (unsigned int)lws_dll2_count(&vhd->fragments));
			/*
			 * Say so, so a real publisher can go elsewhere
			 * rather than wait out its retries
			 */
			lws_dht_msg_gen(err, sizeof(err), "ERR", msg->hash,
					0, 0);
			lws_dht_send_data(ctx, from, err, strlen(err));

			return 0;
		}

		if (fromlen > sizeof(frag->from_sa))
			return 0;

		lwsl_user("%s: PUT fragment not found. Creating new metadata for %s\n", __func__, msg->hash);
		frag = calloc(1, sizeof(*frag));
		if (!frag) return -1;
		lws_strncpy(frag->safe_hash, msg->hash, sizeof(frag->safe_hash));
		frag->total_len = msg->len;
		frag->vhd = vhd;
		frag->inbound = 1;
		frag->created = lws_now_usecs();

		/*
		 * The reassembly belongs to whoever opened it: only its
		 * chunks find it, and the ACK / ERR and the strike accounting
		 * that follow go to it
		 */
		memcpy(&frag->from_sa, from, fromlen);
		frag->from_salen = fromlen;

		lws_get_random(vhd->context, &frag->temp_token, sizeof(frag->temp_token));
		lws_dll2_add_tail(&frag->list, &vhd->fragments);

		lws_snprintf(path, sizeof(path), "%s/tmp", vhd->storage_path);
		if (mkdir(path, 0770) < 0 && errno != EEXIST) {
			lwsl_err("%s: Failed to create storage tmp dir %s (errno %d)\n", __func__, path, errno);
		}

		lws_snprintf(path, sizeof(path), "%s/tmp/%s.%08X", vhd->storage_path, frag->safe_hash, frag->temp_token);
		lwsl_user("%s: Target tmp path: %s\n", __func__, path);

		frag->fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0660);
		if (frag->fd < 0) {
			lwsl_err("%s: Failed to open %s (errno %d)\n", __func__, path, errno);
			lws_dll2_remove(&frag->list);
			free(frag);
			return -1;
		}
		lwsl_user("%s: Opened %s successfully\n", __func__, path);
	} else
		lwsl_user("%s: Continuing transfer for %s, already got %llu bytes\n", __func__, frag->safe_hash, (unsigned long long)frag->received_len);

	/*
	 * Only chunks that write something within the declared total keep the
	 * reassembly alive (dht_dnssec_fragment_touch() below)
	 */

	if (frag->validation_started) {
		lwsl_user("%s: Ignoring duplicate/retried chunk for %s (validation already in progress)\n", __func__, frag->safe_hash);
		return 0;
	}

	/*
	 * The declared total was capped at 131072 above, but the per-chunk
	 * offset is a raw 64-bit value taken straight from the datagram.
	 * Without this the sparse temp file can be lseek()d out to any size
	 * the sender likes, and the completion path below then fstat()s it
	 * and malloc()s + read()s that much, defeating the cap entirely.
	 * verb_rsp_handler() has always had the equivalent test.
	 */
	if (msg->offset > frag->total_len ||
	    msg->offset + msg->payload_len > frag->total_len) {
		lwsl_warn("%s: rejecting PUT chunk for %s outside the declared "
			  "total (offset %llu + %zu > %llu)\n", __func__,
			  frag->safe_hash, msg->offset, msg->payload_len,
			  (unsigned long long)frag->total_len);
		goto drop;
	}

	if (lseek(frag->fd, (off_t)msg->offset, SEEK_SET) < 0) {
		lwsl_err("%s: lseek failed (errno %d)\n", __func__, errno);
		goto drop;
	}
	n = (int)write(frag->fd, msg->payload, msg->payload_len);
	if (n < 0 || (size_t)n != msg->payload_len) {
		lwsl_err("%s: write failed (wrote %d of expected %zu, errno %d)\n", __func__, n, msg->payload_len, errno);
		goto drop;
	}

	dht_dnssec_fragment_touch(frag);

	/* Only update received_len if we actually extended the file */
	if (msg->offset + msg->payload_len > frag->received_len)
		frag->received_len = msg->offset + msg->payload_len;

	lwsl_user("%s: Wrote %d bytes successfully (Total Received: %llu/%llu)\n", __func__, n, (unsigned long long)frag->received_len, (unsigned long long)msg->len);

	frag->last_offset = msg->offset;
	frag->last_len = msg->payload_len;

	if (frag->received_len >= frag->total_len) {
		if (!frag->validation_started) {
			frag->validation_started = 1;
			lwsl_user("%s: Finished receiving %s, starting validation\n", __func__, frag->safe_hash);

			if (dht_dnssec_trigger_validation(ctx, vhd, frag, from, fromlen))
				goto drop;
		}

		/*
		 * We return 0 here to tell the protocol layer we've consumed the chunk without errors.
		 * Because we don't send an ACK immediately, the DHT Sequencer protocol layer (if we use the
		 * new precedence feature) will hold or drop the sequencer state depending on the design.
		 * For the mock Object Store UDP workflow, we just return 0 to stop further processing on this chunk,
		 * and the remote end waits until it gets an ACK from `dnssec_ds_cb` before proceeding.
		 */
		return 0;
	}

	/* Send ACK for intermediate chunks */
	{
		char ack[128];
		lwsl_user("%s: Sending intermediate ACK for %s offset %llu payload_len %zu\n", __func__, msg->hash, msg->offset, msg->payload_len);
		lws_dht_msg_gen(ack, sizeof(ack), "ACK", msg->hash, msg->offset, msg->payload_len);
		lws_dht_send_data(ctx, from, ack, strlen(ack));
	}

	return 0;

drop:
	close(frag->fd);
	frag->fd = -1;
	{
		char tmp_path[256];
		lws_snprintf(tmp_path, sizeof(tmp_path), "%s/tmp/%s.%08X", vhd->storage_path, frag->safe_hash, frag->temp_token);
		unlink(tmp_path);
		lwsl_user("%s: Unlinked invalid/rejected temp payload %s\n", __func__, tmp_path);
	}
	{
		char err[256];
		lws_dht_msg_gen(err, sizeof(err), "ERR", frag->safe_hash, frag->last_offset, 0);
		lws_dht_send_data(ctx, from, err, strlen(err));
	}

	dht_dnssec_fragment_fail_fetches(frag);

	dht_dnssec_fragment_free(frag);
	return -1;
}

static int
verb_get_handler(struct vhd_dht_dnssec *vhd, struct lws_dht_verb_dispatch_args *args)
{
	struct lws_dht_ctx *ctx = args->ctx;
	const struct lws_dht_msg *msg = args->msg;
	const struct sockaddr *from = args->from;
	size_t fromlen = args->fromlen;
	(void)fromlen;
	char path[256], *buf;
	int fd, n;
	size_t blen = 1024 + 1024;
	int hlen;

	struct stat st;

	// lwsl_user("%s: GET %s offset %llu len %llu\n", __func__, msg->hash, msg->offset, msg->len);

	if (!dht_dnssec_hash_token_ok(msg->hash)) {
		lwsl_warn("%s: rejecting GET with malformed hash token\n", __func__);
		return -1;
	}

	lws_snprintf(path, sizeof(path), "%s/%s", vhd->storage_path, msg->hash);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		lws_snprintf(path, sizeof(path), "%s/%.2s/%.2s/%s", vhd->storage_path, msg->hash, msg->hash + 2, msg->hash);
		fd = open(path, O_RDONLY);
		if (fd < 0) {
			lwsl_info("%s: Not found %s, passing to generic object store\n", __func__, msg->hash);
			args->out_precedence = LWS_DHT_VERB_RESULT_PASS;
			return 0;
		}
	}

	if (fstat(fd, &st) < 0) {
		close(fd);
		return -1;
	}

	buf = malloc(blen);
	if (!buf) {
		close(fd);
		return -1;
	}

	if (lseek(fd, (off_t)msg->offset, SEEK_SET) < 0) goto fail;
	n = (int)read(fd, buf + 1024, 1024);
	if (n < 0 || (n == 0 && msg->offset < (unsigned long long)st.st_size)) goto fail;

	hlen = lws_dht_msg_gen(buf, 1024, "RSP", msg->hash, msg->offset, (unsigned long long)st.st_size);
	if (hlen < 0) goto fail;
	memmove((uint8_t *)buf + hlen, (uint8_t *)buf + 1024, (size_t)n);
	lws_dht_send_data(ctx, from, buf, (size_t)hlen + (size_t)n);

	free(buf);
	close(fd);
	return 0;

fail:
	free(buf);
	close(fd);
	return -1;
}

/*
 * Is from the endpoint our upload's CAP_REQ and PUT chunks go to?  The
 * answers to them, CAP_RSP, ACK and ERR, decide how the upload goes, so only
 * that node's count: anybody else can send them too.
 */
static int
dht_dnssec_from_upload_target(const struct vhd_dht_dnssec *vhd,
			      const struct sockaddr *from)
{
	const lws_sockaddr46 *f = (const lws_sockaddr46 *)from;

	if (!f || !vhd->upload_sa.sa4.sin_family ||
	    f->sa4.sin_family != vhd->upload_sa.sa4.sin_family ||
	    lws_sa46_compare_ads(&vhd->upload_sa, f))
		return 0;

#if defined(LWS_WITH_IPV6)
	if (f->sa4.sin_family == AF_INET6)
		return f->sa6.sin6_port == vhd->upload_sa.sa6.sin6_port;
#endif

	return f->sa4.sin_port == vhd->upload_sa.sa4.sin_port;
}

static int
verb_ack_handler(struct vhd_dht_dnssec *vhd, struct lws_dht_verb_dispatch_args *args)
{
	const struct lws_dht_msg *msg = args->msg;
	lwsl_user("%s: ACK for %s offset %llu\n", __func__, msg->hash, msg->offset);

	if (!vhd->cli_put_file) {
		/* Not meant for us, pass it on */
		args->out_precedence = LWS_DHT_VERB_RESULT_PASS;
		return 0;
	}

	/*
	 * An ACK is completely unauthenticated, so at minimum require that it
	 * is about the object we are actually uploading.  Without this, a peer
	 * spraying "ACK <anything> 0 <huge>" at the DHT port makes any publish
	 * in its first chunk report "PUT complete" and move on, silently
	 * suppressing zone publication.
	 *
	 * An ACK for some other object is not ours to consume though: the
	 * object-store plugin runs its own PUT task alongside this one and
	 * its ACKs arrive here first.  Pass them on or its transfer can
	 * never complete.
	 */
	if (!vhd->current_fragment_hash[0] ||
	    strcmp(msg->hash, vhd->current_fragment_hash)) {
		lwsl_notice("Passing on ACK for %s, we are uploading %s\n",
			    msg->hash, vhd->current_fragment_hash[0] ?
					vhd->current_fragment_hash : "nothing");
		args->out_precedence = LWS_DHT_VERB_RESULT_PASS;
		return 0;
	}

	/* ...and it must be from the node we are uploading it to */
	if (!dht_dnssec_from_upload_target(vhd, args->from)) {
		lwsl_notice("%s: ignoring ACK for %s from a node we are not "
			    "uploading to\n", __func__, msg->hash);
		return 0;
	}

	if (msg->offset != vhd->bulk_sent) {
		lwsl_notice("Ignoring unexpected ACK for offset %llu (expected %llu)\n", (unsigned long long)msg->offset, (unsigned long long)vhd->bulk_sent);
		return 0;
	}

	/* msg->len is a raw 64-bit value from the datagram: it can only ever
	 * acknowledge bytes we actually sent */
	if (msg->len > vhd->bulk_total - vhd->bulk_sent) {
		lwsl_notice("Ignoring ACK claiming %llu bytes, only %llu outstanding\n",
			    (unsigned long long)msg->len,
			    (unsigned long long)(vhd->bulk_total - vhd->bulk_sent));
		return 0;
	}

	lws_sul_cancel(&vhd->sul_upload);
	vhd->upload_retries = 0;

	if (vhd->cli_put_file) {
		vhd->bulk_sent += msg->len;
		if (vhd->bulk_sent >= vhd->bulk_total) {
			lwsl_user("PUT complete\n");
			dht_dnssec_upload_finish(vhd, 0);
		} else
			dht_dnssec_sul_put_cb(&vhd->sul_upload_tx);
	} else if (vhd->cli_bulk || vhd->gen_manifest) {
		lwsl_user("BULK mock PUT complete\n");
		if (vhd->gen_manifest) {
			/* Write the hash to stdout so the receiver test can read it */
			printf("%s\n", msg->hash);
			fflush(stdout);
		}
		if (vhd->cb_completion)
			vhd->cb_completion(vhd->cb_closure, 0);
	}
	return 0;
}

static int
verb_rsp_handler(struct vhd_dht_dnssec *vhd, struct lws_dht_verb_dispatch_args *args)
{
	struct lws_dht_ctx *ctx = args->ctx;
	const struct sockaddr *from = args->from;
	size_t fromlen = args->fromlen;
	const struct lws_dht_msg *msg = args->msg;
	struct dht_fragment *frag;
	struct lws_dht_dnssec_fetch_req *req;

	lwsl_user("%s: RSP for %s offset %llu len %llu payload %zu\n", __func__, msg->hash, msg->offset, msg->len, msg->payload_len);

	if (!dht_dnssec_hash_token_ok(msg->hash)) {
		lwsl_warn("%s: rejecting RSP with malformed hash token\n", __func__);
		return -1;
	}

	/*
	 * Each responder's transfer is its own, keyed on its address.  One
	 * under way goes on even once our fetch is done: another responder's
	 * version, taken first, may be the older
	 */
	frag = from ? dht_dnssec_find_fetch_fragment(vhd, msg->hash, from) :
		      NULL;
	req = dht_dnssec_find_fetch_req(vhd, msg->hash);
	if (!frag && !req) {
		/* Not for us, pass it on */
		args->out_precedence = LWS_DHT_VERB_RESULT_PASS;
		return 0;
	}

	/* a version waiting to be compared: it has all of it already */
	if (frag && frag->candidate)
		return 0;

	if (!frag) {
		if (msg->offset != 0) {
			lwsl_notice("%s: Rejecting initial chunk for %s with non-zero offset %llu (likely trailing packets from failed transfer)\n",
				    __func__, msg->hash, msg->offset);
			return 0; /* Ignore it, sender will eventually time out or we wait for our next scheduled retry */
		}

		/* only a host we asked can open the transfer */
		if (!from || !dht_dnssec_fetch_asked(vhd, msg->hash, from)) {
			lwsl_warn("%s: refusing RSP for %s from a host our GET "
				  "did not go to\n", __func__, msg->hash);
			return 0;
		}

		/* ...and only a few of them at once (G-532) */
		if (dht_dnssec_count_fetch_fragments(vhd, msg->hash, NULL) >=
					LWS_DHT_DNSSEC_FETCH_CANDIDATES) {
			lwsl_info("%s: enough hosts are sending %s already\n",
				  __func__, msg->hash);
			return 0;
		}

		/*
		 * ...of something no bigger than we hold.  Refusing it is all:
		 * the fetch goes on, since another host we asked may have it
		 */
		if (msg->len > 131072) {
			lwsl_warn("%s: refusing RSP for %s declaring %llu "
				  "bytes, more than 131072\n", __func__,
				  msg->hash, msg->len);
			return 0;
		}

		frag = calloc(1, sizeof(*frag));
		if (!frag) return -1;
		lws_strncpy(frag->safe_hash, msg->hash, sizeof(frag->safe_hash));
		frag->total_len = msg->len;
		frag->vhd = vhd;
		frag->created = lws_now_usecs();

		if (from && fromlen > 0 && fromlen <= sizeof(frag->from_sa)) {
			memcpy(&frag->from_sa, from, fromlen);
			frag->from_salen = fromlen;
		}

		lws_get_random(vhd->context, &frag->temp_token, sizeof(frag->temp_token));
		lws_dll2_add_tail(&frag->list, &vhd->fragments);

		char path[256];
		lws_snprintf(path, sizeof(path), "%s/tmp", vhd->storage_path);
		if (mkdir(path, 0770) < 0 && errno != EEXIST) {
			lwsl_err("%s: Failed to create tmp dir %s\n", __func__, path);
		}
		lws_snprintf(path, sizeof(path), "%s/tmp/%s.%08X", vhd->storage_path, frag->safe_hash, frag->temp_token);

		frag->fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0660);
		if (frag->fd < 0) return -1;
		if (lws_genhash_init(&frag->ctx, LWS_DHT_STORE_GENHASH)) return -1;
		frag->hash_init_done = 1;
	}

	dht_dnssec_fragment_touch(frag);

	if (msg->offset < frag->received_len) {
		lwsl_notice("%s: Ignoring duplicate/stale chunk for %s offset %llu (expected %llu)\n",
			    __func__, msg->hash, msg->offset, (unsigned long long)frag->received_len);
		return 0;
	} else if (msg->offset > frag->received_len) {
		lwsl_notice("%s: Ignoring out-of-order chunk for %s offset %llu (expected %llu)\n",
			    __func__, msg->hash, msg->offset, (unsigned long long)frag->received_len);
		return 0;
	}

	if (msg->offset + msg->payload_len > frag->total_len) {
		lwsl_err("%s: Rejecting chunk for %s exceeding declared total length (offset %llu + len %zu > %llu)\n",
			 __func__, msg->hash, msg->offset, msg->payload_len, (unsigned long long)frag->total_len);
		goto drop;
	}

	if (msg->payload_len == 0 && frag->total_len > 0) {
		if (msg->offset >= frag->total_len) {
			lwsl_user("%s: Received 0-byte terminal payload for %s offset %llu. Proceeding to completion.\n",
				 __func__, msg->hash, msg->offset);
			/* It's the expected terminal chunk, let it proceed! */
		} else {
			lwsl_err("%s: Received 0-byte payload for %s offset %llu (expected %llu bytes). Aborting to prevent GET loop.\n",
				 __func__, msg->hash, msg->offset, (unsigned long long)frag->total_len);
			goto drop;
		}
	}

	if (lseek(frag->fd, (off_t)msg->offset, SEEK_SET) < 0) goto drop;
	if (write(frag->fd, msg->payload, msg->payload_len) < 0) goto drop;
	if (lws_genhash_update(&frag->ctx, msg->payload, msg->payload_len)) goto drop;

	frag->received_len += msg->payload_len;

	lws_sul_cancel(&vhd->sul_timeout);
	vhd->put_retries = 0;

	if (frag->received_len >= frag->total_len) {
		if (!frag->validation_started) {
			frag->validation_started = 1;
			lwsl_user("GET complete for %s, starting validation\n", frag->safe_hash);

			if (dht_dnssec_trigger_validation(ctx, vhd, frag, from, fromlen))
				goto drop;
		}

		/* Return 0 to wait for the async callbacks */
		return 0;
	} else {
		/* Not complete, request next chunk */
		char req_buf[128];
		size_t next_len = 1024;
		if (frag->received_len + next_len > frag->total_len)
			next_len = (size_t)(frag->total_len - frag->received_len);

		lwsl_user("%s: Requesting next chunk offset %llu len %zu\n", __func__, (unsigned long long)frag->received_len, next_len);
		lws_dht_msg_gen(req_buf, sizeof(req_buf), "GET", frag->safe_hash, frag->received_len, (unsigned long long)next_len);
		lws_dht_send_data(ctx, from, req_buf, strlen(req_buf));

		lws_sul_schedule(vhd->context, 0, &vhd->sul_timeout, dht_dnssec_sul_timeout_cb, 3 * LWS_US_PER_SEC);
	}

	return 0;

drop:
	if (frag->fd >= 0) {
		close(frag->fd);
		frag->fd = -1;
	}
	{
		char tmp_path[256];
		lws_snprintf(tmp_path, sizeof(tmp_path), "%s/tmp/%s.%08X", vhd->storage_path, frag->safe_hash, frag->temp_token);
		unlink(tmp_path);
		lwsl_user("%s: Unlinked invalid/rejected temp payload %s\n", __func__, tmp_path);
	}
	if (vhd->cb_completion && !vhd->cli_put_file)
		vhd->cb_completion(vhd->cb_closure, 1);

	dht_dnssec_fragment_fail_fetches(frag);

	dht_dnssec_fragment_free(frag);
	return -1;
}

static int
verb_cap_rsp_handler(struct vhd_dht_dnssec *vhd, struct lws_dht_verb_dispatch_args *args)
{
	const struct lws_dht_msg *msg = args->msg;
	char pbuf[512];
	size_t plen = msg->payload_len < sizeof(pbuf) - 1 ? msg->payload_len : sizeof(pbuf) - 1;

	if (!vhd->cli_put_file) {
		/* We're not doing a PUT, so we don't care about this CAP_RSP. Pass it on. */
		args->out_precedence = LWS_DHT_VERB_RESULT_PASS;
		return 0;
	}

	/*
	 * Once we are sending the PUT, a CAP_RSP is a late answer to a
	 * retried CAP_REQ, or one we never asked for: it decides nothing
	 */
	if (vhd->put_started)
		return 0;

	/* only the node we asked can tell us what it can do */
	if (!dht_dnssec_from_upload_target(vhd, args->from)) {
		lwsl_notice("%s: ignoring CAP_RSP from a node we did not ask\n",
			    __func__);
		return 0;
	}

	if (!msg->payload) {
		dht_dnssec_upload_finish(vhd, 1);
		return 0;
	}

	memcpy(pbuf, msg->payload, plen);
	pbuf[plen] = '\0';

	lwsl_user("%s: Peer capability payload: %s\n", __func__, pbuf);

	lws_sul_cancel(&vhd->sul_upload);
	vhd->upload_retries = 0;

	if ((char *)strstr(pbuf, "\"lws-dht-dnssec\"")) {
		lwsl_user("%s: Peer supports lws-dht-dnssec via CAP_RSP! Proceeding with PUT.\n", __func__);
		vhd->put_started = 1;
		lws_sul_schedule(vhd->context, 0, &vhd->sul_upload_tx,
				 dht_dnssec_sul_put_cb, 10 * LWS_US_PER_MS);
	} else if ((char *)strstr(pbuf, "\"lws-dht-store\"")) {
		lwsl_err("%s: Peer only supports basic raw store, missing lws-dht-dnssec capability. Aborting.\n", __func__);
		dht_dnssec_upload_finish(vhd, 1);
	} else {
		lwsl_err("%s: Peer capability CAP_RSP missing required protocol! Aborting.\n", __func__);
		dht_dnssec_upload_finish(vhd, 1);
	}

	return 0;
}

static int
verb_err_handler(struct vhd_dht_dnssec *vhd, struct lws_dht_verb_dispatch_args *args)
{
	const struct lws_dht_msg *msg = args->msg;

	/*
	 * An ERR is as unauthenticated as an ACK and does more damage: it
	 * ends the publish in progress, and the job was already taken off
	 * the upload queue, so a spoofed "ERR <hash> 0 0" at the right
	 * moment drops that publication of the zone with nothing to retry
	 * it.  Bind it to the transfer the way verb_ack_handler() does: we
	 * must have a PUT chunk in flight, it must name the object we are
	 * uploading, the chunk we are waiting on, and come from the node we
	 * sent that chunk to.  An ERR about some other object may belong to
	 * the object-store plugin's own PUT task, so pass those on.
	 */
	if (!vhd->cli_put_file || !vhd->put_started ||
	    !vhd->current_fragment_hash[0] ||
	    strcmp(msg->hash, vhd->current_fragment_hash)) {
		args->out_precedence = LWS_DHT_VERB_RESULT_PASS;
		return 0;
	}

	if (msg->offset != vhd->bulk_sent ||
	    !dht_dnssec_from_upload_target(vhd, args->from)) {
		lwsl_notice("%s: ignoring ERR for %s offset %llu, "
			    "waiting on offset %llu from the upload target\n",
			    __func__, msg->hash,
			    (unsigned long long)msg->offset,
			    (unsigned long long)vhd->bulk_sent);
		return 0;
	}

	lwsl_err("%s: ERR for %s offset %llu (backend upload validation failed!)\n", __func__, msg->hash, msg->offset);
	dht_dnssec_upload_finish(vhd, 1);

	return -1;
}

static int
verb_nonce_req_handler(struct lws_dht_ctx *ctx, struct vhd_dht_dnssec *vhd, const struct lws_dht_msg *msg,
		       const struct sockaddr *from, size_t fromlen)
{
	char buf[128];

	lwsl_user("%s\n", __func__);
	lws_get_random(vhd->context, vhd->pending_nonce, sizeof(vhd->pending_nonce));
	lws_dht_msg_gen(buf, sizeof(buf), "NONC_RSP", "0000", 0, 0);
	lws_dht_send_data(ctx, from, buf, strlen(buf));
	return 0;
}

static int
verb_nonce_rsp_handler(struct lws_dht_ctx *ctx, struct vhd_dht_dnssec *vhd, const struct lws_dht_msg *msg,
		       const struct sockaddr *from, size_t fromlen)
{
	lwsl_user("%s\n", __func__);
	return 0;
}

static int
verb_sign_req_handler(struct lws_dht_ctx *ctx, struct vhd_dht_dnssec *vhd, const struct lws_dht_msg *msg,
		      const struct sockaddr *from, size_t fromlen)
{
	lwsl_user("%s\n", __func__);
	return 0;
}

/* --- Core Callback --- */

static void
dht_dnssec_sul_bootstrap_cb(struct lws_sorted_usec_list *sul);

/*
 * Is a bootstrap seed address our own: loopback, on one of our interfaces,
 * or the external address the DHT found for us?  The policy's seed is one of
 * the nodes using the policy, so on that node it names itself, and pinging
 * it only reaches us, which the DHT drops: nothing would ever answer, and we
 * would try again every 5s for ever.
 */

static int
dht_dnssec_seed_is_self(struct vhd_dht_dnssec *vhd, const lws_sockaddr46 *sa46)
{
	lws_sockaddr46 ext;
#if !defined(_WIN32)
	struct ifaddrs *ifa, *i;
	int self = 0;
#endif

	if (sa46->sa4.sin_family == AF_INET &&
	    (ntohl(sa46->sa4.sin_addr.s_addr) >> 24) == 127)
		return 1;
#if defined(LWS_WITH_IPV6)
	if (sa46->sa4.sin_family == AF_INET6 &&
	    !lws_sa46_compare_sin6_addr(&sa46->sa6.sin6_addr, &in6addr_loopback))
		return 1;
#endif

	if (!lws_extip_get_best(vhd->context, sa46->sa4.sin_family, &ext) &&
	    !lws_sa46_compare_ads(&ext, sa46))
		return 1;

#if !defined(_WIN32)
	if (getifaddrs(&ifa))
		return 0;

	for (i = ifa; i && !self; i = i->ifa_next)
		self = i->ifa_addr && (i->ifa_addr->sa_family == AF_INET ||
				       i->ifa_addr->sa_family == AF_INET6) &&
		       !lws_sa46_compare_ads((const lws_sockaddr46 *)i->ifa_addr,
					     sa46);

	freeifaddrs(ifa);

	return self;
#else
	return 0;
#endif
}

/*
 * Async resolver completion for the bootstrap seed: ping one node per
 * address family from the results, then go back to the 5s routing table
 * check.  Standalone query, so we own a reference on result.
 */

static struct lws *
dht_dnssec_bootstrap_dns_cb(struct lws *wsi, const char *ads,
			    const struct addrinfo *result, int n, void *opaque)
{
	struct vhd_dht_dnssec *vhd = (struct vhd_dht_dnssec *)opaque;
	int booted_v4 = 0, booted_v6 = 0, self = 0;
	const struct addrinfo *rp;

	vhd->bootstrap_resolving = 0;

	if (n < 0 || !result) {
		lwsl_err("Failed to resolve target-ip: %s\n", vhd->target_ip);
		goto again;
	}

	if (!vhd->dht)
		goto again;

	for (rp = result; rp; rp = rp->ai_next) {
		lws_sockaddr46 sa46;

		if (!rp->ai_addr || rp->ai_addrlen > sizeof(sa46))
			continue;

		/* Skip if we already bootstrapped this family to avoid spamming the same node */
		if (rp->ai_family == AF_INET && booted_v4) continue;
		if (rp->ai_family == AF_INET6 && booted_v6) continue;
		if (rp->ai_family != AF_INET && rp->ai_family != AF_INET6) continue;

		/* the resolver result carries no port, apply the seed's */
		memset(&sa46, 0, sizeof(sa46));
		memcpy(&sa46, rp->ai_addr, rp->ai_addrlen);
		sa46_sockport(&sa46, htons((uint16_t)vhd->target_port));

		if (vhd->target_port == vhd->dht_port &&
		    dht_dnssec_seed_is_self(vhd, &sa46)) {
			self = 1;
			continue;
		}

		lwsl_notice("%s: Bootstrapping DHT against target node %s:%d (AF_INET%s)\n", __func__, vhd->target_ip, vhd->target_port, rp->ai_family == AF_INET6 ? "6" : "");
		lws_dht_ping_node(vhd->dht, (struct sockaddr *)&sa46, sa46_socklen(&sa46));

		if (rp->ai_family == AF_INET) booted_v4 = 1;
		if (rp->ai_family == AF_INET6) booted_v6 = 1;
	}

	if (booted_v4 || booted_v6)
		vhd->bootstrap_self_said = 0;
	else if (!self)
		lwsl_notice("%s: no bootstrap peer in %s\n", __func__, ads);
	else if (!vhd->bootstrap_self_said) {
		/* say it once, we come back here every 5s */
		vhd->bootstrap_self_said = 1;
		lwsl_notice("%s: the bootstrap seed %s is this node, "
			    "waiting to be contacted\n", __func__, ads);
	}

again:
	if (result)
		lws_async_dns_freeaddrinfo(&result);

	/* Schedule another check in 5 seconds if we still haven't found nodes */
	lws_sul_schedule(vhd->context, 0, &vhd->sul_bootstrap,
			 dht_dnssec_sul_bootstrap_cb, 5 * LWS_US_PER_SEC);

	return wsi;
}

/*
 * How often we look at the routing table once we have bootstrapped.  While
 * we have nobody, the seed is asked every 5s.
 */
#define DHT_DNSSEC_TABLE_CHECK_US	(10 * LWS_US_PER_SEC)

static void
dht_dnssec_sul_bootstrap_cb(struct lws_sorted_usec_list *sul)
{
	struct vhd_dht_dnssec *vhd = lws_container_of(sul,
				struct vhd_dht_dnssec, sul_bootstrap);
	int good4 = 0, dubious4 = 0, good6 = 0, dubious6 = 0, good, dubious;

	if (!vhd->dht)
		return;

	lws_dht_nodes(vhd->dht, AF_INET, &good4, &dubious4, NULL, NULL);
	lws_dht_nodes(vhd->dht, AF_INET6, &good6, &dubious6, NULL, NULL);

	good = good4 + good6;
	dubious = dubious4 + dubious6;
	if (good)
		vhd->bootstrap_good_seen = 1;

	/*
	 * Until a peer answers us, anybody in the table will do: the seed
	 * node itself has nobody to ask, and waits for peers to contact it.
	 *
	 * After that, somebody must still be answering us.  If nobody does,
	 * eg, our own link was down for a few minutes, the DHT drops every
	 * node after a few unanswered requests, and our peers drop us the
	 * same way: nobody contacts anybody again, least of all us at a new
	 * external address, until we are restarted.  So we go back to the
	 * seed for as long as it takes.
	 */

	if (!good && (!dubious || vhd->bootstrap_good_seen)) {
		if (vhd->bootstrap_good_seen && !vhd->bootstrap_lost) {
			vhd->bootstrap_lost = 1;
			lwsl_notice("%s: no peer is answering, bootstrapping "
				    "again\n", __func__);
		}

		if (vhd->target_ip && vhd->target_ip[0] && vhd->target_port > 0) {
			if (vhd->bootstrap_resolving)
				/* a resolution is in flight, its cb reschedules us */
				return;

			/*
			 * This runs on the service thread: resolving the seed
			 * synchronously here stalls every vhost in the context
			 * for as long as the system resolver takes to give up,
			 * which is over a minute when the seed's nameservers
			 * are unreachable.  Go through the async resolver and
			 * come back in dht_dnssec_bootstrap_dns_cb().
			 */
			vhd->bootstrap_resolving = 1;
			if (lws_async_dns_query(vhd->context, 0, vhd->target_ip,
						LWS_ADNS_RECORD_A,
						dht_dnssec_bootstrap_dns_cb, NULL,
						vhd, NULL) == LADNS_RET_FAILED) {
				vhd->bootstrap_resolving = 0;
				lwsl_err("Failed to resolve target-ip: %s\n", vhd->target_ip);
				lws_sul_schedule(vhd->context, 0, &vhd->sul_bootstrap,
						 dht_dnssec_sul_bootstrap_cb,
						 5 * LWS_US_PER_SEC);
			}

			return;
		}

		/* Schedule another check in 5 seconds if we still haven't found nodes */
		lws_sul_schedule(vhd->context, 0, &vhd->sul_bootstrap,
				 dht_dnssec_sul_bootstrap_cb, 5 * LWS_US_PER_SEC);
		return;
	}

	if (!vhd->initial_search_done || vhd->bootstrap_lost) {
		if (!vhd->initial_search_done)
			lwsl_notice("%s: DHT bootstrapped successfully, routing "
				    "table contains %d good nodes\n", __func__,
				    good);
		else {
			lwsl_notice("%s: peers are answering again, %d good "
				    "nodes\n", __func__, good);
			/*
			 * Our external address may be what changed while we
			 * were cut off: once the table is refilled, ask the
			 * peers now rather than at the next 10 minute round
			 */
			vhd->bootstrap_reprobe = 1;
		}

		vhd->initial_search_done = 1;
		vhd->bootstrap_lost = 0;

		/* a self-search finds up to 8 peers from the seed node(s) */
		lws_dht_search(vhd->dht, vhd->myid, 0, AF_INET, NULL, NULL);
		lws_dht_search(vhd->dht, vhd->myid, 0, AF_INET6, NULL, NULL);

		/* wait a short moment for responses before going on */
		lws_sul_schedule(vhd->context, 0, &vhd->sul_bootstrap,
				 dht_dnssec_sul_bootstrap_cb, 2 * LWS_US_PER_SEC);
		return;
	}

	if (vhd->bootstrap_reprobe) {
		vhd->bootstrap_reprobe = 0;
		lws_dht_test_external_ips(vhd->dht);
	}

	/* Kick off fetches for any domains that were subscribed before we had a routing table */
	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->subscribed_domains)) {
		struct lws_dht_dnssec_subscribed_domain *sub = lws_container_of(d, struct lws_dht_dnssec_subscribed_domain, list);
		if (sub->needs_initial_fetch) {
			sub->needs_initial_fetch = 0;

			char cache_path[1024];
			lws_snprintf(cache_path, sizeof(cache_path), "%s/%s.zone", vhd->storage_path, sub->domain);

			struct lws_dht_dnssec_fetch_zone_args args;
			memset(&args, 0, sizeof(args));
			args.vhost = vhd->vhost;
			args.domain = sub->domain;
			args.cache_dir = cache_path;
			args.cb = NULL;
			args.opaque = NULL;
			args.force_network = 1;

			lwsl_notice("Deferred fetch triggered for subscribed domain %s\n", sub->domain);
			dht_dnssec_fetch_zone(vhd->context, &args, NULL, 1);
		}
	} lws_end_foreach_dll(d);

	lws_sul_schedule(vhd->context, 0, &vhd->sul_bootstrap,
			 dht_dnssec_sul_bootstrap_cb, DHT_DNSSEC_TABLE_CHECK_US);
}

static int
dht_dnssec_find_highest_serial_cb(const char *dirpath, void *user, struct lws_dir_entry *lde)
{
	struct lws_dir_args *a = (struct lws_dir_args *)user;
	size_t pl = strlen(a->prefix);
	size_t nl = strlen(lde->name);
	if (nl > pl && !strncmp(lde->name, a->prefix, pl) && lde->name[pl] == '_' && nl > 8 && !strcmp(&lde->name[nl-8], ".payload")) {
		char *p = (char *)lde->name + (nl - 9); /* before .payload */
		while (p > lde->name && *(p - 1) != '_') p--;
		if (p > lde->name) {
			uint64_t serial = strtoull(p, NULL, 10);
			if (!a->is_outdated /* repurposed as 'found' */) {
				a->new_serial = serial; /* repurposed as 'highest_serial' */
				a->is_outdated = 1;
			} else {
				if ((int32_t)((uint32_t)serial - (uint32_t)a->new_serial) > 0) {
					a->new_serial = serial;
				}
			}
		}
	}
	return 0;
}

/* the subscriptions for zones auth-dns serves, or the sponge's */

static int
dht_dnssec_count_subs(struct vhd_dht_dnssec *vhd, int sponge)
{
	int n = 0;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->subscribed_domains)) {
		struct lws_dht_dnssec_subscribed_domain *sub =
			lws_container_of(d,
				struct lws_dht_dnssec_subscribed_domain, list);

		if (sub->sponge == !!sponge)
			n++;
	} lws_end_foreach_dll(d);

	return n;
}

/*
 * May the sponge take in a zone new to us, that a NOTIFY named?  Only while it
 * is on and had room at its last sweep, one new zone at a time, and only if
 * hex is the domain's hash: the domain is what what we fetch is validated as.
 */

static int
dht_dnssec_sponge_intake_ok(struct vhd_dht_dnssec *vhd, const char *hex,
			    const char *domain)
{
	if (!vhd->sponge_max_bytes || vhd->sponge_full || !domain[0] ||
	    dht_dnssec_count_subs(vhd, 1) >= LWS_DHT_DNSSEC_MAX_SPONGE ||
	    !dht_dnssec_hash_binds_domain(hex, domain))
		return 0;

	if (!dht_dnssec_bucket_take(&vhd->sponge_intake,
				    LWS_DHT_DNSSEC_SPONGE_INTAKE_BURST,
				    LWS_DHT_DNSSEC_SPONGE_INTAKE_US)) {
		lwsl_notice("%s: taking in new zones too fast, not %s\n",
			    __func__, domain);
		return 0;
	}

	return 1;
}

/*
 * May a NOTIFY from this address about a zone we don't track be looked at?
 * See LWS_DHT_DNSSEC_NOTIFY_BURST
 */

static int
dht_dnssec_notify_admit(struct vhd_dht_dnssec *vhd, const struct sockaddr *from)
{
	struct notify_ratelimit *nrl = NULL;
	char ads[64];

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->notify_ratelimiters)) {
		struct notify_ratelimit *n = lws_container_of(d,
					struct notify_ratelimit, list);

		if (lws_dht_same_host(sa46_sockaddr(&n->sa), from)) {
			nrl = n;
			break;
		}
	} lws_end_foreach_dll(d);

	if (nrl)
		/* the most recently used at the tail */
		lws_dll2_remove(&nrl->list);
	else {
		if (lws_dll2_count(&vhd->notify_ratelimiters) >=
					LWS_DHT_DNSSEC_NOTIFY_RATELIMITERS) {
			struct notify_ratelimit *o = lws_container_of(
				lws_dll2_get_head(&vhd->notify_ratelimiters),
				struct notify_ratelimit, list);

			lws_dll2_remove(&o->list);
			lws_sul_cancel(&o->sul_decay);
			free(o);
		}

		nrl = malloc(sizeof(*nrl));
		if (!nrl)
			return 0;
		memset(nrl, 0, sizeof(*nrl));
		if (from->sa_family == AF_INET)
			nrl->sa.sa4 = *(const struct sockaddr_in *)from;
		else
			nrl->sa.sa6 = *(const struct sockaddr_in6 *)from;
		dht_dnssec_bucket_init(&nrl->bucket,
				       LWS_DHT_DNSSEC_NOTIFY_BURST);
	}
	lws_dll2_add_tail(&nrl->list, &vhd->notify_ratelimiters);

	/* once its bucket would be full again, it is as good as new */
	lws_sul_schedule(vhd->context, 0, &nrl->sul_decay,
			 notify_ratelimit_expire_cb,
			 LWS_DHT_DNSSEC_NOTIFY_BURST *
				LWS_DHT_DNSSEC_NOTIFY_REFILL_US);

	if (dht_dnssec_bucket_take(&nrl->bucket, LWS_DHT_DNSSEC_NOTIFY_BURST,
				   LWS_DHT_DNSSEC_NOTIFY_REFILL_US))
		return 1;

	lws_sa46_write_numeric_address(&nrl->sa, ads, sizeof(ads));
	lwsl_notice("%s: NOTIFYs about zones we don't track coming too fast "
		    "from %s, ignoring one\n", __func__, ads);

	return 0;
}

static void
cb_dht(void *closure, int event, const lws_dht_hash_t *info_hash,
       const void *data, size_t data_len, const struct sockaddr *from,
       size_t fromlen)
{
	(void)closure;
	switch (event) {
	case LWS_DHT_EVENT_DATA:
		/* Already handled by verbs if it was a verb-based message */
		break;
	case LWS_DHT_EVENT_NOTIFY: {
		struct vhd_dht_dnssec *vhd = (struct vhd_dht_dnssec *)closure;

		if (!from || fromlen < sizeof(struct sockaddr_in)) {
			lwsl_notice("%s: Rejecting NOTIFY with missing/invalid source address\n", __func__);
			break;
		}

		uint64_t newer_soa = 0;
		char newer_domain[256];
		newer_domain[0] = '\0';

		if (data_len >= 8) {
			const uint8_t *p = (const uint8_t *)data;
			newer_soa = ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
				    ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
				    ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
				    ((uint64_t)p[6] << 8) | p[7];

				if (data_len > 8) {
					size_t dl = data_len - 8;
					if (dl > sizeof(newer_domain) - 1) dl = sizeof(newer_domain) - 1;
					memcpy(newer_domain, p + 8, dl);
					newer_domain[dl] = '\0';
				}
			}

			/*
			 * F-052: this unauthenticated datagram's domain
			 * string is stored in subscription state and later
			 * composed into filesystem paths (zone cache paths,
			 * lws_dir walks), so it must be a syntactically
			 * valid DNS name and not eg "../../x".
			 */
			if (newer_domain[0] &&
			    !lws_dht_valid_domain_name(newer_domain)) {
				lwsl_notice("%s: Rejecting NOTIFY with malformed domain string\n", __func__);
				break;
			}


		{
#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
			char peer_ip[64];
			lws_sa46_write_numeric_address((lws_sockaddr46 *)from, peer_ip, sizeof(peer_ip));
			int peer_port = from->sa_family == AF_INET ? ntohs(((struct sockaddr_in *)from)->sin_port) : ntohs(((struct sockaddr_in6 *)from)->sin6_port);
			lwsl_notice("%s: Received NOTIFY from %s:%u for domain hash with SOA %llu!\n", __func__, peer_ip, peer_port, (unsigned long long)newer_soa);
#endif
		}

		/* Find the domain string from our subscribed_domains or auth_dns owner list.
		 * Oh wait, auth-dns calls `subscribe_zone(domain_str)`. We don't keep a list of them
		 * in dht-dnssec; we just forwarded it to `lws_dht_send_subscribe`.
		 * But if we get a NOTIFY back, we only get the `info_hash`.
		 * We need to iterate over known domains and match the hash. */

		char target_domain[256];
		int found = 0;
		struct lws_dht_dnssec_subscribed_domain *found_sub = NULL;
		struct lws_dht_dnssec_domain *found_owner = NULL;

		lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->subscribed_domains)) {
			struct lws_dht_dnssec_subscribed_domain *sub = lws_container_of(d, struct lws_dht_dnssec_subscribed_domain, list);
			if ((size_t)info_hash->len == lws_genhash_size(LWS_DHT_STORE_GENHASH) &&
			    !memcmp(sub->hash, info_hash->id, info_hash->len)) {
				lws_strncpy(target_domain, sub->domain, sizeof(target_domain));
				found_sub = sub;
				found = 1;
				break;
			}
		} lws_end_foreach_dll(d);

		if (!found) {
			lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->owner_domains)) {
				struct lws_dht_dnssec_domain *dom = lws_container_of(d, struct lws_dht_dnssec_domain, list);
				/*
				 * dom->hash is only 32 bytes and the length
				 * here is the *sender's*: without this an
				 * attacker's SHA-512 info_hash reads past the
				 * allocation, and a SHA-1 one matches on a
				 * 20-byte prefix.
				 */
				if ((size_t)info_hash->len == sizeof(dom->hash) &&
				    !memcmp(dom->hash, info_hash->id, info_hash->len)) {
					lws_strncpy(target_domain, dom->domain_name, sizeof(target_domain));
					found_owner = dom;
					found = 1;
					break;
				}
			} lws_end_foreach_dll(d);
		}

		if (!found && !dht_dnssec_notify_admit(vhd, from))
			break;

		/*
		 * A zone we don't serve: keep it fresh if we hold a copy, or
		 * take one into the sponge if it has room.  Either is a sponge
		 * copy, fetched only from the node that notified us, and only
		 * handed to auth-dns if it comes to serve it.
		 */
		if (!found &&
		    (size_t)info_hash->len == lws_genhash_size(LWS_DHT_STORE_GENHASH)) {
			char hex_hash[LWS_GENHASH_LARGEST * 2 + 1];
			lws_hex_from_byte_array(info_hash->id, info_hash->len, hex_hash, sizeof(hex_hash));
			char dir_path[256];
			lws_snprintf(dir_path, sizeof(dir_path), "%s/%.2s/%.2s", vhd->storage_path, hex_hash, hex_hash + 2);

			struct lws_dir_args da;
			memset(&da, 0, sizeof(da));
			da.prefix = hex_hash;
			lws_dir(dir_path, &da, dht_dnssec_find_highest_serial_cb);

			if (da.is_outdated ||
			    dht_dnssec_sponge_intake_ok(vhd, hex_hash, newer_domain)) {
				if (newer_domain[0]) {
					lws_strncpy(target_domain, newer_domain, sizeof(target_domain));
					if (da.is_outdated)
						lwsl_user("%s: Discovered domain name '%s' for cached hash %s. Upgrading!\n", __func__, newer_domain, hex_hash);
					else
						lwsl_user("%s: taking %s into the sponge\n", __func__, newer_domain);
				} else {
					lws_snprintf(target_domain, sizeof(target_domain), "dht-hash-%s", hex_hash);
					lwsl_notice("%s: Hash %s is not actively subscribed but exists in cache. Honoring NOTIFY to keep hot!\n", __func__, hex_hash);
				}

				/* tracked, so later NOTIFYs are rate-limited as found_sub */
				if (dht_dnssec_count_subs(vhd, 1) >=
						LWS_DHT_DNSSEC_MAX_SPONGE) {
					lwsl_warn("%s: sponge tracks as many zones as it can, "
						  "not tracking %s\n", __func__,
						  target_domain);
				} else {
					found_sub = malloc(sizeof(*found_sub));
					if (found_sub) {
						memset(found_sub, 0, sizeof(*found_sub));
						found_sub->vhd = vhd;
						found_sub->sponge = 1;
						found_sub->created = time(NULL);
						lws_strncpy(found_sub->domain, target_domain, sizeof(found_sub->domain));
						memcpy(found_sub->hash, info_hash->id, info_hash->len);
						lws_dll2_add_tail(&found_sub->list, &vhd->subscribed_domains);
						found = 1;
					}
				}
			}
		}

		/* If this is the active CLI command, that takes priority */
		if (vhd->cli_get_domain || vhd->cli_get_hash) {
			lwsl_user("Re-fetching the zonefile due to NOTIFY!\n");
			lws_sul_cancel(&vhd->sul_timeout);
			vhd->put_retries = 0;

			if (vhd->cli_get_hash)
				dht_dnssec_fetch_fragments_reset(vhd,
							vhd->cli_get_hash);
			dht_dnssec_sul_get_cb(&vhd->sul_bulk);
		} else if (found) {
			if (newer_soa) {
				char hex_hash[LWS_GENHASH_LARGEST * 2 + 1];
				lws_hex_from_byte_array(info_hash->id, info_hash->len, hex_hash, sizeof(hex_hash));
				char dir_path[256];
				lws_snprintf(dir_path, sizeof(dir_path), "%s/%.2s/%.2s", vhd->storage_path, hex_hash, hex_hash + 2);

				struct lws_dir_args da;
				memset(&da, 0, sizeof(da));
				da.prefix = hex_hash;
				da.is_outdated = 0; // used as 'found' flag
				lws_dir(dir_path, &da, dht_dnssec_find_highest_serial_cb);

				if (da.is_outdated) {
					uint64_t current_serial = da.new_serial;
					if ((int32_t)((uint32_t)newer_soa - (uint32_t)current_serial) <= 0) {
						lwsl_notice("%s: Ignoring entirely! Notified SOA %llu <= local disk %llu for %s\n",
							__func__, (unsigned long long)newer_soa, (unsigned long long)current_serial, target_domain);
						break;
					}
				}
			}

			if (found_sub) {
				time_t now = time(NULL);
				if (now - found_sub->last_notify_fetch <
						DHT_DNSSEC_NOTIFY_FETCH_SECS) {
					/*
					 * a newer serial may jump the limit, but
					 * only from a cookie-verified notifier or
					 * the node we subscribed with (a forged one
					 * would cost us a fetch per datagram), and
					 * not more often than the minimum
					 */
					if ((vhd->notify_verified ||
					     dht_dnssec_from_holder(found_sub, from)) &&
					    newer_soa && newer_soa > found_sub->last_notify_soa &&
					    now - found_sub->last_notify_fetch >=
						DHT_DNSSEC_NOTIFY_FETCH_MIN_SECS) {
						lwsl_notice("%s: Bypassing NOTIFY rate limit for %s due to progressively newer SOA %llu!\n", __func__, target_domain, (unsigned long long)newer_soa);
					} else {
						/*
						 * Not dropped: the zone may have
						 * changed and nothing else would
						 * fetch it until it expires.  One
						 * fetch when the limit ends covers
						 * any number of these.
						 */
						if (lws_dll2_is_detached(&found_sub->sul_refetch.list))
							lws_sul_schedule(vhd->context, 0,
								&found_sub->sul_refetch,
								dht_dnssec_sul_sub_refetch_cb,
								(lws_usec_t)(found_sub->last_notify_fetch +
								DHT_DNSSEC_NOTIFY_FETCH_SECS - now) *
								LWS_US_PER_SEC);
						lwsl_notice("%s: Deferring NOTIFY fetch for %s until the rate limit ends\n", __func__, target_domain);
						break;
					}
				}
				/* this fetch covers any we deferred */
				lws_sul_cancel(&found_sub->sul_refetch);
				found_sub->last_notify_fetch = now;
				if (newer_soa) found_sub->last_notify_soa = newer_soa;
			} else if (found_owner) {
				time_t now = time(NULL);
				if (now - found_owner->last_notify_fetch < 60) {
					if (vhd->notify_verified &&
					    newer_soa && newer_soa > found_owner->last_notify_soa &&
					    now - found_owner->last_notify_fetch >= 5) {
						lwsl_notice("%s: Bypassing NOTIFY rate limit for %s due to progressively newer SOA %llu!\n", __func__, target_domain, (unsigned long long)newer_soa);
					} else {
						lwsl_notice("%s: Rate-limiting NOTIFY fetch for %s\n", __func__, target_domain);
						break;
					}
				}
				found_owner->last_notify_fetch = now;
				if (newer_soa) found_owner->last_notify_soa = newer_soa;
			}

			/* Background fetch for auth-dns... */
			lwsl_notice("%s: Mapped NOTIFY hash to subscribed domain: %s. Initiating fetch.\n", __func__, target_domain);

			{
				char hex_hash[LWS_GENHASH_LARGEST * 2 + 1];
				lws_hex_from_byte_array(info_hash->id, (size_t)info_hash->len, hex_hash, sizeof(hex_hash));
				/* a fresh fetch */
				dht_dnssec_fetch_fragments_reset(vhd, hex_hash);
			}

			struct lws_dht_dnssec_fetch_zone_args args;
			memset(&args, 0, sizeof(args));
			args.vhost = vhd->vhost;
			args.domain = target_domain;
			args.cache_dir = NULL;
			args.force_network = 1;
			args.cb = NULL; /* Local callback */
			args.opaque = NULL;

			{
				/*
				 * A fetch that times out strikes the notifier, and
				 * five strikes blacklist its address in the DHT
				 * core: only a source that proved it can receive
				 * at that address may be struck, or a forged
				 * NOTIFY gets any honest peer evicted for an hour
				 */
				struct notify_strike_tracking *trk =
					vhd->notify_verified ? malloc(sizeof(*trk)) : NULL;
				if (trk) {
					memset(trk, 0, sizeof(*trk));
					trk->vhd = vhd;
					if (from->sa_family == AF_INET) trk->sa.sa4 = *(const struct sockaddr_in *)from;
					else trk->sa.sa6 = *(const struct sockaddr_in6 *)from;
					args.cb = notify_fetch_completion_cb;
					args.opaque = trk;
					args.force_network = 1;
				}
			}

			if (found_sub && found_sub->sponge) {
				lws_sockaddr46 notifier;

				memset(&notifier, 0, sizeof(notifier));
				memcpy(&notifier, from, fromlen > sizeof(notifier) ?
						sizeof(notifier) : fromlen);
				dht_dnssec_fetch_zone(vhd->context, &args,
						      &notifier, 1);
			} else
				dht_dnssec_fetch_zone(vhd->context, &args,
						      NULL, 1);
		}

		/*
		 * [RELAY LOGIC] Even if we didn't find a local subscription or owner (found == 0),
		 * we might be a tracker/relay for other nodes who HAVE subscribed to us.
		 * We must relay the NOTIFY signal to our DHT subscribers.
		 */
		{
			uint8_t pseudo_sha256[32];
			memset(pseudo_sha256, 0, sizeof(pseudo_sha256));
			/* Use the SOA serial as the 'version' hash for subscriber change detection */
			pseudo_sha256[0] = (uint8_t)(newer_soa >> 56);
			pseudo_sha256[1] = (uint8_t)(newer_soa >> 48);
			pseudo_sha256[2] = (uint8_t)(newer_soa >> 40);
			pseudo_sha256[3] = (uint8_t)(newer_soa >> 32);
			pseudo_sha256[4] = (uint8_t)(newer_soa >> 24);
			pseudo_sha256[5] = (uint8_t)(newer_soa >> 16);
			pseudo_sha256[6] = (uint8_t)(newer_soa >> 8);
			pseudo_sha256[7] = (uint8_t)newer_soa;

			/* Pass the FULL incoming payload (serial + domain) to subscribers */
			int relayed = lws_dht_notify_subscribers(vhd->dht, info_hash, pseudo_sha256, (const uint8_t *)data, data_len);
			if (relayed > 0)
				lwsl_notice("%s: Relayed NOTIFY (len %d) to %d downstream DHT subscribers\n", __func__, (int)data_len, relayed);
		}

		if (!found) {
			char h1[128], h2[128] = "NONE";
			lws_hex_from_byte_array(info_hash->id, info_hash->len, h1, sizeof(h1));
			if(!lws_dll2_is_empty(&vhd->subscribed_domains)) {
				struct lws_dht_dnssec_subscribed_domain *sub = lws_container_of(lws_dll2_get_head(
					&vhd->subscribed_domains), struct lws_dht_dnssec_subscribed_domain, list);
				lws_hex_from_byte_array(sub->hash, info_hash->len, h2, sizeof(h2));
			}
			lwsl_notice("%s: Incoming NOTIFY hash (%s) does not match any active local subscriptions (first sub is %s). [RELAY ONLY]\n", __func__, h1, h2);
		}
		break;
	}
	case LWS_DHT_EVENT_SEARCH_DONE:
	case LWS_DHT_EVENT_SEARCH_DONE6: {
		struct vhd_dht_dnssec *vhd = (struct vhd_dht_dnssec *)closure;
		lwsl_notice("%s: Peer discovery completed (af=%d)! Probing known nodes for IPs...\n", __func__, event == LWS_DHT_EVENT_SEARCH_DONE ? 4 : 6);
		lws_dht_test_external_ips(vhd->dht);
		break;
	}
	case LWS_DHT_EVENT_TOKEN: {
		struct vhd_dht_dnssec *vhd = (struct vhd_dht_dnssec *)closure;
		struct lws_dht_dnssec_subscribed_domain *sub;
		uint8_t tid[16], current_payload_hash[32];
		/* what may point into cli_hex, so it lives as long as what */
		char cli_hex[LWS_GENHASH_LARGEST * 2 + 1];
		const char *what = NULL;

		/*
		 * The token answers a subscribe or get_peers of ours, and
		 * comes with the hash it was for: confirm it only for a zone
		 * we subscribe to, or the one our command-line GET is after
		 */
		if (!vhd->dht || !info_hash || !data || !data_len)
			break;

		memset(current_payload_hash, 0, sizeof(current_payload_hash));

		sub = dht_dnssec_find_sub(vhd, info_hash->id, info_hash->len);
		if (sub)
			what = sub->domain;
		else if (vhd->cli_get_hash || vhd->cli_get_domain) {
			char hex[LWS_GENHASH_LARGEST * 2 + 1];
			const char *get_hash = vhd->cli_get_hash;
			struct dht_fragment *frag;

			if (!get_hash) {
				char domain_str[256];
				struct lws_genhash_ctx pctx;
				uint8_t hash[LWS_GENHASH_LARGEST];

				lws_snprintf(domain_str, sizeof(domain_str),
					     "lws-dnssec-dht-%s",
					     vhd->cli_get_domain);
				if (lws_genhash_init(&pctx, LWS_DHT_STORE_GENHASH) ||
				    lws_genhash_update(&pctx, domain_str,
						       strlen(domain_str)) ||
				    lws_genhash_destroy(&pctx, hash))
					break;
				lws_hex_from_byte_array(hash,
					(size_t)lws_genhash_size(LWS_DHT_STORE_GENHASH),
					cli_hex, sizeof(cli_hex));
				get_hash = cli_hex;
			}

			lws_hex_from_byte_array(info_hash->id, info_hash->len,
						hex, sizeof(hex));
			if (!strcmp(hex, get_hash)) {
				what = get_hash;
				frag = dht_dnssec_find_fragment(vhd, get_hash);
				if (frag)
					memcpy(current_payload_hash,
					       frag->payload_hash,
					       sizeof(current_payload_hash));
			}
		}

		if (!what) {
			lwsl_info("%s: token for a hash we don't subscribe to\n",
				  __func__);
			break;
		}

		lws_get_random(vhd->context, tid, sizeof(tid));
		lws_dht_send_subscribe_confirm(vhd->dht, from, fromlen, tid,
					       sizeof(tid), info_hash,
					       (uint8_t *)data, data_len,
					       current_payload_hash, 1);
		lwsl_user("%s: Sent SUBSCRIBE_CONFIRM for %s\n", __func__, what);
		break;
	}
	case LWS_DHT_EVENT_EXTERNAL_ADDR:
	case LWS_DHT_EVENT_EXTERNAL_ADDR6: {
		struct vhd_dht_dnssec *vhd = (struct vhd_dht_dnssec *)closure;
		int is_shift = (info_hash != NULL);
		const struct lws_dht_consensus_info *ci = (const struct lws_dht_consensus_info *)data;
		if (ci) {
			lws_extip_report(vhd->context, LWS_EXTIP_SRC_DHT, (const lws_sockaddr46 *)&ci->ss,
						event == LWS_DHT_EVENT_EXTERNAL_ADDR ? AF_INET : AF_INET6,
						is_shift ? LWS_EXTIP_STATUS_CHANGED :
							   LWS_EXTIP_STATUS_DETECTED,
						(const lws_sockaddr46 *)ci->peer_ss,
						ci->num_peers);
		}
		break;
	}
	default:
		break;
	}
}

/*
 * The DHT hash a domain's zone is stored under, and its hex, derived as
 * do_fetch_zone() and the others do
 */

static int
dht_dnssec_domain_hash(const char *domain, uint8_t *hash, char *hex,
		       size_t hex_len)
{
	char clean[256], s[256];
	struct lws_genhash_ctx ctx;
	size_t n;

	/* the domain is the same with or without its root dot */
	lws_strncpy(clean, domain, sizeof(clean));
	n = strlen(clean);
	if (n && clean[n - 1] == '.')
		clean[n - 1] = '\0';

	lws_snprintf(s, sizeof(s), "lws-dnssec-dht-%s", clean);

	if (lws_genhash_init(&ctx, LWS_DHT_STORE_GENHASH) ||
	    lws_genhash_update(&ctx, s, strlen(s)) ||
	    lws_genhash_destroy(&ctx, hash))
		return 1;

	lws_hex_from_byte_array(hash, lws_genhash_size(LWS_DHT_STORE_GENHASH),
				hex, hex_len);

	return 0;
}

/* the serial of our copy of the zone stored under hash hex, if we have one */

static int
dht_dnssec_stored_serial(struct vhd_dht_dnssec *vhd, const char *hex,
			 uint32_t *serial)
{
	struct lws_dir_args da;
	char dir_path[256];

	memset(&da, 0, sizeof(da));
	da.prefix = hex;
	lws_snprintf(dir_path, sizeof(dir_path), "%s/%.2s/%.2s",
		     vhd->storage_path, hex, hex + 2);
	lws_dir(dir_path, &da, dht_dnssec_find_highest_serial_cb);
	if (!da.is_outdated) /* ie, found */
		return 1;

	*serial = (uint32_t)da.new_serial;

	return 0;
}

/*
 * query_serials(): we ask each node in our routing table which serial of a
 * zone it holds with "SOA_REQ <hash> 0 0 <nonce>", and it answers
 * "SOA_RSP <hash> <serial> <1 if it holds the zone, else 0> <nonce>".  The
 * nonce is random per query, so only a node we asked, that saw our question,
 * can answer it.  A node too old to know SOA_REQ just doesn't answer.
 */

/*
 * Each node asked takes one of the DHT's LWS_DHT_MAX_TS (64) transport
 * sequencers, and making one past that recycles the oldest, eg, one carrying
 * a zone fetch.  Concurrent queries ask the same routing table, so this many
 * is all the queries take between them, leaving the rest to the transfers.
 */
#define DHT_DNSSEC_SERIAL_QUERIES_MAX	16
#define DHT_DNSSEC_SERIAL_NODES_MAX	24
#define DHT_DNSSEC_SERIAL_NONCE_LEN	8

struct dht_dnssec_serial_node {
	lws_sockaddr46		sa;
	uint8_t			id[LWS_GENHASH_LARGEST];
	uint8_t			id_type;
	uint8_t			id_len;
	uint8_t			good;
	uint8_t			answered;
};

struct dht_dnssec_serial_query {
	lws_dll2_t		list;		/* serial_queries */
	struct vhd_dht_dnssec	*vhd;
	lws_sorted_usec_list_t	sul;		/* gives up on the rest */
	lws_dht_dnssec_serial_cb_t cb;
	void			*opaque;
	char			domain[256];
	char			hex[LWS_GENHASH_LARGEST * 2 + 1];
	uint8_t			nonce[DHT_DNSSEC_SERIAL_NONCE_LEN];
	int			count;
	int			pending;
	int			fill;		/* how many to take while adding */
	struct dht_dnssec_serial_node node[DHT_DNSSEC_SERIAL_NODES_MAX];
};

static void
dht_dnssec_serial_report(struct dht_dnssec_serial_query *q,
			 const struct dht_dnssec_serial_node *sn,
			 uint8_t state, uint32_t serial)
{
	uint8_t hbuf[sizeof(lws_dht_hash_t) + LWS_GENHASH_LARGEST];
	lws_dht_hash_t *id = (lws_dht_hash_t *)hbuf;
	struct lws_dht_dnssec_serial_report r;

	memset(&r, 0, sizeof(r));
	r.state = state;
	r.serial = serial;

	if (sn) {
		id->type = sn->id_type;
		id->len = sn->id_len;
		memcpy(id->id, sn->id, sn->id_len);

		r.sa = (const struct sockaddr *)&sn->sa;
		r.salen = sa46_socklen(&sn->sa);
		r.id = id;
		r.good = sn->good;
	}

	q->cb(q->opaque, q->domain, &r);
}

static void
dht_dnssec_serial_query_free(struct dht_dnssec_serial_query *q)
{
	lws_sul_cancel(&q->sul);
	lws_dll2_remove(&q->list);
	free(q);
}

/* everyone asked has been reported: say so, and we are done */

static void
dht_dnssec_serial_query_finish(struct dht_dnssec_serial_query *q)
{
	q->cb(q->opaque, q->domain, NULL);
	dht_dnssec_serial_query_free(q);
}

static void
dht_dnssec_serial_query_give_up(struct dht_dnssec_serial_query *q)
{
	int n;

	for (n = 0; n < q->count; n++)
		if (!q->node[n].answered)
			dht_dnssec_serial_report(q, &q->node[n],
					LWS_DHT_DNSSEC_SERIAL_NO_ANSWER, 0);

	dht_dnssec_serial_query_finish(q);
}

static void
dht_dnssec_serial_query_timeout_cb(lws_sorted_usec_list_t *sul)
{
	dht_dnssec_serial_query_give_up(lws_container_of(sul,
				struct dht_dnssec_serial_query, sul));
}

/* lws_dht_foreach_node() callback: note each node to ask */

static int
dht_dnssec_serial_add_node(void *user, const lws_dht_node_info_t *ni)
{
	struct dht_dnssec_serial_query *q =
				(struct dht_dnssec_serial_query *)user;
	struct dht_dnssec_serial_node *sn;

	int n;

	if (q->count >= q->fill)
		return 1; /* stop */

	if (ni->salen > sizeof(sn->sa) || !ni->id ||
	    ni->id->len > sizeof(sn->id) ||
	    (ni->sa->sa_family != AF_INET && ni->sa->sa_family != AF_INET6))
		return 0;

	/* a second pass over a table sees the first pass' nodes again */
	for (n = 0; n < q->count; n++)
		if (dht_dnssec_same_endpoint(&q->node[n].sa, ni->sa))
			return 0;

	sn = &q->node[q->count++];
	memcpy(&sn->sa, ni->sa, ni->salen);
	sn->id_type = ni->id->type;
	sn->id_len = ni->id->len;
	memcpy(sn->id, ni->id->id, ni->id->len);
	sn->good = ni->good;

	return 0;
}

/* drop the query of opaque, if any, without telling it any more */

static void
dht_dnssec_serial_query_drop(void *opaque)
{
	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
			lws_dll2_get_head(&serial_queries)) {
		struct dht_dnssec_serial_query *q = lws_container_of(d,
					struct dht_dnssec_serial_query, list);

		if (q->opaque == opaque)
			dht_dnssec_serial_query_free(q);
	} lws_end_foreach_dll_safe(d, d1);
}

static int
do_query_serials(struct lws_context *cx,
		 struct lws_dht_dnssec_query_serials_args *args)
{
	struct vhd_dht_dnssec *vhd = get_dnssec_vhd(cx, args->vhost);
	char buf[LWS_GENHASH_LARGEST * 2 + 64];
	uint8_t hash[LWS_GENHASH_LARGEST];
	struct dht_dnssec_serial_query *q;
	uint32_t serial = 0;
	int n, hl, held;

	dht_dnssec_serial_query_drop(args->opaque);
	if (args->is_cancel)
		return 0;

	if (!vhd || !args->cb || !args->domain ||
	    !lws_dht_valid_domain_name(args->domain) ||
	    lws_dll2_count(&serial_queries) >=
					DHT_DNSSEC_SERIAL_QUERIES_MAX)
		return 1;

	q = calloc(1, sizeof(*q));
	if (!q)
		return 1;

	q->vhd = vhd;
	q->cb = args->cb;
	q->opaque = args->opaque;
	lws_strncpy(q->domain, args->domain, sizeof(q->domain));

	if (dht_dnssec_domain_hash(args->domain, hash, q->hex, sizeof(q->hex)) ||
	    lws_get_random(cx, q->nonce, sizeof(q->nonce)) != sizeof(q->nonce)) {
		free(q);
		return 1;
	}

	/*
	 * Everyone the routing table knows, good or not, as many as we may:
	 * half each from IPv4 and IPv6 first, so one can't crowd out the
	 * other, then the rest from either
	 */
	if (vhd->dht) {
		q->fill = DHT_DNSSEC_SERIAL_NODES_MAX / 2;
		lws_dht_foreach_node(vhd->dht, AF_INET,
				     dht_dnssec_serial_add_node, q);
		q->fill = DHT_DNSSEC_SERIAL_NODES_MAX;
#if defined(LWS_WITH_IPV6)
		lws_dht_foreach_node(vhd->dht, AF_INET6,
				     dht_dnssec_serial_add_node, q);
#endif
		lws_dht_foreach_node(vhd->dht, AF_INET,
				     dht_dnssec_serial_add_node, q);
	}
	q->pending = q->count;
	lws_dll2_add_tail(&q->list, &serial_queries);

	/*
	 * our own copy needs no asking... look it up before the report, the
	 * order the report's arguments are evaluated in is unspecified
	 */
	held = !dht_dnssec_stored_serial(vhd, q->hex, &serial);
	dht_dnssec_serial_report(q, NULL, held ? LWS_DHT_DNSSEC_SERIAL_HELD :
						 LWS_DHT_DNSSEC_SERIAL_NONE,
				 serial);

	if (!q->pending) {
		dht_dnssec_serial_query_finish(q);
		return 0;
	}

	hl = lws_dht_msg_gen(buf, sizeof(buf) - sizeof(q->nonce), "SOA_REQ",
			     q->hex, 0, 0);
	if (hl < 0 || (size_t)hl >= sizeof(buf) - sizeof(q->nonce)) {
		/* cb has been called, so it ends as the contract says */
		dht_dnssec_serial_query_give_up(q);
		return 0;
	}
	memcpy(buf + hl, q->nonce, sizeof(q->nonce));

	for (n = 0; n < q->count; n++)
		lws_dht_send_data(vhd->dht,
				  (const struct sockaddr *)&q->node[n].sa, buf,
				  (size_t)hl + sizeof(q->nonce));

	lws_sul_schedule(cx, 0, &q->sul, dht_dnssec_serial_query_timeout_cb,
			 LWS_DHT_DNSSEC_SERIAL_QUERY_SECS * LWS_US_PER_SEC);

	return 0;
}

/* a node asks which serial of a zone we hold */

static int
verb_soa_req_handler(struct vhd_dht_dnssec *vhd,
		     struct lws_dht_verb_dispatch_args *args)
{
	const struct lws_dht_msg *msg = args->msg;
	char buf[LWS_GENHASH_LARGEST * 2 + 64];
	uint32_t serial = 0;
	int held, hl;

	if (msg->payload_len != DHT_DNSSEC_SERIAL_NONCE_LEN ||
	    !dht_dnssec_hash_token_ok(msg->hash))
		return 0;

	held = !dht_dnssec_stored_serial(vhd, msg->hash, &serial);

	hl = lws_dht_msg_gen(buf, sizeof(buf) - DHT_DNSSEC_SERIAL_NONCE_LEN,
			     "SOA_RSP", msg->hash, held ? serial : 0,
			     (unsigned long long)held);
	if (hl < 0 || (size_t)hl >= sizeof(buf) - DHT_DNSSEC_SERIAL_NONCE_LEN)
		return 0;

	memcpy(buf + hl, msg->payload, DHT_DNSSEC_SERIAL_NONCE_LEN);
	lws_dht_send_data(args->ctx, args->from, buf,
			  (size_t)hl + DHT_DNSSEC_SERIAL_NONCE_LEN);

	return 0;
}

/* a node we asked tells us which serial of the zone it holds */

static int
verb_soa_rsp_handler(struct vhd_dht_dnssec *vhd,
		     struct lws_dht_verb_dispatch_args *args)
{
	const struct lws_dht_msg *msg = args->msg;
	int n;

	if (msg->payload_len != DHT_DNSSEC_SERIAL_NONCE_LEN ||
	    msg->len > 1 || msg->offset > 0xffffffffull)
		return 0;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&serial_queries)) {
		struct dht_dnssec_serial_query *q = lws_container_of(d,
					struct dht_dnssec_serial_query, list);

		if (strcmp(q->hex, msg->hash) ||
		    lws_timingsafe_bcmp(q->nonce, msg->payload,
					sizeof(q->nonce)))
			continue;

		for (n = 0; n < q->count; n++) {
			struct dht_dnssec_serial_node *sn = &q->node[n];

			if (sn->answered ||
			    !dht_dnssec_same_endpoint(&sn->sa, args->from))
				continue;

			sn->answered = 1;
			dht_dnssec_serial_report(q, sn, msg->len ?
					LWS_DHT_DNSSEC_SERIAL_HELD :
					LWS_DHT_DNSSEC_SERIAL_NONE,
					(uint32_t)msg->offset);
			if (!--q->pending)
				dht_dnssec_serial_query_finish(q);
			break;
		}

		/* the nonce is only this query's */
		break;
	} lws_end_foreach_dll(d);

	return 0;
}

static int
verb_notc_handler(struct lws_dht_ctx *ctx, struct vhd_dht_dnssec *vhd, const struct lws_dht_msg *msg,
		  const struct sockaddr *from, size_t fromlen)
{
	if (msg->payload_len != 16) return 0;

	char buf[256];
	lws_dht_msg_gen(buf, sizeof(buf), "NOTIFY", msg->hash, 0, 0);
	size_t hl = strlen(buf);
	if (hl + 16 > sizeof(buf)) return 0;
	memcpy(buf + hl, msg->payload, 16);
	lws_dht_send_data(ctx, from, buf, hl + 16);
	return 0;
}

static int
dht_dnssec_notify_deferred_free(struct lws_dll2 *d, void *user)
{
	lws_dll2_remove(d);
	free(lws_container_of(d, struct notify_deferred, list));

	return 0;
}

/*
 * Act on the cookie-verified NOTIFYs.  This used to happen inside the NOTIFY
 * chunk's delivery, where the fetch's sends to up to 65 nodes made the DHT
 * recycle sequencers, including the one still delivering the chunk (G-181).
 * Here nothing is below us on the stack.
 */

static void
dht_dnssec_sul_notify_deferred_cb(lws_sorted_usec_list_t *sul)
{
	struct vhd_dht_dnssec *vhd = lws_container_of(sul,
				struct vhd_dht_dnssec, sul_notify_deferred);
	struct notify_deferred *nd;
	lws_dht_hash_t *idhash;
	lws_dll2_t *d;

	while ((d = lws_dll2_get_head(&vhd->notify_deferred))) {
		nd = lws_container_of(d, struct notify_deferred, list);
		lws_dll2_remove(d);

		idhash = lws_dht_hash_create(LWS_DHT_HASH_TYPE_SHA256,
					     sizeof(nd->hash), nd->hash);
		if (idhash) {
			vhd->notify_verified = 1;
			cb_dht(vhd, LWS_DHT_EVENT_NOTIFY, idhash, nd->serial,
			       sizeof(nd->serial),
			       (const struct sockaddr *)&nd->sa, nd->salen);
			vhd->notify_verified = 0;
			lws_dht_hash_destroy(&idhash);
		}

		free(nd);
	}
}

static int
verb_notify_handler(struct lws_dht_ctx *ctx, struct vhd_dht_dnssec *vhd, const struct lws_dht_msg *msg,
		    const struct sockaddr *from, size_t fromlen)
{
	if (msg->payload_len == 8) {
		/* Initial NOTIFY. Generate NOTC challenge. */
		uint8_t hash[LWS_GENHASH_LARGEST];

		if (notify_cookie(vhd, vhd->notify_secret, from, fromlen, hash))
			return 0;

		char buf[256];
		lws_dht_msg_gen(buf, sizeof(buf), "NOTC", msg->hash, 0, 0);
		size_t hl = strlen(buf);
		if (hl + 16 > sizeof(buf)) return 0;
		memcpy(buf + hl, msg->payload, 8);
		memcpy(buf + hl + 8, hash, 8);
		lws_dht_send_data(ctx, from, buf, hl + 16);
		return 0;
	} else if (msg->payload_len == 16) {
		/* Challenged NOTIFY. Verify cookie. */
		uint8_t hash[LWS_GENHASH_LARGEST], prev[LWS_GENHASH_LARGEST];
		const uint8_t *p = (const uint8_t *)msg->payload;
		int ok, cur_bad, prev_bad;

		if (notify_cookie(vhd, vhd->notify_secret, from, fromlen, hash) ||
		    notify_cookie(vhd, vhd->notify_secret_prev, from, fromlen,
				  prev))
			return 0;

		/*
		 * Constant-time: this is a MAC check, and a byte-at-a-time
		 * memcmp() would let a peer walk the cookie out of us.  The
		 * previous secret is still accepted so a challenge issued
		 * just before a rotation is not silently invalidated.
		 *
		 * Both comparisons are always performed, so the accept /
		 * reject timing does not reveal which secret (if any) the
		 * cookie matched.
		 */
		cur_bad = lws_timingsafe_bcmp(p + 8, hash, 8);
		prev_bad = lws_timingsafe_bcmp(p + 8, prev, 8);
		ok = !cur_bad || !prev_bad;

		if (!ok) {
			lwsl_notice("%s: NOTIFY cookie validation failed\n", __func__);
			return 0; /* Invalid cookie */
		}

		/* Valid cookie. Check if IP is blacklisted. */
		lws_sockaddr46 sa46;
		memset(&sa46, 0, sizeof(sa46));
		if (from->sa_family == AF_INET) {
			sa46.sa4 = *(const struct sockaddr_in *)from;
		} else {
			sa46.sa6 = *(const struct sockaddr_in6 *)from;
		}

		int strikes = 0;
		lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->notify_strikes)) {
			struct notify_strike *ns = lws_container_of(d, struct notify_strike, list);
			if (ns->sa.sa4.sin_family == sa46.sa4.sin_family) {
				if (ns->sa.sa4.sin_family == AF_INET && !memcmp(&ns->sa.sa4.sin_addr, &sa46.sa4.sin_addr, 4)) {
					strikes = ns->count; break;
				} else if (ns->sa.sa4.sin_family == AF_INET6 && !lws_sa46_compare_sin6_addr(&ns->sa.sa6.sin6_addr, &sa46.sa6.sin6_addr)) {
					strikes = ns->count; break;
				}
			}
		} lws_end_foreach_dll(d);

		if (strikes >= LWS_DHT_DNSSEC_NOTIFY_STRIKES_BLACKLIST) {
			lwsl_notice("%s: NOTIFY from blacklisted IP dropped (strikes: %d)\n", __func__, strikes);
			return 0;
		}

		/*
		 * The id is exactly 32 bytes: the parser only forces the hash
		 * token to be 2..127 hex digits, and lws_hex_to_byte_array()
		 * reports how many bytes it decoded rather than failing a short
		 * one, so a shorter hash would leave the tail of bin_hash unset
		 * and a longer one is not a SHA256 id at all
		 */
		uint8_t bin_hash[32] = { 0 };
		if (lws_hex_to_byte_array(msg->hash, bin_hash, sizeof(bin_hash)) !=
							(int)sizeof(bin_hash))
			return 0;

		/*
		 * Acting on it may send to every good node: not from inside
		 * the DHT's delivery of this chunk (G-181), but from the
		 * event loop.  A notifier that floods us with valid cookies
		 * only refills a short queue.
		 */
		if (fromlen > sizeof(sa46) ||
		    lws_dll2_count(&vhd->notify_deferred) >=
					DHT_DNSSEC_NOTIFY_DEFERRED_MAX) {
			lwsl_notice("%s: NOTIFY queue full, dropped\n", __func__);
			return 0;
		}

		struct notify_deferred *nd = malloc(sizeof(*nd));
		if (!nd)
			return 0;

		memset(nd, 0, sizeof(*nd));
		nd->sa = sa46;
		nd->salen = fromlen;
		memcpy(nd->hash, bin_hash, sizeof(nd->hash));
		memcpy(nd->serial, p, sizeof(nd->serial));
		lws_dll2_add_tail(&nd->list, &vhd->notify_deferred);

		lws_sul_schedule(vhd->context, 0, &vhd->sul_notify_deferred,
				 dht_dnssec_sul_notify_deferred_cb, 1);
	}
	return 0;
}

/* --- Timers --- */

static void
sul_stats_cb(struct lws_sorted_usec_list *sul)
{
	struct vhd_dht_dnssec *vhd = lws_container_of(sul, struct vhd_dht_dnssec, sul_stats);
	lws_sul_schedule(vhd->context, 0, &vhd->sul_stats, sul_stats_cb, 5 * LWS_US_PER_SEC);
}

static void dht_dnssec_sul_cap_cb(struct lws_sorted_usec_list *sul);
static void
dht_dnssec_sul_put_cb(struct lws_sorted_usec_list *sul);

static void
dht_dnssec_sul_timeout_cb(struct lws_sorted_usec_list *sul)
{
	struct vhd_dht_dnssec *vhd = lws_container_of(sul, struct vhd_dht_dnssec, sul_timeout);

	if (vhd->put_retries >= 3) {
		lwsl_err("%s: UDP timeout threshold reached. Aborting.\n", __func__);
		if (vhd->cb_completion && !vhd->cli_put_file)
			vhd->cb_completion(vhd->cb_closure, 1);
		return;
	}

	vhd->put_retries++;
	lwsl_user("%s: UDP timeout, initiating retry %d/3\n", __func__, vhd->put_retries);

	if (vhd->cli_get_hash || vhd->cli_get_domain ||
	    dht_dnssec_find_fragment(vhd, NULL)) {
		struct dht_fragment *frag;

		/* our own fetch: an inbound PUT is nothing to retry */
		frag = dht_dnssec_find_fragment(vhd, vhd->cli_get_hash);

		if (frag) {
			/* Retry next chunk specifically */
			char req_buf[128];
			size_t next_len = 1024;

			if (frag->received_len + next_len > frag->total_len)
				next_len = (size_t)(frag->total_len - frag->received_len);

			lwsl_user("%s: Retrying GET offset %llu\n", __func__, (unsigned long long)frag->received_len);
			lws_dht_msg_gen(req_buf, sizeof(req_buf), "GET", frag->safe_hash, frag->received_len, (unsigned long long)next_len);

			if (frag->from_salen > 0) {
				lws_dht_send_data(vhd->dht, (struct sockaddr *)&frag->from_sa, req_buf, strlen(req_buf));
			} else {
				lwsl_err("%s: Missing from_sa for retry!\n", __func__);
			}
			lws_sul_schedule(vhd->context, 0, &vhd->sul_timeout, dht_dnssec_sul_timeout_cb, 3 * LWS_US_PER_SEC);
		} else {
			/* First chunk timeout */
			dht_dnssec_sul_get_cb(&vhd->sul_bulk);
		}
	}
}

/* no answer to our CAP_REQ or PUT chunk: resend it, or give up on it */

static void
dht_dnssec_sul_upload_timeout_cb(struct lws_sorted_usec_list *sul)
{
	struct vhd_dht_dnssec *vhd = lws_container_of(sul,
					struct vhd_dht_dnssec, sul_upload);

	if (vhd->upload_retries >= 3) {
		/* DIAGNOSTIC (temporary): what to look at next */
		lwsl_err("%s: no answer from %s:%d for %s, giving up.  Its log "
			 "says if our CAP_REQ arrived (\"CAP_REQ from\"), and "
			 "ours or its say STUCK SENDING / STUCK RECEIVING if "
			 "the answer is stuck between us\n",
			 __func__, vhd->target_ip, vhd->target_port,
			 vhd->cli_put_file);
		dht_dnssec_upload_finish(vhd, 1);
		return;
	}

	vhd->upload_retries++;
	lwsl_user("%s: UDP timeout, initiating retry %d/3\n", __func__,
		  vhd->upload_retries);

	if (vhd->put_started)
		dht_dnssec_sul_put_cb(&vhd->sul_upload_tx);
	else
		dht_dnssec_sul_cap_cb(&vhd->sul_upload_tx);
}

static void
dht_dnssec_sul_cap_cb(struct lws_sorted_usec_list *sul)
{
	struct vhd_dht_dnssec *vhd = lws_container_of(sul, struct vhd_dht_dnssec, sul_upload_tx);
	lws_sockaddr46 sa46;
	char buf[256], my_id_hex[41];

	if (lws_sa46_parse_numeric_address(vhd->target_ip, &sa46) < 0) {
		/* Try synchronous host resolution if it's not a raw IP */
		struct addrinfo hints, *result;
		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_INET;

		if (getaddrinfo(vhd->target_ip, NULL, &hints, &result) == 0 && result) {
			sa46.sa4 = *(struct sockaddr_in *)result->ai_addr;
			freeaddrinfo(result);
		} else {
			lwsl_err("Failed to resolve target-ip: %s\n", vhd->target_ip);
			dht_dnssec_upload_finish(vhd, 1);
			return;
		}
	}
	sa46_sockport(&sa46, htons((uint16_t)vhd->target_port));

	const lws_dht_hash_t *myid = lws_dht_get_myid(vhd->dht);
	lws_hex_from_byte_array((const uint8_t *)myid->id, myid->len, my_id_hex, sizeof(my_id_hex));

	lwsl_user("Sending CAP_REQ to %s:%d (myid %s) for %s\n", vhd->target_ip, vhd->target_port, my_id_hex, vhd->cli_put_file);

	/* only this node's CAP_RSP counts, see verb_cap_rsp_handler() */
	vhd->upload_sa = sa46;

	lws_dht_msg_gen(buf, sizeof(buf), "CAP_REQ", my_id_hex, 0, 0);
	lws_dht_send_data(vhd->dht, (struct sockaddr *)&sa46, buf, strlen(buf));

	lws_sul_schedule(vhd->context, 0, &vhd->sul_upload,
			 dht_dnssec_sul_upload_timeout_cb, DHT_UPLOAD_TIMEOUT_US);
}

static void
dht_dnssec_upload_job_free(struct dht_upload_job *job)
{
	free(job->jws_filepath);
	free(job->domain);
	free(job);
}

static void
dht_dnssec_sul_upload_retry_cb(struct lws_sorted_usec_list *sul)
{
	struct vhd_dht_dnssec *vhd = lws_container_of(sul,
				struct vhd_dht_dnssec, sul_upload_retry);

	if (!vhd->upload_job && !vhd->cli_put_file)
		start_next_dht_upload(vhd);
}

/*
 * Start the first queued publication that is not backing off from a
 * failure, or if they all are, come back when the first one is due
 */

static void
start_next_dht_upload(struct vhd_dht_dnssec *vhd)
{
	struct dht_upload_job *job = NULL;
	lws_usec_t now = lws_now_usecs(), next = 0;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->upload_queue)) {
		struct dht_upload_job *j = lws_container_of(d,
					struct dht_upload_job, list);

		if (j->due <= now) {
			job = j;
			break;
		}
		if (!next || j->due < next)
			next = j->due;
	} lws_end_foreach_dll(d);

	if (!job) {
		if (next)
			lws_sul_schedule(vhd->context, 0, &vhd->sul_upload_retry,
					 dht_dnssec_sul_upload_retry_cb,
					 next - now);
		return;
	}

	lws_dll2_remove(&job->list);
	vhd->upload_job		= job;
	vhd->cli_put_file	= job->jws_filepath;
	vhd->cli_domain		= job->domain;

	vhd->bulk_sent = 0;
	vhd->put_started = 0;
	vhd->upload_retries = 0;
	/* no chunk of this upload is in flight yet, so no ACK or ERR is ours */
	vhd->current_fragment_hash[0] = '\0';
	memset(&vhd->upload_sa, 0, sizeof(vhd->upload_sa));

	lwsl_notice("Starting internal DHT upload sequence for %s\n", vhd->cli_put_file);

	if (!vhd->target_ip || !vhd->target_ip[0]) {
		lwsl_err("Cannot begin upload for %s: no DHT policy seeds were found!\n", vhd->cli_put_file);
		dht_dnssec_upload_finish(vhd, 1);
		return;
	}

	dht_dnssec_sul_cap_cb(&vhd->sul_upload_tx);
}

/*
 * Every end of an upload comes here, so the next one always starts.  A
 * queued publication that failed goes back on the queue to be tried again
 * later, unless the same file is already queued again: the monitor only
 * queues a zone when it changes, so nothing else would ever publish it.
 * A --put-file upload is the whole job of the process, so it just reports.
 */

static void
dht_dnssec_upload_finish(struct vhd_dht_dnssec *vhd, int failed)
{
	struct dht_upload_job *job = vhd->upload_job;
	lws_usec_t delay;
	unsigned int n;

	lws_sul_cancel(&vhd->sul_upload);
	lws_sul_cancel(&vhd->sul_upload_tx);
	vhd->put_started = 0;
	vhd->upload_retries = 0;
	vhd->current_fragment_hash[0] = '\0';
	memset(&vhd->upload_sa, 0, sizeof(vhd->upload_sa));

	if (!job) {
		if (vhd->cb_completion)
			vhd->cb_completion(vhd->cb_closure, failed);
		return;
	}

	vhd->upload_job		= NULL;
	vhd->cli_put_file	= NULL;
	vhd->cli_domain		= NULL;

	if (!failed) {
		dht_dnssec_upload_job_free(job);
		goto next;
	}

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->upload_queue)) {
		struct dht_upload_job *j = lws_container_of(d,
					struct dht_upload_job, list);

		if (!strcmp(j->jws_filepath, job->jws_filepath)) {
			dht_dnssec_upload_job_free(job);
			goto next;
		}
	} lws_end_foreach_dll(d);

	delay = DHT_UPLOAD_RETRY_US;
	for (n = 0; n < job->fails && delay < DHT_UPLOAD_RETRY_MAX_US; n++)
		delay *= 2;
	if (delay > DHT_UPLOAD_RETRY_MAX_US)
		delay = DHT_UPLOAD_RETRY_MAX_US;

	job->fails++;
	job->due = lws_now_usecs() + delay;
	lws_dll2_add_tail(&job->list, &vhd->upload_queue);

	lwsl_warn("%s: publishing %s failed (%u in a row), retrying in %ds\n",
		  __func__, job->jws_filepath, job->fails,
		  (int)(delay / LWS_US_PER_SEC));

next:
	start_next_dht_upload(vhd);
}

static void
dht_dnssec_sul_put_cb(struct lws_sorted_usec_list *sul)
{
	struct vhd_dht_dnssec *vhd = lws_container_of(sul, struct vhd_dht_dnssec, sul_upload_tx);
	char hash_hex[LWS_GENHASH_LARGEST * 2 + 1], header[256], packet[1500];
	uint8_t hash[LWS_GENHASH_LARGEST];
	struct lws_genhash_ctx ctx;
	lws_sockaddr46 sa46;
	int fd, n, hlen;
	struct stat st;
	char buf[1500];

	if (lws_sa46_parse_numeric_address(vhd->target_ip, &sa46) < 0) {
		/* Try synchronous host resolution if it's not a raw IP */
		struct addrinfo hints, *result;
		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_INET;

		if (getaddrinfo(vhd->target_ip, NULL, &hints, &result) == 0 && result) {
			sa46.sa4 = *(struct sockaddr_in *)result->ai_addr;
			freeaddrinfo(result);
		} else {
			lwsl_err("Failed to resolve target-ip: %s\n", vhd->target_ip);
			dht_dnssec_upload_finish(vhd, 1);
			return;
		}
	}
	sa46_sockport(&sa46, htons((uint16_t)vhd->target_port));

	lwsl_user("Sending PUT %s to %s:%d\n", vhd->cli_put_file, vhd->target_ip, vhd->target_port);

	fd = open(vhd->cli_put_file, O_RDONLY);
	if (fd < 0) {
		lwsl_err("Cannot open %s\n", vhd->cli_put_file);
		dht_dnssec_upload_finish(vhd, 1);
		return;
	}
	if (fstat(fd, &st) < 0) {
		lwsl_err("Cannot stat %s\n", vhd->cli_put_file);
		close(fd);
		dht_dnssec_upload_finish(vhd, 1);
		return;
	}

	vhd->bulk_total = (unsigned long long)st.st_size;
	if (lseek(fd, (off_t)vhd->bulk_sent, SEEK_SET) < 0) {
		close(fd);
		dht_dnssec_upload_finish(vhd, 1);
		return;
	}

	n = (int)read(fd, buf + 256, 1024);
	close(fd);

	if (n <= 0) {
		lwsl_err("%s: %s: nothing to send at %llu of %llu\n", __func__,
			 vhd->cli_put_file, (unsigned long long)vhd->bulk_sent,
			 (unsigned long long)vhd->bulk_total);
		dht_dnssec_upload_finish(vhd, 1);
		return;
	}

	/*
	 * The domain-derived key is only meaningful to the peer's dnssec PUT
	 * handler, which intercepts transfers by sniffing the first payload
	 * byte for a JWS.  Anything else falls through to the content-
	 * addressed object store there, which must refuse it: the key we
	 * would advertise is not the hash of the bytes we would send.  A
	 * raw file belongs to the object-store plugin's own PUT task, so
	 * leave it to that rather than start a transfer that can only die
	 * at the peer's content check.
	 */
	if (!vhd->bulk_sent && buf[256] != 'e' && buf[256] != '{') {
		if (vhd->upload_job) {
			/* only JWS are queued: it is being rewritten */
			lwsl_warn("%s: %s is not a JWS\n", __func__,
				  vhd->cli_put_file);
			dht_dnssec_upload_finish(vhd, 1);
			return;
		}
		lwsl_notice("%s: %s is not a JWS zonefile, leaving it to the "
			    "object store PUT\n", __func__, vhd->cli_put_file);
		vhd->put_started = 1;
		return;
	}

	{
		char domain_str[256];

		if (!vhd->cli_domain) {
			lwsl_err("No domain specified for zone file upload (use --domain)\n");
			dht_dnssec_upload_finish(vhd, 1);
			return;
		}

		lws_snprintf(domain_str, sizeof(domain_str), "lws-dnssec-dht-%s", vhd->cli_domain);

		if (lws_genhash_init(&ctx, LWS_DHT_STORE_GENHASH) ||
		    lws_genhash_update(&ctx, domain_str, strlen(domain_str)) ||
		    lws_genhash_destroy(&ctx, hash)) {
			lwsl_err("Hash calculation failed\n");
			dht_dnssec_upload_finish(vhd, 1);
			return;
		}
	}

	lws_hex_from_byte_array(hash, (size_t)lws_genhash_size(LWS_DHT_STORE_GENHASH), hash_hex, sizeof(hash_hex));

	/* remember which object we are uploading, and to whom, so
	 * verb_ack_handler() and verb_err_handler() can refuse ACKs and ERRs
	 * that are not about it */
	lws_strncpy(vhd->current_fragment_hash, hash_hex,
		    sizeof(vhd->current_fragment_hash));
	vhd->upload_sa = sa46;

	hlen = lws_dht_msg_gen((char *)header, sizeof(header), "PUT",
			hash_hex, vhd->bulk_sent, (unsigned long long)st.st_size);
	memcpy(packet, header, (size_t)hlen);
	memcpy(packet + hlen, buf + 256, (size_t)n);

	lws_dht_send_data(vhd->dht, (struct sockaddr *)&sa46, packet, (size_t)(hlen + n));

	lws_sul_schedule(vhd->context, 0, &vhd->sul_upload,
			 dht_dnssec_sul_upload_timeout_cb,
			 vhd->bulk_sent + (uint64_t)n >= vhd->bulk_total ?
				DHT_UPLOAD_VALIDATE_TIMEOUT_US :
				DHT_UPLOAD_TIMEOUT_US);
}

static void
dht_dnssec_sul_get_cb(struct lws_sorted_usec_list *sul)
{
	struct vhd_dht_dnssec *vhd = lws_container_of(sul, struct vhd_dht_dnssec, sul_bulk);
	lws_sockaddr46 sa46;
	char buf[256];
	const char *get_hash = vhd->cli_get_hash;
	char computed_hash_hex[LWS_GENHASH_LARGEST * 2 + 1];

	if (!get_hash && vhd->cli_get_domain) {
		char domain_str[256];
		struct lws_genhash_ctx ctx;
		uint8_t hash[LWS_GENHASH_LARGEST];

		lws_snprintf(domain_str, sizeof(domain_str), "lws-dnssec-dht-%s", vhd->cli_get_domain);
		if (!lws_genhash_init(&ctx, LWS_DHT_STORE_GENHASH) &&
		    !lws_genhash_update(&ctx, domain_str, strlen(domain_str)) &&
		    !lws_genhash_destroy(&ctx, hash)) {
			lws_hex_from_byte_array(hash, (size_t)lws_genhash_size(LWS_DHT_STORE_GENHASH), computed_hash_hex, sizeof(computed_hash_hex));
			get_hash = computed_hash_hex;
		}
	}

	if (!get_hash) {
		lwsl_err("No hash or domain specified for GET\n");
		return;
	}

	if (lws_sa46_parse_numeric_address(vhd->target_ip, &sa46) < 0) {
		struct addrinfo hints, *result;
		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_INET;

		if (getaddrinfo(vhd->target_ip, NULL, &hints, &result) == 0 && result) {
			sa46.sa4 = *(struct sockaddr_in *)result->ai_addr;
			freeaddrinfo(result);
		} else {
			lwsl_err("Failed to resolve target-ip: %s\n", vhd->target_ip);
			return;
		}
	}
	sa46_sockport(&sa46, htons((uint16_t)vhd->target_port));

	lwsl_user("Sending GET %s to %s:%d\n", get_hash, vhd->target_ip, vhd->target_port);

	lws_dht_msg_gen(buf, sizeof(buf), "GET", get_hash, 0, 1024);
	lws_dht_send_data(vhd->dht, (struct sockaddr *)&sa46, buf, strlen(buf));

	/* Schedule UDP timeout for 3 seconds */
	lws_sul_schedule(vhd->context, 0, &vhd->sul_timeout, dht_dnssec_sul_timeout_cb, 3 * LWS_US_PER_SEC);
}

static void
dht_dnssec_sul_bulk_cb(struct lws_sorted_usec_list *sul)
{
	struct vhd_dht_dnssec *vhd = lws_container_of(sul, struct vhd_dht_dnssec, sul_bulk);
	char hash_hex[LWS_GENHASH_LARGEST * 2 + 1], header[256], packet[1500];
	uint8_t hash[LWS_GENHASH_LARGEST];
	struct lws_genhash_ctx ctx;
	lws_sockaddr46 sa46;
	int hlen;
	char buf[1024];

	if (lws_sa46_parse_numeric_address(vhd->target_ip, &sa46) < 0) {
		struct addrinfo hints, *result;
		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_INET;

		if (getaddrinfo(vhd->target_ip, NULL, &hints, &result) == 0 && result) {
			sa46.sa4 = *(struct sockaddr_in *)result->ai_addr;
			freeaddrinfo(result);
		} else {
			lwsl_err("Failed to resolve target-ip: %s\n", vhd->target_ip);
			if (vhd->cb_completion)
				vhd->cb_completion(vhd->cb_closure, 1);
			return;
		}
	}
	sa46_sockport(&sa46, htons((uint16_t)vhd->target_port));

	lwsl_user("Sending mock bulk data to %s:%d\n", vhd->target_ip, vhd->target_port);

	memset(buf, 0x42, sizeof(buf));

	if (lws_genhash_init(&ctx, LWS_DHT_STORE_GENHASH) ||
	    lws_genhash_update(&ctx, buf, sizeof(buf)) ||
	    lws_genhash_destroy(&ctx, hash)) {
		lwsl_err("Hash calculation failed\n");
		if (vhd->cb_completion)
			vhd->cb_completion(vhd->cb_closure, 1);
		return;
	}
	lws_hex_from_byte_array(hash, (size_t)lws_genhash_size(LWS_DHT_STORE_GENHASH), hash_hex, sizeof(hash_hex));

	if (vhd->gen_manifest) {
		printf("%s\n", hash_hex);
		fflush(stdout);
	}

	hlen = lws_dht_msg_gen((char *)header, sizeof(header), "PUT",
			hash_hex, 0, sizeof(buf));
	if (hlen < 0) {
		if (vhd->cb_completion)
			vhd->cb_completion(vhd->cb_closure, 1);
		return;
	}
	memcpy(packet, header, (size_t)hlen);
	memcpy(packet + hlen, buf, sizeof(buf));

	lws_dht_send_data(vhd->dht, (struct sockaddr *)&sa46, packet, (size_t)hlen + sizeof(buf));
}

static void
dht_dnssec_sul_manifest_rcv_cb(struct lws_sorted_usec_list *sul)
{
	struct vhd_dht_dnssec *vhd = lws_container_of(sul, struct vhd_dht_dnssec, sul_bulk);
	char buf[128], *p;

	if (!fgets(buf, sizeof(buf), stdin)) {
		lwsl_err("Failed to read manifest from stdin\n");
		if (vhd->cb_completion)
			vhd->cb_completion(vhd->cb_closure, 1);
		return;
	}

	p = (char *)strchr(buf, '\n');
	if (p) *p = 0;

	lws_strncpy(vhd->manifest_hashes[0], buf, sizeof(vhd->manifest_hashes[0]));
	vhd->cli_get_hash = vhd->manifest_hashes[0];
	lwsl_user("Receiver parsed hash: %s\n", vhd->cli_get_hash);

	dht_dnssec_sul_get_cb(&vhd->sul_bulk);
}

/* --- Protocol Handler --- */

static int
lws_dht_dnssec_temp_record_destroy(struct lws_dll2 *d, void *user)
{
	struct lws_dht_dnssec_temp_record *rec =
		lws_container_of(d, struct lws_dht_dnssec_temp_record, list);

	lws_sul_cancel(&rec->sul_ttl);
	lws_dll2_remove(&rec->list);
	if (rec->zone_str)
		free(rec->zone_str);
	free(rec);

	return 0;
}

static int
lws_dht_dnssec_domain_destroy(struct lws_dll2 *d, void *user)
{
	struct lws_dht_dnssec_domain *dom =
		lws_container_of(d, struct lws_dht_dnssec_domain, list);

	lws_dll2_foreach_safe(&dom->owner_temp_records, NULL, lws_dht_dnssec_temp_record_destroy);
	lws_dll2_remove(&dom->list);
	free(dom);

	return 0;
}

struct dht_dnssec_sweep_args {
	struct vhd_dht_dnssec *vhd;
	int items_scanned;
};

static int
dht_dnssec_sweep_level2_cb(const char *dirpath, void *user, struct lws_dir_entry *lde)
{
	if (lde->type == LDOT_FILE) {
		size_t nl = strlen(lde->name);
		uint64_t now = (uint64_t)lws_now_secs();

		if (nl > 4 && !strcmp(lde->name + nl - 4, ".hwm")) {
			struct dht_dnssec_hwm hwm;
			char fp[1024];

			/* never unlink a truncated path */
			if (lws_snprintf(fp, sizeof(fp), "%s/%s", dirpath,
					 lde->name) >= (int)sizeof(fp))
				return 0;

			/*
			 * The mark of a zone whose newest version we took
			 * expired long enough ago that anything older than it
			 * has too.  One we can't read is kept: it still
			 * refuses the zone, and it is logged by the read.
			 */
			if (dht_dnssec_hwm_read_path(fp, &hwm) ==
							DHT_DNSSEC_HWM_OK &&
			    hwm.expiry + DHT_DNSSEC_HWM_KEEP_SECS < now) {
				lwsl_notice("Expunging high-water mark %s\n", fp);
				unlink(fp);
			}

			return 0;
		}

		if (nl > 8 && !strcmp(lde->name + nl - 8, ".hwm.tmp")) {
			struct stat st;
			char fp[1024];
			int fd;

			/* never unlink a truncated path */
			if (lws_snprintf(fp, sizeof(fp), "%s/%s", dirpath,
					 lde->name) >= (int)sizeof(fp))
				return 0;

			/*
			 * A mark being written is renamed into place in the
			 * same call that created it: one still here a while
			 * later was left by a crash, or a failed write.  Marks
			 * are only written from this, the service thread.
			 */
			fd = open(fp, O_RDONLY);
			if (fd < 0)
				return 0;
			if (!fstat(fd, &st) &&
			    (uint64_t)st.st_mtime + DHT_DNSSEC_HWM_TMP_STALE_SECS
									< now) {
				lwsl_notice("Expunging stale %s\n", fp);
				unlink(fp);
			}
			close(fd);

			return 0;
		}

		if (nl > 8 && !strcmp(lde->name + nl - 8, ".payload")) {
			uint64_t sig_expiry = 0;
			int is_legacy = dht_dnssec_payload_sig_expiry(lde->name,
								&sig_expiry);

			if (is_legacy || (sig_expiry > 0 && sig_expiry < now)) {
				char fp[1024], *p;
				/* never unlink a truncated path */
				if (lws_snprintf(fp, sizeof(fp), "%s/%s", dirpath,
						 lde->name) >= (int)sizeof(fp))
					return 0;
				lwsl_notice("Expunging %s payload %s\n", is_legacy ? "legacy" : "expired", fp);
				unlink(fp);

				char hash[128];
				p = (char *)lde->name;
				int i = 0;
				while (p < lde->name + nl && *p != '_' && *p != '.' && i < (int)sizeof(hash) - 1) {
					hash[i++] = *p++;
				}
				hash[i] = '\0';
				if (lws_snprintf(fp, sizeof(fp), "%s/%s", dirpath,
						 hash) < (int)sizeof(fp))
					unlink(fp);
			}
		}
	}
	return 0;
}

static int
dht_dnssec_sweep_level1_cb(const char *dirpath, void *user, struct lws_dir_entry *lde)
{
	struct dht_dnssec_sweep_args *a = (struct dht_dnssec_sweep_args *)user;
	if (lde->type == LDOT_DIR && lde->name[0] != '.') {
		a->items_scanned++;
		char next_path[1024];
		lws_snprintf(next_path, sizeof(next_path), "%s/%s", dirpath, lde->name);
		lws_dir(next_path, a, dht_dnssec_sweep_level2_cb);
	}
	return 0;
}

static void
dht_dnssec_sul_dump_cb(lws_sorted_usec_list_t *sul)
{
	struct vhd_dht_dnssec *vhd = lws_container_of(sul, struct vhd_dht_dnssec, sul_dump);
	struct dht_dnssec_sweep_args a;
	int tries = 0;

	memset(&a, 0, sizeof(a));
	a.vhd = vhd;

	while (tries < 256) {
		char target_prefix[4];
		lws_snprintf(target_prefix, sizeof(target_prefix), "%02x", vhd->sweep_prefix_idx);

		char next_path[1024];
		lws_snprintf(next_path, sizeof(next_path), "%s/%s", vhd->storage_path, target_prefix);

		struct stat st;
		if (stat(next_path, &st) == 0 && S_ISDIR(st.st_mode)) {
			lws_dir(next_path, &a, dht_dnssec_sweep_level1_cb);
			vhd->sweep_prefix_idx = (vhd->sweep_prefix_idx + 1) & 0xff;
			if (a.items_scanned > 0)
				break;
		} else {
			vhd->sweep_prefix_idx = (vhd->sweep_prefix_idx + 1) & 0xff;
		}
		tries++;
	}

	/* Periodic DHT Routing Table dumps have been disabled */
	/* Re-schedule the sweep every 60 seconds */
	lws_sul_schedule(vhd->context, 0, &vhd->sul_dump, dht_dnssec_sul_dump_cb, 60 * LWS_US_PER_SEC);
}

/*
 * The sponge's sweep, see LWS_DHT_DNSSEC_SPONGE_MAX_KB_DEF.  The store is
 * <storage>/<h0h1>/<h2h3>/, with a zone's JWS as <hash> and its payload as
 * <hash>_<ttl>_<sig>_<serial>.payload: those are a sponge copy's, unless
 * auth-dns serves the zone.  Its <hash>.hwm stays, to keep refusing older
 * versions of it.
 */

struct dht_dnssec_sponge_walk {
	struct vhd_dht_dnssec	*vhd;
	uint64_t		bytes;		/* of the sponge's copies */
	time_t			oldest_mtime;
	char			oldest[65];	/* the copy stored longest ago */
};

/* the hash a stored zone's file is for, or nonzero if it isn't one */

static int
dht_dnssec_sponge_file_hash(const char *name, char *hash65)
{
	int n;

	for (n = 0; n < 64; n++)
		if (!name[n] || !strchr("0123456789abcdef", name[n]))
			return 1;

	if (name[64] && name[64] != '_')
		return 1;

	memcpy(hash65, name, 64);
	hash65[64] = '\0';

	return 0;
}

static int
dht_dnssec_sponge_walk_file_cb(const char *dirpath, void *user,
			       struct lws_dir_entry *lde)
{
	struct dht_dnssec_sponge_walk *w = (struct dht_dnssec_sponge_walk *)user;
	struct lws_dht_dnssec_subscribed_domain *sub;
	uint8_t raw[32];
	char hash[65], fp[1024];
	struct stat st;

	if (lde->type != LDOT_FILE ||
	    dht_dnssec_sponge_file_hash(lde->name, hash) ||
	    lws_hex_to_byte_array(hash, raw, sizeof(raw)) != (int)sizeof(raw))
		return 0;

	sub = dht_dnssec_find_sub(w->vhd, raw, sizeof(raw));
	if (sub && !sub->sponge)
		return 0; /* auth-dns serves it */
	if (sub)
		sub->held = 1;

	if (lws_snprintf(fp, sizeof(fp), "%s/%s", dirpath, lde->name) >=
								(int)sizeof(fp) ||
	    stat(fp, &st))
		return 0;

	w->bytes += (uint64_t)st.st_size;

	/* not one we are taking in now */
	if ((!w->oldest[0] || st.st_mtime < w->oldest_mtime) &&
	    !dht_dnssec_find_fragment(w->vhd, hash) &&
	    !dht_dnssec_find_fetch_req(w->vhd, hash)) {
		w->oldest_mtime = st.st_mtime;
		lws_strncpy(w->oldest, hash, sizeof(w->oldest));
	}

	return 0;
}

/* the path of a <h0h1> or <h2h3> directory below dirpath, or nonzero */

static int
dht_dnssec_sponge_hex_dir(const char *dirpath, struct lws_dir_entry *lde,
			  char *next, size_t len)
{
	if (lde->type != LDOT_DIR || strlen(lde->name) != 2 ||
	    !strchr("0123456789abcdef", lde->name[0]) ||
	    !strchr("0123456789abcdef", lde->name[1]))
		return 1;

	return lws_snprintf(next, len, "%s/%s", dirpath, lde->name) >= (int)len;
}

static int
dht_dnssec_sponge_walk_h2h3_cb(const char *dirpath, void *user,
			       struct lws_dir_entry *lde)
{
	char next[1024];

	if (!dht_dnssec_sponge_hex_dir(dirpath, lde, next, sizeof(next)))
		lws_dir(next, user, dht_dnssec_sponge_walk_file_cb);

	return 0;
}

static int
dht_dnssec_sponge_walk_h0h1_cb(const char *dirpath, void *user,
			       struct lws_dir_entry *lde)
{
	char next[1024];

	if (!dht_dnssec_sponge_hex_dir(dirpath, lde, next, sizeof(next)))
		lws_dir(next, user, dht_dnssec_sponge_walk_h2h3_cb);

	return 0;
}

static int
dht_dnssec_sponge_evict_cb(const char *dirpath, void *user,
			   struct lws_dir_entry *lde)
{
	char hash[65], fp[1024];

	if (lde->type == LDOT_FILE &&
	    !dht_dnssec_sponge_file_hash(lde->name, hash) &&
	    !strcmp(hash, (const char *)user) &&
	    lws_snprintf(fp, sizeof(fp), "%s/%s", dirpath, lde->name) <
							(int)sizeof(fp))
		unlink(fp);

	return 0;
}

static void
dht_dnssec_sub_free(struct lws_dht_dnssec_subscribed_domain *sub)
{
	lws_sul_cancel(&sub->sul_refetch);
	lws_dll2_remove(&sub->list);
	free(sub);
}

static void
dht_dnssec_sponge_evict(struct vhd_dht_dnssec *vhd, const char *hash)
{
	struct lws_dht_dnssec_subscribed_domain *sub;
	char dir[512];
	uint8_t raw[32];

	if (lws_snprintf(dir, sizeof(dir), "%s/%.2s/%.2s", vhd->storage_path,
			 hash, hash + 2) >= (int)sizeof(dir))
		return;

	lws_dir(dir, (void *)hash, dht_dnssec_sponge_evict_cb);

	if (lws_hex_to_byte_array(hash, raw, sizeof(raw)) == (int)sizeof(raw)) {
		sub = dht_dnssec_find_sub(vhd, raw, sizeof(raw));
		if (sub && sub->sponge)
			dht_dnssec_sub_free(sub);
	}
}

/* is the filesystem the store is on fuller than the sponge may make it? */

static int
dht_dnssec_sponge_space_low(struct vhd_dht_dnssec *vhd)
{
#if !defined(_WIN32)
	struct statvfs sv;

	if (!vhd->sponge_min_free_pct || statvfs(vhd->storage_path, &sv) ||
	    !sv.f_blocks)
		return 0;

	return (uint64_t)sv.f_bavail * 100 <
	       (uint64_t)sv.f_blocks * vhd->sponge_min_free_pct;
#else
	return 0;
#endif
}

static void
dht_dnssec_sponge_sweep_cb(lws_sorted_usec_list_t *sul)
{
	struct vhd_dht_dnssec *vhd = lws_container_of(sul,
				struct vhd_dht_dnssec, sul_sponge);
	struct dht_dnssec_sponge_walk w;
	time_t now = time(NULL);
	int evicted = 0, over;
	char hex[65];

	while (1) {
		lws_start_foreach_dll(struct lws_dll2 *, d,
				lws_dll2_get_head(&vhd->subscribed_domains)) {
			lws_container_of(d, struct lws_dht_dnssec_subscribed_domain,
					 list)->held = 0;
		} lws_end_foreach_dll(d);

		memset(&w, 0, sizeof(w));
		w.vhd = vhd;
		lws_dir(vhd->storage_path, &w, dht_dnssec_sponge_walk_h0h1_cb);

		over = w.bytes > vhd->sponge_max_bytes ||
		       dht_dnssec_sponge_space_low(vhd);
		if (!over || !w.oldest[0] ||
		    evicted == LWS_DHT_DNSSEC_SPONGE_EVICT_MAX)
			break;

		lwsl_notice("%s: sponge holds %llu bytes of %llu, evicting %s\n",
			    __func__, (unsigned long long)w.bytes,
			    (unsigned long long)vhd->sponge_max_bytes, w.oldest);
		dht_dnssec_sponge_evict(vhd, w.oldest);
		evicted++;
	}

	vhd->sponge_bytes = w.bytes;
	vhd->sponge_full = (uint8_t)(over || w.bytes >= vhd->sponge_max_bytes);

	/* zones taken in that never came, or whose copy expired or went */
	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
			lws_dll2_get_head(&vhd->subscribed_domains)) {
		struct lws_dht_dnssec_subscribed_domain *sub = lws_container_of(d,
				struct lws_dht_dnssec_subscribed_domain, list);

		lws_hex_from_byte_array(sub->hash, 32, hex, sizeof(hex));
		if (sub->sponge && !sub->held &&
		    now - sub->created > LWS_DHT_DNSSEC_SPONGE_ORPHAN_SECS &&
		    !dht_dnssec_find_fetch_req(vhd, hex))
			dht_dnssec_sub_free(sub);
	} lws_end_foreach_dll_safe(d, d1);

	lws_sul_schedule(vhd->context, 0, &vhd->sul_sponge,
			 dht_dnssec_sponge_sweep_cb,
			 over && evicted == LWS_DHT_DNSSEC_SPONGE_EVICT_MAX ?
				LWS_US_PER_SEC : LWS_DHT_DNSSEC_SPONGE_SWEEP_US);
}

/*
 * Let go of everything a vhd holds or that points at it.  As well as at
 * PROTOCOL_DESTROY, this is needed when PROTOCOL_INIT fails partway: lws then
 * frees the vh priv without a PROTOCOL_DESTROY, and a sul left scheduled in
 * it, or the global left pointing at it, is used after that.
 */

static void
dht_dnssec_vhd_destroy(struct vhd_dht_dnssec *vhd)
{
	lws_sul_cancel(&vhd->sul_stats);
	lws_sul_cancel(&vhd->sul_speed);
	lws_sul_cancel(&vhd->sul_bulk);
	lws_sul_cancel(&vhd->sul_bootstrap);
	lws_sul_cancel(&vhd->sul_timeout);
	lws_sul_cancel(&vhd->sul_upload);
	lws_sul_cancel(&vhd->sul_upload_tx);
	lws_sul_cancel(&vhd->sul_upload_retry);
	lws_sul_cancel(&vhd->sul_resubscribe);
	lws_sul_cancel(&vhd->sul_dump);
	lws_sul_cancel(&vhd->sul_sponge);
	lws_sul_cancel(&vhd->sul_notify_rotate);
	lws_sul_cancel(&vhd->sul_notify_deferred);
	lws_dll2_foreach_safe(&vhd->notify_deferred, NULL,
			      dht_dnssec_notify_deferred_free);
	/* a bootstrap seed resolution in flight would call back into freed vhd */
	lws_async_dns_cancel_by_opaque(vhd->context, vhd);

	/*
	 * The per-request / per-peer objects below live in the heap
	 * but their suls and dll2 owners live inside the vhd, which
	 * goes away with the vhost: anything left scheduled here
	 * fires into freed storage afterwards.  Their lifetimes are
	 * up to an hour (strikes, ratelimiters), so this is not
	 * theoretical.
	 */
	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhd->fetch_reqs)) {
		struct lws_dht_dnssec_fetch_req *req =
			lws_container_of(d, struct lws_dht_dnssec_fetch_req, list);
		lws_sul_cancel(&req->sul_timeout);
		lws_dll2_remove(d);
		/* only its completion knows how to release opaque */
		if (req->cb)
			req->cb(req->opaque, req->domain,
				LWS_DHT_DNSSEC_FETCH_ABORTED);
		free(req);
	} lws_end_foreach_dll_safe(d, d1);

	/* their opaques are their callers', who hear no more */
	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&serial_queries)) {
		struct dht_dnssec_serial_query *q = lws_container_of(d,
				struct dht_dnssec_serial_query, list);

		if (q->vhd == vhd)
			dht_dnssec_serial_query_free(q);
	} lws_end_foreach_dll_safe(d, d1);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhd->notify_strikes)) {
		struct notify_strike *ns =
			lws_container_of(d, struct notify_strike, list);
		lws_sul_cancel(&ns->sul_expire);
		lws_dll2_remove(d);
		free(ns);
	} lws_end_foreach_dll_safe(d, d1);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhd->notify_ratelimiters)) {
		struct notify_ratelimit *nrl =
			lws_container_of(d, struct notify_ratelimit, list);
		lws_sul_cancel(&nrl->sul_decay);
		lws_dll2_remove(d);
		free(nrl);
	} lws_end_foreach_dll_safe(d, d1);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhd->subscribed_domains)) {
		struct lws_dht_dnssec_subscribed_domain *sub =
			lws_container_of(d, struct lws_dht_dnssec_subscribed_domain, list);
		lws_sul_cancel(&sub->sul_refetch);
		lws_dll2_remove(d);
		free(sub);
	} lws_end_foreach_dll_safe(d, d1);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhd->upload_queue)) {
		struct dht_upload_job *job =
			lws_container_of(d, struct dht_upload_job, list);
		lws_dll2_remove(d);
		dht_dnssec_upload_job_free(job);
	} lws_end_foreach_dll_safe(d, d1);

	if (vhd->upload_job) {
		/* it owns what these point to */
		vhd->cli_put_file = NULL;
		vhd->cli_domain = NULL;
		dht_dnssec_upload_job_free(vhd->upload_job);
		vhd->upload_job = NULL;
	}

	lws_jwk_destroy(&vhd->jwk);
	if (vhd->myid)
		lws_dht_hash_destroy(&vhd->myid);

	lws_dll2_foreach_safe(&vhd->owner_domains, NULL, lws_dht_dnssec_domain_destroy);

	lws_start_foreach_dll_safe(struct lws_dll2*, d, d1, lws_dll2_get_head(&vhd->fragments)) {
		struct dht_fragment* frag = lws_container_of(d, struct dht_fragment, list);
		if (frag->hash_init_done)
			lws_genhash_destroy(&frag->ctx, NULL);
		if (frag->fd >= 0)
			close(frag->fd);
		dht_dnssec_fragment_free(frag);
	} lws_end_foreach_dll_safe(d, d1);

	/* vhd->dht is already torn down by lws_vhost_destroy2() */
	vhd->dht = NULL;
	if (vhd->bulk_fd >= 0) {
		close(vhd->bulk_fd);
		vhd->bulk_fd = -1;
	}

	if (vhd->cli_put_file) {
		free((void *)vhd->cli_put_file);
		vhd->cli_put_file = NULL;
	}
	if (vhd->cli_domain) {
		free((void *)vhd->cli_domain);
		vhd->cli_domain = NULL;
	}

	/*
	 * The vh priv storage goes with the vhost: leaving the global
	 * pointing at it means get_dnssec_vhd() and the DHT blacklist
	 * callback keep using freed memory.
	 */
	if (global_dnssec_vhd == vhd)
		global_dnssec_vhd = NULL;
}

static int
callback_dht_dnssec(struct lws* wsi, enum lws_callback_reasons reason,
	void* user, void* in, size_t len)
{
	struct vhd_dht_dnssec* vhd = (struct vhd_dht_dnssec*)
		lws_protocol_vh_priv_get(lws_get_vhost(wsi), lws_get_protocol(wsi));
	const struct lws_protocol_vhost_options* pvo;
	lws_dht_info_t vdi;
	struct lws_vhost *vhost = lws_get_vhost(wsi);
	struct lws_protocols *protocol = (struct lws_protocols *)lws_get_protocol(wsi);
	const char *p = NULL;
	const char *fallback_nodes_path = NULL;

	switch (reason) {
	case LWS_CALLBACK_DHT_VERB_DISPATCH: {
		struct lws_dht_verb_dispatch_args *args = (struct lws_dht_verb_dispatch_args *)in;
		const char *h = args->msg->hash;

		while (*h) {
			if (!(*h >= '0' && *h <= '9') && !(*h >= 'a' && *h <= 'f') && !(*h >= 'A' && *h <= 'F')) {
				lwsl_err("Invalid characters in DHT msg->hash\n");
				return -1;
			}
			h++;
		}

		if (!strcmp(args->msg->verb, "PUT")) return verb_put_handler(vhd, args);
		if (!strcmp(args->msg->verb, "GET")) return verb_get_handler(vhd, args);
		if (!strcmp(args->msg->verb, "ACK")) return verb_ack_handler(vhd, args);
		if (!strcmp(args->msg->verb, "RSP")) return verb_rsp_handler(vhd, args);
		if (!strcmp(args->msg->verb, "CAP_RSP")) return verb_cap_rsp_handler(vhd, args);
		if (!strcmp(args->msg->verb, "NONC_REQ")) return verb_nonce_req_handler(args->ctx, vhd, args->msg, args->from, args->fromlen);
		if (!strcmp(args->msg->verb, "NONC_RSP")) return verb_nonce_rsp_handler(args->ctx, vhd, args->msg, args->from, args->fromlen);
		if (!strcmp(args->msg->verb, "SIGN_REQ")) return verb_sign_req_handler(args->ctx, vhd, args->msg, args->from, args->fromlen);
		if (!strcmp(args->msg->verb, "ERR")) return verb_err_handler(vhd, args);
		if (!strcmp(args->msg->verb, "NOTIFY")) return verb_notify_handler(args->ctx, vhd, args->msg, args->from, args->fromlen);
		if (!strcmp(args->msg->verb, "NOTC")) return verb_notc_handler(args->ctx, vhd, args->msg, args->from, args->fromlen);
		if (!strcmp(args->msg->verb, "SOA_REQ")) return verb_soa_req_handler(vhd, args);
		if (!strcmp(args->msg->verb, "SOA_RSP")) return verb_soa_rsp_handler(vhd, args);

		/* We'll handle notification subscription confirmation here, empty for now */
		if (!strcmp(args->msg->verb, "SUBSCRIBE_CONFIRM")) return 0;

		return -1;
	}

	case LWS_CALLBACK_PROTOCOL_INIT: {
		if (lws_cmdline_option_cx(lws_get_context(wsi), "--lws-stub"))
			return 0;
		const char *store_verbs[] = {
			"PUT",
			"GET",
			"ACK",
			"RSP",
			"CAP_RSP",
			"NONC_REQ",
			"NONC_RSP",
			"SIGN_REQ",
			"ERR",
			"SUBSCRIBE_CONFIRM",
			"NOTIFY",
			"NOTC",
			"SOA_REQ",
			"SOA_RSP",
		};		/* Do not initialize the DHT plugin if we are running as the spawned root monitor */
		if (lws_cmdline_option_cx(lws_get_context(wsi), "--lws-dht-dnssec-monitor-root")) {
			lwsl_vhost_notice(vhost, "  ...leaving early: skipped in root monitor process");
			return 0;
		}

		if (!in) {
			return 0;
		}
		if (!lws_pvo_search(in, "dht-port")) {
			lwsl_vhost_notice(vhost, "  ...leaving early: no 'dht-port' pvo");
			return 0;
		}
		lwsl_vhost_notice(vhost, "  ...proceeding with init");

		/* Prevent duplicate instantiation on the same vhost (e.g. from plugin system) */
		if (lws_protocol_vh_priv_get(vhost, protocol)) {
			lwsl_vhost_user(vhost, "LWS_CALLBACK_PROTOCOL_INIT: already initialized");
			return 0;
		}

		/*
		 * One instance per context: a second one on another vhost
		 * would share the same DHT port, so the kernel splits what
		 * arrives between them, and zones stored by the one that has
		 * no auth-dns registered never get served.  Leave the first
		 * running and refuse this one loudly, so the config is fixed;
		 * the ops find the running instance from any vhost.
		 */
		if (global_dnssec_vhd &&
		    global_dnssec_vhd->context == lws_get_context(wsi)) {
			lwsl_vhost_err(vhost, "lws-dht-dnssec already runs on "
				       "vhost %s: not starting a second "
				       "instance, remove its pvos from this "
				       "vhost",
				       lws_get_vhost_name(
						global_dnssec_vhd->vhost));
			return 0;
		}

		// lwsl_vhost_user(vhost, "LWS_CALLBACK_PROTOCOL_INIT: protocol %s", protocol->name);

		vhd = lws_protocol_vh_priv_zalloc(vhost, protocol, sizeof(struct vhd_dht_dnssec));
		if (!vhd)
			return -1;
		vhd->context = lws_get_context(wsi);
		vhd->vhost = vhost;
		global_dnssec_vhd = vhd;
		lws_dll2_owner_clear(&vhd->fragments);
		lws_dll2_owner_clear(&vhd->fetch_reqs);

		/*
		 * Seed the NOTIFY return-routability secret before anything
		 * can issue or check a NOTC cookie: zalloc'd, it would
		 * otherwise be all-zero and the cookie forgeable offline for
		 * any source address.
		 */
		lws_get_random(vhd->context, vhd->notify_secret,
			       sizeof(vhd->notify_secret));
		lws_get_random(vhd->context, vhd->notify_secret_prev,
			       sizeof(vhd->notify_secret_prev));
		lws_sul_schedule(vhd->context, 0, &vhd->sul_notify_rotate,
				 notify_secret_rotate_cb,
				 LWS_DHT_DNSSEC_NOTIFY_SECRET_ROTATE_SECS *
							LWS_US_PER_SEC);

		vhd->bulk_fd = -1;
		vhd->main_result = 1;

		/* Default settings */
		vhd->target_ip = NULL;
		vhd->target_port = 0;
		vhd->dht_port = 5000;
		vhd->storage_path = "./dht-store";

		/* Override from PVOs */
		if (lws_pvo_get_str(in, "dht-storage-path", &vhd->storage_path))
			lwsl_info("no pvo for dht-storage-path\n");
		if ((pvo = lws_pvo_search(in, "dht-port"))) vhd->dht_port = atoi(pvo->value);
		if ((pvo = lws_pvo_search(in, "dht-allow-private")) &&
		    pvo->value && pvo->value[0] == '1')
			vhd->allow_private = 1;
		if (lws_pvo_get_str(in, "dht-iface", &vhd->dht_iface))
			lwsl_info("no pvo for dht-iface\n");

		vhd->sponge_max_bytes = (uint64_t)LWS_DHT_DNSSEC_SPONGE_MAX_KB_DEF * 1024;
		vhd->sponge_min_free_pct = LWS_DHT_DNSSEC_SPONGE_MIN_FREE_PCT_DEF;
		dht_dnssec_bucket_init(&vhd->sponge_intake,
				       LWS_DHT_DNSSEC_SPONGE_INTAKE_BURST);
		if (!lws_pvo_get_str(in, "dht-sponge-max-kb", &p) && p) {
			unsigned long long kb = strtoull(p, NULL, 10);

			/* up to 1TiB */
			vhd->sponge_max_bytes = (kb > (1ull << 30) ?
						 (1ull << 30) : kb) * 1024;
		}
		if (!lws_pvo_get_str(in, "dht-sponge-min-free-pct", &p) && p) {
			int pct = atoi(p);

			vhd->sponge_min_free_pct = (uint8_t)(pct < 0 ? 0 :
							     (pct > 99 ? 99 : pct));
		}
		if (lws_pvo_get_str(in, "dht-fallback-nodes", &fallback_nodes_path))
			lwsl_info("no pvo for dht-fallback-nodes\n");
		if (!lws_pvo_get_str(in, "target-ip", &p) && p && p[0])
			vhd->target_ip = p;

		lws_system_policy_t *policy = NULL;
		if (!vhd->target_ip && !lws_system_parse_policy(vhd->context, "/etc/lwsws/policy", &policy)) {
			if(!lws_dll2_is_empty(&policy->seeds)) {
				lws_system_seed_t *seed = lws_container_of(lws_dll2_get_head(
					&policy->seeds), lws_system_seed_t, list);
				lws_strncpy(vhd->policy_resolved_ip, seed->hostname, sizeof(vhd->policy_resolved_ip));
				char *colon = (char *)strchr(vhd->policy_resolved_ip, ':');
				if (colon) {
					*colon = '\0';
					vhd->target_port = atoi(colon + 1);
				} else {
					vhd->target_port = vhd->dht_port ? vhd->dht_port : 5000;
				}
				vhd->target_ip = vhd->policy_resolved_ip;
				lwsl_notice("%s: Utilizing dynamically-parsed global policy seed target: %s:%d\n", __func__, vhd->target_ip, vhd->target_port);
			}
			lws_system_policy_free(policy);
		}

		if (!vhd->target_ip || !vhd->target_ip[0]) {
			lwsl_err("%s: Missing required 'target-ip' PVO or 'seeds' array configuration in policy\n", __func__);
		}

		if ((pvo = lws_pvo_search(in, "target-port")) && pvo->value && pvo->value[0]) vhd->target_port = atoi(pvo->value);
		if (!lws_pvo_get_str(in, "put-file", &p) && p && p[0]) vhd->cli_put_file = strdup(p);
		if (!lws_pvo_get_str(in, "get-hash", &p) && p && p[0]) vhd->cli_get_hash = p;
		if (!lws_pvo_get_str(in, "get-domain", &p) && p && p[0]) vhd->cli_get_domain = p;
		if (!lws_pvo_get_str(in, "domain", &p) && p && p[0]) vhd->cli_domain = strdup(p);
		if (!lws_pvo_get_str(in, "bulk", &p) && p && p[0]) vhd->cli_bulk = 1;
		if (!lws_pvo_get_str(in, "gen-manifest", &p) && p && p[0]) vhd->gen_manifest = 1;
		if (!lws_pvo_get_str(in, "dht-jwk", &p) && p && p[0]) vhd->cli_jwk_path = p;
		if (!lws_pvo_get_str(in, "dht-policy-allow", &p) && p && p[0]) vhd->policy_allow = p;
		if (!lws_pvo_get_str(in, "dht-policy-deny", &p) && p && p[0]) vhd->policy_deny = p;
		if (!lws_pvo_get_str(in, "dht-test-handshake", &p) && p && p[0]) vhd->test_handshake = 1;
		if (!lws_pvo_get_str(in, "receiver", &p) && p && p[0]) vhd->cli_receiver = 1;

		{
			const struct lws_protocol_vhost_options *dump = (const struct lws_protocol_vhost_options *)in;
			while (dump) {
				lwsl_notice("PVO dumped: name='%s' value='%s'\n", dump->name, dump->value ? dump->value : "NULL");
				dump = dump->next;
			}
			lwsl_notice("Parsed cli_put_file: '%s'\n", vhd->cli_put_file ? vhd->cli_put_file : "NULL");
		}

		if ((pvo = lws_pvo_search(in, "completion-cb"))) vhd->cb_completion = (lws_dht_store_completion_cb_t)(void *)pvo->value;
		if ((pvo = lws_pvo_search(in, "completion-cb-arg"))) vhd->cb_closure = (void *)pvo->value;

		if (dht_dnssec_jwk_load_or_gen(vhd)) {
			lwsl_err("dht_dnssec_jwk_load_or_gen failed\n");
			goto bail_init;
		}

		{
			struct lws_genhash_ctx hash_ctx;
			uint8_t digest[20];

			if (lws_genhash_init(&hash_ctx, LWS_GENHASH_TYPE_SHA1)) {
				lwsl_err("lws_genhash_init failed\n");
				goto bail_init;
			}
			if (vhd->jwk.kty == LWS_GENCRYPTO_KTY_EC) {
				if (!vhd->jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].buf) {
					lwsl_err("EC X buf missing\n");
					lws_genhash_destroy(&hash_ctx, NULL);
					goto bail_init;
				}
				if (lws_genhash_update(&hash_ctx, vhd->jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].buf,
						   vhd->jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].len)) {
					lwsl_err("lws_genhash_update (EC) failed\n");
					lws_genhash_destroy(&hash_ctx, NULL);
					goto bail_init;
				}
			} else {
				if (!vhd->jwk.e[LWS_GENCRYPTO_RSA_KEYEL_N].buf) {
					lwsl_err("RSA N buf missing\n");
					lws_genhash_destroy(&hash_ctx, NULL);
					goto bail_init;
				}
				if (lws_genhash_update(&hash_ctx, vhd->jwk.e[LWS_GENCRYPTO_RSA_KEYEL_N].buf,
						   vhd->jwk.e[LWS_GENCRYPTO_RSA_KEYEL_N].len)) {
					lwsl_err("lws_genhash_update (RSA) failed\n");
					lws_genhash_destroy(&hash_ctx, NULL);
					goto bail_init;
				}
			}
			if (lws_genhash_destroy(&hash_ctx, digest)) {
				lwsl_err("lws_genhash_destroy failed\n");
				goto bail_init;
			}
			vhd->myid = lws_dht_hash_create(LWS_DHT_HASH_TYPE_SHA1, 20, digest);
		}

		lwsl_notice("Reached lws_dht_create setup phase\n");

		memset(&vdi, 0, sizeof(vdi));

		vdi.id = vhd->myid;
		vdi.vhost = vhost;
		vdi.port = vhd->dht_port;
		vdi.ipv6 = 1;
		vdi.cb = cb_dht;
		vdi.closure = vhd;
		vdi.iface = vhd->dht_iface;
		vdi.allow_private_ads = !!vhd->allow_private;
		vdi.fallback_nodes_path = fallback_nodes_path;
		vdi.blacklist_cb = dht_dnssec_blacklist_cb;

		/*
		 * Another protocol on the vhost, such as lws-dht-object-store,
		 * may have made its dht already: then we share it, and it was
		 * made to that protocol's dht pvos, not ours
		 */
		vhd->dht = lws_dht_attach(vhost, cb_dht, vhd);
		if (vhd->dht)
			lwsl_vhost_notice(vhd->vhost, "%s: sharing the vhost's "
					  "dht", __func__);
		else
			vhd->dht = lws_dht_create(&vdi);
		if (!vhd->dht) {
			lwsl_vhost_err(vhd->vhost, "%s: failed to create DHT", __func__);
			goto bail_init;
		}

		lws_sul_schedule(vhd->context, 0, &vhd->sul_resubscribe,
				 dht_dnssec_sul_resubscribe_cb,
				 DHT_DNSSEC_RESUBSCRIBE_TICK_US);

		/* Register our "verbs" */
		lws_dht_register_verbs(vhd->dht, store_verbs, LWS_ARRAY_SIZE(store_verbs), protocol);

		lws_sul_schedule(vhd->context, 0, &vhd->sul_stats, sul_stats_cb, 100 * LWS_US_PER_MS);
		lws_sul_schedule(vhd->context, 0, &vhd->sul_dump, dht_dnssec_sul_dump_cb, 30 * LWS_US_PER_SEC);
		if (vhd->sponge_max_bytes)
			lws_sul_schedule(vhd->context, 0, &vhd->sul_sponge,
					 dht_dnssec_sponge_sweep_cb,
					 LWS_DHT_DNSSEC_SPONGE_FIRST_SWEEP_US);

		lwsl_notice("test_handshake=%d, cli_put_file='%s', cli_bulk=%d, cli_receiver=%d\n",
			vhd->test_handshake, vhd->cli_put_file ? vhd->cli_put_file : "NULL",
			vhd->cli_bulk, vhd->cli_receiver);

		if (vhd->test_handshake) {
			char my_id_hex[41];
			const lws_dht_hash_t *myid = lws_dht_get_myid(vhd->dht);

			lws_hex_from_byte_array((const uint8_t *)myid->id, myid->len, my_id_hex, sizeof(my_id_hex));

			lwsl_user("Initiating Handshake TEST... sending NONCE_REQ (myid %s)\n", my_id_hex);
			char buf[1024];
			lws_sockaddr46 sa46;
			if (lws_sa46_parse_numeric_address(vhd->target_ip, &sa46) < 0) {
				lwsl_err("Failed to parse target-ip: %s\n", vhd->target_ip);
				break;
			}
			sa46_sockport(&sa46, htons((uint16_t)vhd->target_port));

			lws_dht_msg_gen(buf, sizeof(buf), "NONC_REQ", my_id_hex, 0, 0);
			lws_dht_send_data(vhd->dht, (const struct sockaddr *)&sa46, buf, strlen(buf));
		} else if (vhd->cli_put_file) {
			lwsl_notice("%s: Taking PUT branch\n", __func__);
			lwsl_user("%s: Starting PUT task\n", __func__);
			lws_sul_schedule(vhd->context, 0, &vhd->sul_upload_tx, dht_dnssec_sul_cap_cb, 10 * LWS_US_PER_MS);
		} else if (vhd->cli_bulk || vhd->gen_manifest) {
			lwsl_notice("%s: Taking BULK branch\n", __func__);
			lwsl_user("%s: Starting BULK task\n", __func__);
			lws_sul_schedule(vhd->context, 0, &vhd->sul_bulk, dht_dnssec_sul_bulk_cb, 10 * LWS_US_PER_MS);
		} else if (vhd->cli_get_hash || vhd->cli_get_domain) {
			lwsl_notice("%s: Taking GET branch\n", __func__);
			lwsl_user("%s: Starting GET task\n", __func__);
			lws_sul_schedule(vhd->context, 0, &vhd->sul_bulk, dht_dnssec_sul_get_cb, 10 * LWS_US_PER_MS);
		} else if (vhd->cli_receiver) {
			lwsl_notice("%s: Taking RECEIVER branch\n", __func__);
			lwsl_user("%s: Starting RECEIVER task\n", __func__);
			lws_sul_schedule(vhd->context, 0, &vhd->sul_bulk, dht_dnssec_sul_manifest_rcv_cb, 10 * LWS_US_PER_MS);
			lws_sul_schedule(vhd->context, 0, &vhd->sul_bulk, dht_dnssec_sul_manifest_rcv_cb, 10 * LWS_US_PER_MS);
		} else {
			lwsl_notice("%s: Taking BOOTSTRAP branch\n", __func__);
			/* Always schedule bootstrap checking, either to actively ping target_ip OR passively wait for peers to ping us */
			lws_sul_schedule(vhd->context, 0, &vhd->sul_bootstrap,
					 dht_dnssec_sul_bootstrap_cb,
					 10 * LWS_US_PER_MS);
		}
		break;
	}

	case LWS_CALLBACK_PROTOCOL_DESTROY:
		if (!vhd)
			break;

		dht_dnssec_vhd_destroy(vhd);
		break;

	default:
		break;
	}

	return 0;

bail_init:
	/* lws frees the vh priv of a protocol whose init failed */
	dht_dnssec_vhd_destroy(vhd);

	return -1;
}

static int name_to_wire(const char *name, uint8_t *wire);
static uint16_t calc_keytag(const uint8_t *rdata, int rdata_len);

static int
do_keygen(struct lws_context *context, struct lws_dht_dnssec_keygen_args *args)
{
	int is_rsa = (args->type && !strcmp(args->type, "RSA"));
	enum lws_gencrypto_kty kty = is_rsa ? LWS_GENCRYPTO_KTY_RSA : LWS_GENCRYPTO_KTY_EC;
	const char *curve = args->curve ? args->curve : "P-256";
	int bits = args->bits ? args->bits : 2048;
	const char *domain = args->domain;

	if (!domain || domain[0] == '\0') {
		lwsl_err("keygen requires a domain name\n");
		return 1;
	}

	for (int is_ksk = 1; is_ksk >= 0; is_ksk--) {
		struct lws_jwk jwk;
		char key[65536];
		int vl = sizeof(key);

		if (is_rsa)
			lwsl_user("Generating %s for %s (RSA %d bits)\n", is_ksk ? "KSK" : "ZSK", domain, bits);
		else
			lwsl_user("Generating %s for %s (Curve: %s)\n", is_ksk ? "KSK" : "ZSK", domain, curve);

		if (lws_jwk_generate(context, &jwk, kty, is_rsa ? bits : 0, is_rsa ? NULL : curve)) {
			lwsl_err("lws_jwk_generate failed\n");
			return 1;
		}

		/* Force JWK metadata for easy reuse in lws-minimal-raw-dht-zone-client */
		lws_jwk_strdup_meta(&jwk, JWK_META_KTY, is_rsa ? "RSA" : "EC", is_rsa ? 3 : 2);
		lws_jwk_strdup_meta(&jwk, JWK_META_USE, "sig", 3);
		if (is_rsa)
			lws_jwk_strdup_meta(&jwk, JWK_META_ALG, "RS256", 5);

		if (lws_jwk_export(&jwk, LWSJWKF_EXPORT_NOCRLF | LWSJWKF_EXPORT_PRIVATE, key, &vl) < 0) {
			lwsl_err("lws_jwk_export failed\n");
			lws_jwk_destroy(&jwk);
			return 1;
		}

		const char *wd = args->workdir ? args->workdir : ".";
		char priv_filename[256];
		lws_snprintf(priv_filename, sizeof(priv_filename), "%s/%s.%s.private.jwk", wd, domain, is_ksk ? "ksk" : "zsk");

		int fd = open(priv_filename, LWS_O_CREAT | LWS_O_TRUNC | LWS_O_WRONLY, 0600);
		if (fd >= 0) {
			write(fd, key, (size_t)strlen(key));
			close(fd);
			lwsl_notice("Wrote private JWK to %s\n", priv_filename);
		} else {
			lwsl_err("%s: Failed to open %s for writing: errno %d\n", __func__, priv_filename, errno);
			lws_jwk_destroy(&jwk);
			return 1;
		}

		/* Export standardized DNSKEY format for zone file inclusion */
		int alg = is_rsa ? 8 : 13; /* RSASHA256 vs ECDSAP256SHA256 */
		if (!is_rsa && !strcmp(curve, "P-384")) alg = 14; /* ECDSAP384SHA384 */

		int flags = is_ksk ? 257 : 256;

		if (is_rsa) {
			int e_len = (int)jwk.e[LWS_GENCRYPTO_RSA_KEYEL_E].len;
			int n_len = (int)jwk.e[LWS_GENCRYPTO_RSA_KEYEL_N].len;

			int exp_len_bytes = (e_len > 255) ? 3 : 1;
			int raw_len = exp_len_bytes + e_len + n_len;

			uint8_t *raw_key = malloc((size_t)raw_len);
			if (raw_key) {
				if (e_len > 255) {
					raw_key[0] = 0;
					raw_key[1] = (uint8_t)((e_len >> 8) & 0xff);
					raw_key[2] = (uint8_t)(e_len & 0xff);
					memcpy(raw_key + 3, jwk.e[LWS_GENCRYPTO_RSA_KEYEL_E].buf, (size_t)e_len);
					memcpy(raw_key + 3 + e_len, jwk.e[LWS_GENCRYPTO_RSA_KEYEL_N].buf, (size_t)n_len);
				} else {
					raw_key[0] = (uint8_t)e_len;
					memcpy(raw_key + 1, jwk.e[LWS_GENCRYPTO_RSA_KEYEL_E].buf, (size_t)e_len);
					memcpy(raw_key + 1 + e_len, jwk.e[LWS_GENCRYPTO_RSA_KEYEL_N].buf, (size_t)n_len);
				}

				int b64_len = lws_base64_size(raw_len);
				char *b64_key = malloc((size_t)b64_len + 1);
				if (b64_key) {
					lws_b64_encode_string((const char *)raw_key, raw_len, b64_key, b64_len);

					char pub_filename[256];
					lws_snprintf(pub_filename, sizeof(pub_filename), "%s/%s.%s.key", wd, domain, is_ksk ? "ksk" : "zsk");

					fd = open(pub_filename, LWS_O_CREAT | LWS_O_TRUNC | LWS_O_WRONLY, 0640);
					if (fd >= 0) {
						char outbuf[4096];
						int n = lws_snprintf(outbuf, sizeof(outbuf), "%s. IN DNSKEY %d 3 %d %s\n", domain, flags, alg, b64_key);
						write(fd, outbuf, (size_t)n);
						close(fd);
						lwsl_notice("Wrote public DNSKEY to %s\n", pub_filename);
					} else {
						lwsl_err("%s: Failed to open %s for writing: errno %d\n", __func__, pub_filename, errno);
					}
					if (is_ksk) {
						char ds_filename[256];
						lws_snprintf(ds_filename, sizeof(ds_filename), "%s/%s.dnssec.txt", wd, domain);

						size_t rdata_len = 4 + (size_t)raw_len;
						uint8_t *rdata = malloc(rdata_len);
						if (rdata) {
							rdata[0] = (uint8_t)((flags >> 8) & 0xff);
							rdata[1] = (uint8_t)(flags & 0xff);
							rdata[2] = 3; /* Protocol */
							rdata[3] = (uint8_t)alg;
							memcpy(rdata + 4, raw_key, (size_t)raw_len);

							uint16_t keytag = calc_keytag(rdata, (int)rdata_len);

							uint8_t payload[8192];
							int name_len = name_to_wire(domain, payload);
							memcpy(payload + name_len, rdata, rdata_len);

							struct lws_genhash_ctx hash_ctx;
							uint8_t digest[32];

							if (!lws_genhash_init(&hash_ctx, LWS_GENHASH_TYPE_SHA256)) {
								if (!lws_genhash_update(&hash_ctx, payload, (size_t)name_len + rdata_len)) {
									lws_genhash_destroy(&hash_ctx, digest);

									int ds_fd = open(ds_filename, LWS_O_CREAT | LWS_O_TRUNC | LWS_O_WRONLY, 0640);
									if (ds_fd >= 0) {
										char ds_summary[1024];
										char hex[128];
										hex[0] = '\0';
										for (int i = 0; i < 32; i++) {
											lws_snprintf(hex + strlen(hex), sizeof(hex) - strlen(hex), "%02X", digest[i]);
										}
										int summary_len = lws_snprintf(ds_summary, sizeof(ds_summary),
											";; DS Record summary for %s registrar\n"
											"%s. IN DS %u %d 2 %s\n", domain, domain, keytag, alg, hex);

										write(ds_fd, ds_summary, (size_t)summary_len);
										close(ds_fd);

										fprintf(stderr, "\n=========== DNSSEC REGISTRAR SUMMARY ===========\n");
										fprintf(stderr, "%s", ds_summary);
										fprintf(stderr, "================================================\n\n");
									} else {
										lwsl_err("%s: Failed to open %s for writing: errno %d\n", __func__, ds_filename, errno);
									}
								} else {
									lws_genhash_destroy(&hash_ctx, NULL);
								}
							}
							free(rdata);
						}
					}
					free(b64_key);
				}
				free(raw_key);
			}
		} else {
			int x_len = (int)jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].len;
			int y_len = (int)jwk.e[LWS_GENCRYPTO_EC_KEYEL_Y].len;

			uint8_t *raw_key = malloc((size_t)(x_len + y_len));
			if (raw_key) {
				memcpy(raw_key, jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].buf, (size_t)x_len);
				memcpy(raw_key + x_len, jwk.e[LWS_GENCRYPTO_EC_KEYEL_Y].buf, (size_t)y_len);

				int b64_len = lws_base64_size((x_len + y_len));
				char *b64_key = malloc((size_t)b64_len + 1);
				if (b64_key) {
					lws_b64_encode_string((const char *)raw_key, x_len + y_len, b64_key, b64_len);

					char pub_filename[256];
					lws_snprintf(pub_filename, sizeof(pub_filename), "%s/%s.%s.key", wd, domain, is_ksk ? "ksk" : "zsk");

					fd = open(pub_filename, LWS_O_CREAT | LWS_O_TRUNC | LWS_O_WRONLY, 0640);
					if (fd >= 0) {
						char outbuf[1024];
						int n = lws_snprintf(outbuf, sizeof(outbuf), "%s. IN DNSKEY %d 3 %d %s\n", domain, flags, alg, b64_key);
						write(fd, outbuf, (size_t)n);
						close(fd);
						lwsl_notice("Wrote public DNSKEY to %s\n", pub_filename);
					} else {
						lwsl_err("%s: Failed to open %s for writing: errno %d\n", __func__, pub_filename, errno);
					}

					if (is_ksk) {
						char ds_filename[256];
						lws_snprintf(ds_filename, sizeof(ds_filename), "%s/%s.dnssec.txt", wd, domain);

						size_t raw_len = (size_t)x_len + (size_t)y_len;
						size_t rdata_len = 4 + raw_len;
						uint8_t *rdata = malloc(rdata_len);
						if (rdata) {
							rdata[0] = (uint8_t)((flags >> 8) & 0xff);
							rdata[1] = (uint8_t)(flags & 0xff);
							rdata[2] = 3; /* Protocol */
							rdata[3] = (uint8_t)alg;
							memcpy(rdata + 4, raw_key, raw_len);

							uint16_t keytag = calc_keytag(rdata, (int)rdata_len);

							uint8_t payload[8192];
							int name_len = name_to_wire(domain, payload);
							memcpy(payload + name_len, rdata, rdata_len);

							struct lws_genhash_ctx hash_ctx;
							uint8_t digest[32];

							if (!lws_genhash_init(&hash_ctx, LWS_GENHASH_TYPE_SHA256)) {
								if (!lws_genhash_update(&hash_ctx, payload, (size_t)name_len + rdata_len)) {
									lws_genhash_destroy(&hash_ctx, digest);

									int ds_fd = open(ds_filename, LWS_O_CREAT | LWS_O_TRUNC | LWS_O_WRONLY, 0640);
									if (ds_fd >= 0) {
										char ds_summary[1024];
										char hex[128];
										hex[0] = '\0';
										for (int i = 0; i < 32; i++) {
											lws_snprintf(hex + strlen(hex), sizeof(hex) - strlen(hex), "%02X", digest[i]);
										}
										int summary_len = lws_snprintf(ds_summary, sizeof(ds_summary),
											";; DS Record summary for %s registrar\n"
											"%s. IN DS %u %d 2 %s\n", domain, domain, keytag, alg, hex);

										write(ds_fd, ds_summary, (size_t)summary_len);
										close(ds_fd);

										fprintf(stderr, "\n=========== DNSSEC REGISTRAR SUMMARY ===========\n");
										fprintf(stderr, "%s", ds_summary);
										fprintf(stderr, "================================================\n\n");
									} else {
										lwsl_err("%s: Failed to open %s for writing: errno %d\n", __func__, ds_filename, errno);
									}
								} else {
									lws_genhash_destroy(&hash_ctx, NULL);
								}
							}
							free(rdata);
						}
					}
					free(b64_key);
				}
				free(raw_key);
			}
		}

		lws_jwk_destroy(&jwk);
	}
	return 0;
}

static int
name_to_wire(const char *name, uint8_t *wire)
{
	const char *p = name;
	uint8_t *wp = wire;
	uint8_t *len_ptr = wp++;
	int l = 0;

	while (*p) {
		if (*p == '.') {
			*len_ptr = (uint8_t)l;
			len_ptr = wp++;
			l = 0;
		} else {
			*wp++ = (uint8_t)((*p >= 'A' && *p <= 'Z') ? (*p + 32) : *p);
			l++;
		}
		p++;
	}
	*len_ptr = (uint8_t)l;
	if (l > 0)
		*wp++ = 0;
	return (int)(wp - wire);
}

static uint16_t
calc_keytag(const uint8_t *rdata, int rdata_len)
{
	uint32_t ac = 0;
	int i;
	for (i = 0; i < rdata_len; i++)
		ac += (i & 1) ? (uint32_t)rdata[i] : ((uint32_t)rdata[i] << 8);
	ac += (ac >> 16) & 0xFFFF;
	return (uint16_t)(ac & 0xFFFF);
}

/*
 * Parse a DNSKEY record from a NUL-terminated key-file buffer:
 *
 *   <owner> IN DNSKEY <flags> <protocol> <algorithm> <base64 key>
 *
 * The base64 key is much longer than lws_tokenize's internal token
 * buffer, so the tokenizer runs in chunked mode and the pieces are
 * assembled into b64.  Returns 0, or nonzero if the record is not
 * exactly this shape.
 */

static int
parse_dnskey_record(const char *buf,
		    char *owner, size_t owner_len,
		    int *flags, int *proto, int *alg,
		    char *b64, size_t b64_len)
{
	lws_tokenize_t ts;
	size_t bl = 0;
	int field;

	lws_tokenize_init(&ts, buf, LWS_TOKENIZE_F_NO_FLOATS |
				     LWS_TOKENIZE_F_MINUS_NONTERM |
				     LWS_TOKENIZE_F_DOT_NONTERM |
				     LWS_TOKENIZE_F_PLUS_NONTERM |
				     LWS_TOKENIZE_F_SLASH_NONTERM |
				     LWS_TOKENIZE_F_EQUALS_NONTERM |
				     LWS_TOKENIZE_F_CHUNK);

	for (field = 0; field < 6; field++) {
		lws_tokenize_elem e = lws_tokenize(&ts);

		switch (field) {
		case 0:					/* owner name */
			if (e != LWS_TOKZE_TOKEN ||
			    ts.token_len >= owner_len)
				return 1;
			memcpy(owner, ts.token, ts.token_len);
			owner[ts.token_len] = '\0';
			break;

		case 1:
		case 2:					/* "IN" "DNSKEY" */
			if (e != LWS_TOKZE_TOKEN ||
			    ts.token_len != (size_t)(field == 1 ? 2 : 6) ||
			    memcmp(ts.token,
				   field == 1 ? "IN" : "DNSKEY",
				   ts.token_len))
				return 1;
			break;

		default: {				/* flags proto alg */
			char tmp[16];
			int *out = field == 3 ? flags :
				   field == 4 ? proto : alg;

			if (e != LWS_TOKZE_INTEGER ||
			    ts.token_len >= sizeof(tmp))
				return 1;
			memcpy(tmp, ts.token, ts.token_len);
			tmp[ts.token_len] = '\0';
			*out = atoi(tmp);
			break;
		}
		}
	}

	do {
		lws_tokenize_elem e = lws_tokenize(&ts);

		if (e != LWS_TOKZE_TOKEN && e != LWS_TOKZE_TOKEN_CHUNK)
			return 1;

		if (bl + ts.token_len >= b64_len)
			return 1;
		memcpy(b64 + bl, ts.token, ts.token_len);
		bl += ts.token_len;

		if (e == LWS_TOKZE_TOKEN)
			break;
	} while (1);
	b64[bl] = '\0';

	/* nothing but trailing whitespace may follow the key */

	return lws_tokenize(&ts) != LWS_TOKZE_ENDED;
}

static int
do_dsfromkey(struct lws_context *context, struct lws_dht_dnssec_dsfromkey_args *args)
{
	const char *domain = args->domain;
	char key_file[256];
	enum lws_genhash_types hash_idx = LWS_GENHASH_TYPE_SHA256;
	int digest_type = 2; // SHA-256

	if (!domain || domain[0] == '\0') {
		lwsl_err("dsfromkey requires a domain name\n");
		return 1;
	}

	const char *wd = args->workdir ? args->workdir : ".";
	lws_snprintf(key_file, sizeof(key_file), "%s/%s.ksk.key", wd, domain);

	if (args->hash) {
		if (!strcmp(args->hash, "SHA384")) {
			hash_idx = LWS_GENHASH_TYPE_SHA384;
			digest_type = 4;
		} else if (!strcmp(args->hash, "SHA512")) {
			hash_idx = LWS_GENHASH_TYPE_SHA512;
			digest_type = 4; // BIND maps 384 as type 4. 512 has no standard IANA DS digest type yet, using 4.
		}
	}

	int fd = open(key_file, O_RDONLY);
	if (fd < 0) {
		lwsl_err("Failed to open %s\n", key_file);
		return 1;
	}

	char buf[8192];
	int n = (int)read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0) return 1;
	buf[n] = '\0';

	char parsed_domain[256] = {0};
	int flags = 0, proto = 0, alg = 0;
	char b64[8192];
	if (parse_dnskey_record(buf, parsed_domain, sizeof(parsed_domain),
				 &flags, &proto, &alg, b64, sizeof(b64))) {
		lwsl_err("Failed to parse DNSKEY record\n");
		return 1;
	}

	uint8_t rdata[4096];
	rdata[0] = (uint8_t)((flags >> 8) & 0xff);
	rdata[1] = (uint8_t)(flags & 0xff);
	rdata[2] = (uint8_t)proto;
	rdata[3] = (uint8_t)alg;

	int pub_len = lws_b64_decode_string_len(b64, (int)strlen(b64), (char *)rdata + 4, sizeof(rdata) - 4);
	if (pub_len < 0) {
		lwsl_err("Failed to decode base64 public key\n");
		return 1;
	}

	size_t rdata_len = 4 + (size_t)pub_len;
	uint16_t keytag = calc_keytag(rdata, (int)rdata_len);

	uint8_t payload[8192];
	int name_len = name_to_wire(parsed_domain, payload);
	memcpy(payload + name_len, rdata, (size_t)rdata_len);
	size_t payload_len = (size_t)name_len + rdata_len;

	struct lws_genhash_ctx hash_ctx;
	uint8_t digest[64];

	if (lws_genhash_init(&hash_ctx, hash_idx)) {
		lwsl_err("lws_genhash_init failed\n");
		return 1;
	}
	if (lws_genhash_update(&hash_ctx, payload, (size_t)payload_len)) {
		lwsl_err("lws_genhash_update failed\n");
		lws_genhash_destroy(&hash_ctx, NULL);
		return 1;
	}
	lws_genhash_destroy(&hash_ctx, digest);

	int d_len = (int)lws_genhash_size(hash_idx);

	printf("%s IN DS %u %d %d ", parsed_domain, keytag, alg, digest_type);
	for (int i = 0; i < d_len; i++) {
		printf("%02X", digest[i]);
	}
	printf("\n");

	return 0;
}

/* the whole of a regular file, NUL-terminated, or NULL */

static char *
dht_dnssec_read_text(const char *filepath, size_t *len)
{
	struct stat st;
	char *buf;
	int fd;

	fd = open(filepath, O_RDONLY);
	if (fd < 0)
		return NULL;

	if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
	    st.st_size > 16 * 1024 * 1024) {
		close(fd);
		return NULL;
	}

	buf = malloc((size_t)st.st_size + 1);
	if (buf && read(fd, buf, (size_t)st.st_size) != (ssize_t)st.st_size) {
		free(buf);
		buf = NULL;
	}
	close(fd);

	if (!buf)
		return NULL;

	buf[st.st_size] = '\0';
	*len = (size_t)st.st_size;

	return buf;
}

/*
 * Find the serial of the SOA record in zone text, either a zone file or a
 * signed zone as lws_auth_dns_sign_zone() writes it.  An RRSIG's rdata
 * starts with the type it covers, so "RRSIG SOA" is not the SOA record.
 */

static int
dht_dnssec_find_soa_serial(char *buf, char **start, char **end,
			   uint32_t *serial)
{
	char *p = buf, *prev = NULL, *tok;
	size_t prev_len = 0;
	unsigned long long v;

	while (*p) {
		while (*p && isspace((unsigned char)*p))
			p++;
		if (!*p)
			break;
		if (*p == ';') {
			while (*p && *p != '\n')
				p++;
			continue;
		}

		tok = p;
		while (*p && !isspace((unsigned char)*p) && *p != ';')
			p++;

		if (p - tok != 3 || strncasecmp(tok, "SOA", 3) ||
		    (prev && prev_len == 5 && !strncasecmp(prev, "RRSIG", 5))) {
			prev = tok;
			prev_len = (size_t)(p - tok);
			continue;
		}

		/* skip MNAME and RNAME, and a '(' opening the rdata */
		while (*p && isspace((unsigned char)*p))
			p++;
		while (*p && !isspace((unsigned char)*p) && *p != ';')
			p++;
		while (*p && isspace((unsigned char)*p))
			p++;
		while (*p && !isspace((unsigned char)*p) && *p != ';')
			p++;
		while (*p && isspace((unsigned char)*p))
			p++;
		if (*p == '(') {
			p++;
			while (*p && isspace((unsigned char)*p))
				p++;
		}
		while (*p == ';') {
			while (*p && *p != '\n')
				p++;
			while (*p && isspace((unsigned char)*p))
				p++;
		}

		if (!isdigit((unsigned char)*p))
			return 1;

		*start = p;
		v = 0;
		while (isdigit((unsigned char)*p)) {
			v = (v * 10) + (unsigned long long)(*p - '0');
			if (v > 0xffffffffull)
				return 1;
			p++;
		}
		*end = p;
		*serial = (uint32_t)v;

		return 0;
	}

	return 1;
}

static int
dht_dnssec_zone_file_serial(const char *filepath, uint32_t *serial)
{
	char *buf, *start, *end;
	size_t len;
	int n;

	buf = dht_dnssec_read_text(filepath, &len);
	if (!buf)
		return 1;

	n = dht_dnssec_find_soa_serial(buf, &start, &end, serial);
	free(buf);

	return n;
}

/*
 * Before each signing, give the zone file a serial later than the one it
 * was last signed with, in the form YYYYMMDDnn while the count allows.
 *
 * Holders of the zone only take a later serial than the one they have, and
 * drop anything else without telling us.  So the serial in the file is not
 * enough: a file written back with an older one, eg, saved by an editor
 * that loaded it before signings bumped it, would be signed again and
 * again with serials the DHT already has, and none of it would be served.
 * We continue from the last signed zone, <zone>.signed, if that is later.
 */

int lws_dht_dnssec_bump_zone_serial(struct lws_context *context, const char *filepath)
{
	char signed_path[300], new_serial[16], *buf, *sbuf, *start, *end,
	     *ss, *se, *out;
	uint32_t serial, last, next, today = 0;
	size_t len, slen, nl, ol, olen;
	struct tm tmp, *tm;
	time_t t;
	int fd;

	buf = dht_dnssec_read_text(filepath, &len);
	if (!buf)
		return -1;

	if (dht_dnssec_find_soa_serial(buf, &start, &end, &serial)) {
		lwsl_err("SOA serial not found in %s\n", filepath);
		free(buf);
		return -1;
	}

	next = serial + 1;

	lws_snprintf(signed_path, sizeof(signed_path), "%s.signed", filepath);
	sbuf = dht_dnssec_read_text(signed_path, &slen);
	if (sbuf) {
		if (!dht_dnssec_find_soa_serial(sbuf, &ss, &se, &last) &&
		    !dht_dnssec_serial_gt(serial, last)) {
			if (last != serial)
				lwsl_warn("%s: serial %u is behind %u, the last "
					  "signed, continuing from that\n",
					  filepath, serial, last);
			next = last + 1;
		}
		free(sbuf);
	}

	t = time(NULL);
#if defined(WIN32) || defined(_WIN32)
	tm = gmtime_s(&tmp, &t) == 0 ? &tmp : NULL;
#else
	tm = gmtime_r(&t, &tmp);
#endif
	if (tm)
		today = (uint32_t)(tm->tm_year + 1900) * 1000000u +
			(uint32_t)(tm->tm_mon + 1) * 10000u +
			(uint32_t)tm->tm_mday * 100u + 1u;

	if (today && dht_dnssec_serial_gt(today, next))
		next = today;

	nl = (size_t)lws_snprintf(new_serial, sizeof(new_serial), "%u", next);
	ol = (size_t)(end - start);
	olen = len - ol + nl;

	out = malloc(olen);
	if (!out) {
		free(buf);
		return -1;
	}
	memcpy(out, buf, (size_t)(start - buf));
	memcpy(out + (start - buf), new_serial, nl);
	memcpy(out + (start - buf) + nl, end, len - (size_t)(end - buf));

	/*
	 * In place, so the file keeps its owner and mode: whoever edits the
	 * zone must still be able to
	 */
	fd = open(filepath, O_WRONLY);
	if (fd < 0 || write(fd, out, olen) != (ssize_t)olen ||
	    ftruncate(fd, (off_t)olen)) {
		lwsl_err("Failed to write updated SOA to %s\n", filepath);
		if (fd >= 0)
			close(fd);
		free(out);
		free(buf);
		return -1;
	}
	close(fd);

	lwsl_notice("Bumped SOA serial from %u to %s in %s\n", serial,
		    new_serial, filepath);
	free(out);
	free(buf);

	return 0;
}

static struct vhd_dht_dnssec *
get_dnssec_vhd(struct lws_context *context, struct lws_vhost *preferred_vh)
{
	struct lws_vhost *vh = preferred_vh;
	const struct lws_protocols *pcol;

	if (vh) {
		pcol = lws_vhost_name_to_protocol(vh, "lws-dht-dnssec");
		if (pcol) {
			struct vhd_dht_dnssec *vhd = (struct vhd_dht_dnssec *)
					lws_protocol_vh_priv_get(vh, pcol);
			if (vhd)
				return vhd;
		}
	}

	/* the one instance in the context lives on another vhost */
	return global_dnssec_vhd;
}

static const char *
dnssec_subst_cb(struct lws_auth_dns_sign_info *info, const char *name)
{
	static char ret[512];

	if (!strcmp(name, "EXTIP4")) {
		if (info->ipv4) return info->ipv4;
		return "";
	}
	if (!strcmp(name, "EXTIP6")) {
		if (info->ipv6) return info->ipv6;
		return "";
	}

	if (!strncmp(name, "DANE", 4)) {
		lwsl_notice("%s: Starting DANE substitution for macro: %s\n", __func__, name);
		int previous = (name[4] == '1');
		char root[128];
		root[0] = '\0';
		
		const char *slash = strchr(name, '/');
		if (slash && slash[1]) {
			lws_strncpy(root, slash + 1, sizeof(root));
		}
		
		if (!root[0]) {
			lwsl_err("%s: Failed to parse root domain from macro %s\n", __func__, name);
			return "";
		}

		/* Determine domain and base_dir from info->input_filepath */
		char domain[128];
		char base_dir[256];
		domain[0] = '\0';
		base_dir[0] = '\0';
		if (info->input_filepath) {
			const char *p = strstr(info->input_filepath, "/domains/");
			if (p) {
				lws_strncpy(base_dir, info->input_filepath, lws_ptr_diff_size_t(p, info->input_filepath) + 1);
				p += 9;
				const char *p2 = strchr(p, '/');
				if (p2 && (p2 - p) < (int)sizeof(domain)) {
					lws_strncpy(domain, p, lws_ptr_diff_size_t(p2, p) + 1);
				}
			}
		}
		if (!domain[0]) return "";
		if (!base_dir[0]) lws_strncpy(base_dir, "/var/dnssec", sizeof(base_dir));

		char cert_path[256];
		int cfd = -1;
		const char *certs_dir = info->subst_priv ? (const char *)info->subst_priv : "staging";

		lwsl_notice("%s: Parsed context -> input_filepath: %s, base_dir: %s, domain: %s, certs_dir: %s\n",
			__func__, info->input_filepath ? info->input_filepath : "NULL", base_dir, domain, certs_dir);

		lws_snprintf(cert_path, sizeof(cert_path), "%s/domains/%s/certs/%s/crt/%s-%s.crt",
			base_dir, domain, certs_dir, root, previous ? "previous" : "latest");

		lwsl_notice("%s: Attempting to open cert at path: %s\n", __func__, cert_path);
		cfd = open(cert_path, LWS_O_RDONLY);

		struct lws_x509_cert *cert = NULL;
		if (lws_x509_create(&cert)) {
			lwsl_err("%s: failed to create x509 cert object\n", __func__);
			if (cfd >= 0) close(cfd);
			return "";
		}

		if (cfd < 0) {
			lwsl_err("%s: Failed to open cert %s (errno %d), skipping DANE substitution\n", __func__, cert_path, errno);
			lws_x509_destroy(&cert);
			return "";
		}

		lwsl_notice("%s: Successfully opened cert %s. Reading PEM...\n", __func__, cert_path);

		struct stat st;
		if (fstat(cfd, &st) || st.st_size <= 0) {
			lwsl_err("%s: fstat failed or empty file for %s\n", __func__, cert_path);
			close(cfd);
			lws_x509_destroy(&cert);
			return "";
		}

		char *pembuf = malloc((size_t)st.st_size + 1);
		if (!pembuf || read(cfd, pembuf, (unsigned int)st.st_size) != st.st_size) {
			lwsl_err("%s: Failed to read PEM file %s\n", __func__, cert_path);
			if (pembuf) free(pembuf);
			close(cfd);
			lws_x509_destroy(&cert);
			return "";
		}
		close(cfd);
		/* mbedtls needs the PEM NUL-terminated, the NUL counted */
		pembuf[st.st_size] = '\0';

		if (lws_x509_parse_from_pem(cert, pembuf, (size_t)st.st_size + 1) < 0) {
			lwsl_err("%s: Failed parsing PEM data from %s\n", __func__, cert_path);
			free(pembuf);
			lws_x509_destroy(&cert);
			return "";
		}
		free(pembuf);

		lwsl_notice("%s: Successfully parsed PEM. Extracting SPKI...\n", __func__);

		/* extracted SPKI */
		union lws_tls_cert_info_results res1;
		union lws_tls_cert_info_results *res;
		res1.ns.len = 0;

		int info_ret = lws_x509_info(cert, LWS_TLS_CERT_INFO_DER_SPKI, &res1, 0);
		if (info_ret == -1 && res1.ns.len > 0) {
			lwsl_notice("%s: SPKI extraction requires %d bytes\n", __func__, res1.ns.len);
			size_t alloc_len = sizeof(*res) - sizeof(res1.ns.name) + (size_t)res1.ns.len;
			res = malloc(alloc_len);
			if (res) {
				res->ns.len = 0;
				if (lws_x509_info(cert, LWS_TLS_CERT_INFO_DER_SPKI, res, (size_t)res1.ns.len) == 0) {
					/* we have the DER SPKI, now hash it */
					struct lws_genhash_ctx hash_ctx;
					uint8_t hash[32];

					if (!lws_genhash_init(&hash_ctx, LWS_GENHASH_TYPE_SHA256)) {
						if (!lws_genhash_update(&hash_ctx, (uint8_t *)res->ns.name, (size_t)res->ns.len)) {
							if (!lws_genhash_destroy(&hash_ctx, hash)) {
								char hex[128];
								int hl = 0;
								for (int i = 0; i < 32; i++) {
									hl += lws_snprintf(hex + hl, sizeof(hex) - (size_t)hl, "%02X", hash[i]);
								}
								lws_snprintf(ret, sizeof(ret), "3 1 1 %s", hex);
								lwsl_notice("%s: SUCCESS: Generated DANE payload: %s\n", __func__, ret);
								free(res);
								lws_x509_destroy(&cert);
								return ret;
							}
						} else {
							lwsl_err("%s: lws_genhash_update failed\n", __func__);
							lws_genhash_destroy(&hash_ctx, NULL);
						}
					} else {
						lwsl_err("%s: lws_genhash_init failed\n", __func__);
					}
				} else {
					lwsl_err("%s: Failed second call to lws_x509_info\n", __func__);
				}
				free(res);
			} else {
				lwsl_err("%s: malloc failed for SPKI buffer\n", __func__);
			}
		} else {
			lwsl_err("%s: lws_x509_info(LWS_TLS_CERT_INFO_DER_SPKI) failed: ret=%d, len=%d\n", __func__, info_ret, res1.ns.len);
		}

		lwsl_err("%s: DANE generation completely failed, returning empty string\n", __func__);
		lws_x509_destroy(&cert);
		return "";
	}

	return NULL;
}

static int
do_signzone(struct lws_context *context, struct lws_dht_dnssec_signzone_args *args)
{
#if defined(LWS_WITH_AUTHORITATIVE_DNS)
	struct lws_auth_dns_sign_info info;
	char zsk_jwk[256], ksk_jwk[256], zone_in[256], zone_out[256], jws_out[256];

	memset(&info, 0, sizeof(info));
	info.cx = context;
	info.subst_cb = dnssec_subst_cb;

	lwsl_notice("%s: do_signzone called for domain: %s\n", __func__, args->domain ? args->domain : "NULL");

	if (!args->domain || args->domain[0] == '\0') {
		lwsl_err("signzone requires a domain name\n");
		return 1;
	}

	const char *wd = args->workdir ? args->workdir : ".";
	lws_snprintf(zsk_jwk, sizeof(zsk_jwk), "%s/%s.zsk.private.jwk", wd, args->domain);
	lws_snprintf(ksk_jwk, sizeof(ksk_jwk), "%s/%s.ksk.private.jwk", wd, args->domain);
	lws_snprintf(zone_in, sizeof(zone_in), "%s/%s.zone", wd, args->domain);
	lws_snprintf(zone_out, sizeof(zone_out), "%s/%s.zone.signed", wd, args->domain);
	lws_snprintf(jws_out, sizeof(jws_out), "%s/%s.zone.signed.jws", wd, args->domain);

	info.zsk_jwk_filepath = zsk_jwk;
	info.ksk_jwk_filepath = ksk_jwk;
	info.input_filepath = zone_in;
	info.output_filepath = zone_out;
	info.jws_filepath = jws_out;
	/* sign it only if it is exactly this domain's zone (G-117) */
	info.domain = args->domain;
	info.subst_priv = (void *)args->certs_dir;
	if (args->ipv4[0]) info.ipv4 = args->ipv4;
	if (args->ipv6[0]) info.ipv6 = args->ipv6;

	/* Auto-bump the SOA serial before anything else */
	lws_dht_dnssec_bump_zone_serial(context, zone_in);

	if (args->sign_validity_duration)
		info.sign_validity_duration = args->sign_validity_duration;

	/* Create temporary merged zonefile if there are active ACME records */
	struct vhd_dht_dnssec *v = get_dnssec_vhd(context, lws_get_vhost_by_name(context, "default"));
	char withacme_path[256] = "";
	int fd_in, fd_out;
	ssize_t n;
	char buf[4096];

	char acmefile_path[256];
	lws_snprintf(acmefile_path, sizeof(acmefile_path), "%s.acme", zone_in);
	int fd_acme = open(acmefile_path, O_RDONLY);
	int has_acmefile = (fd_acme >= 0);

	lwsl_notice("%s: Checking for ACME addon at %s (found: %d)\n", __func__, acmefile_path, has_acmefile);

	struct lws_dht_dnssec_domain *dom = NULL;

	if (v && args->domain) {
		lws_start_foreach_dll(lws_dll2_t *, d,
					 lws_dll2_get_head(&v->owner_domains)) {
			struct lws_dht_dnssec_domain *td = lws_container_of(d, struct lws_dht_dnssec_domain, list);
			if (!strcmp(td->domain_name, args->domain)) {
				dom = td;
				break;
			}
		} lws_end_foreach_dll(d);
	}

	if ((dom && lws_dll2_count(&dom->owner_temp_records) > 0) || has_acmefile) {
		lws_snprintf(withacme_path, sizeof(withacme_path), "%s.withacme", zone_in);
		int in_mem = dom ? (int)lws_dll2_count(&dom->owner_temp_records) : 0;
		if (in_mem > 0 || has_acmefile)
			lwsl_notice("%s: Merging %d in-memory temp zones and/or .acme file into %s\n", __func__, in_mem, withacme_path);

		fd_in = open(zone_in, O_RDONLY);
		if (fd_in >= 0) {
			fd_out = open(withacme_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
			if (fd_out >= 0) {
				/* Copy original zonefile */
				while ((n = read(fd_in, buf, sizeof(buf))) > 0) {
					if (write(fd_out, buf, (size_t)n) != n) {
						lwsl_err("Failed to write to %s\n", withacme_path);
						break;
					}
				}

				/* Append ACME temp zones */
				lws_start_foreach_dll(lws_dll2_t *, d2, dom ?
				lws_dll2_get_head(&dom->owner_temp_records) : NULL) {
					struct lws_dht_dnssec_temp_record *rec =
						lws_container_of(d2, struct lws_dht_dnssec_temp_record, list);
					if (rec->zone_str) {
						write(fd_out, "\n", 1);
						write(fd_out, rec->zone_str, strlen(rec->zone_str));
						write(fd_out, "\n", 1);
					}
				} lws_end_foreach_dll(d2);

				/* Append .acme file if present */
				if (has_acmefile) {
					write(fd_out, "\n", 1);
					while ((n = read(fd_acme, buf, sizeof(buf))) > 0) {
						if (write(fd_out, buf, (size_t)n) != n)
							break;
					}
					write(fd_out, "\n", 1);
				}

				close(fd_out);
				info.input_filepath = withacme_path; /* Use merged file for signing */
			} else {
				lwsl_err("Failed to open %s for writing\n", withacme_path);
			}
			close(fd_in);
		} else {
			lwsl_err("Failed to open %s for reading\n", zone_in);
		}
	}

	if (fd_acme >= 0)
		close(fd_acme);

	if (lws_auth_dns_sign_zone(&info)) {
		lwsl_err("lws_auth_dns_sign_zone failed\n");
		if (info.input_filepath == withacme_path)
			unlink(withacme_path);
		return 1;
	}

	if (info.input_filepath == withacme_path)
		unlink(withacme_path);

	return 0;
#else
	lwsl_err("LWS_WITH_AUTHORITATIVE_DNS not compiled in\n");
	return 1;
#endif
}

static void
cb_temp_record_ttl(lws_sorted_usec_list_t *sul)
{
	struct lws_dht_dnssec_temp_record *rec =
		lws_container_of(sul, struct lws_dht_dnssec_temp_record, sul_ttl);

	lwsl_notice("%s: ACME temp zone TTL expired for %s\n", __func__, rec->domain->domain_name);

	lws_dll2_remove(&rec->list);
	if (rec->zone_str)
		free(rec->zone_str);
	free(rec);
}

static int
do_add_temp_zone(struct lws_context *context, const char *domain, const char *zone_str, int ttl_secs)
{
	struct vhd_dht_dnssec *v = get_dnssec_vhd(context, lws_get_vhost_by_name(context, "default"));
	struct lws_dht_dnssec_domain *dom = NULL;
	struct lws_dht_dnssec_temp_record *rec;

	if (!v) {
		lwsl_err("%s: no vhd found\n", __func__);
		return 1;
	}

	lws_start_foreach_dll(lws_dll2_t *, d,
				 lws_dll2_get_head(&v->owner_domains)) {
		struct lws_dht_dnssec_domain *td = lws_container_of(d, struct lws_dht_dnssec_domain, list);
		if (!strcmp(td->domain_name, domain)) {
			dom = td;
			break;
		}
	} lws_end_foreach_dll(d);

	if (!dom) {
		struct lws_genhash_ctx ctx;
		char domain_str[256];
		char clean_domain[256];
		int clen;

		dom = malloc(sizeof(*dom));
		if (!dom) return 1;
		memset(dom, 0, sizeof(*dom));
		lws_strncpy(dom->domain_name, domain, sizeof(dom->domain_name));
		dom->vhd = v;

		lws_strncpy(clean_domain, domain, sizeof(clean_domain));
		clen = (int)strlen(clean_domain);
		if (clen > 0 && clean_domain[clen - 1] == '.')
			clean_domain[clen - 1] = '\0';
		lws_snprintf(domain_str, sizeof(domain_str), "lws-dnssec-dht-%s", clean_domain);

		if (lws_genhash_init(&ctx, LWS_DHT_STORE_GENHASH) ||
		    lws_genhash_update(&ctx, domain_str, strlen(domain_str)) ||
		    lws_genhash_destroy(&ctx, dom->hash)) {
			free(dom);
			return 1;
		}

		lws_dll2_add_tail(&dom->list, &v->owner_domains);
	}

	/* Create the new temporary zone record */
	rec = malloc(sizeof(*rec));
	if (!rec) return 1;
	memset(rec, 0, sizeof(*rec));

	rec->zone_str = strdup(zone_str);
	if (!rec->zone_str) {
		free(rec);
		return 1;
	}
	rec->domain = dom;

	lws_dll2_add_tail(&rec->list, &dom->owner_temp_records);
	lws_sul_schedule(context, 0, &rec->sul_ttl, cb_temp_record_ttl, ttl_secs * LWS_US_PER_SEC);

	lwsl_notice("%s: added temp zone for %s (ttl %ds)\n", __func__, domain, ttl_secs);
	return 0;
}

struct dht_dnssec_fetch_dir_args {
	const char *prefix;
	int found;
	char found_path[1024];
};

static int
dht_dnssec_fetch_payload_cb(const char *dirpath, void *user, struct lws_dir_entry *lde)
{
	struct dht_dnssec_fetch_dir_args *a = (struct dht_dnssec_fetch_dir_args *)user;
	size_t pl = strlen(a->prefix);
	size_t nl = strlen(lde->name);
	uint64_t sig_expiry;

	if (nl > pl && !strncmp(lde->name, a->prefix, pl) && lde->name[pl] == '_' && nl > 8 && !strcmp(&lde->name[nl-8], ".payload")) {
		/*
		 * a copy whose RRSIGs expired is not served: the sweep
		 * removes it, and a fetch from the network replaces it
		 */
		if (dht_dnssec_payload_sig_expiry(lde->name, &sig_expiry) ||
		    sig_expiry <= (uint64_t)time(NULL))
			return 0;

		a->found = 1;
		lws_snprintf(a->found_path, sizeof(a->found_path), "%s/%s", dirpath, lde->name);
		return 1; // stop searching
	}
	return 0;
}

static int
do_publish_jws(struct lws_vhost *vhost, const char *jws_filepath)
{
	if (!vhost) {
		lwsl_warn("%s: silent failure: vhost is NULL\n", __func__);
		return 1;
	}

	struct vhd_dht_dnssec *vhd = get_dnssec_vhd(NULL, vhost);

	if (!vhd) {
		lwsl_warn("%s: silent failure: vhd is NULL (lws-dht-dnssec protocol missing)\n", __func__);
		return 1;
	}

	if (access(jws_filepath, F_OK) != 0) {
		lwsl_warn("%s: silent failure: JWS file %s does not exist\n", __func__, jws_filepath);
		return 1;
	}

	/* Extract domain from filepath (e.g. selfdns.org.jws) */
	const char *basename = strrchr(jws_filepath, '/');
	basename = basename ? basename + 1 : jws_filepath;
	char domain[256];
	lws_strncpy(domain, basename, sizeof(domain));
	char *p = (char *)strstr(domain, ".zone.signed.jws");
	if (!p) p = (char *)strstr(domain, ".jws");
	if (p) *p = '\0';

	/*
	 * Already queued, perhaps backing off from a failure: the file has
	 * changed since, so publish it as soon as its turn comes
	 */
	struct dht_upload_job *job = NULL;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->upload_queue)) {
		struct dht_upload_job *j = lws_container_of(d,
					struct dht_upload_job, list);

		if (!strcmp(j->jws_filepath, jws_filepath)) {
			job = j;
			break;
		}
	} lws_end_foreach_dll(d);

	if (job) {
		job->due = 0;
		job->fails = 0;
		lwsl_notice("%s: %s already queued\n", __func__, jws_filepath);
	} else {
		job = calloc(1, sizeof(*job));
		if (!job)
			return 1;
		job->jws_filepath = strdup(jws_filepath);
		job->domain = strdup(domain);
		if (!job->jws_filepath || !job->domain) {
			dht_dnssec_upload_job_free(job);
			return 1;
		}

		lws_dll2_add_tail(&job->list, &vhd->upload_queue);

		lwsl_notice("%s: Queued publication %s natively into DHT loopback pipeline\n", __func__, jws_filepath);
	}

	if (!vhd->upload_job && !vhd->cli_put_file)
		start_next_dht_upload(vhd);

	return 0;
}

/*
 * the bootstrap target, if one is configured, can be resolved and isn't us
 */

static int
dht_dnssec_fetch_target(struct vhd_dht_dnssec *v, lws_sockaddr46 *sa46)
{
	struct addrinfo hints, *result;

	if (!v->target_ip || !v->target_ip[0] || v->target_port <= 0)
		return 1;

	if (lws_sa46_parse_numeric_address(v->target_ip, sa46)) {
		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_INET;
		if (getaddrinfo(v->target_ip, NULL, &hints, &result) || !result)
			return 1;
		memset(sa46, 0, sizeof(*sa46));
		sa46->sa4 = *(struct sockaddr_in *)result->ai_addr;
		freeaddrinfo(result);
	}

	sa46_sockport(sa46, htons((uint16_t)v->target_port));

	/*
	 * On the node the target names, it is us: the DHT drops what we send
	 * ourselves, so a GET would only hold a sequencer until it gave up
	 */
	if (v->target_port == v->dht_port && dht_dnssec_seed_is_self(v, sa46))
		return 1;

	return 0;
}

struct dht_dnssec_fetch_round {
	struct vhd_dht_dnssec			*v;
	struct lws_dht_dnssec_fetch_req		*req;
	const char				*get;
	int					asked;
	int					refused;
	int					budget;
	uint8_t					good;
};

/*
 * lws_dht_foreach_node() callback: ask this node in this round, if the round
 * has room and no fetch of ours for the zone asked it yet
 */

static int
dht_dnssec_fetch_round_node_cb(void *user, const lws_dht_node_info_t *ni)
{
	struct dht_dnssec_fetch_round *r = (struct dht_dnssec_fetch_round *)user;

	if (r->asked >= r->budget ||
	    r->req->asked_count >= LWS_ARRAY_SIZE(r->req->asked))
		return 1; /* stop */

	/* good nodes in the first pass, the others in the second */
	if (r->good != !!ni->good ||
	    dht_dnssec_fetch_asked(r->v, r->req->target_hash, ni->sa))
		return 0;

	if (dht_dnssec_fetch_req_send(r->v, r->req, ni->sa, r->get) ==
							LWS_DHT_SEND_QUEUED)
		r->asked++;
	else
		r->refused++;

	return 0;
}

/*
 * One round of a fetch: the bootstrap target if it is due, and the next
 * routing table nodes no fetch of the zone asked yet, as many as are left of
 * the full round's LWS_DHT_DNSSEC_FETCH_FANOUT (all of them in the full
 * round, what refused sends left over in its early ones), good ones first,
 * half from each address family first.  Once a node answered, the transfer
 * is under way and nobody more is asked.  Returns how many could not be
 * asked for now.
 */

static int
dht_dnssec_fetch_round(struct vhd_dht_dnssec *v,
		       struct lws_dht_dnssec_fetch_req *req)
{
	struct dht_dnssec_fetch_round r;
	lws_sockaddr46 sa46;
	char buf[256];
	int pass;

	if (!v->dht || dht_dnssec_find_fragment(v, req->target_hash))
		return 0;

	memset(&r, 0, sizeof(r));
	r.v	= v;
	r.req	= req;
	r.get	= buf;

	lws_dht_msg_gen(buf, sizeof(buf), "GET", req->target_hash, 0, 1024);

	/* a sponge fetch asks the node that notified us, once a full round */
	if (req->only_set) {
		if (req->target_due) {
			if (dht_dnssec_fetch_req_send(v, req,
					sa46_sockaddr(&req->only), buf) ==
							LWS_DHT_SEND_QUEUED)
				req->target_due = 0;
			else
				r.refused++;
		}

		return r.refused;
	}

	/* for clients and unbootstrapped nodes, outside the routing budget */
	if (req->target_due && !dht_dnssec_fetch_target(v, &sa46)) {
		if (dht_dnssec_fetch_req_send(v, req, (struct sockaddr *)&sa46,
					      buf) == LWS_DHT_SEND_QUEUED)
			req->target_due = 0;
		else
			r.refused++;
	}

	for (pass = 0; pass < 2; pass++) {
		r.good = !pass;

		r.budget = req->round_left / 2;
		lws_dht_foreach_node(v->dht, AF_INET,
				     dht_dnssec_fetch_round_node_cb, &r);
		r.budget = req->round_left;
#if defined(LWS_WITH_IPV6)
		lws_dht_foreach_node(v->dht, AF_INET6,
				     dht_dnssec_fetch_round_node_cb, &r);
#endif
		lws_dht_foreach_node(v->dht, AF_INET,
				     dht_dnssec_fetch_round_node_cb, &r);
	}

	req->round_left = (uint8_t)(req->round_left - r.asked);

	if (!r.asked && !r.refused && req->target_due)
		lwsl_notice("%s: no routing targets for GET %s\n", __func__,
			    req->domain);

	return r.refused;
}

static void
dht_dnssec_sul_fetch_req_timeout(struct lws_sorted_usec_list *sul);

static void
dht_dnssec_fetch_req_schedule(struct lws_dht_dnssec_fetch_req *req,
			      int refused);

/*
 * A full round of the fetch, its first or a retry: the target is due again,
 * and LWS_DHT_DNSSEC_FETCH_FANOUT more routing table nodes, until the next
 */

static void
dht_dnssec_fetch_full_round(struct vhd_dht_dnssec *v,
			    struct lws_dht_dnssec_fetch_req *req)
{
	req->target_due = 1;
	req->round_left = LWS_DHT_DNSSEC_FETCH_FANOUT;
	req->next_retry = lws_now_usecs() + LWS_DHT_DNSSEC_FETCH_RETRY_US;
	dht_dnssec_fetch_req_schedule(req, dht_dnssec_fetch_round(v, req));
}

/*
 * Arm the fetch's timer for its next full round (req->next_retry), or for an
 * early one if a host could not be asked this round
 */

static void
dht_dnssec_fetch_req_schedule(struct lws_dht_dnssec_fetch_req *req,
			      int refused)
{
	lws_usec_t now = lws_now_usecs(), at = req->next_retry;

	if (refused && req->early_rounds < LWS_DHT_DNSSEC_FETCH_EARLY_MAX &&
	    now + LWS_DHT_DNSSEC_FETCH_REFUSED_US < at) {
		req->early_rounds++;
		at = now + LWS_DHT_DNSSEC_FETCH_REFUSED_US;
	}

	lws_sul_schedule(req->vhd->context, 0, &req->sul_timeout,
			 dht_dnssec_sul_fetch_req_timeout,
			 at > now ? at - now : 0);
}

static void
dht_dnssec_sul_fetch_req_timeout(struct lws_sorted_usec_list *sul)
{
	struct lws_dht_dnssec_fetch_req *req = lws_container_of(sul, struct lws_dht_dnssec_fetch_req, sul_timeout);
	struct vhd_dht_dnssec *vhd = req->vhd;

	if (!vhd)
		return;

	if (lws_now_usecs() < req->next_retry) {
		/* an early round, for the hosts that could not be asked */
		dht_dnssec_fetch_req_schedule(req,
					      dht_dnssec_fetch_round(vhd, req));
		return;
	}

	if (req->retries >= LWS_DHT_DNSSEC_FETCH_RETRIES) {
		lwsl_err("%s: Fetch req for %s fully timed out after %d retries\n",
			 __func__, req->domain, LWS_DHT_DNSSEC_FETCH_RETRIES);
		if (req->cb)
			req->cb(req->opaque, req->domain,
				LWS_DHT_DNSSEC_FETCH_TIMEOUT);

		/* so future fetches start clean */
		dht_dnssec_fetch_fragments_reset(vhd, req->target_hash);

		lws_dll2_remove(&req->list);
		free(req);
		return;
	}

	req->retries++;
	lwsl_user("%s: Fetch req for %s timed out, retry %d/%d\n", __func__,
		  req->domain, req->retries, LWS_DHT_DNSSEC_FETCH_RETRIES);

	dht_dnssec_fetch_full_round(vhd, req);
}

#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)

/*
 * The serial in a SOA RR's RDATA.  It follows MNAME and RNAME, which are only
 * skipped, since either may end in a compression pointer.
 */

static int
dht_dnssec_soa_rdata_serial(const uint8_t *rd, uint16_t len, uint32_t *serial)
{
	size_t pos = 0;
	int names;

	for (names = 0; names < 2; names++)
		while (1) {
			if (pos >= len)
				return 1;
			if ((rd[pos] & 0xc0) == 0xc0) {
				pos += 2;
				break;
			}
			if (rd[pos] & 0xc0)
				return 1;
			if (!rd[pos]) {
				pos++;
				break;
			}
			pos += (size_t)rd[pos] + 1;
		}

	if (pos + 4 > len)
		return 1;

	*serial = lws_ser_ru32be(rd + pos);

	return 0;
}

/* are a and b the same DNS name, whatever their case or a trailing dot */

static int
dht_dnssec_same_name(const char *a, const char *b)
{
	size_t la = strlen(a), lb = strlen(b);

	if (la && a[la - 1] == '.')
		la--;
	if (lb && b[lb - 1] == '.')
		lb--;

	return la == lb && !strncasecmp(a, b, la);
}

/*
 * The zone's SOA, from the DNS, for our fetches of it: a version older than
 * the serial published there is not taken (G-532).  Only an answer that
 * DNSSEC-validated counts, through the same chain of DS the zone's JWS is
 * checked against, or anyone able to answer our resolver's question could
 * have us refuse every version of the zone.  No answer, or one that did not
 * validate, leaves the fetch as it was.
 */

static struct lws *
dht_dnssec_soa_cb(struct lws *wsi, const char *ads,
		  const struct addrinfo *result, int n, void *opaque)
{
	struct vhd_dht_dnssec *vhd = (struct vhd_dht_dnssec *)opaque;
	const uint8_t *rd = NULL;
	uint16_t rdlen = 0;
	uint32_t serial;

	if (n >= 0 && (n & LWS_ADNS_DNSSEC_VALID) &&
	    (n & ~LWS_ADNS_DNSSEC_VALID) == LADNS_RET_FOUND && ads)
		rd = lws_async_dns_get_rr_cache(vhd->context, ads,
						LWS_ADNS_RECORD_SOA, &rdlen);

	if (!rd || dht_dnssec_soa_rdata_serial(rd, rdlen, &serial)) {
		lwsl_info("%s: no validated SOA for %s from the DNS (%d)\n",
			  __func__, ads ? ads : "?", n);
		goto bail;
	}

	lwsl_notice("%s: the DNS publishes %s serial %u\n", __func__, ads,
		    serial);

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->fetch_reqs)) {
		struct lws_dht_dnssec_fetch_req *req = lws_container_of(d,
				struct lws_dht_dnssec_fetch_req, list);

		if (dht_dnssec_same_name(req->domain, ads)) {
			req->dns_serial = serial;
			req->dns_serial_valid = 1;
		}
	} lws_end_foreach_dll(d);

bail:
	if (result)
		lws_async_dns_freeaddrinfo(&result);

	return wsi;
}

#endif

/*
 * Returns nonzero if the fetch was refused, having neither completed it nor
 * queued a request for it: do_fetch_zone() then completes it as aborted
 */

static int
dht_dnssec_fetch_zone_start(struct lws_context *context,
			    struct vhd_dht_dnssec *v,
			    struct lws_dht_dnssec_fetch_zone_args *args,
			    const lws_sockaddr46 *only, int internal)
{
	char clean_domain[256];
	lws_strncpy(clean_domain, args->domain, sizeof(clean_domain));
	int clen = (int)strlen(clean_domain);
	if (clen > 0 && clean_domain[clen - 1] == '.')
		clean_domain[clen - 1] = '\0';

	struct lws_genhash_ctx ctx;
	uint8_t hash[LWS_GENHASH_LARGEST];
	char hex[65];

	if (!strncmp(clean_domain, "dht-hash-", 9)) {
		lws_strncpy(hex, clean_domain + 9, sizeof(hex));

		/*
		 * F-052: the remainder is used verbatim for the
		 * lws_dir() storage walk and outgoing GET target hash,
		 * so it must be exactly the lowercase-hex shape the
		 * parser gate (F-051) would have produced.
		 */
		if (!dht_dnssec_hash_token_ok(hex)) {
			lwsl_warn("%s: refusing fetch with malformed hash token\n", __func__);
			return 1;
		}

		lws_hex_to_byte_array(hex, hash, (int)lws_genhash_size(LWS_DHT_STORE_GENHASH));
	} else {
		char domain_str[256];
		lws_snprintf(domain_str, sizeof(domain_str), "lws-dnssec-dht-%s", clean_domain);

		if (lws_genhash_init(&ctx, LWS_DHT_STORE_GENHASH) ||
		    lws_genhash_update(&ctx, domain_str, strlen(domain_str)) ||
		    lws_genhash_destroy(&ctx, hash)) {
			return 1;
		}
		lws_hex_from_byte_array(hash, (size_t)lws_genhash_size(LWS_DHT_STORE_GENHASH), hex, sizeof(hex));
	}

	struct dht_dnssec_fetch_dir_args fda;
	memset(&fda, 0, sizeof(fda));
	fda.prefix = hex;

	char dir_path[256];
	lws_snprintf(dir_path, sizeof(dir_path), "%s/%.2s/%.2s", v->storage_path, hex, hex + 2);
	lws_dir(dir_path, &fda, dht_dnssec_fetch_payload_cb);

	if (fda.found && !args->force_network) {
		/* We already have it completely validated locally! */

		/* We no longer copy it anywhere; the auth_dns caller receives the notification and parses it right out of the dht! */
		lwsl_user("%s: Found existing fetched zone in DHT storage %s\n", __func__, fda.found_path);

		/*
		 * auth-dns installs the zone only as the domain it is handed,
		 * so a fetch known only by its hash has no domain to give it.
		 * Our own fetches always go to the network.
		 */
		if (!internal && v->auth_cb && strncmp(clean_domain, "dht-hash-", 9))
			v->auth_cb(v->auth_cb_opaque, args->domain, fda.found_path);

		if (args->cb)
			args->cb(args->opaque, args->domain,
				 LWS_DHT_DNSSEC_FETCH_OK);

		return 0;
	}

	struct lws_dht_dnssec_fetch_req *req = NULL;
	int zone_fetched = 0;
	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&v->fetch_reqs)) {
		struct lws_dht_dnssec_fetch_req *r = lws_container_of(d, struct lws_dht_dnssec_fetch_req, list);
		if (!strcmp(r->target_hash, hex))
			zone_fetched = 1;
		if (!strcmp(r->domain, args->domain) && r->cb == args->cb &&
		    r->opaque == args->opaque && r->internal == !!internal &&
		    r->only_set == !!only) {
			req = r;
			break;
		}
	} lws_end_foreach_dll(d);

	/*
	 * the pending request's one completion covers this call too, and its
	 * rounds are already asking for the zone
	 */
	if (req)
		return 0;

	req = calloc(1, sizeof(*req));
	if (!req)
		return 1;
	lws_strncpy(req->domain, args->domain, sizeof(req->domain));
	if (args->cache_dir)
		lws_strncpy(req->cache_dir, args->cache_dir, sizeof(req->cache_dir));
	req->cb = args->cb;
	req->opaque = args->opaque;
	req->vhd = v;
	req->internal = (uint8_t)!!internal;
	if (only) {
		req->only = *only;
		req->only_set = 1;
	}
	lws_strncpy(req->target_hash, hex, sizeof(req->target_hash));
	lws_dll2_add_tail(&req->list, &v->fetch_reqs);

#if defined(LWS_WITH_SYS_ASYNC_DNS_DNSSEC)
	{
		struct dht_dnssec_hwm hwm;

		/*
		 * A zone we never took: what does the DNS say its serial is?
		 * Once for the zone, while any fetch of it is pending: the
		 * answer goes to every one of them
		 */
		if (!zone_fetched && strncmp(clean_domain, "dht-hash-", 9) &&
		    dht_dnssec_hwm_read(v->storage_path, hex, &hwm) ==
							DHT_DNSSEC_HWM_NONE &&
		    lws_async_dns_query(context, 0, clean_domain,
					(adns_query_type_t)(LWS_ADNS_RECORD_SOA |
							LWS_ADNS_WANT_DNSSEC),
					dht_dnssec_soa_cb, NULL, v, NULL) ==
							LADNS_RET_FAILED)
			lwsl_info("%s: unable to ask the DNS for %s's SOA\n",
				  __func__, clean_domain);
	}
#else
	(void)zone_fetched;
#endif

	/*
	 * With nobody to ask yet, the request stays, and its retries ask
	 * whoever has appeared by then, rather than failing auth-dns at once
	 */
	dht_dnssec_fetch_full_round(v, req);

	return 0;
}

/*
 * The ownership rule for args->opaque (see lws-dht-dnssec.h): unless this is
 * a cancel, args->cb is called exactly once, now or later, on every path,
 * since it is the only thing that knows how to release opaque.
 */

/*
 * A fetch of ours is internal: what it takes is handed to auth-dns only if
 * auth-dns serves the zone (dht_dnssec_for_auth()).  One for a sponge copy
 * asks only the node that notified us.  do_fetch_zone(), the ops' entry, is
 * a fetch for the caller, eg, auth-dns.
 */

static int
dht_dnssec_fetch_zone(struct lws_context *context,
		      struct lws_dht_dnssec_fetch_zone_args *args,
		      const lws_sockaddr46 *only, int internal)
{
	struct vhd_dht_dnssec *v = get_dnssec_vhd(context, args->vhost);

	if (args->is_cancel) {
		if (!v)
			return 1;

		/*
		 * the canceller takes opaque back: the cbs are not called.  No
		 * domain cancels every request with that opaque.
		 */
		lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&v->fetch_reqs)) {
			struct lws_dht_dnssec_fetch_req *req = lws_container_of(d, struct lws_dht_dnssec_fetch_req, list);
			if ((!args->domain || !strcmp(req->domain, args->domain)) &&
			    req->opaque == args->opaque) {
				lws_sul_cancel(&req->sul_timeout);
				lws_dll2_remove(d);
				free(req);
			}
		} lws_end_foreach_dll_safe(d, d1);

		return 0;
	}

	if (args->is_fail) {
		lws_dll2_owner_t failing;

		if (!v)
			return 1;

		/*
		 * Take the requests off the list before completing any, so
		 * a cb that starts a new fetch neither sees them nor has its
		 * new request failed with them.  Any transfer already under
		 * way is left to finish or time out on its own: what it
		 * stores is there for the next fetch.
		 */
		lws_dll2_owner_clear(&failing);
		lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&v->fetch_reqs)) {
			struct lws_dht_dnssec_fetch_req *req = lws_container_of(d, struct lws_dht_dnssec_fetch_req, list);
			if ((!args->domain || !strcmp(req->domain, args->domain)) &&
			    req->opaque == args->opaque) {
				lws_sul_cancel(&req->sul_timeout);
				lws_dll2_remove(d);
				lws_dll2_add_tail(d, &failing);
			}
		} lws_end_foreach_dll_safe(d, d1);

		lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(&failing)) {
			struct lws_dht_dnssec_fetch_req *req = lws_container_of(d, struct lws_dht_dnssec_fetch_req, list);

			lws_dll2_remove(d);
			lwsl_info("%s: fetch for %s given up\n", __func__,
				  req->domain);
			if (req->cb)
				req->cb(req->opaque, req->domain,
					LWS_DHT_DNSSEC_FETCH_TIMEOUT);
			free(req);
		} lws_end_foreach_dll_safe(d, d1);

		return 0;
	}

	if (v && args->domain &&
	    !dht_dnssec_fetch_zone_start(context, v, args, only, internal))
		return 0;

	if (args->cb)
		args->cb(args->opaque, args->domain ? args->domain : "",
			 LWS_DHT_DNSSEC_FETCH_ABORTED);

	return 1;
}

static int
do_fetch_zone(struct lws_context *context, struct lws_dht_dnssec_fetch_zone_args *args)
{
	return dht_dnssec_fetch_zone(context, args, NULL, 0);
}

static int
do_importnsd(struct lws_context *context, struct lws_dht_dnssec_importnsd_args *args)
{
	const char *domain = args->domain;
	const char *prefs[2] = { args->key1_prefix, args->key2_prefix };

	if (!domain || !domain[0]) {
		lwsl_err("%s: requires a domain name\n", __func__);
		return 1;
	}

	for (int k = 0; k < 2; k++) {
		if (!prefs[k]) continue;

		char p_key[256], p_priv[256];
		lws_snprintf(p_key, sizeof(p_key), "%s.key", prefs[k]);
		lws_snprintf(p_priv, sizeof(p_priv), "%s.private", prefs[k]);

		/* 1. Parse .key file */
		int fd = open(p_key, O_RDONLY);
		if (fd < 0) {
			lwsl_err("%s: Failed to open %s\n", __func__, p_key);
			return 1;
		}

		char buf[8192];
		int n = (int)read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (n <= 0) return 1;
		buf[n] = '\0';

		char parsed_domain[256] = {0};
		int flags = 0, proto = 0, alg = 0;
		char b64[8192];
		if (parse_dnskey_record(buf, parsed_domain, sizeof(parsed_domain),
					&flags, &proto, &alg, b64, sizeof(b64))) {
			lwsl_err("%s: Failed to parse %s\n", __func__, p_key);
			return 1;
		}

		int is_ksk = (flags == 257);
		int is_rsa = (alg == 8); // RSASHA256

		/* decode public key */
		uint8_t pub_bin[4096];
		int pub_len = lws_b64_decode_string_len(b64, (int)strlen(b64), (char *)pub_bin, sizeof(pub_bin));
		if (pub_len <= 0) return 1;

		/* 2. Parse .private file */
		fd = open(p_priv, O_RDONLY);
		if (fd < 0) {
			lwsl_err("%s: Failed to open %s\n", __func__, p_priv);
			return 1;
		}

		char priv_buf[8192];
		n = (int)read(fd, priv_buf, sizeof(priv_buf) - 1);
		close(fd);
		if (n <= 0) return 1;
		priv_buf[n] = '\0';

		struct lws_jwk jwk;
		memset(&jwk, 0, sizeof(jwk));
		jwk.kty = is_rsa ? LWS_GENCRYPTO_KTY_RSA : LWS_GENCRYPTO_KTY_EC;

		if (is_rsa) {
			char *p = priv_buf;
			const char *fields[] = { "Modulus:", "PublicExponent:", "PrivateExponent:", "Prime1:", "Prime2:", "Exponent1:", "Exponent2:", "Coefficient:" };
			const int field_idx[] = { LWS_GENCRYPTO_RSA_KEYEL_N, LWS_GENCRYPTO_RSA_KEYEL_E, LWS_GENCRYPTO_RSA_KEYEL_D, LWS_GENCRYPTO_RSA_KEYEL_P, LWS_GENCRYPTO_RSA_KEYEL_Q, LWS_GENCRYPTO_RSA_KEYEL_DP, LWS_GENCRYPTO_RSA_KEYEL_DQ, LWS_GENCRYPTO_RSA_KEYEL_QI };

			for (int f = 0; f < 8; f++) {
				char *m = (char *)strstr(p, fields[f]);
				if (!m) { lwsl_err("Missing %s in RSA\n", fields[f]); return 1; }
				m += strlen(fields[f]);
				while (*m == ' ' || *m == '\r' || *m == '\n') m++;
				char *e = m;
				while (*e && *e != '\n' && *e != '\r') e++;
				char b64_ele[4096];
				int elen = (int)(e - m);
				if (elen > (int)sizeof(b64_ele) - 1) return 1;
				memcpy(b64_ele, m, (size_t)elen);
				b64_ele[elen] = '\0';

				uint8_t bin_ele[4096];
				int bin_len = lws_b64_decode_string_len(b64_ele, (int)strlen(b64_ele), (char *)bin_ele, sizeof(bin_ele));
				if (bin_len <= 0) return 1;

				jwk.e[field_idx[f]].buf = malloc((size_t)bin_len);
				if (!jwk.e[field_idx[f]].buf) return 1;
				memcpy(jwk.e[field_idx[f]].buf, bin_ele, (size_t)bin_len);
				jwk.e[field_idx[f]].len = (uint32_t)bin_len;
			}
		} else { /* ECDSA */
			size_t half = ((size_t)pub_len) / 2;
			jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].buf = malloc(half);
			jwk.e[LWS_GENCRYPTO_EC_KEYEL_Y].buf = malloc(half);
			if (!jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].buf || !jwk.e[LWS_GENCRYPTO_EC_KEYEL_Y].buf) return 1;
			memcpy(jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].buf, pub_bin, half);
			jwk.e[LWS_GENCRYPTO_EC_KEYEL_X].len = (uint32_t)half;
			memcpy(jwk.e[LWS_GENCRYPTO_EC_KEYEL_Y].buf, pub_bin + half, half);
			jwk.e[LWS_GENCRYPTO_EC_KEYEL_Y].len = (uint32_t)half;

			const char *curve_name = "P-256";
			if (alg == 14) curve_name = "P-384";
			jwk.e[LWS_GENCRYPTO_EC_KEYEL_CRV].buf = malloc(strlen(curve_name));
			if (!jwk.e[LWS_GENCRYPTO_EC_KEYEL_CRV].buf) return 1;
			memcpy(jwk.e[LWS_GENCRYPTO_EC_KEYEL_CRV].buf, curve_name, strlen(curve_name));
			jwk.e[LWS_GENCRYPTO_EC_KEYEL_CRV].len = (uint32_t)strlen(curve_name);

			char *m = (char *)strstr(priv_buf, "PrivateKey:");
			if (!m) { lwsl_err("Missing PrivateKey in ECDSA\n"); return 1; }
			m += 11;
			while (*m == ' ' || *m == '\r' || *m == '\n') m++;
			char *e = m;
			while (*e && *e != '\n' && *e != '\r') e++;
			char b64_ele[4096];
			int elen = (int)(e - m);
			if (elen > (int)sizeof(b64_ele) - 1) return 1;
			memcpy(b64_ele, m, (size_t)elen);
			b64_ele[elen] = '\0';

			uint8_t bin_ele[4096];
			int bin_len = lws_b64_decode_string_len(b64_ele, (int)strlen(b64_ele), (char *)bin_ele, sizeof(bin_ele));
			if (bin_len <= 0) return 1;
			jwk.e[LWS_GENCRYPTO_EC_KEYEL_D].buf = malloc((size_t)bin_len);
			if (!jwk.e[LWS_GENCRYPTO_EC_KEYEL_D].buf) return 1;
			memcpy(jwk.e[LWS_GENCRYPTO_EC_KEYEL_D].buf, bin_ele, (size_t)bin_len);
			jwk.e[LWS_GENCRYPTO_EC_KEYEL_D].len = (uint32_t)bin_len;
		}

		/* Re-serialize into JWK format and our structured public key */
		lws_jwk_strdup_meta(&jwk, JWK_META_KTY, is_rsa ? "RSA" : "EC", is_rsa ? 3 : 2);
		lws_jwk_strdup_meta(&jwk, JWK_META_USE, "sig", 3);
		if (is_rsa)
			lws_jwk_strdup_meta(&jwk, JWK_META_ALG, "RS256", 5);

		char key[65536];
		int vl = sizeof(key);
		if (lws_jwk_export(&jwk, LWSJWKF_EXPORT_NOCRLF | LWSJWKF_EXPORT_PRIVATE, key, &vl) < 0) {
			lws_jwk_destroy(&jwk);
			return 1;
		}

		char priv_filename[256];
		lws_snprintf(priv_filename, sizeof(priv_filename), "%s.%s.private.jwk", domain, is_ksk ? "ksk" : "zsk");
		fd = open(priv_filename, LWS_O_CREAT | LWS_O_TRUNC | LWS_O_WRONLY, 0600);
		if (fd >= 0) {
			write(fd, key, (size_t)strlen(key));
			close(fd);
			lwsl_notice("Wrote imported private JWK to %s\n", priv_filename);
		}

		char pub_filename[256];
		lws_snprintf(pub_filename, sizeof(pub_filename), "%s.%s.key", domain, is_ksk ? "ksk" : "zsk");
		fd = open(pub_filename, LWS_O_CREAT | LWS_O_TRUNC | LWS_O_WRONLY, 0640);
		if (fd >= 0) {
			char outbuf[16384]; // large for RSA keys
			int rn = lws_snprintf(outbuf, sizeof(outbuf), "%s IN DNSKEY %d 3 %d %s\n", parsed_domain, flags, alg, b64);
			write(fd, outbuf, (size_t)rn);
			close(fd);
			lwsl_notice("Created public %s\n", pub_filename);
		}

		/* Reproduce DS hashes for KSK to ensure smooth migration */
		if (is_ksk) {
			char ds_filename[256];
			lws_snprintf(ds_filename, sizeof(ds_filename), "%s.dnssec.txt", domain);

			uint8_t rdata[4096];
			rdata[0] = (uint8_t)((flags >> 8) & 0xff);
			rdata[1] = (uint8_t)(flags & 0xff);
			rdata[2] = 3;
			rdata[3] = (uint8_t)alg;
			memcpy(rdata + 4, pub_bin, (size_t)pub_len);

			size_t rdata_len = 4 + (size_t)pub_len;
			uint16_t keytag = calc_keytag(rdata, (int)rdata_len);

			uint8_t payload[8192];
			int name_len = name_to_wire(domain, payload);
			memcpy(payload + name_len, rdata, rdata_len);

			struct lws_genhash_ctx hash_ctx;
			uint8_t digest[32];

			if (!lws_genhash_init(&hash_ctx, LWS_GENHASH_TYPE_SHA256)) {
				if (!lws_genhash_update(&hash_ctx, payload, (size_t)name_len + rdata_len)) {
					lws_genhash_destroy(&hash_ctx, digest);

					int ds_fd = open(ds_filename, LWS_O_CREAT | LWS_O_TRUNC | LWS_O_WRONLY, 0640);
					if (ds_fd >= 0) {
						char ds_summary[1024];
						char thex[128];
						thex[0] = '\0';
						for (int i = 0; i < 32; i++) {
							lws_snprintf(thex + strlen(thex), sizeof(thex) - strlen(thex), "%02X", digest[i]);
						}
						int summary_len = lws_snprintf(ds_summary, sizeof(ds_summary),
							";; IMPORTED DS Record summary for %s registrar\n"
							"%s. IN DS %u %d 2 %s\n", domain, domain, keytag, alg, thex);

						write(ds_fd, ds_summary, (size_t)summary_len);
						close(ds_fd);

						fprintf(stderr, "\n=========== DNSSEC MIGRATION SUMMARY ===========\n");
						fprintf(stderr, "%s", ds_summary);
						fprintf(stderr, "================================================\n\n");
					}
				} else {
					lws_genhash_destroy(&hash_ctx, NULL);
				}
			}
		}

		lws_jwk_destroy(&jwk);
	}
	return 0;
}

static int dht_dnssec_register_auth_cb(struct lws_vhost *vh, void (*cb)(void *opaque, const char *domain, const char *payload_path), void *opaque)
{
	struct vhd_dht_dnssec *vhd = get_dnssec_vhd(NULL, vh);

	if (vhd) {
		vhd->auth_cb = cb;
		vhd->auth_cb_opaque = opaque;
		lwsl_notice("%s: Registered local zone auth cb on vhost %s\n",
			    __func__, lws_get_vhost_name(vhd->vhost));
		return 0;
	}

	/* not started on vh, or not yet: the caller tries again */
	return 1;
}

static int
do_subscribe_zone(struct lws_vhost *vhost, const char *domain)
{
	struct vhd_dht_dnssec *vhd;
	char domain_str[256];
	struct lws_genhash_ctx ctx;
	uint8_t hash[LWS_GENHASH_LARGEST];

	vhd = get_dnssec_vhd(NULL, vhost);
	if (!vhd || !vhd->dht) return 1;

	char clean_domain[256];
	lws_strncpy(clean_domain, domain, sizeof(clean_domain));
	int clen = (int)strlen(clean_domain);
	if (clen > 0 && clean_domain[clen - 1] == '.')
		clean_domain[clen - 1] = '\0';


	for (int i = 0; i < (int)strlen(clean_domain); i++)
		clean_domain[i] = (char)tolower(clean_domain[i]);

	/*
	 * F-052 defense-in-depth: the stored domain string is later
	 * composed into filesystem paths (zone cache paths, lws_dir
	 * walks), so refuse anything that is not a syntactically valid
	 * DNS name.  This covers ops-side callers as well as the
	 * cb_dht NOTIFY intake gate.
	 */
	if (!lws_dht_valid_domain_name(clean_domain)) {
		lwsl_warn("%s: refusing subscription for malformed domain string\n", __func__);
		return 1;
	}

	lwsl_notice("%s: Normalizing domain to %s for DHT hash calculation\n", __func__, clean_domain);
	lws_snprintf(domain_str, sizeof(domain_str), "lws-dnssec-dht-%s", clean_domain);
	if (lws_genhash_init(&ctx, LWS_DHT_STORE_GENHASH) ||
	    lws_genhash_update(&ctx, domain_str, strlen(domain_str)) ||
	    lws_genhash_destroy(&ctx, hash)) {
		return 1;
	}

	/* Add or update subscription tracker so we can map info_hash back to domain strings on NOTIFY */
	int exists = 0;
	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->subscribed_domains)) {
		struct lws_dht_dnssec_subscribed_domain *sub = lws_container_of(d, struct lws_dht_dnssec_subscribed_domain, list);
		if (!memcmp(sub->hash, hash, (size_t)lws_genhash_size(LWS_DHT_STORE_GENHASH))) {
			/* auth-dns serves a zone the sponge holds now */
			if (sub->sponge) {
				lwsl_notice("%s: %s is served here, not a "
					    "sponge copy now\n", __func__,
					    clean_domain);
				lws_strncpy(sub->domain, clean_domain,
					    sizeof(sub->domain));
				sub->sponge = 0;
			}
			exists = 1;
			break;
		}
	} lws_end_foreach_dll(d);

	if (!exists && dht_dnssec_count_subs(vhd, 0) >=
					LWS_DHT_DNSSEC_MAX_SUBSCRIBED) {
		lwsl_warn("%s: subscription cap reached, refusing %s\n",
			  __func__, clean_domain);
		return 1;
	}

	if (!exists) {
		struct lws_dht_dnssec_subscribed_domain *nsub = malloc(sizeof(*nsub));
		if (nsub) {
			memset(nsub, 0, sizeof(*nsub));
			nsub->vhd = vhd;
			lws_strncpy(nsub->domain, clean_domain, sizeof(nsub->domain));
			memcpy(nsub->hash, hash, (size_t)lws_genhash_size(LWS_DHT_STORE_GENHASH));
			/*
			 * Even with a copy in storage, eg, from before a
			 * restart: it may be older than the network's, and
			 * only a completed fetch subscribes us with a holder
			 * to hear of the next version.  Fetching the version
			 * we hold completes like any other.
			 */
			nsub->needs_initial_fetch = 1;

			lws_dll2_add_tail(&nsub->list, &vhd->subscribed_domains);
		}
	}

	uint8_t tid[16];
	lws_get_random(vhd->context, tid, sizeof(tid));

	if (!vhd->initial_search_done) {
		lwsl_notice("%s: Subscribed to domain %s (fetch deferred until DHT bootstraps)\n", __func__, domain);
	} else {
		lwsl_notice("%s: Live DHT subscription confirmed for domain %s (initiating targeted network sync)\n", __func__, domain);
		struct lws_dht_dnssec_fetch_zone_args args;
		memset(&args, 0, sizeof(args));
		args.vhost = vhd->vhost;
		args.domain = clean_domain;
		args.cache_dir = NULL;
		args.cb = NULL;
		args.opaque = NULL;
		args.force_network = 1; /* Unleash live request natively into the DHT overlay */
		/* Bypass the background waiting loop completely since we are natively synchronized! */
		int do_fetch = 0;
		time_t now = time(NULL);
		lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->subscribed_domains)) {
			struct lws_dht_dnssec_subscribed_domain *sub = lws_container_of(d, struct lws_dht_dnssec_subscribed_domain, list);
			if (!strcmp(sub->domain, clean_domain)) {
				if (sub->needs_initial_fetch ||
				    now - sub->last_notify_fetch >=
						DHT_DNSSEC_NOTIFY_FETCH_SECS) {
					sub->needs_initial_fetch = 0;
					sub->last_notify_fetch = now;
					/* this fetch covers any we deferred */
					lws_sul_cancel(&sub->sul_refetch);
					do_fetch = 1;
					break;
				}
				/*
				 * Deferred, not dropped, as a rate-limited
				 * NOTIFY is: the copy we have may be older
				 * than the network's, eg, when it is what we
				 * stored before a restart, and nothing else
				 * fetches it until a NOTIFY or its expiry.
				 */
				if (lws_dll2_is_detached(&sub->sul_refetch.list))
					lws_sul_schedule(vhd->context, 0,
						&sub->sul_refetch,
						dht_dnssec_sul_sub_refetch_cb,
						(lws_usec_t)(sub->last_notify_fetch +
						DHT_DNSSEC_NOTIFY_FETCH_SECS - now) *
						LWS_US_PER_SEC);
				lwsl_notice("%s: Deferring subscribe fetch for %s "
					    "until the rate limit ends\n",
					    __func__, domain);
				break;
			}
		} lws_end_foreach_dll(d);

		if (do_fetch)
			dht_dnssec_fetch_zone(vhd->context, &args, NULL, 1);
	}

	return 0;
}

static int
do_notify_peer_outdated(struct lws_vhost *vhost, const char *domain,
			const lws_sockaddr46 *sa46_peer, uint64_t newer_soa_serial)
{
	struct vhd_dht_dnssec *vhd;
	char domain_str[256];
	struct lws_genhash_ctx ctx;
	uint8_t hash[LWS_GENHASH_LARGEST];
	/*
	 * 8 bytes of BE serial, then the NUL-terminated domain.  This must be
	 * large enough for the whole domain: payload_len is derived from what
	 * we actually wrote here, and the buffer is handed to
	 * lws_dht_send_notify() which only bounds its own destination.
	 */
	uint8_t payload[8 + 256];

	vhd = get_dnssec_vhd(NULL, vhost);
	if (!vhd || !vhd->dht) return 1;

	char clean_domain[256];
	lws_strncpy(clean_domain, domain, sizeof(clean_domain));
	int clen = (int)strlen(clean_domain);
	if (clen > 0 && clean_domain[clen - 1] == '.')
		clean_domain[clen - 1] = '\0';

	lws_snprintf(domain_str, sizeof(domain_str), "lws-dnssec-dht-%s", clean_domain);
	if (lws_genhash_init(&ctx, LWS_DHT_STORE_GENHASH) ||
	    lws_genhash_update(&ctx, domain_str, strlen(domain_str)) ||
	    lws_genhash_destroy(&ctx, hash)) {
		return 1;
	}

	/* Encode the newer serial inside the NOTIFY payload as a 64-bit Big-Endian int */
	payload[0] = (uint8_t)(newer_soa_serial >> 56);
	payload[1] = (uint8_t)(newer_soa_serial >> 48);
	payload[2] = (uint8_t)(newer_soa_serial >> 40);
	payload[3] = (uint8_t)(newer_soa_serial >> 32);
	payload[4] = (uint8_t)(newer_soa_serial >> 24);
	payload[5] = (uint8_t)(newer_soa_serial >> 16);
	payload[6] = (uint8_t)(newer_soa_serial >> 8);
	payload[7] = (uint8_t)(newer_soa_serial & 0xff);

	/* and the domain, so a node not serving it can take it into its sponge */
	size_t payload_len = 8;
	lws_strncpy((char *)payload + 8, clean_domain, sizeof(payload) - 8);
	/*
	 * Derive the length from what lws_strncpy() actually wrote, never from
	 * strlen(clean_domain): if the source were ever longer than the space
	 * here, the untruncated length would make us send the tail of our own
	 * stack frame to every peer.
	 */
	payload_len += strlen((const char *)payload + 8) + 1;

	uint8_t tid[4];
	char peer_ip[64];
	tid[0] = 'n';
	tid[1] = 't';
	lws_get_random(vhd->context, tid + 2, 2);

	lws_sa46_write_numeric_address((lws_sockaddr46 *)sa46_peer, peer_ip, sizeof(peer_ip));
	lwsl_notice("%s: Actively repairing outdated peer %s:%u with new SOA %llu for %s\n",
		    __func__, peer_ip,
		    sa46_peer->sa4.sin_family == AF_INET ? ntohs(sa46_peer->sa4.sin_port) : ntohs(sa46_peer->sa6.sin6_port),
		    (unsigned long long)newer_soa_serial, domain);

	uint8_t hbuf[sizeof(lws_dht_hash_t) + LWS_GENHASH_LARGEST];
	lws_dht_hash_t *proper_hash = (lws_dht_hash_t *)hbuf;
	proper_hash->type = LWS_DHT_STORE_HASH_TYPE;
	proper_hash->len = (uint8_t)lws_genhash_size(LWS_DHT_STORE_GENHASH);
	memcpy(proper_hash->id, hash, proper_hash->len);

	/* Send a targeted NOTIFY to the out-of-date peer using its sockaddr */
	if (sa46_peer->sa4.sin_family == AF_INET) {
		lws_dht_send_notify(vhd->dht, (const struct sockaddr *)&sa46_peer->sa4, sizeof(sa46_peer->sa4),
				    tid, sizeof(tid),
				    proper_hash, NULL,
				    payload, payload_len);
	}
#if defined(LWS_WITH_IPV6)
	else if (sa46_peer->sa6.sin6_family == AF_INET6) {
		lws_dht_send_notify(vhd->dht, (const struct sockaddr *)&sa46_peer->sa6, sizeof(sa46_peer->sa6),
				    tid, sizeof(tid),
				    proper_hash, NULL,
				    payload, payload_len);
	}
#endif

	return 0;
}

static const struct lws_dht_dnssec_ops ops = {
	.keygen = do_keygen,
	.dsfromkey = do_dsfromkey,
	.signzone = do_signzone,
	.importnsd = do_importnsd,
	.bump_zone_serial = lws_dht_dnssec_bump_zone_serial,
	.add_temp_zone = do_add_temp_zone,
	.publish_jws = do_publish_jws,
	.fetch_zone = do_fetch_zone,
	.subscribe_zone = do_subscribe_zone,
	.notify_peer_outdated = do_notify_peer_outdated,
	.register_auth_cb = dht_dnssec_register_auth_cb,
	.query_serials = do_query_serials,
	.zone_file_serial = dht_dnssec_zone_file_serial,
};

LWS_VISIBLE const struct lws_protocols lws_dht_dnssec_protocols[] = {
	{
		.name = "lws-dht-dnssec",
		.callback = callback_dht_dnssec,
		.per_session_data_size = 0,
		.rx_buffer_size = 4096,
		.user = (void *)&ops
	},
	LWS_PROTOCOL_LIST_TERM
};

/*
 * The exported lws_plugin_protocol_t struct MUST be named EXACTLY the same as
 * your plugin's shared object suffix (after removing 'libprotocol_').
 * lwsws uses this exact string directly in its dlsym() lookup on startup.
 */
LWS_VISIBLE const lws_plugin_protocol_t lws_dht_dnssec = {
	.hdr = {
		.name = "lws dht dnssec",
		._class = "lws_protocol_plugin",
		.lws_build_hash = LWS_BUILD_HASH,
		.api_magic = LWS_PLUGIN_API_MAGIC,
		.priority = 100 /* Force early initialization! */
	},
	.protocols = lws_dht_dnssec_protocols,
	.count_protocols = LWS_ARRAY_SIZE(lws_dht_dnssec_protocols) - 1,
	.extensions = NULL,
	.count_extensions = 0,
};
