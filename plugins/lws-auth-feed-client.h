/*
 * lws-auth-feed-client: subscribing to the auth server's lws-auth-feed
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * The auth server tells its subscribers, over its lws-auth-feed ws protocol,
 * what they need to know about its records to judge an authentic, unexpired
 * session token (see ./lws-auth-feed.h): each account's session epoch and
 * grants, the device tokens not revoked, the oauth clients' redirect_uris and
 * the public key tokens are signed with.  It sends a whole snapshot when we
 * connect and again whenever any of that changes.  We keep the newest one,
 * with indexes to look things up in it quickly.
 *
 * The plugins that judge sessions subscribe with this: the owner embeds a
 * lws_auth_feed_client_t, and routes the callbacks of the link's wsi, which
 * has the client as its opaque user data, to lws_auth_feed_client_callback().
 *
 * The snapshot and its indexes are under the client's own lock.  An owner
 * with a lock of its own takes that first, and the client never takes the
 * owner's, nor calls the owner's hooks holding its own.
 */

#if !defined(__LWS_AUTH_FEED_CLIENT_H__)
#define __LWS_AUTH_FEED_CLIENT_H__

#include "lws-auth-feed.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* a snapshot larger than this is refused */
#define LWS_AUTH_FEED_CLIENT_MAX	(16u * 1024u * 1024u)
/* tells a feed link's opaque user data from an owner's other uses of it */
#define LWS_AUTH_FEED_CLIENT_MAGIC	0x6c466565u

typedef struct lws_auth_feed_client lws_auth_feed_client_t;

struct lws_auth_feed_client {
	uint32_t		magic;

	/* set by lws_auth_feed_client_init() and the pvos */
	struct lws_context	*context;
	struct lws_vhost	*vhost;
	const char		*url;	/* the auth server's base url */
	const char		*local_protocol_name;
	char			secret[LWS_AUTH_FEED_SECRET_MAX + 1];
	unsigned int		grace_secs;
	char			fail_closed;

	/*
	 * Optional, set by the owner: adopt is told of a snapshot that
	 * arrived whole before it replaces the current one, and may refuse
	 * it by returning nonzero; adopted is told after it did
	 */
	int			(*adopt)(void *priv, const lws_auth_feed_t *s);
	void			(*adopted)(void *priv);
	void			*priv;

	struct lws		*wsi;
	lws_sorted_usec_list_t	sul;
	uint16_t		retry_count;

	/* the snapshot arriving */
	struct lejp_ctx		ctx;
	lws_struct_args_t	args;
	size_t			rx;
	char			parsing;

	lws_pthread_mutex(lock) /* these, below */

	/* the newest snapshot that arrived whole, and its indexes */
	struct lwsac		*ac;
	lws_auth_feed_t		*snap;
	lws_auth_feed_user_t	**users;	/* by uid */
	lws_auth_feed_grant_t	**grants;	/* by uid */
	lws_auth_feed_device_t	**devices;	/* by did */
	size_t			n_users;
	size_t			n_grants;
	size_t			n_devices;

	lws_usec_t		down_since;	/* 0 while the link is up */
};

static const uint32_t lws_auth_feed_client_backoff_ms[] = {
	1000, 2000, 5000, 10000, 30000
};

static const lws_retry_bo_t lws_auth_feed_client_retry = {
	.retry_ms_table			= lws_auth_feed_client_backoff_ms,
	.retry_ms_table_count		= LWS_ARRAY_SIZE(
					    lws_auth_feed_client_backoff_ms),
	.conceal_count			= LWS_RETRY_CONCEAL_ALWAYS,
	/* the link is quiet until something changes: ping it */
	.secs_since_valid_ping		= 30,
	.secs_since_valid_hangup	= 45,
	.jitter_percent			= 20,
};

static LWS_INLINE void
lws_auth_feed_client_lock(lws_auth_feed_client_t *f)
{
	lws_pthread_mutex_lock(&f->lock);
}

static LWS_INLINE void
lws_auth_feed_client_unlock(lws_auth_feed_client_t *f)
{
	lws_pthread_mutex_unlock(&f->lock);
}

/* is this a feed link's opaque user data? */
static LWS_INLINE lws_auth_feed_client_t *
lws_auth_feed_client_from_wsi(struct lws *wsi)
{
	lws_auth_feed_client_t *f = (lws_auth_feed_client_t *)
					lws_get_opaque_user_data(wsi);

	return f && f->magic == LWS_AUTH_FEED_CLIENT_MAGIC ? f : NULL;
}

/*
 * Before the pvos are read: url is the auth server's base url, which must
 * outlive the client, and local_protocol_name the owner's client protocol on
 * vhost, whose callback routes the link's callbacks to us
 */
static LWS_INLINE void
lws_auth_feed_client_init(lws_auth_feed_client_t *f,
			  struct lws_context *context, struct lws_vhost *vhost,
			  const char *url, const char *local_protocol_name)
{
	memset(f, 0, sizeof(*f));
	f->magic		= LWS_AUTH_FEED_CLIENT_MAGIC;
	f->context		= context;
	f->vhost		= vhost;
	f->url			= url;
	f->local_protocol_name	= local_protocol_name;
	f->grace_secs		= 300;
	lws_pthread_mutex_init(&f->lock);
}

/*
 * The pvos the subscribing plugins share: auth-feed-secret, a secret or a
 * file holding one, auth-feed-fail-closed and auth-feed-grace-secs.  Returns
 * nonzero if the secret is unusable.  With no secret, there is no feed.
 */
static LWS_INLINE int
lws_auth_feed_client_pvos(lws_auth_feed_client_t *f,
			  const struct lws_protocol_vhost_options *pvo)
{
	const char *cp;

	if (!lws_pvo_get_str((void *)pvo, "auth-feed-secret", &cp) &&
	    lws_auth_feed_secret_load(cp, f->secret, sizeof(f->secret))) {
		lwsl_vhost_err(f->vhost, "auth-feed-secret must be %d to %d "
			       "printable characters, or a file holding them",
			       LWS_AUTH_FEED_SECRET_MIN,
			       LWS_AUTH_FEED_SECRET_MAX);
		return 1;
	}
	if (!lws_pvo_get_str((void *)pvo, "auth-feed-fail-closed", &cp))
		f->fail_closed = (char)!!atoi(cp);
	if (!lws_pvo_get_str((void *)pvo, "auth-feed-grace-secs", &cp))
		f->grace_secs = (unsigned int)atoi(cp);

	return 0;
}

static LWS_INLINE int
lws_auth_feed_client_enabled(const lws_auth_feed_client_t *f)
{
	return !!f->secret[0];
}

static LWS_INLINE void
lws_auth_feed_client_abandon_rx(lws_auth_feed_client_t *f)
{
	if (f->parsing)
		lejp_destruct(&f->ctx);
	f->parsing = 0;
	lwsac_free(&f->args.ac);
}

static void
lws_auth_feed_client_connect(lws_sorted_usec_list_t *sul);

static LWS_INLINE void
lws_auth_feed_client_lost(lws_auth_feed_client_t *f, const char *why)
{
	lws_auth_feed_client_abandon_rx(f);
	f->wsi = NULL;

	/* we are going too, there's nothing to reconnect for */
	if (lws_context_is_being_destroyed(f->context))
		return;

	lws_auth_feed_client_lock(f); /* +++++++++++++++++++++++++++++ feed */
	if (!f->down_since)
		f->down_since = lws_now_usecs();
	lws_auth_feed_client_unlock(f); /* --------------------------- feed */

	lwsl_vhost_warn(f->vhost, "auth feed from %s: %s, %s", f->url, why,
			f->snap ? "judging tokens by the last snapshot until "
				  "it is back" :
			(f->fail_closed ? "no snapshot yet, refusing every "
					  "session" :
					  "no snapshot yet, tokens are only "
					  "checked for signature and expiry"));

	lws_retry_sul_schedule(f->context, 0, &f->sul,
			       &lws_auth_feed_client_retry,
			       lws_auth_feed_client_connect, &f->retry_count);
}

static void
lws_auth_feed_client_connect(lws_sorted_usec_list_t *sul)
{
	lws_auth_feed_client_t *f = lws_container_of(sul,
					lws_auth_feed_client_t, sul);
	struct lws_client_connect_info i;
	lws_parse_uri_t *puri;

	puri = lws_parse_uri_create(f->url);
	if (!puri || !puri->host[0] || !puri->port) {
		/* this can't change without a restart */
		lwsl_vhost_err(f->vhost, "auth server url '%s' is not an "
			       "absolute http(s) URL: the auth feed can't be "
			       "reached", f->url);
		lws_parse_uri_destroy(&puri);
		return;
	}

	memset(&i, 0, sizeof(i));
	i.context		= f->context;
	i.vhost			= f->vhost;
	i.address		= puri->host;
	i.port			= puri->port;
	i.ssl_connection	= !strcmp(puri->scheme, "http") ? 0 :
								LCCSCF_USE_SSL;
	i.path			= "/";
	i.host			= i.address;
	i.origin		= i.address;
	i.protocol		= LWS_AUTH_FEED_PROTOCOL;
	/* a ws upgrade, which is h1 */
	i.alpn			= "http/1.1";
	i.local_protocol_name	= f->local_protocol_name;
	i.retry_and_idle_policy	= &lws_auth_feed_client_retry;
	i.opaque_user_data	= f;
	i.pwsi			= &f->wsi;

	if (!lws_client_connect_via_info(&i))
		lws_auth_feed_client_lost(f, "unable to start connecting");

	lws_parse_uri_destroy(&puri);
}

/* once the pvos are read: connect if there is a secret to subscribe with */
static LWS_INLINE void
lws_auth_feed_client_start(lws_auth_feed_client_t *f)
{
	if (lws_auth_feed_client_enabled(f))
		lws_sul_schedule(f->context, 0, &f->sul,
				 lws_auth_feed_client_connect, 1);
}

/* the owner is going: its vhost is being destroyed */
static LWS_INLINE void
lws_auth_feed_client_destroy(lws_auth_feed_client_t *f)
{
	/* the owner's init may have failed before it got as far as us */
	if (f->magic != LWS_AUTH_FEED_CLIENT_MAGIC)
		return;

	lws_sul_cancel(&f->sul);
	if (f->wsi) {
		/* it outlives us: its callbacks must not find us */
		lws_set_opaque_user_data(f->wsi, NULL);
		lws_set_timeout(f->wsi, PENDING_TIMEOUT_USER_OK,
				LWS_TO_KILL_ASYNC);
		f->wsi = NULL;
	}
	lws_auth_feed_client_abandon_rx(f);
	lwsac_free(&f->ac);
	lws_explicit_bzero(f->secret, sizeof(f->secret));
	lws_pthread_mutex_destroy(&f->lock);
	f->magic = 0;
}

static LWS_INLINE int
lws_auth_feed_client_cmp_user(const void *a, const void *b)
{
	const lws_auth_feed_user_t *u1 = *(const lws_auth_feed_user_t **)a,
				   *u2 = *(const lws_auth_feed_user_t **)b;

	return u1->uid < u2->uid ? -1 : u1->uid > u2->uid;
}

static LWS_INLINE int
lws_auth_feed_client_cmp_grant(const void *a, const void *b)
{
	const lws_auth_feed_grant_t *g1 = *(const lws_auth_feed_grant_t **)a,
				    *g2 = *(const lws_auth_feed_grant_t **)b;

	return g1->uid < g2->uid ? -1 : g1->uid > g2->uid;
}

static LWS_INLINE int
lws_auth_feed_client_cmp_device(const void *a, const void *b)
{
	const lws_auth_feed_device_t *d1 = *(const lws_auth_feed_device_t **)a,
				     *d2 = *(const lws_auth_feed_device_t **)b;

	return strcmp(d1->did, d2->did);
}

/*
 * An array of pointers to the n members of list owner o, sorted by cmp,
 * allocated in ac.  NULL if it could not be allocated.
 */
static LWS_INLINE void *
lws_auth_feed_client_index(struct lwsac **ac, lws_dll2_owner_t *o, size_t ofs,
			   size_t *n, int (*cmp)(const void *, const void *))
{
	void **arr;
	size_t m = 0;

	*n = (size_t)lws_dll2_count(o);
	arr = lwsac_use_zero(ac, (*n + 1) * sizeof(void *), 4096);
	if (!arr)
		return NULL;

	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(o)) {
		arr[m++] = (uint8_t *)d - ofs;
	} lws_end_foreach_dll(d);

	qsort(arr, *n, sizeof(void *), cmp);

	return arr;
}

/*
 * The snapshot that has just arrived whole replaces the one we had.  Returns
 * 0 if it was adopted.
 */
static LWS_INLINE int
lws_auth_feed_client_adopt(lws_auth_feed_client_t *f)
{
	lws_auth_feed_t *s = (lws_auth_feed_t *)f->args.dest;
	lws_auth_feed_device_t **devices;
	lws_auth_feed_grant_t **grants;
	lws_auth_feed_user_t **users;
	struct lwsac *old;
	size_t nu, ng, nd;

	users = lws_auth_feed_client_index(&f->args.ac, &s->users,
				offsetof(lws_auth_feed_user_t, list), &nu,
				lws_auth_feed_client_cmp_user);
	grants = lws_auth_feed_client_index(&f->args.ac, &s->grants,
				offsetof(lws_auth_feed_grant_t, list), &ng,
				lws_auth_feed_client_cmp_grant);
	devices = lws_auth_feed_client_index(&f->args.ac, &s->devices,
				offsetof(lws_auth_feed_device_t, list), &nd,
				lws_auth_feed_client_cmp_device);
	if (!users || !grants || !devices)
		return 1;

	if (f->adopt && f->adopt(f->priv, s))
		return 1;

	/*
	 * Other threads judge by the snapshot holding the lock, so the old
	 * one is theirs no longer once it is replaced under it
	 */
	lws_auth_feed_client_lock(f); /* +++++++++++++++++++++++++++++ feed */
	old		= f->ac;
	f->ac		= f->args.ac;
	f->snap		= s;
	f->users	= users;
	f->grants	= grants;
	f->devices	= devices;
	f->n_users	= nu;
	f->n_grants	= ng;
	f->n_devices	= nd;
	lws_auth_feed_client_unlock(f); /* --------------------------- feed */

	f->args.ac	= NULL;
	lwsac_free(&old);

	lwsl_vhost_notice(f->vhost, "auth feed snapshot: %u accounts, %u "
			  "grants, %u devices", (unsigned int)nu,
			  (unsigned int)ng, (unsigned int)nd);

	if (f->adopted)
		f->adopted(f->priv);

	return 0;
}

static LWS_INLINE int
lws_auth_feed_client_rx(lws_auth_feed_client_t *f, struct lws *wsi,
			const void *in, size_t len)
{
	int m;

	if (lws_is_first_fragment(wsi)) {
		lws_auth_feed_client_abandon_rx(f);
		memset(&f->args, 0, sizeof(f->args));
		f->args.map_st[0]		= lsm_auth_feed_schema;
		f->args.map_entries_st[0]	= LWS_ARRAY_SIZE(
							lsm_auth_feed_schema);
		f->args.ac_block_size		= 4096;
		lws_struct_json_init_parse(&f->ctx, NULL, &f->args);
		f->parsing	= 1;
		f->rx		= 0;
	}

	if (!f->parsing)
		return -1;

	f->rx += len;
	if (f->rx > LWS_AUTH_FEED_CLIENT_MAX) {
		lwsl_vhost_err(f->vhost, "auth feed snapshot is larger than "
			       "%u bytes", LWS_AUTH_FEED_CLIENT_MAX);
		return -1;
	}

	m = lejp_parse(&f->ctx, (const uint8_t *)in, (int)len);
	if (m < 0 && m != LEJP_CONTINUE) {
		lwsl_vhost_err(f->vhost, "auth feed snapshot unparseable: %s",
			       lejp_error_to_string(m));
		return -1;
	}

	if (!lws_is_final_fragment(wsi))
		return 0;

	if (m < 0 || !f->args.dest) {
		lwsl_vhost_err(f->vhost, "auth feed snapshot incomplete");
		return -1;
	}

	lejp_destruct(&f->ctx);
	f->parsing = 0;

	if (lws_auth_feed_client_adopt(f)) {
		lwsac_free(&f->args.ac);
		return -1;
	}

	return 0;
}

/* the owner's client protocol callback, for a wsi whose opaque user data is f */
static LWS_INLINE int
lws_auth_feed_client_callback(lws_auth_feed_client_t *f, struct lws *wsi,
			      enum lws_callback_reasons reason, void *in,
			      size_t len)
{
	switch (reason) {
	case LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER: {
		unsigned char **p = (unsigned char **)in, *end = (*p) + len;
		char auth[8 + LWS_AUTH_FEED_SECRET_MAX + 1];
		int n;

		n = lws_snprintf(auth, sizeof(auth), "Bearer %s", f->secret);
		n = lws_add_http_header_by_token(wsi,
				WSI_TOKEN_HTTP_AUTHORIZATION,
				(unsigned char *)auth, n, p, end);
		lws_explicit_bzero(auth, sizeof(auth));

		return n ? -1 : 0;
	}

	case LWS_CALLBACK_CLIENT_ESTABLISHED:
		lwsl_vhost_notice(f->vhost, "auth feed from %s connected",
				  f->url);
		f->retry_count	= 0;
		lws_auth_feed_client_lock(f); /* +++++++++++++++++++++ feed */
		f->down_since	= 0;
		lws_auth_feed_client_unlock(f); /* ------------------- feed */
		break;

	case LWS_CALLBACK_CLIENT_RECEIVE:
		if (lws_auth_feed_client_rx(f, wsi, in, len)) {
			lws_auth_feed_client_abandon_rx(f);
			return -1;
		}
		break;

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lws_auth_feed_client_lost(f, in ? (const char *)in :
						  "connection failed");
		break;

	case LWS_CALLBACK_CLIENT_CLOSED:
		lws_auth_feed_client_lost(f, "link closed");
		break;

	default:
		break;
	}

	return 0;
}

/*
 * The snapshot we may judge by, or NULL.  With auth-feed-fail-closed, one
 * older than auth-feed-grace-secs, ie, with the link down for longer than
 * that, doesn't count; otherwise the last one does however old, since it
 * still knows every revocation up to when the link went down.  Call holding
 * the client's lock, which the snapshot is only good for the while of.
 */
static LWS_INLINE const lws_auth_feed_t *
__lws_auth_feed_client_current(const lws_auth_feed_client_t *f)
{
	if (!f->snap)
		return NULL;

	if (f->fail_closed && f->down_since &&
	    lws_now_usecs() - f->down_since >
			(lws_usec_t)f->grace_secs * LWS_US_PER_SEC)
		return NULL;

	return f->snap;
}

/* call holding the client's lock */
static LWS_INLINE const lws_auth_feed_user_t *
__lws_auth_feed_client_user(const lws_auth_feed_client_t *f, uint64_t uid)
{
	size_t lo = 0, hi = f->n_users;

	while (lo < hi) {
		size_t mid = lo + ((hi - lo) / 2);

		if (f->users[mid]->uid == uid)
			return f->users[mid];
		if (f->users[mid]->uid < uid)
			lo = mid + 1;
		else
			hi = mid;
	}

	return NULL;
}

/*
 * The index of the first of uid's grants, or n_grants if it has none.  Call
 * holding the client's lock.
 */
static LWS_INLINE size_t
__lws_auth_feed_client_grants(const lws_auth_feed_client_t *f, uint64_t uid)
{
	size_t lo = 0, hi = f->n_grants;

	while (lo < hi) {
		size_t mid = lo + ((hi - lo) / 2);

		if (f->grants[mid]->uid < uid)
			lo = mid + 1;
		else
			hi = mid;
	}

	return lo < f->n_grants && f->grants[lo]->uid == uid ? lo :
							       f->n_grants;
}

/* call holding the client's lock */
static LWS_INLINE const lws_auth_feed_device_t *
__lws_auth_feed_client_device(const lws_auth_feed_client_t *f,
			      const char *did)
{
	size_t lo = 0, hi = f->n_devices;

	while (lo < hi) {
		size_t mid = lo + ((hi - lo) / 2);
		int c = strcmp(f->devices[mid]->did, did);

		if (!c)
			return f->devices[mid];
		if (c < 0)
			lo = mid + 1;
		else
			hi = mid;
	}

	return NULL;
}

#endif
