/*
 * ws protocol handler plugin for "lws-oauth-preauth"
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * This plugin provides a waiting room for devices that have not yet
 * been paired/authorized via RFC 8628 Device Flow. It allows an admin
 * to verify their physical serial number and trigger "pairing indications"
 * (like blinking LEDs) over a pre-authenticated WebSocket connection.
 *
 * With more than one service thread, the devices and listeners may be on
 * different threads, and only a connection's own thread may use lws apis on
 * it.  So the lists, and what a device announced, are under vhd->lock, and
 * whatever one connection's callback wants done to another, sending it JSON
 * or evicting it, is handed to that one's own thread with lws_wsi_handoff(),
 * which is safe to call holding the lock: CLOSED takes it to leave the list,
 * so nobody on the list can be freed meanwhile.  No other lws api is called
 * holding the lock, since CLOSED on another thread holds lws locks while it
 * waits for ours.
 *
 * What a device announces about itself, its name and serial, is only what it
 * says: anybody can connect and announce any serial.  So the listeners know
 * each device by an id we give its connection, and an identify goes to the
 * connection with that id.  The device that blinks is then the one whose
 * user_code the admin is looking at, even if another device claims the same
 * serial; and a device announces once, so it can't change what it showed
 * after it was identified.
 *
 * A listener is shown every waiting device's user_code, the secret an
 * approval turns on, so it must be an admin's live session, from a page that
 * may ask for it: the auth server's own, or with the auth feed (see
 * ../lws-auth-feed-client.h), a registered app's, where lws-login's widget
 * shows the waiting devices.  The feed also tells us when a session is
 * revoked, and a listener whose session is goes.
 */

#if !defined (LWS_PLUGIN_STATIC)
#if !defined(LWS_DLL)
#define LWS_DLL
#endif
#if !defined(LWS_INTERNAL)
#define LWS_INTERNAL
#endif
#include <libwebsockets.h>
#endif

#include <string.h>
#include <stdlib.h>

#include "../lws-auth-feed-client.h"

struct vhd_oauth_preauth {
	lws_pthread_mutex(lock) /* the lists, and the devices' announcements */
	struct lws_context *context;
	struct lws_vhost *vhost;
	struct lws_dll2_owner devices;
	struct lws_dll2_owner listeners;
	const char *cookie_name;
	struct lws_jwk jwk;
	unsigned int max_devices;
	unsigned int max_devices_per_peer;
	uint32_t next_id; /* under lock */

	/* our subscription to the auth server's lws-auth-feed, if any */
	const char *auth_api_url;
	lws_auth_feed_client_t feed;
};

struct pss_oauth_preauth {
	struct lws_dll2 list;
	struct vhd_oauth_preauth *vhd;
	struct lws *wsi;

	int is_listener;
	/* a listener's session */
	uint64_t uid;
	uint64_t sec;
	/* these, set before we are listed, are under vhd->lock after */
	uint32_t id; /* a device's, what the listeners know it by */
	char peer[LWS_HOST_KEY_LEN]; /* lws_get_peer_host_key() */
	char serial[64];
	char name[64];
	char user_code[16];
	uint64_t expires;

	/* only our own thread uses this */
	struct lws_buflist *tx; /* each segment LWS_PRE, then one message */
};

/* a listener further behind than this is dropped rather than queued for */
#define PREAUTH_TX_QUEUE_MAX		(32 * 1024)

/* what is handed to a connection's own thread: an op, then any JSON */
enum preauth_op {
	PREAUTH_OP_SEND,
	PREAUTH_OP_EVICT,
};

/* on the connection's own thread, while it is up */
static void
preauth_op_cb(struct lws *wsi, void *buf, size_t len)
{
	struct pss_oauth_preauth *pss =
			(struct pss_oauth_preauth *)lws_wsi_user(wsi);
	const char *p = (const char *)buf;

	if (!len)
		return;

	switch (p[0]) {
	case PREAUTH_OP_SEND:
	{
		uint8_t m[LWS_PRE + 512];
		/* the copy is NUL-terminated, see preauth_hand() */
		size_t n = strlen(p + 1);

		if (n > sizeof(m) - LWS_PRE)
			n = sizeof(m) - LWS_PRE;

		/*
		 * Each message is queued, so a listener that joins while
		 * several devices wait sees all of them
		 */
		if (lws_buflist_total_len(&pss->tx) + n > PREAUTH_TX_QUEUE_MAX) {
			lwsl_wsi_warn(wsi, "too far behind, dropping it");
			lws_set_timeout(wsi, PENDING_TIMEOUT_KILLED_BY_PARENT,
					LWS_TO_KILL_ASYNC);
			break;
		}
		memcpy(m + LWS_PRE, p + 1, n);
		if (lws_buflist_append_segment(&pss->tx, m, LWS_PRE + n) < 0) {
			lws_set_timeout(wsi, PENDING_TIMEOUT_KILLED_BY_PARENT,
					LWS_TO_KILL_ASYNC);
			break;
		}
		lws_callback_on_writable(wsi);
		break;
	}
	case PREAUTH_OP_EVICT:
		lws_set_timeout(wsi, PENDING_TIMEOUT_KILLED_BY_PARENT,
				LWS_TO_KILL_ASYNC);
		break;
	}
}

/*
 * Call holding vhd->lock, which keeps pss from being freed meanwhile, or on
 * pss's own thread
 */
static void
preauth_hand(struct pss_oauth_preauth *pss, enum preauth_op op,
	     const char *json)
{
	char buf[1 + 512];
	size_t n = json ? strlen(json) : 0;

	/* op, then the json and its NUL, truncated to fit */
	if (n > sizeof(buf) - 2)
		n = sizeof(buf) - 2;

	buf[0] = (char)op;
	if (n)
		memcpy(buf + 1, json, n);
	buf[1 + n] = '\0';
	n += 2;

	if (lws_wsi_handoff(pss->wsi, preauth_op_cb, buf, n))
		lwsl_wsi_warn(pss->wsi, "unable to hand it op %d", (int)op);
}

static void
send_json(struct pss_oauth_preauth *pss, const char *json)
{
	preauth_hand(pss, PREAUTH_OP_SEND, json);
}

/* call holding vhd->lock */
static void
broadcast_to_listeners(struct vhd_oauth_preauth *vhd, const char *json)
{
	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->listeners)) {
		struct pss_oauth_preauth *pss = lws_container_of(d, struct pss_oauth_preauth, list);
		send_json(pss, json);
	} lws_end_foreach_dll(d);
}

/*
 * Take a device out of the waiting room to make room for a newcomer: off the
 * list at once so the caps are exact, and closed asynchronously.  Its CLOSED
 * finds the list node already detached (a no-op remove) and still broadcasts
 * device_left if it had announced a serial.  Call holding vhd->lock.
 */
static void
preauth_evict(struct pss_oauth_preauth *dpss, const char *why)
{
	lwsl_wsi_notice(dpss->wsi, "evicting device '%s': %s", dpss->serial, why);
	lws_dll2_remove(&dpss->list);
	preauth_hand(dpss, PREAUTH_OP_EVICT, NULL);
}

/*
 * Make room in the waiting room for a device connecting from \p peer, the
 * host key (lws_get_peer_host_key(): an IPv4 address or an IPv6 /64) it
 * connects from.
 *
 * max-devices bounds what unauthenticated devices can hold open, but refusing
 * the newcomer once full let 32 idle sockets lock every real device out of
 * pairing for the whole 5-minute slot lifetime (C-788).  Instead a slot is
 * freed: when the peer is at its own cap, its oldest device goes (silent
 * ones -- never announced a serial -- first), so one host only ever
 * displaces itself; when the room is full, the oldest silent device of
 * anyone's goes.
 *
 * A device that announced a serial is what the admin is looking at, so it is
 * only displaced to keep the room shared fairly: when every device has
 * announced, the oldest device of the host holding the most of the room goes,
 * if that host holds more than the newcomer's does.  So a few hosts filling
 * the room with announced devices cannot lock other hosts out; only when the
 * room is shared evenly is the newcomer refused.
 *
 * The list is in arrival order, so the first match is the oldest.  Returns
 * 0 if the newcomer may be added, nonzero to refuse it.  Call holding
 * vhd->lock.
 */
static int
preauth_make_room(struct vhd_oauth_preauth *vhd, const char *peer)
{
	struct pss_oauth_preauth *silent = NULL, *peer_silent = NULL,
				 *peer_oldest = NULL, *most = NULL;
	unsigned int from_peer = 0, most_count = 0;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->devices)) {
		struct pss_oauth_preauth *dpss = lws_container_of(d,
					struct pss_oauth_preauth, list);
		int same = !strcmp(dpss->peer, peer);

		if (!dpss->serial[0]) {
			if (!silent)
				silent = dpss;
			if (same && !peer_silent)
				peer_silent = dpss;
		}
		if (same) {
			from_peer++;
			if (!peer_oldest)
				peer_oldest = dpss;
		}
	} lws_end_foreach_dll(d);

	if (vhd->max_devices_per_peer && from_peer >= vhd->max_devices_per_peer) {
		preauth_evict(peer_silent ? peer_silent : peer_oldest,
			      "peer at its device cap");

		return 0;
	}

	if (!vhd->max_devices || lws_dll2_count(&vhd->devices) < vhd->max_devices)
		return 0;

	if (silent) {
		preauth_evict(silent, "waiting room full");

		return 0;
	}

	/*
	 * Every device announced: find the host holding the most of the room.
	 * Only each host's oldest device starts a count, so each host is
	 * counted once, and its oldest device is the one to go.
	 */

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->devices)) {
		struct pss_oauth_preauth *dpss = lws_container_of(d,
					struct pss_oauth_preauth, list);
		unsigned int count = 0;
		int first = 1;

		lws_start_foreach_dll(struct lws_dll2 *, d1,
				      lws_dll2_get_head(&vhd->devices)) {
			struct pss_oauth_preauth *o = lws_container_of(d1,
					struct pss_oauth_preauth, list);

			if (!strcmp(o->peer, dpss->peer)) {
				if (!count && o != dpss) {
					/* dpss is not its host's oldest */
					first = 0;
					break;
				}
				count++;
			}
		} lws_end_foreach_dll(d1);

		if (first && count > most_count) {
			most_count = count;
			most = dpss;
		}
	} lws_end_foreach_dll(d);

	if (!most || most_count <= from_peer)
		return 1;

	preauth_evict(most, "waiting room full, its host holds the most");

	return 0;
}

/*
 * Copy the string value of the top-level JSON member \p name out of the
 * len-bounded message at \p in, JSON-purified so it can be interpolated into
 * the JSON we broadcast.  Returns 1 if the member was present, else 0 with
 * \p out untouched.  Values longer than the raw bound are truncated, not
 * refused: they are display strings, and the purify step cannot cut inside
 * an escape.
 */
static int
preauth_json_str(const char *in, size_t len, const char *name, char *out,
		 size_t out_len)
{
	char raw[128];
	const char *p;
	size_t al = 0;
	int used = 0;

	p = lws_json_simple_find(in, len, name, &al);
	if (!p || !al)
		return 0;

	lws_strnncpy(raw, p, al, sizeof(raw));
	lws_json_purify(out, raw, (int)out_len, &used);

	return 1;
}

/*
 * The origins of the registered redirect_uris, comma-separated, for
 * lws_http_origin_check(): the pages lws-login's widget may show the waiting
 * devices on.  Call holding the feed's lock, with a current snapshot.
 */
static void
__preauth_registered_origins(const lws_auth_feed_t *snap, char *buf,
			     size_t len)
{
	size_t o = 0;

	buf[0] = '\0';

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&snap->ruris)) {
		const char *p = lws_container_of(d, lws_auth_feed_ruris_t,
						 list)->uris, *e, *a;
		size_t ol;

		while (p && *p) {
			while (*p == ' ' || *p == ',' || *p == '\r' ||
			       *p == '\n')
				p++;
			e = p + strcspn(p, ",");
			a = strstr(p, "://");
			if (a && a < e) {
				/* scheme://authority, without the path */
				a += 3;
				a += strcspn(a, "/?#, \r\n");
				if (a > e)
					a = e;
				ol = lws_ptr_diff_size_t(a, p);
				if (o + ol + 2 > len) {
					lwsl_warn("%s: too many registered "
						  "origins\n", __func__);
					return;
				}
				if (o)
					buf[o++] = ',';
				memcpy(buf + o, p, ol);
				o += ol;
				buf[o] = '\0';
			}
			p = e;
		}
	} lws_end_foreach_dll(d);
}

/*
 * Is the upgrade an admin's, who may be shown the waiting devices?  Notes its
 * session in pss if so.  The request headers are still there.
 */
static int
preauth_listener_ok(struct vhd_oauth_preauth *vhd, struct lws *wsi,
		    struct pss_oauth_preauth *pss)
{
	const lws_auth_feed_user_t *u;
	const lws_auth_feed_t *snap;
	struct lws_jwt_auth_info ai;
	struct lws_jwt_auth *ja;
	char origins[2048];
	int ok = 0;

	if (!vhd->jwk.kty)
		return 0;

	/* only the auth server's session tokens */
	memset(&ai, 0, sizeof(ai));
	ai.jwk		= &vhd->jwk;
	ai.cookie_name	= vhd->cookie_name;
	ai.purpose	= LWS_JWT_AUTH_PURPOSE_SSO;

	ja = lws_jwt_auth_create_via_info(wsi, &ai, NULL);
	/*
	 * lws_jwt_auth_create() documents that when no presented occurrence
	 * of the cookie is live, it hands back the first that merely
	 * *verified*, so "the caller decides what an expired token means
	 * (check lws_jwt_auth_get_exp())".  Here it means nothing: a listener
	 * is the admin of the pairing waiting room and is immediately shown
	 * every pending device's user_code, which is the secret an RFC 8628
	 * approval turns on.  Require a live token, as protocol_lws_login.c
	 * and the auth server both do.
	 */
	if (!ja)
		return 0;
	if (lws_jwt_auth_get_exp(ja) <= (uint64_t)lws_now_secs() ||
	    !lws_jwt_auth_get_uid(ja) ||
	    lws_jwt_auth_query_grant(ja, "admin") < 1)
		goto bail;

	pss->uid = lws_jwt_auth_get_uid(ja);
	pss->sec = lws_jwt_auth_get_sec(ja);

	/*
	 * The browser sends the session cookie with an upgrade from any page
	 * on a same-site host, so the page must be one that may listen: ours,
	 * or with the feed, a registered app's.  With the feed, the session
	 * must also not be revoked; with no current snapshot to tell, nobody
	 * listens.
	 */
	origins[0] = '\0';
	if (lws_auth_feed_client_enabled(&vhd->feed)) {
		lws_auth_feed_client_lock(&vhd->feed); /* ++++++++++++ feed */
		snap = __lws_auth_feed_client_current(&vhd->feed);
		u = snap ? __lws_auth_feed_client_user(&vhd->feed, pss->uid) :
			   NULL;
		if (u && u->sec == pss->sec)
			__preauth_registered_origins(snap, origins,
						     sizeof(origins));
		lws_auth_feed_client_unlock(&vhd->feed); /* ---------- feed */
		if (!u || u->sec != pss->sec) {
			lwsl_wsi_notice(wsi, "listener refused: %s",
					snap ? "session revoked" :
					       "no current auth feed");
			goto bail;
		}
	}

	if (lws_http_origin_check(wsi, origins[0] ? origins : NULL,
				  LWS_HOC_REQUIRE_ORIGIN)) {
		lwsl_wsi_notice(wsi, "listener refused: Origin is not ours "
				"or a registered app's");
		goto bail;
	}

	ok = 1;

bail:
	lws_jwt_auth_destroy(&ja);

	return ok;
}

/*
 * The auth feed's adopted hook: a listener whose session the new snapshot
 * revokes goes
 */
static void
preauth_feed_adopted(void *priv)
{
	struct vhd_oauth_preauth *vhd = (struct vhd_oauth_preauth *)priv;
	const lws_auth_feed_user_t *u;

	lws_pthread_mutex_lock(&vhd->lock); /* vhd lock { */
	lws_auth_feed_client_lock(&vhd->feed); /* +++++++++++++++++++ feed */
	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->listeners)) {
		struct pss_oauth_preauth *lpss = lws_container_of(d,
					struct pss_oauth_preauth, list);

		u = __lws_auth_feed_client_user(&vhd->feed, lpss->uid);
		if (!u || u->sec != lpss->sec) {
			lwsl_wsi_notice(lpss->wsi, "listener's session "
					"revoked");
			preauth_hand(lpss, PREAUTH_OP_EVICT, NULL);
		}
	} lws_end_foreach_dll(d);
	lws_auth_feed_client_unlock(&vhd->feed); /* ----------------- feed */
	lws_pthread_mutex_unlock(&vhd->lock); /* } vhd lock */
}

/* a listener's JSON about an announced device: call holding vhd->lock */
static void
preauth_joined_json(const struct pss_oauth_preauth *dpss, char *buf,
		    size_t len)
{
	lws_snprintf(buf, len, "{\"event\":\"device_joined\",\"id\":%u,"
		     "\"name\":\"%s\",\"serial\":\"%s\",\"user_code\":\"%s\","
		     "\"expires\":%llu}", (unsigned int)dpss->id, dpss->name,
		     dpss->serial, dpss->user_code,
		     (unsigned long long)dpss->expires);
}

/* the decimal digits at v, al long, else nonzero */
static int
preauth_decimal(const char *v, size_t al, unsigned long long *out)
{
	*out = 0;
	while (al--) {
		if (*v < '0' || *v > '9')
			return 1;
		*out = (*out * 10) + (unsigned long long)(*v++ - '0');
	}

	return 0;
}

static int
callback_lws_oauth_preauth(struct lws *wsi, enum lws_callback_reasons reason,
			   void *user, void *in, size_t len)
{
	struct pss_oauth_preauth *pss = (struct pss_oauth_preauth *)user;
	struct vhd_oauth_preauth *vhd = (struct vhd_oauth_preauth *)
			lws_protocol_vh_priv_get(lws_get_vhost(wsi), lws_get_protocol(wsi));
	lws_auth_feed_client_t *f = lws_auth_feed_client_from_wsi(wsi);
	char peerip[LWS_PEER_DESC_LEN];
	int refused;

	/* our subscription to the auth feed is a client link of ours */
	if (f)
		return lws_auth_feed_client_callback(f, wsi, reason, in, len);

	switch (reason) {
	case LWS_CALLBACK_PROTOCOL_INIT:
		if (lws_cmdline_option_cx(lws_get_context(wsi), "--lws-stub"))
			return 0;
		vhd = lws_protocol_vh_priv_zalloc(lws_get_vhost(wsi),
				lws_get_protocol(wsi), sizeof(struct vhd_oauth_preauth));
		if (!vhd)
			return -1;

		vhd->context = lws_get_context(wsi);
		vhd->vhost = lws_get_vhost(wsi);
		lws_pthread_mutex_init(&vhd->lock);

		/*
		 * The waiting room is for devices with no session, and we
		 * check the session of each listener ourselves
		 */
		if (lws_vhost_protocol_self_gated(vhd->vhost,
						  lws_get_protocol(wsi)))
			return -1;
		vhd->cookie_name = "auth_session";
		vhd->max_devices = 32;
		vhd->max_devices_per_peer = 8;

		{
			const struct lws_protocol_vhost_options *pvo = (const struct lws_protocol_vhost_options *)in;
			while (pvo) {
				if (!strcmp(pvo->name, "cookie-name"))
					vhd->cookie_name = pvo->value;
				if (!strcmp(pvo->name, "max-devices"))
					vhd->max_devices = (unsigned int)atoi(pvo->value);
				if (!strcmp(pvo->name, "max-devices-per-peer"))
					vhd->max_devices_per_peer = (unsigned int)atoi(pvo->value);
				if (!strcmp(pvo->name, "auth-api-url"))
					vhd->auth_api_url = pvo->value;
				if (!strcmp(pvo->name, "jwt-jwk")) {
					if (pvo->value[0] == '{' || lws_jwk_load(&vhd->jwk, pvo->value, NULL, NULL)) {
						if (lws_jwk_import(&vhd->jwk, NULL, NULL, pvo->value, strlen(pvo->value))) {
							lwsl_err("%s: failed to load/import JWK\n", __func__);
						}
					}
				}
				pvo = pvo->next;
			}
		}

		/*
		 * The auth feed, if we have the secret and where to subscribe:
		 * without it, only the auth server's own pages may listen, and
		 * nothing tells us when a listener's session is revoked
		 */
		lws_auth_feed_client_init(&vhd->feed, vhd->context, vhd->vhost,
					  vhd->auth_api_url, "lws-oauth-preauth");
		vhd->feed.adopted	= preauth_feed_adopted;
		vhd->feed.priv		= vhd;
		if (lws_auth_feed_client_pvos(&vhd->feed,
				(const struct lws_protocol_vhost_options *)in))
			return -1;
		if (lws_auth_feed_client_enabled(&vhd->feed) &&
		    !vhd->auth_api_url) {
			lwsl_vhost_err(vhd->vhost, "auth-feed-secret needs "
				       "auth-api-url, the auth server's base "
				       "url, to subscribe to");
			return -1;
		}
		lws_auth_feed_client_start(&vhd->feed);
		break;

	case LWS_CALLBACK_FILTER_PROTOCOL_CONNECTION:
		/* who it is, while the request headers are still here */
		if (vhd && pss)
			pss->is_listener = preauth_listener_ok(vhd, wsi, pss);
		break;

	case LWS_CALLBACK_ESTABLISHED:
		pss->vhd = vhd;
		pss->wsi = wsi;
		pss->tx = NULL;
		pss->serial[0] = '\0';
		pss->name[0] = '\0';
		pss->user_code[0] = '\0';

		peerip[0] = '\0';
		/* for the logs: who he is, with every layer if more than one */
		lws_peer_describe(wsi, peerip, sizeof(peerip),
				  LWS_PEER_DESC_BARE_SINGLE);

		if (pss->is_listener) {
			lwsl_wsi_notice(wsi, "new oauth listener device_joined, peer: %s", peerip);
			lws_pthread_mutex_lock(&vhd->lock); /* vhd lock { */
			lws_dll2_add_tail(&pss->list, &vhd->listeners);

			/* dump current waiters to the new listener */
			lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(&vhd->devices)) {
				struct pss_oauth_preauth *dpss = lws_container_of(d, struct pss_oauth_preauth, list);
				if (dpss->serial[0]) {
					char buf[512];

					preauth_joined_json(dpss, buf, sizeof(buf));
					send_json(pss, buf);
				}
			} lws_end_foreach_dll(d);
			lws_pthread_mutex_unlock(&vhd->lock); /* } vhd lock */
		} else {
			lws_get_peer_host_key(wsi, pss->peer, sizeof(pss->peer));
			pss->expires = lws_now_secs() + (5 * 60);

			lws_pthread_mutex_lock(&vhd->lock); /* vhd lock { */
			pss->id = ++vhd->next_id;
			refused = preauth_make_room(vhd, pss->peer);
			if (refused)
				lwsl_wsi_warn(wsi, "rejecting device: too many pending devices (%u)", lws_dll2_count(
					&vhd->devices));
			else
				lws_dll2_add_tail(&pss->list, &vhd->devices);
			lws_pthread_mutex_unlock(&vhd->lock); /* } vhd lock */
			if (refused)
				return -1;

			lwsl_wsi_notice(wsi, "new device connected, peer: %s", peerip);
			lws_set_timeout(wsi, PENDING_TIMEOUT_USER_OK, 5 * 60);
		}
		break;

	case LWS_CALLBACK_CLOSED:
		lws_pthread_mutex_lock(&vhd->lock); /* vhd lock { */
		if (!pss->is_listener && pss->serial[0]) {
			char buf[512];
			lws_snprintf(buf, sizeof(buf), "{\"event\":\"device_left\","
				     "\"id\":%u,\"serial\":\"%s\"}",
				     (unsigned int)pss->id, pss->serial);
			broadcast_to_listeners(vhd, buf);
		}
		lws_dll2_remove(&pss->list);
		lws_pthread_mutex_unlock(&vhd->lock); /* } vhd lock */
		lws_buflist_destroy_all_segments(&pss->tx);
		break;

	case LWS_CALLBACK_RECEIVE:
		/*
		 * Both roles speak short, single-frame JSON objects: a device
		 * announces {"name", "serial", "user_code"}, a listener sends
		 * {"cmd": "identify", "serial"}.  The ws role NUL-terminates
		 * only a non-empty slice, and with permessage-deflate a
		 * zero-length FIN arrives with in == NULL, so nothing here may
		 * look past len: fields are found with the length-bounded
		 * lws_json_simple_find() and never with strstr().  A message
		 * that does not fit one slice (rx_buffer_size) is not one of
		 * ours; the peer is dropped rather than parsed piecemeal.
		 */
		if (!in || !len)
			break;

		if (!lws_is_first_fragment(wsi) || !lws_is_final_fragment(wsi)) {
			lwsl_wsi_info(wsi, "fragmented message refused");
			return -1;
		}

		if (pss->is_listener) {
			unsigned long long target;
			const char *v;
			size_t al;

			/* {"cmd":"identify","id":<the id device_joined gave>} */
			if (lws_json_simple_strcmp((const char *)in, len,
						   "\"cmd\":", "identify"))
				break;
			v = lws_json_simple_find((const char *)in, len,
						 "\"id\":", &al);
			if (!v || !al || al > 10 || preauth_decimal(v, al, &target))
				break;

			lws_pthread_mutex_lock(&vhd->lock); /* vhd lock { */
			lws_start_foreach_dll(struct lws_dll2 *, d,
					      lws_dll2_get_head(&vhd->devices)) {
				struct pss_oauth_preauth *dpss =
					lws_container_of(d,
						struct pss_oauth_preauth, list);

				if (dpss->id == target && dpss->serial[0]) {
					send_json(dpss, "{\"cmd\":\"identify\"}");
					break;
				}
			} lws_end_foreach_dll(d);
			lws_pthread_mutex_unlock(&vhd->lock); /* } vhd lock */
			break;
		}

		{
			char serial[sizeof(pss->serial)], name[sizeof(pss->name)],
			     user_code[sizeof(pss->user_code)], ip[46],
			     temp_name[256];

			/*
			 * a device's announcement is recognised by its serial,
			 * and it gets to make one.  Only we write ours, so we
			 * may read it unlocked
			 */
			if (pss->serial[0]) {
				lwsl_wsi_info(wsi, "device already announced");
				break;
			}
			if (!preauth_json_str((const char *)in, len,
					      "\"serial\":", serial,
					      sizeof(serial)) || !serial[0])
				break;

			/* only we write ours, so we may read them unlocked */
			name[0] = '\0';
			lws_strncpy(user_code, pss->user_code,
				    sizeof(user_code));
			preauth_json_str((const char *)in, len, "\"name\":",
					 name, sizeof(name));
			preauth_json_str((const char *)in, len,
					 "\"user_code\":", user_code,
					 sizeof(user_code));

			ip[0] = '\0';
			lws_get_peer_simple(wsi, ip, sizeof(ip));

			if (name[0])
				lws_snprintf(temp_name, sizeof(temp_name),
					     "%s (%s)", name, ip);
			else
				lws_snprintf(temp_name, sizeof(temp_name),
					     "Unknown (%s)", ip);

			/* listeners on other threads read these */
			lws_pthread_mutex_lock(&vhd->lock); /* vhd lock { */
			lws_strncpy(pss->serial, serial, sizeof(pss->serial));
			lws_strncpy(pss->name, temp_name, sizeof(pss->name));
			lws_strncpy(pss->user_code, user_code,
				    sizeof(pss->user_code));
		}

		{
			char buf[512];

			preauth_joined_json(pss, buf, sizeof(buf));
			broadcast_to_listeners(vhd, buf);
		}
		lws_pthread_mutex_unlock(&vhd->lock); /* } vhd lock */
		break;

	case LWS_CALLBACK_SERVER_WRITEABLE:
	{
		uint8_t *m;
		size_t ml = lws_buflist_next_segment_len(&pss->tx, &m);

		if (!ml)
			break;

		if (lws_write(wsi, m + LWS_PRE, ml - LWS_PRE, LWS_WRITE_TEXT) <
								(int)(ml - LWS_PRE))
			return -1;
		if (lws_buflist_use_segment(&pss->tx, ml))
			lws_callback_on_writable(wsi);
		break;
	}

	case LWS_CALLBACK_PROTOCOL_DESTROY:
		if (vhd) {
			lws_auth_feed_client_destroy(&vhd->feed);
			lws_jwk_destroy(&vhd->jwk);
			lws_pthread_mutex_destroy(&vhd->lock);
		}
		break;

	default:
		break;
	}

	return 0;
}

#define LWS_PLUGIN_PROTOCOL_LWS_OAUTH_PREAUTH \
	{ \
		"lws-oauth-preauth", \
		callback_lws_oauth_preauth, \
		sizeof(struct pss_oauth_preauth), \
		512, \
		0, NULL, 0 \
	}

#if !defined (LWS_PLUGIN_STATIC)

static const struct lws_protocols protocols[] = {
	LWS_PLUGIN_PROTOCOL_LWS_OAUTH_PREAUTH
};

LWS_VISIBLE const lws_plugin_protocol_t lws_oauth_preauth = {
	.hdr = {
		.name = "lws-oauth-preauth",
		._class = "lws_protocol_plugin",
		.lws_build_hash = LWS_BUILD_HASH,
		.api_magic = LWS_PLUGIN_API_MAGIC,
		.priority = 0
	},
	.protocols = protocols,
	.count_protocols = LWS_ARRAY_SIZE(protocols),
	.extensions = NULL,
	.count_extensions = 0,
};
#endif
