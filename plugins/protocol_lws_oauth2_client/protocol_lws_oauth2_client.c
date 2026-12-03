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

#include <libwebsockets.h>
#include <libwebsockets/lws-genhash.h>
#include <string.h>
#include <stdlib.h>


/*
 * The post-login return target has to survive the whole round trip through
 * the auth server and back into the final 302 Location.  Apps deep-link
 * with long query strings (eg sai's ?project=X&branch=Y&event=Z&task=<uuid>
 * lands around 200 bytes decoded / 300 percent-encoded), so this must have
 * comfortable headroom over any real deep link: too small and the tail of
 * the URL -- whatever parameter happens to be last -- is silently chopped
 * off where the user lands.
 */
#define OAUTH2_REDIRECT_URI_LEN 512

/*
 * F-022: worst-case composed Set-Cookie string this plugin can build, for
 * buffer sizing:  cookie-name (<= 63, enforced at protocol init) + '=' +
 * value (<= value_len) + "; Path=/" (8) + "; Domain=" (9) +
 * vhd->cookie_domain (<= 127, vhd cap) + "; Max-Age=" (10) + u64 decimal
 * (<= 20 digits) + "; HttpOnly; SameSite=Lax; Secure" (32) + NUL.  With
 * buffers sized this way the lws_http_cookie_compose() fence is unreachable
 * for in-cap inputs; it stays as defense-in-depth and fails the response
 * rather than ever emitting a cookie whose attribute tail was truncated.
 */
#define OAUTH2_SET_COOKIE_BUFL(value_len) \
	(63 + 1 + (value_len) + 8 + 9 + 127 + 10 + 20 + 32 + 1)

/*
 * How long a /oauth/login may stay pending before its state is expired and
 * the allocation reclaimed.  This is both the sul period and the Max-Age of
 * the user-agent binding cookie, so the two can never disagree.
 */
#define OAUTH2_PENDING_AUTH_SECS 300

/*
 * Name of the short-lived, HttpOnly, SameSite=Lax, host-only cookie minted at
 * /oauth/login carrying a random nonce, which /oauth/callback requires to
 * match the pending entry the presented state selected.  RFC 6749 s10.12
 * requires the client to bind the state to the user agent; without it a
 * callback URL captured from the attacker's own authorize round trip can be
 * fed to a victim's browser, silently signing the victim in as the attacker
 * (login CSRF / session fixation).
 *
 * The __Host- prefix (RFC 6265bis s4.1.3.2) is what makes "host-only" a
 * guarantee rather than a habit: a browser accepts a __Host- cookie only
 * when it is Secure, has no Domain attribute and has Path=/, which is
 * exactly how lws_http_cookie_compose() mints it, and it refuses to store
 * one set by any other host, however scoped.  Minting without Domain= did
 * nothing against a sibling host setting "auth_oauth_state=<nonce>;
 * Domain=example.com", which the browser presented here alongside (or
 * instead of) ours and which re-enabled the login CSRF for an attacker with
 * a foothold on any host under the registrable domain (C-789).  With the
 * prefix there is at most one such cookie, so only the first occurrence is
 * read; nothing else is accepted.
 */
#define OAUTH2_STATE_COOKIE "__Host-auth_oauth_state"

/* nonce is 16 random bytes as hex + NUL */
#define OAUTH2_STATE_NONCE_LEN 33

/*
 * Default cap on simultaneously-pending /oauth/login states, per vhost.
 * /oauth/login is unauthenticated and each request allocates ~8KB held for
 * OAUTH2_PENDING_AUTH_SECS, so without a cap a single keep-alive connection
 * can drive the process into OOM.  Overridable with the max-pending-auths
 * pvo; the preauth plugin caps its waiting room the same way.
 */
#define OAUTH2_DEFAULT_MAX_PENDING_AUTHS 512

/*
 * Default cap on pending states from one peer host (lws_get_peer_host_key():
 * an IPv4 address, or an IPv6 /64).  When a peer is at its cap, its own
 * oldest unclaimed entry makes way for the new one, so a host flooding
 * /oauth/login ages out only its own logins and never anyone else's.
 * Overridable with the max-pending-auths-per-peer pvo.
 */
#define OAUTH2_DEFAULT_MAX_PENDING_AUTHS_PER_PEER 32

/*
 * Most pending states are never claimed: the user abandons the login form,
 * or a crawler follows a Login link.  Each one expiring, and each eviction
 * once a peer or the vhost is at its cap, is routine, so those notices are
 * limited to one of each kind per this interval per vhost, carrying the count of the ones dropped meanwhile.  The
 * per-entry detail stays available at info level.
 */
#define OAUTH2_ROUTINE_LOG_INTERVAL_US (60 * LWS_US_PER_SEC)

struct vhd_oauth2_client {
	struct lws_context *context;
	struct lws_vhost *vhost;
	const char *remote_auth_url;
	const char *client_id;
	const char *cookie_name;
	/*
	 * Optional Domain= attribute for the auth_session / auth_csrf /
	 * auth_refresh_session cookies we mint.  When lws-login on the same
	 * deployment sets its cookie-domain, this must match it: the two
	 * plugins otherwise mint parallel host-only and Domain-scoped cookies
	 * with different birthdays, and the csrf sidecar can end up expiring
	 * on a different schedule from the refresh session it belongs with.
	 */
	char cookie_domain[128];
	unsigned long cookie_max_age_secs;	/* fallback Max-Age when no expires_in is available */
	unsigned int max_pending_auths;		/* cap on pending_auth_list */
	unsigned int max_pending_auths_per_peer; /* ... from one host */

	lws_log_ratelimit_t rl_expired;	/* unclaimed states timing out */
	lws_log_ratelimit_t rl_evict_peer; /* a peer at its cap evicting */
	lws_log_ratelimit_t rl_evict_vhost; /* the vhost at its cap evicting */

	/*
	 * With LWS_MAX_SMP > 1, /oauth/login, /oauth/callback and the expiry
	 * of an entry nobody claimed may each be on a different thread.  The
	 * list, and which entries are claimed, and by which server wsi, are
	 * under lock.  A claimed entry is only used by the thread of the wsi
	 * that claimed it, whose /api/token client is on that thread too.
	 *
	 * Expiry runs holding its pt lock, so this lock is taken after that,
	 * and nothing that takes a pt lock, eg, cancelling a sul or closing a
	 * wsi, is done holding it.
	 */
	lws_pthread_mutex(lock)
	lws_dll2_owner_t pending_auth_list;
};

/*
 * This is the pending authorization state tracking object.
 * We store this dynamically while the user completes the login remotely.
 */
struct pending_auth_state {
	lws_dll2_t list;
	lws_sorted_usec_list_t sul;
	struct vhd_oauth2_client *vhd;

	struct lws *wsi_server; /* written under vhd->lock */
	struct lws *wsi_client;

	/*
	 * Set the moment a /oauth/callback selects this entry.  The state is
	 * single-use: a second callback presenting the same state must not be
	 * able to select it again.  Without this, two concurrent callbacks
	 * both drive one entry -- each overwrites wsi_server / wsi_client and
	 * re-runs lejp_construct() on the context the other is parsing into,
	 * so the two-leg accounting in pending_auth_release() frees ps while a
	 * live client wsi still holds it as its user_space (write-after-free
	 * and a double free).
	 */
	uint8_t claimed; /* vhd->lock */

	/* the host key of the peer that asked for the login, per-peer cap */
	char peer[LWS_HOST_KEY_LEN];

	/*
	 * The address of the browser presenting the code, told to the auth
	 * server as X-Forwarded-For on /api/token: otherwise what it keys its
	 * strikes and bans on is our address, and once we are on another host
	 * from it, a run of bad codes bans us, and so everybody's logins.  It
	 * believes the header only from the addresses in its trusted-proxies.
	 */
	char client_ip[64];

	struct lejp_ctx jctx;
	const char *fatal_error;

	/* If /api/token returns an error JSON (no access_token), capture the
	 * error / error_description strings so the bail log shows the actual
	 * auth-server rejection instead of a generic "Failed to obtain access
	 * token". */
	char token_error[64];
	char token_error_desc[128];

	char state[48];
	/*
	 * Random nonce minted with the state and planted on the browser that
	 * asked for the login as the OAUTH2_STATE_COOKIE cookie; /oauth/callback
	 * requires the presented cookie to match this before it will exchange
	 * the code.  This is the RFC 6749 s10.12 binding of the state to the
	 * user agent -- knowing a state string is then not enough, you must
	 * also be the browser that started the login.
	 */
	char state_nonce[OAUTH2_STATE_NONCE_LEN];
	char code_verifier[64];
	char redirect_uri[OAUTH2_REDIRECT_URI_LEN];
	/* The absolute OAuth callback URL (https://<app-host>/oauth/callback) we
	 * send to the auth server as redirect_uri at /oauth/login and /api/token.
	 * Derived from the incoming request's scheme://host so it is correct for
	 * cross-domain apps (a relative /oauth/callback would be followed on the
	 * auth server's host, landing on the wrong origin).  Distinct from
	 * redirect_uri above, which is the app page the user returns to. */
	char oauth_redirect_uri[256];
	char code[256];
	char token[LWS_SSO_MAX_COOKIE];
	int token_len;
	unsigned long expires_in_secs;	/* seconds, from the token response; 0 = unknown */

	/*
	 * Long-term refresh token + its lifetime, from the token response.  We set
	 * these as the auth_refresh_session cookie on the app host at /oauth/callback
	 * so lws-login's silent renewal (background + cold-load) has something to
	 * renew with.  Empty when the auth server has refresh disabled.
	 */
	char refresh_token[128];
	int refresh_token_len;
	unsigned long refresh_expires_in_secs;

	char csrf[33];			/* random CSRF token issued with the session,
						 * used by lws-login's renewal BFF for its
						 * double-submit check */

	/*
	 * POST body for the token exchange.  The body proper starts LWS_PRE
	 * bytes into payload[]: lws_write() composes the h2/h3 DATA frame
	 * header into the bytes immediately BEFORE the pointer it is given,
	 * so a body buffer without LWS_PRE headroom gets scribbled into
	 * (for h1 nothing is prepended, which is how this used to get away
	 * with it).
	 */
	char payload[LWS_PRE + 1024];
	int payload_len;
	int payload_pos;
};

static const char * const lejp_paths[] = {
	"access_token",
	"expires_in",
	"refresh_token",
	"refresh_expires_in",
	"error",
	"error_description"
};

/*
 * F-018: anything read back from a urlarg is attacker-controlled at the
 * byte level (the uri parser percent-decodes %XX in place).  Values we
 * interpolate into response headers (the Location: of both 302s) or into
 * URLs carried by them must not contain C0 control bytes: they are
 * invalid header field bytes at best and attack surface at worst.
 *
 * The core uri fence already refuses requests whose URI carries control
 * bytes (403 on h1), so these gates are defense-in-depth against any
 * other route such bytes could take into these fields.  SP (0x20) is
 * allowed: legit deep links carry %20 / '+'-decoded spaces and a bare SP
 * cannot split a header.
 *
 * Callers treat a tripped gate like any other invalid input:
 * redirect_uri falls back to "/", service_name and code are dropped /
 * rejected.
 */
static int
urlarg_has_control_bytes(const char *s)
{
	while (*s) {
		if ((unsigned char)*s < 0x20)
			return 1;
		s++;
	}

	return 0;
}

/*
 * F-019: the post-login Location: target must also be safe at the byte
 * level, not just at the "starts with one slash" level.  Browsers using
 * the WHATWG URL algorithm (Chrome, Firefox, Safari) treat '\' like '/'
 * in the paths of special schemes, so a redirect_uri that survives the
 * protocol-relative double-slash check as "/\evil.com" navigates the
 * freshly logged-in user to evil.com via a scheme-relative URL: an
 * open redirect straight off the trusted origin.  '\' is 0x5c, so the F-018 control-byte gate above
 * cannot see it.
 *
 * Rather than blacklist known-bad bytes, only allow the RFC 3986
 * path/query character set (unreserved, sub-delims, the path/query
 * delimiters ":/?#@") plus '%'.  Deviations from a strict ASCII set,
 * both deliberate:
 *
 *  - bytes >= 0x80 pass: legit deep links carry UTF-8 IRI text after
 *    the uri parser percent-decodes them; they are inert to URL
 *    structure and valid header obs-text
 *
 *  - '#' passes: the login widget sends window.location.href, which
 *    includes any fragment; a fragment cannot affect the host, the
 *    path or header framing, only the client-side anchor
 *
 * The value reaching this check has already been reduced to a path by
 * the same-origin handling above, so this set covers everything a
 * genuine target contains.  Callers degrade to "/" like the other
 * invalid-target cases.
 */
static int
redirect_uri_has_unsafe_path_bytes(const char *s)
{
	static const char allowed[] = "-._~%!$&'()*+,;=/:@?#";
	unsigned char c;

	while ((c = (unsigned char)*s++)) {
		if (c >= 0x80)
			continue;
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9'))
			continue;
		if (!strchr(allowed, c))
			return 1;
	}

	return 0;
}

static signed char
oauth_lejp_cb(struct lejp_ctx *ctx, char reason)
{
	struct pending_auth_state *ps = (struct pending_auth_state *)ctx->user;

	/*
	 * String values arrive as LEJPCB_VAL_STR_CHUNK (possibly several
	 * times for a long value) then LEJPCB_VAL_STR_END; numeric values as
	 * LEJPCB_VAL_NUM_INT/FLOAT.  All of these have the LEJP_FLAG_CB_IS_VALUE
	 * bit set.  The previous "reason != LEJP_FLAG_CB_IS_VALUE" test never
	 * matched any real value (the full reason is eg VAL_STR_END = 0x40|13),
	 * so access_token / expires_in / refresh_token / error were never
	 * captured and the flow always bailed with "Failed to obtain access
	 * token".  Bit-test the flag, like every other LEJP consumer in tree
	 * (jws.c, jose.c, jwe.c, jose_key.c).
	 */
	if (!(reason & LEJP_FLAG_CB_IS_VALUE))
		return 0;

	switch (ctx->path_match) {
	case 1: /* access_token */
		if (ps->token_len + ctx->npos >= LWS_SSO_MAX_COOKIE - 1) {
			ps->fatal_error = "JWT in cookie is truncated";
			return -1;
		}
		memcpy(ps->token + ps->token_len, ctx->buf, ctx->npos);
		ps->token_len += ctx->npos;
		ps->token[ps->token_len] = '\0';
		break;

	case 2: /* expires_in: capture so the cookie Max-Age matches the token lifetime */
		if (ctx->npos) {
			char tmp[24];
			size_t i, copy = ctx->npos < sizeof(tmp) - 1 ?
					   ctx->npos : sizeof(tmp) - 1;
			memcpy(tmp, ctx->buf, copy);
			tmp[copy] = '\0';
			/* only trust it if it's pure digits */
			for (i = 0; i < copy; i++)
				if (tmp[i] < '0' || tmp[i] > '9')
					return 0;
			ps->expires_in_secs = (unsigned long)atoll(tmp);
		}
		break;

	case 3: /* refresh_token: long-term code for auth_refresh_session cookie.
		 * LEJP may deliver the value in multiple chunks; accumulate the
		 * same way access_token does (raw memcpy + running length). */
		if (ps->refresh_token_len + ctx->npos >=
						(int)sizeof(ps->refresh_token) - 1) {
			ps->fatal_error = "refresh token truncated";
			return -1;
		}
		memcpy(ps->refresh_token + ps->refresh_token_len,
		       ctx->buf, ctx->npos);
		ps->refresh_token_len += ctx->npos;
		ps->refresh_token[ps->refresh_token_len] = '\0';
		break;

	case 4: /* refresh_expires_in: lifetime of the refresh token, seconds */
		if (ctx->npos) {
			char tmp[24];
			size_t i, copy = ctx->npos < sizeof(tmp) - 1 ?
					   ctx->npos : sizeof(tmp) - 1;
			memcpy(tmp, ctx->buf, copy);
			tmp[copy] = '\0';
			for (i = 0; i < copy; i++)
				if (tmp[i] < '0' || tmp[i] > '9')
					return 0;
			ps->refresh_expires_in_secs = (unsigned long)atoll(tmp);
		}
		break;

	case 5: /* error: OAuth2 error code from /api/token (eg invalid_grant) */
		if (ctx->npos) {
			size_t copy = ctx->npos < sizeof(ps->token_error) - 1 ?
					   ctx->npos : sizeof(ps->token_error) - 1;
			memcpy(ps->token_error, ctx->buf, copy);
			ps->token_error[copy] = '\0';
		}
		break;

	case 6: /* error_description: human-readable detail from /api/token */
		if (ctx->npos) {
			size_t copy = ctx->npos < sizeof(ps->token_error_desc) - 1 ?
					   ctx->npos : sizeof(ps->token_error_desc) - 1;
			memcpy(ps->token_error_desc, ctx->buf, copy);
			ps->token_error_desc[copy] = '\0';
		}
		break;
	}

	return 0;
}

/*
 * ps is shared between two wsis: the incoming /oauth/callback server wsi
 * (ps->wsi_server) and the outgoing /api/token client wsi (ps->wsi_client,
 * which carries ps as its externally-allocated user_space).  Either leg may
 * finish first; freeing ps while the other leg still references it is a
 * use-after-free (the allocator may reuse or zero the block, so the surviving
 * leg sees garbage -- eg payload_len silently becoming 0).
 *
 * Each leg clears its own back-pointer and calls here; ps is only torn down
 * once BOTH legs are done.  The TIMEOUT_PENDING sul is also cancelled so a
 * late 5min timeout cannot free ps under a still-live wsi either.
 */
/* ps is no longer listed: nothing else can find it */

static void
pending_auth_free(struct pending_auth_state *ps)
{
	lws_sul_cancel(&ps->sul);
	lejp_destruct(&ps->jctx);
	free(ps);
}

/* not holding vhd->lock */

static void
pending_auth_release(struct pending_auth_state *ps)
{
	if (!ps)
		return;

	if (ps->wsi_server || ps->wsi_client)
		return;

	lws_pthread_mutex_lock(&ps->vhd->lock); /* +++++++++++++++++++++ vhd */
	lws_dll2_remove(&ps->list);
	lws_pthread_mutex_unlock(&ps->vhd->lock); /* ------------------- vhd */

	pending_auth_free(ps);
}

/* the server leg's own thread sets or clears it */

static void
pending_auth_set_server(struct pending_auth_state *ps, struct lws *wsi)
{
	lws_pthread_mutex_lock(&ps->vhd->lock); /* +++++++++++++++++++++ vhd */
	ps->wsi_server = wsi;
	lws_pthread_mutex_unlock(&ps->vhd->lock); /* ------------------- vhd */
}

/*
 * The listed entry of this server wsi, on the wsi's own thread, so the entry
 * stays ours after the lock is dropped
 */

static struct pending_auth_state *
pending_auth_of_server(struct vhd_oauth2_client *vhd, struct lws *wsi)
{
	struct pending_auth_state *ps = NULL;

	lws_pthread_mutex_lock(&vhd->lock); /* +++++++++++++++++++++++++ vhd */
	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->pending_auth_list)) {
		struct pending_auth_state *s = lws_container_of(d,
					struct pending_auth_state, list);

		if (s->wsi_server == wsi) {
			ps = s;
			break;
		}
	} lws_end_foreach_dll(d);
	lws_pthread_mutex_unlock(&vhd->lock); /* ----------------------- vhd */

	return ps;
}

/*
 * The 5min validity of the auth code elapsed for an entry no /oauth/callback
 * claimed, on the thread it was scheduled on.  A claim cancels the sul, and
 * the legs only exist once an entry is claimed, so an unclaimed entry has no
 * wsi to close.  If another thread claimed or evicted it as the sul came due,
 * it is that thread's, and it waits for us to return before it frees it.
 */
static void
sul_pending_auth_cb(lws_sorted_usec_list_t *sul)
{
	struct pending_auth_state *ps = lws_container_of(sul,
					struct pending_auth_state, sul);
	int ours;

	/* no vhd local: without logs or smp, nothing else would use it */
	lws_pthread_mutex_lock(&ps->vhd->lock); /* +++++++++++++++++++++ vhd */
	ours = !ps->claimed && !lws_dll2_is_detached(&ps->list);
	if (ours)
		lws_dll2_remove(&ps->list);
	lws_pthread_mutex_unlock(&ps->vhd->lock); /* ------------------- vhd */

	if (!ours)
		return;

	lwsl_vhost_info(ps->vhd->vhost, "%s: unclaimed login from %s expired",
			__func__, ps->peer);
	lwsl_ratelimit_notice(&ps->vhd->rl_expired,
			      OAUTH2_ROUTINE_LOG_INTERVAL_US,
			      "%s: %s: unclaimed login from %s expired\n",
			      __func__, lws_get_vhost_name(ps->vhd->vhost),
			      ps->peer);

	pending_auth_free(ps);
}

/*
 * Make room in the pending list for a new /oauth/login from \p peer.
 *
 * The caps bound the memory a stream of unauthenticated /oauth/login can
 * hold, but refusing the newcomer once full turned them into a lockout: ~2
 * unclaimed logins a second kept the list full for the whole 5-minute entry
 * lifetime and every real login on the vhost got the 503 (C-788).  A real
 * login only needs its entry to live for the authorize round trip, so the
 * oldest entry no /oauth/callback has yet claimed makes way instead: first
 * the peer's own oldest when the peer is at its cap (a flooding host ages
 * out only its own logins), then the oldest of anyone's when the vhost is
 * at its cap.  Entries mid-exchange (claimed) are never touched; only when
 * every entry is one of those is there nothing to evict, and the caller
 * refuses.
 *
 * The list is in creation order, so the first unclaimed entry seen is the
 * oldest.  An unclaimed entry has no wsi on either leg, so releasing it
 * frees it at once.
 *
 * \p from_peer_out is set to how many unclaimed entries \p peer has pending
 * once the newcomer is admitted, not counting the newcomer, and \p evicted_out
 * to the entry that had to make way for it, or NULL.  It is unlisted, and
 * the caller frees it once it has dropped the lock.
 *
 * Called holding vhd->lock, which the caller keeps until it has listed the
 * newcomer, so with LWS_MAX_SMP > 1 logins on other service threads cannot
 * slip in between the count and the listing and overshoot the caps.
 *
 * Returns 0 if the newcomer may be added, nonzero to refuse it.
 */
static int
pending_auth_make_room(struct vhd_oauth2_client *vhd, const char *peer,
		       unsigned int *from_peer_out,
		       struct pending_auth_state **evicted_out)
{
	struct pending_auth_state *oldest = NULL, *oldest_peer = NULL;
	unsigned int from_peer = 0;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->pending_auth_list)) {
		struct pending_auth_state *ps = lws_container_of(d,
					struct pending_auth_state, list);

		if (!ps->claimed) {
			if (!oldest)
				oldest = ps;
			if (!strcmp(ps->peer, peer)) {
				from_peer++;
				if (!oldest_peer)
					oldest_peer = ps;
			}
		}
	} lws_end_foreach_dll(d);

	*from_peer_out = from_peer;
	*evicted_out = NULL;

	if (vhd->max_pending_auths_per_peer &&
	    from_peer >= vhd->max_pending_auths_per_peer) {
		lwsl_vhost_info(vhd->vhost, "/oauth/login: %s at %u pending "
				"auths, evicting its oldest", peer, from_peer);
		lwsl_ratelimit_notice(&vhd->rl_evict_peer,
				      OAUTH2_ROUTINE_LOG_INTERVAL_US,
				      "/oauth/login: %s: %s at %u pending "
				      "auths, evicting its oldest\n",
				      lws_get_vhost_name(vhd->vhost), peer,
				      from_peer);
		lws_dll2_remove(&oldest_peer->list);
		*from_peer_out = from_peer - 1;
		*evicted_out = oldest_peer;

		return 0;
	}

	if (!vhd->max_pending_auths ||
	    lws_dll2_count(&vhd->pending_auth_list) < vhd->max_pending_auths)
		return 0;

	if (!oldest) {
		lwsl_vhost_warn(vhd->vhost, "/oauth/login: %u pending auths, "
				"all mid-exchange, refusing",
				lws_dll2_count(&vhd->pending_auth_list));

		return 1;
	}

	lwsl_vhost_info(vhd->vhost, "/oauth/login: %u pending auths, "
			"evicting the oldest unclaimed, from %s",
			lws_dll2_count(&vhd->pending_auth_list), oldest->peer);
	lwsl_ratelimit_notice(&vhd->rl_evict_vhost,
			      OAUTH2_ROUTINE_LOG_INTERVAL_US,
			      "/oauth/login: %s: %u pending auths, evicting "
			      "the oldest unclaimed, from %s\n",
			      lws_get_vhost_name(vhd->vhost),
			      lws_dll2_count(&vhd->pending_auth_list),
			      oldest->peer);
	if (!strcmp(oldest->peer, peer))
		(*from_peer_out)--;
	lws_dll2_remove(&oldest->list);
	*evicted_out = oldest;

	return 0;
}

/*
 * Decide the cookie Max-Age to write.  Prefer the lifetime the auth server
 * actually returned for this token; fall back to the operator-configured
 * default; final fallback is the historical 1h so we never silently write a
 * session cookie with no expiry.
 */
static unsigned long
cookie_max_age(struct vhd_oauth2_client *vhd, unsigned long expires_in_secs)
{
	if (expires_in_secs)
		return expires_in_secs;
	if (vhd->cookie_max_age_secs)
		return vhd->cookie_max_age_secs;
	return 3600;
}

static int
callback_lws_oauth2_client(struct lws *wsi, enum lws_callback_reasons reason,
			   void *user, void *in, size_t len)
{
	struct vhd_oauth2_client *vhd = (struct vhd_oauth2_client *)
			lws_protocol_vh_priv_get(lws_get_vhost(wsi),
						 lws_get_protocol(wsi));

	switch (reason) {
	case LWS_CALLBACK_PROTOCOL_INIT:
		if (lws_cmdline_option_cx(lws_get_context(wsi), "--lws-stub"))
			return 0;
		if (!in)
			return 0;

		vhd = lws_protocol_vh_priv_zalloc(lws_get_vhost(wsi),
						  lws_get_protocol(wsi),
						  sizeof(struct vhd_oauth2_client));
		if (!vhd)
			return 1;

		vhd->context = lws_get_context(wsi);
		vhd->vhost = lws_get_vhost(wsi);
		lws_pthread_mutex_init(&vhd->lock);
		vhd->cookie_name = "auth_session";
		vhd->max_pending_auths = OAUTH2_DEFAULT_MAX_PENDING_AUTHS;
		vhd->max_pending_auths_per_peer =
				OAUTH2_DEFAULT_MAX_PENDING_AUTHS_PER_PEER;

		{
			const struct lws_protocol_vhost_options *pvo =
				(const struct lws_protocol_vhost_options *)in;

			while (pvo) {
				if (!strcmp(pvo->name, "remote-auth-url"))
					vhd->remote_auth_url = pvo->value;
				if (!strcmp(pvo->name, "client-id"))
					vhd->client_id = pvo->value;
				if (!strcmp(pvo->name, "cookie-name"))
					vhd->cookie_name = pvo->value;
				if (!strcmp(pvo->name, "cookie-domain") &&
				    pvo->value && pvo->value[0])
					lws_strncpy(vhd->cookie_domain, pvo->value,
						    sizeof(vhd->cookie_domain));
				if (!strcmp(pvo->name, "cookie-max-age-secs") &&
				    pvo->value && pvo->value[0])
					vhd->cookie_max_age_secs =
						(unsigned long)atoll(pvo->value);
				if (!strcmp(pvo->name, "max-pending-auths") &&
				    pvo->value && pvo->value[0])
					vhd->max_pending_auths =
						(unsigned int)atoi(pvo->value);
				if (!strcmp(pvo->name,
					    "max-pending-auths-per-peer") &&
				    pvo->value && pvo->value[0])
					vhd->max_pending_auths_per_peer =
						(unsigned int)atoi(pvo->value);
				pvo = pvo->next;
			}
		}

			if (!vhd->remote_auth_url || !vhd->client_id) {
				lwsl_vhost_err(vhd->vhost, "%s: lws-oauth2-client requires remote-auth-url and client-id\n", __func__);
				return 1;
			}

			/*
			 * F-022: the Set-Cookie buffers are sized for a
			 * cookie-name up to 63 chars (OAUTH2_SET_COOKIE_BUFL);
			 * anything longer is a misconfiguration, refuse it at
			 * init rather than discover it mid-login
			 */
			if (!vhd->cookie_name ||
			    strlen(vhd->cookie_name) > 63) {
				lwsl_vhost_err(vhd->vhost, "%s: cookie-name must be 1..63 chars\n", __func__);
				return 1;
			}

			lwsl_vhost_notice(vhd->vhost, "%s: initialized oauth2 client using auth=%s\n",
					  __func__, vhd->remote_auth_url);
			break;

	case LWS_CALLBACK_HTTP: {
		char uri[256];
		size_t ulen;

		/*
		 * PROTOCOL_INIT returns early without allocating vhd for
		 * --lws-stub, and when the protocol is enabled on a vhost with
		 * no per-protocol options block (in == NULL).  Every deref
		 * below (vhd->context, vhd->remote_auth_url, the pending list)
		 * would then be a NULL deref driven by an unauthenticated
		 * request, ie a remote crash on a plausible misconfiguration.
		 */
		if (!vhd) {
			lwsl_wsi_err(wsi, "%s: lws-oauth2-client is not "
				     "initialized on vhost %s (no pvo block?)",
				     __func__,
				     lws_get_vhost_name(lws_get_vhost(wsi)));
			lws_return_http_status(wsi,
					HTTP_STATUS_INTERNAL_SERVER_ERROR,
					"oauth client not initialized");
			return lws_http_transaction_completed(wsi);
		}

		if (lws_hdr_copy(wsi, uri, sizeof(uri), WSI_TOKEN_GET_URI) < 0 &&
		    lws_hdr_copy(wsi, uri, sizeof(uri), WSI_TOKEN_POST_URI) < 0)
			break;

		lwsl_wsi_info(wsi, "oauth2-client HTTP dispatch: uri='%s'", uri);

		/*
		 * Tolerate a single trailing slash on our routes so callers that
		 * build the Login URL as "<entry>/" + "?..." (eg lws-login's dest
		 * construction at protocol_lws_login.c, which appends "/" when
		 * auth-server-url doesn't end with one) still hit /oauth/login
		 * rather than falling through unhandled.
		 */
		ulen = strlen(uri);
		if (ulen > 1 && uri[ulen - 1] == '/') {
			uri[ulen - 1] = '\0';
			/* a bare "/" normalizes to "" -- restore it so the root
			 * case isn't mishandled; our routes all start with /oauth */
			if (uri[0] == '\0')
				uri[0] = '/', uri[1] = '\0';
		}

		if (!strcmp(uri, "/oauth/login")) {
			struct pending_auth_state *ps;
			char peer[LWS_HOST_KEY_LEN];
			unsigned int from_peer = 0;
			struct pending_auth_state *evicted = NULL;
			int refuse, was_evicted;
			uint8_t rand_bytes[32];
			uint8_t hash[32];
			char code_challenge[64];
			char sname[128] = {0};
			/* F-018: sized for the worst case: config urls + the
			 * 512-byte enc_uri + 3x-expanded (percent-encoded)
			 * service_name + fixed text, so a long-but-clean
			 * service_name cannot silently truncate the Location */
			char loc[1600];
			/* the user-agent binding Set-Cookie composed below */
			char state_cookie[OAUTH2_SET_COOKIE_BUFL(
						OAUTH2_STATE_NONCE_LEN)];
			int scl;
			struct lws_genhash_ctx hctx;
			/* Sized to absorb the vhost's default header block (CSP,
			 * permissions-policy, HSTS, etc -- can be ~1KB on hosts
			 * like libwebsockets.org) that lws_add_http_header_status
			 * auto-appends, plus the Location: header, the state
			 * cookie and headroom.
			 * A 1KB buffer ran out and the 302 silently failed there. */
			unsigned char buf[LWS_SSO_MAX_COOKIE + 512 + LWS_PRE +
					  OAUTH2_SET_COOKIE_BUFL(
						OAUTH2_STATE_NONCE_LEN)],
					*p = buf + LWS_PRE,
					*end = buf + sizeof(buf) - 1;

			/*
			 * /oauth/login is unauthenticated and each pending entry
			 * is ~8KB held for OAUTH2_PENDING_AUTH_SECS.  Cap how
			 * many can be live at once, per vhost and per peer
			 * host, so a peer cannot drive the whole process
			 * into OOM just by asking to log in; the sibling preauth
			 * plugin caps its waiting room the same way.  The room
			 * is made below, in the same locked section that lists
			 * the new entry.
			 */
			lws_get_peer_host_key(wsi, peer, sizeof(peer));

			ps = malloc(sizeof(*ps));
			if (!ps)
				return 1;
			memset(ps, 0, sizeof(*ps));
			ps->vhd = vhd;
			lws_strncpy(ps->peer, peer, sizeof(ps->peer));

			/*
			 * The login widget navigates here with the user's
			 * current page URL as the redirect_uri urlarg (built
			 * with encodeURIComponent, so the wire form is
			 * percent-encoded).  lws's URI parser has already
			 * percent-decoded the args by the time we read them,
			 * so this is the plaintext target, query included.
			 *
			 * It must fit ps->redirect_uri, which has to hold any
			 * realistic app deep link for the whole auth server
			 * round trip: with the old 256-byte field, longer ones
			 * were either flattened to "/" here or -- on builds
			 * where the urlarg copy truncated -- silently chopped
			 * mid-query-parameter where the user landed.
			 */
			if (lws_get_urlarg_by_name_safe(wsi, "redirect_uri=",
					ps->redirect_uri,
					(int)sizeof(ps->redirect_uri)) < 0) {
				lwsl_wsi_notice(wsi, "/oauth/login: no or "
						"oversized redirect_uri, using '/'");
				lws_strncpy(ps->redirect_uri, "/",
					    sizeof(ps->redirect_uri));
			}

			/*
			 * F-018: this value is replayed verbatim as the
			 * post-login 302 Location:, so it must not contain
			 * control bytes.  Degrade to "/" like the other
			 * invalid-target cases.  Don't log the payload: it is
			 * attacker-controlled and may itself contain log-
			 * hostile bytes.
			 */
			if (urlarg_has_control_bytes(ps->redirect_uri)) {
				lwsl_wsi_notice(wsi, "/oauth/login: control "
						"bytes in redirect_uri urlarg, "
						"using '/'");
				lws_strncpy(ps->redirect_uri, "/",
					    sizeof(ps->redirect_uri));
			}

			/*
			 * Open Redirect defense: the post-login redirect
			 * target MUST be a relative local path.  Callers (eg
			 * lws-login) may pass a fully-qualified same-origin
			 * URL like "https://libwebsockets.org/sai?a=b"; if the
			 * host matches the request's host, accept it by
			 * reducing it to its path (query included).  Anything
			 * else (absolute URL on a different host,
			 * protocol-relative scheme-relative URLs naming
			 * other hosts, etc) is reset to "/".
			 */
			if (!strncmp(ps->redirect_uri, "http://", 7) ||
			    !strncmp(ps->redirect_uri, "https://", 8)) {
				char reqhost[160], urghost[160];
				const char *hp, *pp;
				size_t hlen;
				int scheme_off = ps->redirect_uri[4] == ':' ? 7 : 8;
				int got = 0;

				hp = ps->redirect_uri + scheme_off;
				pp = strchr(hp, '/');
				hlen = pp ? (size_t)(pp - hp) : strlen(hp);
				if (hlen >= sizeof(urghost))
					hlen = sizeof(urghost) - 1;
				memcpy(urghost, hp, hlen);
				urghost[hlen] = '\0';

				/* request host: Host header, else h2/h3 :authority */
				reqhost[0] = '\0';
				if (lws_hdr_copy(wsi, reqhost, sizeof(reqhost),
					 WSI_TOKEN_HOST) > 0
#if defined(LWS_ROLE_H2)
				    || lws_hdr_copy(wsi, reqhost,
					 sizeof(reqhost),
					 WSI_TOKEN_HTTP_COLON_AUTHORITY) > 0
#endif
				    )
					got = 1;

				if (got && !strcmp(reqhost, urghost)) {
					/*
					 * same-origin: keep just the path.
					 * pp points into ps->redirect_uri
					 * itself, so this has to move, not
					 * strncpy: overlapping strncpy is UB
					 * and mangled the target (flakily,
					 * depending on length/alignment).
					 */
					size_t pl = pp ? strlen(pp) : 0;

					if (!pp || !pl) {
						ps->redirect_uri[0] = '/';
						ps->redirect_uri[1] = '\0';
					} else {
						memmove(ps->redirect_uri, pp, pl);
						ps->redirect_uri[pl] = '\0';
					}
				} else
					lws_strncpy(ps->redirect_uri, "/",
						    sizeof(ps->redirect_uri));
			}
			/*
			 * Still enforce: relative, not protocol-relative, and
			 * -- F-019 -- free of bytes outside the URL path/query
			 * set, so browser-side '\' normalization cannot
			 * reinterpret the target off-origin
			 */
			if (ps->redirect_uri[0] != '/' ||
			    ps->redirect_uri[1] == '/' ||
			    redirect_uri_has_unsafe_path_bytes(ps->redirect_uri))
				lws_strncpy(ps->redirect_uri, "/",
					    sizeof(ps->redirect_uri));

			if (lws_get_urlarg_by_name_safe(wsi, "service_name=",
							sname, sizeof(sname)) < 0)
				lwsl_debug("%s: no service_name bound\n", __func__);
			else
				/*
				 * F-018: this value is interpolated into the
				 * /api/authorize URL carried by the hop 1
				 * Location: header; drop it if it carries
				 * control bytes rather than pass them on
				 */
				if (urlarg_has_control_bytes(sname)) {
					lwsl_wsi_notice(wsi, "/oauth/login: "
							"control bytes in "
							"service_name urlarg, "
							"dropping it");
					sname[0] = '\0';
				}

			/*
			 * state, the PKCE verifier, the CSRF token and the
			 * user-agent nonce are all security-critical: none of
			 * them may be minted from a failed random read
			 */
			if (lws_get_random(vhd->context, rand_bytes, 16) != 16)
				goto rand_fail;
			lws_b64_encode_string_url((const char *)rand_bytes, 16, ps->state, sizeof(ps->state));

			if (lws_get_random(vhd->context, rand_bytes, 32) != 32)
				goto rand_fail;
			lws_b64_encode_string_url((const char *)rand_bytes, 32, ps->code_verifier, sizeof(ps->code_verifier));

			/*
			 * Issue our own CSRF token with the session; the silent-refresh
			 * BFF double-submit-checks it against the form field.  We mint it
			 * here (not at refresh time) so it has the session's lifetime and
			 * is present from the very first request the app makes.
			 */
			{
				uint8_t rnd[16];

				if (lws_get_random(vhd->context, rnd,
						   sizeof(rnd)) != sizeof(rnd))
					goto rand_fail;
				lws_hex_from_byte_array(rnd, sizeof(rnd),
							ps->csrf, sizeof(ps->csrf));
			}

			/*
			 * Mint the user-agent binding nonce that goes back as
			 * the OAUTH2_STATE_COOKIE cookie and must be presented
			 * again at /oauth/callback (RFC 6749 s10.12).
			 */
			{
				uint8_t rnd[16];

				if (lws_get_random(vhd->context, rnd,
						   sizeof(rnd)) != sizeof(rnd))
					goto rand_fail;
				lws_hex_from_byte_array(rnd, sizeof(rnd),
							ps->state_nonce,
							sizeof(ps->state_nonce));
			}

			if (0) {
rand_fail:
				lwsl_wsi_err(wsi, "/oauth/login: no randomness");
				free(ps);
				return -1;
			}

			if (lws_genhash_init(&hctx, LWS_GENHASH_TYPE_SHA256) ||
			    lws_genhash_update(&hctx, ps->code_verifier, strlen(ps->code_verifier)) ||
			    lws_genhash_destroy(&hctx, hash)) {
				lwsl_wsi_notice(wsi, "/oauth/login: genhash failed");
				free(ps);
				return -1;
			}
			lws_b64_encode_string_url((const char *)hash, 32, code_challenge, sizeof(code_challenge));

			/*
			 * Build the absolute OAuth callback URL for this app origin.
			 * The auth server echoes redirect_uri verbatim into the browser
			 * navigation after authorize, so a relative /oauth/callback would
			 * be followed on the auth server's host -- landing on the wrong
			 * origin.  Derive scheme://host the same way lws-login's
			 * silent-update path does: Host/:authority header for host,
			 * x-forwarded-proto or lws_is_ssl() for scheme.
			 */
			{
				char host[128];
				const char *h = NULL;
				host[0] = '\0';
				if (lws_hdr_copy(wsi, host, sizeof(host),
						 WSI_TOKEN_HOST) > 0)
					h = host;
#if defined(LWS_ROLE_H2)
				else if (lws_hdr_copy(wsi, host, sizeof(host),
						WSI_TOKEN_HTTP_COLON_AUTHORITY) > 0)
					h = host;
#endif
				if (!h) {
					struct lws_vhost *vh = lws_get_vhost(wsi);
					if (vh) {
						const char *vn = lws_get_vhost_name(vh);
						if (vn)
							h = vn;
					}
				}

				{
					const char *scheme = "http";
#if defined(LWS_WITH_CUSTOM_HEADERS)
					char proto[16] = "";
					if (lws_hdr_custom_copy(wsi, proto, sizeof(proto),
							"x-forwarded-proto:", 18) > 0) {
						if (!strcasecmp(proto, "https"))
							scheme = "https";
					} else
#endif
					if (lws_is_ssl(lws_get_network_wsi(wsi)))
						scheme = "https";

					lws_snprintf(ps->oauth_redirect_uri,
						sizeof(ps->oauth_redirect_uri),
						"%s://%s/oauth/callback",
						scheme, h ? h : "localhost");
				}
			}

			/*
			 * Compose the user-agent binding cookie before we
			 * commit ps to the pending list: if it cannot be
			 * composed whole, there is no point starting a login
			 * whose callback could never satisfy the binding.
			 * Host-only (no Domain=) on purpose: /oauth/callback is
			 * on this same origin, so the narrowest possible scope
			 * still works and no sibling host can plant it.
			 */
			scl = lws_http_cookie_compose(state_cookie,
						      sizeof(state_cookie),
						      OAUTH2_STATE_COOKIE,
						      ps->state_nonce, NULL,
						      OAUTH2_PENDING_AUTH_SECS,
						      NULL);
			if (scl < 0) {
				lwsl_wsi_err(wsi, "/oauth/login: could not "
					     "compose the %s cookie",
					     OAUTH2_STATE_COOKIE);
				free(ps);
				lws_return_http_status(wsi,
					HTTP_STATUS_INTERNAL_SERVER_ERROR,
					"Set-Cookie too large");
				return lws_http_transaction_completed(wsi);
			}

			/*
			 * Its expiry is set before another thread can find it
			 * listed, and claim it, which cancels it.  It is set
			 * outside vhd->lock, which is a leaf to the pt lock
			 * the sul takes.
			 */
			lws_sul_schedule(vhd->context, 0, &ps->sul,
					 sul_pending_auth_cb,
					 OAUTH2_PENDING_AUTH_SECS *
							 LWS_US_PER_SEC);

			/*
			 * Counting against the caps and listing it are one
			 * locked section, so logins on other threads can't
			 * both pass the count before either is listed
			 */
			lws_pthread_mutex_lock(&vhd->lock); /* +++++++++ vhd */
			refuse = pending_auth_make_room(vhd, peer, &from_peer,
							&evicted);
			if (!refuse)
				lws_dll2_add_tail(&ps->list,
						  &vhd->pending_auth_list);
			lws_pthread_mutex_unlock(&vhd->lock); /* ------- vhd */
			was_evicted = !!evicted;
			if (evicted)
				pending_auth_free(evicted);
			if (refuse) {
				/* never listed: no other thread can see it */
				pending_auth_free(ps);
				lws_return_http_status(wsi,
					HTTP_STATUS_SERVICE_UNAVAILABLE,
					"Too many pending logins");
				return lws_http_transaction_completed(wsi);
			}

			{
				char enc_uri[512];
				/* F-018: percent-encode the service_name into
				 * the query: interpolated raw, a decoded & # %
				 * in it would corrupt the authorize URL's
				 * structure (fabricated / mangled params for
				 * the auth server) */
				char enc_sname[LWS_ARRAY_SIZE(sname) * 3];

				lws_urlencode(enc_uri, ps->oauth_redirect_uri,
					      sizeof(enc_uri));
				lws_urlencode(enc_sname, sname,
					      (int)sizeof(enc_sname));
				lws_snprintf(loc, sizeof(loc),
					"%s/api/authorize?client_id=%s&redirect_uri=%s&state=%s&code_challenge=%s&code_challenge_method=S256&response_type=code%s%s",
					vhd->remote_auth_url, vhd->client_id,
					enc_uri, ps->state, code_challenge,
					sname[0] ? "&service_name=" : "",
					enc_sname);
			}

			if (lws_add_http_header_status(wsi, HTTP_STATUS_FOUND, &p, end)) {
				lwsl_wsi_notice(wsi, "/oauth/login: add_status failed");
				return 1;
			}
			if (lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_LOCATION, (unsigned char *)loc, (int)strlen(loc), &p, end)) {
				lwsl_wsi_notice(wsi, "/oauth/login: add_location failed (loc len %d, room %d)",
						(int)strlen(loc), (int)lws_ptr_diff(end, p));
				return 1;
			}
			/* the user-agent binding for this state */
			if (lws_add_http_header_by_name(wsi,
					(const uint8_t *)"set-cookie:",
					(const uint8_t *)state_cookie, scl,
					&p, end)) {
				lwsl_wsi_notice(wsi, "/oauth/login: add_cookie failed");
				return 1;
			}
			if (lws_finalize_http_header(wsi, &p, end)) {
				lwsl_wsi_notice(wsi, "/oauth/login: finalize failed");
				return 1;
			}

			/*
			 * Not loc itself: its query has the state and
			 * challenge.  A peer's first pending login, and each
			 * time its pending count doubles, is a notice, so a
			 * page or crawler hammering /oauth/login shows up as
			 * one peer climbing 1, 2, 4.. without a line per hit.
			 * Once it is at its cap the count stops climbing and
			 * the ratelimited eviction notice speaks for it.
			 */
			from_peer++;
			if (!was_evicted && !(from_peer & (from_peer - 1)))
				lwsl_wsi_notice(wsi, "/oauth/login: %s (%u "
						"pending from it): 302 -> "
						"%s/api/authorize", peer,
						from_peer,
						vhd->remote_auth_url);
			else
				lwsl_wsi_info(wsi, "/oauth/login: %s (%u "
					      "pending from it): 302 -> "
					      "%s/api/authorize", peer,
					      from_peer, vhd->remote_auth_url);

			/* headers-only 302: under h2 the HEADERS frame must carry
			 * END_STREAM or the stream hangs open waiting for a body
			 * that never comes (browser sees 0 bytes / no response). */
			lws_write(wsi, buf + LWS_PRE, (size_t)lws_ptr_diff(p, buf + LWS_PRE),
				  LWS_WRITE_HTTP_HEADERS | LWS_WRITE_H2_STREAM_END);
			return lws_http_transaction_completed(wsi);
		}

		if (!strcmp(uri, "/oauth/callback")) {
			char state_in[48];
			char code_in[256];
			char iss_in[256];
			struct pending_auth_state *ps = NULL;

			// lwsl_wsi_notice(wsi, "/oauth/callback: handler entry");

			if (lws_get_urlarg_by_name_safe(wsi, "state=", state_in, sizeof(state_in)) < 0 ||
			    lws_get_urlarg_by_name_safe(wsi, "code=", code_in, sizeof(code_in)) < 0 ||
			    lws_get_urlarg_by_name_safe(wsi, "iss=", iss_in, sizeof(iss_in)) < 0) {
				lwsl_wsi_notice(wsi, "/oauth/callback: exit 1");
				lws_return_http_status(wsi, HTTP_STATUS_BAD_REQUEST, "Missing state, code, or iss");
				return lws_http_transaction_completed(wsi);
			}

			lws_urldecode(iss_in, iss_in, sizeof(iss_in));
			if (strlen(iss_in) != strlen(vhd->remote_auth_url) || strcmp(iss_in, vhd->remote_auth_url)) {
				lwsl_wsi_notice(wsi, "/oauth/callback: mix-up defense "
						"blocked: iss='%s' != remote-auth-url "
						"'%s'", iss_in,
						vhd->remote_auth_url ?
							vhd->remote_auth_url :
							"(null)");
				lws_return_http_status(wsi, HTTP_STATUS_BAD_REQUEST, "Invalid issuer parameter");
				return lws_http_transaction_completed(wsi);
			}

			lws_pthread_mutex_lock(&vhd->lock); /* +++++++++ vhd */
			lws_start_foreach_dll(struct lws_dll2 *, d,
					lws_dll2_get_head(&vhd->pending_auth_list)) {
				struct pending_auth_state *s = lws_container_of(d, struct pending_auth_state, list);
				/*
				 * A state is single-use: an entry already
				 * claimed by an earlier callback is invisible
				 * here, so two concurrent callbacks can never
				 * end up driving (and freeing) one entry.
				 */
				if (s->claimed)
					continue;
				if (strlen(s->state) == strlen(state_in) && !lws_timingsafe_bcmp(s->state, state_in, (uint32_t)strlen(s->state))) {
					ps = s;
					break;
				}
			} lws_end_foreach_dll(d);

			/*
			 * Claim it before anything else can fail: from here the
			 * entry belongs to this wsi alone, on our thread, and no
			 * later callback, nor its expiry, can select it,
			 * whichever way we leave.
			 */
			if (ps)
				ps->claimed = 1;
			lws_pthread_mutex_unlock(&vhd->lock); /* ------- vhd */

			if (!ps) {
				lwsl_wsi_notice(wsi, "/oauth/callback: invalid / expired state");

				lws_return_http_status(wsi, HTTP_STATUS_BAD_REQUEST, "Invalid or expired state");
				return lws_http_transaction_completed(wsi);
			}

			/*
			 * We found it! Suspend timeout.  If it is due right now
			 * on another thread, this waits for it to see the claim
			 */
			lws_sul_cancel(&ps->sul);

			/*
			 * RFC 6749 s10.12: the state must be bound to the user
			 * agent, otherwise a callback URL captured from the
			 * attacker's own authorize round trip can be handed to
			 * a victim (a plain top-level GET, which SameSite=Lax
			 * permits) and the victim is silently signed in as the
			 * attacker.  Require the browser to present the nonce
			 * we planted at /oauth/login.  The cookie is __Host-
			 * prefixed, so a browser holds at most one of that
			 * name for this host and nothing another host set:
			 * only the first occurrence is consulted (walking
			 * further same-named cookies is what let a planted
			 * Domain-scoped copy satisfy the check, C-789).
			 */
			{
				char nonce_in[OAUTH2_STATE_NONCE_LEN];
				size_t nl = sizeof(nonce_in);
				int ok = 0;

				if (!lws_http_cookie_get_nth(wsi,
							     OAUTH2_STATE_COOKIE,
							     0, nonce_in, &nl) &&
				    nl == strlen(ps->state_nonce) &&
				    !lws_timingsafe_bcmp(nonce_in,
							 ps->state_nonce,
							 (uint32_t)nl))
					ok = 1;

				if (!ok) {
					lwsl_wsi_notice(wsi, "/oauth/callback: "
							"missing or mismatched %s "
							"cookie: this browser did "
							"not start this login",
							OAUTH2_STATE_COOKIE);
					pending_auth_release(ps);
					lws_return_http_status(wsi,
						HTTP_STATUS_BAD_REQUEST,
						"Invalid or expired state");
					return lws_http_transaction_completed(wsi);
				}
			}

			/*
			 * F-018 class: the code urlarg is forwarded into the
			 * /api/token POST body; don't pass control bytes on
			 * to the auth server.  The state is consumed either
			 * way (its expiry sul is already cancelled), so
			 * release it like the misconfiguration bail below.
			 */
			if (urlarg_has_control_bytes(code_in)) {
				lwsl_wsi_notice(wsi, "/oauth/callback: control "
						"bytes in code urlarg");
				pending_auth_release(ps);
				lws_return_http_status(wsi,
						HTTP_STATUS_BAD_REQUEST,
						"Invalid code parameter");
				return lws_http_transaction_completed(wsi);
			}

			/*
			 * The /api/token side channel binds to THIS vhost and
			 * resolves its protocol by name (see the comment at the
			 * connect below).  If lws-oauth2-client is not enabled
			 * here, every client callback is misrouted to the
			 * vhost's protocols[0]: the plugin never hears
			 * COMPLETED / CONNECTION_ERROR, ps->wsi_client dangles
			 * after the wsi is freed, and the callback leg hangs.
			 * Fail the request now instead.
			 */
			if (!lws_vhost_name_to_protocol(vhd->vhost,
							"lws-oauth2-client")) {
				lwsl_wsi_err(wsi, "%s: vhost %s does not have "
					     "the lws-oauth2-client protocol "
					     "enabled: refusing to start the "
					     "/api/token side channel (enable "
					     "it in this vhost's ws-protocols)",
					     __func__,
					     lws_get_vhost_name(vhd->vhost));
				/* the state is consumed either way: the
				 * pending entry's expiry sul was already
				 * cancelled above, so release it ourselves */
				pending_auth_release(ps);
				lws_return_http_status(wsi,
						HTTP_STATUS_INTERNAL_SERVER_ERROR,
						"oauth client misconfigured");
				return lws_http_transaction_completed(wsi);
			}

			lws_strncpy(ps->code, code_in, sizeof(ps->code));
			pending_auth_set_server(ps, wsi);
			lws_get_peer_simple(wsi, ps->client_ip,
					    sizeof(ps->client_ip));

			// Suspend the server WSI and kick off the token fetch
			lws_set_timeout(wsi, PENDING_TIMEOUT_HTTP_CONTENT, 30);

			lejp_construct(&ps->jctx, oauth_lejp_cb, ps, lejp_paths, LWS_ARRAY_SIZE(lejp_paths));

			{
				/* Must byte-match the redirect_uri sent to /api/authorize
				 * (the auth server compares it against oauth_codes). */
				char enc_uri[512];
				/*
				 * The code urlarg reaches us already
				 * percent-decoded by the uri parser, so an
				 * encoded '&' or '=' in it arrives as a literal
				 * one.  Spliced in raw it would inject extra
				 * parameters into a form body we send on our own
				 * behalf -- an earlier code_verifier= that
				 * first-wins parsers prefer over the real one.
				 * Encode it like enc_uri / enc_sname already are.
				 */
				char enc_code[LWS_ARRAY_SIZE(ps->code) * 3];

				lws_urlencode(enc_uri, ps->oauth_redirect_uri,
					      sizeof(enc_uri));
				lws_urlencode(enc_code, ps->code,
					      (int)sizeof(enc_code));
				ps->payload_len = lws_snprintf(ps->payload + LWS_PRE,
					sizeof(ps->payload) - LWS_PRE,
					"grant_type=authorization_code&client_id=%s&redirect_uri=%s&code=%s&code_verifier=%s",
					vhd->client_id, enc_uri, enc_code,
					ps->code_verifier);

				/*
				 * lws_snprintf() returns what it actually
				 * wrote, so a full buffer means the tail --
				 * including code_verifier -- was cut.  Sending
				 * a half-formed exchange is worse than failing
				 * it: bail rather than have the auth server
				 * reject an unexplainable body.
				 */
				if (ps->payload_len >= (int)(sizeof(ps->payload) -
							     LWS_PRE) - 1) {
					lwsl_wsi_notice(wsi, "/oauth/callback: "
							"token exchange body "
							"would truncate");
					pending_auth_set_server(ps, NULL);
					pending_auth_release(ps);
					lws_return_http_status(wsi,
						HTTP_STATUS_BAD_REQUEST,
						"Invalid code parameter");
					return lws_http_transaction_completed(wsi);
				}
			}
			ps->payload_pos = 0;

			{
				struct lws_client_connect_info i;
				lws_parse_uri_t *puri;

				puri = lws_parse_uri_create(vhd->remote_auth_url);
				if (!puri) {
					lwsl_wsi_warn(wsi, "Failed to parse remote-auth-url\n");
					lws_return_http_status(wsi, HTTP_STATUS_INTERNAL_SERVER_ERROR, "Invalid config");
					return lws_http_transaction_completed(wsi);
				}

			memset(&i, 0, sizeof(i));
			i.context		= vhd->context;
                       /*
                        * Bind the outgoing /api/token client connection to the
                        * SAME vhost the incoming /oauth/callback request was
                        * served on.  lws routes CLIENT_* callbacks through
                        * wsi->a.protocol->callback, and the protocol is resolved
                        * by name ONLY from the bound vhost's protocols[] array
                        * (lws_vhost_name_to_protocol in connect.c PHASE 5).
                        *
                        * If we leave i.vhost NULL, lws falls back to the
                        * "default" / vhost_list head vhost, which does NOT have
                        * "lws-oauth2-client" enabled; the lookup returns NULL,
                        * the wsi is left on protocols[0] of the wrong vhost, and
                        * LWS_CALLBACK_COMPLETED_CLIENT_HTTP / CLIENT_CONNECTION_ERROR
                        * are delivered to the wrong callback.  Our plugin never
                        * sees them, so lws_callback_on_writable(ps->wsi_server)
                        * is never called and the server wsi hangs forever --
                        * the browser sees "no response, no timeout" on
                        * /oauth/callback.
                        */
			i.vhost			= vhd->vhost;

			i.address		= puri->host;
			i.port			= puri->port;
			i.ssl_connection	= !strcmp(puri->scheme, "http") ? 0 : LCCSCF_USE_SSL;
			i.path			= "/api/token";
			i.host			= i.address;
			i.origin		= i.address;
			i.method		= "POST";
			i.protocol		= "lws-oauth2-client";
			i.pwsi			= &ps->wsi_client;
			i.userdata		= ps;

			/*
			 * The connect stashes the strings it needs from puri
			 * during the call, so puri is done with as soon as it
			 * returns, on either outcome.  The failure branch used
			 * to return before the one destroy after it and leaked
			 * the parsed URL per synchronous connect failure (fd
			 * exhaustion, no client TLS context), which is exactly
			 * when the vhost is already under pressure (C-791).
			 */
			if (!lws_client_connect_via_info(&i)) {
				lws_parse_uri_destroy(&puri);
				/*
				 * The async /api/token client connection could
				 * not even be created: no client wsi exists, so no
				 * CLIENT_CONNECTION_ERROR / COMPLETED_CLIENT_HTTP
				 * callback will ever fire to resume us.  Without
				 * this, the server wsi would hang suspended forever
				 * (the browser sees "no response, no timeout").  Drop
				 * the pending state and fail the request now.
				 */
				lwsl_wsi_notice(wsi, "/oauth/callback: failed to "
						"connect to %s for /api/token",
						vhd->remote_auth_url ?
							vhd->remote_auth_url :
							"(null)");
				/*
				 * No client wsi was created, so the server leg is
				 * the only owner; clear wsi_server and release.
				 */
				pending_auth_set_server(ps, NULL);
				ps->wsi_client = NULL;
				pending_auth_release(ps);
				lws_return_http_status(wsi,
					HTTP_STATUS_BAD_GATEWAY,
					"Unable to reach auth server");
				return lws_http_transaction_completed(wsi);
			}
			lwsl_wsi_notice(wsi, "/oauth/callback: client connect started");

			lws_parse_uri_destroy(&puri);
		}

		return 0; // suspend without writing any header yet
		}
		break;
	}

	case LWS_CALLBACK_HTTP_WRITEABLE: {
		struct pending_auth_state *ps = NULL;
		char loc[OAUTH2_REDIRECT_URI_LEN];
		char cookie[OAUTH2_SET_COOKIE_BUFL(LWS_SSO_MAX_COOKIE - 1)];
		/*
		 * F-022: response staging must fit status + common headers +
		 * Location + all three composed cookies at their worst case,
		 * so no header write can fail for room and cost a cookie its
		 * attribute tail
		 */
		unsigned char buf[LWS_PRE + OAUTH2_REDIRECT_URI_LEN + 512 +
				  OAUTH2_SET_COOKIE_BUFL(LWS_SSO_MAX_COOKIE - 1) +
				  OAUTH2_SET_COOKIE_BUFL(32) +
				  OAUTH2_SET_COOKIE_BUFL(127) + 128],
			      *p = buf + LWS_PRE,
			      *end = buf + sizeof(buf) - 1;

		/* no vhd -> no pending list to be on (see LWS_CALLBACK_HTTP) */
		if (!vhd)
			break;

		// Find if this WSI belongs to a pending auth state that just finished
		ps = pending_auth_of_server(vhd, wsi);

		if (!ps)
			break;

		/*
		 * A WRITEABLE is not a verdict: lws may deliver ones we did not
		 * ask for (README.coding.md, "Do not rely on only your own
		 * WRITEABLE requests appearing"), eg, h2 wakes every stream on
		 * the connection when the peer opens the connection window.
		 * The client leg's completion, error and close callbacks clear
		 * wsi_client as they ask for the WRITEABLE that carries the
		 * outcome, which is only delivered after they return; so while
		 * it is still set, the /api/token exchange is in flight and
		 * there is nothing to say yet.  The server leg's
		 * PENDING_TIMEOUT_HTTP_CONTENT bounds how long we wait.
		 */
		if (ps->wsi_client)
			break;

		if (ps->fatal_error || !ps->token[0]) {
			/*
			 * If /api/token returned an OAuth2 error JSON, surface
			 * the actual error code + description so the cause is
			 * visible (eg invalid_grant / PKCE mismatch / invalid_client)
			 * instead of a generic "Failed to obtain access token".
			 */
			if (!ps->fatal_error && (ps->token_error[0] ||
						 ps->token_error_desc[0]))
				lwsl_wsi_notice(wsi, "/api/token rejected: error='%s' "
					    "desc='%s'\n",
					    ps->token_error[0] ?
						    ps->token_error : "(none)",
					    ps->token_error_desc[0] ?
						    ps->token_error_desc : "(none)");
			lwsl_wsi_notice(wsi, "bailing with fatal error: %s",
				    ps->fatal_error ? ps->fatal_error : "Failed to obtain access token");
			lws_return_http_status(wsi, HTTP_STATUS_INTERNAL_SERVER_ERROR,
					       ps->fatal_error ? ps->fatal_error : "Failed to obtain access token");
			/*
			 * The server leg is done.  Don't free ps outright: the
			 * outgoing /api/token client wsi may still hold ps as its
			 * user_space and fire callbacks on it -- freeing here is a
			 * use-after-free.  Detach the server's back-pointer and let
			 * pending_auth_release() tear ps down only when the client
			 * leg is also done.
			 */
			pending_auth_set_server(ps, NULL);
			pending_auth_release(ps);
			return lws_http_transaction_completed(wsi);
		}

		// Found the finished state!
		/*
		 * F-022: compose the session cookie with the fail-closed
		 * helper.  If the complete string with its full attribute
		 * tail cannot fit, fail this login loudly (500) rather than
		 * emit a truncated cookie: a Set-Cookie missing its
		 * HttpOnly / SameSite / Secure tail is JS-readable and
		 * http-sendable, which is what those attributes exist to
		 * prevent.
		 */
		if (lws_http_cookie_compose(cookie, sizeof(cookie),
					    vhd->cookie_name, ps->token,
					    vhd->cookie_domain,
					    cookie_max_age(vhd,
							   ps->expires_in_secs),
					    NULL) < 0) {
			lwsl_wsi_err(wsi, "/oauth/callback: %s Set-Cookie "
				     "too large for the composed buffer "
				     "(token %d, domain %d): refusing to "
				     "emit a truncated cookie",
				     vhd->cookie_name,
				     (int)strlen(ps->token),
				     (int)strlen(vhd->cookie_domain));
			pending_auth_set_server(ps, NULL);
			pending_auth_release(ps);
			lws_return_http_status(wsi,
					HTTP_STATUS_INTERNAL_SERVER_ERROR,
					"Set-Cookie too large");
			return lws_http_transaction_completed(wsi);
		}

		lws_strncpy(loc, ps->redirect_uri, sizeof(loc));

		// capture the csrf (and refresh token, if the server issued one)
		// before we drop ps; emitted as extra set-cookies below, alongside
		// auth_session.
		{
			char csrf_cookie[OAUTH2_SET_COOKIE_BUFL(32)];
			char refresh_cookie[OAUTH2_SET_COOKIE_BUFL(127)];
			int cl = 0, rl = 0;
			/*
			 * auth_csrf guards silent renewal (the double-submit
			 * check on the side-channel POST), so it must outlive the
			 * short-lived auth_session JWT it was minted alongside --
			 * otherwise renewal can never run once that JWT expires
			 * (eg a suspended tablet waking after the JWT, but not the
			 * long-term refresh session, has lapsed).  Give it the
			 * refresh lifetime when we have a refresh token; fall back
			 * to the JWT lifetime for non-refreshable sessions.
			 */
			unsigned long csrf_ma =
				ps->refresh_token[0] && ps->refresh_expires_in_secs
					? ps->refresh_expires_in_secs
					: cookie_max_age(vhd, ps->expires_in_secs);

			/*
			 * F-022: the sidecars are composed through the same
			 * fail-closed helper.  These are auxiliary (the login
			 * itself is carried by auth_session), so a cookie that
			 * cannot be composed whole is skipped with an err --
			 * the degraded mode the flow already has when the auth
			 * server issues no refresh token -- rather than failing
			 * the whole login.
			 */
			cl = lws_http_cookie_compose(csrf_cookie,
						     sizeof(csrf_cookie),
						     "auth_csrf", ps->csrf,
						     vhd->cookie_domain,
						     csrf_ma, NULL);
			if (cl < 0) {
				lwsl_wsi_err(wsi, "/oauth/callback: auth_csrf "
					     "Set-Cookie too large (domain "
					     "%d): skipping rather than "
					     "emit a truncated cookie",
					     (int)strlen(vhd->cookie_domain));
				csrf_cookie[0] = '\0';
				cl = 0;
			}

			/*
			 * If the auth server minted a long-term refresh token, set
			 * it as auth_refresh_session on this (app) host.  lws-login's
			 * silent renewal then has a cookie to renew with, scoped to
			 * the same host as auth_session/auth_csrf.  Same lifetime
			 * model as those: prefer the server-reported refresh
			 * lifetime, fall back to the configured cookie-max-age-secs,
			 * finally the session-cookie default.
			 */
			if (ps->refresh_token[0]) {
				unsigned long ma = ps->refresh_expires_in_secs;
				if (!ma)
					ma = cookie_max_age(vhd, 0);
				rl = lws_http_cookie_compose(refresh_cookie,
							     sizeof(refresh_cookie),
							     "auth_refresh_session",
							     ps->refresh_token,
							     vhd->cookie_domain,
							     ma, NULL);
				if (rl < 0) {
					lwsl_wsi_err(wsi, "/oauth/callback: "
						     "auth_refresh_session "
						     "Set-Cookie too large "
						     "(token %d, domain %d): "
						     "skipping rather than "
						     "emit a truncated cookie",
						     (int)strlen(ps->refresh_token),
						     (int)strlen(vhd->cookie_domain));
					refresh_cookie[0] = '\0';
					rl = 0;
				}
			}

			lwsl_wsi_notice(wsi, "/oauth/callback: issuing %s cookie "
				"(Max-Age %lus%s) + auth_csrf (Max-Age %lus)%s",
				vhd->cookie_name,
				cookie_max_age(vhd, ps->expires_in_secs),
				vhd->cookie_domain[0] ? ", Domain set" : "",
				csrf_ma,
				rl ? " + auth_refresh_session"
				   : " [NO refresh token from auth server -> "
				     "silent renewal will not work]");

			// Issue the cookies and the 302
			if (lws_add_http_header_status(wsi, HTTP_STATUS_FOUND, &p, end) ||
			    lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_LOCATION, (unsigned char *)loc, (int)strlen(loc), &p, end) ||
			    lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_SET_COOKIE, (unsigned char *)cookie, (int)strlen(cookie), &p, end) ||
			    (cl && lws_add_http_header_by_name(wsi, (const uint8_t *)"set-cookie:", (const uint8_t *)csrf_cookie, cl, &p, end)) ||
			    (rl && lws_add_http_header_by_name(wsi, (const uint8_t *)"set-cookie:", (const uint8_t *)refresh_cookie, rl, &p, end)) ||
			    lws_finalize_http_header(wsi, &p, end))
				return 1;
		}

		/*
		 * Server leg is done (302 + cookies written).  As with the bail
		 * path, don't free ps outright if the /api/token client wsi is
		 * still alive -- it still references ps as its user_space.
		 */
		pending_auth_set_server(ps, NULL);
		pending_auth_release(ps);

		/* headers-only 302 (set-cookies + Location): under h2 the HEADERS
		 * frame must carry END_STREAM or the stream hangs open. */
		lws_write(wsi, buf + LWS_PRE, (size_t)lws_ptr_diff(p, buf + LWS_PRE),
			  LWS_WRITE_HTTP_HEADERS | LWS_WRITE_H2_STREAM_END);
		return lws_http_transaction_completed(wsi);
	}

	case LWS_CALLBACK_CLOSED_HTTP: {
		/* no vhd -> no pending list to be on (see LWS_CALLBACK_HTTP) */
		if (!vhd)
			break;

		{
			struct pending_auth_state *s =
					pending_auth_of_server(vhd, wsi);

			if (s) {
				/* The /oauth/callback server wsi closed (eg the
				 * browser gave up).  Detach the server leg; ps is
				 * released if the client leg is also done. */
				pending_auth_set_server(s, NULL);
				pending_auth_release(s);
			}
		}
		break;
	}

	case LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER: {
		struct pending_auth_state *ps = (struct pending_auth_state *)lws_wsi_user(wsi);
		/*
		 * Per the documented contract (lws-callbacks.h): `in` is a
		 * pointer to the producer's write-cursor variable (so *p is the
		 * current write position in the header scratch buffer), and `len`
		 * is the number of bytes remaining from *p to the end of that
		 * buffer (exclusive, already discounted by 12 for the CRLF CRLF
		 * terminator lws appends after we return).
		 */
		unsigned char **p = (unsigned char **)in;
		unsigned char *end = (*p) + len;
		char cl[16];

		if (!ps)
			break;

		/*
		 * Append the POST headers through the lws API, not by raw
		 * lws_snprintf into the buffer: the APPEND scratch buffer holds
		 * H1 text on h1 but HPACK on h2, so writing "Content-Type:..."
		 * as plain text would inject raw header bytes into the h2 HPACK
		 * block.  lws_add_http_header_by_token emits the correct bytes
		 * for whichever role we are.
		 */
		if (lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_CONTENT_TYPE,
				(unsigned char *)"application/x-www-form-urlencoded",
				33, p, end))
			return 1;

		lws_snprintf(cl, sizeof(cl), "%d", ps->payload_len);
		if (lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_CONTENT_LENGTH,
				(unsigned char *)cl, (int)strlen(cl), p, end))
			return 1;

		if (ps->client_ip[0] &&
		    lws_add_http_header_by_token(wsi, WSI_TOKEN_X_FORWARDED_FOR,
				(unsigned char *)ps->client_ip,
				(int)strlen(ps->client_ip), p, end))
			return 1;

		/*
		 * Arm the POST body write: the canonical pattern (see
		 * minimal-http-client-post / test-client.c) of setting body-pending
		 * and requesting WRITEABLE after appending Content-Type/Length.
		 */
		lws_client_http_body_pending(wsi, 1);
		lws_callback_on_writable(wsi);
		break;
	}

	case LWS_CALLBACK_CLIENT_HTTP_WRITEABLE: {
		struct pending_auth_state *ps = (struct pending_auth_state *)lws_wsi_user(wsi);
		size_t chunk;
		int n;

		if (!ps || ps->payload_pos >= ps->payload_len)
			break;

		chunk = (size_t)(ps->payload_len - ps->payload_pos);

		/*
		 * On the final body chunk, pair lws_client_http_body_pending(,0)
		 * with LWS_WRITE_HTTP_FINAL.  As minimal-http-client-post notes,
		 * this is "necessary to support H2, it means we will write no
		 * more on this stream" -- it puts END_STREAM on the last DATA
		 * frame so the server knows the request body is complete.
		 */
		lws_client_http_body_pending(wsi, 0);

		n = lws_write(wsi,
			      (unsigned char *)ps->payload + LWS_PRE +
			      ps->payload_pos,
			      chunk, LWS_WRITE_HTTP_FINAL);
		if (n < 0)
			return -1;
		ps->payload_pos += n;

		if (ps->payload_pos < ps->payload_len)
			lws_callback_on_writable(wsi);
		break;
	}

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP: {
		struct pending_auth_state *ps = (struct pending_auth_state *)lws_wsi_user(wsi);
		char buffer[4096];
		char *px = buffer + LWS_PRE;
		int plen = (int)sizeof(buffer) - LWS_PRE;

		if (!ps)
			break;

		/*
		 * For h1, response body delivery requires the callback to
		 * drain it itself (h2 delivers RECEIVE_CLIENT_HTTP_READ
		 * directly from its mux polling) -- the canonical pattern
		 * from minimal-http-client(-post).  Without this, over h1
		 * the /api/token response was never read: the pending auth
		 * hung until its 5min timeout and the user saw a dead
		 * /oauth/callback.
		 */
		if (lws_http_client_read(wsi, &px, &plen) < 0)
			return -1;
		break;
	}

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP_READ: {
		struct pending_auth_state *ps = (struct pending_auth_state *)lws_wsi_user(wsi);
		int m;

		if (!ps || !in || !len)
			break;

		m = lejp_parse(&ps->jctx, (const unsigned char *)in, (int)len);
		if (m < 0 && m != LEJP_CONTINUE) {
			if (!ps->fatal_error)
				ps->fatal_error = "Token JSON parsing failed";
		}
		break;
	}

	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP: {
		struct pending_auth_state *ps = (struct pending_auth_state *)lws_wsi_user(wsi);

		if (!ps)
			break;

		if (ps->wsi_server)
			lws_callback_on_writable(ps->wsi_server);
		/*
		 * The client leg is done; release ps if the server leg
		 * already finished too.  Clear the wsi's user pointer FIRST:
		 * COMPLETED and CLOSED can both fire on this wsi, and after
		 * the free here the later one would otherwise dereference
		 * freed ps (a latent use-after-free that only shows up when
		 * the token response is actually read, eg over h1).
		 */
		lws_set_wsi_user(wsi, NULL);
		ps->wsi_client = NULL;
		pending_auth_release(ps);
		break;
	}

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
	case LWS_CALLBACK_CLOSED_CLIENT_HTTP: {
		struct pending_auth_state *ps = (struct pending_auth_state *)lws_wsi_user(wsi);

		if (!ps)
			break;

		lws_set_wsi_user(wsi, NULL);

		/*
		 * CLIENT_CONNECTION_ERROR delivers a human-readable reason in
		 * (in, len); CLOSED_CLIENT_HTTP has in == NULL.  Logging the
		 * reason is the difference between guessing why the /api/token
		 * fetch failed and knowing -- lws sets cce strings like
		 * "bio_create failed", "error sending h2 preface",
		 * "first service failed", "Timed out waiting server reply",
		 * or a TLS error from the handshake.
		 */
		if (reason == LWS_CALLBACK_CLIENT_CONNECTION_ERROR && in && len)
			lwsl_wsi_notice(wsi, "%s: /api/token client connection "
					"failed: %.*s", __func__,
					(int)len, (const char *)in);
		else
			lwsl_wsi_notice(wsi, "%s: /api/token client connection "
					"closed", __func__);

		if (ps->wsi_server && !ps->token[0]) {
			// Failed, resume server to throw 500
			lws_callback_on_writable(ps->wsi_server);
		}
		/* The client leg is gone; release ps if the server leg already
		 * finished too (otherwise the server's later teardown will). */
		ps->wsi_client = NULL;
		pending_auth_release(ps);
		break;
	}

	case LWS_CALLBACK_PROTOCOL_DESTROY: {
		if (!vhd)
			break;

		lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
					   lws_dll2_get_head(&vhd->pending_auth_list)) {
			struct pending_auth_state *ps = lws_container_of(d, struct pending_auth_state, list);
			lws_dll2_remove(&ps->list);
			pending_auth_free(ps);
		} lws_end_foreach_dll_safe(d, d1);
		lws_pthread_mutex_destroy(&vhd->lock);
		break;
	}

	default:
		break;
	}

	return 0;
}

#define LWS_PLUGIN_PROTOCOL_LWS_OAUTH2_CLIENT \
	{ \
		"lws-oauth2-client", \
		callback_lws_oauth2_client, \
		0, \
		0, \
		0, NULL, 0 \
	}

#if !defined (LWS_PLUGIN_STATIC)

static const struct lws_protocols protocols[] = {
	LWS_PLUGIN_PROTOCOL_LWS_OAUTH2_CLIENT
};

LWS_VISIBLE const lws_plugin_protocol_t lws_oauth2_client = {
	.hdr = {
		.name = "OAuth2 Client",
		._class = "lws_protocol_plugin",
		.lws_build_hash = LWS_BUILD_HASH,
		.api_magic = LWS_PLUGIN_API_MAGIC,
		.priority = 0,
	},
	.protocols = protocols,
	.count_protocols = LWS_ARRAY_SIZE(protocols)
};
#endif
