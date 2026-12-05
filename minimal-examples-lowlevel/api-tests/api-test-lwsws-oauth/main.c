/*
 * lws api test: the delegated oauth login, against a real lwsws
 *
 * Written in 2025 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 *
 * The fixture (see CMakeLists.txt) is a real lwsws carrying both halves of the
 * delegated login: an auth vhost running lws-auth-server, and an app vhost
 * running lws-oauth2-client + lws-login + lws_login_client, with the app's
 * protected mount reached through an lws-login interceptor-path.  Both vhosts
 * offer h1, h2 and h3 on the same port numbers.
 *
 * Every scenario here can be told which transport to use, because the failure
 * this test exists for did not care what any request said, only how it was
 * framed: the identical exchange completed on h1 and lost its headers on h2 and
 * h3, and nothing in the stack logged anything about it.  A test that only ever
 * spoke h1 could not see it.
 *
 * Scenarios
 *
 *  bounce: fetch the protected mount with an empty jar and walk the handover.
 *          lws-login must bounce to the local BFF, and the BFF must answer with
 *          a PKCE redirect to the auth server carrying client_id, redirect_uri,
 *          state, code_challenge + S256 and service_name, plus the
 *          __Host-auth_oauth_state binding cookie that RFC 6749 s10.12 wants.
 *
 *  adminws: the auth server's admin console ws, opened by the seeded '*'
 *          holder logged in on the auth server itself.  It must refuse an
 *          upgrade from any Origin but its own, and once the account is
 *          demoted by an edit (which revokes its sessions the way a password
 *          reset does), close both the console that did it and an idle one,
 *          and refuse the old cookie.
 *
 *  uninit: the auth server's mount on two vhosts where the plugin has no
 *          per-vhost state (named with no options; init failed because the
 *          key cannot be saved).  Both must answer 503, and the process must
 *          still be serving the real auth vhost afterwards.
 *
 *  csrf:  a same-site sibling page tries to approve an attacker's device code
 *          for the victim logged in on the auth server: a POST naming a
 *          foreign Origin, and one double-submitting an auth_csrf cookie the
 *          sibling planted, must both be refused, and the auth server's own
 *          page must still approve.
 *
 *  xff:   behind a trusted reverse proxy, a client sending an overlong
 *          X-Forwarded-For must still be the one its strikes and ban land on,
 *          never the proxy, and one whose last element is not an address is
 *          refused.
 *
 *  ssoredir: /api/sso_exchange hands a logged-in session's token only for a
 *          registered app: "<app>/.lws-login-sso" names the app, but the
 *          suffix with more after it that climbs out of the app, or a uri
 *          too long to check whole, is refused.
 *
 *  device: /api/device_auth gives each host, an IPv4 address or IPv6 /64, only
 *          a few pending device codes, so one client asking over and over
 *          can't hold all of them and keep everyone else from pairing.
 *
 *  bans:  the bans an auth server finds in its db when it starts, put there
 *          by the preban fixture step before lwsws started: more of them than
 *          it keeps, several per-address rows of one IPv6 /64, and some that
 *          ran out.  It must keep only the ones that run longest, the /64's
 *          as one ban, and leave its db holding just those.
 *
 *  limits: the login limiter's strikes and ban land on an IPv6 client's whole
 *          /64, not one address of it, and wrong authenticator codes count
 *          against the account.  A completed login forgives its account's
 *          strikes but not its host's, and a right password without the
 *          authenticator code still costs the host a strike, unless a
 *          second step from the same host completes the login, even when
 *          several people's two-step logins from one host overlap.
 *
 *  rows:  one logged-in account asks for far more authorization codes and
 *          refresh sessions than the auth server keeps for an account: it
 *          keeps only the newest of each, reaps the account's expired rows
 *          as it issues more, and sweeps everyone's expired rows on a timer.
 *
 *  verify: the mailed registration link.  A GET of it, as a mail scanner
 *          makes, only asks for confirmation; the TOTP seed and backup codes
 *          come from the POST that page makes with the csrf double
 *          submit, once; the QR image of the seed is only served for a live
 *          registration that became the account.
 *
 *  cap:   a session renews itself at /api/sso_exchange, /api/status and
 *          /api/authorize + /api/token for as long as its max-session-secs
 *          since the login allows, every token carrying the login's
 *          auth_time, and not after, even to a client that keeps presenting
 *          every cookie it was ever given.  Against an auth vhost of its own
 *          with a max-session-secs of seconds.
 */

#include <libwebsockets.h>
#include <string.h>
#include <signal.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stdio.h>
#include <sqlite3.h>
#include <time.h>

static int	interrupted, bad = 1, port_auth, port_app, port_uninit,
		port_failinit, port_cap;
/*
 * An earlier keepalive connection closing ("peer closed while idle") delivers
 * CLOSED_CLIENT_HTTP while a later request is still waiting for its response.
 * Treating that as our own completion abandoned the request with nothing
 * parsed, which looked exactly like a transport fault on h1 and h2 while h3,
 * having no such idle close, passed.
 *
 * Filtering on the wsi is not the answer: on h2 and h3 the transaction arrives
 * on a mux child, not the wsi the connect handed back.  What separates them is
 * simpler -- a close belonging to a transaction of ours has a status by then,
 * and a stale idle close never does.
 */
static const char *server = "127.0.0.1", *alpn = "http/1.1",
		  *test = "bounce", *client_id = "", *service_name = "",
		  *db_path = NULL, *redirect_uris = "";

/*
 * Send a Host header as well as the authority the role composes.  A browser or
 * a reverse proxy may do this on h2 or h3 (RFC 9113 8.3.1 and RFC 9114 4.3.1
 * permit it when the two agree), and it is what caught a mirror of :authority into Host that appended
 * rather than replaced: the server then read the two joined with a comma and
 * composed an absolute URL naming "host,host".
 */
static int send_host_hdr;

/*
 * The seeded accounts.  Both are *verified*: a row in "users" is a verified
 * account, "registrations" being the table that holds ones still waiting on an
 * emailed link, so seeding straight into users is what skips the mail round
 * trip a test cannot do.
 *
 * One has no TOTP secret and one has, because the auth server skips the whole
 * second factor when the column is empty -- so the pair covers both the plain
 * password login and the authenticator path with one set of fixtures.
 */
#define SEED_USER		"apitest-user"
#define SEED_USER_TOTP		"apitest-totp-user"
/*
 * a second factor account only the limits scenario uses, since it leaves the
 * account's logins braked for the rest of the fixture's life
 */
#define SEED_USER_LIMIT		"apitest-limit-user"
#define SEED_UID_LIMIT		4
/*
 * a password-only account the limits scenario takes to the edge of its
 * account brake, to show a completed login forgives its strikes
 */
#define SEED_USER_CLEAR		"apitest-clear-user"
#define SEED_UID_CLEAR		5
/*
 * a second factor account with backup codes, which the limits scenario logs
 * in to with the two-step flow several times in a row: a TOTP code is good
 * for one login per 30 s step, a backup code needs no waiting
 */
#define SEED_USER_2FA		"apitest-2fa-user"
#define SEED_UID_2FA		6
static const char * const seed_backup_codes[] = {
	"314159", "271828", "161803", "141421", "173205"
};
/*
 * two more second factor accounts, with the same backup codes, so the limits
 * scenario can have three people's two-step logins from one host overlap
 */
#define SEED_USER_2FA2		"apitest-2fa-user2"
#define SEED_UID_2FA2		8
#define SEED_USER_2FA3		"apitest-2fa-user3"
#define SEED_UID_2FA3		9
/*
 * a password-only account the rows scenario logs in to and then asks for
 * codes and refresh sessions far beyond what the auth server keeps for one
 * account
 */
#define SEED_USER_ROWS		"apitest-rows-user"
#define SEED_UID_ROWS		7
/* the account the cap scenario logs in as, on the capped auth vhost */
#define SEED_USER_CAP		"apitest-cap-user"
#define SEED_UID_CAP		10
/* a uid no account has, whose expired rows only the periodic sweep can reap */
#define SEED_UID_GHOST		99
/* holds the '*' grant, for the admin console: only adminws uses it */
#define SEED_USER_ADMIN		"apitest-admin"
#define SEED_UID_ADMIN		3
#define SEED_PASSWORD		"apitest-password"
#define SEED_SALT		"0123456789abcdef0123456789abcdef"
/* base32, as the column holds it and as lws_b32_decode_string_len() wants */
#define SEED_TOTP_SECRET	"JBSWY3DPEHPK3PXP"

/*
 * Registrations waiting on their mailed link, for the verify scenario: one
 * live, and one expired for an account that exists (the seed recreates the
 * live one's state, since the db outlives a ctest run)
 */
#define VERIFY_USER		"apitest-verify"
#define VERIFY_HASH		"0123456789abcdef0123456789abcd01"
#define VERIFY_TOTP_SECRET	"KRSXG5CTMVRXEZLU"
#define VERIFY_HASH_EXPIRED	"0123456789abcdef0123456789abcd02"

/* what the exchange under way is collecting */
static char	loc[1024];		/* Location: of the last response */
static char	set_cookie[4096];	/* Set-Cookie(s) of the last response */
static char	body[8192];		/* body of the last response */
static size_t	body_len;
static unsigned int status;

struct lws_context *context;

/* ------------------------------------------------------------------ helpers */

/*
 * Report a failed expectation the way a ctest reader needs it: the scenario and
 * transport are in the test name, so the line only has to say which step and
 * what was wrong with it.
 */
static int
fail(const char *step, const char *fmt, ...) LWS_FORMAT(2);

static int
fail(const char *step, const char *fmt, ...)
{
	char s[512];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(s, sizeof(s), fmt, ap);
	va_end(ap);

	lwsl_err("FAIL: %s: %s\n", step, s);

	return 1;
}

/*
 * Is \p name present in the collected Set-Cookie headers?  Matched as a whole
 * cookie name so auth_session does not also answer for auth_session_x.
 */
static int
has_cookie(const char *name)
{
	size_t nl = strlen(name);
	const char *p = set_cookie;

	while ((p = strstr(p, name))) {
		if ((p == set_cookie || p[-1] == ' ' || p[-1] == ';') &&
		    p[nl] == '=')
			return 1;
		p += nl;
	}

	return 0;
}

/* does the query of the last Location: carry \p key ? */
static int
loc_has(const char *key)
{
	char nb[64];
	const char *q = strchr(loc, '?');

	if (!q)
		return 0;

	lws_snprintf(nb, sizeof(nb), "%s=", key);

	if (!strncmp(q + 1, nb, strlen(nb)))
		return 1;

	lws_snprintf(nb, sizeof(nb), "&%s=", key);

	return !!strstr(q, nb);
}

/* ---------------------------------------------------------------- cookie jar */

/*
 * One jar per vhost, not one jar.
 *
 * In the deployment the app and the auth server are on two registrable
 * domains, so neither ever sees the other's cookies; the BFF forwards the app
 * jar to the auth server explicitly and that is the only path between them.
 * Here both vhosts answer on one name at two ports, and cookies are keyed by
 * host and not by port, so a single jar would let the two servers' same-named
 * cookies overwrite each other -- modelling something that cannot happen and
 * hiding the thing that can.
 */

/*
 * JAR_DEVICE is a device's own client, which holds no browser cookies.
 * JAR_CAP is a browser of the capped auth vhost, on another port of the same
 * host: it gets a jar of its own so its session cookies can't overwrite the
 * main auth vhost's.
 */
enum { JAR_AUTH, JAR_APP, JAR_DEVICE, JAR_CAP, JAR_COUNT };

struct cookie {
	char		name[64];
	char		value[3072];
	char		domain[128];	/* "" when the cookie is host-only */
	char		dead;
};

#define COOKIES_MAX 12

static struct cookie	jar[JAR_COUNT][COOKIES_MAX];

#if (_LWS_ENABLED_LOGS & LLL_INFO)
static const char *jar_name[JAR_COUNT] = { "auth", "app", "device", "cap" };
#endif

static struct cookie *
jar_find(int j, const char *name, const char *domain)
{
	int n;

	for (n = 0; n < COOKIES_MAX; n++)
		if (jar[j][n].name[0] && !strcmp(jar[j][n].name, name) &&
		    !strcmp(jar[j][n].domain, domain ? domain : ""))
			return &jar[j][n];

	return NULL;
}

static struct cookie *
jar_slot(int j)
{
	int n;

	for (n = 0; n < COOKIES_MAX; n++)
		if (!jar[j][n].name[0])
			return &jar[j][n];

	return NULL;
}

/*
 * Take in one Set-Cookie value.  A cookie is identified by name *and* scope: a
 * Domain=-scoped one and a host-only one of the same name are two different
 * cookies that a browser stores side by side and sends both of, which is the
 * state that had the field picking a stale csrf over a live one.
 */
static void
jar_set(int j, const char *sc)
{
	char name[64], value[3072], domain[128] = "";
	const char *eq, *semi, *p;
	struct cookie *c;
	size_t n;
	long ma = -1;

	eq = strchr(sc, '=');
	if (!eq || (size_t)(eq - sc) >= sizeof(name))
		return;

	n = (size_t)(eq - sc);
	memcpy(name, sc, n);
	name[n] = '\0';

	semi = strchr(eq + 1, ';');
	n = semi ? (size_t)(semi - eq - 1) : strlen(eq + 1);
	if (n >= sizeof(value))
		n = sizeof(value) - 1;
	memcpy(value, eq + 1, n);
	value[n] = '\0';

	/* attributes we have to understand to model the jar honestly */

	p = semi;
	while (p) {
		while (*p == ';' || *p == ' ')
			p++;
		if (!strncasecmp(p, "Domain=", 7)) {
			const char *e = strchr(p, ';');
			size_t dl = e ? (size_t)(e - p - 7) : strlen(p + 7);

			if (dl >= sizeof(domain))
				dl = sizeof(domain) - 1;
			/* a leading dot is how it may be written; same scope */
			if (p[7] == '.') {
				memcpy(domain, p + 8, dl - 1);
				domain[dl - 1] = '\0';
			} else {
				memcpy(domain, p + 7, dl);
				domain[dl] = '\0';
			}
		}
		if (!strncasecmp(p, "Max-Age=", 8))
			ma = atol(p + 8);
		p = strchr(p, ';');
	}

	c = jar_find(j, name, domain);
	if (!c) {
		c = jar_slot(j);
		if (!c)
			return;
	}

	lws_strncpy(c->name, name, sizeof(c->name));
	lws_strncpy(c->value, value, sizeof(c->value));
	lws_strncpy(c->domain, domain, sizeof(c->domain));
	/* Max-Age=0 (or an empty value) is a deletion */
	c->dead = (char)(!ma || !value[0]);

	lwsl_info("jar[%s]: %s %s=%.16s...\n", jar_name[j],
		  c->dead ? "cleared" : (domain[0] ? "set (Domain)" :
					 "set (host-only)"), name, value);
}

/* absorb every Set-Cookie of the last response */
static void
jar_absorb(int j, const char *set_cookies)
{
	char one[3300];
	const char *p = set_cookies;

	/*
	 * lws_hdr_copy() joins several Set-Cookie headers (or the h2 / h3
	 * crumbs of them) with ';', which is also the attribute separator, so
	 * split on the boundary that actually distinguishes them: a ';'
	 * followed by something that looks like "name=" and is not one of the
	 * attributes.
	 */

	while (p && *p) {
		const char *q = p;
		size_t n;

		for (;;) {
			q = strchr(q, ';');
			if (!q)
				break;
			{
				const char *r = q + 1;

				while (*r == ' ')
					r++;
				if (strncasecmp(r, "Domain=", 7) &&
				    strncasecmp(r, "Path=", 5) &&
				    strncasecmp(r, "Max-Age=", 8) &&
				    strncasecmp(r, "Expires=", 8) &&
				    strncasecmp(r, "HttpOnly", 8) &&
				    strncasecmp(r, "Secure", 6) &&
				    strncasecmp(r, "SameSite=", 9) &&
				    strchr(r, '='))
					break;
			}
			q++;
		}

		n = q ? (size_t)(q - p) : strlen(p);
		if (n >= sizeof(one))
			n = sizeof(one) - 1;
		memcpy(one, p, n);
		one[n] = '\0';

		jar_set(j, one);

		p = q ? q + 1 : NULL;
		while (p && *p == ' ')
			p++;
	}
}

/* compose the Cookie header this jar would send */
static int
jar_header(int j, char *out, size_t out_len)
{
	int n, first = 1, m = 0;

	out[0] = '\0';

	for (n = 0; n < COOKIES_MAX; n++) {
		if (!jar[j][n].name[0] || jar[j][n].dead)
			continue;

		m += lws_snprintf(out + m, out_len - (size_t)m, "%s%s=%s",
				  first ? "" : "; ", jar[j][n].name,
				  jar[j][n].value);
		first = 0;
	}

	return m;
}

static const char *
jar_value(int j, const char *name)
{
	int n;

	for (n = 0; n < COOKIES_MAX; n++)
		if (jar[j][n].name[0] && !jar[j][n].dead &&
		    !strcmp(jar[j][n].name, name))
			return jar[j][n].value;

	return NULL;
}

/* how many live copies of \p name the jar holds, across scopes */
static int
jar_count(int j, const char *name)
{
	int n, c = 0;

	for (n = 0; n < COOKIES_MAX; n++)
		if (jar[j][n].name[0] && !jar[j][n].dead &&
		    !strcmp(jar[j][n].name, name))
			c++;

	return c;
}

/* ------------------------------------------------------------------ callback */

struct req_args {
	const char	*body;		/* NULL for a GET */
	size_t		body_len;
	size_t		body_pos;
	int		jar;
};

static struct req_args cur;
static char	hostport_cur[128];

/*
 * Each request's client wsi carries its own number as its opaque user data.
 * An earlier request's wsi can still be finishing while the next one runs, eg,
 * the rest of its body arriving or its h3 connection closing: what it says is
 * not about this request, and must not end it or stand in for its answer.
 */
static uintptr_t	req_seq;

static int
req_is_current(struct lws *wsi)
{
	return (uintptr_t)lws_get_opaque_user_data(wsi) == req_seq;
}

/*
 * The Origin the next request presents.  NULL leaves it to the client, which
 * sends https://<host> on h1 and nothing on h2 / h3; "" sends none on any
 * transport; anything else is sent as it is, on every transport, the way a
 * browser sends one on every POST.  req_full() resets it after each request.
 */
static const char *req_origin;

/*
 * Cookies the next request sends in front of the jar's own, for a cookie some
 * other host planted with a scope the browser orders first.  req_full()
 * resets it after each request.
 */
static const char *req_cookie_front;

/*
 * The X-Forwarded-For the next request carries, as a reverse proxy in front of
 * the auth server would send it.  req_full() resets it after each request.
 */
static const char *req_xff;

/*
 * How long the next request may take, when it is expected to get no answer at
 * all.  req_full() resets it after each request.
 */
static int req_deadline_secs;

static int
callback_http(struct lws *wsi, enum lws_callback_reasons reason,
	      void *user, void *in, size_t len)
{
	uint8_t buf[LWS_PRE + 4096], *start = &buf[LWS_PRE], *p = start;

	switch (reason) {
	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
	case LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER:
	case LWS_CALLBACK_CLIENT_HTTP_WRITEABLE:
	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP_READ:
	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:
	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		if (!req_is_current(wsi))
			/* a finished request's wsi still winding down */
			return lws_callback_http_dummy(wsi, reason, user, in,
						       len);
		break;
	default:
		break;
	}

	switch (reason) {

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_err("%s: connection error: %s\n", __func__,
			 in ? (char *)in : "(none)");
		interrupted = 1;
		break;

	case LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER:
		{
			unsigned char **pp = (unsigned char **)in,
				      *pend = (*pp) + len;
			char ck[4096];

			{
				int cl = 0;

				if (req_cookie_front)
					cl = lws_snprintf(ck, sizeof(ck),
							  "%s; ",
							  req_cookie_front);
				cl += jar_header(cur.jar, ck + cl,
						 sizeof(ck) - (size_t)cl);

				lwsl_wsi_info(wsi, "cookie header: %d bytes, "
					      "room %d", cl, (int)(pend - *pp));

				if (cl && lws_add_http_header_by_token(wsi,
						WSI_TOKEN_HTTP_COOKIE,
						(unsigned char *)ck, cl,
						pp, pend)) {
					lwsl_wsi_err(wsi, "cookie header would "
							  "not fit");
					return -1;
				}
			}

			if (send_host_hdr &&
			    lws_add_http_header_by_token(wsi, WSI_TOKEN_HOST,
					(unsigned char *)hostport_cur,
					(int)strlen(hostport_cur), pp, pend))
				return -1;

			if (req_xff &&
			    lws_add_http_header_by_token(wsi,
					WSI_TOKEN_X_FORWARDED_FOR,
					(unsigned char *)req_xff,
					(int)strlen(req_xff), pp, pend))
				return -1;

			if (req_origin && req_origin[0] &&
			    lws_add_http_header_by_token(wsi, WSI_TOKEN_ORIGIN,
					(unsigned char *)req_origin,
					(int)strlen(req_origin), pp, pend))
				return -1;

			if (cur.body) {
				char cl[24];

				if (lws_add_http_header_by_token(wsi,
						WSI_TOKEN_HTTP_CONTENT_TYPE,
						(unsigned char *)
						"application/x-www-form-urlencoded",
						33, pp, pend))
					return -1;

				lws_snprintf(cl, sizeof(cl), "%u",
					     (unsigned int)cur.body_len);

				if (lws_add_http_header_by_token(wsi,
						WSI_TOKEN_HTTP_CONTENT_LENGTH,
						(unsigned char *)cl,
						(int)strlen(cl), pp, pend))
					return -1;

				/*
				 * Without these the request goes out with no
				 * body at all and the peer closes on us: the
				 * canonical pattern is to declare the body
				 * pending here and ask for the writeable.  An
				 * empty body is complete already: declared
				 * pending, nothing would ever end it.
				 */
				if (cur.body_len) {
					lws_client_http_body_pending(wsi, 1);
					lws_callback_on_writable(wsi);
				}
			}
		}
		break;

	case LWS_CALLBACK_CLIENT_HTTP_WRITEABLE:
		if (!cur.body || cur.body_pos >= cur.body_len)
			break;
		{
			size_t n = cur.body_len - cur.body_pos;

			if (n > 1024)
				n = 1024;
			memcpy(p, cur.body + cur.body_pos, n);
			cur.body_pos += n;
			if (lws_write(wsi, start, n,
				      cur.body_pos == cur.body_len ?
					LWS_WRITE_HTTP_FINAL :
					LWS_WRITE_HTTP) != (int)n)
				return -1;

			if (cur.body_pos < cur.body_len)
				lws_callback_on_writable(wsi);
			else
				lws_client_http_body_pending(wsi, 0);
		}
		return 0;

	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
		status = (unsigned int)lws_http_client_http_response(wsi);

		loc[0] = set_cookie[0] = body[0] = '\0';
		body_len = 0;
		lws_hdr_copy(wsi, loc, sizeof(loc), WSI_TOKEN_HTTP_LOCATION);
		lws_hdr_copy(wsi, set_cookie, sizeof(set_cookie),
			     WSI_TOKEN_HTTP_SET_COOKIE);

		if (set_cookie[0])
			jar_absorb(cur.jar, set_cookie);

		lwsl_info("%s: %u, Location '%s'\n", __func__, status, loc);
		break;

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP_READ:
		if (body_len + len < sizeof(body) - 1) {
			memcpy(body + body_len, in, len);
			body_len += len;
			body[body_len] = '\0';
		}
		break;

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
		{
			char rb[1024 + LWS_PRE];
			char *px = rb + LWS_PRE;
			int lenx = sizeof(rb) - LWS_PRE;

			if (lws_http_client_read(wsi, &px, &lenx) < 0)
				return -1;
		}
		return 0;

	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:
		interrupted = 1;
		break;

	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		/* ours if this transaction got as far as a status */
		if (status)
			interrupted = 1;
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static int
callback_admin_ws(struct lws *wsi, enum lws_callback_reasons reason,
		  void *user, void *in, size_t len);

static const struct lws_protocols protocols[] = {
	{ "http", callback_http, 0, 0, 0, NULL, 0 },
	{ "admin-ws", callback_admin_ws, 0, 1024, 0, NULL, 0 },
	{ NULL, NULL, 0, 0, 0, NULL, 0 }
};

/*
 * One request, no redirect following: each hop of the flow is an assertion of
 * its own, so the test has to see every status and header itself.
 */
static int
req_issue(int which_jar, int port, const char *path, const char *req_body)
{
	struct lws_client_connect_info i;
	char hostport[128];

	memset(&i, 0, sizeof(i));
	memset(&cur, 0, sizeof(cur));

	/*
	 * The Host header has to carry the port, as a browser's would on a
	 * non-default one: both plugins compose absolute URLs of their own from
	 * it -- the BFF its redirect_uri, the auth server the RFC 9207 iss --
	 * and those have to name somewhere reachable.
	 */
	if (port == 443)
		lws_strncpy(hostport, server, sizeof(hostport));
	else
		lws_snprintf(hostport, sizeof(hostport), "%s:%d", server, port);

	lws_strncpy(hostport_cur, hostport, sizeof(hostport_cur));

	cur.jar		= which_jar;
	cur.body	= req_body;
	req_seq++;
	cur.body_len	= req_body ? strlen(req_body) : 0;

	i.context		= context;
	i.port			= port;
	i.address		= server;
	i.path			= path;
	i.host			= hostport;
	/* an Origin of our own choosing goes out from APPEND_HANDSHAKE_HEADER */
	i.origin		= req_origin ? NULL : hostport;
	i.method		= req_body ? "POST" : "GET";
	i.protocol		= protocols[0].name;
	i.opaque_user_data	= (void *)req_seq;
	i.alpn			= alpn;
	/*
	 * The fixture serves the build tree's test cert, which is not for this
	 * name and not signed by anything we trust: this test is about the
	 * login exchange, not about TLS.
	 */
	i.ssl_connection	= LCCSCF_USE_SSL |
				  LCCSCF_ALLOW_SELFSIGNED |
				  LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK |
				  LCCSCF_ALLOW_INSECURE |
				  LCCSCF_HTTP_NO_FOLLOW_REDIRECT;

	/* nothing of the last response may stand in for this one's */
	status = 0;
	interrupted = 0;
	loc[0] = set_cookie[0] = body[0] = '\0';
	body_len = 0;

	if (!lws_client_connect_via_info(&i))
		return 1;

	{
		lws_usec_t deadline = lws_now_usecs() +
				((req_deadline_secs ? req_deadline_secs : 20) *
				 LWS_US_PER_SEC);

		while (!interrupted && lws_service(context, 0) >= 0)
			if (lws_now_usecs() > deadline) {
				lwsl_err("%s: %s timed out with no completed "
					 "transaction\n", __func__, path);

				return 1;
			}
	}

	return 0;
}

/* a request, with whatever req_* overrides were set for it alone */
static int
req_full(int which_jar, int port, const char *path, const char *req_body)
{
	int r = req_issue(which_jar, port, path, req_body);

	req_origin = req_cookie_front = req_xff = NULL;
	req_deadline_secs = 0;

	return r;
}

/* the app vhost, which is what the old scenario only ever talked to */
static int
req(int port, const char *path)
{
	return req_full(port == port_auth ? JAR_AUTH : JAR_APP, port, path,
			NULL);
}

/* ------------------------------------------------------- credential helpers */

/*
 * PBKDF2-SHA-512, one block, exactly as the auth server computes it for
 * users.password_hash (plugins/protocol_lws_auth_server: pbkdf2_sha512()).
 * Seeding means reproducing it, so if the server's scheme ever changes this
 * test fails loudly rather than quietly seeding an account nothing can log
 * into.
 */
static int
seed_pbkdf2_sha512(const char *password, const char *salt, int iterations,
		   uint8_t *out_hash)
{
	uint8_t salt_block[256], u[64];
	struct lws_genhmac_ctx ctx;
	size_t salt_len = strlen(salt);
	int i, j;

	if (salt_len > sizeof(salt_block) - 4)
		return -1;

	memcpy(salt_block, salt, salt_len);
	salt_block[salt_len] = 0;
	salt_block[salt_len + 1] = 0;
	salt_block[salt_len + 2] = 0;
	salt_block[salt_len + 3] = 1;

	if (lws_genhmac_init(&ctx, LWS_GENHMAC_TYPE_SHA512,
			     (const uint8_t *)password, strlen(password)))
		return -1;
	if (lws_genhmac_update(&ctx, salt_block, salt_len + 4))
		return -1;
	if (lws_genhmac_destroy(&ctx, u))
		return -1;

	memcpy(out_hash, u, 64);

	for (i = 1; i < iterations; i++) {
		if (lws_genhmac_init(&ctx, LWS_GENHMAC_TYPE_SHA512,
				     (const uint8_t *)password,
				     strlen(password)))
			return -1;
		if (lws_genhmac_update(&ctx, u, 64))
			return -1;
		if (lws_genhmac_destroy(&ctx, u))
			return -1;
		for (j = 0; j < 64; j++)
			out_hash[j] ^= u[j];
	}

	return 0;
}

/* the hex form that goes in the column */
static int
seed_password_hash(const char *password, const char *salt, char *hex,
		   size_t hex_len)
{
	uint8_t hash[64];

	if (seed_pbkdf2_sha512(password, salt, 100000, hash))
		return -1;

	return lws_genhash_render(LWS_GENHASH_TYPE_SHA512, hash, hex, hex_len);
}

/*
 * RFC 6238 TOTP for \p secret_b32 at the current time, the same computation
 * the auth server verifies with.
 */
static int
totp_now(const char *secret_b32, uint32_t *code)
{
	uint8_t secret[64], t_bytes[8], hmac_result[LWS_GENHASH_LARGEST];
	struct lws_genhmac_ctx ctx;
	int secret_len, offset;

	secret_len = lws_b32_decode_string_len(secret_b32, -1, (char *)secret,
					       sizeof(secret));
	if (secret_len <= 0)
		return -1;

	lws_ser_wu64be(t_bytes, (uint64_t)time(NULL) / 30);

	if (lws_genhmac_init(&ctx, LWS_GENHMAC_TYPE_SHA1, secret,
			     (size_t)secret_len))
		return -1;
	if (lws_genhmac_update(&ctx, t_bytes, 8)) {
		lws_genhmac_destroy(&ctx, NULL);

		return -1;
	}
	if (lws_genhmac_destroy(&ctx, hmac_result))
		return -1;

	offset = hmac_result[19] & 0x0f;
	*code = (lws_ser_ru32be(&hmac_result[offset]) & 0x7fffffff) % 1000000;

	return 0;
}

/* ------------------------------------------------------------- the seeding */

static int
seed_exec(sqlite3 *db, const char *sql)
{
	char *err = NULL;

	if (sqlite3_exec(db, sql, NULL, NULL, &err) == SQLITE_OK)
		return 0;

	lwsl_err("%s: %s: %s\n", __func__, sql, err ? err : "?");
	if (err)
		sqlite3_free(err);

	return 1;
}

/*
 * lwsws binds its listen sockets as it creates the vhosts, but the auth server
 * plugin only creates its schema later, at PROTOCOL_INIT, and does it as a run
 * of separate write transactions.  So the port being up, which is all the
 * fixture start step waits for, does not mean the tables are there, and on
 * slow storage the schema is still being written, holding the db's write
 * lock, when this step starts.
 *
 * Give the connection a busy timeout so contention waits instead of failing
 * with "database is locked", and poll, up to a deadline inside the ctest
 * TIMEOUT, for every table the seed writes into to exist.
 */

#define SEED_SCHEMA_WAIT_S	45
#define SEED_BUSY_TIMEOUT_MS	10000
#define SEED_POLL_MS		100

static int
seed_wait_schema(sqlite3 *db)
{
	static const char *q = "SELECT count(*) FROM sqlite_master "
			       "WHERE type = 'table' AND name IN "
			       "('users', 'services', 'grants', "
			       "'oauth_clients')";
	lws_usec_t deadline = lws_now_usecs() +
			      (SEED_SCHEMA_WAIT_S * LWS_US_PER_SEC);
	sqlite3_stmt *stmt;
	int n, count;

	do {
		count = -1;
		if (sqlite3_prepare_v2(db, q, -1, &stmt, NULL) != SQLITE_OK) {
			lwsl_err("%s: %s\n", __func__, sqlite3_errmsg(db));

			return 1;
		}
		n = sqlite3_step(stmt);
		if (n == SQLITE_ROW)
			count = sqlite3_column_int(stmt, 0);
		sqlite3_finalize(stmt);

		if (count == 4)
			return 0;

		if (n != SQLITE_ROW && n != SQLITE_BUSY && n != SQLITE_LOCKED)
			lwsl_warn("%s: %s\n", __func__, sqlite3_errmsg(db));

		sqlite3_sleep(SEED_POLL_MS);
	} while (lws_now_usecs() < deadline);

	return 1;
}

/*
 * Put verified accounts, their service grant, and the oauth client straight
 * into the auth server's db.
 *
 * The schema is created by the plugin at vhost init, so this runs as a second
 * ctest fixture step once lwsws is listening: it only ever inserts, it never
 * defines, so a schema change shows up here as a failing insert rather than as
 * a test quietly running against a table of its own invention.
 */
static int
scenario_seed(void)
{
	static const int uids_2fa[] = {
		SEED_UID_2FA, SEED_UID_2FA2, SEED_UID_2FA3
	};
	char sql[1024], hex[LWS_GENHASH_LARGEST * 2 + 1];
	sqlite3 *db = NULL;
	int r = 1, n, m;

	if (!db_path)
		return fail("seed", "--db is required for the seed step");

	if (seed_password_hash(SEED_PASSWORD, SEED_SALT, hex, sizeof(hex)) < 0)
		return fail("seed", "unable to compute the password hash");

	if (sqlite3_open(db_path, &db) != SQLITE_OK)
		return fail("seed", "unable to open %s: %s", db_path,
			    sqlite3_errmsg(db));

	sqlite3_busy_timeout(db, SEED_BUSY_TIMEOUT_MS);

	/*
	 * The tables must be made by the plugin: if they never appear, lwsws
	 * has not got as far as initialising the auth server vhost, and
	 * seeding into a db we created ourselves would test nothing.
	 */
	if (seed_wait_schema(db)) {
		fail("seed", "the auth server's schema did not appear in %s "
			     "within %ds: lwsws has not initialised its vhost",
			     db_path, SEED_SCHEMA_WAIT_S);
		goto bail;
	}

	/*
	 * IMMEDIATE takes the write lock up front, so the busy timeout covers
	 * it: a deferred transaction that only finds the lock taken when its
	 * first insert tries to upgrade gets SQLITE_BUSY without waiting.
	 */
	if (seed_exec(db, "BEGIN IMMEDIATE"))
		goto bail;

	/* the service the interceptor's pmo asks for a grant on */

	lws_snprintf(sql, sizeof(sql),
		     "INSERT OR IGNORE INTO services(service_id, name) "
		     "VALUES (1, '%s')", service_name);
	if (seed_exec(db, sql))
		goto bail;

	/* a password-only account, and one with a second factor */

	lws_snprintf(sql, sizeof(sql),
		     "INSERT OR REPLACE INTO users(uid, username, "
		     "password_hash, salt, totp_secret, session_epoch, "
		     "totp_last) VALUES (1, '%s', '%s', '%s', '', 0, 0)",
		     SEED_USER, hex, SEED_SALT);
	if (seed_exec(db, sql))
		goto bail;

	lws_snprintf(sql, sizeof(sql),
		     "INSERT OR REPLACE INTO users(uid, username, "
		     "password_hash, salt, totp_secret, session_epoch, "
		     "totp_last) VALUES (2, '%s', '%s', '%s', '%s', 0, 0)",
		     SEED_USER_TOTP, hex, SEED_SALT, SEED_TOTP_SECRET);
	if (seed_exec(db, sql))
		goto bail;

	lws_snprintf(sql, sizeof(sql),
		     "INSERT OR REPLACE INTO users(uid, username, "
		     "password_hash, salt, totp_secret, session_epoch, "
		     "totp_last) VALUES (%d, '%s', '%s', '%s', '', 0, 0)",
		     SEED_UID_ADMIN, SEED_USER_ADMIN, hex, SEED_SALT);
	if (seed_exec(db, sql))
		goto bail;

	lws_snprintf(sql, sizeof(sql),
		     "INSERT OR REPLACE INTO users(uid, username, "
		     "password_hash, salt, totp_secret, session_epoch, "
		     "totp_last) VALUES (%d, '%s', '%s', '%s', '%s', 0, 0)",
		     SEED_UID_LIMIT, SEED_USER_LIMIT, hex, SEED_SALT,
		     SEED_TOTP_SECRET);
	if (seed_exec(db, sql))
		goto bail;

	lws_snprintf(sql, sizeof(sql),
		     "INSERT OR REPLACE INTO users(uid, username, "
		     "password_hash, salt, totp_secret, session_epoch, "
		     "totp_last) VALUES (%d, '%s', '%s', '%s', '', 0, 0)",
		     SEED_UID_CLEAR, SEED_USER_CLEAR, hex, SEED_SALT);
	if (seed_exec(db, sql))
		goto bail;

	lws_snprintf(sql, sizeof(sql),
		     "INSERT OR REPLACE INTO users(uid, username, "
		     "password_hash, salt, totp_secret, session_epoch, "
		     "totp_last) VALUES (%d, '%s', '%s', '%s', '%s', 0, 0)",
		     SEED_UID_2FA, SEED_USER_2FA, hex, SEED_SALT,
		     SEED_TOTP_SECRET);
	if (seed_exec(db, sql))
		goto bail;

	lws_snprintf(sql, sizeof(sql),
		     "INSERT OR REPLACE INTO users(uid, username, "
		     "password_hash, salt, totp_secret, session_epoch, "
		     "totp_last) VALUES (%d, '%s', '%s', '%s', '%s', 0, 0), "
		     "(%d, '%s', '%s', '%s', '%s', 0, 0)",
		     SEED_UID_2FA2, SEED_USER_2FA2, hex, SEED_SALT,
		     SEED_TOTP_SECRET,
		     SEED_UID_2FA3, SEED_USER_2FA3, hex, SEED_SALT,
		     SEED_TOTP_SECRET);
	if (seed_exec(db, sql))
		goto bail;

	lws_snprintf(sql, sizeof(sql),
		     "INSERT OR REPLACE INTO users(uid, username, "
		     "password_hash, salt, totp_secret, session_epoch, "
		     "totp_last) VALUES (%d, '%s', '%s', '%s', '', 0, 0), "
		     "(%d, '%s', '%s', '%s', '', 0, 0)",
		     SEED_UID_ROWS, SEED_USER_ROWS, hex, SEED_SALT,
		     SEED_UID_CAP, SEED_USER_CAP, hex, SEED_SALT);
	if (seed_exec(db, sql))
		goto bail;

	/* their backup codes, unused again whatever an earlier run spent */

	for (m = 0; m < (int)LWS_ARRAY_SIZE(uids_2fa); m++) {
		lws_snprintf(sql, sizeof(sql), "DELETE FROM backup_codes WHERE "
			     "uid = %d", uids_2fa[m]);
		if (seed_exec(db, sql))
			goto bail;

		for (n = 0; n < (int)LWS_ARRAY_SIZE(seed_backup_codes); n++) {
			lws_snprintf(sql, sizeof(sql), "INSERT INTO "
				     "backup_codes(code, uid, used) "
				     "VALUES ('%s', %d, 0)",
				     seed_backup_codes[n], uids_2fa[m]);
			if (seed_exec(db, sql))
				goto bail;
		}
	}

	/*
	 * The admin holds only '*'.  adminws demotes him, so put that back as
	 * it was whatever an earlier run of the fixture left
	 */

	lws_snprintf(sql, sizeof(sql), "DELETE FROM grants WHERE uid = %d",
		     SEED_UID_ADMIN);
	if (seed_exec(db, "INSERT OR IGNORE INTO services(name) VALUES ('*')") ||
	    seed_exec(db, sql))
		goto bail;

	lws_snprintf(sql, sizeof(sql),
		     "INSERT INTO grants(uid, service_id, grant_level) "
		     "VALUES (%d, (SELECT service_id FROM services WHERE "
		     "name = '*'), 2)", SEED_UID_ADMIN);
	if (seed_exec(db, sql))
		goto bail;

	/* both hold the service grant above min-grant-level */

	if (seed_exec(db, "INSERT OR REPLACE INTO "
			  "grants(uid, service_id, grant_level) "
			  "VALUES (1, 1, 2)") ||
	    seed_exec(db, "INSERT OR REPLACE INTO "
			  "grants(uid, service_id, grant_level) "
			  "VALUES (2, 1, 2)"))
		goto bail;

	/*
	 * The oauth client.  client_secret_hash is empty: this is a public
	 * PKCE client, which is what the BFF is.  redirect_uris is the
	 * comma-separated set auth_verify_redirect_uri() matches whole
	 * entries of.
	 */

	lws_snprintf(sql, sizeof(sql),
		     "INSERT OR REPLACE INTO oauth_clients(client_id, "
		     "client_secret_hash, redirect_uris, name) "
		     "VALUES ('%s', '', '%s', 'apitest')",
		     client_id, redirect_uris);
	if (seed_exec(db, sql))
		goto bail;

	if (seed_exec(db, "DELETE FROM backup_codes WHERE uid IN (SELECT uid "
			  "FROM users WHERE username = '" VERIFY_USER "')") ||
	    seed_exec(db, "DELETE FROM grants WHERE uid IN (SELECT uid "
			  "FROM users WHERE username = '" VERIFY_USER "')") ||
	    seed_exec(db, "DELETE FROM users WHERE username = '"
			  VERIFY_USER "'"))
		goto bail;

	lws_snprintf(sql, sizeof(sql),
		     "INSERT OR REPLACE INTO registrations(email, "
		     "password_hash, salt, totp_secret, verify_hash, expires) "
		     "VALUES ('%s', '%s', '%s', '%s', '%s', %llu), "
		     "('%s', '%s', '%s', '%s', '%s', 1)",
		     VERIFY_USER, hex, SEED_SALT, VERIFY_TOTP_SECRET,
		     VERIFY_HASH, (unsigned long long)time(NULL) + 3600,
		     SEED_USER, hex, SEED_SALT, VERIFY_TOTP_SECRET,
		     VERIFY_HASH_EXPIRED);
	if (seed_exec(db, sql))
		goto bail;

	if (seed_exec(db, "COMMIT"))
		goto bail;

	/*
	 * Prove the seeded secret is something the verifier's own algorithm can
	 * turn into a code, here rather than as a mystified 401 in a later
	 * login: a secret that is not valid base32 decodes to nothing and every
	 * code computed from it is simply wrong.
	 */
	{
		uint32_t code;

		if (totp_now(SEED_TOTP_SECRET, &code)) {
			fail("seed", "the seeded TOTP secret '%s' is not usable "
				     "base32", SEED_TOTP_SECRET);
			goto bail;
		}

		lwsl_info("seeded TOTP secret is live (code right now %06u)\n",
			  code);
	}

	lwsl_user("PASS: seed: %s (no totp) and %s (totp), grant on '%s', "
		  "client '%s'\n", SEED_USER, SEED_USER_TOTP, service_name,
		  client_id);

	r = 0;

bail:
	sqlite3_close(db);

	return r;
}

/* --------------------------------------------------------- little extractors */

/*
 * The value of \p key from a URL query, left exactly as it appeared.  Taking it
 * verbatim is deliberate: it goes straight back out in a urlencoded form body,
 * so re-coding it could only introduce a difference between what the BFF minted
 * and what the auth server is asked to match.
 */
static int
url_arg(const char *url, const char *key, char *out, size_t out_len)
{
	char nb[64];
	const char *q = strchr(url, '?'), *v, *e;

	out[0] = '\0';
	if (!q)
		return 1;

	lws_snprintf(nb, sizeof(nb), "%s=", key);

	if (!strncmp(q + 1, nb, strlen(nb)))
		v = q + 1 + strlen(nb);
	else {
		lws_snprintf(nb, sizeof(nb), "&%s=", key);
		v = strstr(q, nb);
		if (!v)
			return 1;
		v += strlen(nb);
	}

	e = strchr(v, '&');
	lws_strnncpy(out, v, e ? (size_t)(e - v) : strlen(v), out_len);

	return 0;
}

/* the string value of \p key from a flat JSON object, unescaping only "\/" */
static int
json_str(const char *json, const char *key, char *out, size_t out_len)
{
	char nb[64];
	const char *v;
	size_t m = 0;

	out[0] = '\0';

	lws_snprintf(nb, sizeof(nb), "\"%s\"", key);
	v = strstr(json, nb);
	if (!v)
		return 1;

	v = strchr(v + strlen(nb), ':');
	if (!v)
		return 1;
	v++;
	while (*v == ' ')
		v++;
	if (*v != '"')
		return 1;
	v++;

	while (*v && *v != '"' && m < out_len - 1) {
		if (v[0] == '\\' && v[1] == '/') {
			out[m++] = '/';
			v += 2;
			continue;
		}
		out[m++] = *v++;
	}
	out[m] = '\0';

	return 0;
}

/*
 * The registered redirect_uri has no port in it (the BFF composes it without
 * one), so the callback has to be issued against the app port by path.  Reduce
 * an absolute URL to its path + query.
 */
static const char *
url_path(const char *url)
{
	const char *p = strstr(url, "://");

	if (!p)
		return url;

	p = strchr(p + 3, '/');

	return p ? p : "/";
}

/*
 * The front half of the delegated login: the interceptor-guarded mount, the
 * widget's own view of whether anyone is logged in, and the BFF's PKCE handover
 * to the auth server.
 *
 * Note this deployment shape sets unauth-allow on the interceptor, so an
 * anonymous request is *not* bounced -- it is let through to the public view and
 * the page's widget decides what to render from /.lws-login-status.  Asserting a
 * 302 here would be asserting a different configuration than the one that runs.
 */
static int
scenario_bounce(void)
{
	char p[1024];

	/* (1) the guarded mount is reachable and, unauthenticated, public */

	if (req(port_app, "/sai/"))
		return fail("bounce", "unable to fetch the guarded mount");

	if (!status)
		return fail("bounce", "no parseable response to GET /sai/ "
				      "(the transport framed something the "
				      "client could not read)");

	if (status != 200)
		return fail("bounce", "GET /sai/ answered %u, wanted 200: "
				      "unauth-allow is set, so an anonymous "
				      "request is let through", status);

	if (!strstr(body, "APITEST-OAUTH-GATED-ORIGIN-REACHED"))
		return fail("bounce", "GET /sai/ did not return the origin "
				      "behind the interceptor (%zu bytes of "
				      "body)", body_len);

	/*
	 * (2) the widget's own probe.  This is the request a not-logged-in
	 * widget always makes, and the one that decides whether a user sees
	 * content or a Login button -- so "it says not logged in" has to be a
	 * thing the test can tell apart from "it did not answer".
	 */

	if (req(port_app, "/sai/.lws-login-status"))
		return fail("bounce", "unable to fetch the login status probe");

	if (!status)
		return fail("bounce", "no parseable response to the "
				      "/sai/.lws-login-status probe");

	if (status != 200)
		return fail("bounce", "/sai/.lws-login-status answered %u, "
				      "wanted 200", status);

	if (!body_len)
		return fail("bounce", "/sai/.lws-login-status returned an "
				      "empty body");

	lwsl_info("status probe said: %s\n", body);

	/*
	 * (3) pressing Login: the local BFF must answer with a PKCE redirect
	 * to the auth server, carrying the parameters that let the auth server
	 * enforce the grant before it renders a form, and binding the state to
	 * this user agent.
	 */

	if (req(port_app, "/oauth/login"))
		return fail("bounce", "unable to fetch the BFF login entry");

	if (!status)
		return fail("bounce", "no parseable response to /oauth/login");

	if (status != 302)
		return fail("bounce", "/oauth/login answered %u, wanted a 302 "
				      "to the auth server", status);

	if (!strstr(loc, "/api/authorize"))
		return fail("bounce", "/oauth/login redirected to '%s', wanted "
				      "the auth server's /api/authorize", loc);

	if (!loc_has("client_id"))
		return fail("bounce", "no client_id in '%s'", loc);
	if (!loc_has("redirect_uri"))
		return fail("bounce", "no redirect_uri in '%s'", loc);
	if (!loc_has("state"))
		return fail("bounce", "no state in '%s'", loc);
	if (!loc_has("code_challenge"))
		return fail("bounce", "no code_challenge in '%s'", loc);
	if (!strstr(loc, "code_challenge_method=S256"))
		return fail("bounce", "code_challenge_method is not S256 in "
				      "'%s'", loc);
	if (client_id[0] && !strstr(loc, client_id))
		return fail("bounce", "client_id in '%s' is not the configured "
				      "'%s'", loc, client_id);

	/*
	 * RFC 6749 s10.12: the state must be bound to the user agent, or a
	 * callback URL captured from an attacker's own authorize round trip
	 * can be handed to a victim.  That binding is this cookie -- and a
	 * Set-Cookie is exactly the kind of header that went missing on h2 and
	 * h3 while the body of the same response arrived intact.
	 */

	if (!has_cookie("__Host-auth_oauth_state"))
		return fail("bounce", "/oauth/login set no __Host-auth_oauth_state "
				      "binding cookie (Set-Cookie seen: '%s')",
				      set_cookie);

	(void)p;

	lwsl_user("PASS: bounce: guarded mount, status probe, and PKCE "
		  "handover to %s\n", loc);

	return 0;
}


/*
 * The credential half, end to end, and the point of the whole fixture: it is
 * the only path that makes the auth server mint a session, which is the
 * response carrying the large Set-Cookies, and the only one that makes the BFF
 * talk to the auth server server-to-server.
 */
static int
scenario_login(void)
{
	char p[1024], body_buf[2048], authorize[1024];
	char csrf[128], state[256], chal[256], ruri[512], redirect[768];

	/* (1) the BFF mints the state, the PKCE verifier, and its binding cookie */

	lws_snprintf(p, sizeof(p), "/oauth/login?service_name=%s", service_name);

	if (req_full(JAR_APP, port_app, p, NULL) || status != 302)
		return fail("login", "/oauth/login answered %u, wanted a 302 "
				     "to the auth server", status);

	lws_strncpy(authorize, loc, sizeof(authorize));

	if (url_arg(authorize, "state", state, sizeof(state)) ||
	    url_arg(authorize, "code_challenge", chal, sizeof(chal)) ||
	    url_arg(authorize, "redirect_uri", ruri, sizeof(ruri)))
		return fail("login", "the authorize redirect is missing a PKCE "
				     "parameter: '%s'", authorize);

	if (!jar_value(JAR_APP, "__Host-auth_oauth_state"))
		return fail("login", "no __Host-auth_oauth_state binding cookie in "
				     "the app jar after /oauth/login");

	/*
	 * (2) the auth server's own page state.  This is where the browser gets
	 * the __Host-auth_csrf cookie, and the csrf_token to submit with it:
	 * /api/login enforces the double-submit, so a test that skips this gets a 403 and
	 * learns nothing about the credentials.
	 */

	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) || status != 200)
		return fail("login", "/api/status answered %u, wanted 200",
			    status);

	if (json_str(body, "csrf_token", csrf, sizeof(csrf)) || !csrf[0])
		return fail("login", "no csrf_token in the /api/status body "
				     "'%s'", body);

	if (!jar_value(JAR_AUTH, "__Host-auth_csrf"))
		return fail("login", "/api/status set no __Host-auth_csrf "
				     "cookie, so the double-submit cannot be "
				     "satisfied");

	/*
	 * (3a) the same credentials with a redirect_uri the browser would
	 * resolve outside the registered /oauth/callback: dot-segments
	 * spelled with %2e (sent as %252e so the form decode leaves %2e),
	 * a '\' the browser reads as '/', and the registered path in another
	 * case.  Each must be refused before any code is minted for it.
	 */

	{
		static const char * const hostile[] = {
			"/../x", "/..", "/%252e%252e/x", "/.%252E/x",
			"/%252E./x", "/..%5Cx", "/..%252fx"
		};
		char bad[640], *cb;
		size_t n;

		for (n = 0; n <= LWS_ARRAY_SIZE(hostile); n++) {
			if (n < LWS_ARRAY_SIZE(hostile))
				lws_snprintf(bad, sizeof(bad), "%s%s", ruri,
					     hostile[n]);
			else {
				/* the path compares case-sensitively */
				lws_strncpy(bad, ruri, sizeof(bad));
				cb = strstr(bad, "callback");
				if (!cb)
					return fail("login", "no callback path "
						    "in redirect_uri '%s'", ruri);
				memcpy(cb, "CALLBACK", 8);
			}

			lws_snprintf(body_buf, sizeof(body_buf),
				     "username=%s&password=%s&csrf_token=%s"
				     "&client_id=%s&redirect_uri=%s&state=%s"
				     "&code_challenge=%s"
				     "&code_challenge_method=S256"
				     "&service_name=%s",
				     SEED_USER, SEED_PASSWORD, csrf, client_id,
				     bad, state, chal, service_name);

			if (req_full(JAR_AUTH, port_auth, "/api/login",
				     body_buf))
				return fail("login", "unable to POST /api/login");

			if (status != 400 || strstr(body, "code="))
				return fail("login", "/api/login answered %u "
					    "for redirect_uri '%s', wanted a "
					    "400: body '%s'", status, bad,
					    body);
		}

		lwsl_user("login: %d redirect_uris escaping the registered "
			  "path refused\n",
			  (int)LWS_ARRAY_SIZE(hostile) + 1);
	}

	/* (3) the credentials, with the BFF's PKCE parameters carried through */

	lws_snprintf(body_buf, sizeof(body_buf),
		     "username=%s&password=%s&csrf_token=%s"
		     "&client_id=%s&redirect_uri=%s&state=%s"
		     "&code_challenge=%s&code_challenge_method=S256"
		     "&service_name=%s",
		     SEED_USER, SEED_PASSWORD, csrf, client_id, ruri, state,
		     chal, service_name);

	if (req_full(JAR_AUTH, port_auth, "/api/login", body_buf))
		return fail("login", "unable to POST /api/login");

	if (status != 200)
		return fail("login", "/api/login answered %u for a seeded "
				     "verified account, body '%s'", status,
			    body);

	if (json_str(body, "redirect", redirect, sizeof(redirect)) ||
	    !strstr(redirect, "code="))
		return fail("login", "/api/login returned no authorization "
				     "code to redirect with: '%s'", body);

	/*
	 * (3b) now we have a session on the auth server, the same authorize
	 * request with no client_id.  A code is only for a client's own
	 * registered URI, and with no client there is none: it must be
	 * refused, not matched against every client's URIs and minted.
	 */

	{
		char path[1024], *q;

		lws_strncpy(path, url_path(authorize), sizeof(path));
		q = strchr(path, '?');
		if (q)
			*q = '\0';
		lws_snprintf(p, sizeof(p), "%s?client_id=&redirect_uri=%s"
			     "&response_type=code&state=%s&code_challenge=%s"
			     "&code_challenge_method=S256", path, ruri, state,
			     chal);

		if (req_full(JAR_AUTH, port_auth, p, NULL))
			return fail("login", "unable to GET %s", p);

		if (status != 400 || strstr(loc, "code=") ||
		    strstr(body, "code="))
			return fail("login", "authorize with no client_id "
				    "answered %u, wanted a 400: Location '%s'",
				    status, loc);

		lwsl_user("login: authorize with no client_id refused\n");
	}

	/*
	 * (4) the callback.  This is the hop that matters most: the BFF
	 * exchanges the code at the auth server's /api/token over its own
	 * server-to-server connection, and then plants the session cookies.
	 */

	if (req_full(JAR_APP, port_app, url_path(redirect), NULL))
		return fail("login", "unable to fetch the callback %s",
			    url_path(redirect));

	if (status != 302 && status != 303)
		return fail("login", "/oauth/callback answered %u, wanted a "
				     "redirect back to the app: body '%s'",
			    status, body);

	if (!jar_value(JAR_APP, "auth_session"))
		return fail("login", "/oauth/callback planted no auth_session "
				     "cookie (Set-Cookie seen: '%s')",
			    set_cookie);

	if (!jar_value(JAR_APP, "auth_refresh_session"))
		return fail("login", "/oauth/callback planted no "
				     "auth_refresh_session, so nothing can renew "
				     "the session later (Set-Cookie seen: '%s')",
			    set_cookie);

	if (!jar_value(JAR_APP, "auth_csrf"))
		return fail("login", "/oauth/callback planted no auth_csrf "
				     "sidecar for the refresh session");

	/*
	 * Each of those should exist once.  Two live copies of one name is the
	 * state that had the field submitting a stale csrf while forwarding a
	 * jar that held both.
	 */

	if (jar_count(JAR_APP, "auth_session") != 1 ||
	    jar_count(JAR_APP, "auth_csrf") != 1 ||
	    jar_count(JAR_APP, "auth_refresh_session") != 1)
		return fail("login", "the app jar holds duplicate scopes of a "
				     "session cookie: auth_session %d, "
				     "auth_csrf %d, auth_refresh_session %d",
			    jar_count(JAR_APP, "auth_session"),
			    jar_count(JAR_APP, "auth_csrf"),
			    jar_count(JAR_APP, "auth_refresh_session"));

	/* (5) and the widget now sees a session */

	if (req_full(JAR_APP, port_app, "/sai/.lws-login-status", NULL) ||
	    status != 200)
		return fail("login", "the status probe answered %u after a "
				     "successful login", status);

	if (!strstr(body, "\"logged_in\": 1") &&
	    !strstr(body, "\"logged_in\":1"))
		return fail("login", "the status probe still reports no "
				     "session after a successful login: '%s'",
			    body);

	/*
	 * (5b) and the widget's background renewal works against the real auth
	 * server: lws-login starts an exchange only for an auth_refresh_session
	 * in the shape the auth server mints (G-166), so this fences that the
	 * two agree on it
	 */

	if (req_full(JAR_APP, port_app, "/sai/.lws-login-refresh", "") ||
	    status != 200)
		return fail("login", "the background renewal answered %u after "
				     "a successful login: body '%s'", status,
			    body);

	if (!strstr(set_cookie, "auth_session="))
		return fail("login", "the background renewal planted no fresh "
				     "auth_session (Set-Cookie seen: '%s')",
			    set_cookie);

	/*
	 * (6) an sso_exchange that fails the CSRF double-submit must be refused
	 * with nothing else in the response.  Its refusal path used to jump
	 * past the initialisation of the cookie buffers it hands to the
	 * response headers, so it answered with Set-Cookie headers made of
	 * whatever the stack held: most likely the session cookies the login
	 * above just composed there (G-105).
	 */

	if (req_full(JAR_AUTH, port_auth, "/api/sso_exchange",
		     "redirect_uri=x") || status != 403)
		return fail("login", "an sso_exchange with no csrf_token "
				     "answered %u, wanted 403", status);

	if (set_cookie[0])
		return fail("login", "the refused sso_exchange still set a "
				     "cookie: '%s'", set_cookie);

	lwsl_user("PASS: login: %s authenticated, session planted, widget "
		  "agrees, background renewal works, refused sso_exchange "
		  "sets nothing\n", SEED_USER);

	return 0;
}


/*
 * A peer that sends Host as well as the authority.  The absolute URLs the app
 * composes from the request host must name one host, not two.
 */
static int
scenario_dualhost(void)
{
	char p[1024], ruri[512];

	send_host_hdr = 1;

	lws_snprintf(p, sizeof(p), "/oauth/login?service_name=%s", service_name);

	if (req_full(JAR_APP, port_app, p, NULL) || status != 302)
		return fail("dualhost", "/oauth/login answered %u, wanted a 302",
			    status);

	if (url_arg(loc, "redirect_uri", ruri, sizeof(ruri)))
		return fail("dualhost", "no redirect_uri in '%s'", loc);

	if (strchr(ruri, ',') || strstr(ruri, "%2C") || strstr(ruri, "%2c"))
		return fail("dualhost", "the composed redirect_uri names more "
					"than one host: '%s' -- Host and the "
					"authority were joined rather than one "
					"of them used", ruri);

	if (!strstr(ruri, "oauth%2Fcallback") && !strstr(ruri, "/oauth/callback"))
		return fail("dualhost", "the composed redirect_uri is not the "
					"callback: '%s'", ruri);

	lwsl_user("PASS: dualhost: redirect_uri is a single host: %s\n", ruri);

	return 0;
}

/*
 * The auth server's mount where the plugin never set itself up.  Before this
 * was guarded, the first request of any kind dereferenced the missing
 * per-vhost state and took down the whole lwsws, every vhost with it.
 */
static int
scenario_uninit(void)
{
	const int ports[] = { port_uninit, port_failinit };
	size_t n;

	for (n = 0; n < LWS_ARRAY_SIZE(ports); n++) {
		if (req_full(JAR_AUTH, ports[n], "/api/status", NULL))
			return fail("uninit", "no response from the "
					"uninitialized auth vhost on port %d",
					ports[n]);
		if (status != HTTP_STATUS_SERVICE_UNAVAILABLE)
			return fail("uninit", "the uninitialized auth vhost on "
					"port %d answered %u, wanted 503",
					ports[n], status);
	}

	/* ... and the process, with every other vhost, is still up */

	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != HTTP_STATUS_OK)
		return fail("uninit", "the configured auth vhost answered %u "
				      "afterwards, wanted 200", status);

	lwsl_user("PASS: uninit: 503 from both, auth vhost still serving\n");

	return 0;
}

/* ----------------------------------------------------------- admin console */

/*
 * The auth server's admin console is a ws on its api mount, subprotocol
 * "lws-auth-server", authorised by the auth_session cookie it planted at
 * login.  Each socket we open keeps its state in one of these, found from
 * the wsi by its opaque user data.
 */

struct aws {
	struct lws	*wsi;
	const char	*tx;		/* to send when writeable, or NULL */
	char		origin[160];
	int		established;
	int		refused;
	int		closed;
	int		list_replies;
	unsigned int	close_code;	/* the peer's close status, if any */
	/*
	 * set by this socket's own events only: the shared "interrupted" is
	 * also set by the http client's idle keepalive closes
	 */
	int		event;
};

static int
callback_admin_ws(struct lws *wsi, enum lws_callback_reasons reason,
		  void *user, void *in, size_t len)
{
	struct aws *a = (struct aws *)lws_get_opaque_user_data(wsi);
	uint8_t buf[LWS_PRE + 256];
	char first[64];
	size_t n;

	if (!a)
		return 0;

	switch (reason) {

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_user("%s: upgrade refused / failed: %s\n", __func__,
			  in ? (char *)in : "(none)");
		a->refused = 1;
		a->event = 1;
		break;

	case LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER:
		{
			unsigned char **pp = (unsigned char **)in,
				      *pend = (*pp) + len;
			char ck[4096];
			int cl = jar_header(JAR_AUTH, ck, sizeof(ck));

			if (cl && lws_add_http_header_by_token(wsi,
					WSI_TOKEN_HTTP_COOKIE,
					(unsigned char *)ck, cl, pp, pend))
				return -1;
		}
		break;

	case LWS_CALLBACK_CLIENT_ESTABLISHED:
		a->established = 1;
		a->event = 1;
		break;

	case LWS_CALLBACK_CLIENT_WRITEABLE:
		if (!a->tx)
			break;
		n = strlen(a->tx);
		if (n > sizeof(buf) - LWS_PRE)
			return -1;
		memcpy(buf + LWS_PRE, a->tx, n);
		a->tx = NULL;
		if (lws_write(wsi, buf + LWS_PRE, n, LWS_WRITE_TEXT) != (int)n)
			return -1;
		break;

	case LWS_CALLBACK_CLIENT_RECEIVE:
		/* only the start of a message says what it is */
		if (!lws_is_first_fragment(wsi))
			break;
		n = len < sizeof(first) - 1 ? len : sizeof(first) - 1;
		memcpy(first, in, n);
		first[n] = '\0';
		if (strstr(first, "\"op\":\"list_reply\"")) {
			a->list_replies++;
			a->event = 1;
		}
		break;

	case LWS_CALLBACK_WS_PEER_INITIATED_CLOSE:
		if (len >= 2)
			a->close_code = (unsigned int)
				((((const uint8_t *)in)[0] << 8) |
				 ((const uint8_t *)in)[1]);
		break;

	case LWS_CALLBACK_CLIENT_CLOSED:
		a->closed = 1;
		a->event = 1;
		a->wsi = NULL;
		lws_set_opaque_user_data(wsi, NULL);
		break;

	default:
		break;
	}

	return 0;
}

/*
 * Run the loop until \p a flags an event, or give up.  The caller clears
 * a->event before starting whatever it waits for, so an event that already
 * happened (a socket the server closed while we looked at another) counts.
 */
static int
aws_wait(struct aws *a)
{
	lws_usec_t deadline = lws_now_usecs() + (15 * LWS_US_PER_SEC);

	while (!a->event && lws_service(context, 0) >= 0)
		if (lws_now_usecs() > deadline)
			return 1;

	return 0;
}

/*
 * Open a console ws presenting \p origin, which is the authority part only:
 * the client composes "https://" + it into the Origin header.  0 if it came
 * up, else 1 (a->refused says if it was refused rather than unanswered).
 */
static int
aws_open(struct aws *a, const char *origin)
{
	struct lws_client_connect_info i;
	char hostport[128];

	memset(a, 0, sizeof(*a));
	lws_strncpy(a->origin, origin, sizeof(a->origin));
	lws_snprintf(hostport, sizeof(hostport), "%s:%d", server, port_auth);

	memset(&i, 0, sizeof(i));
	i.context		= context;
	i.port			= port_auth;
	i.address		= server;
	i.path			= "/api";
	i.host			= hostport;
	i.origin		= a->origin;
	i.protocol		= "lws-auth-server";
	i.local_protocol_name	= "admin-ws";
	i.alpn			= "http/1.1";
	i.opaque_user_data	= a;
	i.pwsi			= &a->wsi;
	i.ssl_connection	= LCCSCF_USE_SSL |
				  LCCSCF_ALLOW_SELFSIGNED |
				  LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK |
				  LCCSCF_ALLOW_INSECURE;

	if (!lws_client_connect_via_info(&i)) {
		a->refused = 1;
		return 1;
	}

	/* it comes up, or it is refused: either way, an answer */
	if (aws_wait(a)) {
		lwsl_err("%s: no answer to the upgrade\n", __func__);
		return 1;
	}

	return !a->established;
}

/*
 * Send one op; 0 if a list_reply came back, 1 if the socket closed instead,
 * 2 if nothing happened
 */
static int
aws_op(struct aws *a, const char *msg)
{
	int replies = a->list_replies;

	if (!a->wsi)
		return 1;

	a->tx = msg;
	a->event = 0;
	lws_callback_on_writable(a->wsi);

	if (aws_wait(a))
		return 2;

	return a->list_replies > replies ? 0 : 1;
}

/* log the seeded admin in on the auth server, for its auth_session cookie */
static int
admin_login(void)
{
	char csrf[128], b[512];

	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != 200 ||
	    json_str(body, "csrf_token", csrf, sizeof(csrf)) || !csrf[0])
		return fail("adminws", "/api/status answered %u with no csrf",
			    status);

	lws_snprintf(b, sizeof(b), "username=%s&password=%s&csrf_token=%s",
		     SEED_USER_ADMIN, SEED_PASSWORD, csrf);

	if (req_full(JAR_AUTH, port_auth, "/api/login", b) || status != 200)
		return fail("adminws", "/api/login answered %u for the seeded "
				       "admin: '%s'", status, body);

	if (!jar_value(JAR_AUTH, "auth_session"))
		return fail("adminws", "the auth server planted no "
				       "auth_session cookie at login");

	return 0;
}

static int
scenario_adminws(void)
{
	char origin[160], op[256];
	struct aws a, b;

	/* as the console page served from this vhost would send it */
	lws_snprintf(origin, sizeof(origin), "%s:%d", server, port_auth);

	if (admin_login())
		return 1;

	/* (1) a page on any other origin gets no console */

	if (!aws_open(&a, "elsewhere.invalid") || !a.refused)
		return fail("adminws", "the console did not refuse a foreign "
				       "Origin");

	/* (2) our own origin does, twice over, and both work */

	if (aws_open(&a, origin) || aws_open(&b, origin))
		return fail("adminws", "the console refused the admin from "
				       "its own origin");

	if (aws_op(&a, "{\"op\":\"list\"}") || aws_op(&b, "{\"op\":\"list\"}"))
		return fail("adminws", "no list_reply on a live console");

	/*
	 * (3) demote ourselves from console a: the edit moves the account's
	 * session epoch on, as a password reset does, and removes '*'.  The
	 * socket that did it closes instead of answering, and so does b,
	 * which sends nothing: the server has to find it and close it
	 */

	lws_snprintf(op, sizeof(op), "{\"op\":\"edit\",\"uid\":%d,"
		     "\"grants\":\"%s:1\"}", SEED_UID_ADMIN, service_name);
	b.event = 0;
	if (aws_op(&a, op) != 1 || !a.closed)
		return fail("adminws", "the console of a demoted admin stayed "
				       "open");

	if (aws_wait(&b) || !b.closed)
		return fail("adminws", "an idle console of the demoted admin "
				       "stayed open");

	if (a.close_code != LWS_CLOSE_STATUS_POLICY_VIOLATION ||
	    b.close_code != LWS_CLOSE_STATUS_POLICY_VIOLATION)
		return fail("adminws", "the consoles closed with %u / %u, "
				       "wanted %u", a.close_code, b.close_code,
			    LWS_CLOSE_STATUS_POLICY_VIOLATION);

	/* (4) and his cookie, minted when he held '*', opens nothing now */

	if (!aws_open(&a, origin) || !a.refused)
		return fail("adminws", "a token minted before the demotion "
				       "was not refused the console");

	lwsl_user("PASS: adminws: foreign Origin refused, a demotion closes "
		  "the console that did it and an idle one\n");

	return 0;
}

/*
 * The auth vhost names an error-document-404, so lws_return_http_status()
 * answers a 404 with a redirect to it
 */
static int
not_found(void)
{
	return status == 404 || (status == 302 && strstr(loc, "404"));
}

/*
 * verify: the mailed registration link, which mail gateways and "safe link"
 * scanners GET before the user sees it.  The GET must only ask for
 * confirmation; what creates the account and shows the second factor is the
 * page's POST, which carries the csrf double submit and works once.
 */
static int
scenario_verify(void)
{
	static const char * const tok = "name=\"csrf_token\" value=\"";
	char path[128], form[128], csrf[33];
	const char *v;
	int n;

	lws_snprintf(path, sizeof(path), "/api/verify?h=%s", VERIFY_HASH);

	/* (1) the scanner's GETs: a confirmation page, and nothing consumed */
	for (n = 0; n < 2; n++) {
		if (req_full(JAR_AUTH, port_auth, path, NULL) || status != 200)
			return fail("verify", "GET %s answered %u, wanted the "
				    "confirmation page", path, status);
		if (!strstr(body, "action=\"verify\"") ||
		    strstr(body, VERIFY_TOTP_SECRET) ||
		    strstr(body, "backup-code"))
			return fail("verify", "GET %s did more than ask for "
				    "confirmation: '%s'", path, body);
	}

	/* the page's token, whose cookie the first GET planted in the jar */
	v = strstr(body, tok);
	if (!v || !jar_value(JAR_AUTH, "__Host-auth_csrf"))
		return fail("verify", "the confirmation page carries no "
			    "csrf_token, or set no __Host-auth_csrf cookie: "
			    "'%s'",
			    body);
	lws_strnncpy(csrf, v + strlen(tok), 32, sizeof(csrf));

	/* (2) the seed is no image before the registration is the account */
	lws_snprintf(path, sizeof(path), "/api/totp_svg?h=%s", VERIFY_HASH);
	if (req_full(JAR_AUTH, port_auth, path, NULL) || !not_found())
		return fail("verify", "unconfirmed %s answered %u, wanted a 404",
			    path, status);

	/* (3) the confirming POST without the double submit */
	lws_snprintf(form, sizeof(form), "h=%s", VERIFY_HASH);
	if (req_full(JAR_AUTH, port_auth, "/api/verify", form) ||
	    status != 403)
		return fail("verify", "POST /api/verify without csrf_token "
			    "answered %u, wanted 403", status);

	/* (4) as the page makes it: the account, the seed and the codes */
	lws_snprintf(form, sizeof(form), "h=%s&csrf_token=%s", VERIFY_HASH,
		     csrf);
	if (req_full(JAR_AUTH, port_auth, "/api/verify", form) ||
	    status != 200 || !strstr(body, VERIFY_TOTP_SECRET) ||
	    !strstr(body, "backup-code"))
		return fail("verify", "the confirming POST answered %u, "
			    "wanted the seed and backup codes: '%s'", status,
			    body);

	/* (5) once only */
	if (req_full(JAR_AUTH, port_auth, "/api/verify", form) ||
	    status != 400)
		return fail("verify", "a replayed confirming POST answered "
			    "%u, wanted 400", status);

	/* (6) the image of the seed, for the page that showed it, once */
	if (req_full(JAR_AUTH, port_auth, path, NULL) || status != 200 ||
	    !strstr(body, "<svg"))
		return fail("verify", "%s answered %u after confirmation, "
			    "wanted the QR image", path, status);
	if (req_full(JAR_AUTH, port_auth, path, NULL) || !not_found())
		return fail("verify", "%s answered %u a second time, wanted "
			    "404", path, status);

	/* (7) an expired registration gives nothing, even for an account */
	lws_snprintf(path, sizeof(path), "/api/totp_svg?h=%s",
		     VERIFY_HASH_EXPIRED);
	if (req_full(JAR_AUTH, port_auth, path, NULL) || !not_found())
		return fail("verify", "expired %s answered %u, wanted a 404",
			    path, status);
	lws_snprintf(path, sizeof(path), "/api/verify?h=%s",
		     VERIFY_HASH_EXPIRED);
	if (req_full(JAR_AUTH, port_auth, path, NULL) || status != 400)
		return fail("verify", "expired %s answered %u, wanted 400",
			    path, status);

	lwsl_user("PASS: verify: GET only asks, the POST confirms once, the "
		  "QR follows it and expiry\n");

	return 0;
}

/*
 * csrf: a page on a same-site sibling host of the auth server, with a victim
 * logged in there, tries to approve the attacker's device code (G-106).
 *
 * SameSite=Lax does not stop it: a sibling is same-site, so its form POST
 * carries the victim's session cookie.  Two things must each refuse it: the
 * Origin the browser names the sibling page by, and the csrf double submit,
 * whose cookie a sibling can no longer plant in front of the real one now that
 * it is __Host- prefixed.  And the real page must still get through.
 */
static int
scenario_csrf(void)
{
	char csrf[128], b[512], own[160], sibling[160], planted[96],
	     dev_code[96], user_code[32], csrf_sc[512];
	const char *sc;

	lws_snprintf(own, sizeof(own), "https://%s:%d", server, port_auth);
	lws_snprintf(sibling, sizeof(sibling), "https://sibling.%s:%d", server,
		     port_auth);

	/* (1) the victim's page on the auth server, and their session */

	req_origin = own;
	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != 200 ||
	    json_str(body, "csrf_token", csrf, sizeof(csrf)) || !csrf[0])
		return fail("csrf", "/api/status answered %u with no csrf",
			    status);

	/* checked in (5): the refusals are what we want to see first */
	lws_strncpy(csrf_sc, set_cookie, sizeof(csrf_sc));

	lws_snprintf(b, sizeof(b), "username=%s&password=%s&csrf_token=%s",
		     SEED_USER, SEED_PASSWORD, csrf);
	req_origin = own;
	if (req_full(JAR_AUTH, port_auth, "/api/login", b) || status != 200 ||
	    !jar_value(JAR_AUTH, "auth_session"))
		return fail("csrf", "/api/login from the auth server's own "
			    "page answered %u: '%s'", status, body);

	/*
	 * (2) the attacker's device asks for a code, as a device does: a
	 * server-side client, so no Origin at all
	 */

	req_origin = "";
	if (req_full(JAR_DEVICE, port_auth, "/api/device_auth", "x=1") ||
	    status != 200 ||
	    json_str(body, "device_code", dev_code, sizeof(dev_code)) ||
	    json_str(body, "user_code", user_code, sizeof(user_code)))
		return fail("csrf", "/api/device_auth with no Origin answered "
			    "%u: '%s'", status, body);

	/*
	 * (3) the sibling page's POST.  It even has the real token: the
	 * Origin alone must refuse it
	 */

	lws_snprintf(b, sizeof(b), "user_code=%s&csrf_token=%s", user_code,
		     csrf);
	req_origin = sibling;
	if (req_full(JAR_AUTH, port_auth, "/api/device_approve", b) ||
	    status != 403)
		return fail("csrf", "device_approve from Origin %s answered "
			    "%u, wanted 403: '%s'", sibling, status, body);

	req_origin = "null";
	if (req_full(JAR_AUTH, port_auth, "/api/device_approve", b) ||
	    status != 403)
		return fail("csrf", "device_approve from Origin null answered "
			    "%u, wanted 403", status);

	/*
	 * (4) the sibling's cookie toss: auth_csrf=K planted with
	 * Domain=<parent> and a longer Path, so the browser sends it first,
	 * and the form submits K.  Sent with no Origin, so that only the
	 * double submit stands in the way
	 */

	lws_snprintf(planted, sizeof(planted),
		     "auth_csrf=%s", "0123456789abcdef0123456789abcdef");
	lws_snprintf(b, sizeof(b), "user_code=%s&csrf_token=%s", user_code,
		     "0123456789abcdef0123456789abcdef");
	req_origin = "";
	req_cookie_front = planted;
	if (req_full(JAR_AUTH, port_auth, "/api/device_approve", b) ||
	    status != 403)
		return fail("csrf", "device_approve with a planted auth_csrf "
			    "answered %u, wanted 403: '%s'", status, body);

	/* (5) and so the attacker's device is still waiting */

	lws_snprintf(b, sizeof(b), "device_code=%s", dev_code);
	req_origin = "";
	if (req_full(JAR_DEVICE, port_auth, "/api/device_token", b) ||
	    !strstr(body, "authorization_pending"))
		return fail("csrf", "after the refused approvals the device "
			    "token poll answered %u: '%s'", status, body);

	/*
	 * The token cookie must be one only this host can set: __Host-, so
	 * Secure, Path=/ and no Domain
	 */
	lws_strncpy(set_cookie, csrf_sc, sizeof(set_cookie));
	sc = strstr(set_cookie, "__Host-auth_csrf=");
	if (!sc || !strstr(sc, "Path=/") || !strstr(sc, "Secure") ||
	    strstr(set_cookie, "Domain=") || has_cookie("auth_csrf"))
		return fail("csrf", "/api/status csrf cookie is not a host-only "
			    "__Host-auth_csrf: '%s'", set_cookie);

	/* (6) the auth server's own device page does get through */

	lws_snprintf(b, sizeof(b), "user_code=%s&csrf_token=%s", user_code,
		     csrf);
	req_origin = own;
	if (req_full(JAR_AUTH, port_auth, "/api/device_approve", b) ||
	    status != 200)
		return fail("csrf", "device_approve from the auth server's own "
			    "page answered %u: '%s'", status, body);

	lws_snprintf(b, sizeof(b), "device_code=%s", dev_code);
	req_origin = "";
	if (req_full(JAR_DEVICE, port_auth, "/api/device_token", b) ||
	    status != 200 || !strstr(body, "access_token"))
		return fail("csrf", "after approval the device token poll "
			    "answered %u: '%s'", status, body);

	lwsl_user("PASS: csrf: a sibling Origin and a planted auth_csrf are "
		  "both refused, the auth server's own page approves\n");

	return 0;
}

/* the "strikes" the auth server's /api/status reports for whoever asked */
static int
status_strikes(void)
{
	const char *p = strstr(body, "\"strikes\":");

	return p ? atoi(p + 10) : -1;
}

/*
 * xff: the auth vhost trusts loopback as a reverse proxy, as its README
 * suggests for a proxy on the same host, so its strikes and bans key on the
 * last X-Forwarded-For element.  The client controls everything before that
 * element, including its length (G-111).
 *
 * A header long enough that it used to be unreadable had the limiter fall back
 * to the proxy's own address, loopback, which is never struck: the client was
 * exempt from every per-address limit.  It must be keyed on the forwarded
 * client however long the header is, while the proxy's own address stays
 * clean; and a last element that is no address must be refused, not keyed on
 * the proxy either.
 */
static int
scenario_xff(void)
{
	char client[48], xff[1024];
	uint8_t r[2];
	int n, m = 0;

	/*
	 * The db and the server's strike and ban lists outlive a run, so each
	 * run is a client nobody has been yet, from the benchmarking range
	 */
	lws_get_random(context, r, sizeof(r));
	lws_snprintf(client, sizeof(client), "198.18.%u.%u", r[0],
		     (unsigned int)(r[1] | 1));

	/* what the client sent, with the trusted proxy's element appended */
	for (n = 0; n < 60; n++)
		m += lws_snprintf(xff + m, sizeof(xff) - (size_t)m,
				  "10.%d.0.1, ", n);
	lws_snprintf(xff + m, sizeof(xff) - (size_t)m, "%s", client);
	lwsl_user("xff: %d-byte X-Forwarded-For for %s\n", (int)strlen(xff),
		  client);

	/* (1) the forwarded client starts clean */

	req_xff = xff;
	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != 200 || status_strikes())
		return fail("xff", "/api/status for %s answered %u with "
			    "strikes %d, wanted 200 and none", client, status,
			    status_strikes());

	/* (2) four failed double submits from it */

	for (n = 0; n < 4; n++) {
		req_xff = xff;
		if (req_full(JAR_AUTH, port_auth, "/api/login", "x=1") ||
		    status != 403)
			return fail("xff", "a login with no csrf_token answered "
				    "%u, wanted 403", status);
	}

	/* (3) are its strikes, not loopback's */

	req_xff = xff;
	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != 200 || status_strikes() != 4)
		return fail("xff", "after four failures through the proxy, "
			    "%s has %d strikes, wanted 4", client,
			    status_strikes());

	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != 200 || status_strikes())
		return fail("xff", "the proxy's own address has %d strikes, "
			    "wanted none", status_strikes());

	/* (4) the fifth bans the forwarded client, and only it */

	req_xff = xff;
	if (req_full(JAR_AUTH, port_auth, "/api/login", "x=1") ||
	    status != 403)
		return fail("xff", "the fifth failed login answered %u, wanted "
			    "403", status);

	/* a ban drops the request unanswered, so this needn't wait long */
	req_xff = xff;
	req_deadline_secs = 3;
	if (!req_full(JAR_AUTH, port_auth, "/api/status", NULL) && status)
		return fail("xff", "banned %s still got an answer %u", client,
			    status);

	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != 200)
		return fail("xff", "with %s banned, the proxy's own requests "
			    "answered %u, wanted 200", client, status);

	/* (5) a forwarded address that is no address is refused */

	req_xff = "192.0.2.1, not-an-address";
	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != 400)
		return fail("xff", "a last X-Forwarded-For element that is not "
			    "an address answered %u, wanted 400", status);

	lwsl_user("PASS: xff: a long X-Forwarded-For keys and bans the "
		  "forwarded client, never the proxy\n");

	return 0;
}

/*
 * limits: what the login limiter keys on, and what it counts (G-108).
 *
 * An IPv6 host commands its whole /64, so a strike per address meant a host
 * starting again with none from a fresh address every attempt: the strikes and
 * the ban must land on the /64.  And once a password is known, the second
 * factor is what is guessed, from however many hosts: those failures must
 * count against the account too.
 *
 * A completed login forgives only its account's strikes, not its host's, or a
 * host holding any account resets its own brake between guesses (G-137).  And
 * every login that spent a password hash without completing costs its host a
 * strike, including a right password without the authenticator code, or one
 * host knowing one password could spend the whole hashing budget and keep
 * everyone else's logins refused (G-138).  But a first step waiting for its
 * second does not count until it has waited too long, and the second step
 * completing the login from the same host settles it, or a few second factor
 * logins from one host or /64 within the decay time brake and then ban it
 * (G-223), even more so when they overlap (G-652).
 */
static int
limits_login(const char *from, const char *user, const char *pass,
	     const char *csrf)
{
	char b[512];

	lws_snprintf(b, sizeof(b), "username=%s&password=%s&csrf_token=%s",
		     user, pass, csrf);
	req_xff = from;

	return req_full(JAR_AUTH, port_auth, "/api/login", b);
}

static int
limits_strikes(const char *from)
{
	req_xff = from;
	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != 200)
		return -1;

	return status_strikes();
}

/*
 * ssoredir: what /api/sso_exchange takes as the app to hand a session to
 * (VULN-020)
 */

static int
sso_exchange_for(const char *own, const char *csrf, const char *ruri)
{
	char enc[1536], b[2048];

	lws_urlencode(enc, ruri, (int)sizeof(enc));
	lws_snprintf(b, sizeof(b), "redirect_uri=%s&csrf_token=%s", enc, csrf);
	req_origin = own;

	return req_full(JAR_AUTH, port_auth, "/api/sso_exchange", b);
}

static int
scenario_ssoredir(void)
{
	char own[160], csrf[128], b[512], app[256], ruri[1024];
	static const char * const refused[] = {
		"/.lws-login-sso/../../elsewhere",
		"/.lws-login-sso/%2e%2e/%2e%2e/elsewhere",
	};
	size_t n;

	lws_snprintf(own, sizeof(own), "https://%s:%d", server, port_auth);
	/* the BFF's registered callback */
	lws_snprintf(app, sizeof(app), "https://%s:%d/oauth/callback", server,
		     port_app);

	/* (1) a session on the auth server */

	req_origin = own;
	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != 200 ||
	    json_str(body, "csrf_token", csrf, sizeof(csrf)) || !csrf[0])
		return fail("ssoredir", "/api/status answered %u with no csrf",
			    status);

	lws_snprintf(b, sizeof(b), "username=%s&password=%s&csrf_token=%s",
		     SEED_USER, SEED_PASSWORD, csrf);
	req_origin = own;
	if (req_full(JAR_AUTH, port_auth, "/api/login", b) || status != 200)
		return fail("ssoredir", "/api/login answered %u", status);

	/* (2) the registered app, and its lws-login SSO landing */

	if (sso_exchange_for(own, csrf, app) || status != 200 ||
	    !strstr(body, "\"token\""))
		return fail("ssoredir", "sso_exchange for %s answered %u",
			    app, status);

	lws_snprintf(ruri, sizeof(ruri), "%s/.lws-login-sso", app);
	if (sso_exchange_for(own, csrf, ruri) || status != 200)
		return fail("ssoredir", "sso_exchange for %s answered %u",
			    ruri, status);

	/*
	 * (3) the landing with more after it that climbs out of the app.  A
	 * path under the app is still the app's, as for any redirect_uri
	 */

	for (n = 0; n < LWS_ARRAY_SIZE(refused); n++) {
		lws_snprintf(ruri, sizeof(ruri), "%s%s", app, refused[n]);
		if (sso_exchange_for(own, csrf, ruri) || status != 400)
			return fail("ssoredir", "sso_exchange for %s answered "
				    "%u, wanted 400", ruri, status);
	}

	/* (4) one too long to check whole, though it starts right */

	n = (size_t)lws_snprintf(ruri, sizeof(ruri), "%s/", app);
	while (n < 600)
		ruri[n++] = 'x';
	lws_strncpy(ruri + n, "/../../elsewhere", sizeof(ruri) - n);
	if (sso_exchange_for(own, csrf, ruri) || status != 400)
		return fail("ssoredir", "sso_exchange for a %d-byte uri "
			    "answered %u, wanted 400", (int)strlen(ruri),
			    status);

	lwsl_user("PASS: ssoredir: the registered app and its SSO landing get "
		  "the token, the landing with more after it, or a uri too long "
		  "to check, do not\n");

	return 0;
}

/*
 * device: one host's share of the pending device codes (VULN-021).  The
 * device asks with no Origin, as a server-side client does
 */

#define DEVICE_CODES_PER_HOST 4 /* the auth server's share for a host */

static int
device_auth_from(const char *from, char *dev_code, size_t len)
{
	req_xff = from;
	req_origin = "";
	if (req_full(JAR_DEVICE, port_auth, "/api/device_auth", "x=1"))
		return 1;

	if (status == 200 && dev_code &&
	    json_str(body, "device_code", dev_code, len))
		return 1;

	return 0;
}

static int
scenario_device(void)
{
	char pfx[48], other[48], from[64], dev_code[96], b[160];
	uint8_t r[4];
	int n;

	/* a fresh /64 each run, since the codes outlive it */

	lws_get_random(context, r, sizeof(r));
	lws_snprintf(pfx, sizeof(pfx), "2001:db8:%x:%x::",
		     (r[0] << 8) | r[1], (r[2] << 8) | r[3]);
	lws_snprintf(other, sizeof(other), "2001:db8:%x:%x::1",
		     (r[0] << 8) | r[1], ((r[2] << 8) | r[3]) ^ 1);

	/* (1) the host's share, each from a different address of the /64 */

	for (n = 1; n <= DEVICE_CODES_PER_HOST; n++) {
		lws_snprintf(from, sizeof(from), "%s%d", pfx, n);
		if (device_auth_from(from, dev_code, sizeof(dev_code)) ||
		    status != 200)
			return fail("device", "device_auth %d from %s answered "
				    "%u: '%s'", n, from, status, body);
	}

	/* (2) and no more for anywhere in it */

	lws_snprintf(from, sizeof(from), "%s%d", pfx, n);
	if (device_auth_from(from, NULL, 0) || status != 503 ||
	    !strstr(body, "slow_down"))
		return fail("device", "device_auth %d from %s answered %u, "
			    "wanted 503 slow_down: '%s'", n, from, status,
			    body);

	/* (3) the codes it has are still good */

	lws_snprintf(b, sizeof(b), "device_code=%s", dev_code);
	req_xff = from;
	req_origin = "";
	if (req_full(JAR_DEVICE, port_auth, "/api/device_token", b) ||
	    !strstr(body, "authorization_pending"))
		return fail("device", "a pending code's token poll answered "
			    "%u: '%s'", status, body);

	/* (4) another host still gets one */

	if (device_auth_from(other, NULL, 0) || status != 200)
		return fail("device", "device_auth from %s in the neighbouring "
			    "/64 answered %u: '%s'", other, status, body);

	lwsl_user("PASS: device: a /64 gets %d pending device codes, the next "
		  "/64 still gets one\n", DEVICE_CODES_PER_HOST);

	return 0;
}

/*
 * preban, a fixture step before lwsws starts, and bans, which looks at what
 * the auth server made of them.  The bans table is as an older auth server
 * left it, with more live bans than AUTH_SERVER_MAX_BANS, and bans on single
 * addresses of one IPv6 /64, from before bans were per /64.
 */

#define PREBAN_V4		600	/* 100.64.<i / 256>.<i % 256> */
#define PREBAN_KEPT		512	/* AUTH_SERVER_MAX_BANS */
#define PREBAN_V6_PFX		"2001:db8:ffff:1::"
#define PREBAN_V6		4	/* PREBAN_V6_PFX<1..4> */
#define PREBAN_EXPIRED		5	/* 100.65.0.<1..5> */
/* the live bans are one too many for PREBAN_KEPT, the /64 being one */
#define PREBAN_DROPPED		(PREBAN_V4 + 1 - PREBAN_KEPT)

static int
db_count(sqlite3 *db, const char *sql)
{
	sqlite3_stmt *stmt;
	int n = -1;

	if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return -1;
	if (sqlite3_step(stmt) == SQLITE_ROW)
		n = sqlite3_column_int(stmt, 0);
	sqlite3_finalize(stmt);

	return n;
}

static int
scenario_preban(void)
{
	sqlite3_int64 now = (sqlite3_int64)time(NULL), until;
	char ip[64];
	sqlite3_stmt *stmt;
	sqlite3 *db = NULL;
	int n, r = 1;

	if (!db_path)
		return fail("preban", "--db is required");

	if (sqlite3_open(db_path, &db) != SQLITE_OK) {
		fail("preban", "unable to open %s: %s", db_path,
		     sqlite3_errmsg(db));
		goto bail;
	}

	/* the auth server's bans table, as it is made */
	if (sqlite3_exec(db, "CREATE TABLE IF NOT EXISTS bans ("
			     "ip TEXT UNIQUE PRIMARY KEY, "
			     "banned_until INTEGER);"
			     "BEGIN", NULL, NULL, NULL) != SQLITE_OK ||
	    sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO bans (ip, "
			       "banned_until) VALUES (?, ?)", -1, &stmt,
			       NULL) != SQLITE_OK) {
		fail("preban", "%s", sqlite3_errmsg(db));
		goto bail;
	}

	for (n = 0; n < PREBAN_V4 + PREBAN_V6 + PREBAN_EXPIRED; n++) {
		if (n < PREBAN_V4) {
			/* the later, the longer it runs */
			lws_snprintf(ip, sizeof(ip), "100.64.%d.%d", n / 256,
				     n % 256);
			until = now + 3600 + n;
		} else if (n < PREBAN_V4 + PREBAN_V6) {
			/* longer than any, even one made while we run */
			lws_snprintf(ip, sizeof(ip), PREBAN_V6_PFX "%d",
				     n - PREBAN_V4 + 1);
			until = now + 48 * 3600 - n;
		} else {
			lws_snprintf(ip, sizeof(ip), "100.65.0.%d",
				     n - PREBAN_V4 - PREBAN_V6 + 1);
			until = now - 10;
		}

		sqlite3_bind_text(stmt, 1, ip, -1, SQLITE_TRANSIENT);
		sqlite3_bind_int64(stmt, 2, until);
		if (sqlite3_step(stmt) != SQLITE_DONE) {
			fail("preban", "%s", sqlite3_errmsg(db));
			sqlite3_finalize(stmt);
			goto bail;
		}
		sqlite3_reset(stmt);
	}
	sqlite3_finalize(stmt);

	if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
		fail("preban", "%s", sqlite3_errmsg(db));
		goto bail;
	}

	lwsl_user("PASS: preban: %d live and %d expired bans planted\n",
		  PREBAN_V4 + PREBAN_V6, PREBAN_EXPIRED);
	r = 0;

bail:
	sqlite3_close(db);

	return r;
}

static int
scenario_bans(void)
{
	char sql[256], from[64];
	sqlite3 *db = NULL;
	int n, r = 1;

	if (!db_path)
		return fail("bans", "--db is required");

	if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) !=
								SQLITE_OK) {
		fail("bans", "unable to open %s: %s", db_path,
		     sqlite3_errmsg(db));
		goto bail;
	}
	sqlite3_busy_timeout(db, SEED_BUSY_TIMEOUT_MS);

	/*
	 * (1) the db holds no more than the auth server keeps, and nothing
	 * that ran out.  Other scenarios' bans may have pushed out more of
	 * the planted ones since, but never added to the total
	 */

	n = db_count(db, "SELECT COUNT(*) FROM bans");
	if (n < 1 || n > PREBAN_KEPT) {
		fail("bans", "the db holds %d bans, wanted 1 to %d", n,
		     PREBAN_KEPT);
		goto bail;
	}

	lws_snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM bans WHERE "
		     "banned_until <= %llu", (unsigned long long)time(NULL));
	if ((n = db_count(db, sql))) {
		fail("bans", "the db still holds %d bans that ran out", n);
		goto bail;
	}

	/* (2) the planted bans that run shortest made room for the rest */

	lws_snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM bans WHERE ip "
		     "IN ('100.64.0.0', '100.64.0.%d')", PREBAN_DROPPED - 1);
	if ((n = db_count(db, sql))) {
		fail("bans", "%d of the shortest planted bans are still there",
		     n);
		goto bail;
	}

	/* (3) the /64's per-address bans are now one, on the /64 */

	if (db_count(db, "SELECT COUNT(*) FROM bans WHERE ip LIKE '"
			 PREBAN_V6_PFX "%' AND ip NOT LIKE '%/64'") ||
	    db_count(db, "SELECT COUNT(*) FROM bans WHERE ip LIKE "
			 "'2001:db8:ffff:1:%/64'") != 1) {
		fail("bans", "the planted /64 is not exactly one ban on it");
		goto bail;
	}

	/* (4) and it holds: any address in the /64 is dropped unanswered */

	lws_snprintf(from, sizeof(from), PREBAN_V6_PFX "99");
	req_xff = from;
	req_deadline_secs = 3;
	if (!req_full(JAR_AUTH, port_auth, "/api/status", NULL) && status) {
		fail("bans", "%s in the banned /64 got an answer %u", from,
		     status);
		goto bail;
	}

	/* (5) while one of the bans let go of is answered again */

	req_xff = "100.64.0.0";
	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != 200) {
		fail("bans", "100.64.0.0, whose ban made room, answered %u",
		     status);
		goto bail;
	}

	lwsl_user("PASS: bans: the auth server kept the %d longest bans it "
		  "found, the /64 as one, and its db holds only those\n",
		  PREBAN_KEPT);
	r = 0;

bail:
	sqlite3_close(db);

	return r;
}

static int
scenario_limits(void)
{
	static const char * const users_2fa[] = {
		SEED_USER_2FA, SEED_USER_2FA2, SEED_USER_2FA3
	};
	char pfx[48], other[48], xff[96], csrf[128], b[512], host[48],
	     host2[48], host3[48], host4[48], nobody[48];
	uint32_t code, wrong;
	uint8_t r[4];
	int n;

	/*
	 * (1) one host's /64, a fresh one each run since bans outlive it,
	 * through the trusted proxy, a new address for every request
	 */

	lws_get_random(context, r, sizeof(r));
	lws_snprintf(pfx, sizeof(pfx), "2001:db8:%x:%x::",
		     (r[0] << 8) | r[1], (r[2] << 8) | r[3]);
	lws_snprintf(other, sizeof(other), "2001:db8:%x:%x::1",
		     (r[0] << 8) | r[1], ((r[2] << 8) | r[3]) ^ 1);

	lws_snprintf(xff, sizeof(xff), "%s1", pfx);
	req_xff = xff;
	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != 200 || status_strikes())
		return fail("limits", "/api/status for %s answered %u with "
			    "strikes %d, wanted 200 and none", xff, status,
			    status_strikes());

	for (n = 2; n < 6; n++) {
		lws_snprintf(xff, sizeof(xff), "%s%d", pfx, n);
		req_xff = xff;
		if (req_full(JAR_AUTH, port_auth, "/api/login", "x=1") ||
		    status != 403)
			return fail("limits", "a login with no csrf_token from "
				    "%s answered %u, wanted 403", xff, status);
	}

	lws_snprintf(xff, sizeof(xff), "%s6", pfx);
	req_xff = xff;
	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != 200 || status_strikes() != 4)
		return fail("limits", "after four failures from four addresses "
			    "of %s/64, a fifth has %d strikes, wanted 4", pfx,
			    status_strikes());

	lws_snprintf(xff, sizeof(xff), "%s7", pfx);
	req_xff = xff;
	if (req_full(JAR_AUTH, port_auth, "/api/login", "x=1") ||
	    status != 403)
		return fail("limits", "the fifth failed login answered %u, "
			    "wanted 403", status);

	/* a ban drops the request unanswered, so this needn't wait long */
	lws_snprintf(xff, sizeof(xff), "%s8", pfx);
	req_xff = xff;
	req_deadline_secs = 3;
	if (!req_full(JAR_AUTH, port_auth, "/api/status", NULL) && status)
		return fail("limits", "%s in the banned /64 still got an answer "
			    "%u", xff, status);

	req_xff = other;
	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != 200 || status_strikes())
		return fail("limits", "%s in the neighbouring /64 answered %u "
			    "with %d strikes, wanted 200 and none", other,
			    status, status_strikes());

	/*
	 * (2) the second factor.  From loopback, which is never struck
	 * itself, so only the account's count can stop it: eight wrong codes
	 * after the right password, and then the right code is too late
	 */

	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != 200 ||
	    json_str(body, "csrf_token", csrf, sizeof(csrf)) || !csrf[0])
		return fail("limits", "/api/status answered %u with no csrf",
			    status);

	if (totp_now(SEED_TOTP_SECRET, &code))
		return fail("limits", "unable to compute the TOTP code");
	wrong = (code + 500000) % 1000000;

	for (n = 0; n < 8; n++) {
		lws_snprintf(b, sizeof(b), "username=%s&password=%s"
			     "&csrf_token=%s&totp=%06u", SEED_USER_LIMIT,
			     SEED_PASSWORD, csrf, (unsigned int)wrong);
		if (req_full(JAR_AUTH, port_auth, "/api/login", b) ||
		    status != 401)
			return fail("limits", "wrong authenticator code %d "
				    "answered %u, wanted 401: '%s'", n, status,
				    body);
	}

	if (totp_now(SEED_TOTP_SECRET, &code))
		return fail("limits", "unable to compute the TOTP code");
	lws_snprintf(b, sizeof(b), "username=%s&password=%s&csrf_token=%s"
		     "&totp=%06u", SEED_USER_LIMIT, SEED_PASSWORD, csrf,
		     (unsigned int)code);
	if (req_full(JAR_AUTH, port_auth, "/api/login", b) || status != 503)
		return fail("limits", "after eight wrong authenticator codes "
			    "the right one answered %u, wanted 503: '%s'",
			    status, body);

	/*
	 * (3) a completed login keeps its host's strikes (G-137).  A fresh
	 * IPv4 host each run, from the benchmarking range: one failure for a
	 * name that is no account, then a right login, and the strike stays
	 */

	lws_get_random(context, r, sizeof(r));
	lws_snprintf(host, sizeof(host), "198.18.%u.%u", r[0],
		     (unsigned int)(r[1] | 1));
	lws_snprintf(host2, sizeof(host2), "198.19.%u.%u", r[2],
		     (unsigned int)(r[3] | 1));
	/* even where host2 is odd, so never the same host */
	lws_snprintf(host3, sizeof(host3), "198.19.%u.%u", r[1],
		     (unsigned int)(r[0] & 0xfe));
	/* and the other half of the benchmarking range for host4 */
	lws_snprintf(host4, sizeof(host4), "198.18.%u.%u", r[3],
		     (unsigned int)(r[2] & 0xfe));
	lws_snprintf(nobody, sizeof(nobody), "apitest-nobody-%02x%02x%02x%02x",
		     r[0], r[1], r[2], r[3]);

	if (limits_strikes(host))
		return fail("limits", "%s starts with %d strikes, wanted none",
			    host, status_strikes());

	if (limits_login(host, nobody, SEED_PASSWORD, csrf) || status != 401)
		return fail("limits", "a login as %s from %s answered %u, "
			    "wanted 401: '%s'", nobody, host, status, body);

	if (limits_login(host, SEED_USER_CLEAR, SEED_PASSWORD, csrf) ||
	    status != 200)
		return fail("limits", "a right login from %s answered %u, "
			    "wanted 200: '%s'", host, status, body);

	n = limits_strikes(host);
	if (n != 1)
		return fail("limits", "after a failure and a right login, %s "
			    "has %d strikes, wanted the failure's 1", host, n);

	/*
	 * ... but it does forgive its account's.  From loopback, never struck
	 * itself: seven wrong passwords, a right login, one more wrong one,
	 * and the account is not braked, since the count started again
	 */

	for (n = 0; n < 7; n++)
		if (limits_login(NULL, SEED_USER_CLEAR, "wrong-password",
				 csrf) || status != 401)
			return fail("limits", "wrong password %d answered %u, "
				    "wanted 401: '%s'", n, status, body);

	if (limits_login(NULL, SEED_USER_CLEAR, SEED_PASSWORD, csrf) ||
	    status != 200)
		return fail("limits", "after seven wrong passwords the right "
			    "one answered %u, wanted 200: '%s'", status, body);

	if (limits_login(NULL, SEED_USER_CLEAR, "wrong-password", csrf) ||
	    status != 401)
		return fail("limits", "a wrong password after the right login "
			    "answered %u, wanted 401: '%s'", status, body);

	if (limits_login(NULL, SEED_USER_CLEAR, SEED_PASSWORD, csrf) ||
	    status != 200)
		return fail("limits", "a completed login did not forgive the "
			    "account's strikes: the right password answered "
			    "%u, wanted 200: '%s'", status, body);

	/*
	 * (4) a right password without the authenticator code spent a
	 * password hash, so it costs the host a strike (G-138): after three
	 * the host is braked before any more hashing
	 */

	for (n = 0; n < 3; n++)
		if (limits_login(host2, SEED_USER_TOTP, SEED_PASSWORD, csrf) ||
		    status != 401 || !strstr(body, "Authenticator Code"))
			return fail("limits", "right password without the code "
				    "%d from %s answered %u, wanted 401 asking "
				    "for the code: '%s'", n, host2, status,
				    body);

	n = limits_strikes(host2);
	if (n != 3)
		return fail("limits", "after three logins without the code, %s "
			    "has %d strikes, wanted 3", host2, n);

	if (limits_login(host2, SEED_USER_TOTP, SEED_PASSWORD, csrf) ||
	    status != 503)
		return fail("limits", "a fourth login without the code from %s "
			    "answered %u, wanted 503: '%s'", host2, status,
			    body);

	/*
	 * (5) ... but a second step completing the login gives that strike
	 * back (G-223): four two-step logins in a row from one fresh host, as
	 * the stock UI makes them (the password, then the password with the
	 * code), all complete and leave no strike.  The second steps take
	 * backup codes, since a TOTP code is good for one login per 30 s.
	 */

	if (limits_strikes(host3))
		return fail("limits", "%s starts with %d strikes, wanted none",
			    host3, status_strikes());

	for (n = 0; n < 4; n++) {
		if (limits_login(host3, SEED_USER_2FA, SEED_PASSWORD, csrf) ||
		    status != 401 || !strstr(body, "Authenticator Code"))
			return fail("limits", "two-step login %d's first step "
				    "from %s answered %u, wanted 401 asking "
				    "for the code: '%s'", n, host3, status,
				    body);

		lws_snprintf(b, sizeof(b), "username=%s&password=%s"
			     "&csrf_token=%s&totp=%s", SEED_USER_2FA,
			     SEED_PASSWORD, csrf, seed_backup_codes[n]);
		req_xff = host3;
		if (req_full(JAR_AUTH, port_auth, "/api/login", b) ||
		    status != 200)
			return fail("limits", "two-step login %d's second step "
				    "from %s answered %u, wanted 200: '%s'", n,
				    host3, status, body);
	}

	n = limits_strikes(host3);
	if (n)
		return fail("limits", "after four completed two-step logins, "
			    "%s has %d strikes, wanted none", host3, n);

	/*
	 * A first step not followed by its second still costs the strike.
	 * While it waits for its second step it does not count (G-652), and
	 * becomes a counted strike if none comes within the window; repeating
	 * the first step for the same account from the same host while one is
	 * waiting does both at once: the waiting one counts, and so does the
	 * repeat.
	 */

	for (n = 0; n < 2; n++)
		if (limits_login(host3, SEED_USER_2FA, SEED_PASSWORD, csrf) ||
		    status != 401 || !strstr(body, "Authenticator Code"))
			return fail("limits", "lone first step %d from %s "
				    "answered %u, wanted 401 asking for the "
				    "code: '%s'", n, host3, status, body);

	n = limits_strikes(host3);
	if (n != 2)
		return fail("limits", "after two first steps with no second, "
			    "%s has %d strikes, wanted 2", host3, n);

	/*
	 * (6) three people behind one host each type their password, and
	 * only then their codes, as an office NAT sees at nine o'clock: the
	 * waiting first steps must not brake each other's second steps, nor
	 * leave a strike behind once completed (G-652)
	 */

	if (limits_strikes(host4))
		return fail("limits", "%s starts with %d strikes, wanted none",
			    host4, status_strikes());

	for (n = 0; n < (int)LWS_ARRAY_SIZE(users_2fa); n++)
		if (limits_login(host4, users_2fa[n], SEED_PASSWORD, csrf) ||
		    status != 401 || !strstr(body, "Authenticator Code"))
			return fail("limits", "%s's first step from %s "
				    "answered %u, wanted 401 asking for the "
				    "code: '%s'", users_2fa[n], host4, status,
				    body);

	for (n = 0; n < (int)LWS_ARRAY_SIZE(users_2fa); n++) {
		lws_snprintf(b, sizeof(b), "username=%s&password=%s"
			     "&csrf_token=%s&totp=%s", users_2fa[n],
			     SEED_PASSWORD, csrf, seed_backup_codes[4]);
		req_xff = host4;
		if (req_full(JAR_AUTH, port_auth, "/api/login", b) ||
		    status != 200)
			return fail("limits", "%s's second step from %s "
				    "answered %u, wanted 200: '%s'",
				    users_2fa[n], host4, status, body);
	}

	n = limits_strikes(host4);
	if (n)
		return fail("limits", "after three overlapping two-step "
			    "logins, %s has %d strikes, wanted none", host4,
			    n);

	lwsl_user("PASS: limits: strikes and the ban land on the /64, wrong "
		  "authenticator codes brake the account, a completed login "
		  "forgives only its account, a missing code costs the host "
		  "unless a second step completes the login, and waiting "
		  "first steps do not brake each other\n");

	return 0;
}

/*
 * rows: what one logged-in account can make the auth server store (G-651).
 *
 * Every /api/authorize by a session holder issues a code, and every /api/token
 * mints a refresh session living refresh-validity-secs.  However many it asks
 * for, the auth server keeps at most a fixed number of either per account,
 * the oldest giving way to the newest, and it reaps expired rows: an
 * account's own as it issues more, and everyone's on a timer even when no
 * request comes.  The limits here are the plugin's AUTH_CODES_PER_UID and
 * AUTH_SESSIONS_PER_UID.
 */

#define ROWS_CODES_PER_UID		16
#define ROWS_SESSIONS_PER_UID		64
/* the plugin sweeps every 30 s: give it that and a margin */
#define ROWS_SWEEP_WAIT_S		45
/* PKCE "plain": the verifier is the challenge */
#define ROWS_PKCE			"apitest-rows-pkce-verifier-0123456789abcdef"

static int
rows_count(sqlite3 *db, const char *table, int uid, int expired)
{
	sqlite3_stmt *stmt;
	char sql[160];
	int n = -1;

	lws_snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM %s WHERE "
		     "uid = %d%s", table, uid, expired ?
					" AND expires <= strftime('%s','now')" :
					"");
	if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
		lwsl_err("%s: %s\n", __func__, sqlite3_errmsg(db));

		return -1;
	}
	if (sqlite3_step(stmt) == SQLITE_ROW)
		n = sqlite3_column_int(stmt, 0);
	sqlite3_finalize(stmt);

	return n;
}

/* expired rows for uid in both tables, as if left by an earlier run */
static int
rows_plant_expired(sqlite3 *db, int uid)
{
	char sql[512];
	int n;

	for (n = 0; n < 4; n++) {
		lws_snprintf(sql, sizeof(sql), "INSERT OR REPLACE INTO "
			     "oauth_codes(code, client_id, uid, redirect_uri, "
			     "expires, code_challenge, code_challenge_method) "
			     "VALUES ('apitest-expired-%d-%d', '%s', %d, '', "
			     "1, '', '')", uid, n, client_id, uid);
		if (seed_exec(db, sql))
			return 1;
		lws_snprintf(sql, sizeof(sql), "INSERT OR REPLACE INTO "
			     "auth_sessions(session_id, uid, expires) VALUES "
			     "('apitest-expired-%d-%d', %d, 1)", uid, n, uid);
		if (seed_exec(db, sql))
			return 1;
	}

	return 0;
}

/* one /api/authorize as the logged-in account, for the code it issues */
static int
rows_authorize(const char *enc_ruri, char *code, size_t code_len)
{
	char p[1024];

	lws_snprintf(p, sizeof(p), "/api/authorize?client_id=%s&redirect_uri="
		     "%s&response_type=code&state=rows&code_challenge=%s"
		     "&code_challenge_method=plain", client_id, enc_ruri,
		     ROWS_PKCE);

	if (req_full(JAR_AUTH, port_auth, p, NULL) || status != 302 ||
	    url_arg(loc, "code", code, code_len) || !code[0])
		return fail("rows", "/api/authorize answered %u, wanted a 302 "
			    "carrying a code: '%s'", status, loc);

	return 0;
}

static int
scenario_rows(void)
{
	char csrf[128], b[1024], ruri[256], enc_ruri[512], code[128];
	sqlite3 *db = NULL;
	lws_usec_t deadline;
	int n, r = 1;

	if (!db_path)
		return fail("rows", "--db is required");

	if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READWRITE, NULL) !=
								SQLITE_OK) {
		fail("rows", "unable to open %s: %s", db_path,
		     sqlite3_errmsg(db));
		goto bail;
	}
	sqlite3_busy_timeout(db, SEED_BUSY_TIMEOUT_MS);

	/* the BFF's registered callback, the one with the app port */
	lws_snprintf(ruri, sizeof(ruri), "https://%s:%d/oauth/callback",
		     server, port_app);
	lws_urlencode(enc_ruri, ruri, (int)sizeof(enc_ruri));

	/* (1) log in on the auth server itself, for its auth_session */

	if (req_full(JAR_AUTH, port_auth, "/api/status", NULL) ||
	    status != 200 ||
	    json_str(body, "csrf_token", csrf, sizeof(csrf)) || !csrf[0]) {
		fail("rows", "/api/status answered %u with no csrf", status);
		goto bail;
	}

	lws_snprintf(b, sizeof(b), "username=%s&password=%s&csrf_token=%s",
		     SEED_USER_ROWS, SEED_PASSWORD, csrf);
	if (req_full(JAR_AUTH, port_auth, "/api/login", b) || status != 200 ||
	    !jar_value(JAR_AUTH, "auth_session")) {
		fail("rows", "/api/login as %s answered %u: '%s'",
		     SEED_USER_ROWS, status, body);
		goto bail;
	}

	/*
	 * (2) expired rows for the account, which it reaps as it is issued
	 * more, and for a uid no request will come for, which only the
	 * periodic sweep can reap
	 */

	if (rows_plant_expired(db, SEED_UID_ROWS) ||
	    rows_plant_expired(db, SEED_UID_GHOST))
		goto bail;

	/* (3) three times as many codes as are kept: only the newest stay */

	for (n = 0; n < 3 * ROWS_CODES_PER_UID; n++)
		if (rows_authorize(enc_ruri, code, sizeof(code)))
			goto bail;

	n = rows_count(db, "oauth_codes", SEED_UID_ROWS, 0);
	if (n != ROWS_CODES_PER_UID) {
		fail("rows", "after %d codes the account holds %d, wanted %d",
		     3 * ROWS_CODES_PER_UID, n, ROWS_CODES_PER_UID);
		goto bail;
	}
	n = rows_count(db, "oauth_codes", SEED_UID_ROWS, 1);
	if (n) {
		fail("rows", "the account still holds %d expired codes", n);
		goto bail;
	}

	/*
	 * (4) and every code redeemed for a refresh session, more than are
	 * kept: the newest code always redeems, and only the newest refresh
	 * sessions stay
	 */

	for (n = 0; n < ROWS_SESSIONS_PER_UID + 8; n++) {
		if (rows_authorize(enc_ruri, code, sizeof(code)))
			goto bail;

		lws_snprintf(b, sizeof(b), "grant_type=authorization_code"
			     "&code=%s&client_id=%s&redirect_uri=%s"
			     "&code_verifier=%s", code, client_id, enc_ruri,
			     ROWS_PKCE);
		if (req_full(JAR_DEVICE, port_auth, "/api/token", b) ||
		    status != 200 || !strstr(body, "\"refresh_token\"")) {
			fail("rows", "/api/token %d answered %u, wanted 200 "
			     "with a refresh_token: '%s'", n, status, body);
			goto bail;
		}
	}

	n = rows_count(db, "auth_sessions", SEED_UID_ROWS, 0);
	if (n != ROWS_SESSIONS_PER_UID) {
		fail("rows", "after %d refresh sessions the account holds %d, "
		     "wanted %d", ROWS_SESSIONS_PER_UID + 8, n,
		     ROWS_SESSIONS_PER_UID);
		goto bail;
	}
	n = rows_count(db, "auth_sessions", SEED_UID_ROWS, 1);
	if (n) {
		fail("rows", "the account still holds %d expired refresh "
		     "sessions", n);
		goto bail;
	}

	/* (5) the periodic sweep reaps what no request came for */

	deadline = lws_now_usecs() + (ROWS_SWEEP_WAIT_S * LWS_US_PER_SEC);
	do {
		int c = rows_count(db, "oauth_codes", SEED_UID_GHOST, 0),
		    s = rows_count(db, "auth_sessions", SEED_UID_GHOST, 0);

		n = c < 0 || s < 0 ? -1 : c + s;
		if (!n)
			break;
		sqlite3_sleep(500);
	} while (lws_now_usecs() < deadline);

	if (n) {
		fail("rows", "%ds on, %d expired rows of uid %d are still "
		     "there", ROWS_SWEEP_WAIT_S, n, SEED_UID_GHOST);
		goto bail;
	}

	lwsl_user("PASS: rows: one account's codes and refresh sessions stay "
		  "at %d and %d, and expired rows are swept\n",
		  ROWS_CODES_PER_UID, ROWS_SESSIONS_PER_UID);

	r = 0;

bail:
	sqlite3_close(db);

	return r;
}

/*
 * cap: the absolute session lifetime (G-657).
 *
 * The capped auth vhost's tokens live CAP_JWT_SECS, and its sessions
 * CAP_SESSION_SECS from their login; refresh sessions are on.  Within the
 * session, the JWT renews at /api/sso_exchange, an /api/authorize code redeems
 * for one at /api/token, and once the JWT has expired the refresh session
 * renews it at /api/status, every one of them carrying the login's auth_time
 * and none of them, nor the refresh session, living past the session's end.
 * After it, nothing renews: not the JWT, not the refresh session, not a code,
 * even for a client that keeps presenting every cookie it was ever given, as
 * this jar does (it ignores Max-Age).
 *
 * Then refresh sessions and a code planted in the db, live by their own
 * expiry but for a session that ended, or that are from before auth_time was
 * stored and old enough, must not renew either, while the same for a live
 * session does.
 *
 * These must agree with the capped vhost's pvos in conf.d/apitest.json.in.
 */

#define CAP_JWT_SECS			8
#define CAP_SESSION_SECS		16
#define CAP_REFRESH_SECS		2592000
#define CAP_PKCE			"apitest-cap-pkce-verifier-0123456789abcdef"

/* a JWT's numeric claim, or 0 */
static uint64_t
cap_claim(const char *jwt, const char *claim)
{
	char pl[2048], nb[32];
	const char *p, *e;
	int n;

	p = strchr(jwt, '.');
	if (!p)
		return 0;
	e = strchr(++p, '.');
	if (!e)
		return 0;

	n = lws_b64_decode_string_len(p, (int)(e - p), pl, (int)sizeof(pl) - 1);
	if (n <= 0)
		return 0;
	pl[n] = '\0';

	lws_snprintf(nb, sizeof(nb), "\"%s\":", claim);
	p = strstr(pl, nb);

	return p ? (uint64_t)atoll(p + strlen(nb)) : 0;
}

/*
 * A token must carry the session's auth_time and expire no later than the
 * session does
 */
static int
cap_token_ok(const char *what, const char *jwt, uint64_t auth_time)
{
	uint64_t at = cap_claim(jwt, "auth_time"), exp = cap_claim(jwt, "exp");

	if (at != auth_time)
		return fail("cap", "%s carries auth_time %llu, wanted the "
			    "login's %llu", what, (unsigned long long)at,
			    (unsigned long long)auth_time);

	if (!exp || exp > auth_time + CAP_SESSION_SECS)
		return fail("cap", "%s expires at %llu, after the session ends "
			    "at %llu", what, (unsigned long long)exp,
			    (unsigned long long)(auth_time + CAP_SESSION_SECS));

	return 0;
}

static void
cap_sleep_until(uint64_t t)
{
	while ((uint64_t)time(NULL) < t)
		sqlite3_sleep(200);
}

/* POST /api/sso_exchange as the cap jar's browser */
static int
cap_sso_exchange(const char *csrf)
{
	char b[256];

	lws_snprintf(b, sizeof(b), "csrf_token=%s", csrf);

	return req_full(JAR_CAP, port_cap, "/api/sso_exchange", b);
}

/* GET /api/authorize as the cap jar's browser; the code it issued, or "" */
static int
cap_authorize(const char *enc_ruri, char *code, size_t code_len)
{
	char p[1024];

	code[0] = '\0';
	lws_snprintf(p, sizeof(p), "/api/authorize?client_id=%s&redirect_uri="
		     "%s&response_type=code&state=cap&code_challenge=%s"
		     "&code_challenge_method=plain", client_id, enc_ruri,
		     CAP_PKCE);

	if (req_full(JAR_CAP, port_cap, p, NULL) || status != 302)
		return fail("cap", "/api/authorize answered %u, wanted a 302",
			    status);

	if (url_arg(loc, "code", code, code_len))
		code[0] = '\0';

	return 0;
}

/* redeem a code at /api/token, as the oauth client does */
static int
cap_token(const char *code, const char *enc_ruri)
{
	char b[1024];

	lws_snprintf(b, sizeof(b), "grant_type=authorization_code&code=%s"
		     "&client_id=%s&redirect_uri=%s&code_verifier=%s", code,
		     client_id, enc_ruri, CAP_PKCE);

	return req_full(JAR_DEVICE, port_cap, "/api/token", b);
}

/*
 * Plant a refresh session for the cap account, live by its own expiry, and
 * make it the one the cap jar presents.  Then see whether it renews.
 */
static int
cap_planted_refresh(sqlite3 *db, const char *csrf, const char *id,
		    uint64_t expires, uint64_t auth_time, unsigned int want)
{
	char sql[512], ck[128];

	lws_snprintf(sql, sizeof(sql), "INSERT OR REPLACE INTO auth_sessions"
		     "(session_id, uid, expires, auth_time) VALUES "
		     "('%s', %d, %llu, %llu)", id, SEED_UID_CAP,
		     (unsigned long long)expires,
		     (unsigned long long)auth_time);
	if (seed_exec(db, sql))
		return fail("cap", "unable to plant refresh session %s", id);

	lws_snprintf(ck, sizeof(ck), "auth_refresh_session=%s", id);
	jar_set(JAR_CAP, ck);

	if (cap_sso_exchange(csrf) || status != want)
		return fail("cap", "planted refresh session %s (expires %llu, "
			    "auth_time %llu) renewed with %u, wanted %u: '%s'",
			    id, (unsigned long long)expires,
			    (unsigned long long)auth_time, status, want, body);

	return 0;
}

/* plant a code for the cap account and redeem it */
static int
cap_planted_code(sqlite3 *db, const char *ruri, const char *enc_ruri,
		 const char *code, uint64_t auth_time, unsigned int want)
{
	char sql[768];

	lws_snprintf(sql, sizeof(sql), "INSERT OR REPLACE INTO oauth_codes"
		     "(code, client_id, uid, redirect_uri, expires, "
		     "code_challenge, code_challenge_method, auth_time) VALUES "
		     "('%s', '%s', %d, '%s', %llu, '%s', 'plain', %llu)", code,
		     client_id, SEED_UID_CAP, ruri,
		     (unsigned long long)time(NULL) + 60, CAP_PKCE,
		     (unsigned long long)auth_time);
	if (seed_exec(db, sql))
		return fail("cap", "unable to plant code %s", code);

	if (cap_token(code, enc_ruri) || status != want)
		return fail("cap", "planted code %s (auth_time %llu) redeemed "
			    "with %u, wanted %u: '%s'", code,
			    (unsigned long long)auth_time, status, want, body);

	return 0;
}

static int
scenario_cap(void)
{
	char csrf[128], b[1024], ruri[256], enc_ruri[512], code[128];
	char tk_login[1024], tk_sso[1024], tk_code[1024], tk_status[1024];
	char rexp[32];
	uint64_t login, auth_time, now;
	sqlite3 *db = NULL;
	const char *v;
	int r = 1;

	if (!db_path)
		return fail("cap", "--db is required");

	lws_snprintf(ruri, sizeof(ruri), "https://%s:%d/oauth/callback",
		     server, port_app);
	lws_urlencode(enc_ruri, ruri, (int)sizeof(enc_ruri));

	/* (1) log in on the capped auth vhost: the session starts */

	if (req_full(JAR_CAP, port_cap, "/api/status", NULL) ||
	    status != 200 ||
	    json_str(body, "csrf_token", csrf, sizeof(csrf)) || !csrf[0])
		return fail("cap", "/api/status answered %u with no csrf",
			    status);

	lws_snprintf(b, sizeof(b), "username=%s&password=%s&csrf_token=%s",
		     SEED_USER_CAP, SEED_PASSWORD, csrf);
	if (req_full(JAR_CAP, port_cap, "/api/login", b) || status != 200 ||
	    !(v = jar_value(JAR_CAP, "auth_session")) ||
	    !jar_value(JAR_CAP, "auth_refresh_session"))
		return fail("cap", "/api/login as %s answered %u, wanted a "
			    "session and a refresh session: '%s'",
			    SEED_USER_CAP, status, body);
	login = (uint64_t)time(NULL);
	lws_strncpy(tk_login, v, sizeof(tk_login));

	/* (2) inside the session, its live JWT renews at sso_exchange ... */

	if (cap_sso_exchange(csrf) || status != 200 ||
	    json_str(body, "token", tk_sso, sizeof(tk_sso)) || !tk_sso[0])
		return fail("cap", "sso_exchange of a live session answered "
			    "%u: '%s'", status, body);

	/* ... and an /api/authorize code redeems for one at /api/token */

	if (cap_authorize(enc_ruri, code, sizeof(code)))
		return 1;
	if (!code[0])
		return fail("cap", "/api/authorize of a live session issued "
			    "no code: '%s'", loc);
	if (cap_token(code, enc_ruri) || status != 200 ||
	    json_str(body, "access_token", tk_code, sizeof(tk_code)) ||
	    !tk_code[0])
		return fail("cap", "/api/token for a live session's code "
			    "answered %u: '%s'", status, body);
	v = strstr(body, "\"refresh_expires_in\":");
	lws_strncpy(rexp, v ? v + 21 : "0", sizeof(rexp));

	/*
	 * (3) once the JWT expired, the refresh session renews it at
	 * /api/status, still inside the session
	 */

	cap_sleep_until(login + CAP_JWT_SECS + 1);

	if (req_full(JAR_CAP, port_cap, "/api/status", NULL) ||
	    status != 200 || !strstr(body, "\"logged_in\":1") ||
	    !strstr(set_cookie, "auth_session=") ||
	    !(v = jar_value(JAR_CAP, "auth_session")))
		return fail("cap", "/api/status after the JWT expired answered "
			    "%u, wanted a renewal from the refresh session: "
			    "'%s' (Set-Cookie '%s')", status, body,
			    set_cookie);
	lws_strncpy(tk_status, v, sizeof(tk_status));

	lwsl_user("cap: renewed inside the session at sso_exchange, "
		  "authorize + token and status\n");

	/*
	 * (4) the session ended: nothing renews it any more, though the jar
	 * still presents the refresh session and the last JWT
	 */

	cap_sleep_until(login + CAP_SESSION_SECS + 1);

	if (cap_sso_exchange(csrf) || status != 401)
		return fail("cap", "sso_exchange %ds after the login answered "
			    "%u, wanted 401: the session renewed past "
			    "max-session-secs: '%s'",
			    (int)((uint64_t)time(NULL) - login), status, body);

	if (req_full(JAR_CAP, port_cap, "/api/status", NULL) ||
	    status != 200 || strstr(body, "\"logged_in\":1") ||
	    strstr(set_cookie, "auth_session="))
		return fail("cap", "/api/status after the session ended "
			    "answered %u, renewing it: '%s' (Set-Cookie '%s')",
			    status, body, set_cookie);

	if (cap_authorize(enc_ruri, code, sizeof(code)))
		return 1;
	if (code[0])
		return fail("cap", "/api/authorize issued a code for a session "
			    "that ended: '%s'", loc);

	/*
	 * (5) every token minted for the session carried its login's
	 * auth_time and expired with it, and so did its refresh session
	 */

	auth_time = cap_claim(tk_login, "auth_time");
	if (!auth_time || auth_time > login || auth_time + 5 < login)
		return fail("cap", "the login's token has auth_time %llu, "
			    "wanted about %llu",
			    (unsigned long long)auth_time,
			    (unsigned long long)login);

	if (cap_token_ok("the login's token", tk_login, auth_time) ||
	    cap_token_ok("the sso_exchange token", tk_sso, auth_time) ||
	    cap_token_ok("the /api/token token", tk_code, auth_time) ||
	    cap_token_ok("the /api/status token", tk_status, auth_time))
		return 1;

	if (!atoll(rexp) || atoll(rexp) > CAP_SESSION_SECS)
		return fail("cap", "/api/token's refresh session lives %ss, "
			    "past the session's %ds", rexp, CAP_SESSION_SECS);

	/*
	 * (6) refresh sessions and codes for a session that ended, or from
	 * before auth_time was stored and old enough (their session is taken
	 * to have logged in when they were minted), don't renew, while the
	 * same for a live session does
	 */

	if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READWRITE, NULL) !=
								SQLITE_OK) {
		fail("cap", "unable to open %s: %s", db_path,
		     sqlite3_errmsg(db));
		goto bail;
	}
	sqlite3_busy_timeout(db, SEED_BUSY_TIMEOUT_MS);

	now = (uint64_t)time(NULL);

	if (cap_planted_refresh(db, csrf, "apitest-cap-ended", now + 3600,
				now - CAP_SESSION_SECS - 1, 401) ||
	    cap_planted_refresh(db, csrf, "apitest-cap-legacy",
				now + CAP_REFRESH_SECS - 3600, 0, 401) ||
	    cap_planted_refresh(db, csrf, "apitest-cap-live", now + 3600,
				now, 200) ||
	    cap_planted_code(db, ruri, enc_ruri, "apitest-cap-ended",
			     now - CAP_SESSION_SECS - 1, 400) ||
	    cap_planted_code(db, ruri, enc_ruri, "apitest-cap-live", now, 200))
		goto bail;

	lwsl_user("PASS: cap: a session renews for max-session-secs since "
		  "its login and not after\n");

	r = 0;

bail:
	sqlite3_close(db);

	return r;
}

/* ---------------------------------------------------------------------- main */

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	const char *p;
	int logs = LLL_USER | LLL_ERR | LLL_WARN | LLL_NOTICE;

	if ((p = lws_cmdline_option(argc, argv, "-d")))
		logs = atoi(p);

	lws_set_log_level(logs, NULL);

	if ((p = lws_cmdline_option(argc, argv, "--server")))
		server = p;
	if ((p = lws_cmdline_option(argc, argv, "--auth-port")))
		port_auth = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--app-port")))
		port_app = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--uninit-port")))
		port_uninit = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--failinit-port")))
		port_failinit = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--cap-port")))
		port_cap = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--client-id")))
		client_id = p;
	if ((p = lws_cmdline_option(argc, argv, "--service-name")))
		service_name = p;
	if ((p = lws_cmdline_option(argc, argv, "-t")))
		test = p;
	if ((p = lws_cmdline_option(argc, argv, "--db")))
		db_path = p;
	if ((p = lws_cmdline_option(argc, argv, "--redirect-uris")))
		redirect_uris = p;

	if (lws_cmdline_option(argc, argv, "--h1"))
		alpn = "http/1.1";
	if (lws_cmdline_option(argc, argv, "--h2"))
		alpn = "h2";
	if (lws_cmdline_option(argc, argv, "--h3"))
		alpn = "h3";

	if (!strcmp(test, "seed") || !strcmp(test, "preban")) {
		/* no context needed: these only touch the db */
		bad = test[0] == 's' ? scenario_seed() : scenario_preban();
		lwsl_user("Completed: %s\n", bad ? "FAIL" : "PASS");

		return bad;
	}

	if (!port_auth || !port_app) {
		lwsl_err("%s: --auth-port and --app-port are required\n",
			 __func__);

		return 1;
	}

	lwsl_user("LWS api test: lwsws oauth: %s over %s\n", test, alpn);

	memset(&info, 0, sizeof info);
	info.options = LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT |
		       LWS_SERVER_OPTION_H2_JUST_FIX_WINDOW_UPDATE_OVERFLOW;
	info.port = CONTEXT_PORT_NO_LISTEN;
	info.protocols = protocols;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("%s: lws init failed\n", __func__);

		return 1;
	}

	if (!strcmp(test, "bounce"))
		bad = scenario_bounce();
	else if (!strcmp(test, "login"))
		bad = scenario_login();
	else if (!strcmp(test, "dualhost"))
		bad = scenario_dualhost();
	else if (!strcmp(test, "adminws"))
		bad = scenario_adminws();
	else if (!strcmp(test, "verify"))
		bad = scenario_verify();
	else if (!strcmp(test, "csrf"))
		bad = scenario_csrf();
	else if (!strcmp(test, "xff"))
		bad = scenario_xff();
	else if (!strcmp(test, "bans"))
		bad = scenario_bans();
	else if (!strcmp(test, "ssoredir"))
		bad = scenario_ssoredir();
	else if (!strcmp(test, "device"))
		bad = scenario_device();
	else if (!strcmp(test, "limits"))
		bad = scenario_limits();
	else if (!strcmp(test, "rows"))
		bad = scenario_rows();
	else if (!strcmp(test, "cap")) {
		if (!port_cap) {
			lwsl_err("%s: cap needs --cap-port\n", __func__);
			bad = 1;
		} else
			bad = scenario_cap();
	}
	else if (!strcmp(test, "uninit")) {
		if (!port_uninit || !port_failinit) {
			lwsl_err("%s: uninit needs --uninit-port and "
				 "--failinit-port\n", __func__);
			bad = 1;
		} else
			bad = scenario_uninit();
	}
	else {
		lwsl_err("%s: unknown scenario '%s'\n", __func__, test);
		bad = 1;
	}

	lws_context_destroy(context);

	lwsl_user("Completed: %s\n", bad ? "FAIL" : "PASS");

	return bad;
}
