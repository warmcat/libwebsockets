/*
 * lws-api-test-http-digest-auth
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * Mounts behind digest auth (RFC 7616) and an htdigest file, over every http
 * transport the build has: h1, h2 with prior knowledge, h2 over tls and h3.
 *
 * The client here makes its own Authorization header, so it can also say
 * things a proper client would not.  It asks once without credentials, for
 * the challenge and its nonce, then again with them: on another connection,
 * so the server has to know its nonce without having kept it.
 *
 *  - /private serves ./docroot-private for the realm "test realm", which the
 *    htdigest file has both an MD5 and a SHA-256 line for: both are offered,
 *    SHA-256 first, and either is taken; lws' own client digest auth answers
 *    the first
 *
 *  - /md5 serves the same for the realm "md5only", which the file has only an
 *    MD5 line for: only MD5 is offered, and lws' own client digest auth can
 *    answer it
 *
 *  - /who is a callback mount in "test realm", answering with what
 *    lws_http_basic_auth_user() says
 *
 *  - /private/ws is a ws upgrade into the /private mount, to "da-ws-open",
 *    or to "da-ws", which also has the htdigest file as its "digest-auth" pvo
 *
 *  - with LWS_WITH_SYS_FAULT_INJECTION, another vhost issues nonces that are
 *    already too old: the right credentials are refused as stale
 *
 * The htdigest file is ./htdigest.txt and the files are in ./docroot and
 * ./docroot-private, so run it with the test directory as the cwd.
 */

#include <libwebsockets.h>
#include <string.h>
#include <signal.h>
#include <stdarg.h>

enum xport {
	XP_H1,
	XP_H2C,
	XP_H2_TLS,
	XP_H3,
	XP_H1_OLD,	/* h1, to the vhost whose nonces are born old */
};

static const char * const xport_names[] = { "h1", "h2c", "h2-tls", "h3",
					    "h1-old-nonces" };

enum variant {
	DAV_NONE,		/* no Authorization */
	DAV_SHA256,		/* as a client should, with SHA-256 */
	DAV_MD5,		/* as a client should, with MD5 */
	DAV_WRONG_PASS,
	DAV_UNKNOWN_USER,
	DAV_OTHER_METHOD,	/* made for a POST of the same uri */
	DAV_OTHER_REALM,	/* right, for a realm that is not the mount's */
	DAV_FORGED_NONCE,	/* right password, a nonce we never issued */
	DAV_FORGED_NONCE_WRONG_PASS,
	DAV_NO_QOP,		/* the RFC 2069 response, with no qop or cnonce */
	DAV_BASIC,		/* the right user and password, as Basic */
	DAV_OWN_CLIENT,		/* lws' own client digest auth */
	DAV_OWN_CLIENT_WRONG,	/* the same, given the wrong password */
};

static const char * const variant_names[] = {
	"no credentials", "sha-256", "md5", "wrong password", "unknown user",
	"other method", "other realm", "forged nonce",
	"forged nonce + wrong password", "no qop", "basic", "lws client",
	"lws client + wrong password",
};

enum expect {
	EX_CHALLENGE,	/* 401 with the realm's Digest challenges, not stale */
	EX_STALE,	/* 401 with a stale=true Digest challenge */
	EX_FORBIDDEN,	/* 403 */
	EX_PRIVATE,	/* 200, the private file */
	EX_PUBLIC,	/* 200, the public file */
	EX_WHO,		/* 200, naming the authenticated user */
	EX_WS_CHALLENGE,/* ws upgrade refused 401 with the challenges */
	EX_WS_FRONT,	/* ws upgrade accepted, as the user */
};

#define is_ws(c)	((c)->expect >= EX_WS_CHALLENGE)

struct xcase {
	uint8_t		xport;
	uint8_t		variant;
	uint8_t		expect;
	const char	*path;
	const char	*uri;		/* what the credentials name, if not path */
	const char	*ws_pcol;	/* the ws protocol a ws case offers */
};

#define PRIVATE_MARK	"lws-digest-auth-private"
#define PUBLIC_MARK	"lws-digest-auth-public"
#define WHO_MARK	"who=test-user"
#define WS_FRONT_MARK	"front user=test-user"

#define DA_REALM	"test realm"
#define DA_REALM_MD5	"md5only"
#define DA_PRIV		"/private/index.html"

/* a path the server's parser has work to do on, naming the private file */
#define DA_ODD		"/private//./x/../index.html?a=b%26c&d;e=%3D+f"

#define XP_CASES(x) \
	{ x, DAV_NONE,		EX_PUBLIC,    "/index.html", NULL, NULL }, \
	{ x, DAV_NONE,		EX_CHALLENGE, DA_PRIV, NULL, NULL }, \
	{ x, DAV_SHA256,	EX_PRIVATE,   DA_PRIV, NULL, NULL }, \
	{ x, DAV_MD5,		EX_PRIVATE,   DA_PRIV, NULL, NULL }, \
	{ x, DAV_WRONG_PASS,	EX_CHALLENGE, DA_PRIV, NULL, NULL }, \
	{ x, DAV_UNKNOWN_USER,	EX_CHALLENGE, DA_PRIV, NULL, NULL }, \
	{ x, DAV_OTHER_METHOD,	EX_CHALLENGE, DA_PRIV, NULL, NULL }, \
	{ x, DAV_OTHER_REALM,	EX_CHALLENGE, DA_PRIV, NULL, NULL }, \
	{ x, DAV_BASIC,		EX_CHALLENGE, DA_PRIV, NULL, NULL }, \
	{ x, DAV_FORGED_NONCE,	EX_STALE,     DA_PRIV, NULL, NULL }, \
	{ x, DAV_FORGED_NONCE_WRONG_PASS, EX_CHALLENGE, DA_PRIV, NULL, NULL }, \
	{ x, DAV_NO_QOP,	EX_FORBIDDEN, DA_PRIV, NULL, NULL }, \
	/* credentials made for something else in the mount */ \
	{ x, DAV_SHA256,	EX_FORBIDDEN, DA_PRIV, "/private/other.html", \
								NULL }, \
	{ x, DAV_SHA256,	EX_FORBIDDEN, "/who?a=1", "/who?a=2", NULL }, \
	{ x, DAV_SHA256,	EX_FORBIDDEN, "/who?a=1", "/who", NULL }, \
	/* the same thing, said as the client said it on the request */ \
	{ x, DAV_SHA256,	EX_PRIVATE,   DA_ODD, NULL, NULL }, \
	{ x, DAV_MD5,		EX_WHO,       "/who?a=1&b=%20x", NULL, NULL }, \
	{ x, DAV_NONE,		EX_CHALLENGE, "/who", NULL, NULL }, \
	{ x, DAV_SHA256,	EX_WHO,       "/who", NULL, NULL }, \
	/* a realm the file only has MD5 for */ \
	{ x, DAV_NONE,		EX_CHALLENGE, "/md5/index.html", NULL, NULL }, \
	{ x, DAV_MD5,		EX_PRIVATE,   "/md5/index.html", NULL, NULL }, \
	{ x, DAV_SHA256,	EX_CHALLENGE, "/md5/index.html", NULL, NULL }, \
	{ x, DAV_OWN_CLIENT,	EX_PRIVATE,   "/md5/index.html", NULL, NULL }, \
	/* and the first of two challenges, the SHA-256 one */ \
	{ x, DAV_OWN_CLIENT,	EX_PRIVATE,   DA_PRIV, NULL, NULL }, \
	/* refused, it hands over the 401 instead of answering again */ \
	{ x, DAV_OWN_CLIENT_WRONG, EX_CHALLENGE, DA_PRIV, NULL, NULL }, \
	/* and, of several, the first one it can: see callback_pick() */ \
	{ x, DAV_OWN_CLIENT,	EX_WHO,       "/pick", NULL, NULL }

#if defined(LWS_ROLE_WS)
#define WS_CASES(x) \
	{ x, DAV_NONE,	 EX_WS_CHALLENGE, "/private/ws", NULL, "da-ws-open" }, \
	{ x, DAV_WRONG_PASS, EX_WS_CHALLENGE, "/private/ws", NULL, "da-ws-open" }, \
	{ x, DAV_SHA256, EX_WS_FRONT,     "/private/ws", NULL, "da-ws-open" }, \
	{ x, DAV_NONE,	 EX_WS_CHALLENGE, "/private/ws", NULL, "da-ws" }, \
	{ x, DAV_SHA256, EX_WS_FRONT,     "/private/ws", NULL, "da-ws" }, \
	/* lws' own client signs the upgrade as the transport sends it */ \
	{ x, DAV_OWN_CLIENT, EX_WS_FRONT, "/private/ws", NULL, "da-ws" },
#else
#define WS_CASES(x)
#endif

static const struct xcase cases[] = {
	XP_CASES(XP_H1),
	WS_CASES(XP_H1)
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	{ XP_H1_OLD, DAV_NONE,   EX_CHALLENGE, DA_PRIV, NULL, NULL },
	{ XP_H1_OLD, DAV_SHA256, EX_STALE,     DA_PRIV, NULL, NULL },
	{ XP_H1_OLD, DAV_WRONG_PASS, EX_CHALLENGE, DA_PRIV, NULL, NULL },
#endif
#if defined(LWS_WITH_HTTP2)
	XP_CASES(XP_H2C),
#if defined(LWS_WITH_TLS)
	XP_CASES(XP_H2_TLS),
	WS_CASES(XP_H2_TLS)
#endif
#endif
#if defined(LWS_ROLE_H3)
	XP_CASES(XP_H3),
	WS_CASES(XP_H3)
#endif
};

/*
 * Each case, rather than the whole run, has a window: a tls case is a new
 * connection, and its handshake alone takes a second or more on a slow
 * builder (riscv64, mbedtls), so the whole run takes as long as the cases
 * there are times that, but no one case should take long
 */
#define DA_CASE_WINDOW_US	(15 * LWS_US_PER_SEC)

static struct lws_context *context;
static struct lws_vhost *vh_cli;
static lws_sorted_usec_list_t sul_next, sul_watchdog;
static int result = 1, cur = -1, port_h1 = 7681, port_h2c = 7682,
	   port_tls = 7683, port_h3 = 7684, port_old = 7685;
static const char *server_addr = "127.0.0.1";

/* what the client heard for the current case */
static struct {
	char		body[256];
	char		challenge[512];
	char		nonce[128];
	char		authz[768];
	size_t		body_len;
	uintptr_t	serial;	/* the request whose callbacks count */
	int		status;
	int		done;
	int		ws_established;
	int		asking;	/* the first request, for the nonce */
} cli;

#if defined(LWS_WITH_TLS)
/* a self-signed test cert does for the client's alpn */

static const char * const test_cert =
"-----BEGIN CERTIFICATE-----\n"
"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\n"
"e2Hl/7M0c/lbZ4FvXgARlex2rkgS0Ka06HE=\n"
"-----END CERTIFICATE-----\n";

static const char * const test_key =
"-----BEGIN PRIVATE KEY-----\n"
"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\n"
"fBrpEY1IATtPq1taBZZogRqI3rOkkPk=\n"
"-----END PRIVATE KEY-----\n";
#endif

/*
 * The server: a public file mount at /, and mounts behind the htdigest file
 */

/* callback_pick() does its own challenging */

static const struct lws_http_mount mount_pick = {
	.mountpoint		= "/pick",
	.origin			= "pick",
	.protocol		= "pick",
	.origin_protocol	= LWSMPRO_CALLBACK,
	.mountpoint_len		= 5,
};

static const struct lws_http_mount mount_who = {
	.mount_next		= &mount_pick,
	.mountpoint		= "/who",
	.origin			= "who",
	.protocol		= "who",
	.origin_protocol	= LWSMPRO_CALLBACK,
	.mountpoint_len		= 4,
	.basic_auth_login_file	= "./htdigest.txt",
	.basic_auth_realm	= DA_REALM,
	.auth_mask		= LWSAUTHM_DIGEST_AUTH,
};

static const struct lws_http_mount mount_md5 = {
	.mount_next		= &mount_who,
	.mountpoint		= "/md5",
	.origin			= "./docroot-private",
	.def			= "index.html",
	.protocol		= "http",
	.origin_protocol	= LWSMPRO_FILE,
	.mountpoint_len		= 4,
	.basic_auth_login_file	= "./htdigest.txt",
	.basic_auth_realm	= DA_REALM_MD5,
	.auth_mask		= LWSAUTHM_DIGEST_AUTH,
};

static const struct lws_http_mount mount_private = {
	.mount_next		= &mount_md5,
	.mountpoint		= "/private",
	.origin			= "./docroot-private",
	.def			= "index.html",
	.protocol		= "http",
	.origin_protocol	= LWSMPRO_FILE,
	.mountpoint_len		= 8,
	.basic_auth_login_file	= "./htdigest.txt",
	.basic_auth_realm	= DA_REALM,
	.auth_mask		= LWSAUTHM_DIGEST_AUTH,
};

static const struct lws_http_mount mount = {
	.mount_next		= &mount_private,
	.mountpoint		= "/",
	.origin			= "./docroot",
	.def			= "index.html",
	.protocol		= "http",
	.origin_protocol	= LWSMPRO_FILE,
	.mountpoint_len		= 1,
};

static void
next_case(lws_sorted_usec_list_t *sul);
static void
sul_watchdog_cb(lws_sorted_usec_list_t *sul);

static const char *
case_realm(const struct xcase *c)
{
	return !strncmp(c->path, "/md5", 4) ? DA_REALM_MD5 : DA_REALM;
}

static void
case_done(const char *why)
{
	const struct xcase *c = &cases[cur];

	if (why) {
		lwsl_err("--- %s, %s%s%s, %s: FAIL: %s (status %d, '%s') ---\n",
			 xport_names[c->xport], c->path,
			 c->ws_pcol ? " ws " : "", c->ws_pcol ? c->ws_pcol : "",
			 variant_names[c->variant], why, cli.status,
			 cli.challenge);
		lws_default_loop_exit(context);
		return;
	}

	lwsl_user("--- %s, %s%s%s, %s: %d: PASS ---\n",
		  xport_names[c->xport], c->path, c->ws_pcol ? " ws " : "",
		  c->ws_pcol ? c->ws_pcol : "", variant_names[c->variant],
		  cli.status);
	lws_sul_schedule(context, 0, &sul_next, next_case, 1);
}

/*
 * NULL if the 401 carries the challenges the case's realm is due: for each
 * algorithm the htdigest file has for it, the better one first
 */
static const char *
challenge_wrong(const struct xcase *c, int stale)
{
	const char *sha = strstr(cli.challenge, "algorithm=SHA-256"),
		   *md5 = strstr(cli.challenge, "algorithm=MD5");
	char lead[64];

	if (cli.status != HTTP_STATUS_UNAUTHORIZED)
		return "not answered 401";

	lws_snprintf(lead, sizeof(lead), "Digest realm=\"%s\", nonce=\"",
		     case_realm(c));
	if (strncmp(cli.challenge, lead, strlen(lead)))
		return "401 has no Digest challenge for the realm";
	if (!strstr(cli.challenge, "qop=\"auth\""))
		return "challenge does not ask for qop=auth";
	if (!md5)
		return "MD5 not offered";
	if (!strcmp(case_realm(c), DA_REALM_MD5)) {
		if (sha)
			return "SHA-256 offered for a realm with no lines for it";
	} else
		if (!sha || sha > md5)
			return "SHA-256 not offered first";
	if (!stale != !strstr(cli.challenge, "stale=true"))
		return stale ? "not marked stale" : "marked stale";

	return NULL;
}

static void
case_evaluate(void)
{
	const struct xcase *c = &cases[cur];
	int priv = !!strstr(cli.body, PRIVATE_MARK);

	if (priv && c->expect != EX_PRIVATE) {
		case_done("served the private file");
		return;
	}

	switch (c->expect) {
	case EX_CHALLENGE:
		case_done(challenge_wrong(c, 0));
		return;

	case EX_STALE:
		case_done(challenge_wrong(c, 1));
		return;

	case EX_FORBIDDEN:
		case_done(cli.status != HTTP_STATUS_FORBIDDEN ?
						"not answered 403" : NULL);
		return;

	case EX_PRIVATE:
		case_done(cli.status != HTTP_STATUS_OK || !priv ?
						"not served" : NULL);
		return;

	case EX_PUBLIC:
		case_done(cli.status != HTTP_STATUS_OK ||
			  !strstr(cli.body, PUBLIC_MARK) ? "not served" : NULL);
		return;

	case EX_WHO:
		case_done(cli.status != HTTP_STATUS_OK ||
			  !strstr(cli.body, WHO_MARK) ?
			"not answered with the authenticated user" : NULL);
		return;

	case EX_WS_CHALLENGE:
		if (cli.ws_established)
			case_done("ws upgrade let through");
		else
			case_done(challenge_wrong(c, 0));
		return;

	default: /* EX_WS_FRONT */
		case_done(!strstr(cli.body, WS_FRONT_MARK) ?
			  "ws not established as the authenticated user" : NULL);
		return;
	}
}

/* hex of the hash of a formatted string */

static int LWS_FORMAT(3)
da_hash(enum lws_genhash_types type, char *hex, const char *fmt, ...)
{
	uint8_t raw[LWS_GENHASH_LARGEST];
	struct lws_genhash_ctx hc;
	char buf[1024];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n < 0 || n >= (int)sizeof(buf))
		return 1;

	if (lws_genhash_init(&hc, type))
		return 1;
	if (lws_genhash_update(&hc, buf, (size_t)n)) {
		lws_genhash_destroy(&hc, NULL);
		return 1;
	}
	if (lws_genhash_destroy(&hc, raw))
		return 1;

	lws_hex_from_byte_array(raw, lws_genhash_size(type), hex,
				LWS_GENHASH_LARGEST * 2 + 1);

	return 0;
}

/*
 * The case's Authorization header, for the nonce the server gave us, into
 * cli.authz
 */

static int
case_authorization(const struct xcase *c)
{
	char ha1[LWS_GENHASH_LARGEST * 2 + 1], ha2[LWS_GENHASH_LARGEST * 2 + 1],
	     resp[LWS_GENHASH_LARGEST * 2 + 1], nonce[sizeof(cli.nonce)];
	const char *user = "test-user", *pass = "test-password",
		   *realm = case_realm(c), *uri = c->uri ? c->uri : c->path,
		   *cnonce = "0a4f113b", *algname = "SHA-256",
		   /* a ws upgrade is a CONNECT on h2 and h3 (RFC 8441) */
		   *method = is_ws(c) && c->xport != XP_H1 ? "CONNECT" : "GET";
	enum lws_genhash_types type = LWS_GENHASH_TYPE_SHA256;
	size_t n;

	if (c->variant == DAV_BASIC)
		return lws_http_basic_auth_gen(user, pass, cli.authz,
					       sizeof(cli.authz));

	lws_strncpy(nonce, cli.nonce, sizeof(nonce));
	n = strlen(nonce);

	switch (c->variant) {
	case DAV_MD5:
		type = LWS_GENHASH_TYPE_MD5;
		algname = "MD5";
		break;
	case DAV_WRONG_PASS:
		pass = "not-the-password";
		break;
	case DAV_UNKNOWN_USER:
		user = "nobody";
		break;
	case DAV_OTHER_METHOD:
		method = "POST";
		break;
	case DAV_OTHER_REALM:
		/* the file does list the user in it, with this password */
		realm = "other realm";
		pass = "other-password";
		break;
	case DAV_FORGED_NONCE_WRONG_PASS:
		pass = "not-the-password";
		/* fallthru */
	case DAV_FORGED_NONCE:
		if (!n)
			return 1;
		nonce[n - 1] = nonce[n - 1] == '0' ? '1' : '0';
		break;
	default:
		break;
	}

	if (da_hash(type, ha1, "%s:%s:%s", user, realm, pass) ||
	    da_hash(type, ha2, "%s:%s", method, uri))
		return 1;

	if (c->variant == DAV_NO_QOP) {
		if (da_hash(type, resp, "%s:%s:%s", ha1, nonce, ha2))
			return 1;
		n = (size_t)lws_snprintf(cli.authz, sizeof(cli.authz),
			"Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", "
			"uri=\"%s\", algorithm=%s, response=\"%s\"",
			user, realm, nonce, uri, algname, resp);
	} else {
		if (da_hash(type, resp, "%s:%s:00000001:%s:auth:%s", ha1, nonce,
			    cnonce, ha2))
			return 1;
		n = (size_t)lws_snprintf(cli.authz, sizeof(cli.authz),
			"Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", "
			"uri=\"%s\", algorithm=%s, response=\"%s\", qop=auth, "
			"nc=00000001, cnonce=\"%s\", opaque=\"unused\"",
			user, realm, nonce, uri, algname, resp, cnonce);
	}

	return n >= sizeof(cli.authz) - 1;
}

static void
case_request(lws_sorted_usec_list_t *sul);

/*
 * The first request was answered: it has to be the challenge, whose nonce
 * the real request answers
 */

static void
case_asked(void)
{
	const struct xcase *c = &cases[cur];
	const char *why = challenge_wrong(c, 0), *p, *e;

	if (why) {
		case_done(why);
		return;
	}

	p = strstr(cli.challenge, "nonce=\"") + 7;
	e = strchr(p, '"');
	if (!e || lws_ptr_diff_size_t(e, p) >= sizeof(cli.nonce)) {
		case_done("unusable nonce");
		return;
	}
	lws_strnncpy(cli.nonce, p, lws_ptr_diff_size_t(e, p),
		     sizeof(cli.nonce));

	if (case_authorization(c)) {
		case_done("could not make the Authorization");
		return;
	}

	cli.asking = 0;
	lws_sul_schedule(context, 0, &sul_next, case_request, 1);
}

static void
cli_heard(void)
{
	if (cli.done)
		return;
	cli.done = 1;

	if (cli.asking)
		case_asked();
	else
		case_evaluate();
}

/* the response's status, also before the client has made anything of it */

static int
cli_status(struct lws *wsi)
{
	int n = (int)lws_http_client_http_response(wsi);
	char buf[32];

	if (n)
		return n;

#if defined(LWS_WITH_HTTP2) || defined(LWS_ROLE_H3)
	if (lws_hdr_copy(wsi, buf, sizeof(buf), WSI_TOKEN_HTTP_COLON_STATUS) > 0)
		return atoi(buf);
#endif
	/* h1: what follows "HTTP/1.1 " */
	if (lws_hdr_copy(wsi, buf, sizeof(buf), WSI_TOKEN_HTTP) > 0)
		return atoi(buf);

	return 0;
}

static int
callback_cli(struct lws *wsi, enum lws_callback_reasons reason,
	     void *user, void *in, size_t len)
{
	char buf[LWS_PRE + 1024], *px = buf + LWS_PRE;
	int lenx = (int)sizeof(buf) - LWS_PRE;

	switch (reason) {
	case LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER:
	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP_READ:
	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:
	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
	case LWS_CALLBACK_CLIENT_ESTABLISHED:
	case LWS_CALLBACK_CLIENT_RECEIVE:
	case LWS_CALLBACK_CLIENT_CLOSED:
		/*
		 * An earlier request's connection finishing its close is not
		 * news.  The request carries its serial, onto the h2 / h3
		 * stream as well.
		 */
		if (cur < 0 ||
		    (uintptr_t)lws_get_opaque_user_data(wsi) != cli.serial)
			return lws_callback_http_dummy(wsi, reason, user, in,
						       len);
		break;
	default:
		break;
	}

	switch (reason) {
	case LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER: {
		unsigned char **p = (unsigned char **)in, *end = (*p) + len;

		if (cli.asking || !cli.authz[0])
			break;

		if (lws_add_http_header_by_token(wsi,
				WSI_TOKEN_HTTP_AUTHORIZATION,
				(unsigned char *)cli.authz,
				(int)strlen(cli.authz), p, end)) {
			lwsl_err("%s: no room for the credentials\n", __func__);
			return -1;
		}
		break;
	}

	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
		cli.status = (int)lws_http_client_http_response(wsi);
		if (!cli.status)
			/* joined a live h2 / h3 connection: nothing yet */
			break;
		cli.body_len = 0;
		cli.body[0] = '\0';
		if (lws_hdr_copy(wsi, cli.challenge, sizeof(cli.challenge),
				 WSI_TOKEN_HTTP_WWW_AUTHENTICATE) < 0)
			cli.challenge[0] = '\0';
		if (!cli.asking && is_ws(&cases[cur]) && cli.status != 101 &&
		    cli.status != HTTP_STATUS_OK) {
			/*
			 * The upgrade was answered with something else than
			 * accepting it: 101 on h1, 200 on h2 / h3 (RFC 8441)
			 */
			cli_heard();
			return -1;
		}
		break;

	case LWS_CALLBACK_CLIENT_ESTABLISHED:
		/* the ws server sends what it is */
		cli.ws_established = 1;
		if (cases[cur].expect != EX_WS_FRONT) {
			cli_heard();
			return -1;
		}
		return 0;

	case LWS_CALLBACK_CLIENT_RECEIVE:
		if (len >= sizeof(cli.body))
			len = sizeof(cli.body) - 1;
		memcpy(cli.body, in, len);
		cli.body[len] = '\0';
		cli_heard();
		return -1;

	case LWS_CALLBACK_CLIENT_CLOSED:
		if (!cli.done) {
			cli.done = 1;
			case_done("ws closed before the server said anything");
		}
		return 0;

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
		if (lws_http_client_read(wsi, &px, &lenx) < 0)
			return -1;
		return 0;

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP_READ:
		if (cli.body_len + len >= sizeof(cli.body))
			len = sizeof(cli.body) - 1 - cli.body_len;
		memcpy(cli.body + cli.body_len, in, len);
		cli.body_len += len;
		cli.body[cli.body_len] = '\0';
		return 0;

	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:
		cli_heard();
		break;

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		if (cli.done)
			break;
		/*
		 * The lws client may report a refused ws upgrade this way: the
		 * response's headers are still there to say what it was.  A
		 * plain request's 401 is a response like any other, also when
		 * it is a Digest challenge we gave lws no credentials for.
		 */
		cli.status = cli_status(wsi);
		if (lws_hdr_copy(wsi, cli.challenge, sizeof(cli.challenge),
				 WSI_TOKEN_HTTP_WWW_AUTHENTICATE) < 0)
			cli.challenge[0] = '\0';
		if (cli.status && is_ws(&cases[cur]) && !cli.asking) {
			cli_heard();
			break;
		}
		cli.done = 1;
		case_done(in ? (const char *)in : "connection error");
		break;

	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		if (!cli.done) {
			cli.done = 1;
			case_done("closed without completing");
		}
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

/*
 * /who: done with the request headers at once, then names the user digest
 * auth accepted
 */
static int
callback_who(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	     void *in, size_t len)
{
	const char *u;
	char body[64];

	if (reason != LWS_CALLBACK_HTTP)
		return lws_callback_http_dummy(wsi, reason, user, in, len);

	if (lws_http_headers_detach(wsi))
		return -1;

	u = lws_http_basic_auth_user(wsi);
	lws_snprintf(body, sizeof(body), "who=%s", u ? u : "(nobody)");

	if (lws_return_http_status(wsi, HTTP_STATUS_OK, body) ||
	    lws_http_transaction_completed(wsi))
		return -1;

	return 0;
}

/*
 * /pick: a server of our own making, that lists challenges lws' client can't
 * answer ahead of one it can.  It is only satisfied by an answer to that one.
 */

static const char * const pick_challenges[] = {
	"Digest realm=\"pick\", nonce=\"a1\", algorithm=SHA-512-256, qop=\"auth\"",
	"Basic realm=\"pick\"",
	"Digest realm=\"pick\", nonce=\"a2\", algorithm=SHA-256, qop=\"auth-int\"",
	"Digest realm=\"pick\", nonce=\"a3\", algorithm=MD5, qop=\"auth\"",
	"Digest realm=\"pick\", nonce=\"a4\", algorithm=SHA-256, qop=\"auth\"",
};

static int
callback_pick(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	      void *in, size_t len)
{
	uint8_t buf[LWS_PRE + 1024], *start = buf + LWS_PRE, *p = start,
		*end = buf + sizeof(buf) - 1;
	char az[512];
	size_t n;

	if (reason != LWS_CALLBACK_HTTP)
		return lws_callback_http_dummy(wsi, reason, user, in, len);

	if (lws_hdr_copy(wsi, az, sizeof(az), WSI_TOKEN_HTTP_AUTHORIZATION) > 0 &&
	    !strncmp(az, "Digest ", 7) && strstr(az, "username=\"test-user\"") &&
	    strstr(az, " nonce=\"a3\"") && strstr(az, "algorithm=\"MD5\"")) {
		if (lws_http_headers_detach(wsi) ||
		    lws_return_http_status(wsi, HTTP_STATUS_OK, WHO_MARK) ||
		    lws_http_transaction_completed(wsi))
			return -1;

		return 0;
	}

	/*
	 * No body and no length for one: an h1 connection closes after this,
	 * and the common headers say so
	 */
	if (lws_http_headers_detach(wsi) ||
	    lws_add_http_common_headers(wsi, HTTP_STATUS_UNAUTHORIZED,
					"text/plain",
					LWS_ILLEGAL_HTTP_CONTENT_LEN, &p, end))
		return -1;
	for (n = 0; n < LWS_ARRAY_SIZE(pick_challenges); n++)
		if (lws_add_http_header_by_token(wsi,
				WSI_TOKEN_HTTP_WWW_AUTHENTICATE,
				(const unsigned char *)pick_challenges[n],
				(int)strlen(pick_challenges[n]), &p, end))
			return -1;
	if (lws_finalize_http_header(wsi, &p, end) ||
	    lws_write(wsi, start, lws_ptr_diff_size_t(p, start),
		      LWS_WRITE_HTTP_HEADERS | LWS_WRITE_H2_STREAM_END) < 0 ||
	    lws_http_transaction_completed(wsi))
		return -1;

	return 0;
}

#if defined(LWS_ROLE_WS)

struct pss_da_ws {
	char		msg[64];
	char		sent;
};

/* once established, says the user digest auth accepted for the upgrade */

static int
callback_da_ws(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	       void *in, size_t len)
{
	struct pss_da_ws *pss = (struct pss_da_ws *)user;
	uint8_t buf[LWS_PRE + sizeof(pss->msg)];
	const char *u;
	size_t n;

	switch (reason) {
	case LWS_CALLBACK_ESTABLISHED:
		u = lws_http_basic_auth_user(wsi);
		lws_snprintf(pss->msg, sizeof(pss->msg), "front user=%s",
			     u ? u : "(nobody)");
		lws_callback_on_writable(wsi);
		break;

	case LWS_CALLBACK_SERVER_WRITEABLE:
		if (pss->sent)
			break;
		pss->sent = 1;
		n = strlen(pss->msg);
		memcpy(buf + LWS_PRE, pss->msg, n);
		if (lws_write(wsi, buf + LWS_PRE, n, LWS_WRITE_TEXT) < (int)n)
			return -1;
		break;

	default:
		break;
	}

	return 0;
}

/* "da-ws" asks for digest auth itself too, with the same file and realm */

static const struct lws_protocol_vhost_options pvo_da_ws_realm = {
	NULL, NULL, "auth-realm", DA_REALM
}, pvo_da_ws_auth = {
	&pvo_da_ws_realm, NULL, "digest-auth", "./htdigest.txt"
}, pvo_da_ws = {
	NULL, &pvo_da_ws_auth, "da-ws", ""
};

#define DA_WS_PROTOCOL \
	{ "da-ws", callback_da_ws, sizeof(struct pss_da_ws), 0, 0, NULL, 0 }, \
	{ "da-ws-open", callback_da_ws, sizeof(struct pss_da_ws), 0, 0, NULL, 0 },
#else
#define DA_WS_PROTOCOL
#endif

static const struct lws_protocols protocols_srv[] = {
	{ "http", lws_callback_http_dummy, 0, 0, 0, NULL, 0 },
	{ "who", callback_who, 0, 0, 0, NULL, 0 },
	{ "pick", callback_pick, 0, 0, 0, NULL, 0 },
	DA_WS_PROTOCOL
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocols protocols_cli[] = {
	{ "cli", callback_cli, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

/* the case's next request: for the challenge, or the one it is about */

static void
case_request(lws_sorted_usec_list_t *sul)
{
	const struct xcase *c = &cases[cur];
	struct lws_client_connect_info i;

	cli.done = 0;
	cli.status = 0;
	cli.body_len = 0;
	cli.body[0] = '\0';
	cli.challenge[0] = '\0';
	cli.serial++;

	memset(&i, 0, sizeof(i));
	i.context		= context;
	i.vhost			= vh_cli;
	i.address		= server_addr;
	i.host			= server_addr;
	i.origin		= server_addr;
	i.path			= c->path;
	if (is_ws(c) && !cli.asking)
		/* a ws upgrade, offering the case's protocol */
		i.protocol	= c->ws_pcol;
	else {
		i.method	= "GET";
		i.protocol	= "cli";
	}
	i.local_protocol_name	= "cli";

	if (c->variant == DAV_OWN_CLIENT ||
	    c->variant == DAV_OWN_CLIENT_WRONG) {
		i.auth_username	= "test-user";
		i.auth_password	= c->variant == DAV_OWN_CLIENT ?
					"test-password" : "wrong-password";
	}

	switch (c->xport) {
	case XP_H1:
		i.port = port_h1;
		break;
	case XP_H1_OLD:
		i.port = port_old;
		break;
#if defined(LWS_WITH_HTTP2)
	case XP_H2C:
		i.port = port_h2c;
		i.ssl_connection = LCCSCF_H2_PRIOR_KNOWLEDGE;
		break;
#if defined(LWS_WITH_TLS)
	case XP_H2_TLS:
		i.port = port_tls;
		i.alpn = "h2";
		i.ssl_connection = LCCSCF_USE_SSL | LCCSCF_ALLOW_SELFSIGNED |
				   LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK;
		break;
#endif
#endif
#if defined(LWS_ROLE_H3)
	case XP_H3:
		i.port = port_h3;
		i.alpn = "h3";
		i.ssl_connection = LCCSCF_USE_SSL | LCCSCF_ALLOW_SELFSIGNED |
				   LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK;
		break;
#endif
	default:
		break;
	}

	i.opaque_user_data	= (void *)cli.serial;

	if (!lws_client_connect_via_info(&i)) {
		cli.done = 1;
		case_done("connect failed");
	}
}

static void
next_case(lws_sorted_usec_list_t *sul)
{
	const struct xcase *c;
	uintptr_t serial = cli.serial;

	if (++cur == (int)LWS_ARRAY_SIZE(cases)) {
		lwsl_user("--- all cases passed ---\n");
		result = 0;
		lws_default_loop_exit(context);
		return;
	}
	c = &cases[cur];
	memset(&cli, 0, sizeof(cli));
	cli.serial = serial;

	lws_sul_schedule(context, 0, &sul_watchdog, sul_watchdog_cb,
			 DA_CASE_WINDOW_US);

	/*
	 * Credentials of our own making need the server's nonce first.  A
	 * ws case asks for it with a plain GET of the same path.
	 */
	cli.asking = c->variant != DAV_NONE && c->variant != DAV_BASIC &&
		     c->variant != DAV_OWN_CLIENT &&
		     c->variant != DAV_OWN_CLIENT_WRONG;
	if (c->variant == DAV_BASIC && case_authorization(c)) {
		case_done("could not make the Authorization");
		return;
	}

	case_request(NULL);
}

static void
sul_watchdog_cb(lws_sorted_usec_list_t *sul)
{
	lwsl_err("--- timed out in case %d ---\n", cur);
	lws_default_loop_exit(context);
}

static void
sigint_handler(int sig)
{
	lws_default_loop_exit(context);
}

#if defined(LWS_ROLE_H3)
/*
 * The quic listener, on udp.  "localhost" is both 127.0.0.1 and ::1, and a
 * client may try either first: on FreeBSD, ::1.  A udp socket bound to the
 * name gets only its first address, so a client trying the other relies on
 * an ICMP port unreachable to move on, which can be lost, or not sent when
 * the kernel rate limits them under parallel tests.  So for "localhost",
 * listen on both.
 */
static int
quic_listen(struct lws_vhost *vh, int port, const char *protocol)
{
	static const char * const lo[] = {
#if defined(LWS_WITH_IPV4)
		"127.0.0.1",
#endif
#if defined(LWS_WITH_IPV6)
		"::1",
#endif
	};
	size_t n;

	if (!vh)
		return 1;

	if (strcmp(server_addr, "localhost"))
		return !lws_create_adopt_udp(vh, server_addr, port,
					     LWS_CAUDP_BIND, protocol, NULL,
					     NULL, NULL, NULL, "quic_listen");

	for (n = 0; n < LWS_ARRAY_SIZE(lo); n++)
		if (!lws_create_adopt_udp(vh, lo[n], port, LWS_CAUDP_BIND,
					  protocol, NULL, NULL, NULL, NULL,
					  "quic_listen"))
			return 1;

	return 0;
}
#endif

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	lws_fi_t fi;
#endif
	const char *p;
	int n = 0;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);
	info.fd_limit_per_thread = 0;

	if ((p = lws_cmdline_option(argc, argv, "-p")))
		port_h1 = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--h2c-port")))
		port_h2c = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--tls-port")))
		port_tls = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--h3-port")))
		port_h3 = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--old-port")))
		port_old = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--server")))
		server_addr = p;

	signal(SIGINT, sigint_handler);
	lwsl_user("LWS API selftest: http digest auth\n");

	info.options = LWS_SERVER_OPTION_EXPLICIT_VHOSTS;
#if defined(LWS_WITH_TLS)
	info.options |= LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;
#endif

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	info.protocols = protocols_srv;
	info.mounts = &mount;
#if defined(LWS_ROLE_WS)
	info.pvo = &pvo_da_ws;
#endif

	info.port = port_h1;
	info.vhost_name = "srv-h1";
	if (!lws_create_vhost(context, &info))
		goto bail;

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	/* the same again, issuing nonces that are already too old */
	memset(&fi, 0, sizeof(fi));
	fi.name = "digest_nonce_old";
	fi.type = LWSFI_ALWAYS;
	if (lws_fi_add(&info.fic, &fi))
		goto bail;
	info.port = port_old;
	info.vhost_name = "srv-h1-old";
	if (!lws_create_vhost(context, &info))
		goto bail;
	lws_fi_destroy(&info.fic);
#endif

#if defined(LWS_WITH_HTTP2)
	info.port = port_h2c;
	info.vhost_name = "srv-h2c";
	info.options |= LWS_SERVER_OPTION_H2_PRIOR_KNOWLEDGE;
	if (!lws_create_vhost(context, &info))
		goto bail;
	info.options &= ~(uint64_t)LWS_SERVER_OPTION_H2_PRIOR_KNOWLEDGE;
#endif

#if defined(LWS_WITH_TLS)
	info.server_ssl_cert_mem = test_cert;
	info.server_ssl_cert_mem_len = (unsigned int)strlen(test_cert);
	info.server_ssl_private_key_mem = test_key;
	info.server_ssl_private_key_mem_len = (unsigned int)strlen(test_key);

#if defined(LWS_WITH_HTTP2)
	info.port = port_tls;
	info.vhost_name = "srv-tls";
	if (!lws_create_vhost(context, &info))
		goto bail;
#endif

#if defined(LWS_ROLE_H3)
	{
		struct lws_vhost *vh;

		/* a quic listener on udp only */
		info.port = CONTEXT_PORT_NO_LISTEN_SERVER;
		info.vhost_name = "srv-h3";
		info.listen_accept_role = "quic";
		info.listen_accept_protocol = "http";
		info.alpn = "h3";
		vh = lws_create_vhost(context, &info);
		if (!vh || quic_listen(vh, port_h3, "http"))
			goto bail;
		info.listen_accept_role = NULL;
		info.listen_accept_protocol = NULL;
		info.alpn = NULL;
	}
#endif
	info.server_ssl_cert_mem = NULL;
	info.server_ssl_cert_mem_len = 0;
	info.server_ssl_private_key_mem = NULL;
	info.server_ssl_private_key_mem_len = 0;
#endif

	info.port = CONTEXT_PORT_NO_LISTEN;
	info.vhost_name = "cli";
	info.mounts = NULL;
	info.pvo = NULL;
	info.protocols = protocols_cli;
	vh_cli = lws_create_vhost(context, &info);
	if (!vh_cli)
		goto bail;

	lws_sul_schedule(context, 0, &sul_next, next_case, 1);
	lws_sul_schedule(context, 0, &sul_watchdog, sul_watchdog_cb,
			 DA_CASE_WINDOW_US);

	while (n >= 0)
		n = lws_service(context, 0);

bail:
	if (cur < 0)
		lwsl_err("--- setup failed ---\n");
	lws_sul_cancel(&sul_watchdog);
	lws_context_destroy(context);
	lwsl_user("Completed: %s\n", result ? "FAIL" : "PASS");

	return result;
}
