/*
 * lws-api-test-interceptor-bypass
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * The "bypass-paths" pvo of the lws_captcha_ratelimit and lws-login
 * interceptors: request paths that the interceptor lets through for anybody,
 * without asking them anything, eg, downloads that scripts fetch and cost
 * nothing to serve.
 *
 * The paths are matched against the request path after the mountpoint of
 * the mount the interceptor is gating, where a path element starts.  Each
 * interceptor has its own list: a path one of them excuses still meets the
 * others in the chain.
 *
 * Three mounts serve the same "app" protocol:
 *
 *  - /cap, gated by the captcha, which excuses "snapshot/" and "/pub/"
 *  - /login, gated by lws-login, which excuses "open/"
 *  - /both, gated by the captcha and then lws-login
 *
 * Each step is one GET from a fresh, anonymous client connection that also
 * claims to be somebody with x-lws-login-* headers of its own.  It either
 * reaches the app, or is taken by the interceptor the step names.  What
 * lws-login excuses reaches the app as an explicit anonymous visitor, and
 * never with the client's own claims.
 */

#include <libwebsockets.h>
#include <string.h>
#include <signal.h>

#define LWS_PLUGIN_STATIC
#include "protocol_lws_login.c"
#include "protocol_lws_captcha_ratelimit.c"

#define VISIT_COOKIE		"lws_interceptor_v"
#define COOKIE_PREFIX		"__Host-"

/* what the app answers with, which no interceptor does */
#define APP_STATUS		HTTP_STATUS_NO_CONTENT

enum {
	TAKEN_BY_NOBODY,	/* it reaches the app */
	TAKEN_BY_CAPTCHA,	/* 200, the challenge page and its cookie */
	TAKEN_BY_LOGIN,		/* sent off to log in */
};

static const struct step {
	const char	*name;
	const char	*path;
	char		taken;	/* TAKEN_BY_ */
	char		anon;	/* the app must be told by lws-login that the
				 * visitor is anonymous, and not see the
				 * client's own claims */
} steps[] = {
	/* the captcha's list */
	{ "cap-snapshot",	"/cap/repo/snapshot/repo-main.tar.gz",
							TAKEN_BY_NOBODY,  0 },
	{ "cap-first-element",	"/cap/snapshot/x",	TAKEN_BY_NOBODY,  0 },
	{ "cap-leading-slash",	"/cap/pub/x",		TAKEN_BY_NOBODY,  0 },
	{ "cap-unlisted",	"/cap/repo/tree/x",	TAKEN_BY_CAPTCHA, 0 },
	/* only where a path element starts */
	{ "cap-mid-element",	"/cap/repo/mysnapshot/x",
							TAKEN_BY_CAPTCHA, 0 },
	/* "snapshot/" is not "snapshot" */
	{ "cap-no-slash",	"/cap/repo/snapshot",	TAKEN_BY_CAPTCHA, 0 },
	/* the path, not the url args */
	{ "cap-urlarg",		"/cap/repo/log?h=snapshot/x",
							TAKEN_BY_CAPTCHA, 0 },
	/* after the mountpoint, not the mountpoint itself */
	{ "cap-mountpoint",	"/cap/x",		TAKEN_BY_CAPTCHA, 0 },

	/* lws-login's list is its own */
	{ "login-open",		"/login/repo/open/x",	TAKEN_BY_NOBODY,  1 },
	{ "login-snapshot",	"/login/repo/snapshot/x",
							TAKEN_BY_LOGIN,   0 },
	{ "login-unlisted",	"/login/repo/tree/x",	TAKEN_BY_LOGIN,   0 },

	/* excused by one interceptor of a chain, it still meets the other */
	{ "both-snapshot",	"/both/repo/snapshot/x",
							TAKEN_BY_LOGIN,   0 },
	{ "both-open",		"/both/repo/open/x",	TAKEN_BY_CAPTCHA, 0 },
};

static const char jwk_pub[] =
	"{\"crv\":\"P-256\",\"kty\":\"EC\","
	"\"x\":\"M_5UuNbZp2RGuV_6_us0qstvioPr4nd6d_FU0dTfsBc\","
	"\"y\":\"2hmXygj6XfChnLtCtLeLO1y8OOWWLRYzabvjBUVVbJk\"}";

/* the captcha's own HS256 key, only for its visit and pass cookies */
static const char jwk_captcha[] =
	"{\"kty\":\"oct\",\"k\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\"}";

static struct lws_context *cx;
static struct lws_vhost *vh_cli;
static struct lws *current_wsi;
static lws_sorted_usec_list_t sul_next, sul_watchdog;
static int port = 7681, step = -1, fails, done;

/* what the app saw of the step's request, if it reached it */
static int app_hits, app_spoofed;
static char app_state[16];

static void
finish(void)
{
	if (done)
		return;
	done = 1;
	lws_sul_cancel(&sul_next);
	lws_sul_cancel(&sul_watchdog);
	lws_default_loop_exit(cx);
}

static void
next_step(lws_sorted_usec_list_t *sul)
{
	struct lws_client_connect_info i;
	static char host[32];

	if (++step == (int)LWS_ARRAY_SIZE(steps)) {
		finish();
		return;
	}

	lwsl_user("%s: step %d: %s\n", __func__, step, steps[step].name);

	app_hits = 0;
	app_spoofed = 0;
	app_state[0] = '\0';

	lws_snprintf(host, sizeof(host), "127.0.0.1:%d", port);

	memset(&i, 0, sizeof(i));
	i.context		= cx;
	i.vhost			= vh_cli;
	i.address		= "127.0.0.1";
	i.port			= port;
	i.path			= steps[step].path;
	i.host			= host;
	i.origin		= host;
	i.method		= "GET";
	/* we judge the response ourselves rather than following it */
	i.ssl_connection	= LCCSCF_HTTP_NO_FOLLOW_REDIRECT;
	i.protocol		= "cli";
	i.local_protocol_name	= "cli";
	i.pwsi			= &current_wsi;

	if (!lws_client_connect_via_info(&i)) {
		lwsl_err("%s: step %d: connect failed\n", __func__, step);
		fails++;
		finish();
	}
}

/*
 * The app behind the gated mounts.  It notes what lws-login stamped on the
 * request for it, and whether the client's own claim is still to be seen.
 */
static int
callback_app(struct lws *wsi, enum lws_callback_reasons reason,
	     void *user, void *in, size_t len)
{
	char v[32];

	if (reason != LWS_CALLBACK_HTTP)
		return lws_callback_http_dummy(wsi, reason, user, in, len);

	app_hits++;
	if (lws_http_get_onward_header(wsi, LWS_LOGIN_HDR_STATE, app_state,
				       sizeof(app_state)) < 0)
		app_state[0] = '\0';
#if defined(LWS_WITH_CUSTOM_HEADERS)
	if (lws_hdr_custom_copy(wsi, v, sizeof(v), LWS_LOGIN_HDR_SUB ":",
				(int)strlen(LWS_LOGIN_HDR_SUB ":")) > 0)
		app_spoofed = 1;
#else
	(void)v;
#endif

	if (lws_return_http_status(wsi, APP_STATUS, NULL) ||
	    lws_http_transaction_completed(wsi))
		return -1;

	return 0;
}

static int
judge(struct lws *wsi)
{
	unsigned int status = (unsigned int)lws_http_client_http_response(wsi);
	const struct step *s = &steps[step];
	char frag[LWS_JWT_COOKIE_ASCII_LEN + 128], *sc;
	int n = 0, got_visit = 0;

	while (lws_hdr_copy_fragment(wsi, frag, sizeof(frag),
				     WSI_TOKEN_HTTP_SET_COOKIE, n++) >= 0) {
		/* the cookies may carry the __Host- prefix */
		sc = frag;
		if (!strncmp(sc, COOKIE_PREFIX, strlen(COOKIE_PREFIX)))
			sc += strlen(COOKIE_PREFIX);

		if (!strncmp(sc, VISIT_COOKIE "=", strlen(VISIT_COOKIE) + 1))
			got_visit = 1;
	}

	lwsl_user("%s: step %d: %s: status %u, app reached %d, challenge %d, "
		  "login state '%s'\n", __func__, step, s->name, status,
		  app_hits, got_visit, app_state);

	if (app_hits != (s->taken == TAKEN_BY_NOBODY)) {
		lwsl_err("%s: step %d: %s\n", __func__, step, app_hits ?
			 "reached the app past its interceptor" :
			 "an excused path did not reach the app");
		return 1;
	}

	if (got_visit != (s->taken == TAKEN_BY_CAPTCHA)) {
		lwsl_err("%s: step %d: captcha challenge %s\n", __func__, step,
			 got_visit ? "unexpected" : "missing");
		return 1;
	}

	switch (s->taken) {
	case TAKEN_BY_NOBODY:
		if (status != APP_STATUS) {
			lwsl_err("%s: step %d: expected the app's %u\n",
				 __func__, step, (unsigned int)APP_STATUS);
			return 1;
		}
		break;
	case TAKEN_BY_CAPTCHA:
		if (status != HTTP_STATUS_OK) {
			lwsl_err("%s: step %d: expected the challenge page\n",
				 __func__, step);
			return 1;
		}
		break;
	default:
		/* lws-login sends the anonymous visitor off to log in */
		if (status != HTTP_STATUS_SEE_OTHER) {
			lwsl_err("%s: step %d: expected lws-login's "
				 "redirect\n", __func__, step);
			return 1;
		}
		break;
	}

	if (!s->anon)
		return 0;

	/*
	 * lws-login excusing the path still owns its headers: the client's
	 * claims are gone, and the app is told the visitor is anonymous
	 */
	if (app_spoofed) {
		lwsl_err("%s: step %d: the client's own x-lws-login-sub "
			 "reached the app\n", __func__, step);
		return 1;
	}

	if (strcmp(app_state, "0")) {
		lwsl_err("%s: step %d: the app was not told the visitor is "
			 "anonymous\n", __func__, step);
		return 1;
	}

	return 0;
}

static int
callback_cli(struct lws *wsi, enum lws_callback_reasons reason,
	     void *user, void *in, size_t len)
{
	unsigned char **p = (unsigned char **)in, *end;

	if (wsi != current_wsi)
		return lws_callback_http_dummy(wsi, reason, user, in, len);

	switch (reason) {
	case LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER:
		/* claim to be a logged-in admin, as anybody can */
		end = (*p) + len;
		if (lws_add_http_header_by_name(wsi,
				(const unsigned char *)LWS_LOGIN_HDR_SUB ":",
				(const unsigned char *)"mallory", 7, p, end) ||
		    lws_add_http_header_by_name(wsi,
				(const unsigned char *)LWS_LOGIN_HDR_STATE ":",
				(const unsigned char *)"3", 1, p, end))
			return -1;
		break;

	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
		if (judge(wsi)) {
			fails++;
			finish();
			return -1;
		}

		/* the headers are all we came for */
		current_wsi = NULL;
		lws_sul_schedule(cx, 0, &sul_next, next_step, 1);
		return -1;

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_err("%s: step %d: connection error: %s\n", __func__, step,
			 in ? (const char *)in : "(null)");
		fails++;
		finish();
		break;

	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		if (!done) {
			lwsl_err("%s: step %d: closed without a response\n",
				 __func__, step);
			fails++;
			finish();
		}
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static const struct lws_protocols
	prot_app = { "app", callback_app, 0, 0, 0, NULL, 0 },
	prot_login = LWS_PLUGIN_PROTOCOL_LWS_LOGIN,
	/* lws-login's side channel, unused here */
	prot_login_client = { "lws_login_client", callback_lws_login_client,
			      0, 0, 0, NULL, 0 },
	prot_captcha = LWS_PLUGIN_PROTOCOL_LWS_CAPTCHA_RATELIMIT,
	prot_cli = { "cli", callback_cli, 0, 0, 0, NULL, 0 };

static const struct lws_protocols *pprotocols_app[] = {
	&prot_app, &prot_login, &prot_login_client, &prot_captcha, NULL
}, *pprotocols_cli[] = { &prot_cli, NULL };

static const struct lws_http_mount mount_login_int = {
	.mountpoint		= "/lws-login",
	.mountpoint_len		= 10,
	.protocol		= "lws-login",
	.origin_protocol	= LWSMPRO_CALLBACK,
}, mount_captcha = {
	.mount_next		= &mount_login_int,
	.mountpoint		= "/captcha",
	.mountpoint_len		= 8,
	.protocol		= "lws_captcha_ratelimit",
	.origin_protocol	= LWSMPRO_CALLBACK,
}, mount_captcha_then_login = {
	/* the captcha again, for a chain that goes on to lws-login */
	.mount_next		= &mount_captcha,
	.mountpoint		= "/captcha-then-login",
	.mountpoint_len		= 19,
	.protocol		= "lws_captcha_ratelimit",
	.origin_protocol	= LWSMPRO_CALLBACK,
	.interceptor_path	= "/lws-login",
}, mount_cap = {
	.mount_next		= &mount_captcha_then_login,
	.mountpoint		= "/cap",
	.mountpoint_len		= 4,
	.protocol		= "app",
	.origin_protocol	= LWSMPRO_CALLBACK,
	.interceptor_path	= "/captcha",
}, mount_login = {
	.mount_next		= &mount_cap,
	.mountpoint		= "/login",
	.mountpoint_len		= 6,
	.protocol		= "app",
	.origin_protocol	= LWSMPRO_CALLBACK,
	.interceptor_path	= "/lws-login",
}, mount_both = {
	.mount_next		= &mount_login,
	.mountpoint		= "/both",
	.mountpoint_len		= 5,
	.protocol		= "app",
	.origin_protocol	= LWSMPRO_CALLBACK,
	.interceptor_path	= "/captcha-then-login",
};

/*
 * Each "bypass-paths" pvo is one path, as an lwsws JSON array of strings
 * gives them.  An empty one excuses nothing.
 */
static struct lws_protocol_vhost_options
	pvo_c_assets	= { NULL, NULL, "asset-dir", NULL },
	pvo_c_bypass3	= { &pvo_c_assets, NULL, "bypass-paths", "" },
	pvo_c_bypass2	= { &pvo_c_bypass3, NULL, "bypass-paths", "/pub/" },
	pvo_c_bypass1	= { &pvo_c_bypass2, NULL, "bypass-paths", "snapshot/" },
	pvo_c_jwk	= { &pvo_c_bypass1, NULL, "jwt-jwk", jwk_captcha },
	pvo_captcha	= { NULL, &pvo_c_jwk, "lws_captcha_ratelimit", "" },

	pvo_l_bypass	= { NULL, NULL, "bypass-paths", "open/" },
	pvo_l_asu	= { &pvo_l_bypass, NULL, "auth-server-url",
			    "https://auth.invalid/login" },
	pvo_l_jwk	= { &pvo_l_asu, NULL, "jwt-jwk", jwk_pub },
	pvo_login	= { &pvo_captcha, &pvo_l_jwk, "lws-login", "" };

static void
watchdog_cb(lws_sorted_usec_list_t *sul)
{
	lwsl_err("%s: step %d timed out\n", __func__, step);
	fails++;
	finish();
}

static void
sigint_handler(int sig)
{
	lws_default_loop_exit(cx);
}

int main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	const char *p;
	int n = 0;

	signal(SIGINT, sigint_handler);

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	if ((p = lws_cmdline_option(argc, argv, "-p")))
		port = atoi(p);
	pvo_c_assets.value = lws_cmdline_option(argc, argv, "--assets");
	if (!pvo_c_assets.value) {
		lwsl_err("--assets <captcha-assets dir> is required\n");
		return 1;
	}

	lwsl_user("LWS API selftest: interceptor bypass-paths\n");

	info.options = LWS_SERVER_OPTION_EXPLICIT_VHOSTS;
	cx = lws_create_context(&info);
	if (!cx) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	info.vhost_name		= "app";
	info.port		= port;
	info.pprotocols		= pprotocols_app;
	info.mounts		= &mount_both;
	info.pvo		= &pvo_login;
	if (!lws_create_vhost(cx, &info)) {
		lwsl_err("app vhost creation failed\n");
		goto bail;
	}

	info.vhost_name		= "cli";
	info.port		= CONTEXT_PORT_NO_LISTEN;
	info.pprotocols		= pprotocols_cli;
	info.mounts		= NULL;
	info.pvo		= NULL;
	vh_cli = lws_create_vhost(cx, &info);
	if (!vh_cli) {
		lwsl_err("client vhost creation failed\n");
		goto bail;
	}

	lws_sul_schedule(cx, 0, &sul_watchdog, watchdog_cb,
			 10 * LWS_USEC_PER_SEC);
	lws_sul_schedule(cx, 0, &sul_next, next_step, 1);

	while (n >= 0 && !done)
		n = lws_service(cx, 0);

bail:
	lws_sul_cancel(&sul_next);
	lws_sul_cancel(&sul_watchdog);
	lws_context_destroy(cx);

	if (fails || !done) {
		lwsl_user("Completed: failed\n");
		return 1;
	}

	lwsl_user("Completed: OK\n");

	return 0;
}
