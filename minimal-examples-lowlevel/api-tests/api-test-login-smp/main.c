/*
 * lws-api-test-login-smp
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * lws-login's state that every service thread uses (LWS_MAX_SMP > 1): the
 * key tokens are verified with and the auth feed snapshot they are judged
 * by, which the feed's thread keeps replacing, and the list of renewals in
 * flight, which requests on every thread add to, search and leave.
 *
 * The plugin is built in, on an "app" vhost with no jwt-jwk, so it only
 * learns the key from its auth feed.  A mock auth server on another vhost
 * serves the feed, sending a snapshot, with the key in it, every
 * FEED_INTERVAL_MS, each of which replaces the plugin's key and snapshot,
 * and answers /api/sso_exchange with a renewed token.
 *
 * Once the plugin has the first snapshot, BROWSERS threads of our own, not
 * service threads, are browsers with plain sockets, all at once, each
 * connection going on whichever service thread is least busy.  Each, ROUNDS
 * times:
 *
 *  - presents a live token the records back to the gated mount, which must
 *    let it through to the page, a 200;
 *
 *  - presents a token whose grants the records no longer back, with its
 *    long-term session's refresh jar: lws-login must renew it through the
 *    mock's /api/sso_exchange, judge the renewed token by the key and the
 *    snapshot current then, and send the browser back with it, a 302
 *    planting it.
 *
 * Run under a thread sanitizer, nothing may be reported.  With LWS_MAX_SMP 1
 * everything is on the one service thread, and it must still all work.
 */

#include <libwebsockets.h>
#include <string.h>
#include <pthread.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define LWS_PLUGIN_STATIC
#include "protocol_lws_login.c"

#define THREADS_MAX		4
#define BROWSERS		4
#define ROUNDS			8
#define FEED_INTERVAL_MS	5

#define FEED_SECRET		"apitest-login-smp-feed-secret-0123456789"

/* a long-term session in the shape the auth server mints, 64 hex chars */
#define REFRESH_JAR		"auth_refresh_session=" \
				"0123456789abcdef0123456789abcdef" \
				"0123456789abcdef0123456789abcdef; " \
				"auth_csrf=fedcba9876543210fedcba9876543210"

/*
 * Throwaway P-256 keypair: the test mints tokens with it, and the feed tells
 * lws-login only its public half
 */
static const char jwk_json[] =
	"{\"crv\":\"P-256\",\"d\":\"D4EjZm33VsKBwIO2_BXL-GRKuQpn65wDo0a9Tc7TdMI\","
	"\"kty\":\"EC\",\"x\":\"M_5UuNbZp2RGuV_6_us0qstvioPr4nd6d_FU0dTfsBc\","
	"\"y\":\"2hmXygj6XfChnLtCtLeLO1y8OOWWLRYzabvjBUVVbJk\"}";

/*
 * The records: uid 1 at session_epoch 5, holding default-service:1.  The key
 * is a JSON string member, so its JSON is escaped.
 */
static const char feed_snapshot[] =
	"{\"schema\":\"lws-auth-feed-1\","
	"\"jwk\":\"{\\\"crv\\\":\\\"P-256\\\",\\\"kty\\\":\\\"EC\\\","
	"\\\"x\\\":\\\"M_5UuNbZp2RGuV_6_us0qstvioPr4nd6d_FU0dTfsBc\\\","
	"\\\"y\\\":\\\"2hmXygj6XfChnLtCtLeLO1y8OOWWLRYzabvjBUVVbJk\\\"}\","
	"\"users\":[{\"uid\":1,\"sec\":5}],"
	"\"grants\":[{\"svc\":\"default-service\",\"uid\":1,\"level\":1}],"
	"\"devices\":[],\"ruris\":[]}";

struct svc {
	pthread_t		thread;
	int			tsi;
};

struct browser {
	pthread_t		thread;
	int			idx;
	int			fails;
};

struct pss_mock {
	int			answered;
};

static struct svc svc[THREADS_MAX];
static struct browser browsers[BROWSERS];
static struct lws_context *context;
static char auth_url[64], ck_live[1024], ck_regranted[1024],
	    token_json[1024];
static int port_app;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int interrupted, snapshots, exchanges; /* guarded by lock */

static int
counter(int *c, int add)
{
	int i;

	pthread_mutex_lock(&lock);
	*c += add;
	i = *c;
	pthread_mutex_unlock(&lock);

	return i;
}

/* the gated page, reached only through lws-login */

static int
callback_page(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	      void *in, size_t len)
{
	uint8_t buf[LWS_PRE + 256], *start = &buf[LWS_PRE], *p = start,
		*end = &buf[sizeof(buf) - 1];

	if (reason != LWS_CALLBACK_HTTP)
		return lws_callback_http_dummy(wsi, reason, user, in, len);

	if (lws_add_http_common_headers(wsi, HTTP_STATUS_OK, "text/plain", 2,
					&p, end) ||
	    lws_finalize_http_header(wsi, &p, end))
		return 1;
	memcpy(p, "ok", 2);
	p += 2;

	if (lws_write(wsi, start, lws_ptr_diff_size_t(p, start),
		      LWS_WRITE_HTTP_HEADERS) < 0)
		return 1;

	return lws_http_transaction_completed(wsi) ? -1 : 0;
}

/* the mock auth server's /api/sso_exchange: a renewed token for anybody */

static int
callback_exchange(struct lws *wsi, enum lws_callback_reasons reason,
		  void *user, void *in, size_t len)
{
	struct pss_mock *pss = (struct pss_mock *)user;
	uint8_t buf[LWS_PRE + sizeof(token_json) + 256],
		*start = &buf[LWS_PRE], *p = start,
		*end = &buf[sizeof(buf) - 1];
	size_t blen;

	switch (reason) {
	case LWS_CALLBACK_HTTP:
		/* the path inside the "/" mount, which has no leading / */
		if (!in || strcmp((const char *)in, "api/sso_exchange")) {
			lwsl_err("%s: unexpected uri '%s'\n", __func__,
				 in ? (const char *)in : "(null)");
			return 1;
		}
		return 0; /* the POST body comes next */

	case LWS_CALLBACK_HTTP_BODY:
		return 0;

	case LWS_CALLBACK_HTTP_BODY_COMPLETION:
		counter(&exchanges, 1);
		lws_callback_on_writable(wsi);
		return 0;

	case LWS_CALLBACK_HTTP_WRITEABLE:
		if (pss->answered)
			return 0;
		pss->answered = 1;

		blen = strlen(token_json);
		if (lws_add_http_common_headers(wsi, HTTP_STATUS_OK,
						"application/json",
						(lws_filepos_t)blen, &p, end) ||
		    lws_finalize_http_header(wsi, &p, end))
			return 1;
		memcpy(p, token_json, blen);
		p += blen;

		if (lws_write(wsi, start, lws_ptr_diff_size_t(p, start),
			      LWS_WRITE_HTTP_HEADERS) < 0)
			return 1;

		return lws_http_transaction_completed(wsi) ? -1 : 0;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

/* the mock auth server's feed: a snapshot every FEED_INTERVAL_MS */

static int
callback_feed(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	      void *in, size_t len)
{
	uint8_t buf[LWS_PRE + sizeof(feed_snapshot)];
	char auth[128];

	switch (reason) {
	case LWS_CALLBACK_FILTER_PROTOCOL_CONNECTION:
		if (lws_hdr_copy(wsi, auth, sizeof(auth),
				 WSI_TOKEN_HTTP_AUTHORIZATION) <= 0 ||
		    strcmp(auth, "Bearer " FEED_SECRET)) {
			lwsl_err("%s: subscriber without the secret\n",
				 __func__);
			return 1;
		}
		break;

	case LWS_CALLBACK_ESTABLISHED:
		lws_callback_on_writable(wsi);
		break;

	case LWS_CALLBACK_TIMER:
		lws_callback_on_writable(wsi);
		break;

	case LWS_CALLBACK_SERVER_WRITEABLE:
		memcpy(buf + LWS_PRE, feed_snapshot, sizeof(feed_snapshot) - 1);
		if (lws_write(wsi, buf + LWS_PRE, sizeof(feed_snapshot) - 1,
			      LWS_WRITE_TEXT) < (int)sizeof(feed_snapshot) - 1)
			return -1;
		counter(&snapshots, 1);
		lws_set_timer_usecs(wsi, FEED_INTERVAL_MS * LWS_US_PER_MS);
		break;

	default:
		break;
	}

	return 0;
}

static const struct lws_protocols protocols_app[] = {
	{ "http", lws_callback_http_dummy, 0, 0, 0, NULL, 0 },
	{ "page", callback_page, 0, 0, 0, NULL, 0 },
	LWS_PLUGIN_PROTOCOL_LWS_LOGIN,
	{ "lws_login_client", callback_lws_login_client, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
}, protocols_auth[] = {
	{ "http", lws_callback_http_dummy, 0, 0, 0, NULL, 0 },
	{ "exchange", callback_exchange, sizeof(struct pss_mock), 0, 0, NULL,
	  0 },
	{ LWS_AUTH_FEED_PROTOCOL, callback_feed, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static struct lws_protocol_vhost_options
	pvo_feed	= { NULL, NULL, "auth-feed-secret", FEED_SECRET },
	pvo_asu		= { &pvo_feed, NULL, "auth-server-url", auth_url },
	pvo_lc		= { NULL, NULL, "lws_login_client", "" },
	pvo_login	= { &pvo_lc, &pvo_asu, "lws-login", "" };

static const struct lws_http_mount
	mount_gated = {
		.mountpoint		= "/gated",
		.mountpoint_len		= 6,
		.protocol		= "page",
		.origin_protocol	= LWSMPRO_CALLBACK,
		.interceptor_path	= "/",
	},
	mount_app = {
		.mount_next		= &mount_gated,
		.mountpoint		= "/",
		.mountpoint_len		= 1,
		.protocol		= "lws-login",
		.origin_protocol	= LWSMPRO_CALLBACK,
	},
	mount_auth = {
		.mountpoint		= "/",
		.mountpoint_len		= 1,
		.protocol		= "exchange",
		.origin_protocol	= LWSMPRO_CALLBACK,
	};

/* a Cookie: value with a session token signed by jwk, maybe with more jar */

static int
mint(struct lws_jwk *jwk, char *out, size_t olen, const char *grants,
     const char *jar)
{
	unsigned long long now = (unsigned long long)time(NULL);
	char tok[900], temp[2048];
	size_t tok_len = sizeof(tok);

	if (lws_jwt_sign_compact(context, jwk, "ES256", tok, &tok_len, temp,
				 sizeof(temp),
				 "{\"iss\":\"apitest\",\"pur\":\""
				 LWS_JWT_AUTH_PURPOSE_SSO "\",\"sub\":\"alice\","
				 "\"uid\":1,\"sec\":5,\"iat\":%llu,"
				 "\"exp\":%llu,\"grants\":{%s}}", now,
				 now + 3600, grants)) {
		lwsl_err("%s: token mint failed\n", __func__);
		return 1;
	}

	if (!jar)
		lws_snprintf(out, olen, "%s", tok);
	else
		lws_snprintf(out, olen, "auth_session=%s; %s", tok, jar);

	return 0;
}

/* one request on a connection of its own, the whole response into rx */

static int
http(int port, const char *req, char *rx, size_t len)
{
	struct sockaddr_in sin;
	struct timeval tv;
	size_t got = 0, rl = strlen(req);
	ssize_t n;
	int fd, r = 1;

	if (!len)
		return 1;
	/* the reads leave at least the last byte as the terminating NUL */
	memset(rx, 0, len);

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		return 1;

	tv.tv_sec = 10;
	tv.tv_usec = 0;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons((uint16_t)port);
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const void *)&tv, sizeof(tv)) ||
	    connect(fd, (struct sockaddr *)&sin, sizeof(sin)) ||
	    write(fd, req, rl) != (ssize_t)rl)
		goto out;

	while (got < len - 1) {
		n = read(fd, rx + got, len - 1 - got);
		if (n < 0)
			goto out;
		if (!n)
			break;
		got += (size_t)n;
	}
	r = !got;

out:
	close(fd);

	return r;
}

static int
gated(struct browser *b, const char *cookie, const char *expect,
      const char *must_have)
{
	char rx[8192], req[2048];

	lws_snprintf(req, sizeof(req), "GET /gated HTTP/1.1\r\n"
		     "Host: 127.0.0.1\r\nCookie: %s\r\n"
		     "Connection: close\r\n\r\n", cookie);

	if (http(port_app, req, rx, sizeof(rx)) ||
	    strncmp(rx, expect, strlen(expect)) ||
	    (must_have && !strstr(rx, must_have))) {
		lwsl_err("%s: browser %d: wanted %s: '%.300s'\n", __func__,
			 b->idx, expect, rx);
		return 1;
	}

	return 0;
}

static void *
browser_thread(void *d)
{
	struct browser *b = (struct browser *)d;
	int n;

	for (n = 0; n < ROUNDS && !b->fails; n++) {
		b->fails += gated(b, ck_live, "HTTP/1.1 200", NULL);
		b->fails += gated(b, ck_regranted, "HTTP/1.1 302",
				  "set-cookie: auth_session=");
	}

	return NULL;
}

static void *
service_thread(void *d)
{
	struct svc *s = (struct svc *)d;

	while (!counter(&interrupted, 0) &&
	       lws_service_tsi(context, 0, s->tsi) >= 0)
		;

	return NULL;
}

int
main(int argc, const char **argv)
{
	int n, threads, started = 0, browsing = 0, fails = 0, waited;
	struct lws_context_creation_info info;
	char renewed[900];
	struct lws_vhost *vh;
	struct lws_jwk jwk;
	void *retval;

	lws_context_info_defaults(&info, NULL);
	info.default_loglevel	= LLL_USER | LLL_ERR | LLL_WARN;
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	lwsl_user("LWS API selftest: lws-login key, feed and renewals across "
		  "service threads\n");

	info.port		= CONTEXT_PORT_NO_LISTEN;
	info.options		|= LWS_SERVER_OPTION_EXPLICIT_VHOSTS;
	info.fd_limit_per_thread = 0;
	info.count_threads	= LWS_MAX_SMP < THREADS_MAX ? LWS_MAX_SMP :
								THREADS_MAX;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	threads = lws_get_count_threads(context);

	memset(&jwk, 0, sizeof(jwk));
	if (lws_jwk_import(&jwk, NULL, NULL, jwk_json, strlen(jwk_json))) {
		lwsl_err("%s: jwk import failed\n", __func__);
		goto bail;
	}
	n = mint(&jwk, ck_live, sizeof(ck_live), "\"default-service\":1",
		 REFRESH_JAR) ||
	    /* the records hold level 1 now, so this one is stale */
	    mint(&jwk, ck_regranted, sizeof(ck_regranted),
		 "\"default-service\":2", REFRESH_JAR) ||
	    mint(&jwk, renewed, sizeof(renewed), "\"default-service\":1",
		 NULL);
	lws_jwk_destroy(&jwk);
	if (n)
		goto bail;
	lws_snprintf(token_json, sizeof(token_json), "{\"token\":\"%s\"}",
		     renewed);

	info.port		= 0;
	info.iface		= "127.0.0.1";

	info.vhost_name		= "auth";
	info.protocols		= protocols_auth;
	info.mounts		= &mount_auth;
	vh = lws_create_vhost(context, &info);
	if (!vh)
		goto bail;
	lws_snprintf(auth_url, sizeof(auth_url), "http://127.0.0.1:%d",
		     lws_get_vhost_listen_port(vh));

	info.vhost_name		= "app";
	info.protocols		= protocols_app;
	info.mounts		= &mount_app;
	info.pvo		= &pvo_login;
	vh = lws_create_vhost(context, &info);
	if (!vh)
		goto bail;
	port_app = lws_get_vhost_listen_port(vh);

	for (started = 0; started < threads; started++) {
		svc[started].tsi = started;
		if (pthread_create(&svc[started].thread, NULL, service_thread,
				   &svc[started])) {
			lwsl_err("%s: can't start service thread\n", __func__);
			fails++;
			goto stop;
		}
	}

	/* until lws-login has had a snapshot, and so a key, nothing verifies */
	for (waited = 0; counter(&snapshots, 0) < 2; waited++) {
		if (waited == 500) {
			lwsl_err("%s: the auth feed never arrived\n", __func__);
			fails++;
			goto stop;
		}
		usleep(10000);
	}

	for (browsing = 0; browsing < BROWSERS; browsing++) {
		browsers[browsing].idx = browsing;
		if (pthread_create(&browsers[browsing].thread, NULL,
				   browser_thread, &browsers[browsing])) {
			lwsl_err("%s: can't start browser\n", __func__);
			fails++;
			break;
		}
	}

	for (n = 0; n < browsing; n++) {
		pthread_join(browsers[n].thread, &retval);
		fails += browsers[n].fails;
	}

	if (!fails && counter(&exchanges, 0) != BROWSERS * ROUNDS) {
		lwsl_err("%s: %d renewals reached the auth server, not %d\n",
			 __func__, counter(&exchanges, 0), BROWSERS * ROUNDS);
		fails++;
	}

	if (!fails)
		lwsl_user("%s: %d threads, %d live tokens let through and %d "
			  "stale ones renewed, over %d snapshots\n", __func__,
			  threads, BROWSERS * ROUNDS, BROWSERS * ROUNDS,
			  counter(&snapshots, 0));

stop:
	counter(&interrupted, 1);
	lws_cancel_service(context);

	while (started--)
		pthread_join(svc[started].thread, &retval);

	lws_context_destroy(context);

	lwsl_user("Completed: %s\n", fails ? "FAIL" : "PASS");

	return !!fails;

bail:
	lwsl_err("setup failed\n");
	lws_context_destroy(context);

	return 1;
}
