/*
 * lws-api-test-oauth-smp
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * lws-oauth2-client's pending logins, with the connections that start and
 * claim them on different service threads (LWS_MAX_SMP > 1).  A login's
 * entry is listed by its /oauth/login connection, claimed by an
 * /oauth/callback connection, which may be on any thread, evicted by another
 * /oauth/login when the caps are reached, or expired by its timer.
 *
 * The plugin is built in, on two vhosts, whose auth server is a port nobody
 * listens on.  BROWSERS threads of our own, not service threads, are browsers
 * with plain sockets, all at once, each connection going on whichever
 * service thread is least busy.  Each browser, ROUNDS times:
 *
 *  - on "big", whose caps are more than all the logins: starts a login,
 *    which must be a 302 with its state and state cookie; presents the
 *    state at /oauth/callback, which must find it and start the token
 *    exchange, which fails at once, a 500; and presents it again, which
 *    must not find it, since a state is single use, a 400.
 *
 *  - on "small", whose caps all the browsers are over together, since they
 *    are all one peer: does the same, but the login may have been evicted
 *    by another browser's meanwhile, so the first callback may be a 400.
 *
 * Each time the plugin has handled a request on small, it is checked, under
 * the plugin's lock, that the caps hold exactly: an entry may not be listed
 * beyond them by logins on other threads counting the list at the same moment.
 *
 * Run under a thread sanitizer, nothing may be reported.  With LWS_MAX_SMP 1
 * everything is on the one service thread, and it must still all work.
 */

#include <libwebsockets.h>
#include <string.h>
#include <pthread.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define LWS_PLUGIN_STATIC
#include "protocol_lws_oauth2_client.c"

#define THREADS_MAX		4
#define BROWSERS		4
#define ROUNDS			32

#define FOUND			"HTTP/1.1 500"	/* found, the exchange failed */
#define GONE			"HTTP/1.1 400"	/* "Invalid or expired state" */

/* "small"'s max-pending-auths and -per-peer pvos, all of us one peer */
#define SMALL_MAX		3
#define SMALL_PER_PEER		2

struct svc {
	pthread_t		thread;
	int			tsi;
};

struct browser {
	pthread_t		thread;
	int			idx;
	int			found_small;	/* callbacks on small found */
	int			fails;
};

static struct svc svc[THREADS_MAX];
static struct browser browsers[BROWSERS];
static struct lws_context *context;
static char auth_url[64];
static int port_big, port_small;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int interrupted, over_caps; /* guarded by lock */

static int
is_interrupted(void)
{
	int i;

	pthread_mutex_lock(&lock);
	i = interrupted;
	pthread_mutex_unlock(&lock);

	return i;
}

/* small's caps hold exactly, whatever the other threads are doing */

static int
small_caps_hold(struct vhd_oauth2_client *vhd)
{
	unsigned int listed, unclaimed = 0;

	lws_pthread_mutex_lock(&vhd->lock); /* +++++++++++++++++++++++++ vhd */
	listed = lws_dll2_count(&vhd->pending_auth_list);
	lws_start_foreach_dll(struct lws_dll2 *, d,
			lws_dll2_get_head(&vhd->pending_auth_list)) {
		struct pending_auth_state *ps = lws_container_of(d,
					struct pending_auth_state, list);

		if (!ps->claimed)
			unclaimed++;
	} lws_end_foreach_dll(d);
	lws_pthread_mutex_unlock(&vhd->lock); /* ----------------------- vhd */

	if (listed <= SMALL_MAX && unclaimed <= SMALL_PER_PEER)
		return 1;

	lwsl_err("%s: small has %u listed, %u unclaimed, over its caps "
		 "%d, %d\n", __func__, listed, unclaimed, SMALL_MAX,
		 SMALL_PER_PEER);

	return 0;
}

/*
 * The plugin, but checking small's caps each time it has handled a request
 * there, on whichever service thread that was
 */

static int
callback_oauth(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	       void *in, size_t len)
{
	int r = callback_lws_oauth2_client(wsi, reason, user, in, len);

	if (reason == LWS_CALLBACK_HTTP &&
	    !strcmp(lws_get_vhost_name(lws_get_vhost(wsi)), "small") &&
	    !small_caps_hold((struct vhd_oauth2_client *)
			lws_protocol_vh_priv_get(lws_get_vhost(wsi),
						 lws_get_protocol(wsi)))) {
		pthread_mutex_lock(&lock);
		over_caps++;
		pthread_mutex_unlock(&lock);
	}

	return r;
}

static const struct lws_protocols protocols[] = {
	{ "http", lws_callback_http_dummy, 0, 0, 0, NULL, 0 },
	{ "lws-oauth2-client", callback_oauth, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocol_vhost_options
	big_per_peer	= { NULL, NULL, "max-pending-auths-per-peer", "256" },
	big_max		= { &big_per_peer, NULL, "max-pending-auths", "256" },
	big_cid		= { &big_max, NULL, "client-id", "api-test" },
	big_url		= { &big_cid, NULL, "remote-auth-url", auth_url },
	pvo_big		= { NULL, &big_url, "lws-oauth2-client", "" },
	small_per_peer	= { NULL, NULL, "max-pending-auths-per-peer", "2" },
	small_max	= { &small_per_peer, NULL, "max-pending-auths", "3" },
	small_cid	= { &small_max, NULL, "client-id", "api-test" },
	small_url	= { &small_cid, NULL, "remote-auth-url", auth_url },
	pvo_small	= { NULL, &small_url, "lws-oauth2-client", "" };

static const struct lws_http_mount mount_oauth = {
	.mountpoint		= "/oauth",
	.mountpoint_len		= 6,
	.origin			= "lws-oauth2-client",
	.origin_protocol	= LWSMPRO_CALLBACK,
};

/* the value after name in s, up to one of delims, into out */

static int
extract(const char *s, const char *name, const char *delims, char *out,
	size_t olen)
{
	const char *p = strstr(s, name);
	size_t n = 0;

	if (!p)
		return 1;
	p += strlen(name);
	while (p[n] && !strchr(delims, p[n]) && n < olen - 1) {
		out[n] = p[n];
		n++;
	}
	out[n] = '\0';

	return !n;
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

/*
 * A login, then its callback twice.  Returns -1 if anything was wrong, else
 * whether the first callback found the login.
 */

static int
login(struct browser *b, int port, int may_be_gone)
{
	char rx[4096], req[512], state[64], nonce[64];

	if (http(port, "GET /oauth/login HTTP/1.1\r\nHost: localhost\r\n"
		       "Connection: close\r\n\r\n", rx, sizeof(rx)) ||
	    strncmp(rx, "HTTP/1.1 302", 12) ||
	    extract(rx, "&state=", "&\r\n", state, sizeof(state)) ||
	    extract(rx, OAUTH2_STATE_COOKIE "=", ";\r\n", nonce,
		    sizeof(nonce))) {
		lwsl_err("%s: browser %d: login: '%.200s'\n", __func__,
			 b->idx, rx);
		return -1;
	}

	lws_snprintf(req, sizeof(req),
		     "GET /oauth/callback?state=%s&code=c&iss=%s HTTP/1.1\r\n"
		     "Host: localhost\r\n"
		     "Cookie: " OAUTH2_STATE_COOKIE "=%s\r\n"
		     "Connection: close\r\n\r\n", state, auth_url, nonce);

	if (http(port, req, rx, sizeof(rx)) ||
	    (strncmp(rx, FOUND, strlen(FOUND)) &&
	     (!may_be_gone || strncmp(rx, GONE, strlen(GONE))))) {
		lwsl_err("%s: browser %d: callback: '%.200s'\n", __func__,
			 b->idx, rx);
		return -1;
	}
	if (strncmp(rx, FOUND, strlen(FOUND)))
		return 0;

	/* a state is single use */
	if (http(port, req, rx, sizeof(rx)) ||
	    strncmp(rx, GONE, strlen(GONE))) {
		lwsl_err("%s: browser %d: state used twice: '%.200s'\n",
			 __func__, b->idx, rx);
		return -1;
	}

	return 1;
}

static void *
browser_thread(void *d)
{
	struct browser *b = (struct browser *)d;
	int n, r;

	for (n = 0; n < ROUNDS && !b->fails; n++) {
		if (login(b, port_big, 0) != 1)
			b->fails++;
		r = login(b, port_small, 1);
		if (r < 0)
			b->fails++;
		else
			b->found_small += r;
	}

	return NULL;
}

static void *
service_thread(void *d)
{
	struct svc *s = (struct svc *)d;

	while (!is_interrupted() && lws_service_tsi(context, 0, s->tsi) >= 0)
		;

	return NULL;
}

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	int n, threads, started = 0, browsing = 0, fails = 0, found = 0;
	struct lws_vhost *vh;
	void *retval;

	lws_context_info_defaults(&info, NULL);
	info.default_loglevel	= LLL_USER | LLL_ERR | LLL_WARN;
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	lws_snprintf(auth_url, sizeof(auth_url), "http://127.0.0.1:1");

	lwsl_user("LWS API selftest: oauth pending logins across service "
		  "threads\n");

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

	info.port		= 0;
	info.iface		= "127.0.0.1";
	info.protocols		= protocols;
	info.mounts		= &mount_oauth;

	info.vhost_name		= "big";
	info.pvo		= &pvo_big;
	vh = lws_create_vhost(context, &info);
	if (!vh)
		goto bail;
	port_big = lws_get_vhost_listen_port(vh);

	info.vhost_name		= "small";
	info.pvo		= &pvo_small;
	vh = lws_create_vhost(context, &info);
	if (!vh)
		goto bail;
	port_small = lws_get_vhost_listen_port(vh);

	for (started = 0; started < threads; started++) {
		svc[started].tsi = started;
		if (pthread_create(&svc[started].thread, NULL, service_thread,
				   &svc[started])) {
			lwsl_err("%s: can't start service thread\n", __func__);
			fails++;
			goto stop;
		}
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
		found += browsers[n].found_small;
	}

	pthread_mutex_lock(&lock);
	if (over_caps) {
		lwsl_err("%s: small was over its caps %d times\n", __func__,
			 over_caps);
		fails++;
	}
	pthread_mutex_unlock(&lock);

	if (!fails)
		lwsl_user("%s: %d threads, %d logins on big each claimed once, "
			  "%d of %d on small outlived the others' evictions\n",
			  __func__, threads, BROWSERS * ROUNDS, found,
			  BROWSERS * ROUNDS);

stop:
	pthread_mutex_lock(&lock);
	interrupted = 1;
	pthread_mutex_unlock(&lock);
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
