/*
 * lws-api-test-openmetrics-prox-smp
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * The openmetrics proxy's two halves, with their connections on different
 * service threads (LWS_MAX_SMP > 1).  A scraper's http connection to
 * "lws-openmetrics-prox-agg" is answered with the dump of the ws client of
 * "lws-openmetrics-prox-server" it names, and the two connections act on each
 * other: the scraper side asks the client side to trigger its client, the
 * client side has the scraper side start its response when the dump is in,
 * the scraper side reads the dump out of the client side's lwsac, and the
 * scraper side is closed when the client goes.  Only a connection's own
 * thread may use lws apis on it, so each must be handed to the other's.
 *
 * Accepted connections go on the least busy service thread, so the scraper's
 * and the clients' are spread over them.
 *
 *  - Two ws clients join, as "dev0" and "dev1", from the service threads.
 *
 *  - A thread of our own, not a service thread, scrapes each of them in turn
 *    with a plain socket, SCRAPES times: each scrape must be answered 200
 *    with exactly the dump of the client it named, sent in fragments.
 *
 *  - The last time dev1 is asked for its dump, it leaves instead: the scrape
 *    waiting for it must be closed, with no response.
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
#include "protocol_lws_openmetrics_export.c"

#define THREADS_MAX		4
#define CLIENTS			2
#define SCRAPES			8
#define FRAGS			3

struct svc {
	pthread_t		thread;
	int			tsi;
};

struct omc {
	lws_sorted_usec_list_t	sul_connect;
	struct lws		*wsi;
	int			idx;
	int			tsi;
	/* only the client's own service thread uses these */
	int			greet_sent;
	int			frags_sent;	/* of the dump being sent */
	int			dumping;
};

static struct svc svc[THREADS_MAX];
static struct omc omc[CLIENTS];
static struct lws_context *cx;
static struct lws_vhost *vh_cli;
static int threads, port_agg, port_srv;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
/* guarded by lock */
static int interrupted, greeted, triggers[CLIENTS], leave_at, left,
	   cli_failed;

static int
is_interrupted(void)
{
	int i;

	pthread_mutex_lock(&lock);
	i = interrupted;
	pthread_mutex_unlock(&lock);

	return i;
}

static void
frag(int idx, int n, char *buf, size_t len)
{
	switch (n) {
	case 0:
		lws_snprintf(buf, len, "# TYPE dev%d_up gauge\n", idx);
		break;
	case 1:
		lws_snprintf(buf, len, "dev%d_up %d\n", idx, idx + 1);
		break;
	default:
		lws_snprintf(buf, len, "# EOF %d\n", idx);
		break;
	}
}

/* the dump the scraper must get for client idx */

static void
expected(int idx, char *buf, size_t len)
{
	size_t n = 0;
	int f;

	for (f = 0; f < FRAGS && n < len; f++) {
		frag(idx, f, buf + n, len - n);
		n += strlen(buf + n);
	}
}

static int
callback_cli(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	     void *in, size_t len)
{
	struct omc *c = (struct omc *)lws_get_opaque_user_data(wsi);
	uint8_t buf[LWS_PRE + 64];
	size_t l;
	int leave;

	switch (reason) {
	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_err("%s: %s\n", __func__, in ? (const char *)in : "?");
		pthread_mutex_lock(&lock);
		cli_failed++;
		pthread_mutex_unlock(&lock);
		break;

	case LWS_CALLBACK_CLIENT_ESTABLISHED:
		lws_callback_on_writable(wsi);
		break;

	case LWS_CALLBACK_CLIENT_RECEIVE:
		/* the proxy asks us for our dump */
		pthread_mutex_lock(&lock);
		leave = ++triggers[c->idx] == leave_at && c->idx == 1;
		if (leave)
			left = 1;
		pthread_mutex_unlock(&lock);

		if (leave) {
			lwsl_user("%s: dev1 leaves instead of its dump\n",
				  __func__);
			return -1;
		}

		c->dumping = 1;
		c->frags_sent = 0;
		lws_callback_on_writable(wsi);
		break;

	case LWS_CALLBACK_CLIENT_WRITEABLE:
		if (!c->greet_sent) {
			/* the path the scraper asks for us by */
			l = (size_t)lws_snprintf((char *)buf + LWS_PRE,
						 sizeof(buf) - LWS_PRE,
						 "dev%d", c->idx);
			if (lws_write(wsi, buf + LWS_PRE, l,
				      LWS_WRITE_TEXT) < (int)l)
				return -1;
			c->greet_sent = 1;

			pthread_mutex_lock(&lock);
			greeted++;
			pthread_cond_broadcast(&cond);
			pthread_mutex_unlock(&lock);
			break;
		}

		if (!c->dumping)
			break;

		/* one fragment of the dump each time */
		frag(c->idx, c->frags_sent, (char *)buf + LWS_PRE,
		     sizeof(buf) - LWS_PRE);
		l = strlen((char *)buf + LWS_PRE);
		if (lws_write(wsi, buf + LWS_PRE, l,
			      (enum lws_write_protocol)lws_write_ws_flags(
				      LWS_WRITE_TEXT, !c->frags_sent,
				      c->frags_sent == FRAGS - 1)) < (int)l)
			return -1;

		if (++c->frags_sent == FRAGS)
			c->dumping = 0;
		else
			lws_callback_on_writable(wsi);
		break;

	case LWS_CALLBACK_CLIENT_CLOSED:
		c->wsi = NULL;
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

/* the plugin's other two protocols are built in too, and do nothing here */
static const struct lws_protocols protocols_agg[] = {
	{ "http", lws_callback_http_dummy, 0, 0, 0, NULL, 0 },
	LWS_PLUGIN_PROTOCOL_LWS_OPENMETRICS_PROX_AGG,
	LWS_PLUGIN_PROTOCOL_LWS_OPENMETRICS_EXPORT,
	LWS_PLUGIN_PROTOCOL_LWS_OPENMETRICS_PROX_CLIENT,
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocols protocols_srv[] = {
	{ "http", lws_callback_http_dummy, 0, 0, 0, NULL, 0 },
	LWS_PLUGIN_PROTOCOL_LWS_OPENMETRICS_PROX_SERVER,
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocols protocols_cli[] = {
	{ "lws-openmetrics-prox-server", callback_cli, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

/* on the client's service thread */

static void
sul_connect_cb(lws_sorted_usec_list_t *sul)
{
	struct omc *c = lws_container_of(sul, struct omc, sul_connect);
	struct lws_client_connect_info i;

	memset(&i, 0, sizeof(i));
	i.context		= cx;
	i.vhost			= vh_cli;
	i.address		= "127.0.0.1";
	i.host			= i.address;
	i.origin		= i.address;
	i.port			= port_srv;
	i.path			= "/";
	i.protocol		= "lws-openmetrics-prox-server";
	i.opaque_user_data	= c;
	i.pwsi			= &c->wsi;

	if (!lws_client_connect_via_info(&i)) {
		pthread_mutex_lock(&lock);
		cli_failed++;
		pthread_cond_broadcast(&cond);
		pthread_mutex_unlock(&lock);
	}
}

/*
 * Scrape client idx from our own thread: 0 if answered 200 with its dump,
 * 1 if closed with no response, or -1 for anything else
 */

static int
scrape(int idx)
{
	char req[64], rx[1024], exp[256], *body;
	struct sockaddr_in sin;
	struct timeval tv;
	size_t got = 0;
	ssize_t n;
	int fd, r = -1;

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;

	tv.tv_sec = 5;
	tv.tv_usec = 0;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const void *)&tv, sizeof(tv));

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons((uint16_t)port_agg);
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)))
		goto out;

	n = lws_snprintf(req, sizeof(req), "GET /dev%d HTTP/1.1\r\n"
			 "Host: localhost\r\n\r\n", idx);
	if (write(fd, req, (size_t)n) != n)
		goto out;

	while (got < sizeof(rx) - 1) {
		n = read(fd, rx + got, sizeof(rx) - 1 - got);
		if (n < 0) {
			lwsl_err("%s: dev%d: no answer\n", __func__, idx);
			goto out;
		}
		if (!n)
			break;
		got += (size_t)n;
	}
	rx[got] = '\0';

	if (!got) {
		r = 1;
		goto out;
	}

	expected(idx, exp, sizeof(exp));
	body = strstr(rx, "\r\n\r\n");
	if (strncmp(rx, "HTTP/1.1 200", 12) || !body ||
	    strcmp(body + 4, exp)) {
		lwsl_err("%s: dev%d: unexpected '%s'\n", __func__, idx, rx);
		goto out;
	}

	r = 0;

out:
	close(fd);

	return r;
}

static void *
service_thread(void *d)
{
	struct svc *s = (struct svc *)d;

	while (!is_interrupted() && lws_service_tsi(cx, 0, s->tsi) >= 0)
		;

	return NULL;
}

int
main(int argc, const char **argv)
{
	static const struct lws_protocol_vhost_options pvo_bind = {
		NULL, NULL, "proxy-side-bind-name", "omp"
	}, pvo_srv = {
		NULL, &pvo_bind, "lws-openmetrics-prox-server", ""
	}, pvo_agg = {
		NULL, &pvo_bind, "lws-openmetrics-prox-agg", ""
	};
	static const struct lws_http_mount mount_agg = {
		.mountpoint		= "/",
		.mountpoint_len		= 1,
		.origin			= "lws-openmetrics-prox-agg",
		.origin_protocol	= LWSMPRO_CALLBACK,
		/* it's given the url after the mountpoint, the client's path */
		.protocol		= "lws-openmetrics-prox-agg",
	};
	struct lws_context_creation_info info;
	int n, started = 0, ok = 0, result = 1;
	lws_usec_t deadline;
	void *retval;

	lws_context_info_defaults(&info, NULL);
	info.default_loglevel	= LLL_USER | LLL_ERR | LLL_WARN;
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	lwsl_user("LWS API selftest: openmetrics proxy across service "
		  "threads\n");

	info.port		= CONTEXT_PORT_NO_LISTEN;
	info.options		|= LWS_SERVER_OPTION_EXPLICIT_VHOSTS;
	info.fd_limit_per_thread = 0;
	info.count_threads	= LWS_MAX_SMP < THREADS_MAX ? LWS_MAX_SMP :
								THREADS_MAX;

	cx = lws_create_context(&info);
	if (!cx) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	threads = lws_get_count_threads(cx);

	info.iface		= "127.0.0.1";
	info.port		= 0;

	info.vhost_name		= "om-agg";
	info.protocols		= protocols_agg;
	info.pvo		= &pvo_agg;
	info.mounts		= &mount_agg;
	if (!lws_create_vhost(cx, &info))
		goto bail;
	port_agg = lws_get_vhost_listen_port(lws_get_vhost_by_name(cx,
								   "om-agg"));

	info.vhost_name		= "om-srv";
	info.protocols		= protocols_srv;
	info.pvo		= &pvo_srv;
	info.mounts		= NULL;
	if (!lws_create_vhost(cx, &info))
		goto bail;
	port_srv = lws_get_vhost_listen_port(lws_get_vhost_by_name(cx,
								   "om-srv"));

	info.vhost_name		= "om-cli";
	info.iface		= NULL;
	info.port		= CONTEXT_PORT_NO_LISTEN;
	info.protocols		= protocols_cli;
	info.pvo		= NULL;
	vh_cli = lws_create_vhost(cx, &info);
	if (!vh_cli)
		goto bail;

	/* dev1 leaves when it is asked for the dump of the last scrape */
	leave_at = SCRAPES + 1;

	/*
	 * Each client connects from its own service thread.  Scheduled before
	 * the threads run: with LWS_MAX_SMP 1 nothing wakes a service thread
	 * already in its wait for a sul another thread gives it.
	 */
	for (n = 0; n < CLIENTS; n++) {
		omc[n].idx = n;
		omc[n].tsi = n % threads;
		lws_sul_schedule(cx, omc[n].tsi, &omc[n].sul_connect,
				 sul_connect_cb, 1);
	}

	for (started = 0; started < threads; started++) {
		svc[started].tsi = started;
		if (pthread_create(&svc[started].thread, NULL, service_thread,
				   &svc[started])) {
			lwsl_err("%s: can't start service thread\n", __func__);
			goto stop;
		}
	}

	pthread_mutex_lock(&lock);
	deadline = lws_now_usecs() + 10 * LWS_US_PER_SEC;
	while (greeted < CLIENTS && !cli_failed &&
	       lws_now_usecs() < deadline) {
		struct timespec ts;

		clock_gettime(CLOCK_REALTIME, &ts);
		ts.tv_nsec += 100000000;
		if (ts.tv_nsec >= 1000000000) {
			ts.tv_sec++;
			ts.tv_nsec -= 1000000000;
		}
		pthread_cond_timedwait(&cond, &lock, &ts);
	}
	n = greeted;
	pthread_mutex_unlock(&lock);
	if (n < CLIENTS) {
		lwsl_err("%s: clients didn't join\n", __func__);
		goto stop;
	}

	/*
	 * The proxy may not have seen the greet we sent yet: the first scrape
	 * of each may go unanswered.  After that, every one must be.
	 */
	for (n = 0; n < SCRAPES * CLIENTS; n++) {
		int r = scrape(n % CLIENTS), tries = 0;

		while (r && n < CLIENTS && ++tries < 5)
			r = scrape(n % CLIENTS);
		if (r) {
			lwsl_err("%s: scrape %d of dev%d failed\n", __func__,
				 n / CLIENTS, n % CLIENTS);
			goto stop;
		}
		ok++;
	}
	lwsl_user("%s: %d scrapes answered with their client's dump\n",
		  __func__, ok);

	/* dev1 leaves instead of answering this one */
	if (scrape(1) != 1) {
		lwsl_err("%s: scrape of a leaving client wasn't closed\n",
			 __func__);
		goto stop;
	}

	pthread_mutex_lock(&lock);
	n = left;
	pthread_mutex_unlock(&lock);
	if (!n) {
		lwsl_err("%s: dev1 never asked to leave\n", __func__);
		goto stop;
	}
	lwsl_user("%s: dev1 left, its scrape was closed\n", __func__);

	result = 0;

stop:
	pthread_mutex_lock(&lock);
	interrupted = 1;
	pthread_mutex_unlock(&lock);
	lws_cancel_service(cx);

	while (started--)
		pthread_join(svc[started].thread, &retval);

	for (n = 0; n < CLIENTS; n++)
		lws_sul_cancel(&omc[n].sul_connect);

bail:
	lws_context_destroy(cx);

	lwsl_user("Completed: %s\n", result ? "FAIL" : "PASS");

	return result;
}
