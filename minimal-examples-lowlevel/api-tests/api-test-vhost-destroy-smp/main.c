/*
 * lws-api-test-vhost-destroy-smp
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * A vhost's listeners, destroyed from a thread other than theirs.  With
 * LWS_MAX_SMP > 1 on Linux, each service thread has a listener of its own on
 * the vhost's port (SO_REUSEPORT), which only that thread may change, since
 * it reads the listener's vhost and protocol without a lock when it accepts.
 *
 * Two raw vhosts, "va" and "vb", listen on the same 127.0.0.1 port, so they
 * share va's listeners.  Every accepted connection is sent the name of the
 * vhost it was accepted on, and closed.  A plain blocking socket client on
 * our own thread, not a service thread, connects to the port each time.
 *
 *  - Before anything is destroyed, every connection is served by "va".
 *
 *  - Our own thread destroys "va": its listeners are passed to "vb", each by
 *    its own service thread.  Every connection after that is served by "vb",
 *    and none is refused.
 *
 *  - A service thread destroys "vb": nothing else shares the listeners, so
 *    they are closed, each by its own thread, and connections are refused.
 *
 * Run under a thread sanitizer, nothing may be reported.  With LWS_MAX_SMP 1
 * there is no other thread that may use the context while it is serviced,
 * so there is nothing to test.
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

#define THREADS_MAX		4
#define TRIES			24
#define DEADLINE_US		(10 * LWS_US_PER_SEC)

struct svc {
	pthread_t		thread;
	int			tsi;
};

static struct svc svc[THREADS_MAX];
static struct lws_context *context;
static struct lws_vhost *va, *vb;
static lws_sorted_usec_list_t sul_destroy_vb;
static int threads, port;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
/* guarded by lock */
static int interrupted, on_pt[THREADS_MAX];

static int
is_interrupted(void)
{
	int i;

	pthread_mutex_lock(&lock);
	i = interrupted;
	pthread_mutex_unlock(&lock);

	return i;
}

static int
callback_name(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	      void *in, size_t len)
{
	uint8_t buf[LWS_PRE + 16];
	const char *name;
	size_t n;

	switch (reason) {
	case LWS_CALLBACK_RAW_ADOPT:
		pthread_mutex_lock(&lock);
		on_pt[lws_get_tsi(wsi) % THREADS_MAX]++;
		pthread_mutex_unlock(&lock);
		lws_callback_on_writable(wsi);
		break;

	case LWS_CALLBACK_RAW_WRITEABLE:
		name = lws_get_vhost_name(lws_get_vhost(wsi));
		n = strlen(name);
		if (n > sizeof(buf) - LWS_PRE)
			return -1;
		memcpy(buf + LWS_PRE, name, n);
		if (lws_write(wsi, buf + LWS_PRE, n, LWS_WRITE_RAW) != (int)n)
			return -1;
		/* it's sent: let the client see it, then the close */
		return -1;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static const struct lws_protocols protocols[] = {
	{ "name", callback_name, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

/*
 * Connect to the port from our own thread: the vhost name we are sent into
 * buf, 0, or -1 if refused, or -2 for anything else
 */

static int
client(char *buf, size_t len)
{
	struct sockaddr_in sin;
	struct timeval tv;
	size_t got = 0;
	ssize_t n;
	int fd, r = 0;

	if (!len)
		return -2;
	/* the reads leave at least the last byte as the terminating NUL */
	memset(buf, 0, len);

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		return -2;

	tv.tv_sec = 3;
	tv.tv_usec = 0;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons((uint16_t)port);
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const void *)&tv, sizeof(tv)) ||
	    connect(fd, (struct sockaddr *)&sin, sizeof(sin))) {
		r = errno == ECONNREFUSED ? -1 : -2;
		goto out;
	}

	while (got < len - 1) {
		n = read(fd, buf + got, len - 1 - got);
		if (n < 0) {
			r = -2;
			goto out;
		}
		if (!n)
			break;
		got += (size_t)n;
	}

out:
	close(fd);

	return r;
}

/* every one of TRIES connections must be served by vhost name */

static int
all_served_by(const char *name)
{
	char buf[32];
	int n, r;

	for (n = 0; n < TRIES; n++) {
		r = client(buf, sizeof(buf));
		if (r || strcmp(buf, name)) {
			lwsl_err("%s: try %d: %d '%s', not '%s'\n", __func__,
				 n, r, buf, name);
			return 0;
		}
	}

	return 1;
}

/* on a service thread: it destroys vb, not our own thread */

static void
sul_destroy_vb_cb(lws_sorted_usec_list_t *sul)
{
	(void)sul;

	lws_vhost_destroy(vb);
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
	int n, started, refused = 0, result = 1;
	lws_usec_t deadline;
	char buf[32];
	void *retval;

	lws_context_info_defaults(&info, NULL);
	info.default_loglevel	= LLL_USER | LLL_ERR | LLL_WARN;
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	lwsl_user("LWS API selftest: vhost destroy with listeners on other "
		  "threads\n");

	info.port		= CONTEXT_PORT_NO_LISTEN;
	info.options		|= LWS_SERVER_OPTION_EXPLICIT_VHOSTS;
	info.fd_limit_per_thread = 0;
	info.count_threads	= LWS_MAX_SMP < THREADS_MAX ? LWS_MAX_SMP :
								THREADS_MAX;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("%s: context creation failed\n", __func__);
		return 1;
	}

	threads = lws_get_count_threads(context);
	if (threads < 2) {
		lwsl_user("%s: one service thread, nothing to test\n",
			  __func__);
		result = 0;
		goto bail;
	}

	info.port		= 0;
	info.iface		= "127.0.0.1";
	info.protocols		= protocols;
	info.options		= LWS_SERVER_OPTION_ADOPT_APPLY_LISTEN_ACCEPT_CONFIG;
	info.listen_accept_role	= "raw-skt";
	info.listen_accept_protocol = "name";

	info.vhost_name		= "va";
	va = lws_create_vhost(context, &info);
	if (!va) {
		lwsl_err("%s: vhost va creation failed\n", __func__);
		goto bail;
	}
	port = lws_get_vhost_listen_port(va);

	/* on va's port: it shares va's listeners */
	info.port		= port;
	info.vhost_name		= "vb";
	vb = lws_create_vhost(context, &info);
	if (!vb) {
		lwsl_err("%s: vhost vb creation failed\n", __func__);
		goto bail;
	}

	for (started = 0; started < threads; started++) {
		svc[started].tsi = started;
		if (pthread_create(&svc[started].thread, NULL, service_thread,
				   &svc[started])) {
			lwsl_err("%s: can't start service thread\n", __func__);
			break;
		}
	}
	if (started != threads)
		goto stop;

	if (!all_served_by("va"))
		goto stop;
	lwsl_user("%s: every connection served by va\n", __func__);

	/* not a service thread: each listener is passed on by its own */
	lws_vhost_destroy(va);

	if (!all_served_by("vb"))
		goto stop;
	lwsl_user("%s: va destroyed, every connection served by vb\n",
		  __func__);

	/* a service thread, not necessarily the listeners' */
	lws_sul_schedule(context, threads - 1, &sul_destroy_vb,
			 sul_destroy_vb_cb, 1);

	/* every listener is closed, each by its own thread, before long */
	deadline = lws_now_usecs() + DEADLINE_US;
	while (lws_now_usecs() < deadline && refused < TRIES) {
		n = client(buf, sizeof(buf));
		if (n == -1)
			refused++;
		else {
			refused = 0;
			usleep(10000);
		}
	}
	if (refused < TRIES) {
		lwsl_err("%s: still connectable after vb destroyed\n", __func__);
		goto stop;
	}
	lwsl_user("%s: vb destroyed, connections refused\n", __func__);

	result = 0;

stop:
	pthread_mutex_lock(&lock);
	interrupted = 1;
	pthread_mutex_unlock(&lock);
	lws_cancel_service(context);

	while (started--)
		pthread_join(svc[started].thread, &retval);

	lws_sul_cancel(&sul_destroy_vb);

	lwsl_user("%d threads, accepted by thread: %d %d %d %d\n", threads,
		  on_pt[0], on_pt[1], on_pt[2], on_pt[3]);

bail:
	lws_context_destroy(context);

	lwsl_user("Completed: %s\n", result ? "FAIL" : "PASS");

	return result;
}
