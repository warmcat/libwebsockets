/*
 * lws-api-test-captive-dns-smp
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * The captive portal's dns started and stopped from different service
 * threads (LWS_MAX_SMP > 1).  It listens on the thread that started it, so
 * stopping it from there closes it at once, and its port is free to start it
 * on again; stopping it from another thread hands it to its own to close.
 *
 * Each round, lws_captive_dns_start() is called on the next service thread,
 * alternating between --port and --port2, so if it is still listening from
 * the last round, it moves from that round's thread.  Our main thread, not a
 * service thread, asks it for an A record over UDP, which must be answered
 * with 127.0.0.1, and the port it moved from must stop answering a little
 * later.  Every third round, lws_captive_dns_stop() is called after, on the
 * same thread or the next one, and the port must stop answering: at once
 * from the same thread, a little later from another.  Meanwhile another
 * thread of ours keeps both ports busy with queries.
 *
 * Run under a thread sanitizer, nothing may be reported.  With LWS_MAX_SMP 1
 * everything is on the one service thread, and it must still all work.
 */

#include <libwebsockets.h>
#include <string.h>
#include <errno.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define THREADS_MAX		4
#define ROUNDS			12
#define QNAME			"detectportal.firefox.com"

enum {
	LWS_SW_PORT,
	LWS_SW_PORT2,
	LWS_SW_HELP,
};

static const struct lws_switches switches[] = {
	[LWS_SW_PORT]	= { "--port",	"UDP port for the even rounds" },
	[LWS_SW_PORT2]	= { "--port2",	"UDP port for the odd rounds" },
	[LWS_SW_HELP]	= { "--help",	"Show this help information" },
};

enum {
	OP_START,
	OP_STOP,
};

struct svc {
	pthread_t		thread;
	int			tsi;
};

static struct svc svc[THREADS_MAX];
static struct lws_context *cx;
static lws_sorted_usec_list_t sul_op[THREADS_MAX];

static int ports[2];

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
/* guarded by lock */
static int interrupted, op, op_port, op_done, op_result;

static int
get_locked(int *v)
{
	int r;

	pthread_mutex_lock(&lock);
	r = *v;
	pthread_mutex_unlock(&lock);

	return r;
}

/* on the service thread it was scheduled on */

static void
op_cb(lws_sorted_usec_list_t *sul)
{
	int o, p, r = 0;

	pthread_mutex_lock(&lock);
	o = op;
	p = op_port;
	pthread_mutex_unlock(&lock);

	if (o == OP_START)
		r = lws_captive_dns_start(cx, "127.0.0.1", p);
	else
		lws_captive_dns_stop(cx);

	pthread_mutex_lock(&lock);
	op_result = r;
	op_done = 1;
	pthread_mutex_unlock(&lock);
}

/* start or stop it on service thread tsi, and wait until it has been */

static int
do_op(int tsi, int o, int port)
{
	int n;

	pthread_mutex_lock(&lock);
	op = o;
	op_port = port;
	op_done = 0;
	pthread_mutex_unlock(&lock);

	lws_sul_schedule(cx, tsi, &sul_op[tsi], op_cb, 1);
	lws_cancel_service(cx);

	for (n = 0; n < 1000 && !get_locked(&op_done); n++)
		usleep(5000);

	if (!get_locked(&op_done)) {
		lwsl_err("%s: tsi %d never did op %d\n", __func__, tsi, o);
		return 1;
	}

	return get_locked(&op_result);
}

static size_t
mkq(uint8_t *b, size_t bl, uint16_t id)
{
	const char *p = QNAME, *dot;
	size_t pos = 12, l;

	memset(b, 0, 12);
	lws_ser_wu16be(b, id);
	lws_ser_wu16be(b + 2, 0x0100);	/* a query, recursion desired */
	lws_ser_wu16be(b + 4, 1);	/* one question */

	while (*p) {
		dot = strchr(p, '.');
		l = dot ? lws_ptr_diff_size_t(dot, p) : strlen(p);
		if (pos + 1 + l + 5 > bl)
			return 0;
		b[pos++] = (uint8_t)l;
		memcpy(b + pos, p, l);
		pos += l;
		p += l + !!dot;
	}
	b[pos++] = 0;
	lws_ser_wu16be(b + pos, 1);	/* A */
	lws_ser_wu16be(b + pos + 2, 1);	/* IN */

	return pos + 4;
}

/*
 * Ask it once on a connected UDP socket.  1 if it was answered with
 * 127.0.0.1, 0 if nobody is listening there, -1 if no answer came, or it was
 * the wrong one
 */

static int
ask(int port, uint16_t id)
{
	static const uint8_t lo[] = { 127, 0, 0, 1 };
	uint8_t q[64], r[256];
	struct sockaddr_in sin;
	struct timeval tv;
	int fd, ret = -1;
	ssize_t n;
	size_t ql;

	ql = mkq(q, sizeof(q), id);
	if (!ql)
		return -1;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return -1;

	tv.tv_sec = 0;
	tv.tv_usec = 300000;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const void *)&tv, sizeof(tv));

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons((uint16_t)port);
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	/* connected, so nobody listening comes back as ECONNREFUSED */
	if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) ||
	    send(fd, q, ql, 0) != (ssize_t)ql)
		goto out;

	n = recv(fd, r, sizeof(r), 0);
	if (n < 0) {
		if (errno == ECONNREFUSED)
			ret = 0;
		goto out;
	}

	/* our id, a response with no error, one answer ending with lo */
	if ((size_t)n >= ql + 4 && lws_ser_ru16be(r) == id &&
	    (r[2] & 0x80) && !(r[3] & 0x0f) && lws_ser_ru16be(r + 6) == 1 &&
	    !memcmp(r + n - 4, lo, 4))
		ret = 1;
	else
		lwsl_err("%s: wrong answer, %d bytes\n", __func__, (int)n);

out:
	close(fd);

	return ret;
}

/* both ports kept busy, whatever is listening on them, until we stop */

static void *
busy_thread(void *d)
{
	struct sockaddr_in sin;
	uint8_t q[64], r[256];
	uint16_t id = 0x8000;
	size_t ql;
	int fd, n;

	(void)d;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return NULL;

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	while (!get_locked(&interrupted)) {
		for (n = 0; n < 2; n++) {
			ql = mkq(q, sizeof(q), id++);
			sin.sin_port = htons((uint16_t)ports[n]);
			if (ql)
				(void)sendto(fd, q, ql, 0,
					     (struct sockaddr *)&sin,
					     sizeof(sin));
		}
		/* whatever came back, we don't need it */
		while (recv(fd, r, sizeof(r), MSG_DONTWAIT) > 0)
			;
		usleep(500);
	}

	close(fd);

	return NULL;
}

static void *
service_thread(void *d)
{
	struct svc *s = (struct svc *)d;

	while (!get_locked(&interrupted) &&
	       lws_service_tsi(cx, 0, s->tsi) >= 0)
		;

	return NULL;
}

int
main(int argc, const char **argv)
{
	int n, r, threads, started = 0, f = 0, moved = 0, cross = 0, busy = 0,
	    running = -1, last_tsi = 0;
	struct lws_context_creation_info info;
	pthread_t busy_th;
	uint16_t id = 1;
	const char *p;
	void *retval;

	if (lws_cmdline_option(argc, argv, switches[LWS_SW_HELP].sw)) {
		lws_switches_print_help(argv[0], switches,
					LWS_ARRAY_SIZE(switches));
		return 0;
	}

	lws_context_info_defaults(&info, NULL);
	info.default_loglevel	= LLL_USER | LLL_ERR | LLL_WARN;
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	lwsl_user("LWS API selftest: captive dns started and stopped across "
		  "service threads\n");

	p = lws_cmdline_option(argc, argv, switches[LWS_SW_PORT].sw);
	if (p)
		ports[0] = atoi(p);
	p = lws_cmdline_option(argc, argv, switches[LWS_SW_PORT2].sw);
	if (p)
		ports[1] = atoi(p);
	if (ports[0] <= 0 || ports[1] <= 0 || ports[0] == ports[1]) {
		lwsl_err("--port and --port2, two different ports, needed\n");
		return 1;
	}

	info.port		= CONTEXT_PORT_NO_LISTEN;
	info.options		|= LWS_SERVER_OPTION_CPD_BYPASS;
	info.count_threads	= LWS_MAX_SMP < THREADS_MAX ? LWS_MAX_SMP :
								THREADS_MAX;

	cx = lws_create_context(&info);
	if (!cx) {
		lwsl_err("lws init failed\n");
		return 1;
	}
	threads = lws_get_count_threads(cx);

	for (started = 0; started < threads; started++) {
		svc[started].tsi = started;
		if (pthread_create(&svc[started].thread, NULL, service_thread,
				   &svc[started])) {
			lwsl_err("%s: can't start service thread\n", __func__);
			f++;
			goto stop;
		}
	}

	if (pthread_create(&busy_th, NULL, busy_thread, NULL)) {
		lwsl_err("%s: can't start the busy thread\n", __func__);
		f++;
		goto stop;
	}
	busy = 1;

	for (n = 0; n < ROUNDS && !f; n++) {
		int port = ports[n & 1], tsi = n % threads, stop_tsi, tries;

		if (do_op(tsi, OP_START, port)) {
			lwsl_err("%s: round %d: start on tsi %d failed\n",
				 __func__, n, tsi);
			f++;
			break;
		}

		/* UDP may be lost, even on loopback: a few goes */
		for (tries = 0, r = -1; tries < 5 && r != 1; tries++)
			r = ask(port, id++);
		if (r != 1) {
			lwsl_err("%s: round %d: not answered\n", __func__, n);
			f++;
			break;
		}

		if (running >= 0) {
			/*
			 * It moved from the last round's port, on the same
			 * thread at once, from another a little later
			 */
			for (tries = 0, r = 1; tries < 20 && r == 1; tries++) {
				r = ask(ports[running], id++);
				if (r == 1)
					usleep(10000);
			}
			if (r == 1) {
				lwsl_err("%s: round %d: the port it moved from "
					 "still answers\n", __func__, n);
				f++;
				break;
			}
			moved++;
			cross += last_tsi != tsi;
		}
		running = n & 1;
		last_tsi = tsi;

		if (n % 3 != 2)
			continue;

		/* stopped, on its own thread, or on every other go, another */
		stop_tsi = (n & 1) ? tsi : (tsi + 1) % threads;
		if (do_op(stop_tsi, OP_STOP, 0)) {
			f++;
			break;
		}
		cross += stop_tsi != tsi;

		for (tries = 0, r = 1; tries < (stop_tsi == tsi ? 1 : 20) &&
						r == 1; tries++) {
			r = ask(port, id++);
			if (r == 1)
				usleep(10000);
		}
		if (r == 1) {
			lwsl_err("%s: round %d: still answering after stopping "
				 "on tsi %d\n", __func__, n, stop_tsi);
			f++;
		}
		running = -1;
	}

	/* the last one, from where it is */
	if (!f && running >= 0 && do_op(last_tsi, OP_STOP, 0))
		f++;

	if (!f)
		lwsl_user("%s: %d threads, %d rounds answered, moved %d times, "
			  "%d of the moves and stops from another thread\n",
			  __func__, threads, ROUNDS, moved, cross);

stop:
	pthread_mutex_lock(&lock);
	interrupted = 1;
	pthread_mutex_unlock(&lock);
	lws_cancel_service(cx);

	if (busy)
		pthread_join(busy_th, &retval);

	while (started--)
		pthread_join(svc[started].thread, &retval);

	lws_context_destroy(cx);

	lwsl_user("Completed: %s\n", f ? "FAIL" : "PASS");

	return !!f;
}
