/*
 * lws-api-test-ss-server-foreach-smp
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * lws_ss_server_foreach_client() with the server's clients on different
 * service threads from the caller (LWS_MAX_SMP > 1).  Each client stream
 * must be called back about on its own thread, where any ss api may be used
 * on it, and the server's list of them is changed by every thread.
 *
 * A raw Secure Streams server is made on tsi 0.  CLIENTS threads of our own,
 * not service threads, connect to it with plain sockets, each connection,
 * and its accepted stream, going on whichever service thread is least busy.
 * Once they are all accepted, a timer on tsi 0 calls
 * lws_ss_server_foreach_client() ROUNDS times, and the callback, which must
 * be on the thread the client stream was created on, asks it to send a byte
 * with lws_ss_request_tx().  Every client must get ROUNDS bytes.
 *
 * Run under a thread sanitizer, nothing may be reported.  With LWS_MAX_SMP 1
 * everything is on the one service thread, and it must still all work.
 */

#include <libwebsockets.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define THREADS_MAX		4
#define CLIENTS			6
#define ROUNDS			20
#define ROUND_INTERVAL_MS	5

struct svc {
	pthread_t		thread;
	int			tsi;
};

struct client {
	pthread_t		thread;
	int			idx;
	int			got;
	int			fails;
};

/* the server's, and each accepted stream's, user object */

typedef struct fec {
	struct lws_ss_handle	*ss;
	void			*opaque;
	pthread_t		creator;	/* the thread it's serviced on */
	int			pending;	/* bytes asked for, not sent */
	char			is_template;
} fec_t;

/* what the callback is given: it must still be there on the other threads */

struct fec_arg {
	uint32_t		magic;
};

#define FEC_ARG_MAGIC		0x66656331

static const struct fec_arg fec_arg = { FEC_ARG_MAGIC };

static struct svc svc[THREADS_MAX];
static struct client clients[CLIENTS];
static struct lws_context *context;
static struct lws_ss_handle *server;
static lws_sorted_usec_list_t sul_round;
static int port;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
/* guarded by lock */
static int interrupted, listening, accepted, rounds, fails,
	   creating_template, threads_seen;
static pthread_t seen[THREADS_MAX];

static int
locked(int *v, int add)
{
	int r;

	pthread_mutex_lock(&lock);
	*v += add;
	r = *v;
	pthread_mutex_unlock(&lock);

	return r;
}

static int
is_template(fec_t *m)
{
	int t;

	pthread_mutex_lock(&lock);
	t = creating_template || m->is_template;
	pthread_mutex_unlock(&lock);

	return t;
}

static void
saw_thread(pthread_t t)
{
	int n;

	pthread_mutex_lock(&lock);
	for (n = 0; n < threads_seen; n++)
		if (pthread_equal(seen[n], t))
			break;
	if (n == threads_seen && threads_seen < THREADS_MAX)
		seen[threads_seen++] = t;
	pthread_mutex_unlock(&lock);
}

/* about one of the server's clients, which must be on its own thread */

static void
foreach_cb(struct lws_ss_handle *h, void *arg)
{
	fec_t *m = (fec_t *)lws_ss_to_user_object(h);
	const struct fec_arg *a = (const struct fec_arg *)arg;

	if (!a || a->magic != FEC_ARG_MAGIC) {
		lwsl_err("%s: wrong arg\n", __func__);
		locked(&fails, 1);
		return;
	}

	if (!pthread_equal(pthread_self(), m->creator)) {
		lwsl_err("%s: called back off the client's thread\n", __func__);
		locked(&fails, 1);
		return;
	}

	m->pending++;
	if (lws_ss_request_tx(h))
		locked(&fails, 1);
}

static void
round_cb(lws_sorted_usec_list_t *sul)
{
	lws_ss_server_foreach_client(server, foreach_cb, (void *)&fec_arg);

	if (locked(&rounds, 1) < ROUNDS)
		lws_sul_schedule(context, 0, &sul_round, round_cb,
				 ROUND_INTERVAL_MS * LWS_US_PER_MS);
}

static lws_ss_state_return_t
fec_rx(void *userobj, const uint8_t *buf, size_t len, int flags)
{
	return LWSSSSRET_OK;
}

static lws_ss_state_return_t
fec_tx(void *userobj, lws_ss_tx_ordinal_t ord, uint8_t *buf, size_t *len,
       int *flags)
{
	fec_t *m = (fec_t *)userobj;
	size_t n = (size_t)m->pending;

	if (!n)
		return LWSSSSRET_TX_DONT_SEND;
	if (n > *len)
		n = *len;

	memset(buf, 'x', n);
	*len = n;
	*flags = LWSSS_FLAG_SOM | LWSSS_FLAG_EOM;
	m->pending -= (int)n;
	if (m->pending)
		return lws_ss_request_tx(m->ss);

	return LWSSSSRET_OK;
}

static lws_ss_state_return_t
fec_state(void *userobj, void *sh, lws_ss_constate_t state,
	  lws_ss_tx_ordinal_t ack)
{
	fec_t *m = (fec_t *)userobj;

	if (is_template(m))
		return LWSSSSRET_OK;

	if (state == LWSSSCS_CREATING) {
		m->creator = pthread_self();
		saw_thread(m->creator);
		if (locked(&accepted, 1) == CLIENTS)
			lws_sul_schedule(context, 0, &sul_round, round_cb, 1);
	}

	return LWSSSSRET_OK;
}

/* on tsi 0 once the system is up: the server stream */

static int
smd_cb(void *opaque, lws_smd_class_t c, lws_usec_t ts, void *buf, size_t len)
{
	lws_ss_info_t ssi;
	int r;

	if (!(c & LWSSMDCL_SYSTEM_STATE) ||
	    lws_json_simple_strcmp(buf, len, "\"state\":", "OPERATIONAL"))
		return 0;

	memset(&ssi, 0, sizeof(ssi));
	ssi.handle_offset		= offsetof(fec_t, ss);
	ssi.opaque_user_data_offset	= offsetof(fec_t, opaque);
	ssi.rx				= fec_rx;
	ssi.tx				= fec_tx;
	ssi.state			= fec_state;
	ssi.user_alloc			= sizeof(fec_t);
	ssi.streamtype			= "fecraw";

	pthread_mutex_lock(&lock);
	creating_template = 1;
	pthread_mutex_unlock(&lock);
	r = lws_ss_create(context, 0, &ssi, NULL, &server, NULL, NULL);
	pthread_mutex_lock(&lock);
	creating_template = 0;
	if (!r)
		((fec_t *)lws_ss_to_user_object(server))->is_template = 1;
	pthread_mutex_unlock(&lock);

	if (r) {
		lwsl_err("%s: failed to create the server stream\n", __func__);
		locked(&fails, 1);
		return -1;
	}

	locked(&listening, 1);

	return 0;
}

/* a plain socket client: ROUNDS bytes, then it's done */

static void *
client_thread(void *d)
{
	struct client *c = (struct client *)d;
	struct sockaddr_in sin;
	struct timeval tv;
	char buf[64];
	ssize_t n;
	int fd;

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		c->fails++;
		return NULL;
	}

	tv.tv_sec = 10;
	tv.tv_usec = 0;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons((uint16_t)port);
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const void *)&tv, sizeof(tv)) ||
	    connect(fd, (struct sockaddr *)&sin, sizeof(sin))) {
		lwsl_err("%s: client %d: connect failed\n", __func__, c->idx);
		c->fails++;
		goto out;
	}

	while (c->got < ROUNDS) {
		n = read(fd, buf, sizeof(buf));
		if (n <= 0) {
			lwsl_err("%s: client %d: got %d of %d bytes\n",
				 __func__, c->idx, c->got, ROUNDS);
			c->fails++;
			break;
		}
		c->got += (int)n;
	}

	if (c->got > ROUNDS) {
		lwsl_err("%s: client %d: got %d bytes, not %d\n", __func__,
			 c->idx, c->got, ROUNDS);
		c->fails++;
	}

out:
	close(fd);

	return NULL;
}

static void *
service_thread(void *d)
{
	struct svc *s = (struct svc *)d;

	while (!locked(&interrupted, 0) &&
	       lws_service_tsi(context, 0, s->tsi) >= 0)
		;

	return NULL;
}

int
main(int argc, const char **argv)
{
	int n, threads, started = 0, connecting = 0, f = 0, w;
	struct lws_context_creation_info info;
	const char *p, *policy;
	void *retval;

	lws_context_info_defaults(&info, NULL);
	info.default_loglevel	= LLL_USER | LLL_ERR | LLL_WARN;
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	lwsl_user("LWS API selftest: SS server foreach client across service "
		  "threads\n");

	policy = lws_cmdline_option(argc, argv, "-c");
	p = lws_cmdline_option(argc, argv, "-p");
	if (!policy || !p) {
		lwsl_err("-c <policy JSON path> -p <its server port> needed\n");
		return 1;
	}
	port = atoi(p);

	info.port		= CONTEXT_PORT_NO_LISTEN;
	info.options		|= LWS_SERVER_OPTION_EXPLICIT_VHOSTS;
	info.pss_policies_json	= policy;
	info.early_smd_cb	= smd_cb;
	info.early_smd_class_filter = LWSSMDCL_SYSTEM_STATE;
	info.count_threads	= LWS_MAX_SMP < THREADS_MAX ? LWS_MAX_SMP :
								THREADS_MAX;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}
	threads = lws_get_count_threads(context);

	for (started = 0; started < threads; started++) {
		svc[started].tsi = started;
		if (pthread_create(&svc[started].thread, NULL, service_thread,
				   &svc[started])) {
			lwsl_err("%s: can't start service thread\n", __func__);
			f++;
			goto stop;
		}
	}

	for (w = 0; !locked(&listening, 0); w++) {
		if (w == 1000 || locked(&fails, 0)) {
			lwsl_err("%s: the server never came up\n", __func__);
			f++;
			goto stop;
		}
		usleep(10000);
	}

	for (connecting = 0; connecting < CLIENTS; connecting++) {
		clients[connecting].idx = connecting;
		if (pthread_create(&clients[connecting].thread, NULL,
				   client_thread, &clients[connecting])) {
			lwsl_err("%s: can't start client\n", __func__);
			f++;
			break;
		}
	}

	for (n = 0; n < connecting; n++) {
		pthread_join(clients[n].thread, &retval);
		f += clients[n].fails;
	}

	if (!f && !locked(&fails, 0))
		lwsl_user("%s: %d threads, %d clients accepted on %d of them, "
			  "each called back about on its own %d times\n",
			  __func__, threads, CLIENTS, locked(&threads_seen, 0),
			  ROUNDS);

stop:
	locked(&interrupted, 1);
	lws_cancel_service(context);

	while (started--)
		pthread_join(svc[started].thread, &retval);

	lws_context_destroy(context);

	f += locked(&fails, 0);
	lwsl_user("Completed: %s\n", f ? "FAIL" : "PASS");

	return !!f;
}
