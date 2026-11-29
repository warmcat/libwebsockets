/*
 * lws-api-test-dnssec-monitor-smp
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * The dnssec-monitor proxy's lines for every browser, eg, what came of a
 * forced reissue or the new external addresses, come from SMD on tsi 0,
 * while the browsers' ws connections are on any service thread
 * (LWS_MAX_SMP > 1).  monitor_ui_broadcast() (monitor-serials.c) hands each
 * line to every browser's own thread, which queues it with
 * monitor_ui_push(), while the list of browsers changes under the vhd lock.
 *
 * CLIENTS ws clients connect to a server whose browser legs are listed and
 * written out the way the proxy's are, and which go on whichever service
 * thread is least busy.  Once they are all up, a thread of our own, not a
 * service thread, broadcasts LINES numbered lines, pausing now and then so
 * that some go out while others are still being handed over.  Every client
 * must get every line, once, in order.
 *
 * Run under a thread sanitizer, nothing may be reported.  With LWS_MAX_SMP 1
 * everything is on the one service thread, and it must still all work.
 */

#include <libwebsockets.h>
#include <string.h>
#include <stdlib.h>
#include <pthread.h>
#include <unistd.h>

#include "private.h"

#define THREADS_MAX		4
#define CLIENTS			6
#define LINES			200

struct svc {
	pthread_t		thread;
	int			tsi;
};

/* the client end: what it has had of the lines */

struct pss_cli {
	char			part[32]; /* a line a read ended partway through */
	size_t			plen;
	int			idx;
	int			next;	/* the seq it expects next */
};

static struct svc svc[THREADS_MAX];
static struct lws_context *context;
static lws_sorted_usec_list_t sul_connect;
static struct vhd vhd;
static int port;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
/* guarded by lock */
static int interrupted, up, done, fails;
static unsigned int server_tsis;	/* bit per tsi a browser leg is on */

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

/* the browser legs, listed and written out the way the proxy's are */

static int
callback_ui(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	    void *in, size_t len)
{
	struct pss *pss = (struct pss *)user;

	switch (reason) {
	case LWS_CALLBACK_ESTABLISHED:
		pss->magic	= PSS_MAGIC;
		pss->wsi	= wsi;
		pss->vhd	= &vhd;

		lws_pthread_mutex_lock(&vhd.lock); /* +++++++++++++++++++++ vhd */
		lws_dll2_add_tail(&pss->list, &vhd.ui_clients);
		lws_pthread_mutex_unlock(&vhd.lock); /* ------------------- vhd */

		pthread_mutex_lock(&lock);
		server_tsis |= 1u << lws_get_tsi(wsi);
		pthread_mutex_unlock(&lock);
		locked(&up, 1);
		break;

	case LWS_CALLBACK_SERVER_WRITEABLE:
		if (!pss->ui_tx_len)
			break;
		if (lws_write(wsi, &pss->ui_tx[LWS_PRE], pss->ui_tx_len,
			      LWS_WRITE_TEXT) < (int)pss->ui_tx_len)
			return -1;
		pss->ui_tx_len = 0;
		break;

	case LWS_CALLBACK_CLOSED:
		if (pss->magic != PSS_MAGIC)
			break;
		lws_pthread_mutex_lock(&vhd.lock); /* +++++++++++++++++++++ vhd */
		lws_dll2_remove(&pss->list);
		lws_pthread_mutex_unlock(&vhd.lock); /* ------------------- vhd */
		pss->vhd = NULL;
		break;

	default:
		break;
	}

	return 0;
}

/* the browsers: each line must be the next one */

static int
callback_cli(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	     void *in, size_t len)
{
	struct pss_cli *pc = (struct pss_cli *)user;
	const char *p = (const char *)in, *e = p + len;
	size_t n;

	switch (reason) {
	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_err("%s: client connection failed: %s\n", __func__,
			 in ? (const char *)in : "?");
		locked(&fails, 1);
		break;

	case LWS_CALLBACK_CLIENT_ESTABLISHED:
		pc->idx = (int)(intptr_t)lws_get_opaque_user_data(wsi);
		break;

	case LWS_CALLBACK_CLIENT_RECEIVE:
		/*
		 * Only whole lines are queued, but a message may come in
		 * pieces, so a line may be split over two of them
		 */
		while (p < e) {
			const char *nl = memchr(p, '\n', lws_ptr_diff_size_t(e, p));

			n = lws_ptr_diff_size_t(nl ? nl : e, p);
			if (pc->plen + n >= sizeof(pc->part)) {
				lwsl_err("%s: client %d: overlong line\n",
					 __func__, pc->idx);
				locked(&fails, 1);
				return -1;
			}
			memcpy(pc->part + pc->plen, p, n);
			pc->plen += n;
			if (!nl)
				break; /* the rest is in the next piece */
			pc->part[pc->plen] = '\0';
			pc->plen = 0;

			if (strncmp(pc->part, "{\"seq\":", 7) ||
			    atoi(pc->part + 7) != pc->next) {
				lwsl_err("%s: client %d: wanted seq %d: '%s'\n",
					 __func__, pc->idx, pc->next, pc->part);
				locked(&fails, 1);
				return -1;
			}
			if (++pc->next == LINES)
				locked(&done, 1);
			p = nl + 1;
		}
		if (lws_is_final_fragment(wsi) && pc->plen) {
			lwsl_err("%s: client %d: message ends partway through "
				 "a line\n", __func__, pc->idx);
			locked(&fails, 1);
			return -1;
		}
		break;

	default:
		break;
	}

	return 0;
}

static const struct lws_protocols protocols[] = {
	{ "http", lws_callback_http_dummy, 0, 0, 0, NULL, 0 },
	{ "ui", callback_ui, sizeof(struct pss), 1024, 0, NULL, 0 },
	{ "ui-cli", callback_cli, sizeof(struct pss_cli), 4096, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static void *
service_thread(void *d)
{
	struct svc *s = (struct svc *)d;

	while (!locked(&interrupted, 0) &&
	       lws_service_tsi(context, 0, s->tsi) >= 0)
		;

	return NULL;
}

/* on tsi 0: the clients; their server ends go on the least busy threads */

static void
connect_cb(lws_sorted_usec_list_t *sul)
{
	struct lws_client_connect_info ci;
	int n;

	for (n = 0; n < CLIENTS; n++) {
		memset(&ci, 0, sizeof(ci));
		ci.context		= context;
		ci.vhost		= vhd.vhost;
		ci.address		= "127.0.0.1";
		ci.port			= port;
		ci.path			= "/";
		ci.host			= ci.address;
		ci.origin		= ci.address;
		ci.protocol		= "ui";
		ci.local_protocol_name	= "ui-cli";
		ci.opaque_user_data	= (void *)(intptr_t)n;
		if (!lws_client_connect_via_info(&ci)) {
			lwsl_err("%s: client %d connect failed\n", __func__, n);
			locked(&fails, 1);
		}
	}
}

/* until *v reaches want, or about 10s */

static int
wait_for(int *v, int want)
{
	int n;

	for (n = 0; n < 1000; n++) {
		if (locked(v, 0) >= want)
			return 0;
		if (locked(&fails, 0))
			return 1;
		usleep(10000);
	}

	return 1;
}

int
main(int argc, const char **argv)
{
	int n, threads, started = 0, f = 0, spread;
	struct lws_context_creation_info info;
	struct lws_vhost *vh;
	char line[32];
	void *retval;

	lws_context_info_defaults(&info, NULL);
	info.default_loglevel	= LLL_USER | LLL_ERR | LLL_WARN;
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	lwsl_user("LWS API selftest: dnssec-monitor lines for every browser, "
		  "across service threads\n");

	lws_pthread_mutex_init(&vhd.lock);

	info.port		= CONTEXT_PORT_NO_LISTEN;
	info.options		|= LWS_SERVER_OPTION_EXPLICIT_VHOSTS;
	info.count_threads	= LWS_MAX_SMP < THREADS_MAX ? LWS_MAX_SMP :
								THREADS_MAX;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}
	threads = lws_get_count_threads(context);
	vhd.context = context;

	info.port		= 0;
	info.iface		= "127.0.0.1";
	info.protocols		= protocols;
	info.vhost_name		= "ui";
	vh = lws_create_vhost(context, &info);
	if (!vh) {
		lwsl_err("%s: vhost creation failed\n", __func__);
		goto bail;
	}
	vhd.vhost = vh;
	port = lws_get_vhost_listen_port(vh);

	/* a client connects on the service thread it is made from */
	lws_sul_schedule(context, 0, &sul_connect, connect_cb, 1);

	for (started = 0; started < threads; started++) {
		svc[started].tsi = started;
		if (pthread_create(&svc[started].thread, NULL, service_thread,
				   &svc[started])) {
			lwsl_err("%s: can't start service thread\n", __func__);
			f++;
			goto stop;
		}
	}

	if (wait_for(&up, CLIENTS)) {
		lwsl_err("%s: only %d of %d browsers came up\n", __func__,
			 locked(&up, 0), CLIENTS);
		f++;
		goto stop;
	}

	for (n = 0; n < LINES; n++) {
		int l = lws_snprintf(line, sizeof(line), "{\"seq\":%d}\n", n);

		monitor_ui_broadcast(&vhd, line, (size_t)l);
		if (!(n % 16))
			usleep(1000);
	}

	if (wait_for(&done, CLIENTS)) {
		lwsl_err("%s: %d of %d browsers got every line\n", __func__,
			 locked(&done, 0), CLIENTS);
		f++;
	}

	pthread_mutex_lock(&lock);
	for (spread = 0, n = 0; n < threads; n++)
		spread += !!(server_tsis & (1u << n));
	pthread_mutex_unlock(&lock);

	if (!f && !locked(&fails, 0))
		lwsl_user("%s: %d threads, %d browser legs on %d of them, each "
			  "got all %d lines in order\n", __func__, threads,
			  CLIENTS, spread, LINES);

stop:
	locked(&interrupted, 1);
	lws_cancel_service(context);

	while (started--)
		pthread_join(svc[started].thread, &retval);

	lws_context_destroy(context);
	lws_pthread_mutex_destroy(&vhd.lock);

	f += locked(&fails, 0);
	lwsl_user("Completed: %s\n", f ? "FAIL" : "PASS");

	return !!f;

bail:
	lws_context_destroy(context);
	lws_pthread_mutex_destroy(&vhd.lock);

	return 1;
}
