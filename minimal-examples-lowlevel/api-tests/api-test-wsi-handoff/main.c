/*
 * lws-api-test-wsi-handoff
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * lws_wsi_handoff(): work for a wsi handed to the thread servicing it, from
 * any thread.  Only the thread servicing a wsi may use most apis on it, since
 * that thread changes it without locks (#3698).  With LWS_MAX_SMP > 1 the
 * connections are spread over the service threads, so a callback about one
 * connection can't simply call lws_callback_on_writable() on another, nor
 * can a thread of the application's own.
 *
 * Each service thread makes raw client connections to our own raw listener
 * on 127.0.0.1.  The accepted connections, the server side, go on the least
 * busy service thread: when that isn't the listener's, the listener hands
 * the accepted fd to that thread to adopt (#3698), so each must be adopted
 * on the thread that then services it.  The server side keeps a list of its
 * connections under a mutex, added to when adopted and removed from when
 * closed, the way lws_wsi_handoff() asks.
 *
 *  - Each new server connection, from its own thread, hands a greeting to
 *    the connection accepted before it, which may be on another thread.
 *
 *  - Every fourth one hands work to itself and then closes at once, inside
 *    its adoption callback: what it handed itself must never be called.
 *
 *  - When every connection is in, a thread of our own, not a service
 *    thread, hands each live one HANDOFFS_EACH numbered pieces of work.
 *    They must come in order, and the last one asks for a writeable, which
 *    sends the client "ok", and the client closes.
 *
 *  - Then, still holding the lock the callbacks need, so the thread it is
 *    for can do at most one of them meanwhile, it floods one connection with
 *    FLOOD_LEN handoffs: they must be refused once that thread has
 *    LWS_WSI_HANDOFF_MAX_QUEUED bytes of them waiting, and none of those
 *    taken be lost or called twice.
 *
 * Every handoff must be called back on the thread servicing its wsi, with
 * what was given to lws_wsi_handoff().  With LWS_MAX_SMP 1, the one service
 * thread does everything, and the handoffs from our own thread still come
 * through.
 */

#include <libwebsockets.h>
#include <string.h>
#include <pthread.h>

#define THREADS_MAX		4
#define CONNS_PER_THREAD	6
#define HANDOFFS_EACH		8
#define FLOOD_LEN		(64 * 1024)
/* more than fit under LWS_WSI_HANDOFF_MAX_QUEUED, with one done meanwhile */
#define FLOOD_TRIES		(int)(LWS_WSI_HANDOFF_MAX_QUEUED / FLOOD_LEN + 8)
#define DEADLINE_US		(20 * LWS_US_PER_SEC)

/* what the work handed to a connection carries */
struct work {
	uint32_t		magic;
	uint32_t		seq;	/* 0..HANDOFFS_EACH - 1, or greeting */
	int			from;	/* tsi it was handed from, or -1 */
};

#define WORK_MAGIC		0x68616e64
#define SEQ_GREETING		1000

struct pss {
	lws_dll2_t		list;	/* on live, under lock */
	struct lws		*wsi;
	uint32_t		next_seq;
	int			doomed;
};

struct svc {
	lws_sorted_usec_list_t	sul_start;
	pthread_t		self;
	pthread_t		thread;
	int			tsi;
};

static struct svc svc[THREADS_MAX];
static struct lws_context *context;
static struct lws_vhost *vh;
static lws_sorted_usec_list_t sul_deadline;
static int threads, port;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;

/* guarded by lock */
static lws_dll2_owner_t live;
static int interrupted, selves, accepted, doomed, adopted_wrong_thread, wrong_thread, bad_work,
	   out_of_order, greetings, works_done, doomed_called, oks,
	   client_closed, conns_failed, finished, on_pt[THREADS_MAX],
	   flood_taken, flood_refused, flood_called;

static void
count(int *what, int n)
{
	pthread_mutex_lock(&lock);
	*what += n;
	pthread_mutex_unlock(&lock);
}

static int
is_interrupted(void)
{
	int i;

	pthread_mutex_lock(&lock);
	i = interrupted;
	pthread_mutex_unlock(&lock);

	return i;
}

/* stop everything, our own thread included if it's still waiting */

static void
stop(void)
{
	pthread_mutex_lock(&lock);
	interrupted = 1;
	pthread_cond_broadcast(&cond);
	pthread_mutex_unlock(&lock);

	lws_cancel_service(context);
}

/*
 * Which service thread we are on, or -1 if not one.  Each sets its own self
 * under lock before it services anything, and no connection is made until
 * they all have, so nothing that calls back can find one unset.
 */

static int
our_tsi(void)
{
	int n, tsi = -1;

	pthread_mutex_lock(&lock);
	for (n = 0; n < threads; n++)
		if (pthread_equal(pthread_self(), svc[n].self)) {
			tsi = n;
			break;
		}
	pthread_mutex_unlock(&lock);

	return tsi;
}

static void
finish_if_done(void)
{
	int done;

	pthread_mutex_lock(&lock);
	done = !finished &&
	       client_closed + conns_failed == threads * CONNS_PER_THREAD;
	if (done)
		finished = 1;
	pthread_mutex_unlock(&lock);

	if (done)
		stop();
}

static int
work_ok(struct lws *wsi, const void *buf, size_t len)
{
	const struct work *w = (const struct work *)buf;

	if (our_tsi() != lws_get_tsi(wsi))
		count(&wrong_thread, 1);

	if (len != sizeof(*w) || !w || w->magic != WORK_MAGIC) {
		count(&bad_work, 1);
		return 0;
	}

	return 1;
}

/* a connection accepted after this one greets it, maybe from another pt */

static void
greeting_cb(struct lws *wsi, void *buf, size_t len)
{
	const struct work *w = (const struct work *)buf;

	if (!work_ok(wsi, buf, len))
		return;
	if (w->seq != SEQ_GREETING || w->from < 0 || w->from >= threads)
		count(&bad_work, 1);
	count(&greetings, 1);
}

/* our own thread's numbered work: the last asks to send the client "ok" */

static void
work_cb(struct lws *wsi, void *buf, size_t len)
{
	struct pss *pss = (struct pss *)lws_wsi_user(wsi);
	const struct work *w = (const struct work *)buf;

	if (!work_ok(wsi, buf, len))
		return;
	if (w->seq != pss->next_seq)
		count(&out_of_order, 1);
	pss->next_seq = w->seq + 1;
	count(&works_done, 1);

	if (w->seq == HANDOFFS_EACH - 1)
		lws_callback_on_writable(wsi);
}

/* handed to a connection that then closes before it can be called */

static void
doomed_cb(struct lws *wsi, void *buf, size_t len)
{
	(void)wsi;
	(void)buf;
	(void)len;

	count(&doomed_called, 1);
}

/* one of the flood: it can't run while the flood holds lock */

static void
flood_cb(struct lws *wsi, void *buf, size_t len)
{
	(void)buf;

	if (len != FLOOD_LEN)
		count(&bad_work, 1);
	if (our_tsi() != lws_get_tsi(wsi))
		count(&wrong_thread, 1);
	count(&flood_called, 1);
}

/* our own thread, not a service thread, hands work to every connection */

static void *
worker_thread(void *d)
{
	struct work w;
	uint32_t seq;

	(void)d;

	pthread_mutex_lock(&lock);
	while (!interrupted && accepted < threads * CONNS_PER_THREAD)
		pthread_cond_wait(&cond, &lock);

	/*
	 * Holding lock, nobody in live can be freed: they leave it in their
	 * LWS_CALLBACK_RAW_CLOSE, under lock, before lws frees them
	 */
	for (seq = 0; seq < HANDOFFS_EACH; seq++)
		lws_start_foreach_dll(struct lws_dll2 *, p,
				      lws_dll2_get_head(&live)) {
			struct pss *pss = lws_container_of(p, struct pss, list);

			w.magic	= WORK_MAGIC;
			w.seq	= seq;
			w.from	= -1;
			if (lws_wsi_handoff(pss->wsi, work_cb, &w, sizeof(w)))
				bad_work++;
		} lws_end_foreach_dll(p);

	/*
	 * The flood, behind the numbered work so it can't crowd that out.
	 * Holding lock, the thread it is for can start at most one flood_cb
	 * before we are done, so it must be refused within FLOOD_TRIES
	 */
	if (lws_dll2_get_head(&live)) {
		struct pss *pss = lws_container_of(lws_dll2_get_head(&live),
						   struct pss, list);
		static uint8_t flood[FLOOD_LEN];
		int n;

		for (n = 0; n < FLOOD_TRIES && !flood_refused; n++)
			if (lws_wsi_handoff(pss->wsi, flood_cb, flood,
					    sizeof(flood)))
				flood_refused = 1;
			else
				flood_taken++;
	}
	pthread_mutex_unlock(&lock);

	return NULL;
}

static int
callback_srv(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	     void *in, size_t len)
{
	struct pss *pss = (struct pss *)user, *prev;
	struct work w;
	int tsi, all;

	switch (reason) {
	case LWS_CALLBACK_RAW_ADOPT:
		/* adopted by the thread that services it */
		tsi = our_tsi();
		pthread_mutex_lock(&lock);
		if (tsi != lws_get_tsi(wsi))
			adopted_wrong_thread++;
		on_pt[lws_get_tsi(wsi) % THREADS_MAX]++;
		pss->wsi = wsi;
		pss->doomed = (accepted++ % 4) == 3;
		all = accepted == threads * CONNS_PER_THREAD;

		w.magic	= WORK_MAGIC;
		w.seq	= SEQ_GREETING;
		w.from	= tsi;

		if (pss->doomed) {
			doomed++;
			if (lws_wsi_handoff(wsi, doomed_cb, &w, sizeof(w)))
				bad_work++;
			if (all)
				pthread_cond_broadcast(&cond);
			pthread_mutex_unlock(&lock);

			/* closes now: what we handed ourselves mustn't come */
			return -1;
		}

		/* greet the one before us, wherever it is */
		prev = live.tail ? lws_container_of(live.tail, struct pss,
						     list) : NULL;
		if (prev && lws_wsi_handoff(prev->wsi, greeting_cb, &w,
					    sizeof(w)))
			bad_work++;
		lws_dll2_add_tail(&pss->list, &live);
		if (all)
			pthread_cond_broadcast(&cond);
		pthread_mutex_unlock(&lock);
		break;

	case LWS_CALLBACK_RAW_WRITEABLE:
		if (lws_write(wsi, (unsigned char *)"ok", 2, LWS_WRITE_RAW) != 2)
			return -1;
		break;

	case LWS_CALLBACK_RAW_CLOSE:
		pthread_mutex_lock(&lock);
		lws_dll2_remove(&pss->list);
		pthread_mutex_unlock(&lock);
		break;

	default:
		break;
	}

	(void)in;
	(void)len;

	return 0;
}

static int
callback_cli(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	     void *in, size_t len)
{
	(void)user;

	switch (reason) {
	case LWS_CALLBACK_RAW_RX:
		if (len == 2 && !memcmp(in, "ok", 2)) {
			count(&oks, 1);
			return -1;
		}
		break;

	case LWS_CALLBACK_RAW_CLOSE:
		count(&client_closed, 1);
		finish_if_done();
		break;

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_err("%s: connection failed: %s\n", __func__,
			 in ? (const char *)in : "?");
		count(&conns_failed, 1);
		finish_if_done();
		break;

	default:
		break;
	}

	(void)wsi;

	return 0;
}

static const struct lws_protocols protocols[] = {
	{ "handoff-srv", callback_srv, sizeof(struct pss), 0, 0, NULL, 0 },
	{ "handoff-cli", callback_cli, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

/*
 * On each service thread, its clients, so they are its own.  Nothing calls
 * back about a connection on any thread until every service thread knows
 * itself, so we wait for the others to start.
 */

static void
sul_start_cb(lws_sorted_usec_list_t *sul)
{
	struct lws_client_connect_info i;
	int n, stopping;

	(void)sul;

	pthread_mutex_lock(&lock);
	while (!interrupted && selves < threads)
		pthread_cond_wait(&cond, &lock);
	stopping = interrupted;
	pthread_mutex_unlock(&lock);

	if (stopping)
		return;

	memset(&i, 0, sizeof(i));
	i.context	= context;
	i.vhost		= vh;
	i.address	= "127.0.0.1";
	i.host		= i.address;
	i.port		= port;
	i.method	= "RAW";
	i.protocol	= "handoff-cli";
	i.local_protocol_name = "handoff-cli";

	for (n = 0; n < CONNS_PER_THREAD; n++)
		if (!lws_client_connect_via_info(&i))
			/* CLIENT_CONNECTION_ERROR counted it */
			lwsl_err("%s: connect failed early\n", __func__);
}

static void
sul_deadline_cb(lws_sorted_usec_list_t *sul)
{
	(void)sul;

	lwsl_err("%s: timed out\n", __func__);
	stop();
}

static void *
service_thread(void *d)
{
	struct svc *s = (struct svc *)d;

	/* before we service anything that may call back on us */
	pthread_mutex_lock(&lock);
	s->self = pthread_self();
	selves++;
	pthread_cond_broadcast(&cond);
	pthread_mutex_unlock(&lock);

	while (!is_interrupted() && lws_service_tsi(context, 0, s->tsi) >= 0)
		;

	return NULL;
}

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	pthread_t worker;
	int n, started, expected_live, result = 1;
	void *retval;

	lws_context_info_defaults(&info, NULL);
	info.default_loglevel	= LLL_USER | LLL_ERR | LLL_WARN;
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	lwsl_user("LWS API selftest: lws_wsi_handoff\n");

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

	info.port		= 0;
	info.iface		= "127.0.0.1";
	info.protocols		= protocols;
	info.vhost_name		= "raw";
	info.options		= LWS_SERVER_OPTION_ADOPT_APPLY_LISTEN_ACCEPT_CONFIG;
	info.listen_accept_role	= "raw-skt";
	info.listen_accept_protocol = "handoff-srv";
	vh = lws_create_vhost(context, &info);
	if (!vh) {
		lwsl_err("%s: vhost creation failed\n", __func__);
		goto bail;
	}
	port = lws_get_vhost_listen_port(vh);

	/*
	 * Before the service threads start: with LWS_MAX_SMP 1 only the one
	 * service thread may touch its pt once it runs, nothing locks it or
	 * wakes it for a timer scheduled from here
	 */
	for (n = 0; n < threads; n++)
		lws_sul_schedule(context, n, &svc[n].sul_start, sul_start_cb, 1);
	lws_sul_schedule(context, 0, &sul_deadline, sul_deadline_cb,
			 DEADLINE_US);

	for (started = 0; started < threads; started++) {
		svc[started].tsi = started;
		if (pthread_create(&svc[started].thread, NULL, service_thread,
				   &svc[started])) {
			lwsl_err("%s: can't start service thread\n", __func__);
			break;
		}
	}

	if (started == threads && !pthread_create(&worker, NULL, worker_thread,
						  NULL)) {
		while (started--)
			pthread_join(svc[started].thread, &retval);

		/* in case it is still waiting for connections that failed */
		stop();
		pthread_join(worker, &retval);
	} else {
		stop();
		while (started--)
			pthread_join(svc[started].thread, &retval);
	}

	lws_sul_cancel(&sul_deadline);
	for (n = 0; n < threads; n++)
		lws_sul_cancel(&svc[n].sul_start);

	expected_live = threads * CONNS_PER_THREAD - doomed;

	lwsl_user("%d threads: %d accepted (%d %d %d %d by thread), %d "
		  "adopted on the wrong thread, %d closed at once; %d "
		  "greetings, %d of %d numbered handoffs, %d out of order, "
		  "%d on the wrong thread, %d bad, %d called after close; "
		  "%d ok, %d clients closed, %d failed\n", threads, accepted,
		  on_pt[0], on_pt[1], on_pt[2], on_pt[3], adopted_wrong_thread,
		  doomed, greetings, works_done, expected_live * HANDOFFS_EACH,
		  out_of_order, wrong_thread, bad_work, doomed_called, oks,
		  client_closed, conns_failed);
	lwsl_user("flood: %d taken, then %s; %d called\n", flood_taken,
		  flood_refused ? "refused" : "never refused", flood_called);

	if (accepted == threads * CONNS_PER_THREAD && !adopted_wrong_thread &&
	    doomed == threads * CONNS_PER_THREAD / 4 &&
	    greetings == expected_live - 1 &&
	    works_done == expected_live * HANDOFFS_EACH && !out_of_order &&
	    !wrong_thread && !bad_work && !doomed_called &&
	    oks == expected_live &&
	    client_closed == threads * CONNS_PER_THREAD && !conns_failed &&
	    /*
	     * refused once the thread had its fill waiting; each taken one
	     * called once, unless its connection closed first, which drops
	     * what is still waiting for it
	     */
	    flood_refused && flood_taken > 1 && flood_called <= flood_taken)
		result = 0;

bail:
	lws_context_destroy(context);

	lwsl_user("Completed: %s\n", result ? "FAIL" : "PASS");

	return result;
}
