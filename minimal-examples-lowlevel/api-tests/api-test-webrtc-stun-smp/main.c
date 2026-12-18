/*
 * lws-api-test-webrtc-stun-smp
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * lws-webrtc sessions on different service threads from the UDP socket their
 * media arrives on (LWS_MAX_SMP > 1).  Only a session's own thread may act on
 * it, so the UDP side only finds which session a datagram is for, and hands
 * the datagram to the session's thread.
 *
 * The lws-webrtc protocol is built in from the plugin source, which we
 * include, so we can see the sessions and pack the STUN requests a peer
 * would send them.  SESSIONS ws clients connect to it, from the service
 * threads, so the server's sessions are spread over the threads.  Then a
 * thread of our own, not a service thread, is the peer of every session, with
 * a plain udp socket for each:
 *
 *  - It sends each session a STUN Binding Request from an address the session
 *    doesn't know yet, so it is found by the ufrag it names, and must be
 *    answered with a Binding Success Response for the same transaction.  The
 *    session must then have the socket's address as its peer.
 *
 *  - It sends each session another, which is found by its now known address,
 *    and must be answered too.
 *
 *  - It sends every session a text message with the plugin's send_text(),
 *    for its ws client, which must receive it.
 *
 *  - It sends one session a check that passes its MESSAGE-INTEGRITY, but
 *    from the socket another session has as its peer.  An address is one
 *    session's: the check must go unanswered, and neither session's peer may
 *    move.
 *
 * And an ICE candidate in the SDP, which anyone can write, eg, naming
 * another session's peer, is only somewhere to send our own check: it must
 * not become the session's peer.  That is shown on a stand-in session with
 * no udp socket, so the check isn't sent anywhere.
 *
 * Run under a thread sanitizer, nothing may be reported.  With LWS_MAX_SMP 1
 * everything is on the one service thread, and it must still all work.
 */

/* the plugin itself, built in */
#include "protocol_lws_webrtc.c"

#include <pthread.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>

#define THREADS_MAX		4
#define SESSIONS		6
#define DEADLINE_US		(20 * LWS_US_PER_SEC)

static const char text[] = "hello from the peer's thread";

struct svc {
	pthread_t		thread;
	int			tsi;
};

struct cli {
	lws_sorted_usec_list_t	sul_connect;
	int			tsi;
};

/* what we know of one of the server's sessions, copied under its lock */

struct sess {
	char			ufrag[40];
	char			pwd[64];
	int			tsi;
	int			fd;	/* our udp socket as its peer */
	uint16_t		port;	/* ... and the port it's bound to */
};

static struct svc svc[THREADS_MAX];
static struct cli cli[SESSIONS];
static struct sess sess[SESSIONS];
static struct lws_context *context;
static struct lws_vhost *vh_cli;
static struct vhd_webrtc *vhd;
static int threads, port = 7681, udp_port = 7682;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
/* guarded by lock */
static int interrupted, established, texts_ok, cli_failed;

static int
is_interrupted(void)
{
	int i;

	pthread_mutex_lock(&lock);
	i = interrupted;
	pthread_mutex_unlock(&lock);

	return i;
}

/* our ws clients, which only see the server's text messages */

static int
callback_cli(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	     void *in, size_t len)
{
	switch (reason) {
	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_err("%s: %s\n", __func__, in ? (const char *)in : "?");
		pthread_mutex_lock(&lock);
		cli_failed++;
		pthread_mutex_unlock(&lock);
		break;

	case LWS_CALLBACK_CLIENT_ESTABLISHED:
		pthread_mutex_lock(&lock);
		established++;
		pthread_mutex_unlock(&lock);
		break;

	case LWS_CALLBACK_CLIENT_RECEIVE:
		if (len == sizeof(text) - 1 && !memcmp(in, text, len)) {
			pthread_mutex_lock(&lock);
			texts_ok++;
			pthread_mutex_unlock(&lock);
		}
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static const struct lws_protocols protocols_cli[] = {
	{ "lws-webrtc", callback_cli, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

/* on the client's service thread */

static void
sul_connect_cb(lws_sorted_usec_list_t *sul)
{
	struct lws_client_connect_info i;

	(void)sul;

	memset(&i, 0, sizeof(i));
	i.context	= context;
	i.vhost		= vh_cli;
	i.address	= "127.0.0.1";
	i.port		= port;
	i.path		= "/";
	i.host		= i.address;
	i.origin	= i.address;
	i.protocol	= "lws-webrtc";

	if (!lws_client_connect_via_info(&i)) {
		pthread_mutex_lock(&lock);
		cli_failed++;
		pthread_mutex_unlock(&lock);
	}
}

static void *
service_thread(void *d)
{
	struct svc *s = (struct svc *)d;

	while (!is_interrupted() && lws_service_tsi(context, 0, s->tsi) >= 0)
		;

	return NULL;
}

/* foreach_session(), holding the sessions' lock: copy out what we need */

static int
snap_cb(struct pss_webrtc *pss, void *user)
{
	int *n = (int *)user;

	if (*n >= SESSIONS)
		return 1;

	lws_strncpy(sess[*n].ufrag, pss->ice_ufrag, sizeof(sess[*n].ufrag));
	lws_strncpy(sess[*n].pwd, pss->ice_pwd, sizeof(sess[*n].pwd));
	sess[*n].tsi = lws_get_tsi(pss->wsi_ws);
	(*n)++;

	return 0;
}

/* the session with ufrag must have our socket's port as its peer's */

static int
peer_check_cb(struct pss_webrtc *pss, void *user)
{
	struct sess *s = (struct sess *)user;

	if (strcmp(pss->ice_ufrag, s->ufrag))
		return 0;

	return pss->media && pss->media->has_peer_sa46 &&
	       ntohs(pss->media->peer_sa46.sa4.sin_port) == s->port;
}

static int
send_text_cb(struct pss_webrtc *pss, void *user)
{
	(void)user;

	return webrtc_ops.send_text(pss, text, sizeof(text) - 1) < 0;
}

/* each session must still have its own socket's port as its peer's */

static int
peers_unmoved(void)
{
	int n;

	for (n = 0; n < SESSIONS; n++)
		if (!webrtc_ops.foreach_session(vhd, peer_check_cb, &sess[n]))
			return 1;

	return 0;
}

/*
 * A check for session to, which passes its MESSAGE-INTEGRITY, sent from the
 * socket that is session from's peer.  Nothing may answer it.
 */

static int
stun_from_another_peer(struct sess *to, struct sess *from)
{
	struct pss_webrtc peer; /* only what the request packer looks at */
	struct timeval tv = { 0, 500000 };
	struct sockaddr_in sin;
	uint8_t buf[512], tid[12];
	ssize_t n;
	int len;

	memset(&peer, 0, sizeof(peer));
	lws_strncpy(peer.ice_ufrag_remote, to->ufrag,
		    sizeof(peer.ice_ufrag_remote));
	lws_strncpy(peer.ice_pwd_remote, to->pwd, sizeof(peer.ice_pwd_remote));
	lws_strncpy(peer.ice_ufrag, "peer", sizeof(peer.ice_ufrag));

	lws_get_random(context, tid, sizeof(tid));
	len = lws_webrtc_stun_req_pack(&peer, buf, sizeof(buf), tid);
	if (len <= 0)
		return 1;

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons((uint16_t)udp_port);
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	if (setsockopt(from->fd, SOL_SOCKET, SO_RCVTIMEO, (const void *)&tv,
		       sizeof(tv)) ||
	    sendto(from->fd, buf, (size_t)len, 0, (struct sockaddr *)&sin,
		   sizeof(sin)) != len)
		return 1;

	/* anything but an answer to it, eg, the session's own checks, is ok */
	while ((n = recv(from->fd, buf, sizeof(buf), 0)) >= 0)
		if (n >= 20 && lws_ser_ru16be(buf) == 0x0101 &&
		    !memcmp(buf + 8, tid, sizeof(tid))) {
			lwsl_err("%s: answered\n", __func__);
			return 1;
		}

	return 0;
}

/*
 * A stand-in session, with no udp socket so its check goes nowhere, is told
 * of an ICE candidate at a global address, as another session's peer could
 * be.  It must not become the session's peer.
 */

static int
candidate_is_not_peer(void)
{
	struct lws_webrtc_peer_media media;
	struct pss_webrtc ps;
	int had;

	memset(&ps, 0, sizeof(ps));
	memset(&media, 0, sizeof(media));
	if (pthread_mutex_init(&media.lock_tx, NULL))
		return 1;
	ps.media = &media;

	(void)handle_candidate(&ps, vhd,
			       "candidate:1 1 udp 2122260223 8.8.8.8 40000 "
			       "typ host");
	had = media.has_peer_sa46;

	pthread_mutex_destroy(&media.lock_tx);
	free(ps.connection_log);

	return had;
}

/*
 * Send the session a STUN Binding Request from our socket for it, and wait
 * for its Binding Success Response for the same transaction
 */

static int
stun_bind(struct sess *s, int round)
{
	struct pss_webrtc peer; /* only what the request packer looks at */
	struct sockaddr_in sin;
	uint8_t buf[512], tid[12];
	ssize_t n;
	int len;

	memset(&peer, 0, sizeof(peer));
	lws_strncpy(peer.ice_ufrag_remote, s->ufrag,
		    sizeof(peer.ice_ufrag_remote));
	lws_strncpy(peer.ice_pwd_remote, s->pwd, sizeof(peer.ice_pwd_remote));
	lws_strncpy(peer.ice_ufrag, "peer", sizeof(peer.ice_ufrag));

	lws_get_random(context, tid, sizeof(tid));
	len = lws_webrtc_stun_req_pack(&peer, buf, sizeof(buf), tid);
	if (len <= 0)
		return 1;

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons((uint16_t)udp_port);
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	if (sendto(s->fd, buf, (size_t)len, 0, (struct sockaddr *)&sin,
		   sizeof(sin)) != len)
		return 1;

	do {
		n = recv(s->fd, buf, sizeof(buf), 0);
		if (n < 0) {
			lwsl_err("%s: round %d: no answer from session on "
				 "thread %d\n", __func__, round, s->tsi);
			return 1;
		}
		/* anything else, eg, the session's own checks, is skipped */
	} while (n < 20 || lws_ser_ru16be(buf) != 0x0101 ||
		 memcmp(buf + 8, tid, sizeof(tid)));

	return 0;
}

static int
peer_open(struct sess *s)
{
	struct sockaddr_in sin;
	socklen_t sl = sizeof(sin);
	struct timeval tv;

	s->fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (s->fd < 0)
		return 1;

	tv.tv_sec = 3;
	tv.tv_usec = 0;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, (const void *)&tv,
		       sizeof(tv)) ||
	    bind(s->fd, (struct sockaddr *)&sin, sizeof(sin)) ||
	    getsockname(s->fd, (struct sockaddr *)&sin, &sl))
		return 1;
	s->port = ntohs(sin.sin_port);

	return 0;
}

/* wait for *count to reach want, or anything to fail, or the deadline */

static int
wait_for(int *count, int want, lws_usec_t deadline)
{
	int n;

	do {
		pthread_mutex_lock(&lock);
		n = cli_failed ? -1 : *count;
		pthread_mutex_unlock(&lock);
		if (n < 0)
			return 1;
		if (n >= want)
			return 0;
		usleep(10000);
	} while (lws_now_usecs() < deadline);

	return 1;
}

int
main(int argc, const char **argv)
{
	struct lws_protocol_vhost_options pvo_udp_port, pvo_webrtc, pvo_udp;
	const struct lws_protocols *protocols_srv[3];
	struct lws_context_creation_info info;
	int n, m, started = 0, result = 1, on_pt[THREADS_MAX];
	struct lws_vhost *vh_srv;
	lws_usec_t deadline;
	char udp_port_s[8];
	const char *p;
	void *retval;

	for (n = 0; n < SESSIONS; n++)
		sess[n].fd = -1;

	lws_context_info_defaults(&info, NULL);
	info.default_loglevel	= LLL_USER | LLL_ERR | LLL_WARN;
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	if ((p = lws_cmdline_option(argc, argv, "-p")))
		port = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "-u")))
		udp_port = atoi(p);

	lwsl_user("LWS API selftest: webrtc STUN to sessions on other "
		  "threads\n");

	lws_snprintf(udp_port_s, sizeof(udp_port_s), "%d", udp_port);

	memset(&pvo_udp_port, 0, sizeof(pvo_udp_port));
	memset(&pvo_webrtc, 0, sizeof(pvo_webrtc));
	memset(&pvo_udp, 0, sizeof(pvo_udp));

	pvo_udp_port.name	= "udp-port";
	pvo_udp_port.value	= udp_port_s;

	pvo_webrtc.next		= &pvo_udp;
	pvo_webrtc.name		= "lws-webrtc";
	pvo_webrtc.options	= &pvo_udp_port;
	pvo_webrtc.value	= "";
	pvo_udp.name		= "lws-webrtc-udp";
	pvo_udp.value		= "";
	pvo_udp.options		= &pvo_udp_port;

	info.port		= CONTEXT_PORT_NO_LISTEN;
	info.options		|= LWS_SERVER_OPTION_EXPLICIT_VHOSTS |
				   LWS_SERVER_OPTION_CPD_BYPASS;
	info.fd_limit_per_thread = 0;
	info.count_threads	= LWS_MAX_SMP < THREADS_MAX ? LWS_MAX_SMP :
								THREADS_MAX;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	threads = lws_get_count_threads(context);

	protocols_srv[0] = &webrtc_protocols[0];
	protocols_srv[1] = &webrtc_protocols[1];
	protocols_srv[2] = NULL;

	info.port		= port;
	info.iface		= "127.0.0.1";
	info.vhost_name		= "srv";
	info.pprotocols		= protocols_srv;
	info.pvo		= &pvo_webrtc;
	vh_srv = lws_create_vhost(context, &info);
	if (!vh_srv) {
		lwsl_err("server vhost failed\n");
		goto bail;
	}
	info.port		= CONTEXT_PORT_NO_LISTEN;
	info.iface		= NULL;
	info.vhost_name		= "cli";
	info.pprotocols		= NULL;
	info.protocols		= protocols_cli;
	info.pvo		= NULL;
	vh_cli = lws_create_vhost(context, &info);
	if (!vh_cli) {
		lwsl_err("client vhost failed\n");
		goto bail;
	}

	/*
	 * Each client connects from a service thread of its own.  Scheduled
	 * before the threads run: with LWS_MAX_SMP 1 nothing wakes a service
	 * thread already in its wait for a sul another thread gives it.
	 */
	for (n = 0; n < SESSIONS; n++) {
		cli[n].tsi = n % threads;
		lws_sul_schedule(context, cli[n].tsi, &cli[n].sul_connect,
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

	deadline = lws_now_usecs() + DEADLINE_US;
	if (wait_for(&established, SESSIONS, deadline)) {
		lwsl_err("%s: clients didn't connect\n", __func__);
		goto stop;
	}

	/* the protocols were initialized on a service thread before that */
	vhd = (struct vhd_webrtc *)lws_protocol_vh_priv_get(vh_srv,
			lws_vhost_name_to_protocol(vh_srv, "lws-webrtc"));
	if (!vhd) {
		lwsl_err("no lws-webrtc vhd\n");
		goto stop;
	}

	/* the server's side may see the upgrade complete a little later */
	do {
		n = 0;
		webrtc_ops.foreach_session(vhd, snap_cb, &n);
		if (n == SESSIONS)
			break;
		usleep(10000);
	} while (lws_now_usecs() < deadline);
	if (n != SESSIONS) {
		lwsl_err("%s: server has %d sessions\n", __func__, n);
		goto stop;
	}

	memset(on_pt, 0, sizeof(on_pt));
	for (n = 0; n < SESSIONS; n++) {
		on_pt[sess[n].tsi % THREADS_MAX]++;
		if (peer_open(&sess[n])) {
			lwsl_err("%s: udp socket failed\n", __func__);
			goto stop;
		}
	}
	lwsl_user("%s: %d threads, sessions on each: %d %d %d %d, udp on %d\n",
		  __func__, threads, on_pt[0], on_pt[1], on_pt[2], on_pt[3],
		  lws_get_tsi(vhd->wsi_udp));

	/* the first finds it by ufrag, the second by its address */
	for (m = 0; m < 2; m++)
		for (n = 0; n < SESSIONS; n++) {
			if (stun_bind(&sess[n], m))
				goto stop;
			if (!webrtc_ops.foreach_session(vhd, peer_check_cb,
							&sess[n])) {
				lwsl_err("%s: session %d doesn't have its "
					 "peer's address\n", __func__, n);
				goto stop;
			}
		}
	lwsl_user("%s: every session answered STUN, found by ufrag, then "
		  "by address\n", __func__);

	if (webrtc_ops.foreach_session(vhd, send_text_cb, NULL)) {
		lwsl_err("%s: send_text failed\n", __func__);
		goto stop;
	}
	if (wait_for(&texts_ok, SESSIONS, lws_now_usecs() + DEADLINE_US)) {
		lwsl_err("%s: clients didn't get the text\n", __func__);
		goto stop;
	}
	lwsl_user("%s: every client got its session's text\n", __func__);

	if (stun_from_another_peer(&sess[1], &sess[0]) || peers_unmoved()) {
		lwsl_err("%s: a check from another session's peer moved a "
			 "peer, or was answered\n", __func__);
		goto stop;
	}
	lwsl_user("%s: a check from another session's peer went unanswered, "
		  "no peer moved\n", __func__);

	if (candidate_is_not_peer()) {
		lwsl_err("%s: an ICE candidate became the peer\n", __func__);
		goto stop;
	}
	lwsl_user("%s: an ICE candidate is not the peer\n", __func__);

	result = 0;

stop:
	pthread_mutex_lock(&lock);
	interrupted = 1;
	pthread_mutex_unlock(&lock);
	lws_cancel_service(context);

	while (started--)
		pthread_join(svc[started].thread, &retval);

	for (n = 0; n < SESSIONS; n++) {
		lws_sul_cancel(&cli[n].sul_connect);
		if (sess[n].fd >= 0)
			close(sess[n].fd);
	}

bail:
	lws_context_destroy(context);

	lwsl_user("Completed: %s\n", result ? "FAIL" : "PASS");

	return result;
}
