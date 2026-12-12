/*
 * lws-api-test-dht-clock
 *
 * A dht node's time is its service thread's time: once an embedder gives
 * that with lws_service_set_now(), what the node decides by the clock, it
 * decides by the time it was given, not by the platform's clock.  Shown by
 * the blacklisting of a lying peer.
 *
 * B is the node and P a raw udp peer.  B is given one message for P, and
 * P answers B's first chunk with an ack that echoes the chunk's tid, the
 * nonce only a peer that received it can know, but acks data past what B
 * sent.  B refuses the ack whole, fails P's session and blacklists P for
 * blacklist_secs.
 *
 * Up to there lws runs its own loop on the platform's clock, and the test
 * notes the platform's time before the lie and after P's session failed:
 * the blacklisting happened between the two.  Then the test stops serving
 * and gives the time itself, without moving the platform's clock more than
 * a few ms: first a margin short of the blacklist's end, where P must still
 * be refused, then a margin past it, where P must be let back in.  A node
 * that read the platform's clock would still refuse P there.
 *
 * Nothing listens on the dht port but B.  The two udp ports are leased at
 * build time and passed in on the command line, so parallel ctest instances
 * do not collide.
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 */

#include <libwebsockets.h>
#include <string.h>
#include <signal.h>

#define DC_POLL_US		(10 * LWS_US_PER_MS)
#define DC_DEADLINE_US		(10 * LWS_US_PER_SEC)

#define DC_MSG_LEN		1024
/* the lie acks this far past what B sent */
#define DC_LIE_OFFSET		(4 * DC_MSG_LEN)

#define DC_BLACKLIST_SECS	1
#define DC_BLACKLIST_US		((lws_usec_t)DC_BLACKLIST_SECS * LWS_US_PER_SEC)
/* how far either side of the blacklist's end the given time is put */
#define DC_MARGIN_US		(100 * LWS_US_PER_MS)

enum {
	DC_SEND,	/* B takes one message for P, and chunks it to it */
	DC_LIE,		/* P has seen the nonce: it acks data B never sent */
	DC_REFUSED,	/* P is blacklisted, and its session is failed */
	DC_DONE,	/* stop serving: the rest is in the time we give */
};

static struct lws_context *cx;
static struct lws_dht_ctx *dht;
static struct lws *wsi_p;
static struct sockaddr_in sa_dht, sa_p;
static lws_sorted_usec_list_t sul_poll, sul_deadline;
static int state, retcode = 1;
static uint8_t msg[DC_MSG_LEN];

static struct {
	uint8_t		tid[16];	/* the nonce B's chunks to P carry */
	size_t		tid_len;
	lws_usec_t	lie_us;		/* platform time, before the lie */
	lws_usec_t	failed_us;	/* platform time, after the failure */
	unsigned int	p_failed:1;
} dc;

static int
dc_is_p(const struct sockaddr *sa)
{
	return sa && sa->sa_family == AF_INET &&
	       ((const struct sockaddr_in *)sa)->sin_addr.s_addr ==
						sa_p.sin_addr.s_addr &&
	       ((const struct sockaddr_in *)sa)->sin_port == sa_p.sin_port;
}

static void
cb_dht(void *closure, int event, const lws_dht_hash_t *info_hash,
       const void *data, size_t data_len, const struct sockaddr *from,
       size_t fromlen)
{
	if (event == LWS_DHT_EVENT_WRITE_FAILED && dc_is_p(from))
		dc.p_failed = 1;
}

/*
 * A chunk of B's to P: ...1:q4:data1:t<len>:<tid>...  Keep its tid, the
 * nonce only a peer that received B's chunks at that address can know.
 */

static void
dc_p_rx(const uint8_t *buf, size_t len)
{
	size_t n, at, l = 0;

	if (dc.tid_len)
		return;

	for (at = 0; at + 12 <= len; at++)
		if (!memcmp(buf + at, "1:q4:data1:t", 12))
			break;
	if (at + 12 > len)
		return;

	for (n = at + 12; n < len && buf[n] >= '0' && buf[n] <= '9' &&
			  l <= sizeof(dc.tid); n++)
		l = (l * 10) + (size_t)(buf[n] - '0');

	if (n >= len || buf[n] != ':' || !l || l > sizeof(dc.tid) ||
	    l > len - n - 1)
		return;

	memcpy(dc.tid, buf + n + 1, l);
	dc.tid_len = l;
}

/*
 * P's lie: an ack echoing B's nonce, for data P was never sent.  The offset
 * is past what B sent, so the ack is refused whole, and B blacklists P.
 */

static int
dc_p_send_lie(void)
{
	lws_sockfd_type fd = lws_get_socket_fd(wsi_p);
	char q[160];
	ssize_t r;
	size_t l;
	int n;

	n = lws_snprintf(q, sizeof(q), "d1:rd2:id20:66666666666666666666"
			 "3:leni0e6:offseti%llue" "e1:t%u:",
			 (unsigned long long)DC_LIE_OFFSET,
			 (unsigned int)dc.tid_len);
	if (fd == LWS_SOCK_INVALID || n <= 0 ||
	    (size_t)n + dc.tid_len + 7 > sizeof(q))
		return -1;

	memcpy(q + n, dc.tid, dc.tid_len);
	memcpy(q + (size_t)n + dc.tid_len, "1:y1:re", 7);
	l = (size_t)n + dc.tid_len + 7;

	r = sendto(fd,
#if defined(WIN32)
		   (const char *)
#endif
		   q,
#if defined(WIN32)
		   (int)
#endif
		   l, 0, (const struct sockaddr *)&sa_dht, sizeof(sa_dht));
	if (r != (ssize_t)l) {
		lwsl_err("%s: sendto returned %d\n", __func__, (int)r);
		return -1;
	}

	return 0;
}

static int
cb_peer(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	void *in, size_t len)
{
	const struct lws_udp *udp;

	if (reason != LWS_CALLBACK_RAW_RX)
		return 0;

	udp = lws_get_udp(wsi);
	if (udp && udp->sa46.sa4.sin_family == AF_INET &&
	    udp->sa46.sa4.sin_port == sa_dht.sin_port)
		dc_p_rx(in, len);

	return 0;
}

static int
send_to_p(void)
{
	return lws_dht_send_data(dht, (struct sockaddr *)&sa_p, msg,
				 sizeof(msg));
}

/* 0 = keep polling, 1 = on to the given time, -1 = failed */

static int
step(void)
{
	switch (state) {
	case DC_SEND:
		if (send_to_p() != LWS_DHT_SEND_QUEUED) {
			lwsl_err("message to P not taken\n");
			return -1;
		}
		state++;
		return 0;

	case DC_LIE:
		if (!dc.tid_len)
			return 0;	/* P has not seen B's chunks yet */
		dc.lie_us = lws_now_usecs();
		if (dc_p_send_lie())
			return -1;
		state++;
		return 0;

	case DC_REFUSED:
		if (!dc.p_failed)
			return 0;	/* B has not failed the session yet */
		dc.failed_us = lws_now_usecs();
		if (lws_dht_get_ts(dht, (struct sockaddr *)&sa_p,
				   sizeof(sa_p), 0)) {
			lwsl_err("blacklisted P's sequencer survived\n");
			return -1;
		}
		if (send_to_p() != LWS_DHT_SEND_REFUSED) {
			lwsl_err("message to P not refused after its lie\n");
			return -1;
		}
		state++;
		return 1;
	}

	return -1;
}

static void
poll_cb(lws_sorted_usec_list_t *sul)
{
	int n = step();

	if (n) {
		retcode = n < 0;
		lws_default_loop_exit(cx);
		return;
	}

	lws_sul_schedule(cx, 0, &sul_poll, poll_cb, DC_POLL_US);
}

static void
deadline_cb(lws_sorted_usec_list_t *sul)
{
	lwsl_err("%s: timed out in state %d\n", __func__, state);
	lws_default_loop_exit(cx);
}

static void
sigint_handler(int sig)
{
	lws_default_loop_exit(cx);
}

/* from here, the service thread's time is us, whatever the platform says */

static void
give_time(lws_usec_t us)
{
	lws_service_set_now(cx, 0, us, (time_t)lws_now_secs() +
			    (time_t)((us - lws_now_usecs()) / LWS_US_PER_SEC));
}

/*
 * B blacklisted P between lie_us and failed_us, so the blacklist ends in
 * the same span, blacklist_secs later.  A margin short of its start is
 * always inside it, and a margin past its end always outside.
 */

static int
check_given_time(void)
{
	give_time(dc.lie_us + DC_BLACKLIST_US - DC_MARGIN_US);
	if (send_to_p() != LWS_DHT_SEND_REFUSED) {
		lwsl_err("P not refused short of the blacklist's end\n");
		return 1;
	}

	give_time(dc.failed_us + DC_BLACKLIST_US + DC_MARGIN_US);
	if (send_to_p() != LWS_DHT_SEND_QUEUED) {
		lwsl_err("P still refused past the blacklist's end\n");
		return 1;
	}

	lwsl_user("P let back in after %lldms of the platform's clock\n",
		  (long long)((lws_now_usecs() - dc.lie_us) / LWS_US_PER_MS));

	return 0;
}

int main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	static const struct lws_protocols protocols[] = {
		{ "http", lws_callback_http_dummy, 0, 0, 0, NULL, 0 },
		{ "dc-peer", cb_peer, 0, 0, 0, NULL, 0 },
		LWS_PROTOCOL_LIST_TERM
	};
	int port = 0, n = 0;
	lws_dht_hash_t *id;
	struct lws_vhost *vh;
	lws_dht_info_t di;
	uint8_t idb[20];
	const char *p;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	if ((p = lws_cmdline_option(argc, argv, "--port")))
		port = atoi(p);

	if (port < 1 || port > 65534) {
		lwsl_err("usage: --port <first of two free udp ports>\n");
		return 1;
	}

	lwsl_user("LWS API selftest: dht clock\n");

	signal(SIGINT, sigint_handler);

	memset(msg, 'x', sizeof(msg));

	memset(&sa_dht, 0, sizeof(sa_dht));
	sa_dht.sin_family = AF_INET;
	sa_dht.sin_port = htons((uint16_t)port);
	sa_dht.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sa_p = sa_dht;
	sa_p.sin_port = htons((uint16_t)(port + 1));

	info.port = CONTEXT_PORT_NO_LISTEN;
	info.protocols = protocols;

	cx = lws_create_context(&info);
	if (!cx) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	info.vhost_name = "dht-clock";
	vh = lws_create_vhost(cx, &info);
	if (!vh) {
		lwsl_err("vhost creation failed\n");
		goto bail;
	}

	memset(idb, 0x44, sizeof(idb));
	id = lws_dht_hash_create(LWS_DHT_HASH_TYPE_SHA1, 20, idb);
	if (!id) {
		lwsl_err("id creation failed\n");
		goto bail;
	}

	memset(&di, 0, sizeof(di));
	di.allow_private_ads	= 1; /* everything is on loopback */
	di.vhost		= vh;
	di.cb			= cb_dht;
	di.blacklist_secs	= DC_BLACKLIST_SECS;
	di.name			= "dc";
	di.port			= port;
	di.id			= id;

	dht = lws_dht_create(&di);
	lws_dht_hash_destroy(&id);
	if (!dht) {
		lwsl_err("dht creation failed\n");
		goto bail;
	}

	wsi_p = lws_create_adopt_udp(vh, "127.0.0.1", port + 1, LWS_CAUDP_BIND,
				     protocols[1].name, NULL, NULL, NULL, NULL,
				     "dc-p");
	if (!wsi_p) {
		lwsl_err("raw udp socket creation failed\n");
		goto bail;
	}

	lws_sul_schedule(cx, 0, &sul_deadline, deadline_cb, DC_DEADLINE_US);
	lws_sul_schedule(cx, 0, &sul_poll, poll_cb, DC_POLL_US);

	/* lws' own loop, on the platform's clock, until P is blacklisted */
	while (n >= 0)
		n = lws_service(cx, 0);

	lws_sul_cancel(&sul_poll);
	lws_sul_cancel(&sul_deadline);

	/* no more lws_service(): the time is only what we give now */
	if (state == DC_DONE && !retcode)
		retcode = check_given_time();
	else
		retcode = 1;

	lwsl_user("Completed: %s\n", retcode ? "FAIL" : "PASS");

bail:
	lws_sul_cancel(&sul_poll);
	lws_sul_cancel(&sul_deadline);
	lws_context_destroy(cx);

	return retcode;
}
