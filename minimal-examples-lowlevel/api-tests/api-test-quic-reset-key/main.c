/*
 * lws-api-test-quic-reset-key
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * A QUIC server answers a short header packet for a connection ID it doesn't
 * know with a Stateless Reset (RFC 9000 10.3), which ends with the token for
 * that CID.  A client that gets a datagram ending with the token its server
 * gave for the connection's CID drops the connection at once.  So if one
 * server could be got to give out the tokens of another's connections, anyone
 * who could see a connection's CID could end it, by asking the other server
 * for the token, and sending it on (RFC 9000 10.3.2).
 *
 * Here two vhosts, "a" and "b", each have a QUIC listener.  A probe of ours,
 * a plain UDP socket, sends each of them short header packets for CIDs they
 * never issued, and takes the token from the end of each reset:
 *
 *  - a, asked about the same CID twice, gives the same token: a reset ends
 *    the connection only if its token is the one given out
 *
 *  - a, asked about another CID, gives another token
 *
 *  - b, asked about a's first CID, must not give a's token for it
 */

#include <libwebsockets.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

#define RK_TIMEOUT_S		10
#define RK_CID_LEN		8	/* the length our short headers have */
#define RK_TOKEN_LEN		16
#define RK_PROBE_LEN		64	/* plenty to be answered with a reset */
#define RK_RETRY_US		(200 * LWS_US_PER_MS)

/* the probes, in order: which vhost, and which CID */

static const struct {
	const char	*what;
	int		vhost;	/* 0 for a, 1 for b */
	int		cid;	/* index into cids[] */
} probes[] = {
	{ "a, cid 1",		0, 0 },
	{ "a, cid 1 again",	0, 0 },
	{ "a, cid 2",		0, 1 },
	{ "b, cid 1",		1, 0 },
};

static const uint8_t cids[][RK_CID_LEN] = {
	{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 },
	{ 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 },
};

static uint8_t tokens[LWS_ARRAY_SIZE(probes)][RK_TOKEN_LEN];
static struct lws_context *context;
static struct lws *probe_wsi;
static lws_sorted_usec_list_t sul_watchdog, sul_probe;
static int port_a, step, tries, timed_out, bad_reply;

static void
probe_send(void)
{
	uint8_t pkt[RK_PROBE_LEN];
	lws_sockfd_type fd;
	lws_sockaddr46 to;

	memset(&to, 0, sizeof(to));
	if (lws_sa46_parse_numeric_address("127.0.0.1", &to))
		return;
	sa46_sockport(&to, htons((uint16_t)(port_a + probes[step].vhost)));

	/*
	 * Short header: form bit clear, fixed bit set, then the DCID, then
	 * what would be the protected packet number and payload
	 */
	lws_get_random(context, pkt, sizeof(pkt));
	pkt[0] = (uint8_t)((pkt[0] & 0x3f) | 0x40);
	memcpy(pkt + 1, cids[probes[step].cid], RK_CID_LEN);

	fd = lws_get_socket_fd(probe_wsi);
	if (fd != LWS_SOCK_INVALID)
		(void)sendto(fd, (const char *)pkt,
			     LWS_POSIX_LENGTH_CAST(sizeof(pkt)), 0,
			     sa46_sockaddr(&to), sa46_socklen(&to));
}

/* send this step's probe, and again until it is answered, in case it's lost */

static void
probe_cb(lws_sorted_usec_list_t *sul)
{
	(void)sul;

	tries++;
	probe_send();
	lws_sul_schedule(context, 0, &sul_probe, probe_cb, RK_RETRY_US);
}

static int
callback_probe(struct lws *wsi, enum lws_callback_reasons reason,
	       void *user, void *in, size_t len)
{
	const uint8_t *d = (const uint8_t *)in;
	const struct lws_udp *udp = lws_get_udp(wsi);

	(void)user;

	if (reason != LWS_CALLBACK_RAW_RX || !udp ||
	    step >= (int)LWS_ARRAY_SIZE(probes))
		return 0;

	/* only from the vhost this step asked: everything here is IPv4 */
	if (udp->sa46.sa4.sin_family != AF_INET ||
	    ntohs(udp->sa46.sa4.sin_port) != port_a + probes[step].vhost)
		return 0;

	/*
	 * A reset looks like a short header packet, shorter than what it
	 * answers, so it can't set off another, and ends with the token
	 */
	if (len < 1 + 4 + RK_TOKEN_LEN || len >= RK_PROBE_LEN ||
	    (d[0] & 0xc0) != 0x40) {
		lwsl_err("%s: %s: not a reset, %d bytes\n", __func__,
			 probes[step].what, (int)len);
		bad_reply = 1;
		lws_default_loop_exit(context);
		return 0;
	}

	memcpy(tokens[step], d + len - RK_TOKEN_LEN, RK_TOKEN_LEN);
	lwsl_user("%s: %s: reset of %d bytes\n", __func__, probes[step].what,
		  (int)len);

	if (++step == (int)LWS_ARRAY_SIZE(probes)) {
		lws_sul_cancel(&sul_probe);
		lws_default_loop_exit(context);
		return 0;
	}

	/*
	 * The next.  A listener answers only so many resets a second, so the
	 * probes go one at a time, each once the last is answered
	 */
	lws_sul_schedule(context, 0, &sul_probe, probe_cb, 1);

	return 0;
}

static int
callback_srv(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	     void *in, size_t len)
{
	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static const struct lws_protocols protocols_srv[] = {
	{ "rk", callback_srv, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocols protocols_probe[] = {
	{ "rk-probe", callback_probe, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static void
watchdog_cb(lws_sorted_usec_list_t *sul)
{
	(void)sul;
	timed_out = 1;
	lws_default_loop_exit(context);
}

static void
sigint_handler(int sig)
{
	(void)sig;
	lws_default_loop_exit(context);
}

static int
check(int ok, const char *what)
{
	if (ok)
		lwsl_user("ok: %s\n", what);
	else
		lwsl_err("FAIL: %s\n", what);

	return !ok;
}

int
main(int argc, const char **argv)
{
	static const char * const names[] = { "a", "b" };
	struct lws_context_creation_info info;
	const char *p, *cert, *key;
	struct lws_vhost *vh_probe;
	int n, fails = 0;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	port_a = 0;
	if ((p = lws_cmdline_option(argc, argv, "-p")))
		port_a = atoi(p);
	cert = lws_cmdline_option(argc, argv, "--cert");
	key = lws_cmdline_option(argc, argv, "--key");

	if (!cert || !key || port_a < 1 || port_a > 65534) {
		lwsl_err("-p <first of two free ports>, --cert and --key are "
			 "required\n");
		return 1;
	}

	signal(SIGINT, sigint_handler);
	lwsl_user("LWS API selftest: QUIC Stateless Reset tokens per vhost\n");

	info.options = LWS_SERVER_OPTION_EXPLICIT_VHOSTS |
		       LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;
	info.fd_limit_per_thread = 0;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	/* an alpn naming h3 has a vhost bring up a quic listener too */

	info.protocols			= protocols_srv;
	info.ssl_cert_filepath		= cert;
	info.ssl_private_key_filepath	= key;
	info.alpn			= "h3";
	for (n = 0; n < (int)LWS_ARRAY_SIZE(names); n++) {
		info.port		= port_a + n;
		info.vhost_name		= names[n];
		if (!lws_create_vhost(context, &info)) {
			lwsl_err("Failed to create vhost %s\n", names[n]);
			goto bail;
		}
	}

	info.port			= CONTEXT_PORT_NO_LISTEN;
	info.ssl_cert_filepath		= NULL;
	info.ssl_private_key_filepath	= NULL;
	info.alpn			= NULL;
	info.vhost_name			= "probe";
	info.protocols			= protocols_probe;
	vh_probe = lws_create_vhost(context, &info);
	if (!vh_probe) {
		lwsl_err("Failed to create the probe vhost\n");
		goto bail;
	}

	probe_wsi = lws_create_adopt_udp(vh_probe, "127.0.0.1", 0,
					 LWS_CAUDP_BIND, "rk-probe", NULL,
					 NULL, NULL, NULL, NULL);
	if (!probe_wsi) {
		lwsl_err("Failed to create the probe\n");
		goto bail;
	}

	lws_sul_schedule(context, 0, &sul_watchdog, watchdog_cb,
			 RK_TIMEOUT_S * LWS_US_PER_SEC);
	lws_sul_schedule(context, 0, &sul_probe, probe_cb, 1);

	while (lws_service(context, 0) >= 0)
		;

	lws_sul_cancel(&sul_probe);
	lws_sul_cancel(&sul_watchdog);

	if (timed_out || bad_reply || step != (int)LWS_ARRAY_SIZE(probes)) {
		lwsl_err("FAIL: %d of %d probes answered after %d sends%s\n",
			 step, (int)LWS_ARRAY_SIZE(probes), tries,
			 timed_out ? ", timed out" : "");
		fails++;
		goto bail;
	}

	fails += check(!memcmp(tokens[0], tokens[1], RK_TOKEN_LEN),
		       "a gives the same token for a CID each time");
	fails += check(!!memcmp(tokens[0], tokens[2], RK_TOKEN_LEN),
		       "a gives another token for another CID");
	fails += check(!!memcmp(tokens[0], tokens[3], RK_TOKEN_LEN),
		       "b does not give a's token for a's CID");

bail:
	lws_context_destroy(context);

	if (!probe_wsi)
		fails++;

	lwsl_user("Completed: %s\n", fails ? "FAIL" : "PASS");

	return !!fails;
}
