/*
 * lws-api-test-quic-cid
 *
 * Written in 2010 - 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * QUIC connection IDs (RFC 9000 5.1), watched from outside.  An h3 server and
 * its client are in this process with a udp relay between them, which reads
 * the DCID of each short header packet that passes.
 *
 * Run with --fault-injection "wsi/quic_cid_rotate": each end sends each 1-RTT
 * packet to another of the CIDs the other gave it, retiring the last, for a
 * while, as an end moving path would.  The server holds its answer until the
 * relay has seen what it wants:
 *
 *  - each end used more of the other's CIDs than the other lets it hold at
 *    once (LWS_QUIC_LOC_CIDS): so each gave the other CIDs after the
 *    handshake's, replaced the ones the other retired, and took packets to
 *    each of them
 *
 *  - the server's CID of the handshake, which the client retired, no longer
 *    reaches the connection: a probe of ours to it from another socket is
 *    answered, twice, with the same Stateless Reset token, as for a CID the
 *    server doesn't know (RFC 9000 10.3); one to the CID the client uses now
 *    is not answered at all
 *
 *  - the client no longer takes the token of the CID it retired as ending
 *    the connection (RFC 9000 10.3.1): the relay sends it one of those
 *    resets as from the server, and it must still get its answer after
 *
 * --over-limit, with --fault-injection "wsi/quic_cid_over_limit": each end
 *    gives the other one CID more than its active_connection_id_limit, which
 *    the other must refuse (RFC 9000 5.1.1).  The server answers after
 *    QC_OVER_ANSWER_US, longer than a refused connection takes to close:
 *    the client's request must end before, without the answer.
 */

#include <libwebsockets.h>
#include <string.h>
#include <stdlib.h>
#include <signal.h>

#define QC_TIMEOUT_S		20
#define QC_MAX_DGRAM		1600
#define QC_CID_LEN		8	/* the length of lws' CIDs */
#define QC_MAX_CIDS		16	/* distinct CIDs we note each way */
/* more than LWS_QUIC_LOC_CIDS, the most of ours an lws peer holds at once */
#define QC_WANT_CIDS		6
#define QC_WATCH_US		(50 * LWS_US_PER_MS)
#define QC_ROTATE_DEADLINE_US	(5 * LWS_US_PER_SEC)
#define QC_PROBE_LEN		64
#define QC_TOKEN_LEN		16
#define QC_SETTLE_US		(300 * LWS_US_PER_MS)
#define QC_OVER_ANSWER_US	(8 * LWS_US_PER_SEC)

struct qc_cid {
	uint8_t		id[QC_CID_LEN];
};

static struct lws_context *cx;
static lws_sorted_usec_list_t sul_watchdog, sul_step;
static struct lws *relay_cli, *relay_srv, *relay_probe, *srv_wsi;
static lws_sockaddr46 client_sa, server_sa;
static struct qc_cid cids[2][QC_MAX_CIDS], srv_hs_cid, probe_cid;
static uint8_t resets[2][QC_TOKEN_LEN], reset_dgram[QC_MAX_DGRAM];
static size_t reset_dgram_len;
static lws_usec_t watch_start;
static int port_srv = 7740, over_limit, have_srv_hs_cid, ncids[2],
	   probe_replies[2], step, released, timed_out, completed, ended,
	   fails;

static void
check(int ok, const char *what)
{
	if (ok)
		lwsl_user("  PASS: %s\n", what);
	else {
		lwsl_err("  FAIL: %s\n", what);
		fails++;
	}
}

static unsigned int
local_port(struct lws *wsi)
{
	lws_sockfd_type fd = lws_get_socket_fd(wsi);
	lws_sockaddr46 sa46;
	socklen_t sl = sizeof(sa46);

	if (fd == LWS_SOCK_INVALID)
		return 0;

	memset(&sa46, 0, sizeof(sa46));
	if (getsockname(fd, (struct sockaddr *)&sa46, &sl))
		return 0;

	return ntohs(sa46.sa4.sin_port);
}

static void
send_to(struct lws *from, const lws_sockaddr46 *sa, const uint8_t *buf,
	size_t len)
{
	lws_sockfd_type fd = lws_get_socket_fd(from);

	if (fd != LWS_SOCK_INVALID)
		(void)sendto(fd, (const char *)buf,
			     LWS_POSIX_LENGTH_CAST(len), 0, sa46_sockaddr(sa),
			     sa46_socklen(sa));
}

/*
 * Note the DCIDs of short header packets, by direction (0 client to server),
 * and the server's CID of the handshake, the SCID of its long headers
 */
static void
relay_inspect(int from_server, const uint8_t *in, size_t len)
{
	struct qc_cid c;
	int n;

	if (len < 7)
		return;

	if (in[0] & 0x80) {
		size_t pos = 5;

		/* the DCID, then the SCID */
		if (!from_server || have_srv_hs_cid || in[pos] > 20 ||
		    len < pos + 1 + in[pos] + 1)
			return;
		pos += 1u + in[pos];
		if (in[pos] != QC_CID_LEN || len < pos + 1 + QC_CID_LEN)
			return;
		memcpy(srv_hs_cid.id, in + pos + 1, QC_CID_LEN);
		have_srv_hs_cid = 1;
		return;
	}

	if (len < 1 + QC_CID_LEN)
		return;

	memcpy(c.id, in + 1, QC_CID_LEN);
	for (n = 0; n < ncids[from_server]; n++)
		if (!memcmp(&cids[from_server][n], &c, sizeof(c)))
			return;
	if (ncids[from_server] < QC_MAX_CIDS)
		cids[from_server][ncids[from_server]++] = c;
}

static void
probe_send(const struct qc_cid *dcid)
{
	uint8_t pkt[QC_PROBE_LEN];

	/*
	 * Short header: form bit clear, fixed bit set, the DCID, then what
	 * would be the protected packet number and payload
	 */
	lws_get_random(cx, pkt, sizeof(pkt));
	pkt[0] = (uint8_t)((pkt[0] & 0x3f) | 0x40);
	memcpy(pkt + 1, dcid->id, QC_CID_LEN);

	send_to(relay_probe, &server_sa, pkt, sizeof(pkt));
}

static int
callback_relay(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	       void *in, size_t len)
{
	struct lws *to;
	lws_sockaddr46 *sa;

	(void)user;

	if (reason != LWS_CALLBACK_RAW_RX || !lws_get_udp(wsi) || !len ||
	    len > QC_MAX_DGRAM)
		return 0;

	if (wsi == relay_probe) {
		/* what the server answers our probes with */
		if (step == 1 && probe_replies[0] < 2 &&
		    len >= QC_TOKEN_LEN + 5) {
			memcpy(resets[probe_replies[0]],
			       (const uint8_t *)in + len - QC_TOKEN_LEN,
			       QC_TOKEN_LEN);
			memcpy(reset_dgram, in, len);
			reset_dgram_len = len;
			probe_replies[0]++;
		} else if (step == 2)
			probe_replies[1]++;
		return 0;
	}

	if (wsi == relay_cli) {
		client_sa = lws_get_udp(wsi)->sa46;
		relay_inspect(0, in, len);
		to = relay_srv;
		sa = &server_sa;
	} else if (wsi == relay_srv) {
		relay_inspect(1, in, len);
		to = relay_cli;
		sa = &client_sa;
	} else
		return 0;

	if (sa->sa4.sin_family)
		send_to(to, sa, in, len);

	return 0;
}

/*
 * Once the server has the request: wait for both ends to have used enough
 * of the other's CIDs, then probe the server's retired CID of the handshake,
 * then the one in use, then hand the client a reset for the retired one,
 * then let the server answer
 */
static void
step_cb(lws_sorted_usec_list_t *sul)
{
	(void)sul;

	switch (step) {
	case 0:
		if ((ncids[0] < QC_WANT_CIDS || ncids[1] < QC_WANT_CIDS) &&
		    lws_now_usecs() - watch_start < QC_ROTATE_DEADLINE_US) {
			lws_sul_schedule(cx, 0, &sul_step, step_cb,
					 QC_WATCH_US);
			return;
		}
		lwsl_user("relay: the client used %d CIDs of the server's, the "
			  "server %d of the client's\n", ncids[0], ncids[1]);
		if (!have_srv_hs_cid)
			break;
		/* the server's CID of the handshake, twice */
		step = 1;
		probe_send(&srv_hs_cid);
		probe_send(&srv_hs_cid);
		lws_sul_schedule(cx, 0, &sul_step, step_cb, QC_SETTLE_US);
		return;

	case 1:
		/* the server's CID the client uses now */
		step = 2;
		if (ncids[0])
			probe_cid = cids[0][ncids[0] - 1];
		probe_send(&probe_cid);
		lws_sul_schedule(cx, 0, &sul_step, step_cb, QC_SETTLE_US);
		return;

	case 2:
		/* the reset for the retired CID, to the client */
		step = 3;
		if (reset_dgram_len && client_sa.sa4.sin_family)
			send_to(relay_cli, &client_sa, reset_dgram,
				reset_dgram_len);
		lws_sul_schedule(cx, 0, &sul_step, step_cb, QC_SETTLE_US);
		return;

	default:
		break;
	}

	/* let the server answer */
	released = 1;
	if (srv_wsi)
		lws_callback_on_writable(srv_wsi);
}

/* ------------------------------------------------------------- server */

static int
callback_srv(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	     void *in, size_t len)
{
	uint8_t buf[LWS_PRE + 256], *start = &buf[LWS_PRE], *p = start,
		*end = &buf[sizeof(buf) - 1];

	switch (reason) {
	case LWS_CALLBACK_HTTP:
		/* held until the relay saw what it wants */
		srv_wsi = wsi;
		if (over_limit) {
			/* straight to answering, but not soon */
			step = 3;
			lws_sul_schedule(cx, 0, &sul_step, step_cb,
					 QC_OVER_ANSWER_US);
			return 0;
		}
		watch_start = lws_now_usecs();
		lws_sul_schedule(cx, 0, &sul_step, step_cb, QC_WATCH_US);
		return 0;

	case LWS_CALLBACK_HTTP_WRITEABLE:
		if (!released || wsi != srv_wsi)
			return 0;
		srv_wsi = NULL;
		if (lws_add_http_common_headers(wsi, HTTP_STATUS_OK,
						"text/plain", 2, &p, end) ||
		    lws_finalize_write_http_header(wsi, start, &p, end))
			return 1;
		memcpy(start, "ok", 2);
		if (lws_write(wsi, start, 2, LWS_WRITE_HTTP_FINAL) < 0)
			return -1;
		return lws_http_transaction_completed(wsi) ? -1 : 0;

	case LWS_CALLBACK_CLOSED_HTTP:
		if (wsi == srv_wsi)
			srv_wsi = NULL;
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

/* ------------------------------------------------------------- client */

static int
callback_cli(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	     void *in, size_t len)
{
	char buf[LWS_PRE + 256], *px = buf + LWS_PRE;
	int lenx = (int)sizeof(buf) - LWS_PRE;

	switch (reason) {
	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
		if (lws_http_client_read(wsi, &px, &lenx) < 0)
			return -1;
		return 0;

	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:
		completed = 1;
		lws_default_loop_exit(cx);
		break;

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_notice("%s: connection error: %s\n", __func__,
			    in ? (const char *)in : "(null)");
		/* fallthru */
	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		ended = 1;
		lws_default_loop_exit(cx);
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static const struct lws_protocols
	pcol_srv = { "qc-srv", callback_srv, 0, 0, 0, NULL, 0 },
	pcol_cli = { "qc-cli", callback_cli, 0, 0, 0, NULL, 0 },
	pcol_relay = { "qc-relay", callback_relay, 0, 0, 0, NULL, 0 };

static const struct lws_protocols
	*pp_srv[] = { &pcol_srv, NULL },
	*pp_cli[] = { &pcol_cli, &pcol_relay, NULL };

static void
watchdog_cb(lws_sorted_usec_list_t *sul)
{
	(void)sul;
	timed_out = 1;
	lws_default_loop_exit(cx);
}

static void
sigint_handler(int sig)
{
	(void)sig;
	lws_default_loop_exit(cx);
}

static struct lws *
relay_socket(struct lws_vhost *vh)
{
	return lws_create_adopt_udp(vh, "127.0.0.1", 0, LWS_CAUDP_BIND,
				    "qc-relay", NULL, NULL, NULL, NULL, NULL);
}

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	struct lws_client_connect_info i;
	const char *p, *cert, *key;
	struct lws_vhost *vh_cli;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	if ((p = lws_cmdline_option(argc, argv, "-p")))
		port_srv = atoi(p);
	cert = lws_cmdline_option(argc, argv, "--cert");
	key = lws_cmdline_option(argc, argv, "--key");
	over_limit = !!lws_cmdline_option(argc, argv, "--over-limit");
	p = lws_cmdline_option(argc, argv, "--fault-injection");
	if (!cert || !key || port_srv < 1 || port_srv > 65535 || !p ||
	    !strstr(p, over_limit ? "quic_cid_over_limit" :
				    "quic_cid_rotate")) {
		lwsl_err("Usage: %s -p <port> --cert <cert> --key <key> "
			 "--fault-injection \"wsi/quic_cid_rotate\" | "
			 "--over-limit --fault-injection "
			 "\"wsi/quic_cid_over_limit\"\n", argv[0]);
		return 1;
	}

	signal(SIGINT, sigint_handler);

	lwsl_user("LWS API selftest: QUIC connection IDs%s\n",
		  over_limit ? ", too many of them" : "");

	info.fd_limit_per_thread = 0;
	info.options = LWS_SERVER_OPTION_EXPLICIT_VHOSTS |
		       LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;
	cx = lws_create_context(&info);
	if (!cx) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	/* an alpn naming h3 has the vhost bring up a quic listener too */
	info.port			= port_srv;
	info.pprotocols			= pp_srv;
	info.vhost_name			= "localhost";
	info.ssl_cert_filepath		= cert;
	info.ssl_private_key_filepath	= key;
	info.alpn			= "h3";
	if (!lws_create_vhost(cx, &info)) {
		lwsl_err("Failed to create the server vhost\n");
		goto bail;
	}

	info.port			= CONTEXT_PORT_NO_LISTEN;
	info.pprotocols			= pp_cli;
	info.vhost_name			= "qc-cli";
	info.ssl_cert_filepath		= NULL;
	info.ssl_private_key_filepath	= NULL;
	info.alpn			= NULL;
	vh_cli = lws_create_vhost(cx, &info);
	if (!vh_cli) {
		lwsl_err("Failed to create the client vhost\n");
		goto bail;
	}

	/* the relay's sockets, and our probe's, on ports the kernel picks */
	relay_cli = relay_socket(vh_cli);
	relay_srv = relay_socket(vh_cli);
	relay_probe = relay_socket(vh_cli);
	if (!relay_cli || !relay_srv || !relay_probe || !local_port(relay_cli)) {
		lwsl_err("Failed to create the relay\n");
		goto bail;
	}
	memset(&server_sa, 0, sizeof(server_sa));
	if (lws_sa46_parse_numeric_address("127.0.0.1", &server_sa)) {
		lwsl_err("Failed to create the relay\n");
		goto bail;
	}
	sa46_sockport(&server_sa, htons((uint16_t)port_srv));

	lws_sul_schedule(cx, 0, &sul_watchdog, watchdog_cb,
			 QC_TIMEOUT_S * LWS_US_PER_SEC);

	memset(&i, 0, sizeof(i));
	i.context		= cx;
	i.vhost			= vh_cli;
	i.address		= "127.0.0.1";
	i.port			= (int)local_port(relay_cli);
	i.host			= "localhost";
	i.origin		= "localhost";
	i.path			= "/";
	i.method		= "GET";
	i.alpn			= "h3";
	i.protocol		= "qc-cli";
	i.ssl_connection	= LCCSCF_USE_SSL | LCCSCF_ALLOW_SELFSIGNED |
				  LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK;
	/* this is about the quic connection, not a fallback to tcp */
	i.disable_h3_fallback	= 1;
	if (!lws_client_connect_via_info(&i)) {
		lwsl_err("The connection could not be started\n");
		goto bail;
	}

	while (lws_service(cx, 0) >= 0)
		;

bail:
	lws_sul_cancel(&sul_watchdog);
	lws_sul_cancel(&sul_step);
	lws_context_destroy(cx);

	check(!timed_out, "it completed in time");

	if (over_limit) {
		check(ended && !completed,
		      "a client given more CIDs than it allows ended the "
		      "connection before its answer came");
		goto done;
	}

	check(ncids[0] >= QC_WANT_CIDS,
	      "the client used more of the server's CIDs than it may hold "
	      "at once, and the server took packets to each");
	check(ncids[1] >= QC_WANT_CIDS,
	      "the server used more of the client's CIDs than it may hold "
	      "at once, and the client took packets to each");
	check(have_srv_hs_cid && probe_replies[0] == 2 &&
	      !memcmp(resets[0], resets[1], QC_TOKEN_LEN),
	      "the server's CID of the handshake, once the client retired "
	      "it, is one it resets");
	check(!probe_replies[1], "the CID the client uses now is not reset");
	check(completed, "the client, handed the reset of the CID it retired, "
			 "still got its answer");

done:
	lwsl_user("Completed: %s\n", fails ? "FAIL" : "PASS");

	return !!fails;
}
