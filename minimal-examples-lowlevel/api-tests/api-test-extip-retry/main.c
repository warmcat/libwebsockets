/*
 * lws-api-test-extip-retry
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * A node that starts before its network or resolver is ready, or while its
 * extip server is away, must not end up without an external address for
 * good: the extip client has to keep at it until it has one.
 *
 * The test is the client's nameserver and its extip server, each a udp
 * socket of its own on loopback:
 *
 *  - the nameserver fails the lookups of the extip server's name for the
 *    first couple of seconds, as a resolver that isn't up yet does, and its
 *    AAAA lookups always.  The client must look the name up again by itself,
 *    and take the address the extip server then tells it;
 *
 *  - the client's udp socket is then closed under it.  The client must make
 *    another and ask from that: the extip server tells whoever asks from a
 *    second port a second address, which must become the node's.
 *
 * The test runs under ctest, which gives the fake nameserver's port in
 * LWS_ASYNCDNS_PORT, the port the resolver asks its nameservers on, and the
 * resolv.conf we write in LWS_ASYNCDNS_RESOLV_CONF, so the platform's own
 * nameservers are not asked.  To run it by hand, set the port to any free udp
 * port, and the resolv.conf to a scratch file name.
 */

#include <libwebsockets.h>
#include <string.h>
#include <stdlib.h>
#if !defined(WIN32)
#include <fcntl.h>
#include <unistd.h>
#endif

#define LWS_PLUGIN_STATIC
#include "protocol_lws_extip.c"

#define ER_TIMEOUT_US		(40 * LWS_US_PER_SEC)
#define ER_POLL_US		(200 * LWS_US_PER_MS)
/* how long the nameserver fails lookups for, from the first one */
#define ER_NS_DOWN_US		(2 * LWS_US_PER_SEC)

#define ER_SERVER_NAME		"extip.test"
/* what the extip server says the client's first, and later, port is at */
#define ADDR_FIRST		"198.51.100.7"
#define ADDR_SECOND		"198.51.100.8"

enum {
	LWS_SW_PORT,
	LWS_SW_HELP,
};

static const struct lws_switches switches[] = {
	[LWS_SW_PORT]	= { "--port",	"udp port for the fake extip server "
					"(required)" },
	[LWS_SW_HELP]	= { "--help",	"Show this help information" },
};

static struct lws_context *context;
static struct lws_vhost *vh_cli;
static lws_sorted_usec_list_t sul_step, sul_timeout;
static int failed = 1, step, ns_failed, ns_answered;
static lws_usec_t ns_first;
static uint16_t cli_port_first;

static void
er_finish(int fail)
{
	failed = fail;
	lws_sul_cancel(&sul_step);
	lws_sul_cancel(&sul_timeout);
	lws_default_loop_exit(context);
}

static void
er_timeout(lws_sorted_usec_list_t *sul)
{
	(void)sul;

	lwsl_err("%s: timed out at step %d (lookups failed %d, answered %d)\n",
		 __func__, step, ns_failed, ns_answered);
	er_finish(1);
}

static void
er_send(struct lws *wsi, const uint8_t *pkt, size_t len)
{
	const struct lws_udp *udp = lws_get_udp(wsi);
	lws_sockfd_type fd = lws_get_socket_fd(wsi);

	if (!udp || fd == LWS_SOCK_INVALID ||
	    sendto(fd, (const char *)pkt, LWS_POSIX_LENGTH_CAST(len), 0,
		   sa46_sockaddr(&udp->sa46), sa46_socklen(&udp->sa46)) !=
								(ssize_t)len)
		lwsl_err("%s: send failed\n", __func__);
}

/*
 * The nameserver: SERVFAIL for every lookup of the extip server's name until
 * it has been "up" for a while, then its A is 127.0.0.1; AAAA is always
 * SERVFAIL.  Every other name (eg, a search list candidate) is NXDOMAIN.
 */

static int
callback_fake_ns(struct lws *wsi, enum lws_callback_reasons reason,
		 void *user, void *in, size_t len)
{
	static const uint8_t v4[] = { 127, 0, 0, 1 };
	const uint8_t *q = (const uint8_t *)in;
	uint8_t resp[512];
	size_t o = 12, nl = 0;
	uint16_t qtype;
	char name[64];

	(void)user;

	if (reason != LWS_CALLBACK_RAW_RX)
		return 0;

	/* walk the query's qname, which has no compression pointers */

	if (len < 12 || len > sizeof(resp) - 28)
		return 0;
	while (o < len && q[o]) {
		if (q[o] > 63 || o + 1 + q[o] >= len ||
		    nl + q[o] + 2 > sizeof(name))
			return 0;
		if (nl)
			name[nl++] = '.';
		memcpy(name + nl, q + o + 1, q[o]);
		nl += q[o];
		o += (size_t)q[o] + 1;
	}
	name[nl] = '\0';
	if (o + 5 > len)
		return 0;
	qtype = (uint16_t)((q[o + 1] << 8) | q[o + 2]);
	o += 5; /* the question section ends after QTYPE + QCLASS */

	memcpy(resp, q, o);
	resp[2] = 0x81;			/* QR + RD */
	resp[3] = 0x80;			/* RA, rcode NOERROR */
	memset(&resp[6], 0, 6);		/* no answer, authority, additional */

	if (strcmp(name, ER_SERVER_NAME)) {
		resp[3] = 0x83;		/* NXDOMAIN */
		er_send(wsi, resp, o);

		return 0;
	}

	if (!ns_first)
		ns_first = lws_now_usecs();

	if (qtype != LWS_ADNS_RECORD_A ||
	    lws_now_usecs() - ns_first < ER_NS_DOWN_US) {
		if (qtype == LWS_ADNS_RECORD_A)
			ns_failed++;
		resp[3] = 0x82;		/* SERVFAIL */
		er_send(wsi, resp, o);

		return 0;
	}

	/* one answer: a pointer to the qname, type, class, ttl, rdata */

	ns_answered++;
	resp[7] = 1;
	resp[o++] = 0xc0;
	resp[o++] = 12;
	resp[o++] = 0;
	resp[o++] = (uint8_t)qtype;
	resp[o++] = 0;
	resp[o++] = 1;			/* IN */
	resp[o++] = 0;
	resp[o++] = 0;
	resp[o++] = 0;
	resp[o++] = 60;			/* ttl */
	resp[o++] = 0;
	resp[o++] = sizeof(v4);
	memcpy(&resp[o], v4, sizeof(v4));
	o += sizeof(v4);

	er_send(wsi, resp, o);

	return 0;
}

/*
 * The extip server: whoever asks from the first port we hear from is at
 * ADDR_FIRST, and from any other port at ADDR_SECOND
 */

static int
callback_fake_extip(struct lws *wsi, enum lws_callback_reasons reason,
		    void *user, void *in, size_t len)
{
	const struct lws_udp *udp = lws_get_udp(wsi);
	const uint8_t *b = (const uint8_t *)in;
	uint8_t reply[128];
	const char *addr;
	size_t n = 1 + LENGTH_EXTIP_NONCE;

	(void)user;

	if (reason != LWS_CALLBACK_RAW_RX || !udp || len != LENGTH_EXTIP_REQ ||
	    (b[0] != 'R' && b[0] != 'P'))
		return 0;

	if (!cli_port_first)
		cli_port_first = udp->sa46.sa4.sin_port;
	addr = udp->sa46.sa4.sin_port == cli_port_first ? ADDR_FIRST :
							  ADDR_SECOND;

	/* every reply echoes the request's nonce */
	memcpy(reply + 1, b + 1, LENGTH_EXTIP_NONCE);

	if (b[0] == 'P') {
		reply[0] = 'O';
		er_send(wsi, reply, n);

		return 0;
	}

	reply[0] = 'C';
	memset(reply + n, 0x55, LENGTH_EXTIP_COOKIE);
	n += LENGTH_EXTIP_COOKIE;
	memcpy(reply + n, addr, strlen(addr));
	n += strlen(addr);
	er_send(wsi, reply, n);

	return 0;
}

static int
er_best_is(const char *want)
{
	lws_sockaddr46 best;
	char ads[64];

	if (lws_extip_get_best(context, AF_INET, &best))
		return 0;

	lws_sa46_write_numeric_address(&best, ads, sizeof(ads));

	return !strcmp(ads, want);
}

static void
er_step(lws_sorted_usec_list_t *sul)
{
	const struct lws_protocols *prot;
	struct vhd_extip *vhd;

	(void)sul;

	switch (step) {
	case 0: /* the lookup failed at first, and the client asked again */
		if (!er_best_is(ADDR_FIRST))
			break;

		if (!ns_failed) {
			lwsl_err("%s: the lookup never failed, so nothing "
				 "was retried\n", __func__);
			goto fail;
		}
		lwsl_user("%s: address learned after %d failed lookups\n",
			  __func__, ns_failed);

		/* take its socket away */

		prot = lws_vhost_name_to_protocol(vh_cli, "protocol-lws-extip");
		vhd = prot ? (struct vhd_extip *)
				lws_protocol_vh_priv_get(vh_cli, prot) : NULL;
		if (!vhd || !vhd->ip[0].cwsi) {
			lwsl_err("%s: the client has no socket\n", __func__);
			goto fail;
		}
		lws_set_timeout(vhd->ip[0].cwsi, PENDING_TIMEOUT_USER_OK,
				LWS_TO_KILL_ASYNC);
		step++;
		break;

	case 1: /* it asked again from a socket it made to replace it */
		if (!er_best_is(ADDR_SECOND))
			break;

		lwsl_user("%s: address learned again from a new socket\n",
			  __func__);
		er_finish(0);
		return;
	}

	lws_sul_schedule(context, 0, &sul_step, er_step, ER_POLL_US);

	return;

fail:
	er_finish(1);
}

static const struct lws_protocols extip_protocols[] = {
	LWS_PLUGIN_PROTOCOL_EXTIP,
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocols tester_protocols[] = {
	{ "fake-ns", callback_fake_ns, 0, 0, 0, NULL, 0 },
	{ "fake-extip", callback_fake_extip, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

#if !defined(WIN32)
/* the platform's nameserver is ours, so a reload doesn't ask others */
static int
write_resolv_conf(const char *path)
{
	static const char conf[] = "nameserver 127.0.0.1\n";
	int fd, r = 0;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0)
		return 1;
	if (write(fd, conf, sizeof(conf) - 1) != (ssize_t)(sizeof(conf) - 1))
		r = 1;
	close(fd);

	return r;
}
#endif

int
main(int argc, const char **argv)
{
	struct lws_protocol_vhost_options pvo_cli_opt, pvo_cli;
	struct lws_context_creation_info info;
	const char *p = getenv("LWS_ASYNCDNS_PORT");
	int ns_port = p ? atoi(p) : 0, port, m = 0;
	lws_sockaddr46 sa46;
	struct lws_vhost *vh;
	char connect[64];

	if (lws_cmdline_option(argc, argv, switches[LWS_SW_HELP].sw)) {
		lws_switches_print_help(argv[0], switches,
					LWS_ARRAY_SIZE(switches));
		return 0;
	}

	p = lws_cmdline_option(argc, argv, switches[LWS_SW_PORT].sw);
	port = p ? atoi(p) : 0;
	if (port <= 0 || port > 65535) {
		lwsl_err("--port <udp port> is required\n");
		return 1;
	}
	if (ns_port <= 0 || ns_port > 65535 || ns_port == port) {
		lwsl_err("Set LWS_ASYNCDNS_PORT to another free udp port\n");
		return 1;
	}

#if !defined(WIN32)
	p = getenv("LWS_ASYNCDNS_RESOLV_CONF");
	if (!p || write_resolv_conf(p)) {
		lwsl_err("Set LWS_ASYNCDNS_RESOLV_CONF to a writeable file\n");
		return 1;
	}
#endif

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);
	lwsl_user("LWS API Test - extip client retry\n");

	info.port			= CONTEXT_PORT_NO_LISTEN;
	info.options			= LWS_SERVER_OPTION_EXPLICIT_VHOSTS;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	/* only our nameserver may be asked */

	while (!lws_plat_asyncdns_get_server(context, m++, &sa46))
		lws_async_dns_server_remove(context, &sa46);
	memset(&sa46, 0, sizeof(sa46));
	if (lws_sa46_parse_numeric_address("127.0.0.1", &sa46) ||
	    !lws_async_dns_server_add(context, &sa46)) {
		lwsl_err("Unable to pin the nameserver\n");
		goto bail;
	}

	/* our nameserver and extip server */

	info.vhost_name		= "tester";
	info.protocols		= tester_protocols;
	vh = lws_create_vhost(context, &info);
	if (!vh)
		goto bail;
	if (!lws_create_adopt_udp(vh, "127.0.0.1", ns_port, LWS_CAUDP_BIND,
				  "fake-ns", NULL, NULL, NULL, NULL,
				  "fake-ns") ||
	    !lws_create_adopt_udp(vh, "127.0.0.1", port, LWS_CAUDP_BIND,
				  "fake-extip", NULL, NULL, NULL, NULL,
				  "fake-extip")) {
		lwsl_err("Unable to bind the fake servers\n");
		goto bail;
	}

	/* the plugin's client, of our extip server, by name */

	lws_snprintf(connect, sizeof(connect), ER_SERVER_NAME ":%d", port);
	memset(&pvo_cli_opt, 0, sizeof(pvo_cli_opt));
	memset(&pvo_cli, 0, sizeof(pvo_cli));
	pvo_cli_opt.name	= "connect";
	pvo_cli_opt.value	= connect;
	pvo_cli.options		= &pvo_cli_opt;
	pvo_cli.name		= "protocol-lws-extip";
	pvo_cli.value		= "";

	info.vhost_name		= "extip-cli";
	info.protocols		= extip_protocols;
	info.pvo		= &pvo_cli;
	vh_cli = lws_create_vhost(context, &info);
	if (!vh_cli)
		goto bail;

	lws_sul_schedule(context, 0, &sul_timeout, er_timeout, ER_TIMEOUT_US);
	lws_sul_schedule(context, 0, &sul_step, er_step, ER_POLL_US);

	lws_context_default_loop_run_destroy(context);

	lwsl_user("Completed: %s\n", failed ? "FAIL" : "PASS");

	return failed;

bail:
	lws_context_destroy(context);
	lwsl_user("Completed: FAIL\n");

	return 1;
}
