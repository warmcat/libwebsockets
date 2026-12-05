/*
 * lws-api-test-extip-nonce
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * The extip client learns the node's external address from the extip server's
 * replies, and that address may be published in the node's DNS.  The source
 * address of a reply is no proof the server sent it, since an off-path spoofer
 * can send from it too, so each request carries a fresh random nonce, and only
 * a reply echoing the nonce of the request outstanding counts, once.
 *
 * The test is one udp socket of its own, playing two parts:
 *
 *  - the extip server, to the plugin's client: it sends replies from the very
 *    address the client asked, as a spoofer would, with the wrong nonce, with
 *    none, as the earlier protocol did, and with the right one reused; only the
 *    reply with the right nonce, the first time, may set the address;
 *
 *  - an extip client, to the plugin's server: requests in the earlier protocol
 *    are not answered, and the replies to the others echo their nonce.
 */

#include <libwebsockets.h>
#include <string.h>

#define LWS_PLUGIN_STATIC
#include "protocol_lws_extip.c"

#define EN_TIMEOUT_US		(20 * LWS_US_PER_SEC)
#define EN_SETTLE_US		(300 * LWS_US_PER_MS)

/* what the replies we send the plugin's client claim our address is */
#define ADDR_GENUINE		"198.51.100.7"
#define ADDR_SPOOF_PREFIX	"203.0.113."

enum {
	LWS_SW_PORT,
	LWS_SW_HELP,
};

static const struct lws_switches switches[] = {
	[LWS_SW_PORT]	= { "--port",	"First of two udp ports to use "
					"(required)" },
	[LWS_SW_HELP]	= { "--help",	"Show this help information" },
};

static struct lws_context *context;
static struct lws *tester;
static lws_sorted_usec_list_t sul_step, sul_timeout;
static int failed = 1, step, port_srv, port_tester, spoof_seen;

/* the plugin's client, as we saw it */
static lws_sockaddr46 cli_sa46;
static uint8_t cli_nonce[LENGTH_EXTIP_NONCE];
static int cli_asked;

/* the plugin's server, and what it told us */
static lws_sockaddr46 srv_sa46;
static uint8_t srv_reply[8][128];
static size_t srv_reply_len[8];
static int srv_replies;
static uint8_t srv_cookie[LENGTH_EXTIP_COOKIE];

static void
en_finish(int fail)
{
	failed = fail;
	lws_sul_cancel(&sul_step);
	lws_sul_cancel(&sul_timeout);
	lws_default_loop_exit(context);
}

static void
en_timeout(lws_sorted_usec_list_t *sul)
{
	lwsl_err("%s: timed out at step %d\n", __func__, step);
	en_finish(1);
}

static int
en_send(const lws_sockaddr46 *to, char type, const uint8_t *nonce,
	const uint8_t *more, size_t more_len, const char *addr)
{
	lws_sockfd_type fd;
	uint8_t d[128];
	size_t n = 0, al = addr ? strlen(addr) : 0;

	if (1 + LENGTH_EXTIP_NONCE + more_len + al > sizeof(d))
		return 1;

	d[n++] = (uint8_t)type;
	if (nonce) {
		memcpy(d + n, nonce, LENGTH_EXTIP_NONCE);
		n += LENGTH_EXTIP_NONCE;
	}
	if (more_len) {
		memcpy(d + n, more, more_len);
		n += more_len;
	}
	if (al) {
		memcpy(d + n, addr, al);
		n += al;
	}

	fd = lws_get_socket_fd(tester);
	if (fd == LWS_SOCK_INVALID)
		return 1;

	return sendto(fd, (const char *)d, LWS_POSIX_LENGTH_CAST(n), 0,
		      sa46_sockaddr(to), sa46_socklen(to)) != (ssize_t)n;
}

/* the plugin's server's reply i: type, our nonce echoed, and what follows */
static int
en_srv_reply_is(int i, char type, const uint8_t *nonce, const char *addr,
		size_t cookie_len)
{
	size_t al = addr ? strlen(addr) : 0, o = 1 + LENGTH_EXTIP_NONCE;

	if (i >= srv_replies || srv_reply[i][0] != (uint8_t)type ||
	    srv_reply_len[i] != o + cookie_len + al ||
	    memcmp(srv_reply[i] + 1, nonce, LENGTH_EXTIP_NONCE))
		return 0;

	return !al || !memcmp(srv_reply[i] + o + cookie_len, addr, al);
}

static void
en_step(lws_sorted_usec_list_t *sul)
{
	uint8_t nonce[3][LENGTH_EXTIP_NONCE], pad[LENGTH_EXTIP_COOKIE],
		cookie[LENGTH_EXTIP_COOKIE];
	lws_sockaddr46 best;
	char ads[64];
	int n;

	switch (step++) {
	case 0: /* the plugin's client asks us, as its server, for a cookie */
		if (!cli_asked) {
			step--;
			break;
		}

		/*
		 * Replies from the address it asked, as a spoofer can send:
		 * the wrong nonce, then none as the earlier protocol had,
		 * then the right one, then the right one again
		 */
		memset(cookie, 0x55, sizeof(cookie));
		memcpy(nonce[0], cli_nonce, sizeof(nonce[0]));
		nonce[0][0] ^= 1;
		if (en_send(&cli_sa46, 'C', nonce[0], cookie, sizeof(cookie),
			    ADDR_SPOOF_PREFIX "66") ||
		    en_send(&cli_sa46, 'C', NULL, cookie, sizeof(cookie),
			    ADDR_SPOOF_PREFIX "67") ||
		    en_send(&cli_sa46, 'C', cli_nonce, cookie, sizeof(cookie),
			    ADDR_GENUINE) ||
		    en_send(&cli_sa46, 'I', cli_nonce, NULL, 0,
			    ADDR_SPOOF_PREFIX "68"))
			goto fail;
		break;

	case 1: /* only the reply to its request, the first time, counted */
		if (lws_extip_get_best(context, AF_INET, &best)) {
			lwsl_err("%s: the client took no address\n", __func__);
			goto fail;
		}
		lws_sa46_write_numeric_address(&best, ads, sizeof(ads));
		if (strcmp(ads, ADDR_GENUINE) || spoof_seen) {
			lwsl_err("%s: the client took %s (spoofed address "
				 "seen %d), wanted only " ADDR_GENUINE "\n",
				 __func__, ads, spoof_seen);
			goto fail;
		}
		lwsl_user("%s: client took only the genuine reply\n",
			  __func__);

		/*
		 * Now as a client of the plugin's server: requests in the
		 * earlier protocol, without the nonce, then a proper R
		 */
		memset(pad, 0, sizeof(pad));
		memset(cookie, 0, sizeof(cookie));
		if (en_send(&srv_sa46, 'R', NULL, pad, sizeof(pad), NULL) ||
		    en_send(&srv_sa46, 'P', NULL, cookie, sizeof(cookie), NULL))
			goto fail;
		memset(nonce[0], 0xa1, sizeof(nonce[0]));
		if (en_send(&srv_sa46, 'R', nonce[0], pad, sizeof(pad), NULL))
			goto fail;
		break;

	case 2: /* only the R with a nonce was answered, with the nonce */
		memset(nonce[0], 0xa1, sizeof(nonce[0]));
		if (srv_replies != 1 ||
		    !en_srv_reply_is(0, 'C', nonce[0], "127.0.0.1",
				     LENGTH_EXTIP_COOKIE)) {
			lwsl_err("%s: server sent %d replies, wanted just a C "
				 "echoing the R's nonce\n", __func__,
				 srv_replies);
			goto fail;
		}
		memcpy(srv_cookie, srv_reply[0] + 1 + LENGTH_EXTIP_NONCE,
		       LENGTH_EXTIP_COOKIE);

		/* ping with the cookie, and with a wrong one */
		memset(nonce[1], 0xb2, sizeof(nonce[1]));
		memset(nonce[2], 0xc3, sizeof(nonce[2]));
		memcpy(cookie, srv_cookie, sizeof(cookie));
		cookie[0] ^= 1;
		if (en_send(&srv_sa46, 'P', nonce[1], srv_cookie,
			    sizeof(srv_cookie), NULL) ||
		    en_send(&srv_sa46, 'P', nonce[2], cookie, sizeof(cookie),
			    NULL))
			goto fail;
		break;

	case 3:
		memset(nonce[1], 0xb2, sizeof(nonce[1]));
		memset(nonce[2], 0xc3, sizeof(nonce[2]));
		n = srv_replies == 3 &&
		    en_srv_reply_is(1, 'O', nonce[1], NULL, 0) &&
		    en_srv_reply_is(2, 'I', nonce[2], "127.0.0.1", 0);
		if (!n) {
			lwsl_err("%s: server's answers to the pings were not "
				 "O and I, each echoing its nonce\n", __func__);
			goto fail;
		}

		lwsl_user("%s: PASS\n", __func__);
		en_finish(0);
		return;
	}

	lws_sul_schedule(context, 0, &sul_step, en_step, EN_SETTLE_US);

	return;

fail:
	en_finish(1);
}

static int
tester_cb(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	  void *in, size_t len)
{
	const struct lws_udp *udp = lws_get_udp(wsi);
	const uint8_t *b = (const uint8_t *)in;

	if (reason != LWS_CALLBACK_RAW_RX || !udp || !in || !len)
		return 0;

	if (ntohs(udp->sa46.sa4.sin_port) == port_srv) {
		/* from the plugin's server */
		if (srv_replies == (int)LWS_ARRAY_SIZE(srv_reply) ||
		    len > sizeof(srv_reply[0])) {
			lwsl_err("%s: too much from the server\n", __func__);
			srv_replies = 99;
			return 0;
		}
		memcpy(srv_reply[srv_replies], in, len);
		srv_reply_len[srv_replies++] = len;
		return 0;
	}

	/* from the plugin's client, who takes us for its server */
	if (len == LENGTH_EXTIP_REQ && b[0] == 'R') {
		cli_sa46 = udp->sa46;
		memcpy(cli_nonce, b + 1, sizeof(cli_nonce));
		cli_asked = 1;
	}

	return 0;
}

/* every ext-ips broadcast: did a spoofed address ever get in? */
static int
smd_cb(void *opaque, lws_smd_class_t c, lws_usec_t ts, void *buf, size_t len)
{
	if (buf && strstr((const char *)buf, ADDR_SPOOF_PREFIX)) {
		lwsl_err("%s: %.*s\n", __func__, (int)len, (const char *)buf);
		spoof_seen = 1;
	}

	return 0;
}

static const struct lws_protocols extip_protocols[] = {
	LWS_PLUGIN_PROTOCOL_EXTIP,
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocols tester_protocols[] = {
	{ "tester", tester_cb, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

int
main(int argc, const char **argv)
{
	/* each vhost's pvos are its own: they are read when it starts */
	struct lws_protocol_vhost_options pvo_srv_opt, pvo_srv, pvo_cli_opt,
					  pvo_cli;
	struct lws_context_creation_info info;
	char portstr[16], connect[32];
	struct lws_vhost *vh;
	const char *p;

	if (lws_cmdline_option(argc, argv, switches[LWS_SW_HELP].sw)) {
		lws_switches_print_help(argv[0], switches,
					LWS_ARRAY_SIZE(switches));
		return 0;
	}

	p = lws_cmdline_option(argc, argv, switches[LWS_SW_PORT].sw);
	if (!p || atoi(p) <= 0 || atoi(p) > 65534) {
		lwsl_err("--port <first of two udp ports> is required\n");
		return 1;
	}
	port_srv	= atoi(p);
	port_tester	= port_srv + 1;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);
	lwsl_user("LWS API Test - extip nonce\n");

	info.port			= CONTEXT_PORT_NO_LISTEN;
	info.options			= LWS_SERVER_OPTION_EXPLICIT_VHOSTS;
	info.early_smd_cb		= smd_cb;
	info.early_smd_class_filter	= LWSSMDCL_NETWORK;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	/* the plugin's server */

	lws_snprintf(portstr, sizeof(portstr), "%d", port_srv);
	memset(&pvo_srv_opt, 0, sizeof(pvo_srv_opt));
	memset(&pvo_srv, 0, sizeof(pvo_srv));
	pvo_srv_opt.name	= "listen-port";
	pvo_srv_opt.value	= portstr;
	pvo_srv.options		= &pvo_srv_opt;
	pvo_srv.name		= "protocol-lws-extip";
	pvo_srv.value		= "";

	info.vhost_name		= "extip-srv";
	info.protocols		= extip_protocols;
	info.pvo		= &pvo_srv;
	if (!lws_create_vhost(context, &info))
		goto bail;

	/* the plugin's client, of our tester socket */

	lws_snprintf(connect, sizeof(connect), "127.0.0.1:%d", port_tester);
	pvo_cli_opt		= pvo_srv_opt;
	pvo_cli_opt.name	= "connect";
	pvo_cli_opt.value	= connect;
	pvo_cli			= pvo_srv;
	pvo_cli.options		= &pvo_cli_opt;
	info.vhost_name		= "extip-cli";
	info.pvo		= &pvo_cli;
	if (!lws_create_vhost(context, &info))
		goto bail;

	/* our own udp socket */

	info.vhost_name		= "tester";
	info.protocols		= tester_protocols;
	info.pvo		= NULL;
	vh = lws_create_vhost(context, &info);
	if (!vh)
		goto bail;
	tester = lws_create_adopt_udp(vh, "127.0.0.1", port_tester,
				      LWS_CAUDP_BIND, "tester", NULL, NULL,
				      NULL, NULL, "tester");
	if (!tester)
		goto bail;

	memset(&srv_sa46, 0, sizeof(srv_sa46));
	if (lws_sa46_parse_numeric_address("127.0.0.1", &srv_sa46))
		goto bail;
	srv_sa46.sa4.sin_port = htons((uint16_t)port_srv);

	lws_sul_schedule(context, 0, &sul_timeout, en_timeout, EN_TIMEOUT_US);
	lws_sul_schedule(context, 0, &sul_step, en_step, EN_SETTLE_US);

	lws_context_default_loop_run_destroy(context);

	lwsl_user("Completed: %s\n", failed ? "FAIL" : "PASS");

	return failed;

bail:
	lws_context_destroy(context);
	lwsl_user("Completed: FAIL\n");

	return 1;
}
