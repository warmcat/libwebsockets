/*
 * lws-api-test-ss-proxy-slots
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * A Secure Streams policy can leave a ${metadata} slot in a url path or query,
 * or in an mqtt topic, for an SS proxy client to fill in, eg,
 * "users/${uid}/profile".  The client may only fill in its own slot: if its
 * value could bring url or topic structure with it, it could make the proxy
 * ask for anything else on that server, under the policy's credentials.
 *
 * The process is an SS proxy, a small server on a tcp port that notes the
 * http request lines and mqtt topics it gets, and a raw client of its own
 * proxy that speaks the serialized SS protocol to it the way an sspc client
 * process would.  For each leg the client creates a stream, sets one
 * metadata value, and asks the proxy for the onward connection.  Either the
 * server must see exactly the request the policy describes with the value in
 * its slot, or, for a value that would leave its slot, the proxy must tell
 * the client the stream is unreachable without connecting to the server.
 */

#include <libwebsockets.h>
#include <stdlib.h>
#include <string.h>
#if !defined(WIN32)
#include <unistd.h>
#endif

enum {
	LWS_SW_PORT,
	LWS_SW_SERVER,
	LWS_SW_HELP,
};

static const struct lws_switches switches[] = {
	[LWS_SW_PORT]	= { "--port",	"tcp port for the test server "
					"(required)" },
	[LWS_SW_SERVER]	= { "--server",	"Address of the test server "
					"(default localhost)" },
	[LWS_SW_HELP]	= { "--help",	"Show this help information" },
};

typedef struct leg {
	const char		*name;
	const char		*streamtype;
	const char		*md_name;
	const char		*md_value;	/* the proxy client sets it */
	const char		*expect;	/* request line or subscribed
						 * topic, NULL: refused */
	const char		*expect_will;	/* mqtt will topic, or NULL */

	/* results */
	char			seen[256];
	unsigned int		srv_conns;
	char			got_result;
	uint8_t			result;
	char			unreachable;
	char			will_seen;
} leg_t;

/* a refused leg expects nothing at the server */
#define LEG(_name, _st, _md, _val, _expect, _will) \
	{ .name = _name, .streamtype = _st, .md_name = _md, \
	  .md_value = _val, .expect = _expect, .expect_will = _will }

static leg_t legs[] = {
	LEG("url path slot",		"url", "uid", "alice",
	  "GET /users/alice/profile HTTP/1.1", NULL),
	LEG("url path, extra segments",	"url", "uid", "alice/../../admin",
	  NULL, NULL),
	LEG("url path, dot dot segment",	"url", "uid", "..", NULL, NULL),
	LEG("url path, starts query",	"url", "uid", "alice?admin=1",
	  NULL, NULL),
	LEG("url path, starts fragment",	"url", "uid", "alice#", NULL, NULL),
	LEG("url path, escaped dots",	"url", "uid", "%2e%2e", NULL, NULL),
	LEG("url path, backslash",	"url", "uid", "..\\admin", NULL, NULL),
	LEG("url query slot",		"urlq", "term", "a/b?c%20d",
	  "GET /search?q=a/b?c%20d HTTP/1.1", NULL),
	LEG("url query, extra parameter",	"urlq", "term", "a&admin=1",
	  NULL, NULL),
	LEG("url all from metadata",	"urlw", "path", "x/../y?z=1",
	  "GET /x/../y?z=1 HTTP/1.1", NULL),
	/*
	 * the endpoint is a url with a path, which is used as it is: the
	 * ${endpoint} in it must not be expanded a second time.  The value
	 * is made at runtime, with the test server's address and port
	 */
	LEG("endpoint url path",	"epurl", "endpoint", NULL,
	  "GET /x/${endpoint} HTTP/1.1", NULL),
#if defined(LWS_ROLE_WS)
	LEG("ws path slot",		"ws", "uid", "alice",
	  "GET /users/alice/feed HTTP/1.1", NULL),
	LEG("ws path, extra segments",	"ws", "uid", "../admin", NULL, NULL),
#endif
#if defined(LWS_ROLE_MQTT)
	LEG("mqtt topic slot",		"mqtt", "uid", "dev1",
	  "devices/dev1/cmd", "devices/dev1/status"),
	LEG("mqtt topic, extra level",	"mqtt", "uid", "tenantB/dev9",
	  NULL, NULL),
	LEG("mqtt topic, + wildcard",	"mqtt", "uid", "+", NULL, NULL),
	LEG("mqtt topic, # wildcard",	"mqtt", "uid", "#", NULL, NULL),
#endif
};

static struct lws_context *cx;
static struct lws_vhost *vh_cli;
static struct lws *cli_wsi;
static lws_sorted_usec_list_t sul_timeout, sul_next_leg;
static char proxy_bind[64], proxy_ads[66], policy[4096], ep_url[128];
static const char *server_ads = "localhost";
static unsigned int cur_leg;
static int failed, port;

static void
finish(int fail)
{
	if (fail)
		failed = 1;
	lws_sul_cancel(&sul_timeout);
	lws_sul_cancel(&sul_next_leg);
	lws_default_loop_exit(cx);
}

static void
sul_timeout_cb(lws_sorted_usec_list_t *sul)
{
	lwsl_err("%s: timed out in leg %s\n", __func__, legs[cur_leg].name);
	finish(1);
}

/* the server has what the leg wanted from it: end the leg from our side */

static void
leg_server_done(void)
{
	if (cli_wsi) {
		lws_set_timeout(cli_wsi, PENDING_TIMEOUT_KILLED_BY_PARENT,
				LWS_TO_KILL_ASYNC);
		cli_wsi = NULL;
	}
}

/*
 * The test server: a request line is all we want from http (or ws), and a
 * CONNECT and SUBSCRIBE from mqtt, which we answer just enough to get
 */

struct srv_pss {
	uint8_t			rx[2048];
	size_t			rx_len;
	uint8_t			tx[64];
	size_t			tx_len;
	char			mqtt;
};

#if defined(LWS_ROLE_MQTT)
static size_t
vbi_decode(const uint8_t *buf, size_t len, uint32_t *remlen)
{
	uint32_t val = 0, mult = 1;
	size_t used = 0;

	while (used < len && used < 4) {
		uint8_t b = buf[used++];

		val += (uint32_t)(b & 0x7f) * mult;
		if (!(b & 0x80)) {
			*remlen = val;

			return used;
		}
		mult <<= 7;
	}

	return 0;
}

static int
has_bytes(const uint8_t *hay, size_t hlen, const char *needle)
{
	size_t nlen = strlen(needle), n;

	for (n = 0; n + nlen <= hlen; n++)
		if (!memcmp(hay + n, needle, nlen))
			return 1;

	return 0;
}

static int
srv_tx(struct srv_pss *pss, const uint8_t *pkt, size_t len)
{
	if (len > sizeof(pss->tx) - pss->tx_len)
		return 1;

	memcpy(pss->tx + pss->tx_len, pkt, len);
	pss->tx_len += len;

	return 0;
}

/* one whole mqtt control packet: nonzero means hang up */

static int
srv_mqtt_packet(struct lws *wsi, struct srv_pss *pss, uint8_t type,
		const uint8_t *pay, uint32_t remlen)
{
	static const uint8_t connack[] = { 0x20, 0x02, 0x00, 0x00 },
			     pingresp[] = { 0xd0, 0x00 };
	leg_t *l = &legs[cur_leg];
	uint8_t suback[5];
	uint16_t tlen;

	switch (type >> 4) {
	case LMQCP_CTOS_CONNECT:
		if (l->expect_will)
			l->will_seen = (char)has_bytes(pay, remlen,
						       l->expect_will);

		return srv_tx(pss, connack, sizeof(connack));

	case LMQCP_CTOS_SUBSCRIBE:
		/* packet id, then the first topic filter */
		if (remlen < 4)
			return 1;
		tlen = (uint16_t)((pay[2] << 8) | pay[3]);
		if (4u + tlen > remlen)
			return 1;
		lws_strnncpy(l->seen, (const char *)pay + 4, tlen,
			     sizeof(l->seen));
		lwsl_user("%s: leg %s: SUBSCRIBE %s\n", __func__, l->name,
			  l->seen);

		suback[0] = 0x90;
		suback[1] = 3;
		suback[2] = pay[0];
		suback[3] = pay[1];
		suback[4] = 0;	/* granted at QoS0 */
		if (srv_tx(pss, suback, sizeof(suback)))
			return 1;

		leg_server_done();
		break;

	case LMQCP_CTOS_PINGREQ:
		return srv_tx(pss, pingresp, sizeof(pingresp));

	default:
		break;
	}

	return 0;
}

/* issue each whole mqtt packet we have: nonzero means hang up */

static int
srv_mqtt_rx(struct lws *wsi, struct srv_pss *pss)
{
	uint32_t remlen;
	size_t o = 0, hl;

	while (pss->rx_len - o >= 2) {
		hl = vbi_decode(pss->rx + o + 1, pss->rx_len - o - 1, &remlen);
		if (!hl || pss->rx_len - o - 1 - hl < remlen)
			break;
		if (srv_mqtt_packet(wsi, pss, pss->rx[o],
				    pss->rx + o + 1 + hl, remlen))
			return 1;
		o += 1 + hl + remlen;
	}
	if (o) {
		memmove(pss->rx, pss->rx + o, pss->rx_len - o);
		pss->rx_len -= o;
	}
	if (pss->tx_len)
		lws_callback_on_writable(wsi);

	return 0;
}
#endif

static int
callback_srv(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	     void *in, size_t len)
{
	struct srv_pss *pss = (struct srv_pss *)user;
	leg_t *l = &legs[cur_leg];
	const char *eol;

	switch (reason) {
	case LWS_CALLBACK_RAW_ADOPT:
		l->srv_conns++;
		break;

	case LWS_CALLBACK_RAW_RX:
		if (len > sizeof(pss->rx) - 1 - pss->rx_len) {
			lwsl_err("%s: rx too large\n", __func__);
			return -1;
		}
		memcpy(pss->rx + pss->rx_len, in, len);
		pss->rx_len += len;
		pss->rx[pss->rx_len] = '\0';

#if defined(LWS_ROLE_MQTT)
		if (pss->rx[0] == (LMQCP_CTOS_CONNECT << 4))
			pss->mqtt = 1;

		if (pss->mqtt)
			return srv_mqtt_rx(wsi, pss) ? -1 : 0;
#endif

		/* the request line is all we want */
		eol = strstr((const char *)pss->rx, "\r\n");
		if (!eol)
			break;
		lws_strnncpy(l->seen, (const char *)pss->rx,
			     lws_ptr_diff_size_t(eol, pss->rx),
			     sizeof(l->seen));
		lwsl_user("%s: leg %s: %s\n", __func__, l->name, l->seen);
		leg_server_done();

		return -1;

	case LWS_CALLBACK_RAW_WRITEABLE:
		if (!pss->tx_len)
			break;
		if (lws_write(wsi, pss->tx, pss->tx_len, LWS_WRITE_RAW) !=
							(int)pss->tx_len)
			return -1;
		pss->tx_len = 0;
		break;

	default:
		break;
	}

	return 0;
}

/*
 * The proxy client side
 */

struct cli_pss {
	uint8_t			rx[2048];	/* partial proxy frames */
	size_t			rx_len;
	char			sent_streamtype;
	char			want_connect;
};

static void
leg_start(void)
{
	struct lws_client_connect_info i;

	lwsl_user("%s: leg %s\n", __func__, legs[cur_leg].name);

	memset(&i, 0, sizeof(i));
	i.context		= cx;
	i.vhost			= vh_cli;
	i.address		= proxy_ads;
	i.host			= i.address;
	i.origin		= i.address;
	i.method		= "RAW";
	i.local_protocol_name	= "slots-cli";

	if (!lws_client_connect_via_info(&i)) {
		lwsl_err("%s: leg %s: connect failed\n", __func__,
			 legs[cur_leg].name);
		finish(1);
	}
}

static void
sul_next_leg_cb(lws_sorted_usec_list_t *sul)
{
	leg_start();
}

/* the client link closed: judge the leg, and start the next one */

static void
leg_done(void)
{
	leg_t *l = &legs[cur_leg];
	int fail = 0;

	if (!l->got_result || l->result) {
		lwsl_err("%s: leg %s: stream not created\n", __func__, l->name);
		fail = 1;
	} else if (!l->expect) {
		if (l->srv_conns || !l->unreachable) {
			lwsl_err("%s: leg %s: not refused (server conns %u, "
				 "unreachable %d, saw '%s')\n", __func__,
				 l->name, l->srv_conns, l->unreachable,
				 l->seen);
			fail = 1;
		}
	} else {
		if (strcmp(l->seen, l->expect)) {
			lwsl_err("%s: leg %s: server saw '%s', expected '%s'\n",
				 __func__, l->name, l->seen, l->expect);
			fail = 1;
		}
		if (l->expect_will && !l->will_seen) {
			lwsl_err("%s: leg %s: no will topic %s\n", __func__,
				 l->name, l->expect_will);
			fail = 1;
		}
	}

	if (fail) {
		finish(1);
		return;
	}

	lwsl_user("%s: leg %s: OK\n", __func__, l->name);

	if (++cur_leg == LWS_ARRAY_SIZE(legs)) {
		finish(0);
		return;
	}

	lws_sul_schedule(cx, 0, &sul_next_leg, sul_next_leg_cb, 1);
}

/*
 * One frame from the proxy, type, 2-byte length, and len bytes of body.
 * Return nonzero to close the link.
 */

static int
proxy_frame(struct lws *wsi, struct cli_pss *pss, uint8_t type,
	    const uint8_t *body, size_t len)
{
	leg_t *l = &legs[cur_leg];
	uint32_t state;

	switch (type) {
	case LWSSS_SER_RXPRE_CREATE_RESULT:
		if (!len || l->got_result)
			return 1;
		l->got_result = 1;
		l->result = body[0];
		if (l->result)
			return 1;

		pss->want_connect = 1;
		lws_callback_on_writable(wsi);
		break;

	case LWSSS_SER_RXPRE_CONNSTATE:
		/* 1-byte state and 4-byte ordinal, or 4-byte state */
		if (len == 5)
			state = body[0];
		else if (len == 8)
			state = lws_ser_ru32be(body);
		else
			return 1;

		lwsl_user("%s: leg %s: CONNSTATE %s\n", __func__, l->name,
			  lws_ss_state_name((lws_ss_constate_t)state));

		switch (state) {
		case LWSSSCS_UNREACHABLE:
			l->unreachable = 1;
			/* fallthru */
		case LWSSSCS_ALL_RETRIES_FAILED:
		case LWSSSCS_QOS_NACK_REMOTE:
		case LWSSSCS_DESTROYING:
			/* the stream has had its go */
			return 1;
		default:
			break;
		}
		break;

	default:
		break;
	}

	return 0;
}

static int
callback_cli(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	     void *in, size_t len)
{
	struct cli_pss *pss = (struct cli_pss *)user;
	uint8_t buf[LWS_PRE + 512], *p = buf + LWS_PRE;
	leg_t *l = &legs[cur_leg];
	size_t n, v, fl, o;

	switch (reason) {
	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_err("%s: leg %s: connection error %s\n", __func__, l->name,
			 in ? (const char *)in : "");
		finish(1);
		break;

	case LWS_CALLBACK_RAW_CONNECTED:
		memset(pss, 0, sizeof(*pss));
		cli_wsi = wsi;
		lws_callback_on_writable(wsi);
		break;

	case LWS_CALLBACK_RAW_WRITEABLE:
		if (pss->want_connect) {
			/*
			 * METADATA: name length, name and value, then
			 * ONWARD_CONNECT, in the one write
			 */
			pss->want_connect = 0;
			n = strlen(l->md_name);
			v = strlen(l->md_value);
			if (4 + n + v + 3 > sizeof(buf) - LWS_PRE)
				return -1;
			p[0] = LWSSS_SER_TXPRE_METADATA;
			lws_ser_wu16be(&p[1], (uint16_t)(1 + n + v));
			p[3] = (uint8_t)n;
			memcpy(&p[4], l->md_name, n);
			memcpy(&p[4 + n], l->md_value, v);
			o = 4 + n + v;
			p[o++] = LWSSS_SER_TXPRE_ONWARD_CONNECT;
			p[o++] = 0;
			p[o++] = 0;
			if (lws_write(wsi, p, o, LWS_WRITE_RAW) != (int)o)
				return -1;
			break;
		}

		if (pss->sent_streamtype)
			break;

		/*
		 * STREAMTYPE: protocol version, our pid, the initial tx
		 * credit we allow, and the streamtype name
		 */
		n = strlen(l->streamtype);
		p[0] = LWSSS_SER_TXPRE_STREAMTYPE;
		lws_ser_wu16be(&p[1], (uint16_t)(1 + 4 + 4 + n));
		p[3] = LWSSSS_VERSION;
		lws_ser_wu32be(&p[4], 1);
		lws_ser_wu32be(&p[8], 0);
		memcpy(&p[12], l->streamtype, n);
		if (lws_write(wsi, p, 12 + n, LWS_WRITE_RAW) != (int)(12 + n))
			return -1;
		pss->sent_streamtype = 1;
		break;

	case LWS_CALLBACK_RAW_RX:
		if (len > sizeof(pss->rx) - pss->rx_len) {
			lwsl_err("%s: leg %s: rx too large\n", __func__, l->name);
			return -1;
		}
		memcpy(pss->rx + pss->rx_len, in, len);
		pss->rx_len += len;

		o = 0;
		while (pss->rx_len - o >= 3) {
			fl = lws_ser_ru16be(&pss->rx[o + 1]);
			if (pss->rx_len - o < 3 + fl)
				break;
			if (proxy_frame(wsi, pss, pss->rx[o], &pss->rx[o + 3],
					fl))
				return -1;
			o += 3 + fl;
		}
		if (o) {
			memmove(pss->rx, pss->rx + o, pss->rx_len - o);
			pss->rx_len -= o;
		}
		break;

	case LWS_CALLBACK_RAW_CLOSE:
		cli_wsi = NULL;
		leg_done();
		break;

	default:
		break;
	}

	return 0;
}

static const struct lws_protocols protocols_cli[] = {
	{ "slots-cli", callback_cli, sizeof(struct cli_pss), 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocols protocols_srv[] = {
	{ "slots-srv", callback_srv, sizeof(struct srv_pss), 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

/*
 * The streamtypes, each to our test server.  An ST() one's endpoint and port
 * are its %s and %d, filled in at runtime.
 */

#define ST(name, proto, more) \
	"{\"" name "\":{\"endpoint\":\"%s\",\"port\":%d," \
	"\"protocol\":\"" proto "\",\"retry\":\"none\"," more "}}"

static const char * const st_policies[] = {
	ST("url", "h1", "\"http_method\":\"GET\","
		"\"http_url\":\"users/${uid}/profile\","
		"\"metadata\":[{\"uid\":\"\"}]"),
	ST("urlq", "h1", "\"http_method\":\"GET\","
		"\"http_url\":\"search?q=${term}\","
		"\"metadata\":[{\"term\":\"\"}]"),
	ST("urlw", "h1", "\"http_method\":\"GET\","
		"\"http_url\":\"${path}\","
		"\"metadata\":[{\"path\":\"\"}]"),
	/* the endpoint, port and path all come from the url in ${endpoint} */
	"{\"epurl\":{\"endpoint\":\"${endpoint}\",\"port\":80,"
		"\"protocol\":\"h1\",\"retry\":\"none\","
		"\"http_method\":\"GET\","
		"\"metadata\":[{\"endpoint\":\"\"}]}}",
#if defined(LWS_ROLE_WS)
	ST("ws", "ws", "\"http_method\":\"GET\","
		"\"http_url\":\"users/${uid}/feed\","
		"\"ws_subprotocol\":\"lws-test\","
		"\"metadata\":[{\"uid\":\"\"}]"),
#endif
#if defined(LWS_ROLE_MQTT)
	ST("mqtt", "mqtt", "\"mqtt_keep_alive\":60,"
		"\"mqtt_clean_start\":true,\"mqtt_qos\":0,"
		"\"aws_iot\":false,"
		"\"mqtt_subscribe\":\"devices/${uid}/cmd\","
		"\"mqtt_will_topic\":\"devices/${uid}/status\","
		"\"mqtt_will_message\":\"gone\","
		"\"metadata\":[{\"uid\":\"\"}]"),
#endif
};

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	char *pp, *end = policy + sizeof(policy);
	const char *p;
	unsigned int n;
	uint8_t rnd[4];

	if (lws_cmdline_option(argc, argv, switches[LWS_SW_HELP].sw)) {
		lws_switches_print_help(argv[0], switches,
					LWS_ARRAY_SIZE(switches));
		return 0;
	}

	p = lws_cmdline_option(argc, argv, switches[LWS_SW_PORT].sw);
	if (!p) {
		lwsl_err("--port is required\n");
		return 1;
	}
	port = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, switches[LWS_SW_SERVER].sw)))
		server_ads = p;

	lws_snprintf(ep_url, sizeof(ep_url), "http://%s:%d/x/${endpoint}",
		     server_ads, port);
	for (n = 0; n < LWS_ARRAY_SIZE(legs); n++)
		if (!legs[n].md_value)
			legs[n].md_value = ep_url;

	pp = policy;
	pp += lws_snprintf(pp, lws_ptr_diff_size_t(end, pp),
		"{\"release\":\"01234567\",\"product\":\"myproduct\","
		 "\"schema-version\":1,"
		 "\"retry\":[{\"none\":{\"backoff\":[],\"conceal\":0,"
			"\"jitterpc\":0,\"svalidping\":30,\"svalidhup\":35}}],"
		 "\"s\":[");
	for (n = 0; n < LWS_ARRAY_SIZE(st_policies); n++) {
		if (n)
			*pp++ = ',';
		pp += lws_snprintf(pp, lws_ptr_diff_size_t(end, pp),
				   st_policies[n], /* NOSONAR: const table */
				   server_ads, port);
	}
	lws_snprintf(pp, lws_ptr_diff_size_t(end, pp), "]}");

	lws_context_info_defaults(&info, policy);
	lws_cmdline_option_handle_builtin(argc, argv, &info);
	lwsl_user("LWS API Test - SS proxy metadata slots\n");

	info.fd_limit_per_thread	= 0;
	info.port			= CONTEXT_PORT_NO_LISTEN;
	info.options			= LWS_SERVER_OPTION_EXPLICIT_VHOSTS;

	cx = lws_create_context(&info);
	if (!cx) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	/* the vhost our proxy client connections come from */

	info.vhost_name		= "slots-cli";
	info.protocols		= protocols_cli;
	vh_cli = lws_create_vhost(cx, &info);
	if (!vh_cli)
		goto bail;

	/* the test server, raw on the tcp port */

	info.vhost_name		= "slots-srv";
	info.protocols		= protocols_srv;
	info.port		= port;
	info.options		= LWS_SERVER_OPTION_ONLY_RAW;
	if (!lws_create_vhost(cx, &info)) {
		lwsl_err("%s: server vhost creation failed\n", __func__);
		goto bail;
	}

	/*
	 * A proxy UDS name of our own, so parallel runs can't meet each
	 * other's proxy.  Abstract namespace on Linux, else a socket path.
	 */

	if (lws_get_random(cx, rnd, sizeof(rnd)) != sizeof(rnd))
		goto bail;
	lws_snprintf(proxy_bind, sizeof(proxy_bind),
#if defined(__linux__)
		     "@"
#else
		     "/tmp/" /* NOSONAR */
#endif
		     "lws-api-test-ss-proxy-slots-%02x%02x%02x%02x",
		     rnd[0], rnd[1], rnd[2], rnd[3]);
	/* a client's proxy address starts with + to mean a UDS */
	lws_snprintf(proxy_ads, sizeof(proxy_ads), "+%s", proxy_bind);

	if (lws_ss_proxy_create(cx, proxy_bind, 0)) {
		lwsl_err("%s: failed to create ss proxy\n", __func__);
		goto bail;
	}

	lws_sul_schedule(cx, 0, &sul_timeout, sul_timeout_cb,
			 20 * LWS_US_PER_SEC);
	leg_start();

	lws_context_default_loop_run_destroy(cx);

#if !defined(__linux__) && !defined(WIN32)
	unlink(proxy_bind);
#endif

	if (cur_leg != LWS_ARRAY_SIZE(legs))
		failed = 1;

	lwsl_user("Completed: %s\n", failed ? "FAIL" : "PASS");

	return failed;

bail:
	lws_context_destroy(cx);
	lwsl_user("Completed: FAIL\n");

	return 1;
}
