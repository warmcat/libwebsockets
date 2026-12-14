/*
 * lws-api-test-oauth-preauth-ids
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * lws-oauth-preauth is the waiting room where devices that are not paired yet
 * show the admin their user_code, and an admin can ask one to identify itself,
 * eg, blink, before approving that code.  What a device says about itself, its
 * name and serial, is only what it says: any client can connect and announce
 * the serial a real device announced.  So the waiting room gives each device
 * connection an id, and an identify goes to the device with that id.
 *
 *  - a real device announces serial SN-0001 with its user_code;
 *
 *  - an impostor announces the same serial with its own user_code, then tries
 *    to announce again with another: a device announces once;
 *
 *  - an admin listener connects afterwards, and is told about both devices,
 *    with different ids and their own user_codes, and nothing of the second
 *    announcement;
 *
 *  - the admin identifies the impostor's entry by its id: the impostor gets
 *    the identify, the real device does not;
 *
 *  - the impostor leaves, and the admin is told its id left.
 */

#include <libwebsockets.h>
#include <string.h>

#define LWS_PLUGIN_STATIC
#include "protocol_lws_oauth_preauth.c"

/* the whole test, and how long the server gets to act on what we sent */
#define PA_TIMEOUT_US		(20 * LWS_US_PER_SEC)
#define PA_SETTLE_US		(300 * LWS_US_PER_MS)

#define SERIAL			"SN-0001"
#define CODE_REAL		"REAL-0001"
#define CODE_IMPOSTOR		"ATTK-0001"
#define CODE_SECOND		"ATTK-0002"

enum {
	LWS_SW_SERVER,
	LWS_SW_HELP,
};

static const struct lws_switches switches[] = {
	[LWS_SW_SERVER]	= { "--server",	"Address of the test server "
					"(default localhost)" },
	[LWS_SW_HELP]	= { "--help",	"Show this help information" },
};

/* a throwaway HS256 key, standing in for the auth server's */
static const char test_jwk[] =
	"{\"k\":\"bHdzLWFwaS10ZXN0LW9hdXRoLXByZWF1dGgtaWRzLWtleS0wMTIz\","
	"\"kty\":\"oct\"}";

enum { CONN_REAL, CONN_IMPOSTOR, CONN_LISTENER, CONN_COUNT };

struct pa_conn {
	struct lws		*wsi;
	const char		*tx[2];	 /* what to send once connected */
	int			tx_next;
	int			established;
	int			closed;

	/* a device: how many identifies it got */
	int			identifies;
};

/* what the listener was told */
struct pa_seen {
	unsigned int		id;
	char			code[16];
	int			left;
};

static struct pa_conn conns[CONN_COUNT];
static struct pa_seen seen[4];
static int seen_count, stray, failed = 1, step, port;
static char cookie[1024];
static const char *server = "localhost";
static struct lws_context *context;
static struct lws_vhost *vh_cli;
static lws_sorted_usec_list_t sul_step, sul_timeout;

static const char * const ann_real =
	"{\"name\":\"Thermostat\",\"serial\":\"" SERIAL "\","
	"\"user_code\":\"" CODE_REAL "\"}",
		  * const ann_impostor =
	"{\"name\":\"Thermostat\",\"serial\":\"" SERIAL "\","
	"\"user_code\":\"" CODE_IMPOSTOR "\"}",
		  * const ann_second =
	"{\"name\":\"Thermostat\",\"serial\":\"" SERIAL "\","
	"\"user_code\":\"" CODE_SECOND "\"}";

static void
pa_finish(int fail)
{
	failed = fail;
	lws_sul_cancel(&sul_step);
	lws_sul_cancel(&sul_timeout);
	lws_default_loop_exit(context);
}

static void
pa_timeout(lws_sorted_usec_list_t *sul)
{
	lwsl_err("%s: timed out at step %d\n", __func__, step);
	pa_finish(1);
}

static int
pa_connect(int which)
{
	struct lws_client_connect_info i;

	memset(&i, 0, sizeof(i));
	i.context		= context;
	i.vhost			= vh_cli;
	i.address		= server;
	i.host			= server;
	i.origin		= server;
	i.port			= port;
	i.path			= "/";
	i.protocol		= "lws-oauth-preauth";
	i.local_protocol_name	= "pa-cli";
	i.opaque_user_data	= &conns[which];
	i.pwsi			= &conns[which].wsi;

	return !lws_client_connect_via_info(&i);
}

/* the impostor's entry, as the listener was told it */
static struct pa_seen *
pa_seen_code(const char *code)
{
	int n;

	for (n = 0; n < seen_count; n++)
		if (!strcmp(seen[n].code, code))
			return &seen[n];

	return NULL;
}

static void
pa_step(lws_sorted_usec_list_t *sul)
{
	struct pa_seen *r, *i;

	switch (step++) {
	case 0: /* the real device, then the impostor */
		conns[CONN_REAL].tx[0] = ann_real;
		if (pa_connect(CONN_REAL))
			goto fail;
		break;

	case 1:
		conns[CONN_IMPOSTOR].tx[0] = ann_impostor;
		conns[CONN_IMPOSTOR].tx[1] = ann_second;
		if (pa_connect(CONN_IMPOSTOR))
			goto fail;
		break;

	case 2: /* the admin, once both have announced */
		if (pa_connect(CONN_LISTENER))
			goto fail;
		break;

	case 3: /* told about both, apart, as they first announced */
		r = pa_seen_code(CODE_REAL);
		i = pa_seen_code(CODE_IMPOSTOR);
		if (seen_count != 2 || !r || !i || r->id == i->id || stray) {
			lwsl_err("%s: listener told of %d devices (real %s, "
				 "impostor %s, distinct %d, other %d), wanted "
				 "the two with their own ids\n", __func__,
				 seen_count, r ? "yes" : "no", i ? "yes" : "no",
				 r && i && r->id != i->id, stray);
			goto fail;
		}

		/* the admin asks the impostor's entry to identify itself */
		lws_callback_on_writable(conns[CONN_LISTENER].wsi);
		break;

	case 4:
		if (conns[CONN_IMPOSTOR].identifies != 1 ||
		    conns[CONN_REAL].identifies) {
			lwsl_err("%s: identify reached the impostor %d times, "
				 "the real device %d, wanted 1 and 0\n",
				 __func__, conns[CONN_IMPOSTOR].identifies,
				 conns[CONN_REAL].identifies);
			goto fail;
		}

		/* the impostor leaves */
		lws_set_timeout(conns[CONN_IMPOSTOR].wsi,
				PENDING_TIMEOUT_KILLED_BY_PARENT,
				LWS_TO_KILL_ASYNC);
		break;

	case 5:
		r = pa_seen_code(CODE_REAL);
		i = pa_seen_code(CODE_IMPOSTOR);
		if (!i || !i->left || !r || r->left) {
			lwsl_err("%s: the listener was not told just the "
				 "impostor left\n", __func__);
			goto fail;
		}

		lwsl_user("%s: PASS\n", __func__);
		pa_finish(0);
		return;
	}

	lws_sul_schedule(context, 0, &sul_step, pa_step, PA_SETTLE_US);

	return;

fail:
	pa_finish(1);
}

/* one JSON message to the listener from the waiting room */
static void
pa_listener_rx(const char *in, size_t len)
{
	char code[16];
	const char *p;
	unsigned int id = 0;
	size_t al;
	int n;

	p = lws_json_simple_find(in, len, "\"id\":", &al);
	if (!p)
		goto stray;
	while (al-- && *p >= '0' && *p <= '9')
		id = (id * 10) + (unsigned int)(*p++ - '0');

	if (!lws_json_simple_strcmp(in, len, "\"event\":", "device_left")) {
		for (n = 0; n < seen_count; n++)
			if (seen[n].id == id)
				seen[n].left = 1;
		return;
	}

	if (lws_json_simple_strcmp(in, len, "\"event\":", "device_joined"))
		goto stray;

	p = lws_json_simple_find(in, len, "\"user_code\":", &al);
	if (!p || al >= sizeof(code))
		goto stray;
	lws_strnncpy(code, p, al, sizeof(code));

	if ((strcmp(code, CODE_REAL) && strcmp(code, CODE_IMPOSTOR)) ||
	    seen_count == (int)LWS_ARRAY_SIZE(seen))
		goto stray;

	lwsl_user("%s: device %u, %s\n", __func__, id, code);
	seen[seen_count].id = id;
	lws_strncpy(seen[seen_count++].code, code, sizeof(seen[0].code));

	return;

stray:
	lwsl_err("%s: unexpected '%.*s'\n", __func__, (int)len, in);
	stray++;
}

static int
pa_cli_cb(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	  void *in, size_t len)
{
	struct pa_conn *c = (struct pa_conn *)lws_get_opaque_user_data(wsi);
	uint8_t buf[LWS_PRE + 256];
	unsigned char **pp = (unsigned char **)in, *end;
	struct pa_seen *i;
	int n;

	switch (reason) {
	case LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER:
		if (c != &conns[CONN_LISTENER])
			break;
		end = (*pp) + len;
		if (lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_COOKIE,
				(const unsigned char *)cookie,
				(int)strlen(cookie), pp, end))
			return -1;
		break;

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_err("%s: connection %d failed: %s\n", __func__,
			 (int)(c - conns), in ? (const char *)in : "");
		pa_finish(1);
		break;

	case LWS_CALLBACK_CLIENT_ESTABLISHED:
		c->established = 1;
		if (c->tx[0])
			lws_callback_on_writable(wsi);
		break;

	case LWS_CALLBACK_CLIENT_WRITEABLE:
		if (c == &conns[CONN_LISTENER]) {
			i = pa_seen_code(CODE_IMPOSTOR);
			if (!i)
				break;
			n = lws_snprintf((char *)buf + LWS_PRE,
					 sizeof(buf) - LWS_PRE,
					 "{\"cmd\":\"identify\",\"id\":%u}",
					 i->id);
		} else {
			if (c->tx_next == (int)LWS_ARRAY_SIZE(c->tx) ||
			    !c->tx[c->tx_next])
				break;
			n = lws_snprintf((char *)buf + LWS_PRE,
					 sizeof(buf) - LWS_PRE, "%s",
					 c->tx[c->tx_next++]);
		}
		if (lws_write(wsi, buf + LWS_PRE, (size_t)n, LWS_WRITE_TEXT) !=
									n)
			return -1;
		if (c != &conns[CONN_LISTENER] &&
		    c->tx_next < (int)LWS_ARRAY_SIZE(c->tx) &&
		    c->tx[c->tx_next])
			lws_callback_on_writable(wsi);
		break;

	case LWS_CALLBACK_CLIENT_RECEIVE:
		if (!in || !len)
			break;
		if (c == &conns[CONN_LISTENER]) {
			pa_listener_rx((const char *)in, len);
			break;
		}
		if (!lws_json_simple_strcmp((const char *)in, len, "\"cmd\":",
					    "identify")) {
			lwsl_user("%s: %s device told to identify\n", __func__,
				  c == &conns[CONN_REAL] ? "real" : "impostor");
			c->identifies++;
		}
		break;

	case LWS_CALLBACK_CLIENT_CLOSED:
		c->closed = 1;
		c->wsi = NULL;
		break;

	default:
		break;
	}

	return 0;
}

static const struct lws_protocols srv_protocols[] = {
	{ "http", lws_callback_http_dummy, 0, 0, 0, NULL, 0 },
	LWS_PLUGIN_PROTOCOL_LWS_OAUTH_PREAUTH,
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocols cli_protocols[] = {
	{ "pa-cli", pa_cli_cb, 0, 512, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocol_vhost_options
	pvo_jwk	= { NULL, NULL, "jwt-jwk", test_jwk },
	pvo_pa	= { NULL, &pvo_jwk, "lws-oauth-preauth", "" };

/* an admin's session cookie, as the auth server would issue it */
static int
pa_mint_cookie(void)
{
	unsigned long long now = (unsigned long long)lws_now_secs();
	char tok[1024], temp[1024];
	size_t tok_len = sizeof(tok);
	struct lws_jwk jwk;
	int r;

	if (lws_jwk_import(&jwk, NULL, NULL, test_jwk, strlen(test_jwk)))
		return 1;

	r = lws_jwt_sign_compact(context, &jwk, "HS256", tok, &tok_len, temp,
				 (int)sizeof(temp),
				 "{\"iss\":\"apitest\",\"pur\":\""
				 LWS_JWT_AUTH_PURPOSE_SSO "\",\"sub\":\"admin\","
				 "\"uid\":1,\"iat\":%llu,\"exp\":%llu,"
				 "\"grants\":{\"admin\":1}}", now, now + 600);
	lws_jwk_destroy(&jwk);
	if (r)
		return 1;

	return lws_snprintf(cookie, sizeof(cookie), "auth_session=%s", tok) >=
							(int)sizeof(cookie);
}

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	struct lws_vhost *vh;
	const char *p;

	if (lws_cmdline_option(argc, argv, switches[LWS_SW_HELP].sw)) {
		lws_switches_print_help(argv[0], switches,
					LWS_ARRAY_SIZE(switches));
		return 0;
	}
	if ((p = lws_cmdline_option(argc, argv, switches[LWS_SW_SERVER].sw)))
		server = p;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);
	lwsl_user("LWS API Test - oauth-preauth device ids\n");

	info.port	= CONTEXT_PORT_NO_LISTEN;
	info.options	= LWS_SERVER_OPTION_EXPLICIT_VHOSTS;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	/* the waiting room, on a port the kernel picks */

	info.vhost_name	= "pa-srv";
	info.port	= 0;
	info.protocols	= srv_protocols;
	info.pvo	= &pvo_pa;
	vh = lws_create_vhost(context, &info);
	if (!vh)
		goto bail;
	port = lws_get_vhost_listen_port(vh);

	info.vhost_name	= "pa-cli";
	info.port	= CONTEXT_PORT_NO_LISTEN;
	info.protocols	= cli_protocols;
	info.pvo	= NULL;
	vh_cli = lws_create_vhost(context, &info);
	if (!vh_cli || pa_mint_cookie())
		goto bail;

	lws_sul_schedule(context, 0, &sul_timeout, pa_timeout, PA_TIMEOUT_US);
	lws_sul_schedule(context, 0, &sul_step, pa_step, 1);

	lws_context_default_loop_run_destroy(context);

	lwsl_user("Completed: %s\n", failed ? "FAIL" : "PASS");

	return failed;

bail:
	lws_context_destroy(context);
	lwsl_user("Completed: FAIL\n");

	return 1;
}
