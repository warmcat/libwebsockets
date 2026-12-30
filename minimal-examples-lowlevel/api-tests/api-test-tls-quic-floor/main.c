/*
 * lws-api-test-tls-quic-floor
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * Which vhosts still talk TLS 1.2.
 *
 * wolfSSL only makes a QUIC connection from a tls ctx that can't negotiate
 * less than TLS 1.3, and a vhost's tcp connections come from the same ctx.
 * So on wolfSSL a vhost that does QUIC, one with h3 in its alpn list as the
 * default list has, is TLS 1.3 only for tcp too, as server and as client.  A
 * vhost without h3 in its alpn list is not.  With the other tls libraries no
 * vhost has the floor.
 *
 * Two server vhosts and two client vhosts, all over tcp and h1:
 *
 *  - "s12" and "c12": alpn list "http/1.1", and held to TLS 1.2
 *  - "sq" and "cq": the default alpn list, any TLS version they have
 *
 *  - c12 to s12 is served over TLS 1.2: neither does QUIC
 *  - cq to sq is served over TLS 1.3
 *  - c12 to sq, and cq to s12, are refused on wolfSSL with QUIC in lws, and
 *    served over TLS 1.2 everywhere else
 */

#include <libwebsockets.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

#define TQF_CASE_TIMEOUT_S	10

/* does a vhost with the default alpn list have the TLS 1.3 floor? */
#if defined(USE_WOLFSSL) && defined(LWS_ROLE_QUIC)
#define TQF_FLOOR		1
#else
#define TQF_FLOOR		0
#endif

enum {
	TQF_VH_12,	/* alpn list without h3, TLS 1.2 only */
	TQF_VH_QUIC,	/* the default alpn list */
	TQF_VH_COUNT
};

static const struct {
	const char	*name;
	char		cli;		/* TQF_VH_ of the client vhost */
	char		srv;		/* TQF_VH_ of the server vhost */
	char		served;
	const char	*version;	/* when served */
} cases[] = {
	{ "c12 to s12",	TQF_VH_12,	TQF_VH_12,	1,	    "TLSv1.2" },
	{ "cq to sq",	TQF_VH_QUIC,	TQF_VH_QUIC,	1,	    "TLSv1.3" },
	{ "c12 to sq",	TQF_VH_12,	TQF_VH_QUIC,	!TQF_FLOOR, "TLSv1.2" },
	{ "cq to s12",	TQF_VH_QUIC,	TQF_VH_12,	!TQF_FLOOR, "TLSv1.2" },
};

static struct lws_context *context;
static struct lws_vhost *vh_cli[TQF_VH_COUNT];
static lws_sorted_usec_list_t sul_next, sul_watchdog;
static const char *server_addr = "localhost";
static int port[TQF_VH_COUNT] = { 7681, 7682 }, cur = -1, failures,
	   result = 1, status;
static char version[16];	/* the tls library's name for it */
static char case_over;

static void next_case(lws_sorted_usec_list_t *sul);

static void
case_finish(const char *why)
{
	const char *name = cases[cur].name;

	if (case_over)
		return;
	case_over = 1;
	lws_sul_cancel(&sul_watchdog);

	if (why) {
		lwsl_err("%s: FAIL: %s\n", name, why);
		failures++;
	} else if (!!status != cases[cur].served) {
		lwsl_err("%s: FAIL: expected to be %s, but %s\n", name,
			 cases[cur].served ? "served" : "refused",
			 status ? "was served" : "was refused");
		failures++;
	} else if (status && strcmp(version, cases[cur].version)) {
		lwsl_err("%s: FAIL: served over %s, expected %s\n", name,
			 version, cases[cur].version);
		failures++;
	} else if (status)
		lwsl_user("%s: PASS (served over %s)\n", name, version);
	else
		lwsl_user("%s: PASS (refused)\n", name);

	lws_sul_schedule(context, 0, &sul_next, next_case, 1);
}

static void
watchdog_cb(lws_sorted_usec_list_t *sul)
{
	case_finish("the case did not complete in time");
}

/*
 * The test is only built for the OpenSSL family, so it can ask the tls library
 * itself which version the connection ended up with
 */

static void
note_version(struct lws *wsi)
{
	SSL *ssl = lws_get_ssl(lws_get_network_wsi(wsi));
	const char *v = ssl ? SSL_get_version(ssl) : NULL;

	lws_strncpy(version, v ? v : "", sizeof(version));
}

static int
callback_cli(struct lws *wsi, enum lws_callback_reasons reason,
	     void *user, void *in, size_t len)
{
	char buf[LWS_PRE + 256], *px = buf + LWS_PRE;
	int lenx = (int)sizeof(buf) - LWS_PRE;

	/* only the current case's connection has anything to say */

	if (cur < 0 || (intptr_t)lws_get_opaque_user_data(wsi) != cur + 1)
		return lws_callback_http_dummy(wsi, reason, user, in, len);

	switch (reason) {
	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
		status = (int)lws_http_client_http_response(wsi);
		note_version(wsi);
		lwsl_user("%s: %s: status %d, %s\n", __func__,
			  cases[cur].name, status, version);
		break;

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
		if (lws_http_client_read(wsi, &px, &lenx) < 0)
			return -1;
		return 0;

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP_READ:
		return 0;

	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:
	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		case_finish(NULL);
		break;

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_user("%s: %s: connection error: %s\n", __func__,
			  cases[cur].name, in ? (const char *)in : "(null)");
		case_finish(NULL);
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static void
next_case(lws_sorted_usec_list_t *sul)
{
	struct lws_client_connect_info i;

	if (++cur >= (int)LWS_ARRAY_SIZE(cases)) {
		result = !!failures;
		lws_default_loop_exit(context);
		return;
	}

	lwsl_user("=== %s ===\n", cases[cur].name);

	status = 0;
	case_over = 0;
	version[0] = '\0';
	lws_sul_schedule(context, 0, &sul_watchdog, watchdog_cb,
			 TQF_CASE_TIMEOUT_S * LWS_US_PER_SEC);

	memset(&i, 0, sizeof(i));
	i.context		= context;
	i.vhost			= vh_cli[(int)cases[cur].cli];
	i.address		= server_addr;
	i.host			= server_addr;
	i.origin		= server_addr;
	i.port			= port[(int)cases[cur].srv];
	i.path			= "/";
	i.method		= "GET";
	i.protocol		= "tqf";
	/* over tcp, whatever else the vhost could do */
	i.alpn			= "http/1.1";
	i.opaque_user_data	= (void *)(intptr_t)(cur + 1);
	i.ssl_connection	= LCCSCF_USE_SSL | LCCSCF_ALLOW_SELFSIGNED;

	if (!lws_client_connect_via_info(&i))
		/* he failed without a connection error callback */
		case_finish(NULL);
}

static const struct lws_protocols protocols[] = {
	{ "tqf", callback_cli, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static void
sigint_handler(int sig)
{
	lws_default_loop_exit(context);
}

int main(int argc, const char **argv)
{
	static const char * const srv_name[] = { "s12", "sq" },
			  * const cli_name[] = { "c12", "cq" };
	struct lws_context_creation_info info;
	const char *p, *cert = NULL, *key = NULL;
	int n = 0;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);
	/* the listeners and both ends of the connections */
	info.fd_limit_per_thread = 0;

	if ((p = lws_cmdline_option(argc, argv, "-p")))
		port[TQF_VH_12] = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--port-quic")))
		port[TQF_VH_QUIC] = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "-s")))
		server_addr = p;
	cert = lws_cmdline_option(argc, argv, "--cert");
	key = lws_cmdline_option(argc, argv, "--key");
	if (!cert || !key) {
		lwsl_err("--cert and --key are required\n");
		return 1;
	}

	signal(SIGINT, sigint_handler);
	lwsl_user("LWS API selftest: which vhosts still talk TLS 1.2\n");

	info.options = LWS_SERVER_OPTION_EXPLICIT_VHOSTS |
		       LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	/* the server vhosts */

	info.protocols			= protocols;
	info.ssl_cert_filepath		= cert;
	info.ssl_private_key_filepath	= key;

	for (n = 0; n < TQF_VH_COUNT; n++) {
		info.port		= port[n];
		info.vhost_name		= srv_name[n];
		info.alpn		= n == TQF_VH_12 ? "http/1.1" : NULL;
		info.ssl_options_set	= n == TQF_VH_12 ?
						(long)SSL_OP_NO_TLSv1_3 : 0;

		if (!lws_create_vhost(context, &info)) {
			lwsl_err("Failed to create server vhost %s\n",
				 srv_name[n]);
			goto bail;
		}
	}

	info.ssl_cert_filepath		= NULL;
	info.ssl_private_key_filepath	= NULL;
	info.ssl_options_set		= 0;

	/* the client vhosts, no listener, nothing from the OS trust store */

	info.port			= CONTEXT_PORT_NO_LISTEN;
	info.options		       |= LWS_SERVER_OPTION_DISABLE_OS_CA_CERTS;

	for (n = 0; n < TQF_VH_COUNT; n++) {
		info.vhost_name		= cli_name[n];
		info.alpn		= n == TQF_VH_12 ? "http/1.1" : NULL;
		info.ssl_client_options_set = n == TQF_VH_12 ?
						(long)SSL_OP_NO_TLSv1_3 : 0;

		vh_cli[n] = lws_create_vhost(context, &info);
		if (!vh_cli[n]) {
			lwsl_err("Failed to create client vhost %s\n",
				 cli_name[n]);
			goto bail;
		}
	}

	lws_sul_schedule(context, 0, &sul_next, next_case, 1);

	n = 0;
	while (n >= 0)
		n = lws_service(context, 0);

bail:
	lws_sul_cancel(&sul_watchdog);
	lws_context_destroy(context);

	lwsl_user("Completed: %s (%d of %d cases failed)\n",
		  result ? "FAIL" : "PASS", failures,
		  (int)LWS_ARRAY_SIZE(cases));

	return result;
}
