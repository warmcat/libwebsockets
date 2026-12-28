/*
 * lws-api-test-tls-client-expired
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * LCCSCF_ALLOW_EXPIRED on a client connection forgives the dates of the
 * server's cert, and nothing else about it: who signed it still matters.
 *
 * Three server vhosts, each on its own port, present a cert for the same
 * key and names:
 *
 *  - "valid": in date, signed by ca.cert
 *  - "expired": signed by ca.cert, but its dates passed in 2021
 *  - "expired-other-key": the same dates, and it names ca.cert's subject as
 *    its issuer, but another key signed it
 *
 * One client vhost trusts only ca.cert, the OS trust store off.  Each case
 * makes one connection from it, see cases[] for what must happen.
 *
 * "valid" is there so that a refusal means something: if nothing could be
 * served, every "refused" case would pass.
 *
 * LCCSCF_ALLOW_INSECURE is for when anything at all about the chain is to be
 * forgiven, so it should get to the expired server too.  Whether it does
 * depends on the backend: the OpenSSL family forgives only an unknown issuer
 * with it.  That case is judged on the backends that forgive everything, and
 * its result just logged on the others.
 */

#include <libwebsockets.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

#define CTE_CASE_TIMEOUT_S	10

#if defined(LWS_WITH_GNUTLS) || defined(LWS_WITH_MBEDTLS) || \
    defined(LWS_WITH_BEARSSL)
#define CTE_INSECURE_FORGIVES_DATES 1
#else
#define CTE_INSECURE_FORGIVES_DATES 0
#endif

enum {
	CTE_SRV_VALID,
	CTE_SRV_EXPIRED,
	CTE_SRV_EXPIRED_OTHER_KEY,
	CTE_SRV_COUNT
};

/* the vhost's name is also its cert's filename, less ".cert" */
static const char * const srv_names[] = {
	"valid", "expired", "expired-other-key"
};

static const struct {
	const char	*name;
	int		srv;
	int		relax;		/* LCCSCF_ALLOW_* for the connection */
	char		served;		/* expected to reach the server */
	char		judged;		/* 0: the result is only logged */
} cases[] = {
	{ "valid",			CTE_SRV_VALID, 0, 1, 1 },
	{ "expired",			CTE_SRV_EXPIRED, 0, 0, 1 },
	{ "expired, ALLOW_EXPIRED",	CTE_SRV_EXPIRED,
					LCCSCF_ALLOW_EXPIRED, 1, 1 },
	{ "expired, ALLOW_INSECURE",	CTE_SRV_EXPIRED,
					LCCSCF_ALLOW_INSECURE, 1,
					CTE_INSECURE_FORGIVES_DATES },
	{ "expired-other-key",		CTE_SRV_EXPIRED_OTHER_KEY, 0, 0, 1 },
	/* the dates are forgiven, the signature is not */
	{ "expired-other-key, ALLOW_EXPIRED", CTE_SRV_EXPIRED_OTHER_KEY,
					LCCSCF_ALLOW_EXPIRED, 0, 1 },
};

static struct lws_context *context;
static struct lws_vhost *vh_cli;
static lws_sorted_usec_list_t sul_next, sul_watchdog;
static const char *server_addr = "localhost", *certs = ".";
static int port = 7681, cur = -1, failures, result = 1, status;
static char case_over;

static void next_case(lws_sorted_usec_list_t *sul);

static void
case_finish(const char *why)
{
	int want = cases[cur].served;

	if (case_over)
		return;
	case_over = 1;
	lws_sul_cancel(&sul_watchdog);

	if (why) {
		lwsl_err("%s: FAIL: %s\n", cases[cur].name, why);
		failures++;
	} else if (!cases[cur].judged) {
		lwsl_user("%s: %s, not judged with this tls library\n",
			  cases[cur].name, status ? "served" : "refused");
	} else if (!!status != want) {
		lwsl_err("%s: FAIL: expected to be %s, but %s\n",
			 cases[cur].name, want ? "served" : "refused",
			 status ? "was served" : "was refused");
		failures++;
	} else
		lwsl_user("%s: PASS (%s)\n", cases[cur].name,
			  want ? "served" : "refused");

	lws_sul_schedule(context, 0, &sul_next, next_case, 1);
}

static void
watchdog_cb(lws_sorted_usec_list_t *sul)
{
	case_finish("the case did not complete in time");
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
		/* the server cert was accepted */
		status = (int)lws_http_client_http_response(wsi);
		lwsl_user("%s: %s: status %d\n", __func__, cases[cur].name,
			  status);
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
	lws_sul_schedule(context, 0, &sul_watchdog, watchdog_cb,
			 CTE_CASE_TIMEOUT_S * LWS_US_PER_SEC);

	memset(&i, 0, sizeof(i));
	i.context		= context;
	i.vhost			= vh_cli;
	i.address		= server_addr;
	i.host			= server_addr;
	i.origin		= server_addr;
	i.port			= port + cases[cur].srv;
	i.path			= "/";
	i.method		= "GET";
	i.protocol		= "cte";
	i.alpn			= "http/1.1";
	i.opaque_user_data	= (void *)(intptr_t)(cur + 1);
	i.ssl_connection	= LCCSCF_USE_SSL | cases[cur].relax;

	if (!lws_client_connect_via_info(&i))
		/* he failed without a connection error callback */
		case_finish(NULL);
}

static const struct lws_protocols protocols[] = {
	{ "cte", callback_cli, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static void
sigint_handler(int sig)
{
	lws_default_loop_exit(context);
}

int main(int argc, const char **argv)
{
	char srv_cert[CTE_SRV_COUNT][256], srv_key[256], ca[256];
	struct lws_context_creation_info info;
	const char *p;
	int n = 0;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);
	/* the listeners and both ends of the connections */
	info.fd_limit_per_thread = 0;

	if ((p = lws_cmdline_option(argc, argv, "-p")))
		port = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "-s")))
		server_addr = p;
	if ((p = lws_cmdline_option(argc, argv, "--certs")))
		certs = p;

	signal(SIGINT, sigint_handler);
	lwsl_user("LWS API selftest: LCCSCF_ALLOW_EXPIRED forgives only "
		  "the dates\n");

	/*
	 * No tls session cache: every case must judge the server's cert in a
	 * full handshake of its own
	 */
	info.options = LWS_SERVER_OPTION_EXPLICIT_VHOSTS |
		       LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT |
		       LWS_SERVER_OPTION_DISABLE_TLS_SESSION_CACHE;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	/* the servers: one key, a cert each, on adjacent ports */

	lws_snprintf(srv_key, sizeof(srv_key), "%s/server.key", certs);

	info.protocols			= protocols;
	info.ssl_private_key_filepath	= srv_key;
	info.alpn			= "http/1.1";

	for (n = 0; n < CTE_SRV_COUNT; n++) {
		lws_snprintf(srv_cert[n], sizeof(srv_cert[n]), "%s/%s.cert",
			     certs, srv_names[n]);

		info.port		= port + n;
		info.vhost_name		= srv_names[n];
		info.ssl_cert_filepath	= srv_cert[n];

		if (!lws_create_vhost(context, &info)) {
			lwsl_err("Failed to create server vhost %s\n",
				 srv_names[n]);
			goto bail;
		}
	}

	/* the client vhost: no listener, and ca.cert is all it trusts */

	lws_snprintf(ca, sizeof(ca), "%s/ca.cert", certs);

	info.port			= CONTEXT_PORT_NO_LISTEN;
	info.vhost_name			= "cli";
	info.ssl_cert_filepath		= NULL;
	info.ssl_private_key_filepath	= NULL;
	info.client_ssl_ca_filepath	= ca;
	info.options		       |= LWS_SERVER_OPTION_DISABLE_OS_CA_CERTS;

	vh_cli = lws_create_vhost(context, &info);
	if (!vh_cli) {
		lwsl_err("Failed to create the client vhost\n");
		goto bail;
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
