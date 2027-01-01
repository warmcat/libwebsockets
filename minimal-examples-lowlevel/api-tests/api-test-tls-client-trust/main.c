/*
 * lws-api-test-tls-client-trust
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * A CA added to one client vhost with lws_tls_client_vhost_extra_cert_mem()
 * must be trusted by that vhost only.  Some tls backends share one client tls
 * ctx between vhosts created with the same client tls configuration, and the
 * trust store belongs to the ctx: before G-392, trust added to one vhost
 * reached every vhost sharing its ctx, and every one created like it later.
 *
 * A server vhost "srv" presents the self-signed localhost-100y cert.  Client
 * vhosts trust only unrelated-ca.crt, and the OS trust store is off, so a
 * vhost reaches srv only if localhost-100y.cert was added to it:
 *
 *  - "a", then "b" created the same way.  b is given localhost-100y.cert
 *    afterwards.  Where b shares a's ctx, that is refused; where it does not,
 *    b trusts it alone.  Either way, a must still refuse srv
 *  - "c", created the same way but with .client_ssl_ctx_unshared, is given
 *    localhost-100y.cert, which must work: c reaches srv
 *  - "d", created the same way afterwards, must not have joined c: refused
 *  - "e", created with unrelated-ca.crt by its path instead (a configuration
 *    nobody else has), is given localhost-100y.cert, which must work since
 *    it shares with nobody: e reaches srv
 *  - "f", created the same way as e afterwards, must not have joined e,
 *    whose trust is now its own: refused
 *  - "c" again, asking srv for a name its cert doesn't have: refused, trust
 *    in a cert is trust in it for the names it has
 *  - "c" again, reaching srv by an address its cert has: served
 *  - "c" again, reaching srv as an address its cert doesn't have: refused
 *
 * With --os-trust, "g" and "h" are made and run instead.  They have no CA of
 * their own and the OS trust store on, and are run with SSL_CERT_FILE naming
 * localhost-100y.cert, so the OS trust is all that lets them reach srv.  The
 * OS trust is loaded into a client ctx by its first connection, not when the
 * ctx is made, since most never connect:
 *
 *  - "g": must be served, its connection loading the OS trust first
 *  - "h", created the same way, shares g's ctx: served too
 *  - "pin", the vhost a Secure Streams policy makes for its trust store, which
 *    holds only unrelated-ca.crt: a stream using it must be refused.  What a
 *    policy pins is all its streams trust, whatever the OS trusts
 */

#include <libwebsockets.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

#define CTT_CASE_TIMEOUT_S	10

enum {
	CTT_VH_A,
	CTT_VH_B,
	CTT_VH_C,
	CTT_VH_D,
	CTT_VH_E,
	CTT_VH_F,
	CTT_VH_G,
	CTT_VH_H,
	CTT_VH_COUNT
};

static const struct {
	const char	*name;
	char		ca_path;	/* created with the CA's path */
	char		unshared;	/* .client_ssl_ctx_unshared */
	char		add_trust;	/* given localhost-100y.cert */
	char		must_add;	/* ...and the add must work */
	char		served;		/* expected to reach srv */
	char		os_trust;	/* no CA, OS trust on: --os-trust */
} vhs[] = {
	{ "a", 0, 0, 0, 0, 0, 0 },
	{ "b", 0, 0, 1, 0, 0 /* not checked */, 0 },
	{ "c", 0, 1, 1, 1, 1, 0 },
	{ "d", 0, 0, 0, 0, 0, 0 },
	{ "e", 1, 0, 1, 1, 1, 0 },
	{ "f", 1, 0, 0, 0, 0, 0 },
	{ "g", 0, 0, 0, 0, 1, 1 },
	{ "h", 0, 0, 0, 0, 1, 1 },
};

/* the case asks srv for a name its cert doesn't have: always refused */
#define CTT_WRONG_NAME		0x100
/* the case reaches srv by an address literal, which its cert has */
#define CTT_BY_ADDRESS		0x200
/* the case asks srv for an address its cert doesn't have: always refused */
#define CTT_WRONG_ADDRESS	0x400
/* the case is a secure stream whose policy pins unrelated-ca.crt: refused */
#define CTT_SS_PINNED		0x800
#define CTT_VH(_c)		((_c) & 0xff)

#if defined(LWS_WITH_SECURE_STREAMS) && \
    !defined(LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY)
#define CTT_WITH_SS
#endif

/* b's outcome depends on whether the backend shares ctxs, it isn't checked */
static const int cases_trust[] = { CTT_VH_A, CTT_VH_C, CTT_VH_D, CTT_VH_E,
				   CTT_VH_F, CTT_VH_C | CTT_WRONG_NAME,
				   CTT_VH_C | CTT_BY_ADDRESS,
				   CTT_VH_C | CTT_WRONG_ADDRESS };
static const int cases_os_trust[] = { CTT_VH_G, CTT_VH_H,
#if defined(CTT_WITH_SS)
				      CTT_SS_PINNED,
#endif
};

static const int *cases = cases_trust;
static int case_count = (int)LWS_ARRAY_SIZE(cases_trust);

static struct lws_context *context;
static struct lws_vhost *vh_cli[CTT_VH_COUNT];
static lws_sorted_usec_list_t sul_next, sul_watchdog;
static const char *server_addr = "localhost", *certs = ".",
		  *wrong_name = "not-in-the-cert.invalid",
		  /* ...and documentation addresses, which it doesn't have */
#if defined(LWS_WITH_IPV4)
		  *literal = "127.0.0.1", *wrong_literal = "192.0.2.1";
#else
		  *literal = "::1", *wrong_literal = "2001:db8::1";
#endif
static int port = 7681, cur = -1, failures, result = 1, status;
static char case_over;

#if defined(CTT_WITH_SS)
/* unrelated-ca.crt's DER, the way a policy holds a cert */
static const char unrelated_ca_der_b64[] =
	"MIIDdzCCAl+gAwIBAgIUEXIcrmXh32r8prI+eg4IIGJNdlMwDQYJKoZIhvcNAQEL"
	"BQAwQjEbMBkGA1UECgwSbGlid2Vic29ja2V0cy10ZXN0MSMwIQYDVQQDDBpsd3Mg"
	"Y2VydC1kaXN0IHRlc3QgbVRMUyBDQTAgFw0yNjA5MjgwNjIwMTZaGA8yMTI2MDkw"
	"NDA2MjAxNlowQjEbMBkGA1UECgwSbGlid2Vic29ja2V0cy10ZXN0MSMwIQYDVQQD"
	"DBpsd3MgY2VydC1kaXN0IHRlc3QgbVRMUyBDQTCCASIwDQYJKoZIhvcNAQEBBQAD"
	"ggEPADCCAQoCggEBAJfDe4DLiIH9+/zMtAJlr19xZ5J0gOzBPUliTKtN4pzG9zhe"
	"RY3wQJzJ5hrHHwNUZ89vBj8N+Mks6A39n0RJKBXbnaATDFBPCQyIzqcSsZwD7c+P"
	"Ba2+94WnfgQ51ypRKC7QX0JcZsdQ/HUasWfHxyD4kgJXoBvwx7oogXc0DCyx7qJN"
	"uWcHLZfFLs8Vb425Gidc53bu9MKQTE7F6RDA0UpAXn5O62+UJeWI2SOdFLcKCpLv"
	"/Bm8q6JE5G+HLkrXNgxdruUpAVIIgp7KMVib1TqsgYpR96tw4fTFSI0w1Gt2sEk+"
	"x8hpEHpSPmojpWSwhPuHjw130f/iUldOCZ5XA+sCAwEAAaNjMGEwHQYDVR0OBBYE"
	"FNikdEIEBuWDCJDmCmx5Tr7SN/H7MB8GA1UdIwQYMBaAFNikdEIEBuWDCJDmCmx5"
	"Tr7SN/H7MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMA0GCSqGSIb3"
	"DQEBCwUAA4IBAQAMAhqauEZnGIrgI8pByzJl4gPDCDxIy88YkSIDbob/J7iJ+Yvn"
	"7ou/hx0GyJs284LylaEAVUrgn7kf0vtSZIvvAshL0PTBYhNOPRkVvSYV5x4+ah6H"
	"3fEKfPj0r4RVMGxkzp39TH8l+0OTK2SUm23uyRMd8o9KdU47Ob6tV7/8B9x/Shph"
	"O7XMK18mhSTI5Fp5SwbgZ5GFZbA+byhgvpsyZf6hx0Da+8WeG4IWvpUwtSO2m2D2"
	"ynguXFR1W/NIN/qjh3xAukK52LaUD3O+Yjcga4cE+6+AO5pXLtrr8J2pghP3f8Ap"
	"xIFyjohZF2ym7aI0EGyqe0tqrrpIIEJo+bfq";

static char policy[sizeof(unrelated_ca_der_b64) + 1024];
static struct lws_ss_handle *ss_pinned;
#endif

static void next_case(lws_sorted_usec_list_t *sul);

static const char *
case_name(char *buf, size_t len)
{
	if (cases[cur] & CTT_SS_PINNED) {
		lws_snprintf(buf, len, "pin, a secure stream");

		return buf;
	}

	lws_snprintf(buf, len, "%s%s%s%s", vhs[CTT_VH(cases[cur])].name,
		     cases[cur] & CTT_WRONG_NAME ? ", wrong name" : "",
		     cases[cur] & CTT_BY_ADDRESS ? ", by address" : "",
		     cases[cur] & CTT_WRONG_ADDRESS ? ", wrong address" : "");

	return buf;
}

static void
case_finish(const char *why)
{
	int want = vhs[CTT_VH(cases[cur])].served &&
		   !(cases[cur] & (CTT_WRONG_NAME | CTT_WRONG_ADDRESS |
				   CTT_SS_PINNED));
	char nb[32];
	const char *name = case_name(nb, sizeof(nb));

	if (case_over)
		return;
	case_over = 1;
	lws_sul_cancel(&sul_watchdog);

	if (why) {
		lwsl_err("vh %s: FAIL: %s\n", name, why);
		failures++;
	} else if (!!status != want) {
		lwsl_err("vh %s: FAIL: expected to be %s, but %s\n", name,
			 want ? "served" : "refused",
			 status ? "was served" : "was refused");
		failures++;
	} else
		lwsl_user("vh %s: PASS (%s)\n", name,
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
	char buf[LWS_PRE + 256], *px = buf + LWS_PRE, nb[32];
	int lenx = (int)sizeof(buf) - LWS_PRE;

	/* only the current case's connection has anything to say */

	if (cur < 0 || (intptr_t)lws_get_opaque_user_data(wsi) != cur + 1)
		return lws_callback_http_dummy(wsi, reason, user, in, len);

	switch (reason) {
	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
		/* the server cert was accepted */
		status = (int)lws_http_client_http_response(wsi);
		lwsl_user("%s: vh %s: status %d\n", __func__,
			  case_name(nb, sizeof(nb)), status);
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
		lwsl_user("%s: vh %s: connection error: %s\n", __func__,
			  case_name(nb, sizeof(nb)),
			  in ? (const char *)in : "(null)");
		case_finish(NULL);
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

#if defined(CTT_WITH_SS)

typedef struct ctt_ss {
	struct lws_ss_handle	*ss;
	void			*opaque_data;
} ctt_ss_t;

static lws_ss_state_return_t
ctt_ss_rx(void *userobj, const uint8_t *buf, size_t len, int flags)
{
	return LWSSSSRET_OK;
}

static lws_ss_state_return_t
ctt_ss_state(void *userobj, void *sh, lws_ss_constate_t state,
	     lws_ss_tx_ordinal_t ack)
{
	ctt_ss_t *m = (ctt_ss_t *)userobj;

	lwsl_ss_user(m->ss, "%s", lws_ss_state_name(state));

	switch (state) {
	case LWSSSCS_CONNECTED:
		/* the server cert was accepted */
		status = 1;
		case_finish(NULL);
		break;

	case LWSSSCS_UNREACHABLE:
	case LWSSSCS_ALL_RETRIES_FAILED:
		case_finish(NULL);
		break;

	default:
		break;
	}

	/* the stream is destroyed from outside its callbacks, by next_case() */

	return LWSSSSRET_OK;
}

static const lws_ss_info_t ssi_ctt = {
	.handle_offset			= offsetof(ctt_ss_t, ss),
	.opaque_user_data_offset	= offsetof(ctt_ss_t, opaque_data),
	.streamtype			= "pinned",
	.rx				= ctt_ss_rx,
	.state				= ctt_ss_state,
	.user_alloc			= sizeof(ctt_ss_t),
};

#endif

static void
next_case(lws_sorted_usec_list_t *sul)
{
	struct lws_client_connect_info i;
	char nb[32];

#if defined(CTT_WITH_SS)
	if (ss_pinned)
		lws_ss_destroy(&ss_pinned);
#endif

	if (++cur >= case_count) {
		result = !!failures;
		lws_default_loop_exit(context);
		return;
	}

	lwsl_user("=== vh %s to srv ===\n", case_name(nb, sizeof(nb)));

	status = 0;
	case_over = 0;
	lws_sul_schedule(context, 0, &sul_watchdog, watchdog_cb,
			 CTT_CASE_TIMEOUT_S * LWS_US_PER_SEC);

#if defined(CTT_WITH_SS)
	if (cases[cur] & CTT_SS_PINNED) {
		if (lws_ss_create(context, 0, &ssi_ctt, NULL, &ss_pinned,
				  NULL, NULL) ||
		    lws_ss_client_connect(ss_pinned))
			case_finish("unable to start the stream");

		return;
	}
#endif

	memset(&i, 0, sizeof(i));
	i.context		= context;
	i.vhost			= vh_cli[CTT_VH(cases[cur])];
	i.address		= cases[cur] & CTT_BY_ADDRESS ? literal :
								server_addr;
	/* the name, or address, the server cert has to be for */
	i.host			= cases[cur] & CTT_WRONG_NAME ? wrong_name :
				  cases[cur] & CTT_WRONG_ADDRESS ?
						wrong_literal : i.address;
	i.origin		= i.host;
	i.port			= port;
	i.path			= "/";
	i.method		= "GET";
	i.protocol		= "ctt";
	i.alpn			= "http/1.1";
	i.opaque_user_data	= (void *)(intptr_t)(cur + 1);
	/* the server cert is verified for real: no relaxations */
	i.ssl_connection	= LCCSCF_USE_SSL;

	if (!lws_client_connect_via_info(&i))
		/* he failed without a connection error callback */
		case_finish(NULL);
}

static const struct lws_protocols protocols[] = {
	{ "ctt", callback_cli, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static void
sigint_handler(int sig)
{
	lws_default_loop_exit(context);
}

int main(int argc, const char **argv)
{
	uint8_t *ca_der = NULL, *trust_der = NULL;
	lws_filepos_t ca_der_len, trust_der_len;
	char srv_cert[256], srv_key[256], ca[256];
	struct lws_context_creation_info info;
	const char *p;
	int n = 0, os;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);
	/* a listener and both ends of the connections */
	info.fd_limit_per_thread = 0;

	if ((p = lws_cmdline_option(argc, argv, "-p")))
		port = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "-s")))
		server_addr = p;
	if ((p = lws_cmdline_option(argc, argv, "--certs")))
		certs = p;
	os = !!lws_cmdline_option(argc, argv, "--os-trust");
	if (os) {
		cases = cases_os_trust;
		case_count = (int)LWS_ARRAY_SIZE(cases_os_trust);
#if defined(CTT_WITH_SS)
		/*
		 * one streamtype, to srv, trusting the "pin" store alone,
		 * with no retries
		 */
		lws_snprintf(policy, sizeof(policy),
			"{\"release\":\"1\",\"product\":\"ctt\",\"schema-version\":1,"
			 "\"retry\":[{\"none\":{\"backoff\":[],\"conceal\":0,"
				"\"jitterpc\":0,\"svalidping\":30,\"svalidhup\":35}}],"
			 "\"certs\":[{\"unrelated_ca\":\"%s\"}],"
			 "\"trust_stores\":[{\"name\":\"pin\","
				"\"stack\":[\"unrelated_ca\"]}],"
			 "\"s\":[{\"pinned\":{"
				"\"endpoint\":\"%s\",\"port\":%d,\"protocol\":\"h1\","
				"\"http_method\":\"GET\",\"http_url\":\"\","
				"\"retry\":\"none\","
				"\"tls\":true,\"tls_trust_store\":\"pin\"}}]}",
			unrelated_ca_der_b64, server_addr, port);
		info.pss_policies_json = policy;
#endif
	}

	signal(SIGINT, sigint_handler);
	lwsl_user("LWS API selftest: client vhost trust %s\n",
		  os ? "from the OS trust store" : "stays its own");

	info.options = LWS_SERVER_OPTION_EXPLICIT_VHOSTS |
		       LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	/* the CA the client vhosts are created with */

	lws_snprintf(ca, sizeof(ca), "%s/unrelated-ca.crt", certs);
	if (lws_tls_alloc_pem_to_der_file(context, ca, NULL, 0, &ca_der,
					  &ca_der_len)) {
		lwsl_err("Unable to read %s\n", ca);
		goto bail;
	}

	/* the server's cert, which only the vhosts given it trust */

	lws_snprintf(srv_cert, sizeof(srv_cert), "%s/localhost-100y.cert",
		     certs);
	lws_snprintf(srv_key, sizeof(srv_key), "%s/localhost-100y.key", certs);

	if (lws_tls_alloc_pem_to_der_file(context, srv_cert, NULL, 0,
					  &trust_der, &trust_der_len)) {
		lwsl_err("Unable to read %s\n", srv_cert);
		goto bail;
	}

	info.port			= port;
	info.vhost_name			= "srv";
	info.protocols			= protocols;
	info.ssl_cert_filepath		= srv_cert;
	info.ssl_private_key_filepath	= srv_key;
	info.alpn			= "http/1.1";

	if (!lws_create_vhost(context, &info)) {
		lwsl_err("Failed to create the server vhost\n");
		goto bail;
	}

	/* the client vhosts, in order, no listener */

	info.port			= CONTEXT_PORT_NO_LISTEN;
	info.ssl_cert_filepath		= NULL;
	info.ssl_private_key_filepath	= NULL;

	for (n = 0; n < CTT_VH_COUNT; n++) {
		/* each mode makes only the vhosts it runs */
		if (vhs[n].os_trust != os)
			continue;

		info.vhost_name = vhs[n].name;
		info.client_ssl_ctx_unshared = (uint8_t)vhs[n].unshared;
		if (vhs[n].os_trust) {
			/* no CA of its own: only the OS trust store */
			info.options &= ~(uint64_t)
					LWS_SERVER_OPTION_DISABLE_OS_CA_CERTS;
			info.client_ssl_ca_filepath = NULL;
			info.client_ssl_ca_mem = NULL;
			info.client_ssl_ca_mem_len = 0;
		} else if (vhs[n].ca_path) {
			info.options |= LWS_SERVER_OPTION_DISABLE_OS_CA_CERTS;
			info.client_ssl_ca_filepath = ca;
			info.client_ssl_ca_mem = NULL;
			info.client_ssl_ca_mem_len = 0;
		} else {
			info.options |= LWS_SERVER_OPTION_DISABLE_OS_CA_CERTS;
			info.client_ssl_ca_filepath = NULL;
			info.client_ssl_ca_mem = ca_der;
			info.client_ssl_ca_mem_len = (unsigned int)ca_der_len;
		}

		vh_cli[n] = lws_create_vhost(context, &info);
		if (!vh_cli[n]) {
			lwsl_err("Failed to create client vhost %s\n",
				 vhs[n].name);
			goto bail;
		}

		if (!vhs[n].add_trust)
			continue;

		if (lws_tls_client_vhost_extra_cert_mem(vh_cli[n], trust_der,
						(size_t)trust_der_len)) {
			if (vhs[n].must_add) {
				lwsl_err("FAIL: adding trust to vh %s failed\n",
					 vhs[n].name);
				goto bail;
			}
			lwsl_user("vh %s: adding trust refused (it shares "
				  "its client ctx)\n", vhs[n].name);
		} else
			lwsl_user("vh %s: trust added\n", vhs[n].name);
	}

	lws_sul_schedule(context, 0, &sul_next, next_case, 1);

	n = 0;
	while (n >= 0)
		n = lws_service(context, 0);

bail:
	lws_sul_cancel(&sul_watchdog);
#if defined(CTT_WITH_SS)
	if (ss_pinned)
		lws_ss_destroy(&ss_pinned);
#endif
	lws_context_destroy(context);

	if (ca_der)
		lws_realloc(ca_der, 0, "ctt der");
	if (trust_der)
		lws_realloc(trust_der, 0, "ctt der");

	lwsl_user("Completed: %s (%d of %d cases failed)\n",
		  result ? "FAIL" : "PASS", failures, case_count);

	return result;
}
