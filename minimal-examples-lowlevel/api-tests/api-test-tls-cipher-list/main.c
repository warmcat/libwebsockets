/*
 * lws-api-test-tls-cipher-list
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * A vhost whose cipher list has nothing the tls library can use must fail to
 * be created, on every backend.  It must not come up quietly on the library's
 * default ciphers, which is what the OpenSSL backend used to do.  A usable
 * list, or none, must still work.
 *
 * Each case creates one vhost and checks whether it was created.
 */

#include <libwebsockets.h>
#include <stdlib.h>
#include <string.h>

/* a list each backend accepts, in its own syntax */
#if defined(LWS_WITH_GNUTLS)
#define GOOD12		"NORMAL"
#else
#define GOOD12		"ECDHE-RSA-AES128-GCM-SHA256"
#endif

enum {
	F_SERVER	= 1,	/* a listening tls vhost, else client only */
	F_REFUSED	= 2,	/* the vhost creation must fail */
};

static const struct tcase {
	const char	*name;
	const char	*list12;
	const char	*list13;
	const char	*iana;
	const char	*cli12;
	int		flags;
} cases[] = {
	{ "srv-default",	NULL, NULL, NULL, NULL,		F_SERVER },
#if !defined(LWS_WITH_OPENHITLS)
	/* openHiTLS takes only the IANA list */
	{ "srv-good",		GOOD12, NULL, NULL, NULL,	F_SERVER },
	{ "srv-bad",		"NO-SUCH-CIPHER", NULL, NULL, NULL,
						F_SERVER | F_REFUSED },
#endif
#if defined(LWS_HAVE_SSL_CTX_set_ciphersuites)
	/* the TLS1.3 list is applied separately on OpenSSL */
	{ "srv-good-tls13",	NULL, "TLS_AES_128_GCM_SHA256", NULL, NULL,
						F_SERVER },
	{ "srv-bad-tls13",	NULL, "TLS_NO_SUCH_SUITE", NULL, NULL,
						F_SERVER | F_REFUSED },
#endif
#if !defined(LWS_WITH_GNUTLS)
	/* the IANA list, where the backend has one */
	{ "srv-good-iana",	NULL, NULL, "TLS_AES_128_GCM_SHA256,"
				"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", NULL,
						F_SERVER },
	{ "srv-bad-iana",	NULL, NULL, "TLS_NO_SUCH_SUITE", NULL,
						F_SERVER | F_REFUSED },
#endif
#if !defined(LWS_WITH_OPENHITLS)
	{ "cli-good",		NULL, NULL, NULL, GOOD12,	0 },
	{ "cli-bad",		NULL, NULL, NULL, "NO-SUCH-CIPHER",
						F_REFUSED },
#endif
};

int main(int argc, const char **argv)
{
	struct lws_context_creation_info info, vi;
	struct lws_context *context;
	const char *p, *cert, *key;
	int port_base = 7930, failures = 0, n, created;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	if ((p = lws_cmdline_option(argc, argv, "--port")))
		port_base = atoi(p);
	cert	= lws_cmdline_option(argc, argv, "--cert");
	key	= lws_cmdline_option(argc, argv, "--key");

	if (!cert || !key) {
		lwsl_err("--cert and --key are required\n");
		return 1;
	}

	lwsl_user("LWS API selftest: unusable cipher lists are refused\n");

	info.options |= LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT |
			LWS_SERVER_OPTION_EXPLICIT_VHOSTS;
	info.port = CONTEXT_PORT_NO_LISTEN;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	for (n = 0; n < (int)LWS_ARRAY_SIZE(cases); n++) {
		const struct tcase *c = &cases[n];

		memset(&vi, 0, sizeof(vi));
		vi.vhost_name			= c->name;
		vi.options			= LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;
		vi.ssl_cipher_list		= c->list12;
		vi.tls1_3_plus_cipher_list	= c->list13;
		vi.tls_ciphers_iana		= c->iana;
		vi.client_ssl_cipher_list	= c->cli12;

		if (c->flags & F_SERVER) {
			/* a port per case, the refused ones never listen */
			vi.port			= port_base + n;
			vi.iface		= "127.0.0.1";
			vi.ssl_cert_filepath	= cert;
			vi.ssl_private_key_filepath = key;
		} else
			vi.port			= CONTEXT_PORT_NO_LISTEN;

		created = !!lws_create_vhost(context, &vi);

		if (created == !(c->flags & F_REFUSED))
			lwsl_user("PASS: %s: %s\n", c->name,
				  created ? "created" : "refused");
		else {
			lwsl_err("FAIL: %s: %s, but should have been %s\n",
				 c->name, created ? "created" : "refused",
				 created ? "refused" : "created");
			failures++;
		}
	}

	lws_context_destroy(context);

	lwsl_user("Completed: %s\n", failures ? "FAIL" : "PASS");

	return !!failures;
}
