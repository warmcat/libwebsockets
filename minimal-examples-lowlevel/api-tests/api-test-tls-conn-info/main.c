/*
 * lws-api-test-tls-conn-info
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * lws_tls_conn_info() tells what a connection's tls handshake negotiated:
 * the protocol version, the cipher suite and the key exchange group, and
 * whether that group is post-quantum.
 *
 * One process has a server vhost per step, each on its own port, and a
 * client.  Each step makes one request, over h1, h2 or h3, and both ends ask
 * lws_tls_conn_info() about it: the client its connection, the server the
 * wsi the request came on, which for h2 and h3 is a stream of the connection
 * the tls belongs to.  Both ends must get an answer, with a version and a
 * cipher, and as both ends use the same tls library, the same answer.  Where
 * the tls library can tell us the group, there must be one.
 *
 * A last step makes the request without tls: then neither end may get an
 * answer.
 *
 * --groups and --ciphers set the vhosts' group list (OpenSSL) or cipher list
 * (the tls library's own syntax, eg, a GnuTLS priority string), so a run can
 * restrict the handshake to a post-quantum group, and --expect-pq then
 * requires both ends to see that the group is post-quantum.
 *
 * On GnuTLS, lws puts the ML-KEM hybrid groups first by default, so
 * --expect-pq without --ciphers checks that default.  --skip-without-pq
 * exits 77 (skipped) on a GnuTLS without those groups, which can't pass it.
 */

#include <libwebsockets.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#if defined(LWS_WITH_GNUTLS)
#include <gnutls/gnutls.h>
#endif

#define STEP_TIMEOUT_S	10

static const struct step {
	const char	*name;
	const char	*alpn;
	const char	*served;	/* over what it must be served */
	char		tls;
} steps[] = {
	{ "h1 over tls",	"http/1.1",	"h1", 1 },
#if defined(LWS_ROLE_H2)
	{ "h2 over tls",	"h2",		"h2", 1 },
#endif
#if defined(LWS_ROLE_H3)
	{ "h3 over quic",	"h3",		"h3", 1 },
#endif
	{ "h1 without tls",	"http/1.1",	"h1", 0 },
};

static struct lws_context *context;
static lws_sorted_usec_list_t sul_step, sul_watchdog;
static const char *server_addr = "127.0.0.1";
static int port_base = 7800, cur = -1, failures, expect_pq;

/* what each end found out about the connection of the current step */

struct end {
	lws_tls_conn_info_t	ci;
	int			rc;
	char			asked;
};

static struct {
	struct end		cli, srv;
	char			over[4];
	char			completed;
	char			failed;
} st;

struct pss_srv {
	char		resp[LWS_PRE + 8];
	size_t		resp_len;
};

static void
ask(struct lws *wsi, struct end *e)
{
	e->rc = lws_tls_conn_info(wsi, &e->ci);
	e->asked = 1;
}

/* the servers: say ok, after asking about the connection */

static int
callback_srv(struct lws *wsi, enum lws_callback_reasons reason,
	     void *user, void *in, size_t len)
{
	struct pss_srv *pss = (struct pss_srv *)user;
	uint8_t hdr[LWS_PRE + 256], *start = &hdr[LWS_PRE], *p = start,
		*end = &hdr[sizeof(hdr) - 1];

	switch (reason) {
	case LWS_CALLBACK_HTTP:
		/* the request's wsi, which for h2 and h3 is a stream */
		ask(wsi, &st.srv);

		/*
		 * A quic connection has no socket of its own, it shares its
		 * listener's.  Of the tcp ones, h1 has no :path, h2 does
		 */
		if (lws_get_socket_fd(lws_get_network_wsi(wsi)) ==
							LWS_SOCK_INVALID)
			lws_strncpy(st.over, "h3", sizeof(st.over));
#if defined(LWS_ROLE_H2)
		else if (lws_hdr_total_length(wsi, WSI_TOKEN_HTTP_COLON_PATH))
			lws_strncpy(st.over, "h2", sizeof(st.over));
#endif
		else
			lws_strncpy(st.over, "h1", sizeof(st.over));

		pss->resp_len = (size_t)lws_snprintf(&pss->resp[LWS_PRE],
				sizeof(pss->resp) - LWS_PRE, "ok");

		if (lws_add_http_common_headers(wsi, HTTP_STATUS_OK,
						"text/plain",
						(lws_filepos_t)pss->resp_len,
						&p, end) ||
		    lws_finalize_write_http_header(wsi, start, &p, end))
			return -1;

		lws_callback_on_writable(wsi);
		return 0;

	case LWS_CALLBACK_HTTP_WRITEABLE:
		if (!pss || !pss->resp_len)
			break;
		if (lws_write(wsi, (uint8_t *)&pss->resp[LWS_PRE],
			      pss->resp_len, LWS_WRITE_HTTP_FINAL) !=
							(int)pss->resp_len)
			return -1;
		pss->resp_len = 0;
		if (lws_http_transaction_completed(wsi))
			return -1;
		return 0;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static void
next_step(lws_sorted_usec_list_t *sul);

static int
check_end(const char *side, const struct end *e)
{
	if (!e->asked) {
		lwsl_err("%s: never asked\n", side);
		return 1;
	}

	lwsl_user("  %s: rc %d, '%s' '%s' '%s'%s\n", side, e->rc,
		  e->ci.version, e->ci.cipher, e->ci.group,
		  e->ci.pq ? " (pq)" : "");

	if (!steps[cur].tls) {
		if (!e->rc) {
			lwsl_err("%s: described a connection without tls\n",
				 side);
			return 1;
		}
		return 0;
	}

	if (e->rc || !e->ci.version[0] || !e->ci.cipher[0]) {
		lwsl_err("%s: no version or cipher\n", side);
		return 1;
	}

#if defined(LWS_WITH_GNUTLS) || defined(LWS_HAVE_SSL_get0_group_name) || \
    defined(LWS_HAVE_SSL_get_curve_name)
	/* this tls library can tell us the group */
	if (!e->ci.group[0]) {
		lwsl_err("%s: no group\n", side);
		return 1;
	}
#endif

	if (expect_pq && !e->ci.pq) {
		lwsl_err("%s: group '%s' is not post-quantum\n", side,
			 e->ci.group);
		return 1;
	}

	return 0;
}

static void
step_done(void)
{
	const struct step *s = &steps[cur];
	int bad = 0;

	lws_sul_cancel(&sul_watchdog);

	if (!st.completed || st.failed || strcmp(st.over, s->served)) {
		lwsl_err("%s: %s, served over '%s', expected '%s'\n", s->name,
			 st.completed ? "completed" : "never completed",
			 st.over, s->served);
		bad = 1;
	}

	bad |= check_end("client", &st.cli);
	bad |= check_end("server", &st.srv);

	/* the same tls library at both ends must describe it the same way */
	if (s->tls && !st.cli.rc && !st.srv.rc &&
	    (strcmp(st.cli.ci.version, st.srv.ci.version) ||
	     strcmp(st.cli.ci.cipher, st.srv.ci.cipher) ||
	     strcmp(st.cli.ci.group, st.srv.ci.group))) {
		lwsl_err("%s: the client and server disagree\n", s->name);
		bad = 1;
	}

	if (bad)
		failures++;

	lwsl_user("%s: step %d: %s\n", bad ? "FAIL" : "PASS", cur, s->name);

	lws_sul_schedule(context, 0, &sul_step, next_step, 1);
}

/* the client */

static int
callback_cli(struct lws *wsi, enum lws_callback_reasons reason,
	     void *user, void *in, size_t len)
{
	char buf[LWS_PRE + 256], *px = buf + LWS_PRE;
	int lenx = (int)sizeof(buf) - LWS_PRE;

	switch (reason) {
	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:
	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		if ((intptr_t)lws_get_opaque_user_data(wsi) != cur + 1)
			/* not the connection of the step we are on */
			return lws_callback_http_dummy(wsi, reason, user,
						       in, len);
		break;
	default:
		break;
	}

	switch (reason) {
	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_user("%s: connection error: %s\n", __func__,
			  in ? (const char *)in : "(null)");
		st.failed = 1;
		step_done();
		break;

	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
		ask(wsi, &st.cli);
		break;

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
		if (lws_http_client_read(wsi, &px, &lenx) < 0)
			return -1;
		return 0;

	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:
		st.completed = 1;
		break;

	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		step_done();
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static const struct lws_protocols protocols_srv[] = {
	{ "tci", callback_srv, sizeof(struct pss_srv), 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocols protocols_cli[] = {
	{ "tci", callback_cli, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static void
watchdog_cb(lws_sorted_usec_list_t *sul)
{
	lwsl_err("%s: step %d timed out\n", __func__, cur);
	failures++;
	lws_default_loop_exit(context);
}

static void
next_step(lws_sorted_usec_list_t *sul)
{
	struct lws_client_connect_info i;
	const struct step *s;

	if (++cur == (int)LWS_ARRAY_SIZE(steps)) {
		lws_default_loop_exit(context);
		return;
	}

	s = &steps[cur];
	memset(&st, 0, sizeof(st));
	lwsl_user("%s: step %d: %s\n", __func__, cur, s->name);

	memset(&i, 0, sizeof(i));
	i.context		= context;
	i.address		= server_addr;
	i.host			= server_addr;
	i.origin		= server_addr;
	i.port			= port_base + cur;
	i.path			= "/";
	i.method		= "GET";
	i.protocol		= "tci";
	i.alpn			= s->alpn;
	if (s->tls)
		i.ssl_connection = LCCSCF_USE_SSL | LCCSCF_ALLOW_SELFSIGNED |
				   LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK;
	/* which step the connection is for */
	i.opaque_user_data	= (void *)(intptr_t)(cur + 1);

	lws_sul_schedule(context, 0, &sul_watchdog, watchdog_cb,
			 STEP_TIMEOUT_S * LWS_US_PER_SEC);

	if (!lws_client_connect_via_info(&i)) {
		lwsl_err("%s: the connection could not be started\n", s->name);
		failures++;
		lws_default_loop_exit(context);
	}
}

static void
sigint_handler(int sig)
{
	lws_default_loop_exit(context);
}

int main(int argc, const char **argv)
{
	const char *p, *cert, *key, *groups, *ciphers;
	struct lws_context_creation_info info;
	char vhn[LWS_ARRAY_SIZE(steps)][8];
	size_t n;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);
	info.fd_limit_per_thread = 0;

	if ((p = lws_cmdline_option(argc, argv, "--port")))
		port_base = atoi(p);
	cert	= lws_cmdline_option(argc, argv, "--cert");
	key	= lws_cmdline_option(argc, argv, "--key");
	groups	= lws_cmdline_option(argc, argv, "--groups");
	ciphers	= lws_cmdline_option(argc, argv, "--ciphers");
	expect_pq = !!lws_cmdline_option(argc, argv, "--expect-pq");

	if (lws_cmdline_option(argc, argv, "--skip-without-pq")) {
#if defined(LWS_WITH_GNUTLS)
		if (gnutls_group_get_id("X25519-MLKEM768") ==
						GNUTLS_GROUP_INVALID) {
			lwsl_user("SKIP: this gnutls has no ML-KEM hybrids\n");
			return 77;
		}
#endif
	}

	if (!cert || !key) {
		lwsl_err("--cert and --key are required\n");
		return 1;
	}

	signal(SIGINT, sigint_handler);
	lwsl_user("LWS API selftest: lws_tls_conn_info()\n");

	/* the context's default vhost is the client one */

	info.options			= LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;
	info.port			= CONTEXT_PORT_NO_LISTEN;
	info.protocols			= protocols_cli;
	info.client_ecdh_curve		= groups;
	info.client_ssl_cipher_list	= ciphers;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	/*
	 * A server vhost per step, each on its own port, so one step's
	 * connection is never reused for another's.  Listing h3 makes the tls
	 * ones listen on quic as well as tcp
	 */

	info.protocols			= protocols_srv;
	info.ecdh_curve			= groups;
	info.ssl_cipher_list		= ciphers;
#if defined(LWS_ROLE_H3)
	info.alpn			= "h3,h2,http/1.1";
#else
	info.alpn			= "h2,http/1.1";
#endif

	for (n = 0; n < LWS_ARRAY_SIZE(steps); n++) {
		lws_snprintf(vhn[n], sizeof(vhn[n]), "srv%d", (int)n);
		info.vhost_name			= vhn[n];
		info.port			= port_base + (int)n;
		info.ssl_cert_filepath		= steps[n].tls ? cert : NULL;
		info.ssl_private_key_filepath	= steps[n].tls ? key : NULL;
		if (!lws_create_vhost(context, &info)) {
			lwsl_err("Failed to create server vhost %s\n", vhn[n]);
			failures++;
			goto bail;
		}
	}

	lws_sul_schedule(context, 0, &sul_step, next_step, 1);

	while (lws_service(context, 0) >= 0)
		;

bail:
	lws_sul_cancel(&sul_step);
	lws_sul_cancel(&sul_watchdog);
	lws_context_destroy(context);

	lwsl_user("Completed: %s (%d of %d steps failed)\n",
		  failures ? "FAIL" : "PASS", failures,
		  (int)LWS_ARRAY_SIZE(steps));

	return !!failures;
}
