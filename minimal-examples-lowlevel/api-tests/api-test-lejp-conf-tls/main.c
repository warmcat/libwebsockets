/*
 * lws-api-test-lejp-conf-tls
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * The lwsws config's "global" section can set the tls policy for the whole
 * instance: every vhost starts from it, and a vhost that sets its own keeps
 * that.
 *
 * Like lwsws, this parses the globals into the context creation info, creates
 * the context from it, then parses the vhosts.  The globals restrict the key
 * exchange to X25519, which is nobody's default choice: OpenSSL 3.5 picks
 * X25519MLKEM768 and GnuTLS P-256.  Of the two tls vhosts, "inherit" sets no
 * policy of its own and "own" restricts itself to P-384.  A client then
 * connects to each, and lws_tls_conn_info() must show the handshake used
 * X25519 on "inherit" and P-384 on "own".
 *
 * GnuTLS takes the groups in its priority string, so there the policy is
 * "ciphers"; on OpenSSL it is "ecdh-curve".
 */

#include <libwebsockets.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <sys/stat.h>
#include <fcntl.h>

#if defined(WIN32)
#include <direct.h>
#include <io.h>
#define mkdir(x, y) _mkdir(x)
#define strcasecmp _stricmp
#else
#include <strings.h>
#endif

#define STEP_TIMEOUT_S	10

#if defined(LWS_WITH_GNUTLS)
#define POLICY_KEY	"ciphers"
#define GLOBAL_POLICY	"NORMAL:-GROUP-ALL:+GROUP-X25519"
#define OWN_POLICY	"NORMAL:-GROUP-ALL:+GROUP-SECP384R1"
#else
#define POLICY_KEY	"ecdh-curve"
#define GLOBAL_POLICY	"X25519"
#define OWN_POLICY	"P-384"
#endif

static const struct step {
	const char	*vhost;
	const char	*group[3];	/* the names it may have, NULL ended */
} steps[] = {
	{ "inherit",	{ "X25519", NULL } },
	/* OpenSSL / GnuTLS, BoringSSL / AWS-LC */
	{ "own",	{ "secp384r1", "P-384", NULL } },
};

static const char dir[] = "test-lejp-conf-tls";
static struct lws_context *context;
static lws_sorted_usec_list_t sul_step, sul_watchdog;
static int port_base = 7900, cur = -1, failures;

static struct {
	lws_tls_conn_info_t	ci;
	int			rc;
	char			asked;
	char			failed;
} st;

static int
write_file(const char *path, const char *content)
{
	int fd = lws_open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
	size_t len = strlen(content);

	if (fd < 0)
		return 1;

	if (write(fd, content, (unsigned int)len) != (ssize_t)len) {
		close(fd);
		return 1;
	}
	close(fd);

	return 0;
}

/* conf has the globals, conf.d/vhosts the two tls vhosts */

static int
write_config(const char *cert, const char *key)
{
	char p[128], c[1024];

	if ((mkdir(dir, 0700) && errno != EEXIST))
		return 1;

	lws_snprintf(p, sizeof(p), "%s/conf", dir);
	lws_snprintf(c, sizeof(c), "{\"global\": {\"" POLICY_KEY "\": \""
				   GLOBAL_POLICY "\"}}\n");
	if (write_file(p, c))
		return 1;

	lws_snprintf(p, sizeof(p), "%s/conf.d", dir);
	if (mkdir(p, 0700) && errno != EEXIST)
		return 1;

	lws_snprintf(p, sizeof(p), "%s/conf.d/vhosts", dir);
	lws_snprintf(c, sizeof(c), "{\"vhosts\": [{\n"
		"\"name\": \"inherit\", \"port\": \"%d\",\n"
		"\"interface\": \"127.0.0.1\",\n"
		"\"host-ssl-cert\": \"%s\", \"host-ssl-key\": \"%s\"\n"
		"}, {\n"
		"\"name\": \"own\", \"port\": \"%d\",\n"
		"\"interface\": \"127.0.0.1\",\n"
		"\"host-ssl-cert\": \"%s\", \"host-ssl-key\": \"%s\",\n"
		"\"" POLICY_KEY "\": \"" OWN_POLICY "\"\n"
		"}]}\n", port_base, cert, key, port_base + 1, cert, key);

	return write_file(p, c);
}

static void
next_step(lws_sorted_usec_list_t *sul);

static void
step_done(void)
{
	const struct step *s = &steps[cur];
	int bad = 1, n;

	lws_sul_cancel(&sul_watchdog);

	if (st.failed || !st.asked || st.rc)
		lwsl_err("%s: no tls connection to describe\n", s->vhost);
	else {
		for (n = 0; s->group[n]; n++)
			if (!strcasecmp(st.ci.group, s->group[n]))
				bad = 0;
		if (bad)
			lwsl_err("%s: used group '%s', expected '%s'\n",
				 s->vhost, st.ci.group, s->group[0]);
	}

	if (bad)
		failures++;

	lwsl_user("%s: vhost %s: %s %s %s\n", bad ? "FAIL" : "PASS", s->vhost,
		  st.ci.version, st.ci.cipher, st.ci.group);

	lws_sul_schedule(context, 0, &sul_step, next_step, 1);
}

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
		/* whatever the server answers, the handshake is done */
		st.rc = lws_tls_conn_info(wsi, &st.ci);
		st.asked = 1;
		break;

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
		if (lws_http_client_read(wsi, &px, &lenx) < 0)
			return -1;
		return 0;

	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		step_done();
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static const struct lws_protocols protocols_srv[] = {
	{ "http", lws_callback_http_dummy, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocols protocols_cli[] = {
	{ "lct", callback_cli, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static void
watchdog_cb(lws_sorted_usec_list_t *sul)
{
	lwsl_err("%s: vhost %s timed out\n", __func__, steps[cur].vhost);
	failures++;
	lws_default_loop_exit(context);
}

static void
next_step(lws_sorted_usec_list_t *sul)
{
	struct lws_client_connect_info i;

	if (++cur == (int)LWS_ARRAY_SIZE(steps)) {
		lws_default_loop_exit(context);
		return;
	}

	memset(&st, 0, sizeof(st));

	memset(&i, 0, sizeof(i));
	i.context		= context;
	i.vhost			= lws_get_vhost_by_name(context, "client");
	i.address		= "127.0.0.1";
	i.host			= i.address;
	i.origin		= i.address;
	i.port			= port_base + cur;
	i.path			= "/";
	i.method		= "GET";
	i.protocol		= "lct";
	i.alpn			= "http/1.1";
	i.ssl_connection	= LCCSCF_USE_SSL | LCCSCF_ALLOW_SELFSIGNED |
				  LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK;
	/* which step the connection is for */
	i.opaque_user_data	= (void *)(intptr_t)(cur + 1);

	lws_sul_schedule(context, 0, &sul_watchdog, watchdog_cb,
			 STEP_TIMEOUT_S * LWS_US_PER_SEC);

	if (!lws_client_connect_via_info(&i)) {
		lwsl_err("%s: the connection could not be started\n",
			 steps[cur].vhost);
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
	struct lws_context_creation_info info, ci;
	static char arena[8192];
	const char *p, *cert, *key;
	char *cs = arena;
	int len = (int)sizeof(arena);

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

	signal(SIGINT, sigint_handler);
	lwsl_user("LWS API selftest: lwsws global tls policy\n");

	if (write_config(cert, key)) {
		lwsl_err("can't write the config in %s\n", dir);
		return 1;
	}

	/* as lwsws does it: the globals go in the context creation info... */

	if (lwsws_get_config_globals(&info, dir, &cs, &len)) {
		lwsl_err("globals parse failed\n");
		return 1;
	}

	info.options |= LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT |
			LWS_SERVER_OPTION_EXPLICIT_VHOSTS;
	info.port = CONTEXT_PORT_NO_LISTEN;
	info.protocols = protocols_srv;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	/* ... and the vhosts are parsed with the same info afterwards */

	if (lwsws_get_config_vhosts(context, &info, dir, &cs, &len)) {
		lwsl_err("vhosts parse failed\n");
		failures++;
		goto bail;
	}

	/* our own client vhost, with the default tls policy */

	memset(&ci, 0, sizeof(ci));
	ci.vhost_name	= "client";
	ci.port		= CONTEXT_PORT_NO_LISTEN;
	ci.protocols	= protocols_cli;
	ci.options	= LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;
	if (!lws_create_vhost(context, &ci)) {
		lwsl_err("client vhost creation failed\n");
		failures++;
		goto bail;
	}

	lws_sul_schedule(context, 0, &sul_step, next_step, 1);

	while (lws_service(context, 0) >= 0)
		;

bail:
	lws_sul_cancel(&sul_step);
	lws_sul_cancel(&sul_watchdog);
	lws_context_destroy(context);

	lwsl_user("Completed: %s\n", failures ? "FAIL" : "PASS");

	return !!failures;
}
