/*
 * lws-api-test-tls-cert-rotate
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * A tls server vhost's certificate is renewed while it is serving, the way a
 * cert renewal does it: the cert and key files the vhost was created with
 * are rewritten, and lws_tls_cert_updated() is told about the paths.
 *
 * lws is both ends here.  After each step a fresh client connection to the
 * vhost must be served, under the certificate the step expects:
 *
 *  - the cert the vhost was created with
 *  - a renewed cert, after the rotation
 *  - the renewed cert still, after a rotation that could not load (the new
 *    key file is still empty), since a failed rotation leaves the vhost on
 *    what it had
 *  - the first cert again, renewed on disk without telling lws: the new files
 *    are written alongside and the live paths moved onto them, the way acme
 *    and certbot renew, and the vhost must notice by itself
 *  - the first cert again, after a second rotation
 *
 * A fourth vhost, "graced", on a listener of its own, has its own live files
 * and a grace period: a renewal on disk must be held back until it has
 * passed, then served.  So must one handed to lws_tls_cert_updated() as
 * copies in memory, the way a renewer does when the vhost can't read the
 * files: the copies are the renewal whatever the files hold, and they must
 * be loaded when handed over, since the files are deleted and the copies
 * scribbled on straight afterwards.
 *
 * A second vhost, "localhost", shares the listener with its own cert, which
 * is the first cert.  Renewing "srv" must not cost the listener its SNI: once
 * "srv" is on the renewed cert, a client naming "localhost" must still be
 * shown the "localhost" vhost's cert.  That client checks the cert is for the
 * name it dialled, so a listener that lost its SNI callback, and showed him
 * "srv"'s renewed cert, fails it.  (The other steps skip that check, since
 * "srv" is shown both certs in turn; mbedtls clients then send no SNI at all,
 * which is fine for them, "srv" is the vhost that owns the listener.)
 *
 * Last, a connection outlives "srv" while holding its ctx.  A third vhost on
 * the listener is named after the ipv4 loopback address, and a client dials
 * that address: no SNI, so the handshake is under "srv"'s ctx, but its Host:
 * header moves the connection to the third vhost.  While answering it, the
 * server renews "srv"'s cert, so the ctx the connection holds is retired, and
 * destroys "srv", which has nothing bound to it any more.  The connection is
 * then answered and closed: the ctx it still holds must still be there, and
 * be freed only then (under ASan, a ctx freed with "srv" is a use after free).
 */

#include <libwebsockets.h>
#include <stdio.h>
#include <string.h>
#include <signal.h>
#if !defined(WIN32)
#include <unistd.h>
#endif

#define LIVE_CERT	"tls-cert-rotate-live.cert"
#define LIVE_KEY	"tls-cert-rotate-live.key"
#define GRACED_CERT	"tls-cert-rotate-graced.cert"
#define GRACED_KEY	"tls-cert-rotate-graced.key"

/*
 * The graced vhost's grace period, and how long after its renewal we check it
 * is still being held back: the watch looks a couple of seconds after the
 * files change, so this is well after that and well before the grace ends
 */
#define GRACE_S		6
#define HELD_BACK_S	3

/* how long a step that waits for the vhost to notice a renewal may take */
#define NOTICE_US	(20 * LWS_US_PER_SEC)

enum rotation {
	ROT_NONE,	/* connect to the vhost as it is */
	ROT_OK,		/* renew the cert, then connect */
	ROT_NO_KEY,	/* renewal half-written: the key file is still empty */
	ROT_ON_DISK,	/* renew the files without telling lws, then connect */
	ROT_HANDED,	/* hand lws copies in memory, delete the files */
};

struct step {
	const char	*name;
	const char	*sni;		/* the vhost name the client dials */
	const char	*cert;		/* in --certs dir, to write into LIVE_ */
	const char	*key;
	enum rotation	rot;
	const char	*expect_cn;	/* the cert the client must be shown */
	char		check_name;	/* ...and must find is for sni */
	char		drop_srv;	/* renew and destroy srv while answering */
	char		h1_only;	/* offer h2 too, must still get http/1.1 */
	char		graced;		/* renew the graced vhost's files */
	char		wait_cn;	/* reconnect until shown expect_cn */
	uint8_t		delay_s;	/* connect this long after renewing */
};

/* the third vhost's name, the address its client dials without SNI */
#define REBIND_HOST	"127.0.0.1"

/*
 * The tls libraries whose server takes the alpn list from the vhost SNI
 * picked: mbedtls has it from the listener's config (and the others are not
 * known to do better), so the alpn step is skipped for them
 */
#if defined(LWS_WITH_GNUTLS) || \
    (!defined(LWS_WITH_MBEDTLS) && !defined(LWS_WITH_BEARSSL) && \
     !defined(LWS_WITH_SCHANNEL) && !defined(LWS_WITH_OPENHITLS))
#define ALPN_FOLLOWS_SNI 1
#else
#define ALPN_FOLLOWS_SNI 0
#endif

static const struct step steps[] = {
	{ .name = "initial cert", .sni = "srv", .expect_cn = "localhost" },
	{ .name = "rotated", .sni = "srv",
	  .cert = "wronghost.example.com.cert",
	  .key = "wronghost.example.com.key", .rot = ROT_OK,
	  .expect_cn = "wronghost.example.com" },
	{ .name = "rotated, the other vhost by SNI", .sni = "localhost",
	  .expect_cn = "localhost", .check_name = 1 },
	{ .name = "the other vhost by SNI keeps its own alpn",
	  .sni = "localhost", .expect_cn = "localhost", .check_name = 1,
	  .h1_only = 1 },
	{ .name = "rotation without a key keeps the cert", .sni = "srv",
	  .cert = "localhost-100y.cert", .rot = ROT_NO_KEY,
	  .expect_cn = "wronghost.example.com" },
	{ .name = "renewed on disk, lws not told", .sni = "srv",
	  .cert = "localhost-100y.cert", .key = "localhost-100y.key",
	  .rot = ROT_ON_DISK, .expect_cn = "localhost", .wait_cn = 1 },
	{ .name = "rotated back", .sni = "srv", .cert = "localhost-100y.cert",
	  .key = "localhost-100y.key", .rot = ROT_OK,
	  .expect_cn = "localhost" },
	{ .name = "renewed on disk, held back for the grace period",
	  .sni = "graced", .cert = "wronghost.example.com.cert",
	  .key = "wronghost.example.com.key", .rot = ROT_ON_DISK,
	  .expect_cn = "localhost", .graced = 1, .delay_s = HELD_BACK_S },
	{ .name = "renewed on disk, served after the grace period",
	  .sni = "graced", .expect_cn = "wronghost.example.com", .graced = 1,
	  .wait_cn = 1 },
	{ .name = "handed over in memory, held back for the grace period",
	  .sni = "graced", .cert = "localhost-100y.cert",
	  .key = "localhost-100y.key", .rot = ROT_HANDED,
	  .expect_cn = "wronghost.example.com", .graced = 1,
	  .delay_s = HELD_BACK_S },
	{ .name = "handed over in memory, served after the grace period",
	  .sni = "graced", .expect_cn = "localhost", .graced = 1,
	  .wait_cn = 1 },
	{ .name = "rebound off srv, which goes while it holds srv's ctx",
	  .sni = REBIND_HOST, .cert = "wronghost.example.com.cert",
	  .key = "wronghost.example.com.key", .expect_cn = "localhost",
	  .drop_srv = 1 },
};

static struct lws_context *context;
static struct lws_vhost *vh_cli, *vh_srv;
static lws_sorted_usec_list_t sul_next, sul_watchdog, sul_drop, sul_connect;
static lws_usec_t notice_deadline;
#if !defined(WIN32)
static int renewals;
#endif
static struct lws *wsi_held;	/* the server connection srv goes under */
static char answer_pending;
static int result = 1, cur = -1, port = 7681, port_graced = 7682;
static const char *server_addr = "127.0.0.1", *certs_dir = ".";

/* what the client saw for the current step */
static struct {
	char		cn[64];
	int		status;
	int		done;
	int		failed;
	int		reported;	/* step_done() had its say */
	int		retry;		/* not shown expect_cn yet, try again */
} cli;

static int
write_live(const char *live, const char *from);

/*
 * While the "drop_srv" step's connection waits for its answer: renew srv's
 * cert, which retires the ctx the connection handshaked under, and destroy
 * srv.  The connection was moved to the third vhost by its Host: header, so
 * nothing is bound to srv and it goes at once.  Then answer.
 */

static void
drop_srv_cb(lws_sorted_usec_list_t *sul)
{
	const struct step *s = &steps[cur];

	if (write_live(LIVE_CERT, s->cert) || write_live(LIVE_KEY, s->key) ||
	    lws_tls_cert_updated(context, LIVE_CERT, LIVE_KEY, NULL, 0,
				 NULL, 0)) {
		lwsl_err("%s: unable to renew srv's cert\n", __func__);
		lws_default_loop_exit(context);
		return;
	}

	lwsl_user("%s: srv renewed, destroying it\n", __func__);
	lws_vhost_destroy(vh_srv);
	vh_srv = NULL;

	lws_callback_on_writable(wsi_held);
}

/* the server: 200 "ok" to anything */

static int
callback_srv(struct lws *wsi, enum lws_callback_reasons reason,
	     void *user, void *in, size_t len)
{
	uint8_t buf[LWS_PRE + 256], *start = &buf[LWS_PRE], *p = start,
		*end = &buf[sizeof(buf) - 1];

	switch (reason) {
	case LWS_CALLBACK_HTTP:
		if (cur >= 0 && steps[cur].drop_srv) {
			if (strcmp(lws_get_vhost_name(lws_get_vhost(wsi)),
				   REBIND_HOST)) {
				lwsl_err("%s: not moved to %s by Host:\n",
					 __func__, REBIND_HOST);
				return 1;
			}
			/* the answer waits until srv is gone */
			wsi_held = wsi;
			answer_pending = 1;
			lws_sul_schedule(context, 0, &sul_drop, drop_srv_cb, 1);
			return 0;
		}
		if (lws_add_http_common_headers(wsi, HTTP_STATUS_OK,
				"text/plain", 2, &p, end) ||
		    lws_finalize_write_http_header(wsi, start, &p, end))
			return 1;
		lws_callback_on_writable(wsi);
		return 0;

	case LWS_CALLBACK_HTTP_WRITEABLE:
		if (answer_pending) {
			answer_pending = 0;
			if (lws_add_http_common_headers(wsi, HTTP_STATUS_OK,
					"text/plain", 2, &p, end) ||
			    lws_finalize_write_http_header(wsi, start, &p, end))
				return 1;
			lws_callback_on_writable(wsi);
			return 0;
		}
		memcpy(start, "ok", 2);
		if (lws_write(wsi, start, 2, LWS_WRITE_HTTP_FINAL) != 2)
			return 1;
		if (lws_http_transaction_completed(wsi))
			return -1;
		return 0;

	case LWS_CALLBACK_CLOSED_HTTP:
		if (wsi == wsi_held)
			wsi_held = NULL;
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

/*
 * Copy a file from the --certs dir over one of the live files the server
 * vhost was created with.  NULL leaves the live file empty.
 */

static int
write_live(const char *live, const char *from)
{
	static char buf[8192];
	char path[256];
	int n = 0;

	if (from) {
		lws_snprintf(path, sizeof(path), "%s/%s", certs_dir, from);
		n = lws_plat_read_file(path, buf, sizeof(buf));
		if (n <= 0 || n == (int)sizeof(buf)) {
			lwsl_err("%s: can't read %s\n", __func__, path);
			return 1;
		}
	}

	if (lws_plat_write_file(live, buf, (size_t)n)) {
		lwsl_err("%s: can't write %s\n", __func__, live);
		return 1;
	}

	return 0;
}

/*
 * Hand the graced vhost copies of a new cert and key in memory, then take
 * away everything it could load them from later: the live files are deleted
 * and the copies scribbled on
 */

static int
hand_over(const char *cert, const char *key)
{
	static char c[8192], k[8192];
	char path[256];
	int nc, nk, ret;

	lws_snprintf(path, sizeof(path), "%s/%s", certs_dir, cert);
	nc = lws_plat_read_file(path, c, sizeof(c));
	lws_snprintf(path, sizeof(path), "%s/%s", certs_dir, key);
	nk = lws_plat_read_file(path, k, sizeof(k));
	if (nc <= 0 || nc == (int)sizeof(c) || nk <= 0 || nk == (int)sizeof(k)) {
		lwsl_err("%s: can't read %s / %s\n", __func__, cert, key);
		return 1;
	}

	ret = lws_tls_cert_updated(context, GRACED_CERT, GRACED_KEY,
				   c, (size_t)nc, k, (size_t)nk);

	memset(c, 'x', sizeof(c));
	memset(k, 'x', sizeof(k));
	if (remove(GRACED_CERT) || remove(GRACED_KEY)) {
		lwsl_err("%s: can't delete the graced vhost's files\n",
			 __func__);
		return 1;
	}

	return ret;
}

/*
 * Renew a live file the way a renewal does it without telling lws: write the
 * new file alongside, and move the live path onto it with a symlink, as acme
 * and certbot do.  Where we can't make symlinks, rewrite it in place.
 */

static int
renew_live(const char *live, const char *from)
{
#if defined(WIN32)
	return write_live(live, from);
#else
	char ver[64], tmp[64];

	lws_snprintf(ver, sizeof(ver), "%s.v%d", live, ++renewals);
	lws_snprintf(tmp, sizeof(tmp), "%s.tmp", live);

	if (write_live(ver, from))
		return 1;

	unlink(tmp);
	if (symlink(ver, tmp) || rename(tmp, live)) {
		lwsl_err("%s: can't move %s onto %s\n", __func__, live, ver);
		return 1;
	}

	return 0;
#endif
}

static void
next_step(lws_sorted_usec_list_t *sul);
static void
step_connect(lws_sorted_usec_list_t *sul);

static void
step_done(const char *why)
{
	if (cli.reported)
		return;
	cli.reported = 1;

	if (why) {
		lwsl_err("--- %s: FAIL: %s ---\n", steps[cur].name, why);
		lws_default_loop_exit(context);
		return;
	}

	lwsl_user("--- %s: served under '%s': PASS ---\n", steps[cur].name,
		  cli.cn);

	lws_sul_schedule(context, 0, &sul_next, next_step, 1);
}

static int
callback_cli(struct lws *wsi, enum lws_callback_reasons reason,
	     void *user, void *in, size_t len)
{
	union lws_tls_cert_info_results ir;
	char buf[LWS_PRE + 256], *px = buf + LWS_PRE;
	int lenx = (int)sizeof(buf) - LWS_PRE;

	switch (reason) {
	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:
	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		/* only the current step's connection is news */
		if (cur < 0 || lws_get_opaque_user_data(wsi) != &steps[cur])
			return lws_callback_http_dummy(wsi, reason, user, in,
						       len);
		break;
	default:
		break;
	}

	switch (reason) {
	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
		cli.status = (int)lws_http_client_http_response(wsi);
		/* an h2 stream is not its own network connection */
		if (steps[cur].h1_only && lws_get_network_wsi(wsi) != wsi)
			cli.status = -1;
		if (!lws_tls_peer_cert_info(wsi, LWS_TLS_CERT_INFO_COMMON_NAME,
					    &ir, sizeof(ir.ns.name)))
			lws_strncpy(cli.cn, ir.ns.name, sizeof(cli.cn));
		break;

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
		if (lws_http_client_read(wsi, &px, &lenx) < 0)
			return -1;
		return 0;

	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP: {
		const char *why = NULL;

		if (cli.done)
			break;
		cli.done = 1;

		if (cli.status == -1)
			why = "h2 negotiated with a vhost that has only http/1.1";
		else if (cli.status != HTTP_STATUS_OK)
			why = "not served";
		else if (strcmp(cli.cn, steps[cur].expect_cn)) {
			why = "served under the wrong cert";
			if (steps[cur].wait_cn &&
			    lws_now_usecs() < notice_deadline) {
				/* not noticed yet, try again when closed */
				cli.retry = 1;
				why = NULL;
			}
		}

		/*
		 * The next step is started when this connection has closed:
		 * don't let it keep warm, the next step must make a new tls
		 * connection, to see what the vhost serves then
		 */
		cli.failed = !!why;
		if (why)
			step_done(why);

		return -1;
	}

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		if (!cli.done) {
			cli.done = 1;
			cli.failed = 1;
			step_done(in ? (const char *)in : "connection error");
		}
		return 0;

	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		if (!cli.done) {
			cli.done = 1;
			cli.failed = 1;
			step_done("closed without completing");
			break;
		}
		if (cli.retry) {
			memset(&cli, 0, sizeof(cli));
			lws_sul_schedule(context, 0, &sul_connect, step_connect,
					 LWS_US_PER_SEC / 2);
			break;
		}
		if (!cli.failed)
			step_done(NULL);
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static const struct lws_protocols protocols_srv[] = {
	{ "http", callback_srv, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocols protocols_cli[] = {
	{ "cli", callback_cli, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static void
next_step(lws_sorted_usec_list_t *sul)
{
	const struct step *s;

	if (++cur == (int)LWS_ARRAY_SIZE(steps)) {
		lwsl_user("--- all steps passed ---\n");
		result = 0;
		lws_default_loop_exit(context);
		return;
	}
	s = &steps[cur];
	memset(&cli, 0, sizeof(cli));

	if ((s->drop_srv && strchr(server_addr, ':')) ||
	    (s->h1_only && !ALPN_FOLLOWS_SNI)) {
		/*
		 * an ipv6-only build has no ipv4 loopback to dial, and some
		 * tls libraries keep the listener's alpn whatever SNI picks
		 */
		lwsl_user("--- %s: skipped here ---\n", s->name);
		lws_sul_schedule(context, 0, &sul_next, next_step, 1);
		return;
	}

	if (s->wait_cn || s->graced) {
#if defined(LWS_WITH_DIR)
		notice_deadline = lws_now_usecs() + NOTICE_US;
#else
		/*
		 * without dir notify, a renewal is only seen hourly, and the
		 * graced vhost's steps follow on from the first one's
		 */
		lwsl_user("--- %s: skipped here ---\n", s->name);
		lws_sul_schedule(context, 0, &sul_next, next_step, 1);
		return;
#endif
	}

	if (s->rot == ROT_HANDED) {
		if (hand_over(s->cert, s->key)) {
			step_done("unable to hand over the renewal");
			return;
		}
	} else if (s->rot == ROT_ON_DISK) {
		if (renew_live(s->graced ? GRACED_CERT : LIVE_CERT, s->cert) ||
		    renew_live(s->graced ? GRACED_KEY : LIVE_KEY, s->key)) {
			step_done("unable to renew the files");
			return;
		}
	} else if (s->rot != ROT_NONE) {
		if (write_live(LIVE_CERT, s->cert) ||
		    write_live(LIVE_KEY, s->rot == ROT_OK ? s->key : NULL)) {
			step_done("unable to renew the files");
			return;
		}

		/* a rotation that can't load must say so */
		if (!lws_tls_cert_updated(context, LIVE_CERT, LIVE_KEY,
					  NULL, 0, NULL, 0) !=
						(s->rot == ROT_OK)) {
			step_done(s->rot == ROT_OK ?
				  "lws_tls_cert_updated() failed" :
				  "lws_tls_cert_updated() didn't fail");
			return;
		}
	}

	lws_sul_schedule(context, 0, &sul_connect, step_connect,
			 1 + (lws_usec_t)s->delay_s * LWS_US_PER_SEC);
}

/* a new client connection for the current step */

static void
step_connect(lws_sorted_usec_list_t *sul)
{
	const struct step *s = &steps[cur];
	struct lws_client_connect_info i;

	memset(&i, 0, sizeof(i));
	i.context		= context;
	i.vhost			= vh_cli;
	/* the drop_srv step dials the third vhost's address: no SNI */
	i.address		= s->drop_srv ? REBIND_HOST : server_addr;
	i.host			= s->sni;
	i.origin		= s->sni;
	i.port			= s->graced ? port_graced : port;
	i.path			= "/";
	i.method		= "GET";
	i.protocol		= "cli";
	i.local_protocol_name	= "cli";
	i.alpn			= s->h1_only ? "h2,http/1.1" : "http/1.1";
	/* both certs are self-signed, and neither is for server_addr */
	i.ssl_connection	= LCCSCF_USE_SSL | LCCSCF_ALLOW_SELFSIGNED;
	if (!s->check_name)
		i.ssl_connection |= LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK;
	i.opaque_user_data	= (void *)s;

	if (!lws_client_connect_via_info(&i))
		step_done("connect failed");
}

static void
sul_watchdog_cb(lws_sorted_usec_list_t *sul)
{
	lwsl_err("--- timed out in step %d ---\n", cur);
	lws_default_loop_exit(context);
}

static void
sigint_handler(int sig)
{
	lws_default_loop_exit(context);
}

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	char other_cert[256], other_key[256];
	const char *p;
	int n = 0;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);
	info.fd_limit_per_thread = 0;

	if ((p = lws_cmdline_option(argc, argv, "-p")))
		port = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--port-graced")))
		port_graced = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--server")))
		server_addr = p;
	if ((p = lws_cmdline_option(argc, argv, "--certs")))
		certs_dir = p;

	signal(SIGINT, sigint_handler);
	lwsl_user("LWS API selftest: tls server cert rotation\n");

	/*
	 * The vhosts start out on the first cert.  A previous run left the
	 * live paths as symlinks onto its renewals: start from plain files.
	 */

#if !defined(WIN32)
	unlink(LIVE_CERT);
	unlink(LIVE_KEY);
	unlink(GRACED_CERT);
	unlink(GRACED_KEY);
#endif
	if (write_live(LIVE_CERT, "localhost-100y.cert") ||
	    write_live(LIVE_KEY, "localhost-100y.key") ||
	    write_live(GRACED_CERT, "localhost-100y.cert") ||
	    write_live(GRACED_KEY, "localhost-100y.key"))
		return 1;

	info.options = LWS_SERVER_OPTION_EXPLICIT_VHOSTS |
		       LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	info.protocols			= protocols_srv;
	info.port			= port;
	info.vhost_name			= "srv";
	info.ssl_cert_filepath		= LIVE_CERT;
	info.ssl_private_key_filepath	= LIVE_KEY;
	vh_srv = lws_create_vhost(context, &info);
	if (!vh_srv)
		goto bail;

	/* another vhost on the listener, its cert is never renewed */

	lws_snprintf(other_cert, sizeof(other_cert), "%s/localhost-100y.cert",
		     certs_dir);
	lws_snprintf(other_key, sizeof(other_key), "%s/localhost-100y.key",
		     certs_dir);
	info.vhost_name			= "localhost";
	info.ssl_cert_filepath		= other_cert;
	info.ssl_private_key_filepath	= other_key;
	/* h2 is off on it, while srv, whose listener it is, has it */
	info.alpn			= "http/1.1";
	if (!lws_create_vhost(context, &info))
		goto bail;
	info.alpn			= NULL;

	/* and one a Host: header naming the loopback address moves him to */

	info.vhost_name			= REBIND_HOST;
	if (!lws_create_vhost(context, &info))
		goto bail;

	/* and one whose renewals on disk wait out a grace period */

	info.port			= port_graced;
	info.vhost_name			= "graced";
	info.ssl_cert_filepath		= GRACED_CERT;
	info.ssl_private_key_filepath	= GRACED_KEY;
	info.tls_cert_grace_secs	= GRACE_S;
	if (!lws_create_vhost(context, &info))
		goto bail;
	info.tls_cert_grace_secs	= 0;

	/*
	 * A resumed session never has the server show its cert: the client
	 * only has the one from the handshake the session came from.  Each
	 * step has to be shown what the server serves now, so no resumption.
	 */
	info.options			|= LWS_SERVER_OPTION_DISABLE_TLS_SESSION_CACHE;
	info.port			= CONTEXT_PORT_NO_LISTEN;
	info.vhost_name			= "cli";
	info.protocols			= protocols_cli;
	info.ssl_cert_filepath		= NULL;
	info.ssl_private_key_filepath	= NULL;
	vh_cli = lws_create_vhost(context, &info);
	if (!vh_cli)
		goto bail;

	lws_sul_schedule(context, 0, &sul_next, next_step, 1);
	lws_sul_schedule(context, 0, &sul_watchdog, sul_watchdog_cb,
			 90 * LWS_US_PER_SEC);

	while (n >= 0)
		n = lws_service(context, 0);

bail:
	if (cur < 0)
		lwsl_err("--- setup failed ---\n");
	lws_sul_cancel(&sul_watchdog);
	lws_sul_cancel(&sul_drop);
	lws_sul_cancel(&sul_connect);
	lws_context_destroy(context);
	lwsl_user("Completed: %s\n", result ? "FAIL" : "PASS");

	return result;
}
