/*
 * libwebsockets-test-server - libwebsockets test implementation
 *
 * Written in 2010-2021 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * The person who associated a work with this deed has dedicated
 * the work to the public domain by waiving all of his or her rights
 * to the work worldwide under copyright law, including all related
 * and neighboring rights, to the extent allowed by law. You can copy,
 * modify, distribute and perform the work, even for commercial purposes,
 * all without asking permission.
 *
 * The test apps are intended to be adapted for use in your code, which
 * may be proprietary.  So unlike the library itself, they are licensed
 * Public Domain.
 *
 * Scrapeable, proxiable OpenMetrics metrics (compatible with Prometheus)
 *
 * https://tools.ietf.org/html/draft-richih-opsawg-openmetrics-00
 *
 * This plugin provides four protocols related to openmetrics handling:
 *
 * 1) "lws-openmetrics" direct http listener so scraper can directly get metrics
 *
 * 2) "lws-openmetrics-prox-agg" metrics proxy server that scraper can connect
 *    to locally to proxy through to connected remote clients at 3)
 *
 * 3) "lws-openmetrics-prox-server" metrics proxy server that remote clients can
 *    connect to, providing a path where scrapers at 2) can get metrics from
 *    clients connected us
 *
 * 4) "lws-openmetrics-prox-client" nailed-up metrics proxy client that tries to
 *    keep up a connection to the server at 3), allowing to scraper to reach
 *    clients that have no reachable way to serve.
 *
 * These are provided like this to maximize flexibility in being able to add
 * openmetrics serving, proxying, or client->proxy to existing lws code.
 *
 * With LWS_MAX_SMP > 1, the scraper's connection at 2) and the client's at 3)
 * that it is proxied to may be on different service threads, and only a
 * connection's own thread may use lws apis on it.  The two halves' lists,
 * their partner pointers, and what one half's connection reads or frees of
 * the other's are under om_proxy_lock.  Whatever one wants done to the other
 * (ask for writeable, start the response, close) is handed to its own thread
 * with lws_wsi_handoff(), holding the lock, which keeps the other from being
 * freed meanwhile, since its close takes the lock to leave the list.  No other
 * lws api is called holding it: a connection's close holds lws locks while it
 * waits for ours.
 *
 * Openmetrics supports a "metric" at the top of its report that describes the
 * source aka "target metadata".
 *
 * Since we want to enable collection from devices that are not externally
 * reachable, we must provide a reachable server that the clients can attach to
 * and have their stats aggregated and then read by Prometheus or whatever.
 * Openmetrics says that it wants to present the aggregated stats in a flat
 * summary with only the aggregator's "target metadata" and contributor targets
 * getting their data tagged with the source
 *
 * "The above discussion is in the context of individual exposers.  An
 *  exposition from a general purpose monitoring system may contain
 *  metrics from many individual targets, and thus may expose multiple
 *  target info Metrics.  The metrics may already have had target
 *  metadata added to them as labels as part of ingestion.  The metric
 *  names MUST NOT be varied based on target metadata.  For example it
 *  would be incorrect for all metrics to end up being prefixed with
 *  staging_ even if they all originated from targets in a staging
 *  environment)."
 */

#if !defined (LWS_PLUGIN_STATIC)
#if !defined(LWS_DLL)
#define LWS_DLL
#endif
#if !defined(LWS_INTERNAL)
#define LWS_INTERNAL
#endif
#include <libwebsockets.h>
#endif
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <fcntl.h>
#if !defined(WIN32)
#include <unistd.h>
#endif
#include <assert.h>

/*
 * Cap on the memory the metrics dump we accumulate from one proxy ws client
 * may take before we drop the connection.  A real dump is a few kB.
 */
#define OM_MAX_DUMP_SIZE (1024 * 1024)

struct vhd {
	struct lws_context	*cx;
	struct lws_vhost	*vhost;

	char			ws_server_uri[128];
	char			metrics_proxy_path[128];
	char			ba_secret[128];

	const char		*proxy_side_bind_name;
	/**< name used to bind the two halves of the proxy together, must be
	 * the same name given in a pvo for both "lws-openmetrics-prox-agg"
	 * (the side local to the scraper) and "lws-openmetrics-prox-server"
	 * (the side the clients connect to)
	 */

	char			sanity[8];

	lws_dll2_owner_t	clients;

	lws_sorted_usec_list_t	sul;	     /* schedule connection retry */

	struct vhd		*bind_partner_vhd;

	struct lws		*wsi;	     /* related wsi if any */
	uint16_t		retry_count; /* count of consequetive retries */
};

struct pss {
	lws_dll2_t		list;
	char			proxy_path[64];
	struct lwsac		*ac;	/* the translated metrics, one ac per line */
	struct lwsac		*walk;	/* iterator for ac when writing */
	struct lwsac		*ac_head; /* head of the ac \p walk iterates */
	size_t			tot;	/* content-length computation */
	struct lws		*wsi;

	uint8_t			trigger; /* under om_proxy_lock: the scraper side
					  * wants us to ask the client to dump */
	uint8_t			greet:1; /* set if client needs to send proxy path */
};

#if LWS_MAX_SMP > 1
/* every proxy's halves: they are only ever briefly held */
static pthread_mutex_t om_proxy_lock = PTHREAD_MUTEX_INITIALIZER;
#define om_lock()	pthread_mutex_lock(&om_proxy_lock)
#define om_unlock()	pthread_mutex_unlock(&om_proxy_lock)
#else
#define om_lock()
#define om_unlock()
#endif

/* what one half of the proxy hands to the other's connection to do */
enum om_op {
	OM_OP_TRIGGER,	/* client side: ask the client for its dump */
	OM_OP_ISSUE,	/* scraper side: the dump is here, send it */
	OM_OP_CLOSE,	/* scraper side: the client went */
};

struct om_handoff {
	size_t			tot;	/* OM_OP_ISSUE: content-length */
	uint8_t			op;
};

#if defined(LWS_WITH_CLIENT)
static const uint32_t backoff_ms[] = { 1000, 2000, 3000, 4000, 5000 };

static const lws_retry_bo_t retry = {
	.retry_ms_table			= backoff_ms,
	.retry_ms_table_count		= LWS_ARRAY_SIZE(backoff_ms),
	.conceal_count			= LWS_ARRAY_SIZE(backoff_ms),

	.secs_since_valid_ping		= 400,  /* force PINGs after secs idle */
	.secs_since_valid_hangup	= 400, /* hangup after secs idle */

	.jitter_percent			= 0,
};

static void
omc_connect_client(lws_sorted_usec_list_t *sul)
{
	struct vhd *vhd = lws_container_of(sul, struct vhd, sul);
	struct lws_client_connect_info i;
	lws_parse_uri_t *puri;

	memset(&i, 0, sizeof(i));

	/* never the ba-secret: it is the credential the proxy admits us by */
	lwsl_notice("%s: %s %s\n", __func__, vhd->ws_server_uri,
		    vhd->metrics_proxy_path);

	puri = lws_parse_uri_create(vhd->ws_server_uri);
	if (!puri) {
		lwsl_err("%s: unable to parse uri %s\n", __func__,
			 vhd->ws_server_uri);
		return;
	}

	i.address = puri->host;
	i.port = puri->port;
	i.path = puri->path;

	i.context		= vhd->cx;
	i.origin		= i.address;
	i.host			= i.address;
	i.ssl_connection	= LCCSCF_USE_SSL;
	i.protocol		= "lws-openmetrics-prox-server"; /* public subprot */
	i.local_protocol_name	= "lws-openmetrics-prox-client";
	i.pwsi			= &vhd->wsi;
	i.retry_and_idle_policy = &retry;
	i.userdata		= vhd;
	i.vhost			= vhd->vhost;

	lwsl_notice("%s: %s %u %s\n", __func__, i.address, i.port, i.path);

	if (lws_client_connect_via_info(&i)) {
		lws_parse_uri_destroy(&puri);
		return;
	}

	lws_parse_uri_destroy(&puri);

	/*
	 * Failed... schedule a retry... we can't use the _retry_wsi()
	 * convenience wrapper api here because no valid wsi at this
	 * point.
	 */
	if (!lws_retry_sul_schedule(vhd->cx, 0, sul, &retry,
				    omc_connect_client, &vhd->retry_count))
		return;

	vhd->retry_count = 0;
	lws_retry_sul_schedule(vhd->cx, 0, sul, &retry,
			       omc_connect_client, &vhd->retry_count);
}
#endif

static void
openmetrics_san(char *nm, size_t nl)
{
	size_t m;

	/* Openmetrics has a very restricted token charset */

	for (m = 0; m < nl; m++)
		if ((nm[m] < 'A' || nm[m] > 'Z') &&
		    (nm[m] < 'a' || nm[m] > 'z') &&
		    (nm[m] < '0' || nm[m] > '9') &&
		    nm[m] != '_')
			nm[m] = '_';
}

/*
 * A histogram bucket name is a precomposed OpenMetrics label set, eg
 *
 *    hostname="warmcat.com",peer="1.2.3.4",tls=expired
 *
 * and it is emitted verbatim between the '{' and '}' of the metric line.  The
 * label *values* in it can carry remote data (eg,
 * lws_metrics_hist_bump_describe_wsi() embeds the connection's host, which a
 * hostile server can influence via the authority of a redirect Location:), so
 * without care they can carry the characters that delimit the label set and
 * corrupt the scraper's ingestion.
 *
 * Walk the label set replacing every character that could be structural -
 * a quote that is not opening or closing a value, a backslash, a brace, a
 * control character - wherever it appears.  We only substitute in place, so
 * this cannot grow the string and every legal label set passes through
 * unchanged; the only append is a repair quote if the name was truncated with
 * its closing quote missing.  That guarantees the emitted document stays
 * well-formed: nothing can escape the '{' ... '}' of its own metric line,
 * start a new line, or leave a value unterminated.
 *
 * What it cannot do is tell a *forged* label from a real one: by the time we
 * see the bucket name, an injected `a",forged="b` is already indistinguishable
 * from two labels the producer meant to emit.  Only the code that composes the
 * label set knows where a value ends, so escaping '"' and '\' in the values
 * belongs there (lws_metrics_hist_bump_describe_wsi()), not here.
 */

static void
openmetrics_san_labelset(char *ls, size_t len)
{
	int in_value = 0;
	size_t l;
	char *p;

	for (p = ls; *p; p++) {

		if (!in_value) {
			/*
			 * Structural part... a quote here can only be legal as
			 * the one opening a label value
			 */
			if (*p == '=' && p[1] == '"') {
				in_value = 1;
				p++;

				continue;
			}
		} else
			/* a quote here can only be legal as the closing one */
			if (*p == '"' && (!p[1] || p[1] == ',')) {
				in_value = 0;

				continue;
			}

		if (*p == '"' || *p == '\\' || *p == '{' || *p == '}' ||
		    (unsigned char)*p < ' ' || (unsigned char)*p == 0x7f)
			*p = '_';
	}

	if (!in_value)
		return;

	/* it was truncated inside a value... rebalance the quote */

	l = strlen(ls);
	if (l + 1 < len) {
		ls[l] = '"';
		ls[l + 1] = '\0';
	} else
		if (l)
			ls[l - 1] = '"';
}

static int
lws_metrics_om_format_agg(lws_metric_pub_t *pub, const char *nm, lws_usec_t now,
			  int gng, char *buf, size_t len)
{
	const char *_gng = gng ? "_nogo" : "_go";
	char *end = buf + len - 1, *obuf = buf;

	if (pub->flags & LWSMTFL_REPORT_ONLY_GO)
		_gng = "";

	if (!(pub->flags & LWSMTFL_REPORT_MEAN)) {
		/* only the sum is meaningful */
		if (pub->flags & LWSMTFL_REPORT_DUTY_WALLCLOCK_US) {
			buf += lws_snprintf(buf, lws_ptr_diff_size_t(end, buf),
				"%s_count %u\n"
				"%s_us_sum %llu\n"
				"%s_created %lu.%06u\n",
				nm, (unsigned int)pub->u.agg.count[gng],
				nm, (unsigned long long)pub->u.agg.sum[gng],
				nm, (unsigned long)(pub->us_first / 1000000),
				    (unsigned int)(pub->us_first % 1000000));

			return lws_ptr_diff(buf, obuf);
		}

		/* it's a monotonic ordinal, like total tx */
		buf += lws_snprintf(buf, lws_ptr_diff_size_t(end, buf),
				    "%s%s_count %u\n"
				    "%s%s_sum %llu\n",
				    nm, _gng,
				    (unsigned int)pub->u.agg.count[gng],
				    nm, _gng,
				    (unsigned long long)pub->u.agg.sum[gng]);

	} else
		buf += lws_snprintf(buf, lws_ptr_diff_size_t(end, buf),
				    "%s%s_count %u\n"
				    "%s%s_mean %llu\n",
				    nm, _gng,
				    (unsigned int)pub->u.agg.count[gng],
				    nm, _gng, (unsigned long long)
				    (pub->u.agg.count[gng] ?
						pub->u.agg.sum[gng] /
						pub->u.agg.count[gng] : 0));

	return lws_ptr_diff(buf, obuf);
}

static int
lws_metrics_om_ac_stash(struct pss *pss, const char *buf, size_t len)
{
	char *q;

	q = lwsac_use(&pss->ac, LWS_PRE + len + 2, LWS_PRE + len + 2);
	if (!q) {
		lwsac_free(&pss->ac);

		return -1;
	}
	q[LWS_PRE] = (char)((len >> 8) & 0xff);
	q[LWS_PRE + 1] = (char)(len & 0xff);
	memcpy(q + LWS_PRE + 2, buf, len);
	pss->tot += len;

	return 0;
}

/*
 * We have to do the ac listing at this level, because there can be too large
 * a number to metrics tags to iterate that can fit in a reasonable buffer.
 */

static int
lws_metrics_om_format(struct pss *pss, lws_metric_pub_t *pub, const char *nm)
{
	char buf[1200], *p = buf, *end = buf + sizeof(buf) - 1, tmp[512];
	lws_usec_t t = lws_now_usecs();

	if (pub->flags & LWSMTFL_REPORT_HIST) {
		lws_metric_bucket_t *buck = pub->u.hist.head;

		p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
				  "%s_count %llu\n",
				  nm, (unsigned long long)
				  pub->u.hist.total_count);

		while (buck) {
			lws_strncpy(tmp, lws_metric_bucket_name(buck),
				    sizeof(tmp));
			openmetrics_san_labelset(tmp, sizeof(tmp));

			p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
					  "%s{%s} %llu\n", nm, tmp,
					  (unsigned long long)buck->count);

			lws_metrics_om_ac_stash(pss, buf,
						lws_ptr_diff_size_t(p, buf));
			p = buf;

			buck = buck->next;
		}

		goto happy;
	}

	if (!pub->u.agg.count[METRES_GO] && !pub->u.agg.count[METRES_NOGO])
		return 0;

	if (pub->u.agg.count[METRES_GO])
		p += lws_metrics_om_format_agg(pub, nm, t, METRES_GO, p,
					       lws_ptr_diff_size_t(end, p));

	if (!(pub->flags & LWSMTFL_REPORT_ONLY_GO) &&
	    pub->u.agg.count[METRES_NOGO])
		p += lws_metrics_om_format_agg(pub, nm, t, METRES_NOGO, p,
					       lws_ptr_diff_size_t(end, p));

	if (pub->flags & LWSMTFL_REPORT_MEAN)
		p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
				  "%s_min %llu\n"
				  "%s_max %llu\n",
				  nm, (unsigned long long)pub->u.agg.min,
				  nm, (unsigned long long)pub->u.agg.max);

happy:
	return lws_metrics_om_ac_stash(pss, buf, lws_ptr_diff_size_t(p, buf));
}

static int
append_om_metric(lws_metric_pub_t *pub, void *user)
{
	struct pss *pss = (struct pss *)user;
	char nm[64];
	size_t nl;

	/*
	 * Convert lws_metrics to openmetrics metrics data, stashing into an
	 * lwsac without backfill.  Since it's not backfilling, use areas are in
	 * linear sequence simplifying walking them.  Limiting the lwsac alloc
	 * to less than a typical mtu means we can write one per write
	 * efficiently
	 */

	lws_strncpy(nm, pub->name, sizeof(nm));
	nl = strlen(nm);

	openmetrics_san(nm, nl);

	return lws_metrics_om_format(pss, pub, nm);
}

#if defined(__linux__)
static int
grabfile(const char *fi, char *buf, size_t len)
{
	int n, fd = lws_open(fi, LWS_O_RDONLY);

	buf[0] = '\0';
	if (fd < 0)
		return -1;

	n = (int)read(fd, buf, len - 1);
	close(fd);
	if (n < 0) {
		buf[0] = '\0';
		return -1;
	}

	buf[n] = '\0';
	if (n > 0 && buf[n - 1] == '\n')
		buf[--n] = '\0';

	return n;
}
#endif

/*
 * Let's pregenerate the output into an lwsac all at once and
 * then spool it back to the peer afterwards
 *
 * - there's not going to be that much of it (a few kB)
 * - we then know the content-length for the headers
 * - it's stretchy to arbitrary numbers of metrics
 * - lwsac block list provides the per-metric structure to
 *   hold the data in a way we can walk to write it simply
 */

int
ome_prepare(struct lws_context *ctx, struct pss *pss)
{
	char buf[1224], *start = buf + LWS_PRE, *p = start,
	     *end = buf + sizeof(buf) - 1;
	char hn[64];

	/*
	 * A pss can be reused for more than one dump (an h1 keep-alive scrape,
	 * or a proxy client asked to dump again); start from a clean lwsac so
	 * we cannot append to, or walk, a previous one
	 */
	lwsac_free(&pss->ac);
	pss->walk = NULL;
	pss->ac_head = NULL;
	pss->tot = 0;

	/*
	 * Target metadata
	 */

	hn[0] = '\0';
	gethostname(hn, sizeof(hn) - 1);
	p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
			  "# TYPE target info\n"
			  "# HELP target Target metadata\n"
			  "target_info{hostname=\"%s\"", hn);

#if defined(__linux__)
	if (grabfile("/proc/self/cmdline", hn, sizeof(hn)))
		p += lws_snprintf((char *)p, lws_ptr_diff_size_t(end, p),
				  ",cmdline=\"%s\"", hn);
#endif

	p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "} 1\n");

	if (lws_metrics_om_ac_stash(pss, (const char *)buf + LWS_PRE,
				    lws_ptr_diff_size_t(p, buf + LWS_PRE)))
		return 1;

	/* lws version */

	p = start;
	p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
			  "# TYPE lws_info info\n"
			  "# HELP lws_info Version of lws producing this\n"
			  "lws_info{version=\"%s\"} 1\n", LWS_BUILD_HASH);
	if (lws_metrics_om_ac_stash(pss, (const char *)buf + LWS_PRE,
				    lws_ptr_diff_size_t(p, buf + LWS_PRE)))
		return 1;

	/* system scalars */

#if defined(__linux__)
	if (grabfile("/proc/loadavg", hn, sizeof(hn))) {
		const char *sp = strchr(hn, ' ');
		if (sp) {
			p = start;
			p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
					  "load_1m %.*s\n",
					  lws_ptr_diff(sp, hn), hn);
			if (lws_metrics_om_ac_stash(pss,
						    (char *)buf + LWS_PRE,
						    lws_ptr_diff_size_t(p,
								start)))
				return 1;
		}
	}
#endif

	if (lws_metrics_foreach(ctx, pss, append_om_metric))
		return 1;

	p = start;
	p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
			  "# EOF\n");
	if (lws_metrics_om_ac_stash(pss, (char *)buf + LWS_PRE,
				    lws_ptr_diff_size_t(p, buf + LWS_PRE)))
		return 1;

	pss->walk = pss->ac;
	pss->ac_head = pss->ac;

	return 0;
}

#if defined(LWS_WITH_SERVER)

/* 1) direct http export for scraper */

static int
callback_lws_openmetrics_export(struct lws *wsi,
				enum lws_callback_reasons reason,
				void *user, void *in, size_t len)
{
	unsigned char buf[1224], *start = buf + LWS_PRE, *p = start,
		      *end = buf + sizeof(buf) - 1, *ip;
	struct lws_context *cx = lws_get_context(wsi);
	struct pss *pss = (struct pss *)user;
	unsigned int m, wm;

	switch (reason) {
	case LWS_CALLBACK_HTTP:

		if (ome_prepare(cx, pss))
			return 1;

		p = start;
		if (lws_add_http_common_headers(wsi, HTTP_STATUS_OK,
						"application/openmetrics-text; "
						"version=1.0.0; charset=utf-8",
						pss->tot, &p, end) ||
		    lws_finalize_write_http_header(wsi, start, &p, end))
			return 1;

		lws_callback_on_writable(wsi);

		return 0;

	case LWS_CALLBACK_CLOSED_HTTP:
	case LWS_CALLBACK_HTTP_DROP_PROTOCOL:
		/*
		 * On an h1 keep-alive connection, the end of the transaction
		 * rebinds the wsi to protocols[0] and frees our pss on the way,
		 * so CLOSED_HTTP is delivered to that protocol and never to us.
		 * DROP_PROTOCOL is the last callback we see holding our own
		 * pss, so it is the backstop that stops a scraper leaking the
		 * whole metrics lwsac on every request of a keep-alive session.
		 */
		if (!pss)
			break;
		lwsac_free(&pss->ac);
		pss->walk = NULL;
		pss->ac_head = NULL;
		break;

	case LWS_CALLBACK_HTTP_WRITEABLE:
		if (!pss->walk)
			return 0;

		do {
			ip = (uint8_t *)pss->walk +
				lwsac_sizeof(pss->walk == pss->ac_head) + LWS_PRE;
			m = (unsigned int)((ip[0] << 8) | ip[1]);

			/* coverity */
			if (m > lwsac_get_tail_pos(pss->walk) -
				lwsac_sizeof(pss->walk == pss->ac_head))
				return -1;

			if (lws_ptr_diff_size_t(end, p) < m)
				break;

			memcpy(p, ip + 2, m);
			p += m;

			pss->walk = lwsac_get_next(pss->walk);
		} while (pss->walk);

		if (!lws_ptr_diff_size_t(p, start)) {
			lwsl_err("%s: stuck\n", __func__);
			return -1;
		}

		wm = pss->walk ? LWS_WRITE_HTTP : LWS_WRITE_HTTP_FINAL;

		if (lws_write(wsi, start, lws_ptr_diff_size_t(p, start),
			      (enum lws_write_protocol)wm) < 0)
			return 1;

		if (!pss->walk) {
			/*
			 * Free at the end of the *transaction*, not the end of
			 * the connection: an h1 keep-alive scrape ends the
			 * transaction, drops our protocol and frees the pss,
			 * so waiting for CLOSED_HTTP leaks the whole lwsac
			 * once per request
			 */
			lwsac_free(&pss->ac);
			pss->ac_head = NULL;

			if (lws_http_transaction_completed(wsi))
				return -1;
		} else
			lws_callback_on_writable(wsi);

		return 0;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

/* call holding om_proxy_lock */
static struct pss *
omc_lws_om_get_other_side_pss_client(struct vhd *vhd, struct pss *pss)
{
	/*
	 * Search through our partner's clients list looking for one with the
	 * same proxy path.
	 *
	 * The two halves of the proxy live on separate vhosts and are bound to
	 * each other by a pvo name; either half can be missing entirely (an
	 * asymmetric config), or can go away later (a vhost destroy / lwsws
	 * config reload).  Every caller is on a peer-driven path, so we must
	 * tolerate having no partner rather than walking a NULL or freed
	 * dll2 owner.
	 */

	if (!vhd || !vhd->bind_partner_vhd)
		return NULL;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			lws_dll2_get_head(&vhd->bind_partner_vhd->clients)) {
		struct pss *apss = lws_container_of(d, struct pss, list);

		if (!strcmp(pss->proxy_path, apss->proxy_path))
			return apss;

	} lws_end_foreach_dll(d);

	return NULL;
}

/*
 * Both halves look for their partner vhd when they are instantiated, since
 * either may be first, and forget it when they go
 */
static void
omc_lws_om_bind(struct vhd *vhd, struct vhd *partner)
{
	om_lock(); /* +++++++++++++++++++++++++++++++++++++++++++++ om lock */
	vhd->bind_partner_vhd = partner;
	if (partner)
		partner->bind_partner_vhd = vhd;
	om_unlock(); /* --------------------------------------------- om lock */
}

static void
omc_lws_om_unbind(struct vhd *vhd)
{
	om_lock(); /* +++++++++++++++++++++++++++++++++++++++++++++ om lock */
	if (vhd->bind_partner_vhd) {
		vhd->bind_partner_vhd->bind_partner_vhd = NULL;
		vhd->bind_partner_vhd = NULL;
	}
	om_unlock(); /* --------------------------------------------- om lock */
}

/*
 * On the connection's own thread: do what the other half's connection asked
 * for.  It is only called while the connection is up.
 */
static void
omc_lws_om_op_cb(struct lws *wsi, void *buf, size_t len)
{
	unsigned char hb[LWS_PRE + 512], *start = hb + LWS_PRE, *p = start,
		      *end = hb + sizeof(hb) - 1;
	struct vhd *vhd = (struct vhd *)lws_protocol_vh_priv_get(
				lws_get_vhost(wsi), lws_get_protocol(wsi));
	struct pss *pss = (struct pss *)lws_wsi_user(wsi), *partner_pss;
	struct om_handoff h;
	int have;

	if (len != sizeof(h) || !pss)
		return;
	memcpy(&h, buf, sizeof(h));

	switch (h.op) {
	case OM_OP_TRIGGER:
		/* it set our trigger, under the lock */
		lws_callback_on_writable(wsi);
		break;

	case OM_OP_CLOSE:
		lws_wsi_close(wsi, LWS_TO_KILL_ASYNC);
		break;

	case OM_OP_ISSUE:
		/* we walk the client's dump, if it is still there */
		om_lock(); /* +++++++++++++++++++++++++++++++++++++ om lock */
		partner_pss = omc_lws_om_get_other_side_pss_client(vhd, pss);
		if (partner_pss && partner_pss->ac) {
			pss->walk = partner_pss->ac;
			pss->ac_head = partner_pss->ac;
		}
		have = !!pss->walk;
		om_unlock(); /* ------------------------------------- om lock */

		if (!have ||
		    lws_add_http_common_headers(wsi, HTTP_STATUS_OK,
						"application/openmetrics-text; "
						"version=1.0.0; charset=utf-8",
						h.tot, &p, end) ||
		    lws_finalize_write_http_header(wsi, start, &p, end)) {
			lws_wsi_close(wsi, LWS_TO_KILL_ASYNC);
			break;
		}

		lws_callback_on_writable(wsi);
		break;
	}
}

/* call holding om_proxy_lock, which keeps pss from being freed meanwhile */
static int
__omc_lws_om_hand(struct pss *pss, enum om_op op, size_t tot)
{
	struct om_handoff h;

	memset(&h, 0, sizeof(h));
	h.op = (uint8_t)op;
	h.tot = tot;

	if (!lws_wsi_handoff(pss->wsi, omc_lws_om_op_cb, &h, sizeof(h)))
		return 0;

	lwsl_warn("%s: unable to hand op %d to %s\n", __func__, (int)op,
		  lws_wsi_tag(pss->wsi));

	return 1;
}

/* 2) "lws-openmetrics-prox-agg": http server export via proxy to connected clients */

static int
callback_lws_openmetrics_prox_agg(struct lws *wsi,
				  enum lws_callback_reasons reason,
				  void *user, void *in, size_t len)
{
	unsigned char buf[1224], *start = buf + LWS_PRE, *p = start,
		      *end = buf + sizeof(buf) - 1, *ip;
	struct vhd *vhd = (struct vhd *)lws_protocol_vh_priv_get(
				lws_get_vhost(wsi), lws_get_protocol(wsi));
	struct lws_context *cx = lws_get_context(wsi);
	struct pss *pss = (struct pss *)user, *partner_pss;
	struct vhd *partner;
	unsigned int m, wm;
	int done;

	switch (reason) {

	case LWS_CALLBACK_PROTOCOL_INIT:
		if (lws_cmdline_option_cx(lws_get_context(wsi), "--lws-stub"))
			return 0;

		if (!in)
			return 0;
		lwsl_notice("%s: PROTOCOL_INIT on %s\n", __func__, lws_vh_tag(lws_get_vhost(wsi)));
		/*
		 * We get told what to do when we are bound to the vhost
		 */
		vhd = lws_protocol_vh_priv_zalloc(lws_get_vhost(wsi),
				lws_get_protocol(wsi), sizeof(struct vhd));
		if (!vhd) {
			lwsl_err("%s: vhd alloc failed\n", __func__);
			return 0;
		}

		vhd->cx = cx;

		/*
		 * Try to bind to the counterpart server in the proxy, binding
		 * to the right one by having a common bind name set in a pvo.
		 * We don't know who will get instantiated last, so both parts
		 * try to bind if not already bound
		 */

		if (!lws_pvo_get_str(in, "proxy-side-bind-name",
				     &vhd->proxy_side_bind_name)) {
			/*
			 * Attempt to find the vhd that belongs to a vhost
			 * that has instantiated protocol
			 * "lws-openmetrics-prox-server", and has set pvo
			 * "proxy-side-bind-name" on it to whatever our
			 * vhd->proxy_side_bind_name was also set to.
			 *
			 * If found, inform the two sides of the same proxy
			 * what their partner vhd is
			 */
			lws_strncpy(vhd->sanity, "isagg", sizeof(vhd->sanity));
			partner = lws_vhd_find_by_pvo(cx,
						"lws-openmetrics-prox-server",
						"proxy-side-bind-name",
						vhd->proxy_side_bind_name);
			if (partner) {
				assert(!strcmp(partner->sanity, "isws"));
				lwsl_notice("%s: proxy binding OK\n", __func__);
				omc_lws_om_bind(vhd, partner);
			}
		} else {
			if (in)
				lwsl_vhost_warn(lws_get_vhost(wsi), "%s: proxy-side-bind-name required\n", __func__);
			return 0;
		}

		break;

	case LWS_CALLBACK_PROTOCOL_DESTROY:
		if (!vhd)
			break;
		lws_sul_cancel(&vhd->sul);
		/*
		 * Our vhd is about to be freed with its vhost; if the other
		 * half of the proxy outlives us it must not keep walking our
		 * clients list
		 */
		omc_lws_om_unbind(vhd);
		break;

	case LWS_CALLBACK_HTTP:

		/*
		 * The scraper has connected to us, the local side of the proxy,
		 * we need to match what it wants to
		 */

		if (!vhd || !in)
			return 0;

		om_lock(); /* +++++++++++++++++++++++++++++++++++++ om lock */

		if (!vhd->bind_partner_vhd || lws_dll2_owner(&pss->list)) {
			if (lws_dll2_owner(&pss->list))
				lwsl_warn("%s: double HTTP?\n", __func__);
			goto agg_unlock;
		}

		lws_strnncpy(pss->proxy_path, (const char *)in, len,
			     sizeof(pss->proxy_path));
		pss->wsi = wsi;

		lws_start_foreach_dll(struct lws_dll2 *, d,
				      lws_dll2_get_head(&vhd->bind_partner_vhd->clients)) {
			struct pss *apss = lws_container_of(d, struct pss, list);

			if (!strcmp(pss->proxy_path, apss->proxy_path)) {
				/* he's on his own thread */
				apss->trigger = 1;
				__omc_lws_om_hand(apss, OM_OP_TRIGGER, 0);

				/* let's add him on the http server vhd list */

				lws_dll2_add_tail(&pss->list, &vhd->clients);
				break;
			}

		} lws_end_foreach_dll(d);

agg_unlock:
		om_unlock(); /* ------------------------------------- om lock */

		return 0;

	case LWS_CALLBACK_CLOSED_HTTP:
	case LWS_CALLBACK_HTTP_DROP_PROTOCOL:
		if (!pss)
			break;
		om_lock(); /* +++++++++++++++++++++++++++++++++++++ om lock */
		lws_dll2_remove(&pss->list);
		pss->walk = NULL;
		pss->ac_head = NULL;
		om_unlock(); /* ------------------------------------- om lock */
		lwsac_free(&pss->ac);
		break;

	case LWS_CALLBACK_HTTP_WRITEABLE:

		/*
		 * We copy out of the client side's dump, which it frees under
		 * the lock, and only write after we let go of it
		 */

		om_lock(); /* +++++++++++++++++++++++++++++++++++++ om lock */

		if (!pss->walk) {
			om_unlock(); /* ----------------------------- om lock */
			return 0;
		}

		/* locate the wss side if it's still around */

		partner_pss = omc_lws_om_get_other_side_pss_client(vhd, pss);
		if (!partner_pss)
			goto agg_bail;

		do {
			/*
			 * ac_head is the lwsac head the producer handed us, so
			 * the "is this the first chunk" test cannot be fooled
			 * into being computed against a different pss's lwsac
			 */
			ip = (uint8_t *)pss->walk +
				lwsac_sizeof(pss->walk == pss->ac_head) + LWS_PRE;
			m = (unsigned int)((ip[0] << 8) | ip[1]);

			/* coverity */
			if (m > lwsac_get_tail_pos(pss->walk) -
				lwsac_sizeof(pss->walk == pss->ac_head))
				goto agg_bail;

			if (lws_ptr_diff_size_t(end, p) < m)
				break;

			memcpy(p, ip + 2, m);
			p += m;

			pss->walk = lwsac_get_next(pss->walk);
		} while (pss->walk);

		if (!lws_ptr_diff_size_t(p, start)) {
			lwsl_err("%s: stuck\n", __func__);
			goto agg_bail;
		}

		done = !pss->walk;
		if (done) {
			/* we have it all: the client side's dump is done with */
			lws_dll2_remove(&pss->list);
			partner_pss->walk = NULL;
			partner_pss->ac_head = NULL;
			lwsac_free(&partner_pss->ac);
			pss->ac_head = NULL;
		}

		om_unlock(); /* ------------------------------------- om lock */

		wm = done ? LWS_WRITE_HTTP_FINAL : LWS_WRITE_HTTP;

		if (lws_write(wsi, start, lws_ptr_diff_size_t(p, start),
			      (enum lws_write_protocol)wm) < 0)
			return 1;

		if (done) {
			lwsl_info("%s: whole msg proxied to scraper\n", __func__);
//			if (lws_http_transaction_completed(wsi))
			return -1;
		}

		lws_callback_on_writable(wsi);

		return 0;

agg_bail:
		om_unlock(); /* ------------------------------------- om lock */

		return -1;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

/* 3) "lws-openmetrics-prox-server": ws server side of metrics proxy, for
 *    ws clients to connect to */

static int
callback_lws_openmetrics_prox_server(struct lws *wsi,
				     enum lws_callback_reasons reason,
				     void *user, void *in, size_t len)
{
	unsigned char buf[LWS_PRE + 8], *start = buf + LWS_PRE;
	struct vhd *vhd = (struct vhd *)lws_protocol_vh_priv_get(
				lws_get_vhost(wsi), lws_get_protocol(wsi));
	struct lws_context *cx = lws_get_context(wsi);
	struct pss *pss = (struct pss *)user, *partner_pss;
	struct vhd *partner;
	int trig;

	switch (reason) {

	case LWS_CALLBACK_PROTOCOL_INIT:
		if (lws_cmdline_option_cx(lws_get_context(wsi), "--lws-stub"))
			return 0;
		/*
		 * We get told what to do when we are bound to the vhost
		 */

		if (!in)
			return 0;

		lwsl_notice("%s: PROTOCOL_INIT on %s\n", __func__, lws_vh_tag(lws_get_vhost(wsi)));

		vhd = lws_protocol_vh_priv_zalloc(lws_get_vhost(wsi),
				lws_get_protocol(wsi), sizeof(struct vhd));
		if (!vhd) {
			lwsl_err("%s: vhd alloc failed\n", __func__);
			return 0;
		}

		vhd->cx = cx;

		/*
		 * Try to bind to the counterpart server in the proxy, binding
		 * to the right one by having a common bind name set in a pvo.
		 * We don't know who will get instantiated last, so both parts
		 * try to bind if not already bound
		 */

		if (!lws_pvo_get_str(in, "proxy-side-bind-name",
				     &vhd->proxy_side_bind_name)) {
			/*
			 * Attempt to find the vhd that belongs to a vhost
			 * that has instantiated protocol
			 * "lws-openmetrics-prox-server", and has set pvo
			 * "proxy-side-bind-name" on it to whatever our
			 * vhd->proxy_side_bind_name was also set to.
			 *
			 * If found, inform the two sides of the same proxy
			 * what their partner vhd is
			 */
			lws_strncpy(vhd->sanity, "isws", sizeof(vhd->sanity));
			partner = lws_vhd_find_by_pvo(cx,
						"lws-openmetrics-prox-agg",
						"proxy-side-bind-name",
						vhd->proxy_side_bind_name);
			if (partner) {
				assert(!strcmp(partner->sanity, "isagg"));
				lwsl_notice("%s: proxy binding OK\n", __func__);
				omc_lws_om_bind(vhd, partner);
			}
		} else {
			if (in)
				lwsl_vhost_warn(lws_get_vhost(wsi), "%s: proxy-side-bind-name required\n", __func__);
			return 0;
		}

		break;

	case LWS_CALLBACK_PROTOCOL_DESTROY:
		if (!vhd)
			break;
		/*
		 * Our vhd is about to be freed with its vhost; if the other
		 * half of the proxy outlives us it must not keep walking our
		 * clients list
		 */
		omc_lws_om_unbind(vhd);
		break;

	case LWS_CALLBACK_ESTABLISHED:
		/*
		 * a client has joined... we need to add his pss to our list
		 * of live, joined clients
		 */

		if (!vhd || !pss)
			return -1;

		/* mark us as waiting for the reference name from the client */
		pss->greet = 1;
		pss->wsi = wsi;
		lws_validity_confirmed(wsi);

		return 0;

	case LWS_CALLBACK_CLOSED:
		/*
		 * a client has parted
		 */
		if (!pss)
			break;

		om_lock(); /* +++++++++++++++++++++++++++++++++++++ om lock */

		lws_dll2_remove(&pss->list);
		if (vhd)
			lwsl_warn("%s: client %s left (%u)\n", __func__,
				  pss->proxy_path,
				  (unsigned int)lws_dll2_count(&vhd->clients));

		/*
		 * The scraper side walks *our* lwsac, so it has to stop before
		 * we free it, even though its close is asynchronous
		 */
		partner_pss = omc_lws_om_get_other_side_pss_client(vhd, pss);
		if (partner_pss) {
			partner_pss->walk = NULL;
			partner_pss->ac_head = NULL;
			__omc_lws_om_hand(partner_pss, OM_OP_CLOSE, 0);
		}

		lwsac_free(&pss->ac);
		pss->walk = NULL;
		pss->ac_head = NULL;

		om_unlock(); /* ------------------------------------- om lock */
		break;

	case LWS_CALLBACK_RECEIVE:
		if (!vhd || !pss || !in)
			return -1;

		if (pss->greet) {
			pss->greet = 0;
			lws_strnncpy(pss->proxy_path, (const char *)in, len,
				     sizeof(pss->proxy_path));

			if (!pss->proxy_path[0]) {
				lwsl_warn("%s: empty greet rejected\n",
					  __func__);

				return -1;
			}

			/*
			 * The greet is the client's entire identity at the
			 * proxy.  If we let a second client claim a path that
			 * is already joined, a scrape for that path can be
			 * answered by either of them, ie a joining client can
			 * forge another device's metrics.
			 */

			om_lock(); /* +++++++++++++++++++++++++++++ om lock */
			lws_start_foreach_dll(struct lws_dll2 *, d,
					      lws_dll2_get_head(&vhd->clients)) {
				struct pss *apss = lws_container_of(d,
							struct pss, list);

				if (!strcmp(pss->proxy_path, apss->proxy_path)) {
					om_unlock(); /* ------------- om lock */
					lwsl_warn("%s: greet '%s' already "
						  "taken\n", __func__,
						  pss->proxy_path);

					return -1;
				}
			} lws_end_foreach_dll(d);

			/*
			 * we need to add his pss to our list of configured,
			 * live, joined clients
			 */
			lws_dll2_add_tail(&pss->list, &vhd->clients);
			om_unlock(); /* ----------------------------- om lock */

			lws_validity_confirmed(wsi);
			lwsl_notice("%s: received greet '%s'\n", __func__,
				    pss->proxy_path);
			return 0;
		}

		/*
		 * He's sending us his results... let's collect chunks into the
		 * pss lwsac before worrying about anything else.  The scraper
		 * side reads and frees it, under the lock.
		 */

		om_lock(); /* +++++++++++++++++++++++++++++++++++++ om lock */

		if (lws_is_first_fragment(wsi)) {
			struct pss *ppss;

			/*
			 * A dump the scraper never drained is still sitting in
			 * our lwsac; appending to it would both grow without
			 * bound across messages and desync the content-length
			 * the scraper side declares from what it writes.  Drop
			 * it, first making sure the scraper side is not left
			 * walking the chunks we are about to free.
			 */

			ppss = omc_lws_om_get_other_side_pss_client(vhd, pss);
			if (ppss && ppss->ac_head == pss->ac) {
				ppss->walk = NULL;
				ppss->ac_head = NULL;
			}

			lwsac_free(&pss->ac);
			pss->walk = NULL;
			pss->ac_head = NULL;
			pss->tot = 0;
		}

		/*
		 * An empty fragment carries nothing, and our client never
		 * sends one; there is nothing to stash, unless it is the
		 * whole message, which the scraper still has to be sent
		 */

		if (len || (lws_is_final_fragment(wsi) && !pss->ac)) {

			/*
			 * A ws message may legally be enormous, and the client
			 * may simply never send the final fragment; cap what
			 * one client can make us hold.  Each fragment is
			 * stashed in a chunk of its own, so the cap is on what
			 * the chunks take, not only on their payload, or many
			 * tiny fragments cost us far more than they count.
			 */

			if (lwsac_total_alloc(pss->ac) + lwsac_sizeof(!pss->ac) +
					LWS_PRE + 2 + len > OM_MAX_DUMP_SIZE) {
				om_unlock(); /* --------------------- om lock */
				lwsl_warn("%s: client '%s' exceeded dump cap\n",
					  __func__, pss->proxy_path);

				return -1;
			}

			if (lws_metrics_om_ac_stash(pss, (const char *)in, len)) {
				pss->walk = NULL;
				pss->ac_head = NULL;
				om_unlock(); /* --------------------- om lock */

				return -1;
			}
		}

		if (lws_is_final_fragment(wsi)) {
			lwsl_info("%s: ws side received complete msg\n",
					__func__);

			/* the lwsac is complete */
			pss->walk = pss->ac;
			pss->ac_head = pss->ac;
			partner_pss = omc_lws_om_get_other_side_pss_client(vhd, pss);
			if (!partner_pss) {
				om_unlock(); /* --------------------- om lock */
				lwsl_notice("%s: no partner A\n", __func__);
				return -1;
			}

			/*
			 * indicate to scraper side we want to issue now: it
			 * starts its response on its own thread
			 */

			if (__omc_lws_om_hand(partner_pss, OM_OP_ISSUE,
					      pss->tot)) {
				om_unlock(); /* --------------------- om lock */
				return -1;
			}
		}

		om_unlock(); /* ------------------------------------- om lock */

		return 0;

	case LWS_CALLBACK_SERVER_WRITEABLE:
		om_lock(); /* +++++++++++++++++++++++++++++++++++++ om lock */
		trig = pss->trigger;
		pss->trigger = 0;
		om_unlock(); /* ------------------------------------- om lock */

		if (!trig)
			return 0;

		lwsl_info("%s: sending trigger to client\n", __func__);

		*start = 'x';
		if (lws_write(wsi, start, 1,
			      (enum lws_write_protocol)LWS_WRITE_TEXT) < 0)
			return 1;

		lws_validity_confirmed(wsi);

		return 0;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}
#endif

#if defined(LWS_WITH_CLIENT) && defined(LWS_ROLE_WS)

/* 4) ws client that keeps wss connection up to metrics proxy ws server */

static int
callback_lws_openmetrics_prox_client(struct lws *wsi,
				     enum lws_callback_reasons reason,
				     void *user, void *in, size_t len)
{
	unsigned char buf[1224], *start = buf + LWS_PRE, *p = start,
		      *end = buf + sizeof(buf) - 1, *ip;
	struct vhd *vhd = (struct vhd *)lws_protocol_vh_priv_get(
				lws_get_vhost(wsi), lws_get_protocol(wsi));
	struct lws_context *cx = lws_get_context(wsi);
	struct pss *pss = (struct pss *)user;
	enum lws_write_protocol wm;
	unsigned int m;
	const char *cp;
	char first;

	switch (reason) {

	case LWS_CALLBACK_PROTOCOL_INIT:
		if (lws_cmdline_option_cx(lws_get_context(wsi), "--lws-stub"))
			return 0;

		if (!in)
			return 0;

		lwsl_notice("%s: PROTOCOL_INIT on %s\n", __func__,
					lws_vh_tag(lws_get_vhost(wsi)));


		/*
		 * We get told what to do when we are bound to the vhost
		 */
		vhd = lws_protocol_vh_priv_zalloc(lws_get_vhost(wsi),
				lws_get_protocol(wsi), sizeof(struct vhd));
		if (!vhd)
			return 0;

		vhd->cx = cx;
		vhd->vhost = lws_get_vhost(wsi);

		/* the proxy server uri */

		if (lws_pvo_get_str(in, "ws-server-uri", &cp) || !cp) {
			lwsl_warn("%s: ws-server-uri pvo required\n", __func__);

			return 0;
		}
		lws_strncpy(vhd->ws_server_uri, cp, sizeof(vhd->ws_server_uri));

		/* how we should be referenced at the proxy */

		if (lws_pvo_get_str(in, "metrics-proxy-path", &cp)) {
			lwsl_err("%s: metrics-proxy-path pvo required\n", __func__);

			return 1;
		}
		lws_strncpy(vhd->metrics_proxy_path, cp, sizeof(vhd->metrics_proxy_path));

		/* the shared secret to authenticate us as allowed to join */

		if (lws_pvo_get_str(in, "ba-secret", &cp)) {
			lwsl_err("%s: ba-secret pvo required\n", __func__);

			return 1;
		}
		lws_strncpy(vhd->ba_secret, cp, sizeof(vhd->ba_secret));

		lwsl_notice("%s: scheduling connect %s %s\n", __func__,
				vhd->ws_server_uri, vhd->metrics_proxy_path);

		lws_validity_confirmed(wsi);
		lws_sul_schedule(cx, 0, &vhd->sul, omc_connect_client, 1);
		break;

	case LWS_CALLBACK_PROTOCOL_DESTROY:
		if (vhd)
			lws_sul_cancel(&vhd->sul);
		break;

	case LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER:
	{
		unsigned char **pp = (unsigned char **)in, *pend = (*pp) + len;
		char b[128];

		/* authorize ourselves to the metrics proxy using basic auth */

		if (lws_http_basic_auth_gen("metricsclient", vhd->ba_secret,
					    b, sizeof(b)))
			break;

		if (lws_add_http_header_by_token(wsi,
						 WSI_TOKEN_HTTP_AUTHORIZATION,
						 (unsigned char *)b,
						 (int)strlen(b), pp, pend))
			return -1;

		break;
	}

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_err("CLIENT_CONNECTION_ERROR: %s\n",
			 in ? (char *)in : "(null)");
		goto do_retry;

	case LWS_CALLBACK_CLIENT_ESTABLISHED:
		lwsl_warn("%s: connected to ws metrics agg server\n", __func__);
		pss->greet = 1;
		lws_callback_on_writable(wsi);
		lws_validity_confirmed(wsi);
		return 0;

	case LWS_CALLBACK_CLIENT_CLOSED:
		lwsl_notice("%s: client closed\n", __func__);
		lwsac_free(&pss->ac);
		pss->walk = NULL;
		pss->ac_head = NULL;
		goto do_retry;

	case LWS_CALLBACK_CLIENT_RECEIVE:
		/*
		 * Proxy serverside sends us something to trigger us to create
		 * our metrics message and send it back over the ws link
		 */
		if (ome_prepare(cx, pss))
			return -1;
		lws_callback_on_writable(wsi);
		lwsl_info("%s: dump requested\n", __func__);
		break;

	case LWS_CALLBACK_CLIENT_WRITEABLE:
		if (pss->greet) {
			/*
			 * At first after establishing the we link, we send a
			 * message indicating to the metrics proxy how we
			 * should be referred to by the scraper to particularly
			 * select to talk to us
			 */
			lwsl_info("%s: sending greet '%s'\n", __func__,
					vhd->metrics_proxy_path);
			lws_strncpy((char *)start, vhd->metrics_proxy_path,
					sizeof(buf) - LWS_PRE);
			if (lws_write(wsi, start,
				      strlen(vhd->metrics_proxy_path),
				      LWS_WRITE_TEXT) < 0)
				return 1;

			lws_validity_confirmed(wsi);

			pss->greet = 0;
			return 0;
		}

		if (!pss->walk)
			return 0;

		/*
		 * We send the metrics dump in a single logical ws message,
		 * using ws fragmentation to split it around 1 mtu boundary
		 * and keep coming back until it's finished
		 */

		first = pss->walk == pss->ac_head;

		do {
			ip = (uint8_t *)pss->walk +
				lwsac_sizeof(pss->walk == pss->ac_head) + LWS_PRE;
			m = (unsigned int)((ip[0] << 8) | ip[1]);

			/* coverity */
			if (m > lwsac_get_tail_pos(pss->walk) -
				lwsac_sizeof(pss->walk == pss->ac_head)) {
				lwsl_err("%s: size blow\n", __func__);
				return -1;
			}

			if (lws_ptr_diff_size_t(end, p) < m)
				break;

			memcpy(p, ip + 2, m);
			p += m;

			pss->walk = lwsac_get_next(pss->walk);
		} while (pss->walk);

		if (!lws_ptr_diff_size_t(p, start)) {
			lwsl_err("%s: stuck\n", __func__);
			return -1;
		}

		wm = lws_write_ws_flags(LWS_WRITE_TEXT, first, !pss->walk);

		if (lws_write(wsi, start, lws_ptr_diff_size_t(p, start), wm) < 0) {
			lwsl_notice("%s: write fail\n", __func__);
			return 1;
		}

		lws_validity_confirmed(wsi);
		lwsl_info("%s: forwarded %d\n", __func__, lws_ptr_diff(p, start));

		if (!pss->walk) {
			lwsl_info("%s: dump send completed\n", __func__);
			lwsac_free(&pss->ac);
			pss->ac_head = NULL;
		} else
			lws_callback_on_writable(wsi);

		return 0;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);

do_retry:
	if (!lws_retry_sul_schedule(cx, 0, &vhd->sul, &retry,
				    omc_connect_client, &vhd->retry_count))
		return 0;

	vhd->retry_count = 0;
	lws_retry_sul_schedule(cx, 0, &vhd->sul, &retry,
			       omc_connect_client, &vhd->retry_count);

	return 0;
}
#endif


#if defined(LWS_WITH_SERVER)
#define LWS_PLUGIN_PROTOCOL_LWS_OPENMETRICS_EXPORT \
	{ /* for scraper directly: http export on listen socket */ \
		"lws-openmetrics", \
		callback_lws_openmetrics_export, \
		sizeof(struct pss), \
		1024, 0, NULL, 0 \
	}
#define LWS_PLUGIN_PROTOCOL_LWS_OPENMETRICS_PROX_AGG \
	{ /* for scraper via ws proxy: http export on listen socket */ \
		"lws-openmetrics-prox-agg", \
		callback_lws_openmetrics_prox_agg, \
		sizeof(struct pss), \
		1024, 0, NULL, 0 \
	}
#define LWS_PLUGIN_PROTOCOL_LWS_OPENMETRICS_PROX_SERVER \
	{ /* metrics proxy server side: ws server for clients to connect to */ \
		"lws-openmetrics-prox-server", \
		callback_lws_openmetrics_prox_server, \
		sizeof(struct pss), \
		1024, 0, NULL, 0 \
	}
#endif
#if defined(LWS_WITH_CLIENT) && defined(LWS_ROLE_WS)
#define LWS_PLUGIN_PROTOCOL_LWS_OPENMETRICS_PROX_CLIENT \
	{ /* client to metrics proxy: ws client to connect to metrics proxy*/ \
		"lws-openmetrics-prox-client", \
		callback_lws_openmetrics_prox_client, \
		sizeof(struct pss), \
		1024, 0, NULL, 0 \
	}
#endif

#if !defined (LWS_PLUGIN_STATIC)

LWS_VISIBLE const struct lws_protocols lws_openmetrics_export_protocols[] = {
#if defined(LWS_WITH_SERVER)
	LWS_PLUGIN_PROTOCOL_LWS_OPENMETRICS_EXPORT,
	LWS_PLUGIN_PROTOCOL_LWS_OPENMETRICS_PROX_AGG,
	LWS_PLUGIN_PROTOCOL_LWS_OPENMETRICS_PROX_SERVER,
#endif
#if defined(LWS_WITH_CLIENT) && defined(LWS_ROLE_WS)
	LWS_PLUGIN_PROTOCOL_LWS_OPENMETRICS_PROX_CLIENT,
#endif
};

/*
 * The exported lws_plugin_protocol_t struct MUST be named EXACTLY the same as
 * your plugin's shared object suffix (after removing 'libprotocol_').
 * lwsws uses this exact string directly in its dlsym() lookup on startup.
 */
LWS_VISIBLE const lws_plugin_protocol_t lws_openmetrics_export = {
	.hdr = {
		.name = "lws OpenMetrics export",
		._class = "lws_protocol_plugin",
		.lws_build_hash = LWS_BUILD_HASH,
		.api_magic = LWS_PLUGIN_API_MAGIC
	},

	.protocols = lws_openmetrics_export_protocols,
	.count_protocols = LWS_ARRAY_SIZE(lws_openmetrics_export_protocols),
};

#endif
