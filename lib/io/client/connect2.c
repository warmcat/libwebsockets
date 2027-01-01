/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2020 Andy Green <andy@warmcat.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 */

#include "private-lib-core.h"

#if !defined(LWS_ROLE_H1) && !defined(LWS_ROLE_H2)
static const char * const http_methods[] = {
	"GET", "POST", "OPTIONS", "HEAD", "PUT", "PATCH", "DELETE", "CONNECT"
};

int
_lws_is_http_method(const char *method)
{
	if (method)
		for (int n = 0; n < (int)LWS_ARRAY_SIZE(http_methods); n++)
			if (!strcmp(method, http_methods[n]))
				return 1;

	return 0;
}
#endif

#if !defined(WIN32)
#include <netdb.h>
#endif

#ifndef AI_V4MAPPED
#define AI_V4MAPPED 0
#endif

#if !defined(LWS_WITH_SYS_ASYNC_DNS)
static int
lws_getaddrinfo46(struct lws *wsi, const char *ads, struct addrinfo **result)
{
	lws_metrics_caliper_declare(cal, wsi->a.context->mt_conn_dns);
	struct addrinfo hints;
#if defined(LWS_WITH_SYS_METRICS)
	char buckname[32];
#endif
	int n;
	uint8_t naddr[16];

	memset(&hints, 0, sizeof(hints));
	*result = NULL;

	hints.ai_socktype = SOCK_STREAM;

#ifdef LWS_WITH_IPV6
	if (wsi->io->ipv6) {

		if (!wsi->io->ipv4)
			/* ipv6 forced (eg, -6): only interested in AAAA */
			hints.ai_family = AF_INET6;
#if !defined(__ANDROID__)
		else {
			hints.ai_family = AF_UNSPEC;
			hints.ai_flags = AI_V4MAPPED;
		}
#endif
	} else
#endif
	{
		hints.ai_family = PF_UNSPEC;
#if defined(LWS_WITH_IPV4)
		if (wsi->io->ipv4)
			/* ipv4 forced (eg, -4): only interested in A */
			hints.ai_family = AF_INET;
#endif
	}

	/*
	 * If the address is already a numeric IPv4 or IPv6 literal, set
	 * AI_NUMERICHOST so that getaddrinfo() resolves it locally without
	 * issuing any DNS query (which would be wrong, and on lwIP/FreeRTOS
	 * would produce a spurious DNS A request for a link-local address).
	 */
	if (lws_parse_numeric_address(ads, naddr, sizeof(naddr)) > 0)
		hints.ai_flags |= AI_NUMERICHOST;
	else
		if (lws_host_is_ambiguous_numeric(ads)) {
			/*
			 * Eg, "012.0.0.1": libc would read it as 10.0.0.1,
			 * while we, and any check made with our helpers, did
			 * not see an address at all
			 */
			lwsl_wsi_warn(wsi, "refusing ambiguous numeric host");
#if defined(EAI_NONAME)
			return EAI_NONAME;
#else
			return EAI_FAIL;
#endif
		}

#if defined(LWS_WITH_CONMON)
	wsi->conmon_datum = lws_now_usecs();
#endif

	/*
	 * libc only knows "localhost" itself everywhere, but any name under it
	 * is loopback too, and must not be asked of a nameserver (RFC 6761)
	 */
	if (lws_host_is_localhost(ads))
		ads = "localhost";

	wsi->io->dns_reachability = 0;
	if (lws_fi(&wsi->fic, "dnsfail"))
		n = EAI_FAIL;
	else
		n = getaddrinfo(ads, NULL, &hints, result);

#if defined(LWS_WITH_CONMON)
	wsi->conmon.ciu_dns = (lws_conmon_interval_us_t)
					(lws_now_usecs() - wsi->conmon_datum);
#endif

	/*
	 * Which EAI_* are available and the meanings are highly platform-
	 * dependent, even different linux distros differ.
	 */

	if (0
#if defined(EAI_SYSTEM)
			|| n == EAI_SYSTEM
#endif
#if defined(EAI_NODATA)
			|| n == EAI_NODATA
#endif
#if defined(EAI_FAIL)
			|| n == EAI_FAIL
#endif
#if defined(EAI_AGAIN)
			|| n == EAI_AGAIN
#endif
			) {
		wsi->io->dns_reachability = 1;
		lws_metrics_caliper_report(cal, METRES_NOGO);
#if defined(LWS_WITH_SYS_METRICS)
		lws_snprintf(buckname, sizeof(buckname), "dns=\"unreachable %d\"", n);
		lws_metrics_hist_bump_priv_wsi(wsi, mth_conn_failures, buckname);
#endif

#if defined(LWS_WITH_CONMON)
		wsi->conmon.dns_disposition = LWSCONMON_DNS_SERVER_UNREACHABLE;
#endif

#if 0
		lwsl_wsi_debug(wsi, "asking to recheck CPD in 1s");
		lws_system_cpd_start_defer(wsi->a.context, LWS_US_PER_SEC);
#endif
	}

	lwsl_wsi_info(wsi, "getaddrinfo '%s' says %d", ads, n);

#if defined(LWS_WITH_SYS_METRICS)
	if (n < 0) {
		lws_snprintf(buckname, sizeof(buckname), "dns=\"nores %d\"", n);
		lws_metrics_hist_bump_priv_wsi(wsi, mth_conn_failures, buckname);
	}
#endif
#if defined(LWS_WITH_CONMON)
	wsi->conmon.dns_disposition = n < 0 ? LWSCONMON_DNS_NO_RESULT :
					      LWSCONMON_DNS_OK;
#endif

	lws_metrics_caliper_report(cal, n >= 0 ? METRES_GO : METRES_NOGO);

	return n;
}
#endif

#if !defined(LWS_WITH_SYS_ASYNC_DNS) && defined(EAI_NONAME)
static const char * const dns_nxdomain = "DNS NXDOMAIN";
#endif

#if defined(LWS_WITH_TLS)
#if 0
static struct lws *
lws_client_connect_dns_https_cb(struct lws *wsi, const char *ads,
			     const struct addrinfo *result, int n, void *opaque)
{
	if (!wsi || !wsi->a.context->alpn_cache || !wsi->c_port || !ads)
		return wsi;

	if (n == LADNS_RET_FOUND) {
		char key[256];
		void *p;
		const char *c_alpn = "h3";

		/* We check if h3 is supported by the HTTPS record */
		if (lws_async_dns_get_alpn(wsi->a.context, ads, c_alpn)) {
			lws_snprintf(key, sizeof(key), "alpn_%s_%u", ads, wsi->c_port);
			lws_cache_write_through(wsi->a.context->alpn_cache, key,
						(const uint8_t *)c_alpn, strlen(c_alpn) + 1,
						lws_now_usecs() + (lws_usec_t)(3600ULL * 1000000ULL), &p);
			lwsl_wsi_notice(wsi, "HTTPS DNS record cached ALPN h3 for %s", key);
		}
	}

	return wsi;
}
#endif
#endif

/*
 * The active-conns list is keyed on the Host: (cli_hostname_copy) + port +
 * vhost, it does not know the connect address at all.  That's only safe when
 * the Host: actually identifies the endpoint, ie, it is the connect address,
 * optionally with the usual ":port" suffix.
 *
 * If it is something else -- eg, a pinned-IP or multi-POP client that aims
 * several different backend addresses at one Host: -- then two connections
 * sharing a Host: are not the same endpoint at all, and sharing a connection
 * between them would deliver one request, and its Authorization: / cookies,
 * to the other one's peer.
 */

static int
lws_client_host_is_the_address(const char *host, const char *ads)
{
	size_t n = strlen(ads);

	return !strncmp(host, ads, n) && (!host[n] || host[n] == ':');
}

struct lws *
lws_client_connect_2_dnsreq_MAY_CLOSE_WSI(struct lws *wsi)
{
	struct addrinfo *result = NULL;
	const char *meth = NULL;
#if defined(LWS_WITH_IPV6) && defined(LWS_WITH_IPV4)
	struct sockaddr_in addr;
	lws_sockaddr46 sa46_iface;
	const char *iface;
#endif
	const char *adsin;
	int n, port = 0;
	struct lws *w;

	if (lwsi_transport(wsi) == LTS_WAITING_DNS ||
	    lwsi_transport(wsi) == LTS_WAITING_CONNECT) {
		lwsl_wsi_info(wsi, "LRS_WAITING_DNS / CONNECT");

		return wsi;
	}

	/*
	 * A wsi reused by lws_client_reset() still has the stack of the
	 * connection it had: that peer is not the one we are looking for now.
	 * Not one with a transport under it, which is the connection it has
	 */
	if (!wsi->io->transport)
		lws_io_peer_forget(wsi);

	/*
	 * clients who will create their own fresh connection keep a copy of
	 * the hostname they originally connected to, in case other connections
	 * want to use it too
	 */

	if (!wsi->cli_hostname_copy) {
		/*
		 * It is the Host:, which the active-conns list is keyed on
		 * (below) and the tls session cache tags a session with
		 * (lws_tls_session_tag_from_wsi()).  A build with SOCKS5 freed
		 * the stash before dns, and the Host: is in the header table by
		 * then: falling back to the peer address header there keyed
		 * both on the connect address instead, so every host name
		 * reached through one address shared a session, resumed with
		 * no certificate check (C-654).  The address is only for a
		 * connection that gave no Host: at all.
		 */
		const char *pa = lws_wsi_client_stash_item(wsi, CIS_HOST,
						_WSI_TOKEN_CLIENT_HOST);

		if (!pa)
			pa = lws_wsi_client_stash_item(wsi, CIS_ADDRESS,
						_WSI_TOKEN_CLIENT_PEER_ADDRESS);

		if (pa)
			wsi->cli_hostname_copy = lws_strdup(pa);
	}

	/*
	 * The first job is figure out if we want to pipeline on or just join
	 * an existing "active connection" to the same place
	 */

	meth = lws_wsi_client_stash_item(wsi, CIS_METHOD,
					 _WSI_TOKEN_CLIENT_METHOD);
	/* consult active connections to find out disposition */

	adsin = lws_wsi_client_stash_item(wsi, CIS_ADDRESS,
					  _WSI_TOKEN_CLIENT_PEER_ADDRESS);

	/*
	 * A connection with a transport under it is on that transport: it
	 * joins nobody's, and its address is nothing we resolve.  But it is
	 * somebody's to join, as any other is: a later request for the same
	 * place with no transport of its own, eg, the next one of a mux
	 * connection kept warm, or its own stream following a redirect
	 */
	if (wsi->io->transport)
		goto solo;

	/*
	 * Eg, "012.0.0.1" or "2130706433": libc reads it as an address
	 * (10.0.0.1, 127.0.0.1) where we, and any check made with our
	 * helpers, saw a name.  Our own resolvers refuse it, but through an
	 * http or socks5 proxy it goes to the proxy as a name, and the
	 * proxy's libc reads it the same way (G-212).  So refuse it here,
	 * whichever way the connection is going out.
	 */
	if (adsin && lws_host_is_ambiguous_numeric(adsin)) {
		lwsl_wsi_warn(wsi, "refusing ambiguous numeric host");

		goto failed1;
	}

	/* we only pipeline connections that said it was okay */

	if (!wsi->client_pipeline) {
		lwsl_wsi_debug(wsi, "new conn on no pipeline flag");

		goto solo;
	}

	if (wsi->keepalive_rejected) {
		lwsl_info("defeating pipelining due to no "
				"keepalive on server\n");
		goto solo;
	}

	/* only pipeline things we associate with being a stream */
	if (meth && !_lws_is_http_method(meth) && strcmp(meth, "RAW")  &&
		strcmp(meth, "UDP") && strcmp(meth, "MQTT"))
		goto solo;

	if (!adsin)
		/*
		 * This cannot happen since user code must provide the client
		 * address to get this far, it's here to satisfy Coverity
		 */
		return NULL;

	/*
	 * Existing active conns registered themselves using their Host:
	 * (wsi->cli_hostname_copy, from CIS_HOST above).  So we must probe
	 * with our own Host: too, otherwise when the user's host and address
	 * differ, eg, host carries a :port suffix, the strcmp() in
	 * lws_vhost_active_conns() can never match and pipelining silently
	 * degrades to a fresh connection per transaction.
	 *
	 * But only when the Host: is our own address (with or without the
	 * ":port" suffix), so that it really does identify the endpoint...
	 * see lws_client_host_is_the_address().  Otherwise fall back to
	 * probing with the address, which cannot match anything that
	 * registered under a different Host: and so can only find a conn to
	 * the same endpoint.
	 */

	switch (lws_vhost_active_conns(wsi, &w,
			(wsi->cli_hostname_copy && *adsin != '+' &&
			 lws_client_host_is_the_address(wsi->cli_hostname_copy,
							adsin)) ?
					wsi->cli_hostname_copy : adsin)) {
	case ACTIVE_CONNS_SOLO:
		break;
	case ACTIVE_CONNS_MUXED:
		lwsl_wsi_info(wsi, "ACTIVE_CONNS_MUXED");
		if (lwsi_role_h2(wsi) || lwsi_role_h3(wsi)) {

			if (wsi->a.protocol->callback(wsi,
					LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP,
					wsi->user_space, NULL, 0))
				goto failed1;

			lws_callback_on_writable(wsi);
		}

		return wsi;
	case ACTIVE_CONNS_QUEUED:
		lwsl_wsi_debug(wsi, "ACTIVE_CONNS_QUEUED st 0x%x: ",
							lwsi_state(wsi));

		/* lws_client_connect_4_established() queues us on it */

		lws_set_timeout(wsi, NO_PENDING_TIMEOUT, 0);

		return lws_client_connect_4_established(wsi, w, 0);
	}

solo:

	/*
	 * If we made our own connection, and we're doing a method that can
	 * take a pipeline, we are an "active client connection".
	 *
	 * Add ourselves to the vhost list of those so that others can
	 * piggyback on our transaction queue
	 */

	if (meth && (!strcmp(meth, "RAW") || _lws_is_http_method(meth) ||
		     !strcmp(meth, "MQTT")) &&
	    /*
	     * lws_vhost_active_conns() matches candidates against our
	     * cli_hostname_copy, so we may only offer ourselves as a target
	     * if that really identifies the endpoint we connected to.  If it
	     * doesn't, someone else's identically-named Host: would otherwise
	     * be aimed at our peer instead of his own.
	     */
	    (!wsi->cli_hostname_copy || (adsin &&
	     lws_client_host_is_the_address(wsi->cli_hostname_copy, adsin))) &&
	    lws_dll2_is_detached(&wsi->dll2_cli_txn_queue) &&
	    lws_dll2_is_detached(&wsi->dll_cli_active_conns)) {
		lws_context_lock(wsi->a.context, __func__);
		lws_vhost_lock(wsi->a.vhost);
		lwsl_wsi_info(wsi, "adding as active conn");
		/* caution... we will have to unpick this on oom4 path */
		lws_dll2_add_head(&wsi->dll_cli_active_conns,
				 &wsi->a.vhost->dll_cli_active_conns_owner);
		lws_vhost_unlock(wsi->a.vhost);
		lws_context_unlock(wsi->a.context);
	}

	/*
	 * Since address must be given at client creation, should not be
	 * possible, but necessary to satisfy coverity
	 */
	if (!adsin)
		return NULL;

	/*
	 * A connection with a transport under it needs no dns or connect: it
	 * starts on the transport as if connected
	 */
	if (wsi->io->transport)
		return lws_client_connect_transport(wsi);

#if defined(LWS_WITH_TLS)
	/*
	 * We are going to make a network connection of our own.  If it is the
	 * first tls one of the vhost's client ctx, that may have the OS trust
	 * store to load, which can take seconds.  It is done here, while
	 * there is no peer yet: left until the tls session is made, the server
	 * has accepted us and is timing our handshake meanwhile.
	 */
	if (wsi->use_ssl & LCCSCF_USE_SSL)
		lws_tls_client_vhost_os_trust(wsi->a.vhost);

	if (wsi->a.context->alpn_cache && wsi->use_ssl && wsi->c_port) {
		char key[256];
		const char *cached_alpn;
		size_t clen;

		lws_snprintf(key, sizeof(key), "alpn_%s_%u", adsin, wsi->c_port);
		wsi->io->alpn_discovered[0] = '\0';

		/* another service thread may drop the item after the get */
		lws_cache_lock(wsi->a.context->alpn_cache);
		if (!lws_cache_item_get(wsi->a.context->alpn_cache, key,
					(const void **)&cached_alpn, &clen))
			lws_strnncpy(wsi->io->alpn_discovered, cached_alpn,
				     clen, sizeof(wsi->io->alpn_discovered));
		lws_cache_unlock(wsi->a.context->alpn_cache);

		if (wsi->io->alpn_discovered[0])
			lwsl_wsi_notice(wsi, "ALPN cache hit for %s: %s", key,
					wsi->io->alpn_discovered);
	}
#endif

#if defined(LWS_ROLE_H3) || defined(LWS_ROLE_QUIC)
	/*
	 * A vhost with an http or socks proxy reaches origins only through
	 * it, and QUIC cannot go through either: what the cache knows about
	 * an origin's h3 (the stash names the origin, not the proxy) must not
	 * take a proxied connection past its proxy
	 */
	if (wsi->use_ssl && !wsi->tried_quic &&
#if defined(LWS_CLIENT_HTTP_PROXYING) && \
	(defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2))
	    !wsi->a.vhost->http.http_proxy_port &&
#endif
#if defined(LWS_WITH_SOCKS5)
	    !wsi->a.vhost->socks_proxy_port &&
#endif
	    1) {
		const char *my_alpn = lws_wsi_client_stash_item(wsi, CIS_ALPN,
						_WSI_TOKEN_CLIENT_ALPN);
		int try_quic = 0, pinned = 0;
		uint16_t alt_port = 0;

		/*
		 * Discovery-only: race QUIC when we actually know about an
		 * h3 endpoint for this origin, rather than merely because
		 * the user offered h3 in his ALPN list (which would aim QUIC
		 * at the origin port, where there is usually no UDP listener,
		 * and stall until the grace timer).
		 *
		 * A learned RFC 7838 alt-svc alternative is aimed at its
		 * advertised port; a remembered h3 ALPN negotiation means the
		 * origin port itself speaks QUIC.
		 *
		 * But an alpn list the user gave that leaves h3 out, eg,
		 * "http/1.1" or "h2", is him pinning the protocol: neither
		 * an alternative the origin advertised nor one it negotiated
		 * before overrides that, or an h1 connection he asked for
		 * silently becomes h3 the second time it is made.
		 */

		if (my_alpn && !strstr(my_alpn, "h3"))
			pinned = 1;

		if (my_alpn && *my_alpn &&
		    (!wsi->role_ops || strcmp(wsi->role_ops->name, "quic"))) {
			char tcp[32];

			/*
			 * Nothing he asks for can go on tcp, eg, h3 alone:
			 * there is no tcp connection to make, whether this is
			 * his first connect or a redirect of one he made on
			 * quic
			 */
			if (!lws_alpn_for_transport(my_alpn, tcp, sizeof(tcp), 0))
				try_quic = 1;
		}

		if (!pinned && wsi->a.context->altsvc_cache && wsi->c_port) {
			char key[256];
			const uint8_t *payload;
			size_t plen;

			lws_snprintf(key, sizeof(key), "altsvc_%s_%u",
				     adsin, wsi->c_port);
			lws_cache_lock(wsi->a.context->altsvc_cache);
			if (!lws_cache_item_get(wsi->a.context->altsvc_cache,
						 key, (const void **)&payload,
						 &plen) &&
			    plen == 2)
				alt_port = (uint16_t)
					(((uint16_t)payload[0] << 8) | payload[1]);
			lws_cache_unlock(wsi->a.context->altsvc_cache);

			if (alt_port)
				try_quic = 1;
		}

		if (!pinned && !try_quic && wsi->io->alpn_discovered[0] &&
		    strstr(wsi->io->alpn_discovered, "h3"))
			/* we negotiated h3 on this origin port before */
			try_quic = 1;

#if defined(LWS_WITH_TLS_JIT_TRUST) && \
    (defined(LWS_ROLE_H3) || defined(LWS_ROLE_QUIC))
		if (!pinned && wsi->io->quic_jit_retry)
			/*
			 * QUIC got to the server, which showed a cert JIT
			 * Trust has since made a vhost to trust: go back the
			 * way we came, lws_client_quic_rejected()
			 */
			try_quic = 1;
		wsi->io->quic_jit_retry = 0;
#endif

		if (try_quic) {
			const struct lws_role_ops *r = lws_role_by_name("quic");
			if (r) {
				if (alt_port)
					lwsl_wsi_notice(wsi, "Attempting QUIC connection first to learned alt-svc port %u",
							alt_port);
				else
					lwsl_wsi_notice(wsi, "Attempting QUIC connection first");
				/* quic rides a datagram transport */
				if (!lws_io_udp_alloc(wsi)) {
					struct lws_client_connect_info i;
#if defined(LWS_WITH_TLS)
					/*
					 * The QUIC attempt's TLS must offer
					 * h3 only: the wsi alpn is the TCP
					 * list (eg, "h2,http/1.1"), and if
					 * the QUIC server accepts "h2" from
					 * it, the wsi transitions to the h2
					 * role on top of the QUIC transport
					 * and can never make progress.  The
					 * QUIC TLS init happens lazily at
					 * the first POLLOUT, so this has to
					 * stay in place until then... the
					 * fallback paths restore the
					 * original from the ah header.
					 */
					lws_strncpy(wsi->alpn, "h3",
						    sizeof(wsi->alpn));
#endif
					wsi->tried_quic = 1;
					wsi->quic_alt_port = alt_port;
#if defined(LWS_ROLE_QUIC)
					wsi->quic.quic_race_start_us = lws_wsi_now(wsi);
#endif
					memset(&i, 0, sizeof(i));
					i.method = "QUIC";
					i.alpn = "h3";
					lws_wsi_event_role(wsi, LWS_WSIEV_CLIENT_BIND, r);
					if (lws_role_call_client_bind(wsi, &i)) {
						lwsl_wsi_err(wsi, "QUIC client bind failed");
						goto failed1;
					}
				}
			}
		}
	}
#endif

#if defined(LWS_WITH_UNIX_SOCK)
	/*
	 * unix socket destination?
	 */

	if (*adsin == '+') {
		wsi->io->unix_skt = 1;
		n = 0;
		goto next_step;
	}
#endif

	/*
	 * start off allowing ipv6 on connection if vhost allows it
	 */
#if !defined(LWS_WITH_IPV4)
	/*
	 * IPv6-only build: there is no v4 socket path to fall back to, the
	 * v4-mapped address handling relies on the v6 path, so it's v6
	 * regardless of any options
	 */
	wsi->io->ipv6 = 1;
#else
	wsi->io->ipv6 = LWS_IPV6_ENABLED(wsi->a.vhost);
	wsi->io->ipv4 = !!LWS_IPV4_ENABLED(wsi->a.vhost);
#ifdef LWS_WITH_IPV6
	if (wsi->stash)
		iface = wsi->stash->cis[CIS_IFACE];
	else
		iface = lws_hdr_simple_ptr(wsi, _WSI_TOKEN_CLIENT_IFACE);

	if (wsi->io->ipv6 && iface &&
	    inet_pton(AF_INET, iface, &addr.sin_addr) == 1) {
		lwsl_wsi_info(wsi, "client connection forced to IPv4");
		wsi->io->ipv6 = 0;
	}

	/*
	 * ...and an IPv6 source address can only reach IPv6 peers, eg, an
	 * internet check for a new IPv6 address mustn't get through on IPv4
	 */
	if (wsi->io->ipv6 && wsi->io->ipv4 && iface &&
	    !lws_sa46_parse_numeric_address(iface, &sa46_iface) &&
	    sa46_iface.sa4.sin_family == AF_INET6) {
		lwsl_wsi_info(wsi, "client connection forced to IPv6");
		wsi->io->ipv4 = 0;
	}
#endif
	if (lws_wsi_is_async_dns(wsi))
		/* resolver's own socket: either family may reach the NS */
		wsi->io->ipv6 = wsi->io->ipv4 = 1;
#endif

#if defined(LWS_CLIENT_HTTP_PROXYING) && \
	(defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2))

	/* Decide what it is we need to connect to:
	 *
	 * Priority 1: connect to http proxy */

	if (wsi->a.vhost->http.http_proxy_port) {
		adsin = wsi->a.vhost->http.http_proxy_address;
		port = (int)wsi->a.vhost->http.http_proxy_port;
#else
		if (0) {
#endif

#if defined(LWS_WITH_SOCKS5)

	/* Priority 2: Connect to SOCK5 Proxy */

	} else if (wsi->a.vhost->socks_proxy_port) {
		lwsl_wsi_client(wsi, "Sending SOCKS Greeting");
		adsin = wsi->a.vhost->socks_proxy_address;
		port = (int)wsi->a.vhost->socks_proxy_port;
#endif
	} else {

		/* Priority 3: Connect directly */

		/* ads already set */
		port = wsi->c_port;
	}

	/*
	 * prepare the actual connection
	 * to whatever we decided to connect to
	 */
	lws_wsi_event(wsi, LWS_WSIEV_DNS_START);

	lwsl_wsi_info(wsi, "lookup %s:%u", adsin, port);
	wsi->io->conn_port = (uint16_t)port;

#if !defined(LWS_WITH_SYS_ASYNC_DNS)
	n = 0;
	if (!lws_dll2_count(&wsi->io->dns_sorted_list)) {
		/*
		 * blocking dns resolution
		 */
		n = lws_getaddrinfo46(wsi, adsin, &result);
#if defined(EAI_NONAME)
		if (n == EAI_NONAME) {
			/*
			 * The DNS server responded with NXDOMAIN... even
			 * though this is still in the client creation call,
			 * we need to make a CCE, otherwise there won't be
			 * any user indication of what went wrong
			 */
			wsi->client_suppress_CONNECTION_ERROR = 0;
			lws_inform_client_conn_fail(wsi, (void *)dns_nxdomain,
						    strlen(dns_nxdomain));
			goto failed1;
		}
#endif
	}
#else
	/* this is either FAILED, CONTINUING, or already called connect_4 */

	if (lws_fi(&wsi->fic, "dnsfail"))
		return lws_client_connect_3_connect(wsi, NULL, NULL, -4, NULL);
	else {


#if defined(LWS_WITH_TLS)
		if (wsi->use_ssl & LCCSCF_USE_SSL) {
			/*
			 * Standalone query (no wsi), so the h3 discovery does
			 * not gate the A lookup we actually need.  Nothing
			 * cancels it when the wsi goes away, so the opaque is
			 * the context, which outlives any query, and never the
			 * wsi.
			 */
			lws_async_dns_query(wsi->a.context, wsi->tsi, adsin,
					LWS_ADNS_RECORD_HTTPS, lws_client_connect_3_https_cb,
					NULL, wsi->a.context, NULL);
		}
#endif
		n = lws_async_dns_query(wsi->a.context, wsi->tsi, adsin,
					LWS_ADNS_RECORD_A,
					lws_client_connect_3_connect,
					wsi, NULL, NULL);
	}

	if (n == LADNS_RET_FAILED_WSI_CLOSED)
		return NULL;

	if (n == LADNS_RET_FAILED)
		goto failed1;

	return wsi;
#endif

#if defined(LWS_WITH_UNIX_SOCK)
next_step:
#endif
	return lws_client_connect_3_connect(wsi, adsin, result, n, NULL);

//#if defined(LWS_WITH_SYS_ASYNC_DNS)
failed1:
	lws_close_free_wsi(wsi, LWS_CLOSE_STATUS_NOSTATUS, "client_connect2");

	return NULL;
//#endif
}
