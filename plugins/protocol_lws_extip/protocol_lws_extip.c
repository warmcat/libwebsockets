/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2026 Andy Green <andy@warmcat.com>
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

#if !defined(WIN32)
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <arpa/inet.h>
#endif
#include <errno.h>

/*
 * The wire protocol, one datagram each way:
 *
 *   client -> server   R <nonce> <32 zero bytes>     ask for a cookie
 *                      P <nonce> <cookie>            ping with it
 *
 *   server -> client   C <nonce> <cookie> <address>  the cookie, and the
 *                                                    address it saw R from
 *                      O <nonce>                     the cookie still matches
 *                      I <nonce> <address>           it doesn't: the address
 *                                                    it saw P from
 *
 * The cookie is the server's HMAC of the address it saw, so only a client at
 * that address learns it.  The nonce is the client's, fresh and random for
 * each request, and a reply counts only if it echoes the nonce of the request
 * the client has outstanding: the reply sets the node's external address,
 * which may be published in its DNS, so it must not be enough to send a
 * datagram from the server's address, which an off-path spoofer can do.
 *
 * Both requests are the same size, the size of the largest reply less its
 * address, so the server is never much of an amplifier.  The sizes are exact,
 * so the earlier protocol, without the nonce, is neither answered nor taken.
 */
#define LENGTH_EXTIP_COOKIE		32
#define LENGTH_EXTIP_NONCE		16
#define LENGTH_EXTIP_REQ		(1 + LENGTH_EXTIP_NONCE + \
					 LENGTH_EXTIP_COOKIE)

struct vhd_extip {
	struct lws_context		*context;
	struct lws_vhost		*vhost;
	struct lws_sorted_usec_list	sul;

	int				is_server;
	int				is_client;
	int				bind_port;
	char				server_addr[256];
	int				server_port;

	int				dns_done;

	uint8_t				secret[LENGTH_EXTIP_COOKIE];

	// Client state
	struct extip_ip {
		struct lws			*cwsi;
		lws_sockaddr46			srv_sa46;
		uint8_t				cookie[LENGTH_EXTIP_COOKIE];
		/* the nonce of the request we await the reply to */
		uint8_t				nonce[LENGTH_EXTIP_NONCE];
		int				nonce_live;
		int				has_cookie;
		lws_usec_t			last_rx;
		lws_usec_t			last_tx;
		lws_sockaddr46			reported; /* last told */
		int				offline;
	} ip[2]; /* 0: IPv4, 1: IPv6 */
};

static int
generate_cookie(struct vhd_extip *vhd, const struct sockaddr *sa, socklen_t salen, uint8_t *hash_out)
{
	struct lws_genhash_ctx hctx;

	if (lws_genhash_init(&hctx, LWS_GENHASH_TYPE_SHA256) ||
	    lws_genhash_update(&hctx, vhd->secret, sizeof(vhd->secret)) ||
	    lws_genhash_update(&hctx, sa, salen) ||
	    lws_genhash_destroy(&hctx, hash_out)) {
		lwsl_err("%s: hmac failed\n", __func__);
		return 1;
	}
	
	return 0;
}

/*
 * The client's udp sockets are bound, not connected, so the kernel hands us
 * every datagram sent to the bound port, whatever the source.  Everything the
 * client does with a reply mutates process-wide external-IP state, so we must
 * check the datagram actually came from the server we asked before acting on
 * it.
 */

static int
extip_from_server(const lws_sockaddr46 *from, const lws_sockaddr46 *srv)
{
	uint16_t pf, ps;

	if (!srv->sa4.sin_family || from->sa4.sin_family != srv->sa4.sin_family)
		return 0;

	if (lws_sa46_compare_ads(from, srv))
		return 0;

	pf = from->sa4.sin_port;
	ps = srv->sa4.sin_port;
#if defined(LWS_WITH_IPV6)
	if (from->sa4.sin_family == AF_INET6) {
		pf = from->sa6.sin6_port;
		ps = srv->sa6.sin6_port;
	}
#endif

	return pf == ps;
}

static void
extip_client_sul_cb(struct lws_sorted_usec_list *sul);

static struct lws *
extip_dns_cb(struct lws *wsi, const char *ads, const struct addrinfo *result, int n, void *opaque)
{
	struct vhd_extip *vhd = (struct vhd_extip *)opaque;
	const struct addrinfo *ai = result;

	if (!vhd || !vhd->is_client)
		return NULL;

	if (!result) {
		lwsl_notice("extip: dns resolution failed for %s\n", ads);
		return NULL;
	}

	while (ai) {
		if (ai->ai_family == AF_INET && vhd->ip[0].srv_sa46.sa4.sin_family == 0) {
			struct sockaddr_in *sa = (struct sockaddr_in *)ai->ai_addr;
			vhd->ip[0].srv_sa46.sa4.sin_family = AF_INET;
			vhd->ip[0].srv_sa46.sa4.sin_addr = sa->sin_addr;
			vhd->ip[0].srv_sa46.sa4.sin_port = htons((uint16_t)vhd->server_port);
			
			vhd->ip[0].cwsi = lws_create_adopt_udp(vhd->vhost, "0.0.0.0", 0, LWS_CAUDP_BIND,
				"protocol-lws-extip", NULL, NULL, NULL, NULL, "extip_c4");
		}
#if defined(LWS_WITH_IPV6)
		else if (ai->ai_family == AF_INET6 && vhd->ip[1].srv_sa46.sa6.sin6_family == 0) {
			struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)ai->ai_addr;
			vhd->ip[1].srv_sa46.sa6.sin6_family = AF_INET6;
			vhd->ip[1].srv_sa46.sa6.sin6_addr = sa6->sin6_addr;
			vhd->ip[1].srv_sa46.sa6.sin6_port = htons((uint16_t)vhd->server_port);
			
			vhd->ip[1].cwsi = lws_create_adopt_udp(vhd->vhost, "::", 0, LWS_CAUDP_BIND,
				"protocol-lws-extip", NULL, NULL, NULL, NULL, "extip_c6");
		}
#endif

		ai = ai->ai_next;
	}

	/* Trigger ping immediately now that we have a socket */
	lws_sul_schedule(vhd->context, 0, &vhd->sul, extip_client_sul_cb, 1);

	lws_async_dns_freeaddrinfo(&result);

	return NULL;
}

static void
extip_report_ip(struct vhd_extip *vhd, int i, const lws_sockaddr46 *sa46)
{
	/* what we asked over the IPv4 socket can only be an IPv4 address */
	if (sa46->sa4.sin_family != (i ? AF_INET6 : AF_INET)) {
		lwsl_warn("%s: IPv%c server reported another family\n",
			  __func__, i ? '6' : '4');
		return;
	}

	vhd->ip[i].reported = *sa46;
	lws_extip_report(vhd->context, LWS_EXTIP_SRC_EXTIP, sa46,
			 !i ? AF_INET : AF_INET6, LWS_EXTIP_STATUS_CHANGED,
			 NULL, 0);
}

/*
 * The address a C or I told us, as text, reported if it parses.  An
 * unparseable one is dropped: reporting the zeroed result would be taken as
 * "offline", and would clear the address we do have.  Returns 0 if reported.
 */
static int
extip_rx_address(struct vhd_extip *vhd, int i, const char *a, size_t len)
{
	lws_sockaddr46 sa46;
	char ip_str[64];

	if (len >= sizeof(ip_str)) {
		lwsl_warn("%s: address too long\n", __func__);
		return 1;
	}
	memcpy(ip_str, a, len);
	ip_str[len] = '\0';

	memset(&sa46, 0, sizeof(sa46));
	if (lws_sa46_parse_numeric_address(ip_str, &sa46)) {
		lwsl_warn("%s: unparseable address '%s'\n", __func__, ip_str);
		return 1;
	}

	lwsl_notice("extip client: IPv%c address %s\n", i ? '6' : '4', ip_str);
	extip_report_ip(vhd, i, &sa46);

	return 0;
}

static void
extip_report_ip_offline(struct vhd_extip *vhd, int i)
{
        vhd->ip[i].offline = 1;
        lwsl_notice("extip client: IPv%c offline\n", i ? '6' : '4');

	lws_sockaddr46 zero;
	memset(&zero, 0, sizeof(zero));

	/* the family is at the same place in both */
	zero.sa4.sin_family = i ? AF_INET6 : AF_INET;

	lws_extip_report(vhd->context, LWS_EXTIP_SRC_EXTIP, &zero,
			 !i ? AF_INET : AF_INET6, LWS_EXTIP_STATUS_OFFLINE,
			 NULL, 0);
}

static void
extip_client_sul_cb(struct lws_sorted_usec_list *sul)
{
	struct vhd_extip *vhd = lws_container_of(sul, struct vhd_extip, sul);
	char payload[128];
	lws_sockfd_type fd;
	int plen = 0;
	lws_usec_t now = lws_now_usecs();

	if (!vhd->dns_done) {
		vhd->dns_done = 1;
		lws_async_dns_query(vhd->context, 0, vhd->server_addr, LWS_ADNS_RECORD_A, extip_dns_cb, NULL, vhd, NULL);
#if defined(LWS_WITH_IPV6)
		lws_async_dns_query(vhd->context, 0, vhd->server_addr, LWS_ADNS_RECORD_AAAA, extip_dns_cb, NULL, vhd, NULL);
#endif
	}

	lws_usec_t shortest = 30 * LWS_US_PER_SEC;

	for (int i = 0; i < 2; i++) {
		if (vhd->ip[i].cwsi && (
		    vhd->ip[i].srv_sa46.sa4.sin_family ==
					(i ? AF_INET6 : AF_INET))) {

			if (now - vhd->ip[i].last_rx > 90 * LWS_US_PER_SEC && vhd->ip[i].last_rx) {
				if (!vhd->ip[i].offline)
					extip_report_ip_offline(vhd, i);
			}
			
			int need_tx = 0;
			if (!vhd->ip[i].last_tx) {
				need_tx = 1;
			} else if (vhd->ip[i].last_rx >= vhd->ip[i].last_tx) {
				if (now - vhd->ip[i].last_rx >= 30 * LWS_US_PER_SEC)
					need_tx = 1;
				else {
					lws_usec_t wait = (30 * LWS_US_PER_SEC) - (now - vhd->ip[i].last_rx);
					if (wait < shortest)
						shortest = wait;
				}
			} else {
				if (now - vhd->ip[i].last_tx >= 3 * LWS_US_PER_SEC)
					need_tx = 1;
				else {
					lws_usec_t wait = (3 * LWS_US_PER_SEC) - (now - vhd->ip[i].last_tx);
					if (wait < shortest)
						shortest = wait;
				}
			}

			if (need_tx) {
				/*
				 * Each request has a fresh nonce, and only
				 * the reply to it counts: one to an earlier
				 * request is dropped, and it is resent
				 */
				vhd->ip[i].nonce_live = 0;
				if (lws_get_random(vhd->context, vhd->ip[i].nonce,
						   LENGTH_EXTIP_NONCE) !=
							LENGTH_EXTIP_NONCE) {
					lwsl_err("%s: no random for the nonce\n",
						 __func__);
					continue;
				}
				vhd->ip[i].nonce_live = 1;

				payload[0] = vhd->ip[i].has_cookie ? 'P' : 'R';
				memcpy(payload + 1, vhd->ip[i].nonce,
				       LENGTH_EXTIP_NONCE);
				if (vhd->ip[i].has_cookie)
					memcpy(payload + 1 + LENGTH_EXTIP_NONCE,
					       vhd->ip[i].cookie,
					       LENGTH_EXTIP_COOKIE);
				else
					memset(payload + 1 + LENGTH_EXTIP_NONCE,
					       0, LENGTH_EXTIP_COOKIE);
				plen = LENGTH_EXTIP_REQ;

				fd = lws_get_socket_fd(vhd->ip[i].cwsi);
				if (fd == LWS_SOCK_INVALID ||
				    sendto(fd, payload, (size_t)plen, 0,
					   sa46_sockaddr(&vhd->ip[i].srv_sa46),
					   sa46_socklen(&vhd->ip[i].srv_sa46)) < 0) {
					lwsl_warn("%s: sendto ping failed (i=%d, errno=%d)\n", __func__, i, errno);
					if (!vhd->ip[i].offline)
						extip_report_ip_offline(vhd, i);
				}
				
				vhd->ip[i].last_tx = now;
				if (3 * LWS_US_PER_SEC < shortest)
					shortest = 3 * LWS_US_PER_SEC;
			}
		}
	}

	lws_sul_schedule(vhd->context, 0, &vhd->sul, extip_client_sul_cb, shortest);
}

static int
callback_extip(struct lws *wsi, enum lws_callback_reasons reason, void *user, void *in, size_t len)
{
	struct vhd_extip *vhd = (struct vhd_extip *)lws_protocol_vh_priv_get(lws_get_vhost(wsi), lws_get_protocol(wsi));
	const struct lws_udp *udp = lws_get_udp(wsi);

	switch (reason) {
	case LWS_CALLBACK_PROTOCOL_INIT:
		if (lws_cmdline_option_cx(lws_get_context(wsi), "--lws-stub"))
			return 0;
	{
		const struct lws_protocol_vhost_options *pvo = (const struct lws_protocol_vhost_options *)in;

                if (!pvo)
                        return 0;

		vhd = lws_protocol_vh_priv_zalloc(lws_get_vhost(wsi), lws_get_protocol(wsi), sizeof(struct vhd_extip));
		if (!vhd)
			return 1;
		
		vhd->context		= lws_get_context(wsi);
		vhd->vhost		= lws_get_vhost(wsi);

		while (pvo) {
			lwsl_vhost_notice(vhd->vhost, "extip: processing PVO: '%s' = '%s'\n", pvo->name, pvo->value);
			if (!strcmp(pvo->name, "listen-port")) {
				vhd->is_server = 1;
				vhd->bind_port = atoi(pvo->value);
			}
			if (!strcmp(pvo->name, "connect")) {
				const char *colon = strrchr(pvo->value, ':');
				vhd->is_client = 1;
				if (colon) {
					size_t len = (size_t)(colon - pvo->value);
					if (len >= sizeof(vhd->server_addr))
						len = sizeof(vhd->server_addr) - 1;
					memcpy(vhd->server_addr, pvo->value, len);
					vhd->server_addr[len] = '\0';
					vhd->server_port = atoi(colon + 1);
				} else {
					lwsl_err("extip: connect PVO must format as addr:port\n");

					return -1;
				}
			}

			pvo = pvo->next;
		}

		if (vhd->is_server) {
			lwsl_vhost_notice(vhd->vhost, "extip: initializing server mode on port %d\n", vhd->bind_port);
			lws_get_random(vhd->context, vhd->secret, sizeof(vhd->secret));

			vhd->ip[0].cwsi = lws_create_adopt_udp(vhd->vhost, "0.0.0.0", vhd->bind_port, LWS_CAUDP_BIND,
					lws_get_protocol(wsi)->name, NULL, NULL, NULL, NULL, "extip_srv4");

#if defined(LWS_WITH_IPV6)
			vhd->ip[1].cwsi = lws_create_adopt_udp(vhd->vhost, "::", vhd->bind_port, LWS_CAUDP_BIND,
					lws_get_protocol(wsi)->name, NULL, NULL, NULL, NULL, "extip_srv6");
#endif

			if (!vhd->ip[0].cwsi && !vhd->ip[1].cwsi) {
				lwsl_err("extip: failed to adopt any server udp sockets\n");
				return -1;
			}

			lwsl_notice("extip: Server listening successfully on UDP port %d\n", vhd->bind_port);
		}

		if (vhd->is_client) {
			if (!vhd->server_addr[0]) {
				lwsl_err("%s: extip: client connect requires addr:port\n", __func__);
				return -1;
			}
			lwsl_notice("%s: extip: Client starting, targeting %s\n", __func__, vhd->server_addr);

			lws_sul_schedule(vhd->context, 0, &vhd->sul, extip_client_sul_cb, 1);
		}

		break;
	}

	case LWS_CALLBACK_PROTOCOL_DESTROY:
		if (vhd) {
			lws_sul_cancel(&vhd->sul);
			/*
			 * Our A / AAAA lookups are standalone queries (NULL
			 * wsi) carrying vhd as the opaque; the vhd is about to
			 * be freed with the vhost, so any still in flight must
			 * be destroyed or their callback will run on freed
			 * heap
			 */
			lws_async_dns_cancel_by_opaque(vhd->context, vhd);
		}
		break;

	case LWS_CALLBACK_RAW_RX:
	{
		const char *buf = (const char *)in, *body;
		struct extip_ip *ip;
		lws_sockfd_type fd;
		char reply[128];
		size_t blen;
		int is_v6;

		if (!vhd || !in || !udp)
			break;

		if (vhd->is_server && len == LENGTH_EXTIP_REQ &&
		    (buf[0] == 'R' || buf[0] == 'P')) {
			uint8_t cookie[LENGTH_EXTIP_COOKIE];
			size_t rlen = 1 + LENGTH_EXTIP_NONCE;

			if (generate_cookie(vhd, sa46_sockaddr(&udp->sa46),
					    sa46_socklen(&udp->sa46), cookie))
				break;

			/* every reply echoes the request's nonce */
			memcpy(reply + 1, buf + 1, LENGTH_EXTIP_NONCE);

			if (buf[0] == 'R') {
				reply[0] = 'C';
				memcpy(reply + rlen, cookie, LENGTH_EXTIP_COOKIE);
				rlen += LENGTH_EXTIP_COOKIE;
			} else
				/* constant-time: the cookie is a MAC */
				reply[0] = lws_timingsafe_bcmp(cookie,
						buf + 1 + LENGTH_EXTIP_NONCE,
						LENGTH_EXTIP_COOKIE) ? 'I' : 'O';

			/* C and I tell it the address we see it at */
			if (reply[0] != 'O') {
				lws_sa46_write_numeric_address(
					(lws_sockaddr46 *)&udp->sa46,
					reply + rlen, sizeof(reply) - rlen);
				rlen += strlen(reply + rlen);
			}

			fd = lws_get_socket_fd(wsi);
			if (fd == LWS_SOCK_INVALID ||
			    sendto(fd, reply, rlen, 0,
				   sa46_sockaddr(&udp->sa46),
				   sa46_socklen(&udp->sa46)) < 0)
				lwsl_warn("%s: sendto '%c' failed\n", __func__,
					  reply[0]);
			break;
		}


		if (!vhd->is_client)
			break;

		is_v6 = wsi == vhd->ip[1].cwsi;
		ip = &vhd->ip[is_v6];

		/*
		 * Only the server we sent the request to may drive our idea
		 * of our own external IP; otherwise anybody who can get a
		 * datagram to our bound port can set it, replace our cookie,
		 * or suppress the offline detection.
		 */

		if (wsi != ip->cwsi || !extip_from_server(&udp->sa46,
							  &ip->srv_sa46)) {
			lwsl_info("%s: dropping datagram from non-server\n",
				  __func__);
			break;
		}

		/*
		 * But the source address is no proof the server sent it: an
		 * off-path spoofer can send from that too.  Only a reply that
		 * echoes the nonce of the request we have outstanding counts,
		 * and only once.
		 */

		if (len < 1 + LENGTH_EXTIP_NONCE || !ip->nonce_live ||
		    lws_timingsafe_bcmp(buf + 1, ip->nonce,
					LENGTH_EXTIP_NONCE)) {
			lwsl_info("%s: dropping reply to no request of ours\n",
				  __func__);
			break;
		}
		ip->nonce_live = 0;

		/* what follows the nonce */
		body = buf + 1 + LENGTH_EXTIP_NONCE;
		blen = len - 1 - LENGTH_EXTIP_NONCE;

		/*
		 * We only ever send 'R' when we have no cookie, and 'P' when we
		 * do; so 'C' can only be a legitimate answer in the first case
		 * and 'O' / 'I' only in the second.
		 */

		switch (buf[0]) {
		case 'C':
			if (ip->has_cookie || blen < LENGTH_EXTIP_COOKIE)
				break;

			memcpy(ip->cookie, body, LENGTH_EXTIP_COOKIE);
			ip->has_cookie	= 1;
			ip->last_rx	= lws_now_usecs();
			ip->offline	= 0;
			lwsl_notice("extip client: IPv%c obtained cookie\n",
				    is_v6 ? '6' : '4');

			if (blen > LENGTH_EXTIP_COOKIE)
				extip_rx_address(vhd, is_v6,
						 body + LENGTH_EXTIP_COOKIE,
						 blen - LENGTH_EXTIP_COOKIE);

			lws_sul_schedule(vhd->context, 0, &vhd->sul,
					 extip_client_sul_cb, 1);
			break;

		case 'O':
			if (!ip->has_cookie || blen)
				break;

			ip->last_rx = lws_now_usecs();
			/*
			 * The server confirmed our cookie, so the address it
			 * is bound to is ours again: we told everyone it was
			 * gone, so tell them it is back
			 */
			if (ip->offline && ip->reported.sa4.sin_family) {
				lwsl_notice("extip client: IPv%c back online\n",
					    is_v6 ? '6' : '4');
				extip_report_ip(vhd, is_v6, &ip->reported);
			}
			ip->offline = 0;
			break;

		case 'I':
			if (!ip->has_cookie || !blen)
				break;

			if (extip_rx_address(vhd, is_v6, body, blen))
				break;

			ip->has_cookie	= 0;
			ip->last_rx	= lws_now_usecs();
			ip->offline	= 0;

			lws_sul_schedule(vhd->context, 0, &vhd->sul,
					 extip_client_sul_cb, 1);
			break;
		}
		break;
	}
	default:
		break;
	}
	return 0;
}

#define LWS_PLUGIN_PROTOCOL_EXTIP \
	{ \
		"protocol-lws-extip", \
		callback_extip, \
		0, \
		1024, 0, NULL, 0 \
	}

#if !defined (LWS_PLUGIN_STATIC)
LWS_VISIBLE const struct lws_protocols lws_extip_protocols[] = {
	LWS_PLUGIN_PROTOCOL_EXTIP
};

/*
 * The exported lws_plugin_protocol_t struct MUST be named EXACTLY the same as
 * your plugin's shared object suffix (after removing 'libprotocol_').
 * lwsws uses this exact string directly in its dlsym() lookup on startup.
 */
LWS_VISIBLE const lws_plugin_protocol_t lws_extip = {
	.hdr = {
		.name		= "lws extip",
		._class		= "lws_protocol_plugin",
		.lws_build_hash = LWS_BUILD_HASH,
		.api_magic	= LWS_PLUGIN_API_MAGIC
	},
	.protocols		= lws_extip_protocols,
	.count_protocols	= LWS_ARRAY_SIZE(lws_extip_protocols),
};
#endif
