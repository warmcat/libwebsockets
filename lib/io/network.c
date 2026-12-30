/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2019 Andy Green <andy@warmcat.com>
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
#include <errno.h>

#if defined(LWS_WITH_SYS_ASYNC_DNS)
extern struct lws_protocols lws_async_dns_protocol;
#endif

/*
 * The async resolver's own server and TCP-fallback wsis must be able to
 * reach the configured nameservers over either family, regardless of any
 * forced-family context / vhost policy (LWS_SERVER_OPTION_DISABLE_IPV[46],
 * eg, from the -4 / -6 commandline switches) that is meant to apply to user
 * connections.  They are identified by their bound protocol.
 */

int
lws_wsi_is_async_dns(const struct lws *wsi)
{
#if defined(LWS_WITH_SYS_ASYNC_DNS)
	return wsi->a.protocol && wsi->a.protocol->name &&
	       !strcmp(wsi->a.protocol->name, lws_async_dns_protocol.name);
#else
	(void)wsi;

	return 0;
#endif
}

const char *
lws_errno_describe(int en, char *result, size_t len)
{
#if !defined(WIN32)
	switch (en) {
	case EAGAIN:
		return "EAGAIN";
	case EALREADY:
		return "EALREADY";
	case EINPROGRESS:
		return "EINPROGRESS";
	case EINTR:
		return "EINTR";
	case EISCONN:
		return "EISCONN";
	case ENOTCONN:
		return "ENOTCONN";
	case EADDRINUSE:
		return "EADDRINUSE";
	case EHOSTUNREACH:
		return "EHOSTUNREACH";
	case ECONNREFUSED:
		return "ECONNREFUSED";
	default:
		break;
	}
	lws_snprintf(result, len, "errno %d", en);

	return result;
#else
	switch (en) {
	case WSAEISCONN:
		return "WSAEISCONN";
	case WSAEALREADY:
		return "WSAEALREADY";
	case WSAEINVAL:
		return "WSAEINVAL";
	case WSAENETUNREACH:
		return "WSAENETUNREACH";
	case WSAECONNABORTED:
		return "WSAECONNABORTED";
	case WSAECONNRESET:
		return "WSAECONNRESET";
	case WSAETIMEDOUT:
		return "WSAETIMEDOUT";
	case WSAECONNREFUSED:
		return "WSAECONNREFUSED";
	default:
		break;
	}
	lws_snprintf(result, len, "wsaerrno %d", en);

	return result;
#endif
}

static int
interface_to_sa(struct lws_vhost *vh, const char *ifname,
		struct sockaddr_in *addr, size_t addrlen, int allow_ipv6)
{
	int ipv6 = 0;
#ifdef LWS_WITH_IPV6
	if (allow_ipv6)
		ipv6 = LWS_IPV6_ENABLED(vh);
#endif
	(void)vh;

	return lws_interface_to_sa(ipv6, ifname, addr, addrlen);
}

#ifndef LWS_PLAT_OPTEE
static int
lws_get_addresses(struct lws_vhost *vh, void *ads, char *name,
		  int name_len, char *rip, int rip_len)
{
	struct sockaddr_in addr4;

	if (!rip)
		return -1;

	rip[0] = '\0';
	if (name)
		name[0] = '\0';
	addr4.sin_family = AF_UNSPEC;

#ifdef LWS_WITH_IPV6
	if (LWS_IPV6_ENABLED(vh) &&
	    ((struct sockaddr *)ads)->sa_family == AF_INET6) {
		if (!lws_plat_inet_ntop(AF_INET6,
					&((struct sockaddr_in6 *)ads)->sin6_addr,
					rip, (socklen_t)rip_len)) {
#if !defined(LWS_WITH_NO_LOGS)
			char t16[16];
			lwsl_vhost_err(vh, "inet_ntop: %s",
				lws_errno_describe(LWS_ERRNO, t16, sizeof(t16)));
#endif
			return -1;
		}

		// Strip off the IPv4 to IPv6 header if one exists
		if (strncmp(rip, "::ffff:", 7) == 0)
			memmove(rip, rip + 7, strlen(rip) - 6);

		if (name) {
#if !defined(LWS_PLAT_FREERTOS) && !defined(LWS_PLAT_OPTEE)
			getnameinfo((struct sockaddr *)ads, sizeof(struct sockaddr_in6),
				    name,
#if defined(__ANDROID__)
				    (size_t)name_len,
#else
				    (socklen_t)name_len,
#endif
				    NULL, 0, 0);
#else
			if (!lws_plat_inet_ntop(AF_INET6,
					&((struct sockaddr_in6 *)ads)->sin6_addr,
					name, (socklen_t)name_len))
				name[0] = '\0';
#endif
		}

		return 0;
	} else
#endif
#if defined(LWS_WITH_IPV4)
	{
		addr4.sin_family = AF_INET;
		addr4.sin_addr = ((struct sockaddr_in *)ads)->sin_addr;

		if (name) {
#if !defined(LWS_PLAT_FREERTOS) && !defined(LWS_PLAT_OPTEE)
			getnameinfo((struct sockaddr *)ads,
					sizeof(struct sockaddr_in),
					name,
#if defined(__ANDROID__)
					(size_t)name_len,
#else
					(socklen_t)name_len,
#endif
					NULL, 0, 0);
#else
			if (!lws_plat_inet_ntop(AF_INET,
					&((struct sockaddr_in *)ads)->sin_addr,
					name, (socklen_t)name_len))
				name[0] = '\0';
#endif
		}
	}
#endif

	if (addr4.sin_family == AF_UNSPEC)
		return -1;

#if defined(LWS_WITH_IPV4)
	if (lws_plat_inet_ntop(AF_INET, &addr4.sin_addr, rip,
			       (socklen_t)rip_len) == NULL)
		return -1;
#endif

	return 0;
}

/*
 * Whether the effective peer entry e of the connection cw is who its peer is,
 * as far as lws reports it.  The peer of a connection we made is who we chose
 * to reach.  The peer of one that came to us is only known once something
 * proved it, LWS_PEER_CRED_VOUCHED or better: below that it is hearsay, eg,
 * where datagrams anyone could have written say they come from, and is not
 * yet known.  Taking it for the peer, eg, to match an allow list or count
 * towards a statistic, would believe whoever wrote it.
 */
#if (defined(LWS_WITH_UDP) && defined(LWS_ROLE_QUIC)) || \
    defined(LWS_WITH_TLS_PASSTHROUGH)
static int
lws_io_peer_known(struct lws *cw, const lws_peer_entry_t *e)
{
	return e->cred >= LWS_PEER_CRED_VOUCHED || lwsi_role_client(cw);
}
#endif

/*
 * While a client's connect() is still out, its socket has no peer to ask
 * getpeername() for, but the address it is trying is known: the peer stack
 * holds it from just before the connect(), as each address is tried in turn
 */
static int
lws_io_peer_trying(struct lws *wsi, lws_sockaddr46 *sa46)
{
#if defined(LWS_WITH_CLIENT)
	const lws_sockaddr46 *t = &wsi->io->pstack[0].sa46;

	if (lwsi_transport(wsi) == LTS_WAITING_CONNECT &&
	    (t->sa4.sin_family == AF_INET
#if defined(LWS_WITH_IPV6)
	     || t->sa4.sin_family == AF_INET6
#endif
	    )) {
		*sa46 = *t;
		return 0;
	}
#else
	(void)wsi;
	(void)sa46;
#endif

	return 1;
}

const char *
lws_get_peer_simple_fd(lws_sockfd_type fd, char *name, size_t namelen)
{
	lws_sockaddr46 sa46 = {0};
	socklen_t len = sizeof(sa46);

	if (getpeername(fd, (struct sockaddr *)&sa46, &len) < 0) {
		char t16[16];

		lws_snprintf(name, namelen, "getpeername: %s",
				lws_errno_describe(LWS_ERRNO, t16, sizeof(t16)));
		return name;
	}

	lws_sa46_write_numeric_address(&sa46, name, namelen);

	return name;
}

const char *
lws_get_peer_simple(struct lws *wsi, char *name, size_t namelen)
{
	/*
	 * On QUIC, the mux parent chain continues past the connection's
	 * network wsi up to the shared UDP listener wsi, whose udp->sa46
	 * holds the listener's *bind* address (eg, "::" or "0.0.0.0") and
	 * not any peer address: the connection's peer is on the wsi that
	 * owns the QUIC netconn, where lws_io_peer_conn() stops
	 */
	wsi = lws_io_peer_conn(wsi);
	if (!wsi) {
		if (namelen)
			name[0] = '\0';
		return NULL;
	}
#if defined(LWS_WITH_UDP) && defined(LWS_ROLE_QUIC)
	if (wsi->quic.qn) {
		lws_peer_entry_t e;

		/*
		 * The netconn told IO its committed path's peer.  A server's
		 * is not yet known until QUIC validates the client's address:
		 * 0-RTT requests come before that
		 */
		if (lws_peer_effective(wsi, &e) || !lws_io_peer_known(wsi, &e))
			goto not_known;
		lws_sa46_write_numeric_address(&e.sa46, name, namelen);
		return name;
	}
#endif
#if defined(LWS_WITH_UDP)
	if (wsi->io->udp) {
		lws_sa46_write_numeric_address(&wsi->io->udp->sa46, name, namelen);
		return name;
	}
#endif
#if defined(LWS_WITH_TLS_PASSTHROUGH)
	if (wsi->io->pstack_count > 1) {
		lws_peer_entry_t e;

		/*
		 * A claim above the transport, eg the client a trusted proxy
		 * named in its PROXY v2 header: the effective entry, if it is
		 * known
		 */
		if (!lws_peer_effective(wsi, &e)) {
			if (!lws_io_peer_known(wsi, &e))
				goto not_known;
			lws_sa46_write_numeric_address(&e.sa46, name, namelen);
			return name;
		}
	}
#endif
	{
		lws_sockaddr46 trying;

		if (!lws_io_peer_trying(wsi, &trying)) {
			lws_sa46_write_numeric_address(&trying, name, namelen);
			return name;
		}
	}

	return lws_get_peer_simple_fd(wsi->io->desc.sockfd, name, namelen);

#if (defined(LWS_WITH_UDP) && defined(LWS_ROLE_QUIC)) || \
    defined(LWS_WITH_TLS_PASSTHROUGH)
not_known:
	if (namelen)
		name[0] = '\0';

	return NULL;
#endif
}

const char *
lws_get_peer_host_key(struct lws *wsi, char *key, size_t len)
{
	lws_sockaddr46 sa46;
	char ads[64];

	/*
	 * The one place per-client admission decisions learn who the client
	 * is, deciding with peer limits in lws_io_peer_policy() whether the
	 * address can be believed
	 */

	switch (lws_io_peer_policy(wsi, &sa46)) {
	case LWS_IO_PEER_POLICY_PROVEN:
		lws_sa46_host_key(&sa46, key, len);
		return key;
	case LWS_IO_PEER_POLICY_UNPROVEN:
		lws_strncpy(key, LWS_HOST_KEY_UNPROVEN, len);
		return key;
	}

	/* no stack: whatever the socket says, as lws_get_peer_simple() */

	ads[0] = '\0';
	lws_get_peer_simple(wsi, ads, sizeof(ads));
	if (lws_sa46_parse_numeric_address(ads, &sa46))
		memset(&sa46, 0, sizeof(sa46));

	lws_sa46_host_key(&sa46, key, len);

	return key;
}
#endif

int
lws_get_peer_addresses(struct lws *wsi, lws_sockfd_type fd, char *name,
		       int name_len, char *rip, int rip_len)
{
#ifndef LWS_PLAT_OPTEE
	socklen_t len;
#ifdef LWS_WITH_IPV6
	struct sockaddr_in6 sin6 = {0};
#endif
	struct sockaddr_in sin4 = {0};
	void *p;

	if (!wsi || !lws_socket_is_valid(fd))
		return 1;

	if (rip)
		rip[0] = '\0';
	if (name)
		name[0] = '\0';

#if defined(LWS_WITH_TLS_PASSTHROUGH)
	if (wsi->io->pstack_count > 1 && fd == wsi->io->desc.sockfd) {
		lws_peer_entry_t e;

		/*
		 * A claim above the transport, eg the client a trusted proxy
		 * named in its PROXY v2 header: the effective entry, if it is
		 * known
		 */
		if (!lws_peer_effective(wsi, &e)) {
			if (!lws_io_peer_known(wsi, &e))
				return 1;

			return lws_get_addresses(wsi->a.vhost, &e.sa46,
						 name, name_len, rip, rip_len);
		}
	}
#endif

	if (fd == wsi->io->desc.sockfd) {
		lws_sockaddr46 trying;

		if (!lws_io_peer_trying(wsi, &trying))
			return lws_get_addresses(wsi->a.vhost, &trying,
						 name, name_len, rip, rip_len);
	}

#ifdef LWS_WITH_IPV6
	if (LWS_IPV6_ENABLED(wsi->a.vhost)) {
		len = sizeof(sin6);
		p = &sin6;
	} else
#endif
	{
		len = sizeof(sin4);
		p = &sin4;
	}

	if (getpeername(fd, p, &len) < 0) {
#if !defined(LWS_WITH_NO_LOGS)
		char t16[16];

		lwsl_wsi_warn(wsi, "getpeername: %s",
			lws_errno_describe(LWS_ERRNO, t16, sizeof(t16)));
#endif
		return 1;
	}

	return lws_get_addresses(wsi->a.vhost, p, name, name_len, rip, rip_len);

#else
	(void)wsi;
	(void)fd;
	(void)name;
	(void)name_len;
	(void)rip;
	(void)rip_len;
	return 0;
#endif
}



/* note: this returns a random port, or one of these <= 0 return codes:
 *
 * LWS_ITOSA_USABLE:     the interface is usable, returned if so and sockfd invalid
 * LWS_ITOSA_NOT_EXIST:  the requested iface does not even exist
 * LWS_ITOSA_NOT_USABLE: the requested iface exists but is not usable (eg, no IP)
 * LWS_ITOSA_BUSY:       the port at the requested iface + port is already in use
 */

int
lws_socket_bind(struct lws_vhost *vhost, struct lws *wsi,
		lws_sockfd_type sockfd, int port, const char *iface,
		int af)
{
#ifdef LWS_WITH_UNIX_SOCK
	struct sockaddr_un serv_unix;
#endif
#if defined(LWS_WITH_IPV6) && !defined(LWS_PLAT_OPTEE)
	struct sockaddr_in6 serv_addr6;
#endif
#if defined(LWS_WITH_IPV4)
	struct sockaddr_in serv_addr4;
#endif
#ifndef LWS_PLAT_OPTEE
	socklen_t len = sizeof(struct sockaddr_storage);
#endif
	int n = 0, m;
	struct sockaddr_storage sin, *psin = &sin;
#if defined(LWS_WITH_BINDTODEVICE)
	lws_sockaddr46 sa46_iface;
#endif
	struct sockaddr *v;

	memset(&sin, 0, sizeof(sin));

	/* if there's a wsi, we want to mark it with our source ads:port */
	if (wsi)
		psin = (struct sockaddr_storage *)&wsi->io->sa46_local;

	switch (af) {
#if defined(LWS_WITH_UNIX_SOCK)
	case AF_UNIX:
		v = (struct sockaddr *)&serv_unix;
		memset(&serv_unix, 0, sizeof(serv_unix));
		serv_unix.sun_family = AF_UNIX;
		if (!iface)
			return LWS_ITOSA_NOT_EXIST;
		if (sizeof(serv_unix.sun_path) <= strlen(iface)) {
			lwsl_wsi_err(wsi, "\"%s\" too long for UNIX domain socket",
			         iface);
			return LWS_ITOSA_NOT_EXIST;
		}
#if defined(WIN32)
		n = (int)(sizeof(uint16_t) + strlen(iface) + 1);
#else
		n = (int)(sizeof(uint16_t) + strlen(iface));
#endif
		lws_strncpy(serv_unix.sun_path, iface, sizeof(serv_unix.sun_path) - 1);
		if (serv_unix.sun_path[0] == '@')
			serv_unix.sun_path[0] = '\0';
		else
			unlink(serv_unix.sun_path);

		// lwsl_hexdump_notice(v, n);
		break;
#endif
#if defined(LWS_WITH_IPV6)
	case AF_INET6:
		v = (struct sockaddr *)&serv_addr6;
		n = sizeof(struct sockaddr_in6);

		memset(&serv_addr6, 0, sizeof(serv_addr6));
		serv_addr6.sin6_family = AF_INET6;
		if (iface) {
			m = interface_to_sa(vhost, iface,
				    (struct sockaddr_in *)v, (unsigned int)n, 1);
			if (m == LWS_ITOSA_NOT_USABLE) {
				lwsl_wsi_info(wsi, "netif %s: Not usable",
						   iface);
				return m;
			}
			if (m == LWS_ITOSA_NOT_EXIST) {
				lwsl_wsi_info(wsi, "netif %s: Does not exist",
						   iface);
				return m;
			}
#if defined(LWS_WITH_IPV4)
			/*
			 * An iface with no ipv6 address gives its ipv4 one,
			 * mapped to ipv6.  With ipv4 built in as well, that is
			 * no use to a vhost's listen socket, which is what
			 * binds with no wsi: it is v6-only, so it can't bind
			 * it, and ipv4 is served by an AF_INET socket of its
			 * own.  For it, the iface is not usable (yet), as one
			 * with no address at all.
			 *
			 * A client's socket is not v6-only: bound to the
			 * mapped address it reaches a peer whose address is
			 * mapped as well, so it keeps it.
			 */
			if (!wsi &&
			    lws_sa46_is_ipv4_mapped((lws_sockaddr46 *)v)) {
				lwsl_wsi_info(wsi, "netif %s: No ipv6 address",
						   iface);
				return LWS_ITOSA_NOT_USABLE;
			}
#endif
			/* sin6_scope_id is the ifindex, in host order */
			serv_addr6.sin6_scope_id = (uint32_t)
					lws_get_addr_scope(wsi, iface);
		}

		serv_addr6.sin6_port = (uint16_t)htons((uint16_t)port);
		break;
#endif

#if defined(LWS_WITH_IPV4)
	case AF_INET:
		v = (struct sockaddr *)&serv_addr4;
		n = sizeof(serv_addr4);
		memset(&serv_addr4, 0, sizeof(serv_addr4));
		serv_addr4.sin_addr.s_addr = INADDR_ANY;
		serv_addr4.sin_family = AF_INET;

		if (iface) {
			/*
			 * Every platform must apply iface or fail: binding the
			 * wildcard would listen on all the interfaces the
			 * vhost was restricted away from
			 */
			m = interface_to_sa(vhost, iface,
				    (struct sockaddr_in *)v, (unsigned int)n, 0);
			if (m == LWS_ITOSA_NOT_USABLE) {
				lwsl_wsi_info(wsi, "netif %s: Not usable",
						   iface);
				return m;
			}
			if (m == LWS_ITOSA_NOT_EXIST) {
				lwsl_wsi_info(wsi, "netif %s: Does not exist",
						   iface);
				return m;
			}
		}
		serv_addr4.sin_port = htons((uint16_t)(unsigned int)port);
		break;
#endif
	default:
		return -1;
	} /* switch */

	/* just checking for the interface extant */
	if (sockfd == LWS_SOCK_INVALID)
		return LWS_ITOSA_USABLE;
#if defined(LWS_WITH_BINDTODEVICE)
	/*
	 * iface may be a source address rather than a device name: the bind()
	 * below takes care of those, there's no device of that name
	 */
	if (af != AF_UNIX && iface &&
	    lws_sa46_parse_numeric_address(iface, &sa46_iface)) {
		if (setsockopt(sockfd, SOL_SOCKET, SO_BINDTODEVICE, iface, (socklen_t)strlen(iface)) < 0) {
#if !defined(LWS_WITH_NO_LOGS)
			int _lws_errno = LWS_ERRNO;
			lwsl_wsi_warn(wsi, "setsockopt bind to device %s error fd %d (%d)",
					  iface, sockfd, _lws_errno);
#endif
	/* Root only, non-fatal, continue here. */
		}
	}
#endif

	n = bind(sockfd, v, (socklen_t)n);
#ifdef LWS_WITH_UNIX_SOCK
	if (n < 0 && af == AF_UNIX) {
#if !defined(LWS_WITH_NO_LOGS)
		char t16[16];
		lwsl_wsi_err(wsi, "ERROR on binding fd %d to \"%s\" (%s)",
				  sockfd, iface,
				lws_errno_describe(LWS_ERRNO, t16, sizeof(t16)));
#endif
		return LWS_ITOSA_NOT_EXIST;
	} else
#endif
	if (n < 0) {
		int _lws_errno = LWS_ERRNO;
#if !defined(LWS_WITH_NO_LOGS)
		char t16[16];

		lwsl_wsi_err(wsi, "ERROR on binding fd %d to port %d (%s)",
			     sockfd, port,
			     lws_errno_describe(_lws_errno, t16, sizeof(t16)));
#endif

		/* if something already listening, tell caller to fail permanently */

		if (_lws_errno == LWS_EADDRINUSE)
			return LWS_ITOSA_BUSY;

		/* otherwise ask caller to retry later */

		return LWS_ITOSA_NOT_EXIST;
	}

#if defined(LWS_WITH_UNIX_SOCK) && !defined(WIN32)
	if (af == AF_UNIX) {
		uid_t uid = vhost->context->uid;
		gid_t gid = vhost->context->gid;
		/*
		 * The context's ids of 0 mean they weren't given... but given
		 * perms of "root:root" are 0 too, so track it separately
		 */
		char set_perms = uid && gid;

		if (vhost->unix_socket_perms) {
			if (lws_plat_user_colon_group_to_ids(
				vhost->unix_socket_perms, &uid, &gid)) {
				lwsl_wsi_err(wsi, "Failed to translate %s",
						   vhost->unix_socket_perms);
				return LWS_ITOSA_NOT_EXIST;
			}
			set_perms = 1;
		}
		if (iface && iface[0] != '@' && set_perms) {
			if (chown(iface, uid, gid)) {
				lwsl_wsi_err(wsi, "failed to set %s perms %u:%u",
						  iface, (unsigned int)uid,
						  (unsigned int)gid);

				return LWS_ITOSA_NOT_EXIST;
			}
			lwsl_wsi_notice(wsi, "vh %s unix skt %s perms %u:%u",
					      vhost->name, iface,
					      (unsigned int)uid,
					      (unsigned int)gid);

			if (chmod(iface, 0660)) { /* lgtm [cpp/toctou-race-condition] */
				lwsl_wsi_err(wsi, "0600 mode on %s fail", iface);

				return LWS_ITOSA_NOT_EXIST;
			}
		}
	}
#endif

#ifndef LWS_PLAT_OPTEE
	if (getsockname(sockfd, (struct sockaddr *)psin, &len) == -1) {
#if (_LWS_ENABLED_LOGS & LLL_INFO)
		char t16[16];

		lwsl_wsi_info(wsi, "getsockname: %s",
			      lws_errno_describe(LWS_ERRNO, t16, sizeof(t16)));
#endif
	} else
#endif
#if defined(LWS_WITH_IPV6)
#if defined(LWS_WITH_IPV4)
		port = (sin.ss_family == AF_INET6) ?
			ntohs(((struct sockaddr_in6 *)psin)->sin6_port) :
			ntohs(((struct sockaddr_in *)psin)->sin_port);
#else
		port = ntohs(((struct sockaddr_in6 *)psin)->sin6_port);
#endif
#else
		{
			struct sockaddr_in sain;
			memcpy(&sain, psin, sizeof(sain));
			port = ntohs(sain.sin_port);
		}
#endif

#if (_LWS_ENABLED_LOGS & LLL_INFO)
		{
			char buf[72];
			lws_sa46_write_numeric_address((lws_sockaddr46 *)psin,
							buf, sizeof(buf));

			lwsl_vhost_info(vhost, "source ads %s", buf);
		}
#endif

	return port;
}

#if defined(LWS_WITH_UDP)

#define LWS_RANDOM_PORT_TRIES	8

/*
 * Bind \p sockfd, of family \p af, to the wildcard address and a port from
 * lws_get_random() in 32768 - 65535, before it is connect()ed: what it sends
 * then comes from a port nobody can predict, which the OS' own choice may not
 * be (eg, sequential).  A port in use, or one the platform reserves, is tried
 * again with another.
 *
 * Returns 0 if bound, else nonzero with the socket still unbound, so that
 * connect() binds it to a port the OS picks.
 */

int
lws_socket_bind_random_port(struct lws_context *cx, lws_sockfd_type sockfd,
			    int af)
{
	lws_sockaddr46 sa46;
	uint16_t port;
	int n;

	memset(&sa46, 0, sizeof(sa46));

	switch (af) {
#if defined(LWS_WITH_IPV4)
	case AF_INET:
		sa46.sa4.sin_family = AF_INET;
		break;
#endif
#if defined(LWS_WITH_IPV6)
	case AF_INET6:
		sa46.sa6.sin6_family = AF_INET6;
		break;
#endif
	default:
		return 1;
	}

	for (n = 0; n < LWS_RANDOM_PORT_TRIES; n++) {
		if (lws_get_random(cx, &port, sizeof(port)) != sizeof(port))
			return 1;

		sa46_sockport(&sa46, htons((uint16_t)(0x8000u | port)));

		if (!bind(sockfd, sa46_sockaddr(&sa46),
#if defined(_WIN32)
			  (int)
#endif
			  sa46_socklen(&sa46)))
			return 0;
	}

	return 1;
}
#endif

unsigned int
lws_retry_get_delay_ms(struct lws_context *context,
		       const lws_retry_bo_t *retry, uint16_t *ctry,
		       char *conceal)
{
	uint64_t ms = 3000, pc = 30; /* sane-ish defaults if no retry table */
	uint16_t ra;

	if (conceal)
		*conceal = 0;

	if (retry) {
		if (retry->retry_ms_table_count) {
			if (*ctry < retry->retry_ms_table_count)
				ms = retry->retry_ms_table[*ctry];
			else
				ms = retry->retry_ms_table[
					retry->retry_ms_table_count - 1];
		}

		/* if no percent given, use the default 30% */
		if (retry->jitter_percent)
			pc = retry->jitter_percent;
	}

	if (lws_get_random(context, &ra, sizeof(ra)) == sizeof(ra))
		ms += ((ms * pc * ra) >> 16) / 100;
	else
		assert(0);

	if (*ctry < 0xffff)
		(*ctry)++;

	if (retry && conceal)
		*conceal = (int)*ctry <= retry->conceal_count;

	return (unsigned int)ms;
}

int
lws_retry_sul_schedule(struct lws_context *context, int tid,
		       lws_sorted_usec_list_t *sul,
		       const lws_retry_bo_t *retry, sul_cb_t cb, uint16_t *ctry)
{
	char conceal;
	uint64_t ms = lws_retry_get_delay_ms(context, retry, ctry, &conceal);

	if (!conceal)
		return 1;

	lwsl_cx_debug(context, "sul %p: scheduling retry in %dms", sul, (int)ms);

	lws_sul_schedule(context, tid, sul, cb, (int64_t)(ms * 1000));

	return 0;
}

int
lws_retry_sul_schedule_retry_wsi(struct lws *wsi, lws_sorted_usec_list_t *sul,
				 sul_cb_t cb, uint16_t *ctry)
{
	char conceal;
	lws_usec_t us = lws_retry_get_delay_ms(wsi->a.context,
					       wsi->retry_policy, ctry,
					       &conceal) * LWS_US_PER_MS;

	if (!conceal)
		/* if our reties are up, they're up... */
		return 1;

#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2)
	if (
#if defined(LWS_ROLE_H1)
		wsi->role_ops == &role_ops_h1
#endif
#if defined(LWS_ROLE_H1) && defined(LWS_ROLE_H2)
		||
#endif
#if defined(LWS_ROLE_H2)
		wsi->role_ops == &role_ops_h2
#endif
		)
#if defined(LWS_WITH_CLIENT)
		/*
		 * Since we're doing it by wsi, we're in a position to check for
		 * http retry-after, it will increase us accordingly if found
		 */
		lws_http_check_retry_after(wsi, &us);
#endif
#endif
	lws_sul_schedule(wsi->a.context, wsi->tsi, sul, cb, us);

	return 0;
}


#if defined(LWS_WITH_IPV6)
unsigned long
lws_get_addr_scope(struct lws *wsi, const char *ifname_or_ipaddr)
{
	unsigned long scope;
#if !defined(LWS_PLAT_FREERTOS) && !defined(LWS_PLAT_OPTEE)
	char ip[256];
	unsigned int i;
#endif
#if !defined(WIN32) && !defined(LWS_PLAT_FREERTOS) && !defined(LWS_PLAT_OPTEE)
	struct ifaddrs *addrs, *addr;
#elif defined(WIN32)
	PIP_ADAPTER_ADDRESSES adapter, addrs = NULL;
	PIP_ADAPTER_UNICAST_ADDRESS addr;
	struct sockaddr_in6 *sockaddr;
	ULONG size = 0;
	int found = 0;
	DWORD ret;
#endif

	/*
	 * First see if we can look the string up as a network interface name...
	 * windows vista+ also has this
	 */

	scope = if_nametoindex(ifname_or_ipaddr);
	if (scope > 0)
		/* we found it from the interface name lookup */
		return scope;

	/*
	 * if not, try to look it up as an IP -> interface -> interface index
	 */

	scope = 0;

#if !defined(WIN32) && !defined(LWS_PLAT_FREERTOS) && !defined(LWS_PLAT_OPTEE)

	if (getifaddrs(&addrs))
		/* eg, EMFILE or ENOMEM: it left addrs unset, there is no list */
		return 0;

	for (addr = addrs; addr; addr = addr->ifa_next) {
		if (!addr->ifa_addr ||
			addr->ifa_addr->sa_family != AF_INET6)
			continue;

		ip[0] = '\0';
		getnameinfo(addr->ifa_addr, sizeof(struct sockaddr_in6),
			    ip, sizeof(ip), NULL, 0, NI_NUMERICHOST);

		i = 0;
		while (ip[i])
			if (ip[i++] == '%') {
				ip[i - 1] = '\0';
				break;
			}

		if (!strcmp(ip, ifname_or_ipaddr)) {
			scope = if_nametoindex(addr->ifa_name);
			break;
		}
	}
	freeifaddrs(addrs);
#elif defined(LWS_PLAT_FREERTOS)
#if defined(LWS_AMAZON_RTOS) || defined(LWS_ESP_PLATFORM)
#include <lwip/netif.h>
#include <lwip/ip6_addr.h>
	{
		ip6_addr_t ip6;
		struct netif *netif;
		int j;

		if (ip6addr_aton(ifname_or_ipaddr, &ip6)) {
			for (netif = netif_list; netif != NULL; netif = netif->next) {
				for (j = 0; j < LWIP_IPV6_NUM_ADDRESSES; j++) {
					if (ip6_addr_isvalid(netif_ip6_addr_state(netif, j)) &&
					    ip6_addr_cmp(&ip6, netif_ip6_addr(netif, j))) {
						return netif_get_index(netif);
					}
				}
			}
		}
	}
#endif
#elif defined(WIN32)

	for (i = 0; i < 5; i++) {
		ret = GetAdaptersAddresses(AF_INET6, GAA_FLAG_INCLUDE_PREFIX,
					   NULL, addrs, &size);
		if (ret == NO_ERROR || ret == ERROR_NO_DATA)
			break;

		if (addrs)
			free(addrs);

		if (ret != ERROR_BUFFER_OVERFLOW) {
			addrs = NULL;
			lwsl_wsi_err(wsi, "Get IPv6 ads table fail (%d)", ret);
			break;
		}

		addrs = (IP_ADAPTER_ADDRESSES *)malloc(size);
	}

	if ((ret == NO_ERROR) && (addrs)) {
		adapter = addrs;
		while (adapter && !found) {
			addr = adapter->FirstUnicastAddress;
			while (addr && !found) {
				if (addr->Address.lpSockaddr->sa_family ==
				    AF_INET6) {
					sockaddr = (struct sockaddr_in6 *)
						(addr->Address.lpSockaddr);

					lws_plat_inet_ntop(sockaddr->sin6_family,
							&sockaddr->sin6_addr,
							ip, sizeof(ip));

					if (!strcmp(ip, ifname_or_ipaddr)) {
						scope = sockaddr->sin6_scope_id;
						found = 1;
						break;
					}
				}
				addr = addr->Next;
			}
			adapter = adapter->Next;
		}
	}
	if (addrs)
		free(addrs);
#endif

	return scope;
}
#endif

#if defined(LWS_WITH_SYS_STATE)
lws_state_manager_t *
lws_system_get_state_manager(struct lws_context *context)
{
	return &context->mgr_system;
}
#endif

#if defined(LWS_WITH_UDP)
/*
 * Send one datagram for wsi: IO's side of the datagram tx (see
 * README.sans-io-split.md).  dest NULL means the socket is connected.  On a
 * server, a peer that migrated to the other address family than the socket
 * that accepted it is reached through the vhost's udp listener of the
 * destination's family, if it has one: a sockaddr of the other family is
 * not a valid destination for a socket (Linux tolerates it, macOS refuses).
 *
 * Returns the bytes sent; LWS_SSL_CAPABLE_MORE_SERVICE_WRITE when the
 * transport cannot take it now (buffer full, route briefly down: try again
 * when writable); LWS_SSL_CAPABLE_ERROR otherwise.
 */
int
lws_io_send_dgram(struct lws *wsi, const uint8_t *buf, size_t len,
		  const lws_sockaddr46 *dest)
{
	struct lws *nwsi = lws_wsi_socket_owner(wsi);
	lws_sockfd_type fd = nwsi->io->desc.sockfd;
	int n, e;

	if (nwsi->io->transport && nwsi->io->transport->send_dgram)
		return nwsi->io->transport->send_dgram(wsi,
						      nwsi->io->transport_opaque,
						      buf, len, dest);
#if defined(LWS_WITH_SERVER)
	if (dest && !lwsi_role_client(nwsi) && nwsi->io->udp && nwsi->a.vhost &&
	    nwsi->io->udp->sa46.sa4.sin_family != dest->sa4.sin_family) {
		lws_sockfd_type lfd = lws_vhost_udp_listener_fd(nwsi->a.vhost,
					(int)nwsi->tsi, dest->sa4.sin_family);

		if (lws_socket_is_valid(lfd))
			fd = lfd;
	}
#endif

#if defined(LWS_WITH_TLS_PASSTHROUGH) && defined(LWS_ROLE_QUIC)
	/* a client a trusted relay forwards is answered through the relay */
	if (dest && !lwsi_role_client(nwsi) &&
	    lws_relayed_dgram_tx(wsi, nwsi, fd, buf, len, dest, &n))
		return n;
#endif

#if defined(WIN32) || defined(_WIN32)
	if (dest)
		n = sendto(fd, (const char *)buf, (int)len, 0,
			   sa46_sockaddr((lws_sockaddr46 *)dest), sa46_socklen(dest));
	else
		n = send(fd, (const char *)buf, (int)len, 0);
#else
	if (dest)
		n = (int)sendto(fd, (const void *)buf, len, 0,
				sa46_sockaddr((lws_sockaddr46 *)dest), sa46_socklen(dest));
	else
		n = (int)send(fd, (const void *)buf, len, 0);
#endif
	if (n >= 0)
		return n;

	/* latch it before the logging can clobber it */
	e = LWS_ERRNO;

	/*
	 * Too big to send at all, eg, a path MTU probe bigger than our own
	 * interface's MTU, on a socket with Don't Fragment.  It's not a fault,
	 * and it never goes, so the sender hears it failed.
	 */
	if (
#if defined(WIN32)
	    e == WSAEMSGSIZE
#elif defined(EMSGSIZE)
	    e == EMSGSIZE
#else
	    0
#endif
	    ) {
		lwsl_wsi_info(wsi, "dgram of %u bytes too big to send",
			      (unsigned int)len);

		return LWS_SSL_CAPABLE_ERROR;
	}

#if (_LWS_ENABLED_LOGS & LLL_WARN)
	{
		char da[80] = "connected", ba[80] = "-";

		if (dest)
			lws_sa46_write_numeric_address((lws_sockaddr46 *)dest,
						       da, sizeof(da));
		if (nwsi->io->udp)
			lws_sa46_write_numeric_address(&nwsi->io->udp->sa46, ba,
						       sizeof(ba));
		lwsl_wsi_warn(wsi, "dgram %s fd %d -> %s, %u bytes, socket "
				   "bound %s: errno %d", dest ? "sendto" : "send",
				   (int)fd, da, (unsigned int)len, ba, e);
	}
#endif

#if defined(LWS_WITH_CLIENT)
	/* the send can be what reports an ICMP error for an earlier one */
	lws_io_dgram_refused(nwsi, e);
#endif

	if (e == LWS_EAGAIN || e == LWS_EWOULDBLOCK || e == LWS_EINTR
#if defined(EPIPE)
	    || e == EPIPE
#endif
#if defined(EHOSTUNREACH)
	    || e == EHOSTUNREACH
#endif
#if defined(ENETDOWN)
	    || e == ENETDOWN
#endif
#if defined(ENETUNREACH)
	    || e == ENETUNREACH
#endif
#if defined(EADDRNOTAVAIL)
	    || e == EADDRNOTAVAIL
#endif
#if defined(EDESTADDRREQ)
	    || e == EDESTADDRREQ
#endif
#if defined(ENOBUFS)
	    || e == ENOBUFS
#endif
	    )
		return LWS_SSL_CAPABLE_MORE_SERVICE_WRITE;

	return LWS_SSL_CAPABLE_ERROR;
}
#endif

/*
 * The datagram socket's peer state: where the last datagram came from, where
 * the next goes.  IO allocates it for a udp adoption and for a client that
 * asks for a datagram transport, and frees it with the transport, or when a
 * connection restarts over tcp.
 */
int
lws_io_udp_alloc(struct lws *wsi)
{
#if defined(LWS_WITH_UDP)
	if (wsi->io->udp)
		return 0;

	/* these can be >128 bytes, so just alloc for UDP */
	wsi->io->udp = lws_zalloc(sizeof(*wsi->io->udp), "udp struct");

	return !wsi->io->udp;
#else
	(void)wsi;

	return 1;
#endif
}

void
lws_io_udp_release(struct lws *wsi)
{
#if defined(LWS_WITH_UDP)
	if (!wsi->io->udp)
		return;

#if defined(LWS_WITH_CLIENT)
	lws_io_dgram_alt_release(wsi);
#endif
	/* confirm no sul left scheduled in wsi->io->udp itself */
	lws_sul_debug_zombies(wsi->a.context, wsi->io->udp,
			      sizeof(*wsi->io->udp), "close udp wsi");
	lws_free_set_NULL(wsi->io->udp);
#else
	(void)wsi;
#endif
}

#if defined(LWS_WITH_UDP)
const struct lws_udp *
lws_get_udp(const struct lws *wsi)
{
	return wsi->io->udp;
}
#endif

void
lws_set_transport(struct lws *wsi, const lws_transport_ops_t *ops,
		  void *opaque)
{
	wsi->io->transport = ops;
	wsi->io->transport_opaque = opaque;
}

/*
 * The peer's address as IO knows it: a connection that learned or changed
 * its peer (a datagram peer moving, a mux stream standing for its parent's
 * connection) tells IO, and a log or a report asks IO for it.
 */
void
lws_io_set_peer(struct lws *wsi, const lws_sockaddr46 *sa46)
{
	/* a datagram peer: nothing proves it is there until its protocol does */
	lws_io_peer_set(wsi, sa46, LWS_PEER_KIND_SOCKET, LWS_PEER_CRED_HEARSAY);
#if defined(LWS_WITH_ROUTING)
	{
		struct lws_context_per_thread *pt =
				&wsi->a.context->pt[(int)wsi->tsi];
		lws_route_t *er;

		/* the table is the context's, see lws_sort_dns() */
		lws_context_lock(wsi->a.context, __func__); /* ---- cx { */
		er = _lws_route_est_outgoing(pt, &wsi->io->pstack[0].sa46);
		if (er)
			wsi->io->peer_route_uidx = er->uidx;
		lws_context_unlock(wsi->a.context); /* ------------ } cx */
	}
#endif
}

/*
 * The peer address of the transport a wsi is on: a mux stream's is its
 * network connection's, so nothing has to copy it to the stream
 */
lws_sockaddr46 *
lws_io_peer(struct lws *wsi)
{
	/*
	 * the connection's, not the socket owner's: a server quic connection
	 * shares its listener's socket, whose bound-side peer is never set,
	 * which put "unknown" in every h3 request's access log and metrics
	 */
	return &lws_get_network_wsi(wsi)->io->pstack[0].sa46;
}

#if defined(LWS_WITH_UDP)
/*
 * The datagram socket under a datagram role (README.sans-io-split.md: quic is
 * a sansIO part with a datagram interface; these are the datagram socket's).
 */

/*
 * Move a client onto a fresh UDP socket connected to to_sa46 (RFC 9000
 * preferred address: a new source port), replacing the old socket and its
 * event-library watcher.  Returns 1 on failure with the old socket intact.
 */
static int
lws_io_udp_swap_socket(struct lws *nwsi, const lws_sockaddr46 *to_sa46)
{
	struct lws_context *cx = nwsi->a.context;
	struct lws_context_per_thread *pt = &cx->pt[(int)nwsi->tsi];
	lws_sock_file_fd_type new_sock;
	int fam = to_sa46->sa4.sin_family;
	lws_sockfd_type n_fd;

	n_fd = socket(fam, SOCK_DGRAM, 0);
	if (!lws_socket_is_valid(n_fd)) {
		lwsl_wsi_warn(nwsi, "udp swap: socket fail errno=%d", LWS_ERRNO);
		return 1;
	}
	if (lws_plat_apply_FD_CLOEXEC((int)n_fd) ||
	    lws_plat_set_nonblocking(n_fd)) {
		compatible_close(n_fd);
		return 1;
	}
	if (lws_plat_set_udp_bufs(n_fd))
		lwsl_wsi_warn(nwsi, "udp swap: unable to size udp buffers");
	if (connect(n_fd, sa46_sockaddr((lws_sockaddr46 *)to_sa46),
		    sa46_socklen((lws_sockaddr46 *)to_sa46)) < 0)
		lwsl_wsi_warn(nwsi, "udp swap: connect fail errno=%d", LWS_ERRNO);

	new_sock.sockfd = n_fd;

	lws_pt_lock(pt, __func__);
	if (lws_socket_is_valid(nwsi->io->desc.sockfd))
		__remove_wsi_socket_from_fds(nwsi);

	/*
	 * The fd number itself is changing: the event-loop handle that was
	 * bound to the old fd at accept time cannot be repointed to the new
	 * fd.  For libuv, leaving it in place leaks libuv's per-fd watcher
	 * entry for the old fd (which was already closed below); when the
	 * kernel later recycles that fd number, uv_poll_init_socket() trips
	 * UV_EEXIST on the unrelated new socket.  Tear down the old handle
	 * through the event-lib ops (which also closes the old kernel fd),
	 * then build a fresh handle for the new fd, exactly as the redirect
	 * / fd-handoff paths do.
	 */
#if defined(LWS_WITH_EVENT_LIBS)
	if (cx->event_loop_ops->close_handle_manually)
		cx->event_loop_ops->close_handle_manually(nwsi);
	else
#endif
	{
		if (lws_socket_is_valid(nwsi->io->desc.sockfd))
			compatible_close(nwsi->io->desc.sockfd);
		nwsi->io->desc.sockfd = LWS_SOCK_INVALID;
	}

	nwsi->io->desc = new_sock;

	/*
	 * If the new socket cannot be taken into the loop or the fd table,
	 * it must not be left as the wsi's descriptor either: closed and
	 * still named, its number would be reissued to something else that
	 * our later sends and close would then hit.  The old socket is gone
	 * already, so the wsi is left with no socket and its callers close it.
	 */
#if defined(LWS_WITH_EVENT_LIBS)
	if (cx->event_loop_ops->sock_accept)
		if (cx->event_loop_ops->sock_accept(nwsi)) {
			nwsi->io->desc.sockfd = LWS_SOCK_INVALID;
			lws_pt_unlock(pt);
			compatible_close(n_fd);
			return 1;
		}
#endif

	if (__insert_wsi_socket_into_fds(cx, nwsi)) {
		nwsi->io->desc.sockfd = LWS_SOCK_INVALID;
		lws_pt_unlock(pt);
		compatible_close(n_fd);
		return 1;
	}
	lws_pt_unlock(pt);

	nwsi->io->udp->sa46 = *to_sa46;

	return 0;
}


#if defined(LWS_WITH_CLIENT)
/*
 * A client's datagram connection is aimed at one of the dns results for its
 * peer.  If that address refuses it, with an ICMP port or host unreachable,
 * before anything ever came back from it, the peer is not there: the
 * connection moves on to the next result, on a fresh socket, the way a tcp
 * connect that is refused does, rather than retransmitting into nothing
 * until its handshake times out or, on h3, its grace gives up on quic.
 *
 * The tcp racers of an h3 attempt take the same dns results for themselves,
 * so the datagram attempt keeps its own copy of them.  Once anything arrived
 * on the socket, the peer has answered and the copy goes: an ICMP error after
 * that is only what the path or an off-path attacker says, and changes
 * nothing.  The move happens from a sul, outside the socket's service.
 */

#define LWS_IO_DGRAM_ALT_MAX 4

struct lws_io_dgram_alt {
	lws_sorted_usec_list_t	sul;	/* the move, outside the fd's service */
	struct lws		*wsi;	/* whose socket it is */
	lws_sockaddr46		sa46[LWS_IO_DGRAM_ALT_MAX];
	uint8_t			count;
	uint8_t			next;
};

void
lws_io_dgram_alt_release(struct lws *wsi)
{
	struct lws_io_dgram_alt *alt = wsi->io->dgram_alt;

	if (!alt)
		return;

	lws_sul_cancel(&alt->sul);
	lws_free_set_NULL(wsi->io->dgram_alt);
}

/*
 * The connection's datagram socket was just aimed at its first choice of the
 * dns results: what is left of them are its other addresses, on port.
 * Returns 0, or 1 on OOM, when it goes on without them.
 */
int
lws_io_dgram_alt_set(struct lws *wsi, uint16_t port)
{
	struct lws_io_dgram_alt *alt;

	lws_io_dgram_alt_release(wsi);

	if (!lws_dll2_count(&wsi->io->dns_sorted_list))
		return 0;

	alt = lws_zalloc(sizeof(*alt), "dgram alt");
	if (!alt)
		return 1;

	alt->wsi = wsi;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&wsi->io->dns_sorted_list)) {
		lws_dns_sort_t *s = lws_container_of(d, lws_dns_sort_t, list);

		if (alt->count == LWS_ARRAY_SIZE(alt->sa46))
			break;

		/* a macro that names its argument more than once */
		alt->sa46[alt->count] = s->dest;
		sa46_sockport(&alt->sa46[alt->count], htons(port));
		alt->count++;
	} lws_end_foreach_dll(d);

	wsi->io->dgram_alt = alt;

	return 0;
}

/* something arrived on the socket: the peer answered, it stays aimed there */
void
lws_io_dgram_heard(struct lws *wsi)
{
	lws_io_dgram_alt_release(wsi);
}

static void
lws_io_dgram_alt_cb(lws_sorted_usec_list_t *sul)
{
	struct lws_io_dgram_alt *alt = lws_container_of(sul,
					struct lws_io_dgram_alt, sul);
	struct lws *wsi = alt->wsi;
	lws_sockaddr46 sa46 = alt->sa46[alt->next++];
	char was[64], now[64];

	lws_sa46_write_numeric_address(&wsi->io->udp->sa46, was, sizeof(was));
	lws_sa46_write_numeric_address(&sa46, now, sizeof(now));
	lwsl_wsi_notice(wsi, "%s refused us before answering, trying %s",
			was, now);

	if (alt->next == alt->count)
		/* the last one: nothing left to move on to after it */
		lws_io_dgram_alt_release(wsi);

	if (lws_io_udp_swap_socket(wsi, &sa46)) {
		if (!lws_socket_is_valid(wsi->io->desc.sockfd))
			/* the old socket went with the attempt */
			lws_close_free_wsi(wsi, LWS_CLOSE_STATUS_NOSTATUS,
					   "dgram alt socket");

		return;
	}

#if defined(LWS_ROLE_QUIC)
	/* the new socket is a quic one, as the connect made the first */
	if (lws_plat_set_socket_dontfrag(wsi->io->desc.sockfd,
					 sa46.sa4.sin_family))
		lwsl_wsi_info(wsi, "unable to set Don't Fragment");
#endif
	lws_io_udp_enable_ecn(wsi);
	lws_io_set_peer(wsi, &sa46);

	/*
	 * As a tcp client hears of each address it tries, so does this one:
	 * the new socket is connected, but nothing went on it yet, and the
	 * peer it reports is the new address
	 */
	if (wsi->a.protocol &&
	    user_callback_handle_rxflow(wsi->a.protocol->callback, wsi,
			LWS_CALLBACK_CONNECTING, wsi->user_space,
			(void *)(intptr_t)wsi->io->desc.sockfd, 0)) {
		lws_close_free_wsi(wsi, LWS_CLOSE_STATUS_NOSTATUS,
				   "dgram alt: CONNECTING cb closed");
		return;
	}

	/* the transport is up again, to the new peer */
	if (lws_rops_fidx(wsi->role_ops, LWS_ROPS_client_transport_up) &&
	    lws_rops_func_fidx(wsi->role_ops, LWS_ROPS_client_transport_up).
				client_transport_up(wsi, &sa46) ==
						LWS_HPI_RET_PLEASE_CLOSE_ME)
		lws_close_free_wsi(wsi, LWS_CLOSE_STATUS_NOSTATUS,
				   "dgram alt up");
}

/*
 * The connection's socket reported err, from an ICMP error for what it sent.
 * Returns 1 when it moves on to its next address, 0 when it stays.
 */
int
lws_io_dgram_refused(struct lws *wsi, int err)
{
	struct lws_io_dgram_alt *alt = wsi->io->dgram_alt;

	if (!alt || alt->next == alt->count || wsi->io->transport ||
	    !(0
#if defined(WIN32)
	      /* how winsock tells a datagram socket of a port unreachable */
	      || err == WSAECONNRESET || err == WSAECONNREFUSED ||
	      err == WSAEHOSTUNREACH || err == WSAENETUNREACH
#else
	      || err == ECONNREFUSED
#if defined(EHOSTUNREACH)
	      || err == EHOSTUNREACH
#endif
#if defined(ENETUNREACH)
	      || err == ENETUNREACH
#endif
#endif
	    ))
		return 0;

	if (!lws_dll2_is_detached(&alt->sul.list))
		return 1; /* moving already */

	lws_sul_schedule(wsi->a.context, wsi->tsi, &alt->sul,
			 lws_io_dgram_alt_cb, 1);

	return 1;
}
#endif

/*
 * (Re)connect a UDP socket to a peer: one that moved (path migration), or
 * the only one a bound socket is to talk to
 */
int
lws_io_udp_connect_peer(struct lws *nwsi, const lws_sockaddr46 *sa46)
{
	if (connect(nwsi->io->desc.sockfd, sa46_sockaddr((lws_sockaddr46 *)sa46),
		    sa46_socklen((lws_sockaddr46 *)sa46)) < 0) {
		lwsl_wsi_warn(nwsi, "connect errno=%d", LWS_ERRNO);

		return 1;
	}

	nwsi->io->udp->sa46 = *sa46;

	return 0;
}

/*
 * io_ops path (lws-io-ops.h): the datagram connection's protocol moved its
 * path; the socket that reaches it is ours.  Only a connection with its own
 * connected socket (a client) has one to aim or replace: a server's
 * connection shares its listener's, and a connection on a transport has none.
 */
int
lws_io_path_dgram(struct lws *wsi, int op, const lws_sockaddr46 *peer)
{
	int own = !wsi->io->transport && wsi->io->udp;

	switch (op) {
	case LWS_IOPATH_COMMIT:
#if defined(LWS_WITH_TLS_PASSTHROUGH) && defined(LWS_ROLE_QUIC)
		if (lws_qpt_conn_commit(wsi, peer))
			/* a relayed connection: no socket of its own to aim */
			return 0;
#endif
		lws_io_set_peer(wsi, peer);
		if (!own || !lws_socket_is_valid(wsi->io->desc.sockfd) ||
		    (!lws_sa46_compare_ads(&wsi->io->udp->sa46, peer) &&
		     wsi->io->udp->sa46.sa4.sin_port == peer->sa4.sin_port))
			return 0; /* nothing to aim, or aimed there already */

		return lws_io_udp_connect_peer(wsi, peer);

	case LWS_IOPATH_NEW_SOCKET:
		/* a failed earlier swap may have left it none: make one */
		if (!own)
			return 0;

		return lws_io_udp_swap_socket(wsi, peer);

	case LWS_IOPATH_RELAYED:
#if defined(LWS_WITH_TLS_PASSTHROUGH) && defined(LWS_ROLE_QUIC)
		return lws_qpt_conn_relayed(wsi, peer);
#else
		/* we recognise no relays, so we never said it was relayed */
		return 1;
#endif

	case LWS_IOPATH_PROVEN:
#if defined(LWS_WITH_TLS_PASSTHROUGH) && defined(LWS_ROLE_QUIC)
		lws_qpt_conn_proven(wsi, peer);
#endif
		return 0;
	}

	return 1;
}

/* send ECT(0) and be told the ECN bits of what arrives */
void
lws_io_udp_enable_ecn(struct lws *wsi)
{
#if !defined(WIN32) && !defined(_WIN32)
	int opt = 1, tos = 0x02;

	(void)opt; (void)tos;
#if defined(IP_RECVTOS)
	if (setsockopt(wsi->io->desc.sockfd, IPPROTO_IP, IP_RECVTOS, &opt, sizeof(opt)))
		lwsl_wsi_info(wsi, "setsockopt IP_RECVTOS failed");
#endif
#if defined(LWS_WITH_IPV6) && defined(IPV6_RECVTCLASS)
	if (setsockopt(wsi->io->desc.sockfd, IPPROTO_IPV6, IPV6_RECVTCLASS, &opt, sizeof(opt)))
		lwsl_wsi_info(wsi, "setsockopt IPV6_RECVTCLASS failed");
#endif
#if defined(IP_TOS)
	if (setsockopt(wsi->io->desc.sockfd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos)))
		lwsl_wsi_info(wsi, "setsockopt IP_TOS failed");
#endif
#if defined(LWS_WITH_IPV6) && defined(IPV6_TCLASS)
	if (setsockopt(wsi->io->desc.sockfd, IPPROTO_IPV6, IPV6_TCLASS, &tos, sizeof(tos)))
		lwsl_wsi_info(wsi, "setsockopt IPV6_TCLASS failed");
#endif
#else
	(void)wsi;
#endif
}

/*
 * A quic netconn is born as one wsi and goes on as another: the socket, its
 * place in the poll set and its event-library watcher move to nwsi.  Returns
 * 1 when the fd table could not be moved over, and the caller closes nwsi,
 * which by then holds the socket.  The transfer io_ops op, lws_io_transfer_pollfd().
 */
int
lws_io_udp_transfer_socket(struct lws *wsi, struct lws *nwsi)
{
#if defined(LWS_WITH_TLS)
	/* the tls session goes with the socket */
	lws_tls_transfer_wsi(wsi, nwsi);
#if defined(LWS_ROLE_QUIC)
	lws_tls_quic_migrate_wsi(wsi, nwsi);
#endif
#endif
	nwsi->io->desc = wsi->io->desc;
	/* a transport in place of the socket goes with it */
	nwsi->io->transport = wsi->io->transport;
	nwsi->io->transport_opaque = wsi->io->transport_opaque;
	wsi->io->transport = NULL;
	wsi->io->transport_opaque = NULL;
	memcpy(nwsi->io->pstack, wsi->io->pstack, sizeof(nwsi->io->pstack));
	nwsi->io->pstack_count = wsi->io->pstack_count;
#if defined(LWS_WITH_TLS_PASSTHROUGH) && defined(LWS_ROLE_QUIC)
	/*
	 * So does the connection's part in its relay entry: it is the new wsi
	 * whose QUIC proves, moves and finally releases it, not the old one,
	 * which goes on as a stream and must not release it when that ends
	 */
	nwsi->io->relay_lport = wsi->io->relay_lport;
	nwsi->io->relay_proven = wsi->io->relay_proven;
	wsi->io->relay_proven = 0;
#endif
#if defined(LWS_WITH_UDP)
	nwsi->io->udp = wsi->io->udp;
	wsi->io->udp = NULL;
#if defined(LWS_WITH_CLIENT)
	/* and so do its other addresses, if it still has them */
	nwsi->io->dgram_alt = wsi->io->dgram_alt;
	wsi->io->dgram_alt = NULL;
	if (nwsi->io->dgram_alt)
		nwsi->io->dgram_alt->wsi = nwsi;
#endif
#endif
	if (lws_socket_is_valid(wsi->io->desc.sockfd)) {
		struct lws_context_per_thread *pt = &wsi->a.context->pt[(int)wsi->tsi];

		lws_pt_lock(pt, __func__);
		if (__remove_wsi_socket_from_fds(wsi)) {
			lws_pt_unlock(pt);
			return 1;
		}
		wsi->io->desc.sockfd = LWS_SOCK_INVALID;
	#if defined(LWS_WITH_EVENT_LIBS)
		if (wsi->a.context->event_loop_ops->evlib_size_wsi) {
			/*
			 * The evlib's watchers may hold the old block's
			 * addresses (libev's embedded ev_io, libevent's
			 * callback arg) or the old wsi (libuv handle data,
			 * glib source, sd-event userdata): let it re-home
			 * them, a raw copy only suits an evlib that says so.
			 */
			if (wsi->a.context->event_loop_ops->migrate_wsi)
				wsi->a.context->event_loop_ops->migrate_wsi(wsi, nwsi);
			else {
				memcpy(nwsi->io->evlib_wsi, wsi->io->evlib_wsi, wsi->a.context->event_loop_ops->evlib_size_wsi);
				memset(wsi->io->evlib_wsi, 0, wsi->a.context->event_loop_ops->evlib_size_wsi);
			}
		}
	#endif
		if (__insert_wsi_socket_into_fds(wsi->a.context, nwsi)) {
			lws_pt_unlock(pt);
			return 1;
		}
		lws_pt_unlock(pt);
	}

	return 0;
}
#endif /* LWS_WITH_UDP */
