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
#include <lwip/netif.h>
#if defined(LWS_WITH_MBEDTLS)
#if defined(LWS_HAVE_MBEDTLS_NET_SOCKETS) || defined(LWS_HAVE_MBEDTLS_V4)
/* net_sockets.h carries mbedtls_net_context + MBEDTLS_ERR_NET_* even when
 * MBEDTLS_NET_C is off; the legacy mbedtls/net.h was removed in mbedTLS 4 */
#include "mbedtls/net_sockets.h"
#else
#include "mbedtls/net.h"
#endif
#endif

/*
 * would the socket under wsi, the connection owning it, block a write now.
 * Asked by IO's lws_io_tx_choked_pollfd() only for a valid socket that is
 * not under a transport.
 */
int
lws_plat_tx_choked(struct lws *wsi)
{
	struct timeval tv = { 0, 0 };
	fd_set writefds;
	int n;

	FD_ZERO(&writefds);
	FD_SET(wsi->io->desc.sockfd, &writefds);

	n = select(wsi->io->desc.sockfd + 1, NULL, &writefds, NULL, &tv);
	if (n < 0)
		return 1; /* choked */

	return !n; /* n = 0 = not writable = choked */
}

int
lws_poll_listen_fd(struct lws_pollfd *fd)
{
	fd_set readfds;
	struct timeval tv = { 0, 0 };

	FD_ZERO(&readfds);
	FD_SET(fd->fd, &readfds);

	return select(fd->fd + 1, &readfds, NULL, NULL, &tv);
}

/*
 * Sockets are lwIP's: the plain posix names close(), fcntl(), read(), write()
 * only reach lwIP where the platform routes them there, eg, esp-idf's VFS.
 * Elsewhere, eg, the pico sdk, they're newlib's, that know nothing of
 * sockets, so we always use lwIP's own.
 *
 * Not lwip_fcntl() with O_NONBLOCK either: lwIP has its own O_NONBLOCK
 * unless it sees the libc's fcntl.h, which it may not where we do.  FIONBIO
 * is only lwIP's.
 */

int
lws_plat_set_nonblocking(lws_sockfd_type fd)
{
	int nb = 1;

	return lwip_ioctl(fd, FIONBIO, &nb) < 0;
}

int
lws_plat_set_udp_bufs(lws_sockfd_type fd)
{
	/* lwip has no SO_SNDBUF, and an MCU has nowhere near 4MiB to give */
	(void)fd;

	return 0;
}

int
lws_plat_rx_pending(lws_sockfd_type fd, size_t *pending)
{
	/* lwip only answers FIONREAD in some configurations: say we can't */
	(void)fd;
	(void)pending;

	return -1;
}

int
lws_plat_set_socket_options(struct lws_vhost *vhost, int fd, int unix_skt)
{
	int optval = 1;
	socklen_t optlen = sizeof(optval);

#if defined(__APPLE__) || \
    defined(__FreeBSD__) || defined(__FreeBSD_kernel__) || \
    defined(__NetBSD__) || \
    defined(__OpenBSD__)
	struct protoent *tcp_proto;
#endif

	if (vhost->ka_time) {
		/* enable keepalive on this socket */
		optval = 1;
		if (lwip_setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE,
			       (const void *)&optval, optlen) < 0)
			return 1;

#if defined(__APPLE__) || \
    defined(__FreeBSD__) || defined(__FreeBSD_kernel__) || \
    defined(__NetBSD__) || \
        defined(__CYGWIN__) || defined(__OpenBSD__) || defined (__sun)

		/*
		 * didn't find a way to set these per-socket, need to
		 * tune kernel systemwide values
		 */
#else
		/* set the keepalive conditions we want on it too */
		optval = vhost->ka_time;
		if (lwip_setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE,
			       (const void *)&optval, optlen) < 0)
			return 1;

		optval = vhost->ka_interval;
		if (lwip_setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL,
			       (const void *)&optval, optlen) < 0)
			return 1;

		optval = vhost->ka_probes;
		if (lwip_setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT,
			       (const void *)&optval, optlen) < 0)
			return 1;
#endif
	}

	/* Disable Nagle */
	optval = 1;
	if (lwip_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &optval, optlen) < 0)
		return 1;

	return lws_plat_set_nonblocking(fd);
}

static const int ip_opt_lws_flags[] = {
	LCCSCF_IP_LOW_LATENCY, LCCSCF_IP_HIGH_THROUGHPUT,
	LCCSCF_IP_HIGH_RELIABILITY, LCCSCF_IP_LOW_COST
}, ip_opt_val[] = {
	IPTOS_LOWDELAY, IPTOS_THROUGHPUT, IPTOS_RELIABILITY, IPTOS_MINCOST
};
#if !defined(LWS_WITH_NO_LOGS)
static const char *ip_opt_names[] = {
	"LOWDELAY", "THROUGHPUT", "RELIABILITY", "MINCOST"
};
#endif

int
lws_plat_set_socket_dontfrag(lws_sockfd_type fd, int af)
{
	/* lwIP has no way to ask for it */
	(void)fd;
	(void)af;

	return 0;
}

int
lws_plat_set_socket_options_ip(lws_sockfd_type fd, uint8_t pri, int lws_flags)
{
	int optval = (int)pri, ret = 0, n;
	socklen_t optlen = sizeof(optval);
#if !defined(LWS_WITH_NO_LOGS)
	int en;
#endif

#if defined(SO_PRIORITY)
	if (pri) { /* 0 is the default already */
		if (lwip_setsockopt(fd, SOL_SOCKET, SO_PRIORITY,
				(const void *)&optval, optlen) < 0) {
#if !defined(LWS_WITH_NO_LOGS)
			en = errno;
			lwsl_warn("%s: unable to set socket pri %d: errno %d\n",
				  __func__, (int)pri, en);
#endif
			ret = 1;
		} else
			lwsl_notice("%s: set pri %u\n", __func__, pri);
	}
#endif

	if (lws_flags & LCCSCF_ALLOW_REUSE_ADDR) {
		optval = 1;
		if (lwip_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR,
					(const void *)&optval, optlen) < 0) { 
#if !defined(LWS_WITH_NO_LOGS)
			en = errno;
			lwsl_warn("%s: unable to reuse local addresses: errno %d\n",
				__func__, en);
#endif
			ret = 1;
		} else
			lwsl_notice("%s: set reuse addresses\n", __func__);
	}

	for (n = 0; n < 4; n++) {
		if (!(lws_flags & ip_opt_lws_flags[n]))
			continue;

		optval = (int)ip_opt_val[n];
		if (lwip_setsockopt(fd, IPPROTO_IP, IP_TOS, (const void *)&optval,
			       optlen) < 0) {
#if !defined(LWS_WITH_NO_LOGS)
			en = errno;
			lwsl_warn("%s: unable to set %s: errno %d\n", __func__,
				  ip_opt_names[n], en);
#endif
			ret = 1;
		} else
			lwsl_notice("%s: set ip flag %s\n", __func__,
				    ip_opt_names[n]);
	}

	return ret;
}

/*
 * cast a struct sockaddr_in6 * into addr for ipv6
 *
 * ifname is an lwIP interface name like "st1" or "ap2" (two letters and the
 * netif number), or a numeric address.  We only write addr and return
 * LWS_ITOSA_USABLE when we found an address to write: callers prefill addr
 * with the wildcard, and a vhost restricted to an iface must never listen
 * on every interface because we couldn't resolve it.
 */

int
lws_interface_to_sa(int ipv6, const char *ifname, struct sockaddr_in *addr,
		    size_t addrlen)
{
	int rc = LWS_ITOSA_NOT_EXIST;
	lws_sockaddr46 sa46;
	struct netif *nif;
	size_t n;

	/*
	 * Like freertos-sysinfo.c and lws_get_addr_scope(), we read lwIP's
	 * interface list from outside the tcpip thread; an interface coming
	 * or going during the walk is a race of lwIP's own design here
	 */

	nif = netif_find(ifname);
	if (nif) {
		/* the interface exists, but may have no address we can use */
		rc = LWS_ITOSA_NOT_USABLE;

#if defined(LWS_WITH_IPV6) && LWIP_IPV6
		if (ipv6 && addrlen >= sizeof(struct sockaddr_in6)) {
			struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)addr;
			int i;

			/* as on unix, its first IPv6 address is preferred */

			for (i = 0; i < LWIP_IPV6_NUM_ADDRESSES; i++)
				if (ip6_addr_isvalid(netif_ip6_addr_state(nif, i))) {
					memcpy(&addr6->sin6_addr,
					       netif_ip6_addr(nif, i)->addr, 16);

					return LWS_ITOSA_USABLE;
				}
		}
#endif
#if defined(LWS_WITH_IPV4)
		if (!ip4_addr_isany(netif_ip4_addr(nif))) {
			uint32_t a4 = ip4_addr_get_u32(netif_ip4_addr(nif));

#if defined(LWS_WITH_IPV6)
			if (ipv6) {
				struct sockaddr_in6 *addr6 =
						(struct sockaddr_in6 *)addr;

				if (addrlen < sizeof(struct sockaddr_in6))
					return rc;

				/* map IPv4 to IPv6 */
				memset(&addr6->sin6_addr, 0,
				       sizeof(addr6->sin6_addr));
				addr6->sin6_addr.s6_addr[10] = 0xff;
				addr6->sin6_addr.s6_addr[11] = 0xff;
				memcpy(&addr6->sin6_addr.s6_addr[12], &a4, 4);

				return LWS_ITOSA_USABLE;
			}
#endif
			if (addrlen < sizeof(struct sockaddr_in))
				return rc;

			addr->sin_family = AF_INET;
			addr->sin_addr.s_addr = a4;

			return LWS_ITOSA_USABLE;
		}
#endif

		return rc;
	}

	/*
	 * Not an interface name, it may be a numeric address
	 */

	if (lws_sa46_parse_numeric_address(ifname, &sa46))
		return LWS_ITOSA_NOT_EXIST;

#if defined(LWS_WITH_IPV6) && defined(LWS_WITH_IPV4)
	if (ipv6 && sa46.sa4.sin_family == AF_INET) {
		struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)addr;

		if (addrlen < sizeof(struct sockaddr_in6))
			return LWS_ITOSA_NOT_USABLE;

		/* map IPv4 to IPv6 */
		memset(&addr6->sin6_addr, 0, sizeof(addr6->sin6_addr));
		addr6->sin6_addr.s6_addr[10] = 0xff;
		addr6->sin6_addr.s6_addr[11] = 0xff;
		memcpy(&addr6->sin6_addr.s6_addr[12], &sa46.sa4.sin_addr, 4);

		return LWS_ITOSA_USABLE;
	}
#endif

	/*
	 * The caller's buffer may be a 16-byte struct sockaddr_in, and an IPv6
	 * address can't be bound by the IPv4 listener
	 */

	n = (size_t)sa46_socklen(&sa46);
	if (n > addrlen || (!ipv6 && sa46.sa4.sin_family != AF_INET))
		return LWS_ITOSA_NOT_USABLE;

	memcpy(addr, &sa46, n);

	return LWS_ITOSA_USABLE;
}

const char *
lws_plat_inet_ntop(int af, const void *src, char *dst, socklen_t cnt)
{
	return lwip_inet_ntop(af, src, dst, cnt);
}

int
lws_plat_inet_pton(int af, const char *src, void *dst)
{
	return 1; //  inet_pton(af, src, dst);
}

int
lws_plat_ifname_to_hwaddr(int fd, const char *ifname, uint8_t *hwaddr, int len)
{
	lwsl_err("%s: UNIMPLEMENTED on this platform\n", __func__);

	return -1;
}

int
lws_plat_rawudp_broadcast(uint8_t *p, const uint8_t *canned, size_t canned_len,
			  size_t n, int fd, const char *iface)
{
	lwsl_err("%s: UNIMPLEMENTED on this platform\n", __func__);

	return -1;
}

int
lws_plat_if_up(const char *ifname, int fd, int up)
{
	lwsl_err("%s: UNIMPLEMENTED on this platform\n", __func__);

	return -1;
}

int
lws_plat_BINDTODEVICE(lws_sockfd_type fd, const char *ifname)
{
	/* if no interface specified, it's a no-op everywhere */
	if (!ifname || !ifname[0])
		return 0;

	lwsl_err("%s: UNIMPLEMENTED on this platform\n", __func__);

	return -1;
}

int
lws_plat_ifconfig(int fd, lws_dhcpc_ifstate_t *is)
{
	lwsl_err("%s: UNIMPLEMENTED on this platform\n", __func__);

	return -1;
}

int
lws_plat_vhost_tls_client_ctx_init(struct lws_vhost *vhost)
{
	return 0;
}

#if defined(LWS_WITH_MBEDTLS)
int
lws_plat_mbedtls_net_send(void *ctx, const uint8_t *buf, size_t len)
{
	int fd = ((mbedtls_net_context *) ctx)->fd;
	int ret;

	if (fd < 0)
		return MBEDTLS_ERR_NET_INVALID_CONTEXT;

	ret = lwip_send(fd, buf, len, 0);
	if (ret >= 0)
		return ret;

	if (errno == EAGAIN || errno == EWOULDBLOCK)
		return MBEDTLS_ERR_SSL_WANT_WRITE;

	if (errno == EPIPE || errno == ECONNRESET)
		return MBEDTLS_ERR_NET_CONN_RESET;

	if( errno == EINTR )
		return MBEDTLS_ERR_SSL_WANT_WRITE;

	return MBEDTLS_ERR_NET_SEND_FAILED;
}

int
lws_plat_mbedtls_net_recv(void *ctx, unsigned char *buf, size_t len)
{
	int fd = ((mbedtls_net_context *) ctx)->fd;
	int ret;

	if (fd < 0)
		return MBEDTLS_ERR_NET_INVALID_CONTEXT;

	ret = (int)lwip_recv(fd, buf, len, 0);
	if (ret >= 0)
		return ret;

	if (errno == EAGAIN || errno == EWOULDBLOCK)
		return MBEDTLS_ERR_SSL_WANT_READ;

	if (errno == EPIPE || errno == ECONNRESET)
		return MBEDTLS_ERR_NET_CONN_RESET;

	if (errno == EINTR || !errno)
		return MBEDTLS_ERR_SSL_WANT_READ;

	return MBEDTLS_ERR_NET_RECV_FAILED;
}
#endif

