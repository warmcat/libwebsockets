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
 *
 *  Included from lib/private-lib-core.h if no explicit platform
 */

#include <fcntl.h>
#include <strings.h>
#include <unistd.h>

#if defined(LWS_HAVE_MALLOC_USABLE_SIZE)
#include <malloc.h>
/* how much heap an allocation really holds, so lws can account for it */
#define LWS_PLAT_ALLOC_SIZE
#define lws_plat_alloc_size(_p) malloc_usable_size(_p)
#endif

#if defined(LWS_WITH_CRASH_BACKTRACE)
/* lws_plat_callers() can say who called, through execinfo */
#define LWS_PLAT_CALLERS
#endif

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <poll.h>
#include <netdb.h>

#ifndef __cplusplus
#include <errno.h>
#endif
#include <netdb.h>
#include <signal.h>

#include <sys/socket.h>
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/mman.h>
#include <sys/un.h>
#if defined(LWS_HAVE_EVENTFD)
#include <sys/eventfd.h>
#endif

#if defined(__APPLE__)
#include <machine/endian.h>
#endif
#if defined(__FreeBSD__)
#include <sys/endian.h>
#endif
#if defined(__linux__)
#include <endian.h>
#include <linux/if_packet.h>
#include <net/if.h>
#endif
#if defined(__QNX__)
	/*
	 * SDP8's io-sock <sys/param.h> provides the BSD 1234 / 4321 set.  Only
	 * older SDPs, where it doesn't, need them made up from <gulliver.h>;
	 * redefining them over SDP8's is a -Werror build break.
	 */
	#include <sys/param.h>
	#include <gulliver.h>
	#if !defined(LITTLE_ENDIAN)
		#define LITTLE_ENDIAN 1234
	#endif
	#if !defined(BIG_ENDIAN)
		#define BIG_ENDIAN 4321
	#endif
	#if !defined(BYTE_ORDER)
		#if defined(__BIGENDIAN__)
			#define BYTE_ORDER BIG_ENDIAN
		#else
			#define BYTE_ORDER LITTLE_ENDIAN
		#endif
	#endif
#endif

#if defined(__sun) && defined(__GNUC__)

#include <arpa/nameser_compat.h>

#if !defined (BYTE_ORDER)
#define BYTE_ORDER __BYTE_ORDER__
#endif

#if !defined(LITTLE_ENDIAN)
#define LITTLE_ENDIAN __ORDER_LITTLE_ENDIAN__
#endif

#if !defined(BIG_ENDIAN)
#define BIG_ENDIAN __ORDER_BIG_ENDIAN__
#endif

#endif /* sun + GNUC */

#if !defined(BYTE_ORDER)
#define BYTE_ORDER __BYTE_ORDER
#endif
#if !defined(LITTLE_ENDIAN)
#define LITTLE_ENDIAN __LITTLE_ENDIAN
#endif
#if !defined(BIG_ENDIAN)
#define BIG_ENDIAN __BIG_ENDIAN
#endif

#if defined(LWS_BUILTIN_GETIFADDRS)
#include "./misc/getifaddrs.h"
#else

#if defined(__HAIKU__)
#define _BSD_SOURCE
#endif
#include <ifaddrs.h>

#endif

#if defined (__sun) || defined(__HAIKU__) || defined(__QNX__) || defined(__ANDROID__) || defined(__NuttX__)
#include <syslog.h>

#if defined(__ANDROID__)
#include <sys/resource.h>
#endif

#else
#include <sys/syslog.h>
#endif

#if defined(__QNX__) && !defined(TCP_KEEPIDLE)
/* older io-pkt SDPs lack these in <netinet/tcp.h>, SDP8 io-sock has them */
# include "netinet/tcp_var.h"
# define TCP_KEEPINTVL TCPCTL_KEEPINTVL
# define TCP_KEEPIDLE  TCPCTL_KEEPIDLE
# define TCP_KEEPCNT   TCPCTL_KEEPCNT
#endif

#if defined (__sun)
	#include <sys/ethernet.h>
	#if !defined(ETHER_ADDR_LEN) && defined(ETHERADDRL)
		#define ETHER_ADDR_LEN ETHERADDRL
	#endif
#endif

#define LWS_ERRNO errno
#define LWS_EAGAIN EAGAIN
#define LWS_EALREADY EALREADY
#define LWS_EINPROGRESS EINPROGRESS
#define LWS_EINTR EINTR
#define LWS_EISCONN EISCONN
#define LWS_ENOTCONN ENOTCONN
#define LWS_EWOULDBLOCK EWOULDBLOCK
#define LWS_EADDRINUSE EADDRINUSE
#define lws_set_blocking_send(wsi)
#define LWS_SOCK_INVALID (-1)

struct lws_context;

/*
 * With info.fd_limit_per_thread below the process fd limit
 * (max_fds_unrelated_to_ulimit), wsi are not found by indexing a table with
 * the fd, but by searching context->lws_lookup_slots.  Each service thread
 * has fd_limit_per_thread slots of its own, changed only for its own wsi and
 * under its pt lock, so threads never compete for a slot.  A slot keeps the
 * fd it was entered for, so a search compares fds and never dereferences a
 * wsi, which may be another thread's and being freed.
 */
struct lws_fd_slot {
	struct lws		*wsi;
	int			fd;	/* LWS_SOCK_INVALID if unused */
};

struct lws *
wsi_from_fd_tsi(const struct lws_context *context, int tsi, int fd);
struct lws *
wsi_from_fd(const struct lws_context *context, int fd);

int
insert_wsi(const struct lws_context *context, struct lws *wsi);

struct lws_dhcpc_ifstate;
int
lws_plat_ifconfig(int fd, struct lws_dhcpc_ifstate *is);

void
delete_from_fd_tsi(const struct lws_context *context, int tsi, int fd);

#ifndef LWS_NO_FORK
#ifdef LWS_HAVE_SYS_PRCTL_H
#include <sys/prctl.h>
#endif
#endif

#define compatible_close(x) close(x)
#define compatible_file_close(fd) close(fd)
#define lws_plat_socket_offset() (0)

/*
 * Mac OSX as well as iOS do not define the MSG_NOSIGNAL flag,
 * but happily have something equivalent in the SO_NOSIGPIPE flag.
 */
#ifdef __APPLE__
/* iOS SDK 12+ seems to define it, undef it for compatibility both ways */
#undef MSG_NOSIGNAL
#define MSG_NOSIGNAL SO_NOSIGPIPE
#endif

/*
 * Solaris 11.X only supports POSIX 2001, MSG_NOSIGNAL appears in
 * POSIX 2008.
 */
#if defined(__sun) && !defined(MSG_NOSIGNAL)
 #define MSG_NOSIGNAL 0
#endif

int
lws_plat_rawudp_broadcast(uint8_t *p, const uint8_t *canned, size_t canned_len,
			  size_t n, int fd, const char *iface);

int
lws_plat_if_up(const char *ifname, int fd, int up);
