/*
 * lws-api-test-h3-iface
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * An h3 server vhost given an iface by name has a quic listener beside each
 * of its tcp ones, at the same address of the iface:
 *
 *  - the name is not what the udp socket is bound to: it used to be, which
 *    had it looked up as a dns name, and the vhost served no h3 at all.
 *
 *  - an af the iface has no address for yet doesn't stop the other one
 *    from having its quic listener.
 *
 *  - when the iface gets an address for that af, the vhost listens there
 *    on tcp and on quic.
 *
 * Making such an interface needs CAP_NET_ADMIN, so the test enters a user
 * and network namespace of its own, where it has it.  There it brings lo up
 * and removes its ::1, and creates the vhost on iface "lo".  An h3 client in
 * the same process, that may not fall back to tcp, gets / from 127.0.0.1.
 * Then lo is given 2001:db8::1: once the vhost accepts a tcp connection
 * there, the client gets / from [2001:db8::1], and from 127.0.0.1 again.
 *
 * The vhost listens there at the periodic retry of the vhosts that wait for
 * their iface, every 30s: the test takes that long.
 *
 * Where it can't have the namespaces, or can't give lo those addresses there
 * (eg, ipv6 is disabled), there is nothing of lws to test: it exits 77, which
 * ctest shows as skipped.
 */

#if !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* unshare() */
#endif

#include <libwebsockets.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/*
 * Not a port from lws_get_free_ports(): the network namespace is ours alone,
 * so nothing else can be listening in it
 */
#define HI_PORT		7681
#define HI_SKIP		77	/* ctest SKIP_RETURN_CODE */
#define HI_GET_US	(10 * LWS_US_PER_SEC)
#define HI_TICK_US	(50 * LWS_US_PER_MS)
#define HI_TICKS	800	/* 40s, past the periodic retry */
#define HI_WAIT_TRIES	200	/* 10ms each */
#define HI_V4		"127.0.0.1"
#define HI_V6		"2001:db8::1"

/* struct in6_ifreq of <linux/ipv6.h>, which clashes with <netinet/in.h> */

struct hi_in6_ifreq {
	struct in6_addr		addr;
	uint32_t		prefixlen;
	int			ifindex;
};

static struct {
	lws_sorted_usec_list_t	sul;
	struct lws_context	*cx;
	const char		*ads;	/* what we wait to listen on tcp */
	int			ticks;
	char			done;
	char			ok;
	char			body[16];
	size_t			body_len;
} hi;

struct pss_srv {
	char			sent;
};

/* the server says "ok" to anything */

static int
callback_srv(struct lws *wsi, enum lws_callback_reasons reason,
	     void *user, void *in, size_t len)
{
	uint8_t buf[LWS_PRE + 256], *start = &buf[LWS_PRE], *p = start,
		*end = &buf[sizeof(buf) - 1];
	struct pss_srv *pss = (struct pss_srv *)user;

	switch (reason) {
	case LWS_CALLBACK_HTTP:
		if (lws_add_http_common_headers(wsi, HTTP_STATUS_OK,
						"text/plain", 2, &p, end) ||
		    lws_finalize_write_http_header(wsi, start, &p, end))
			return -1;

		lws_callback_on_writable(wsi);
		return 0;

	case LWS_CALLBACK_HTTP_WRITEABLE:
		if (!pss || pss->sent)
			break;
		pss->sent = 1;
		memcpy(start, "ok", 2);
		if (lws_write(wsi, start, 2, LWS_WRITE_HTTP_FINAL) != 2)
			return -1;
		if (lws_http_transaction_completed(wsi))
			return -1;
		return 0;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

/* the client keeps what fits of the body */

static int
callback_cli(struct lws *wsi, enum lws_callback_reasons reason,
	     void *user, void *in, size_t len)
{
	char buf[LWS_PRE + 256], *px = buf + LWS_PRE;
	int lenx = (int)sizeof(buf) - LWS_PRE;

	switch (reason) {
	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
		if (lws_http_client_read(wsi, &px, &lenx) < 0)
			return -1;
		return 0;

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP_READ:
		if (len > sizeof(hi.body) - 1 - hi.body_len)
			len = sizeof(hi.body) - 1 - hi.body_len;
		memcpy(hi.body + hi.body_len, in, len);
		hi.body_len += len;
		hi.body[hi.body_len] = '\0';
		return 0;

	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:
		hi.ok = hi.done = 1;
		break;

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_err("%s: client: %s\n", __func__,
			 in ? (const char *)in : "(null)");
		hi.done = 1;
		break;

	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		hi.done = 1;
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static const struct lws_protocols protocols_srv[] = {
	{ "h3i", callback_srv, sizeof(struct pss_srv), 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocols protocols_cli[] = {
	{ "h3i", callback_cli, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static int
write_file(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY), n;

	if (fd < 0)
		return 1;

	n = (int)write(fd, s, strlen(s));
	close(fd);

	return n != (int)strlen(s);
}

/*
 * Enter a user and network namespace of our own, as root there.  Returns
 * nonzero if we can't, eg, user namespaces are not allowed here.
 */

static int
enter_netns(void)
{
	uid_t u = getuid();
	gid_t g = getgid();
	char s[64];

	if (unshare(CLONE_NEWUSER | CLONE_NEWNET)) {
		lwsl_user("unshare: errno %d\n", errno);
		return 1;
	}

	lws_snprintf(s, sizeof(s), "0 %u 1", (unsigned int)u);
	if (write_file("/proc/self/uid_map", s))
		return 1;
	/* gid_map may only be written by us after setgroups is denied */
	if (write_file("/proc/self/setgroups", "deny"))
		return 1;
	lws_snprintf(s, sizeof(s), "0 %u 1", (unsigned int)g);

	return write_file("/proc/self/gid_map", s);
}

/* add (or delete) addr/prefixlen on the interface of index ifindex */

static int
ipv6_addr(int fd, unsigned long req, int ifindex, const char *addr,
	  uint32_t prefixlen)
{
	struct hi_in6_ifreq r;

	memset(&r, 0, sizeof(r));
	if (inet_pton(AF_INET6, addr, &r.addr) != 1)
		return 1;
	r.prefixlen = prefixlen;
	r.ifindex = ifindex;

	return ioctl(fd, req, &r) < 0;
}

/* bring lo up and leave it with no ipv6 address: 127.0.0.1 only */

static int
lo_no_ipv6(int ifindex)
{
	struct ifreq ifr;
	int fd, e = 1;

	fd = socket(AF_INET6, SOCK_DGRAM, 0);
	if (fd < 0)
		return 1;

	memset(&ifr, 0, sizeof(ifr));
	lws_strncpy(ifr.ifr_name, "lo", sizeof(ifr.ifr_name));
	if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0)
		goto bail;
	ifr.ifr_flags = (short)(ifr.ifr_flags | IFF_UP);
	if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0)
		goto bail;

	if (ipv6_addr(fd, SIOCDIFADDR, ifindex, "::1", 128))
		goto bail;

	e = 0;

bail:
	if (e)
		lwsl_user("%s: errno %d\n", __func__, errno);
	close(fd);

	return e;
}

/*
 * Give lo HI_V6, and wait until it can be bound to.  lo does no DAD, but
 * the kernel still ends it from a work queue: until then the address is
 * tentative, and a bind to it fails with EADDRNOTAVAIL.
 */

static int
lo_add_ipv6(int ifindex)
{
	struct sockaddr_in6 sin6;
	int fd, n, tries = HI_WAIT_TRIES;

	fd = socket(AF_INET6, SOCK_DGRAM, 0);
	if (fd < 0)
		return 1;

	n = ipv6_addr(fd, SIOCSIFADDR, ifindex, HI_V6, 64);
	close(fd);
	if (n) {
		lwsl_user("%s: errno %d\n", __func__, errno);
		return 1;
	}

	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_family = AF_INET6;
	if (inet_pton(AF_INET6, HI_V6, &sin6.sin6_addr) != 1)
		return 1;

	do {
		fd = socket(AF_INET6, SOCK_STREAM, 0);
		if (fd < 0)
			return 1;
		n = bind(fd, (struct sockaddr *)&sin6, sizeof(sin6));
		close(fd);
		if (!n)
			return 0;
		usleep(10000);
	} while (--tries);

	lwsl_user("%s: bind: errno %d\n", __func__, errno);

	return 1;
}

/* connect to ads on our port: the kernel completes it if we listen there */

static int
connect_to(const char *ads)
{
	lws_sockaddr46 sa46;
	socklen_t len;
	int fd, n;

	memset(&sa46, 0, sizeof(sa46));
	if (lws_sa46_parse_numeric_address(ads, &sa46))
		return 1;

	len = sizeof(sa46.sa4);
	sa46.sa4.sin_port = htons(HI_PORT);
	if (sa46.sa4.sin_family == AF_INET6) {
		len = sizeof(sa46.sa6);
		sa46.sa6.sin6_port = htons(HI_PORT);
	}

	fd = socket(sa46.sa4.sin_family, SOCK_STREAM, 0);
	if (fd < 0)
		return 1;

	n = connect(fd, (struct sockaddr *)&sa46, len);
	close(fd);

	return !!n;
}

static void
sul_tick_cb(lws_sorted_usec_list_t *sul)
{
	(void)sul;

	if (!connect_to(hi.ads)) {
		hi.ok = hi.done = 1;
		return;
	}

	if (++hi.ticks == HI_TICKS) {
		hi.done = 1;
		return;
	}

	lws_sul_schedule(hi.cx, 0, &hi.sul, sul_tick_cb, HI_TICK_US);
}

/*
 * Service lws, which tries the vhosts that wait for their iface again
 * meanwhile, until the vhost accepts a tcp connection at ads, or we give up
 */

static int
wait_listen(struct lws_context *cx, const char *ads)
{
	hi.cx		= cx;
	hi.ads		= ads;
	hi.ticks	= 0;
	hi.done		= 0;
	hi.ok		= 0;

	lws_sul_schedule(cx, 0, &hi.sul, sul_tick_cb, 0);

	while (!hi.done && lws_service(cx, 0) >= 0)
		;

	lws_sul_cancel(&hi.sul);

	if (!hi.ok)
		lwsl_err("%s: nothing listening at %s port %d\n", __func__,
			 ads, HI_PORT);

	return !hi.ok;
}

static void
sul_get_cb(lws_sorted_usec_list_t *sul)
{
	(void)sul;

	lwsl_err("%s: timed out\n", __func__);
	hi.done = 1;
}

/* get / from ads on our port, over h3 or not at all */

static int
h3_get(struct lws_context *cx, struct lws_vhost *vh_cli, const char *ads)
{
	struct lws_client_connect_info i;

	hi.done		= 0;
	hi.ok		= 0;
	hi.body_len	= 0;
	hi.body[0]	= '\0';

	memset(&i, 0, sizeof(i));
	i.context		= cx;
	i.vhost			= vh_cli;
	i.address		= ads;
	i.host			= ads;
	i.origin		= ads;
	i.port			= HI_PORT;
	i.path			= "/";
	i.method		= "GET";
	i.protocol		= protocols_cli[0].name;
	i.alpn			= "h3";
	i.ssl_connection	= LCCSCF_USE_SSL | LCCSCF_ALLOW_SELFSIGNED |
				  LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK;
	/* it must be the quic listener that serves it */
	i.disable_h3_fallback	= 1;

	lws_sul_schedule(cx, 0, &hi.sul, sul_get_cb, HI_GET_US);

	if (!lws_client_connect_via_info(&i))
		hi.done = 1;

	while (!hi.done && lws_service(cx, 0) >= 0)
		;

	lws_sul_cancel(&hi.sul);

	if (!hi.ok || strcmp(hi.body, "ok")) {
		lwsl_err("%s: no h3 from %s port %d\n", __func__, ads, HI_PORT);
		return 1;
	}

	lwsl_user("%s: served over h3 at %s\n", __func__, ads);

	return 0;
}

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	struct lws_vhost *vh_cli = NULL;
	const char *cert, *key;
	struct lws_context *cx;
	int ifindex, e = 1;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	cert = lws_cmdline_option(argc, argv, "--cert");
	key = lws_cmdline_option(argc, argv, "--key");
	if (!cert || !key) {
		lwsl_err("--cert and --key are required\n");
		return 1;
	}

	lwsl_user("LWS API selftest: h3 vhost on an iface by name\n");

	/*
	 * Nothing of lws is under test until lo has its address: a machine
	 * that can't make that isn't one where lws failed
	 */

	if (enter_netns()) {
		lwsl_user("Can't have a network namespace, skipping\n");
		return HI_SKIP;
	}

	ifindex = (int)if_nametoindex("lo");
	if (!ifindex || lo_no_ipv6(ifindex)) {
		lwsl_user("Can't leave lo with no ipv6 address, skipping\n");
		return HI_SKIP;
	}

	info.options = LWS_SERVER_OPTION_EXPLICIT_VHOSTS |
		       LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;
	/* listeners on tcp and udp, and both ends */
	info.fd_limit_per_thread = 0;

	cx = lws_create_context(&info);
	if (!cx) {
		lwsl_err("lws init failed\n");
		goto bail;
	}

	/*
	 * No ipv6 address: the vhost listens on ipv4, on tcp and quic, its
	 * ipv6 listeners waiting for one
	 */

	info.vhost_name			= "srv";
	info.port			= HI_PORT;
	info.iface			= "lo";
	info.protocols			= protocols_srv;
	info.ssl_cert_filepath		= cert;
	info.ssl_private_key_filepath	= key;
	info.alpn			= "h2,http/1.1,h3";

	if (!lws_create_vhost(cx, &info)) {
		lwsl_err("Failed to create the vhost on iface lo\n");
		goto bail1;
	}

	info.vhost_name			= "cli";
	info.port			= CONTEXT_PORT_NO_LISTEN;
	info.iface			= NULL;
	info.protocols			= protocols_cli;
	info.ssl_cert_filepath		= NULL;
	info.ssl_private_key_filepath	= NULL;
	info.alpn			= NULL;

	vh_cli = lws_create_vhost(cx, &info);
	if (!vh_cli) {
		lwsl_err("Failed to create the client vhost\n");
		goto bail1;
	}

	e = h3_get(cx, vh_cli, HI_V4);

	/* an ipv6 address: the vhost listens there as well, on both */

	if (!e && lo_add_ipv6(ifindex)) {
		lwsl_user("Can't give lo %s, skipping\n", HI_V6);
		lws_context_destroy(cx);
		return HI_SKIP;
	}

	if (!e)
		e = wait_listen(cx, HI_V6);
	if (!e)
		e = h3_get(cx, vh_cli, HI_V6);

	/* ...and still where it was */

	if (!e)
		e = h3_get(cx, vh_cli, HI_V4);

bail1:
	lws_context_destroy(cx);

bail:
	lwsl_user("Completed: %s\n", e ? "FAIL" : "PASS");

	return e;
}
