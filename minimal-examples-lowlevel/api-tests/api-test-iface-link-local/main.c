/*
 * lws-api-test-iface-link-local
 *
 * Written in 2026 by Albert Ribes
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * A server vhost given an iface by name listens on the iface's addresses,
 * also when it has none for one af, or only a link-local ipv6 one:
 *
 *  - no ipv6 address, as on an interface with ipv6 disabled, or one down at
 *    startup: the vhost listens on ipv4.  Its ipv6 listen socket must not be
 *    bound to the ipv4 address mapped to ipv6, which a v6-only socket can't
 *    take, failing the vhost.  Asked for any free port, it keeps the one ipv4
 *    chose.  A client bound to the iface does use the mapped address: its
 *    socket is not v6-only, and it reaches a peer at a mapped address.  Only
 *    with LWS_WITH_IPV4: in an IPv6-only build, such an iface is not usable
 *    at all.
 *
 *  - only a link-local ipv6 address, as on an interface of a network with no
 *    ipv6 configuration: the vhost listens there too.  A link-local address
 *    needs the iface's index as the scope id of the bind: a wrong one fails
 *    the bind, and the vhost.
 *
 *  - no ipv4 address, only the link-local ipv6 one: the vhost listens on ipv6,
 *    its ipv4 listen socket waiting for an address, which must not stop the
 *    ipv6 one from listening.  Only with LWS_WITH_IPV4.
 *
 * Making such interfaces needs CAP_NET_ADMIN, so the test enters a user and
 * network namespace of its own, where it has it.  There it brings lo up and
 * removes its ::1, creates a vhost on iface "lo" and connects to 127.0.0.1 on
 * its port, the same for a vhost on any free port, and has an lws client bound
 * to iface "lo" connect to [::ffff:127.0.0.1].  Then it gives lo fe80::1,
 * creates another vhost on iface "lo" and connects to [fe80::1%lo] on its
 * port.  Last it removes 127.0.0.1 from lo, and does the same with a third
 * vhost.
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
#define LL_PORT		7681
#define LL_PORT_V4	7682
#define LL_PORT_V6	7683
#define LL_SKIP		77	/* ctest SKIP_RETURN_CODE */
#define LL_WAIT_TRIES	200	/* 10ms each */
#define LL_CLIENT_US	(5 * LWS_US_PER_SEC)

/* struct in6_ifreq of <linux/ipv6.h>, which clashes with <netinet/in.h> */

struct ll_in6_ifreq {
	struct in6_addr		addr;
	uint32_t		prefixlen;
	int			ifindex;
};

#if defined(LWS_WITH_CLIENT) && defined(LWS_WITH_IPV4)
static lws_sorted_usec_list_t sul_client;
static int client_done, client_ok;

static int
callback_http(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	      void *in, size_t len)
{
	switch (reason) {
	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_err("%s: client: %s\n", __func__,
			 in ? (const char *)in : "(null)");
		client_done = 1;
		break;

	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
		/*
		 * He reached the vhost, which is all we wanted to know: he
		 * goes with the context
		 */
		client_ok = client_done = 1;
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}
#else
#define callback_http lws_callback_http_dummy
#endif

static const struct lws_protocols protocols[] = {
	{ "http", callback_http, 0, 0, 0, NULL, 0 },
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
	struct ll_in6_ifreq r;

	memset(&r, 0, sizeof(r));
	if (inet_pton(AF_INET6, addr, &r.addr) != 1)
		return 1;
	r.prefixlen = prefixlen;
	r.ifindex = ifindex;

	return ioctl(fd, req, &r) < 0;
}

/*
 * Bring lo up and leave it with no ipv6 address: 127.0.0.1 only
 */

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

/* give lo fe80::1, its only ipv6 address */

static int
lo_link_local(int ifindex)
{
	int fd, e;

	fd = socket(AF_INET6, SOCK_DGRAM, 0);
	if (fd < 0)
		return 1;

	e = ipv6_addr(fd, SIOCSIFADDR, ifindex, "fe80::1", 64);
	if (e)
		lwsl_user("%s: errno %d\n", __func__, errno);
	close(fd);

	return e;
}

#if defined(LWS_WITH_IPV4)
/* remove 127.0.0.1, lo's only ipv4 address: setting it to 0.0.0.0 does that */

static int
lo_no_ipv4(void)
{
	struct sockaddr_in *sin;
	struct ifreq ifr;
	int fd, e;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return 1;

	memset(&ifr, 0, sizeof(ifr));
	lws_strncpy(ifr.ifr_name, "lo", sizeof(ifr.ifr_name));
	sin = (struct sockaddr_in *)&ifr.ifr_addr;
	sin->sin_family = AF_INET;

	e = ioctl(fd, SIOCSIFADDR, &ifr) < 0;
	if (e)
		lwsl_user("%s: errno %d\n", __func__, errno);
	close(fd);

	return e;
}
#endif

/*
 * Wait until fe80::1 can be bound to.  lo does no DAD, but the kernel still
 * ends it from a work queue: until then the address is tentative, and a bind
 * to it fails with EADDRNOTAVAIL.
 */

static int
wait_link_local(int ifindex)
{
	struct sockaddr_in6 sin6;
	int fd, n, tries = LL_WAIT_TRIES;

	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_family = AF_INET6;
	sin6.sin6_scope_id = (uint32_t)ifindex;
	if (inet_pton(AF_INET6, "fe80::1", &sin6.sin6_addr) != 1)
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

/*
 * connect to 127.0.0.1:port, or with ifindex to [fe80::1%lo]:port: the kernel
 * completes it if we listen there
 */

static int
connect_lo(int ifindex, int port)
{
	lws_sockaddr46 sa46;
	int fd, n;

	memset(&sa46, 0, sizeof(sa46));
	if (ifindex) {
		sa46.sa6.sin6_family = AF_INET6;
		sa46.sa6.sin6_port = htons((uint16_t)port);
		sa46.sa6.sin6_scope_id = (uint32_t)ifindex;
		n = inet_pton(AF_INET6, "fe80::1", &sa46.sa6.sin6_addr);
	} else {
		sa46.sa4.sin_family = AF_INET;
		sa46.sa4.sin_port = htons((uint16_t)port);
		n = inet_pton(AF_INET, "127.0.0.1", &sa46.sa4.sin_addr);
	}
	if (n != 1)
		return 1;

	fd = socket(sa46.sa4.sin_family, SOCK_STREAM, 0);
	if (fd < 0)
		return 1;

	n = connect(fd, (struct sockaddr *)&sa46, ifindex ? sizeof(sa46.sa6) :
							    sizeof(sa46.sa4));
	if (n)
		lwsl_err("%s: connect port %d: errno %d\n", __func__, port,
			 errno);
	close(fd);

	return !!n;
}

/* create a vhost on iface "lo", port 0 for any free one, and connect to it */

static int
vhost_on_lo(struct lws_context *cx, struct lws_context_creation_info *info,
	    const char *name, int port, int ifindex)
{
	struct lws_vhost *vh;

	info->vhost_name = name;
	info->port = port;
	info->iface = "lo";
	info->protocols = protocols;

	vh = lws_create_vhost(cx, info);
	if (!vh) {
		lwsl_err("%s: can't listen on iface lo\n", name);
		return 1;
	}

	port = lws_get_vhost_listen_port(vh);
	if (port <= 0) {
		lwsl_err("%s: listening on no port\n", name);
		return 1;
	}

	return connect_lo(ifindex, port);
}

#if defined(LWS_WITH_CLIENT) && defined(LWS_WITH_IPV4)
static void
sul_client_cb(lws_sorted_usec_list_t *sul)
{
	(void)sul;

	lwsl_err("%s: client timed out\n", __func__);
	client_done = 1;
}

/*
 * An lws client bound to iface "lo", which has no ipv6 address, connects to
 * the vhost at port by its ipv4 address mapped to ipv6
 */

static int
client_mapped(struct lws_context *cx, int port)
{
	struct lws_client_connect_info i;

	memset(&i, 0, sizeof(i));
	i.context	= cx;
	i.iface		= "lo";
	i.address	= "::ffff:127.0.0.1";
	i.port		= port;
	i.path		= "/";
	i.host		= i.address;
	i.origin	= i.address;
	i.method	= "GET";
	i.protocol	= protocols[0].name;

	lws_sul_schedule(cx, 0, &sul_client, sul_client_cb, LL_CLIENT_US);

	if (!lws_client_connect_via_info(&i))
		client_done = 1;

	while (!client_done && lws_service(cx, 0) >= 0)
		;

	lws_sul_cancel(&sul_client);

	if (!client_ok)
		lwsl_err("%s: no connection from iface lo to %s\n", __func__,
			 i.address);

	return !client_ok;
}
#endif

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	struct lws_context *cx;
	int ifindex, e = 1;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);
	info.protocols = protocols;

	lwsl_user("LWS API selftest: iface with no ipv4, no ipv6 or a link-local "
		  "ipv6 address\n");

	/*
	 * Nothing of lws is under test until lo has its address: a machine
	 * that can't make that isn't one where lws failed
	 */

	if (enter_netns()) {
		lwsl_user("Can't have a network namespace, skipping\n");
		return LL_SKIP;
	}

	ifindex = (int)if_nametoindex("lo");
	if (!ifindex || lo_no_ipv6(ifindex)) {
		lwsl_user("Can't leave lo with no ipv6 address, skipping\n");
		return LL_SKIP;
	}

	cx = lws_create_context(&info);
	if (!cx) {
		lwsl_err("lws init failed\n");
		goto bail;
	}

	e = 0;

#if defined(LWS_WITH_IPV4)
	/*
	 * No ipv6 address: the vhost listens on ipv4, its ipv6 listen socket
	 * waiting for one
	 */

	e = vhost_on_lo(cx, &info, "v4", LL_PORT_V4, 0);

	/* ...and on any free port, the one ipv4 chose stays */

	if (!e)
		e = vhost_on_lo(cx, &info, "v4any", 0, 0);

#if defined(LWS_WITH_CLIENT)
	/* a client's socket can bind the mapped address, and still does */

	if (!e)
		e = client_mapped(cx, LL_PORT_V4);
#endif
#endif

	if (!e && (lo_link_local(ifindex) || wait_link_local(ifindex))) {
		lwsl_user("Can't give lo a link-local address, skipping\n");
		lws_context_destroy(cx);
		return LL_SKIP;
	}

	/* the vhost fails if its ipv6 listen socket can't be bound */

	if (!e)
		e = vhost_on_lo(cx, &info, "ll", LL_PORT, ifindex);

#if defined(LWS_WITH_IPV4)
	/*
	 * No ipv4 address: the vhost listens on ipv6, its ipv4 listen socket
	 * waiting for one
	 */

	if (!e && lo_no_ipv4()) {
		lwsl_user("Can't leave lo with no ipv4 address, skipping\n");
		lws_context_destroy(cx);
		return LL_SKIP;
	}

	if (!e)
		e = vhost_on_lo(cx, &info, "v6", LL_PORT_V6, ifindex);
#endif

	lws_context_destroy(cx);

bail:
	lwsl_user("Completed: %s\n", e ? "FAIL" : "PASS");

	return e;
}
