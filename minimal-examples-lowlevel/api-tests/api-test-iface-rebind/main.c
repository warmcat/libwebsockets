/*
 * lws-api-test-iface-rebind
 *
 * Written in 2026 by Albert Ribes
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * A server vhost given an iface by name listens again when the iface's
 * addresses change, as soon as netlink tells us, rather than at the periodic
 * retry of the vhosts that wait for their iface (every 30s):
 *
 *  - its ipv4 address changes, eg, a new DHCP lease: the vhost listens on the
 *    new one
 *
 *  - it gets an ipv6 address, having none when the vhost was created: the
 *    vhost listens on it as well
 *
 *  - that was a link-local one, and it gets a global one too: the vhost
 *    listens on the global one, as it would had it been created now
 *
 *  - it gets another global one: the vhost goes on listening on the first.
 *    An address added to an iface doesn't take a server away from the one it
 *    is reached at
 *
 * Changing the addresses of an interface needs CAP_NET_ADMIN, so the test
 * enters a user and network namespace of its own, where it has it.  There it
 * brings lo up and removes its ::1, creates a vhost on iface "lo" and connects
 * to 127.0.0.1 on its port.  Then it changes the ipv4 address of lo to
 * 10.9.0.1, and gives it up to 3s, servicing lws, to accept a connection there.
 * Then it gives lo fe80::1, and the same time to accept one at [fe80::1%lo],
 * and 2001:db8::1, and the same at [2001:db8::1].  Last it gives lo
 * 2001:db8::2 as well, and [2001:db8::1] must accept a connection every 50ms
 * of the second after.
 *
 * Where it can't have the namespaces, or can't change the addresses of lo
 * there (eg, ipv6 is disabled), there is nothing of lws to test: it exits 77,
 * which ctest shows as skipped.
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
#define LR_PORT		7681
#define LR_SKIP		77	/* ctest SKIP_RETURN_CODE */
#define LR_TICK_US	(50 * LWS_US_PER_MS)
#define LR_TICKS	60	/* 3s, far short of the periodic retry */
#define LR_KEEP_TICKS	20	/* 1s: a listen socket that moves goes at once */

/* struct in6_ifreq of <linux/ipv6.h>, which clashes with <netinet/in.h> */

struct lr_in6_ifreq {
	struct in6_addr		addr;
	uint32_t		prefixlen;
	int			ifindex;
};

/* what wait_listen() or wait_keeps() looks at, tried on each tick */

static struct {
	lws_sorted_usec_list_t	sul;
	struct lws_context	*cx;
	const char		*ads;
	int			ifindex;
	int			ticks;
	char			keeps;	/* it must accept on every tick */
	char			done;
	char			ok;
} lr;

static const struct lws_protocols protocols[] = {
	{ "http", lws_callback_http_dummy, 0, 0, 0, NULL, 0 },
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
	struct lr_in6_ifreq r;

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

#if defined(LWS_WITH_IPV4)
/* change the ipv4 address of lo to ads: the old one goes */

static int
lo_set_ipv4(const char *ads)
{
	struct sockaddr_in *sin;
	struct ifreq ifr;
	int fd, e = 1;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return 1;

	memset(&ifr, 0, sizeof(ifr));
	lws_strncpy(ifr.ifr_name, "lo", sizeof(ifr.ifr_name));
	sin = (struct sockaddr_in *)&ifr.ifr_addr;
	sin->sin_family = AF_INET;

	if (inet_pton(AF_INET, ads, &sin->sin_addr) == 1 &&
	    ioctl(fd, SIOCSIFADDR, &ifr) >= 0)
		e = 0;
	else
		lwsl_user("%s: errno %d\n", __func__, errno);
	close(fd);

	return e;
}
#endif

#if defined(LWS_WITH_IPV6)
/* give lo the ipv6 address ads/64 as well as what it has */

static int
lo_add_ipv6(int ifindex, const char *ads)
{
	int fd, e;

	fd = socket(AF_INET6, SOCK_DGRAM, 0);
	if (fd < 0)
		return 1;

	e = ipv6_addr(fd, SIOCSIFADDR, ifindex, ads, 64);
	if (e)
		lwsl_user("%s: errno %d\n", __func__, errno);
	close(fd);

	return e;
}
#endif

/*
 * connect to ads, with ifindex as the scope id if it is ipv6, on our port:
 * the kernel completes it if we listen there
 */

static int
connect_to(const char *ads, int ifindex)
{
	lws_sockaddr46 sa46;
	socklen_t len;
	int fd, n;

	memset(&sa46, 0, sizeof(sa46));
	if (lws_sa46_parse_numeric_address(ads, &sa46))
		return 1;

	len = sizeof(sa46.sa4);
	sa46.sa4.sin_port = htons(LR_PORT);
#if defined(LWS_WITH_IPV6)
	if (sa46.sa4.sin_family == AF_INET6) {
		len = sizeof(sa46.sa6);
		sa46.sa6.sin6_port = htons(LR_PORT);
		sa46.sa6.sin6_scope_id = (uint32_t)ifindex;
	}
#endif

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
	int e = connect_to(lr.ads, lr.ifindex);

	(void)sul;

	if (lr.keeps) {
		/* done at the first one refused, or when all were accepted */
		if (e || ++lr.ticks == LR_KEEP_TICKS) {
			lr.ok = (char)!e;
			lr.done = 1;
			return;
		}
	} else {
		if (!e) {
			lr.ok = lr.done = 1;
			return;
		}

		if (++lr.ticks == LR_TICKS) {
			lr.done = 1;
			return;
		}
	}

	lws_sul_schedule(lr.cx, 0, &lr.sul, sul_tick_cb, LR_TICK_US);
}

/*
 * Service lws, which hears of the address change on its netlink socket
 * meanwhile: until ads accepts a connection on our port, or we give up; or,
 * with keeps, for as long as ads accepts one on every tick, which it must
 * until we stop
 */

static int
wait_ticks(struct lws_context *cx, const char *ads, int ifindex, int keeps)
{
	lr.cx		= cx;
	lr.ads		= ads;
	lr.ifindex	= ifindex;
	lr.ticks	= 0;
	lr.keeps	= (char)keeps;
	lr.done		= 0;
	lr.ok		= 0;

	lws_sul_schedule(cx, 0, &lr.sul, sul_tick_cb, 0);

	while (!lr.done && lws_service(cx, 0) >= 0)
		;

	lws_sul_cancel(&lr.sul);

	if (!lr.ok)
		lwsl_err("%s: %s at %s port %d\n", __func__,
			 keeps ? "no longer listening" : "nothing listening",
			 ads, LR_PORT);

	return !lr.ok;
}

static int
wait_listen(struct lws_context *cx, const char *ads, int ifindex)
{
	return wait_ticks(cx, ads, ifindex, 0);
}

#if defined(LWS_WITH_IPV6)
static int
wait_keeps(struct lws_context *cx, const char *ads, int ifindex)
{
	return wait_ticks(cx, ads, ifindex, 1);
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

	lwsl_user("LWS API selftest: vhost listens again when its iface's "
		  "addresses change\n");

	/*
	 * Nothing of lws is under test until lo has its address: a machine
	 * that can't make that isn't one where lws failed
	 */

	if (enter_netns()) {
		lwsl_user("Can't have a network namespace, skipping\n");
		return LR_SKIP;
	}

	ifindex = (int)if_nametoindex("lo");
	if (!ifindex || lo_no_ipv6(ifindex)) {
		lwsl_user("Can't leave lo with no ipv6 address, skipping\n");
		return LR_SKIP;
	}

	cx = lws_create_context(&info);
	if (!cx) {
		lwsl_err("lws init failed\n");
		goto bail;
	}

	info.vhost_name	= "rebind";
	info.port	= LR_PORT;
	info.iface	= "lo";

	if (!lws_create_vhost(cx, &info)) {
		lwsl_err("can't create the vhost on iface lo\n");
		goto destroy;
	}

	e = 0;

#if defined(LWS_WITH_IPV4)
	/* it listens on lo's ipv4 address, and then on the new one */

	e = wait_listen(cx, "127.0.0.1", 0);

	if (!e && lo_set_ipv4("10.9.0.1")) {
		lwsl_user("Can't change the ipv4 address of lo, skipping\n");
		lws_context_destroy(cx);
		return LR_SKIP;
	}

	if (!e)
		e = wait_listen(cx, "10.9.0.1", 0);
#endif

#if defined(LWS_WITH_IPV6)
	/* its ipv6 listen socket waited for an address: it has one now */

	if (!e && lo_add_ipv6(ifindex, "fe80::1")) {
		lwsl_user("Can't give lo a link-local address, skipping\n");
		lws_context_destroy(cx);
		return LR_SKIP;
	}

	if (!e)
		e = wait_listen(cx, "fe80::1", ifindex);

	/* a global address as well: that is where it listens now */

	if (!e && lo_add_ipv6(ifindex, "2001:db8::1")) {
		lwsl_user("Can't give lo a global address, skipping\n");
		lws_context_destroy(cx);
		return LR_SKIP;
	}

	if (!e)
		e = wait_listen(cx, "2001:db8::1", 0);

	/* another global address: it stays on the one it has */

	if (!e && lo_add_ipv6(ifindex, "2001:db8::2")) {
		lwsl_user("Can't give lo a second global address, skipping\n");
		lws_context_destroy(cx);
		return LR_SKIP;
	}

	if (!e)
		e = wait_keeps(cx, "2001:db8::1", 0);
#endif

destroy:
	lws_context_destroy(cx);

bail:
	lwsl_user("Completed: %s\n", e ? "FAIL" : "PASS");

	return e;
}
