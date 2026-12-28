/*
 * lws-api-test-iface-link-local
 *
 * Written in 2026 by Albert Ribes
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * A server vhost given an iface by name listens on the iface's ipv6 address
 * as well, even when it is a link-local one, as on an interface of a network
 * with no ipv6 configuration.  A link-local address needs the iface's index
 * as the scope id of the bind: a wrong one fails the bind, and the vhost.
 *
 * Making an interface with only a link-local address needs CAP_NET_ADMIN, so
 * the test enters a user and network namespace of its own, where it has it.
 * There it brings lo up, replaces its ::1 by fe80::1, creates a vhost on iface
 * "lo", and connects to [fe80::1%lo] on its port.
 *
 * Where it can't have the namespaces, or can't give lo that address there (eg,
 * ipv6 is disabled), there is nothing of lws to test: it exits 77, which ctest
 * shows as skipped.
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
#define LL_SKIP		77	/* ctest SKIP_RETURN_CODE */
#define LL_WAIT_TRIES	200	/* 10ms each */

/* struct in6_ifreq of <linux/ipv6.h>, which clashes with <netinet/in.h> */

struct ll_in6_ifreq {
	struct in6_addr		addr;
	uint32_t		prefixlen;
	int			ifindex;
};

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
	struct ll_in6_ifreq r;

	memset(&r, 0, sizeof(r));
	if (inet_pton(AF_INET6, addr, &r.addr) != 1)
		return 1;
	r.prefixlen = prefixlen;
	r.ifindex = ifindex;

	return ioctl(fd, req, &r) < 0;
}

/*
 * Bring lo up and leave it with fe80::1 as its only ipv6 address
 */

static int
lo_link_local(int ifindex)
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

	if (ipv6_addr(fd, SIOCDIFADDR, ifindex, "::1", 128) ||
	    ipv6_addr(fd, SIOCSIFADDR, ifindex, "fe80::1", 64))
		goto bail;

	e = 0;

bail:
	if (e)
		lwsl_user("%s: errno %d\n", __func__, errno);
	close(fd);

	return e;
}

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
	inet_pton(AF_INET6, "fe80::1", &sin6.sin6_addr);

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

/* connect to [fe80::1%lo]:port: the kernel completes it if we listen there */

static int
connect_link_local(int ifindex, int port)
{
	struct sockaddr_in6 sin6;
	int fd, n;

	fd = socket(AF_INET6, SOCK_STREAM, 0);
	if (fd < 0)
		return 1;

	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_family = AF_INET6;
	sin6.sin6_port = htons((uint16_t)port);
	sin6.sin6_scope_id = (uint32_t)ifindex;
	inet_pton(AF_INET6, "fe80::1", &sin6.sin6_addr);

	n = connect(fd, (struct sockaddr *)&sin6, sizeof(sin6));
	if (n)
		lwsl_err("%s: connect: errno %d\n", __func__, errno);
	close(fd);

	return !!n;
}

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	struct lws_context *cx;
	int ifindex, e = 1;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	lwsl_user("LWS API selftest: iface with a link-local ipv6 address\n");

	/*
	 * Nothing of lws is under test until lo has its address: a machine
	 * that can't make that isn't one where lws failed
	 */

	if (enter_netns()) {
		lwsl_user("Can't have a network namespace, skipping\n");
		return LL_SKIP;
	}

	ifindex = (int)if_nametoindex("lo");
	if (!ifindex || lo_link_local(ifindex) || wait_link_local(ifindex)) {
		lwsl_user("Can't give lo a link-local address, skipping\n");
		return LL_SKIP;
	}

	cx = lws_create_context(&info);
	if (!cx) {
		lwsl_err("lws init failed\n");
		goto bail;
	}

	/* the vhost fails if its ipv6 listen socket can't be bound */

	info.vhost_name = "ll";
	info.port = LL_PORT;
	info.iface = "lo";
	info.protocols = protocols;

	if (lws_create_vhost(cx, &info))
		e = connect_link_local(ifindex, LL_PORT);
	else
		lwsl_err("Can't listen on iface lo\n");

	lws_context_destroy(cx);

bail:
	lwsl_user("Completed: %s\n", e ? "FAIL" : "PASS");

	return e;
}
