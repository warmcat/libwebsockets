/*
 * lws-api-test-async-dns-ns-remove
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * A nameserver going away under the lookups that use it.  A fake nameserver
 * on loopback, adopted into the event loop, answers "first.test" and
 * "again.test", never answers "held.test", and has no other name.
 *
 * Each pass first looks up "first.test", so the resolver knows the nameserver
 * and its lookups wait on it, then:
 *
 *  - "removed": while "held.test" waits for its answer, the nameserver is
 *    taken away with lws_async_dns_server_remove().  The lookup has to fail,
 *    and its callback has to come once, from the event loop, not from inside
 *    the removal.  The callback puts the nameserver back and looks up
 *    "again.test" at once: that has to be answered.
 *
 *  - "not in resolv.conf any more" (linux): the same, but the nameserver came
 *    from resolv.conf and goes away because lws_async_dns_server_reload()
 *    doesn't find it listed any more.  The callback only restores
 *    resolv.conf: "again.test" has to find the nameserver there by itself.
 *
 *  - "added and removed again" (linux): as the last one, after we added the
 *    nameserver resolv.conf lists ourselves, and removed it again.  With
 *    that taken back the platform's nameservers are followed again, so it
 *    is found in resolv.conf, and goes when resolv.conf stops listing it.
 *
 *  - "removed by a lookup's callback": the callback telling us "first.test"
 *    was found removes the nameserver that answered it.  It isn't called a
 *    second time for that; it puts the nameserver back and "again.test" has
 *    to be answered.
 *
 * Each pass ends by adding the nameserver a second time, and the context is
 * destroyed like that: the nameserver has to go with it, which a leak checker
 * confirms.
 *
 * The test runs under ctest, which gives the fake nameserver's port in
 * LWS_ASYNCDNS_PORT, the port the resolver asks its nameservers on, and the
 * resolv.conf we write in LWS_ASYNCDNS_RESOLV_CONF.  To run it by hand, set
 * the port to any free udp port, and the resolv.conf to a scratch file name.
 */

#include <libwebsockets.h>
#include <string.h>
#include <stdlib.h>
#include <signal.h>
#if !defined(WIN32)
#include <fcntl.h>
#include <unistd.h>
#endif

#define WATCHDOG_S		20
#define NS_ADS			"127.0.0.1"

enum {
	PASS_REMOVE,		/* lws_async_dns_server_remove() */
	PASS_RELOAD,		/* resolv.conf stops listing it */
	PASS_UNPINNED,		/* ... after we added it, and removed it */
	PASS_REMOVE_IN_CB,	/* ... from a lookup's own callback */
};

enum {
	LK_FIRST,
	LK_HELD,
	LK_AGAIN,

	LK_COUNT
};

static const struct pass {
	const char		*name;
	int			kind;
} passes[] = {
	{ "removed",				PASS_REMOVE },
#if defined(__linux__)
	{ "not in resolv.conf any more",	PASS_RELOAD },
	{ "added and removed again",		PASS_UNPINNED },
#endif
	{ "removed by a lookup's callback",	PASS_REMOVE_IN_CB },
};

static struct lookup {
	const char		*name;
	int			calls;
	int			ret;
} lookups[LK_COUNT];

static const char * const names[LK_COUNT] = {
	"first.test", "held.test", "again.test"
};

static const uint8_t v4_ok[4] = { 192, 0, 2, 1 };
static const uint8_t v6_ok[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
				   0, 0, 0, 0, 0, 0, 0, 1 };

static const struct pass *pass;
static struct lws_context *cx;
static lws_sorted_usec_list_t sul_watchdog, sul_take_away;
static lws_sockaddr46 ns_sa46;
static int fails, taking_away, held_asked;

static void
fail(const char *why)
{
	lwsl_err("%s: %s\n", pass->name, why);
	fails++;
	lws_default_loop_exit(cx);
}

#if !defined(WIN32)
/* the nameserver is the platform's, from resolv.conf, not one we added */

static int
from_platform(void)
{
	return pass->kind == PASS_RELOAD || pass->kind == PASS_UNPINNED;
}

/* the platform's nameserver is ours, or it has none */
static int
write_resolv_conf(int listed)
{
	const char *path = getenv("LWS_ASYNCDNS_RESOLV_CONF"),
		   *conf = listed ? "nameserver " NS_ADS "\n" : "# none\n";
	size_t len = strlen(conf);
	int fd, r = 0;

	if (!path)
		return 1;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0)
		return 1;
	if (write(fd, conf, len) != (ssize_t)len)
		r = 1;
	close(fd);

	return r;
}
#endif

static struct lws *
lookup_cb(struct lws *wsi, const char *ads, const struct addrinfo *result,
	  int n, void *opaque);

static void
ask(int which)
{
	lwsl_user("%s: looking up %s\n", pass->name, names[which]);

	/* refused, or already known, lookup_cb() was told inside this */
	lws_async_dns_query(cx, 0, names[which], LWS_ADNS_RECORD_A, lookup_cb,
			    NULL, &lookups[which], NULL);
}

/* nothing may call back a lookup of ours from inside this */

static void
take_away(void)
{
	lwsl_user("%s: nameserver goes away\n", pass->name);

	taking_away = 1;
#if !defined(WIN32)
	if (from_platform()) {
		if (write_resolv_conf(0))
			fail("can't empty resolv.conf");
		/* it tells us it has no nameserver now, as we meant */
		lws_async_dns_server_reload(cx);
	} else
#endif
		lws_async_dns_server_remove(cx, &ns_sa46);
	taking_away = 0;
}

static void
bring_back(void)
{
#if !defined(WIN32)
	if (from_platform()) {
		/* the next lookup has to find it there by itself */
		if (write_resolv_conf(1))
			fail("can't restore resolv.conf");

		return;
	}
#endif
	if (!lws_async_dns_server_add(cx, &ns_sa46))
		fail("can't add the nameserver again");
}

static void
sul_take_away_cb(lws_sorted_usec_list_t *sul)
{
	(void)sul;
	take_away();
}

static struct lws *
lookup_cb(struct lws *wsi, const char *ads, const struct addrinfo *result,
	  int n, void *opaque)
{
	struct lookup *lk = (struct lookup *)opaque;
	const struct addrinfo *ai;
	int which = (int)(lk - lookups), seen = 0;

	(void)wsi;
	(void)ads;

	if (n >= 0)
		n &= ~LWS_ADNS_DNSSEC_VALID;

	for (ai = result; ai; ai = ai->ai_next)
		if (ai->ai_family == AF_INET &&
		    !memcmp(&((const struct sockaddr_in *)ai->ai_addr)->
						sin_addr, v4_ok, sizeof(v4_ok)))
			seen = 1;

	if (result)
		lws_async_dns_freeaddrinfo(&result);

	lwsl_user("%s: %s: ret %d\n", pass->name, names[which], n);

	lk->ret = n;
	if (lk->calls++) {
		fail("a lookup was called back twice");

		return NULL;
	}

	if (taking_away) {
		fail("a lookup was called back from inside the removal");

		return NULL;
	}

	if (which == LK_HELD) {
		if (n != LADNS_RET_FAILED) {
			fail("the lookup waiting on the nameserver didn't fail");

			return NULL;
		}
	} else
		if (n != LADNS_RET_FOUND || !seen) {
			fail("an answered lookup wasn't found");

			return NULL;
		}

	switch (which) {
	case LK_FIRST:
		if (pass->kind != PASS_REMOVE_IN_CB) {
			ask(LK_HELD);
			break;
		}
		take_away();
		bring_back();
		ask(LK_AGAIN);
		break;

	case LK_HELD:
		bring_back();
		ask(LK_AGAIN);
		break;

	default:
		/*
		 * The context is destroyed holding the nameserver twice over,
		 * which leaves nothing behind for a leak checker to find
		 */
		if (!lws_async_dns_server_add(cx, &ns_sa46))
			fail("can't add the nameserver a second time");
		else
			lws_default_loop_exit(cx);
		break;
	}

	return NULL;
}

static void
fake_send(struct lws *wsi, const uint8_t *pkt, size_t len)
{
	const lws_sockaddr46 *peer = &lws_get_udp(wsi)->sa46;
	lws_sockfd_type fd = lws_get_socket_fd(wsi);
	ssize_t n;

	if (fd == LWS_SOCK_INVALID) {
		lwsl_err("%s: no socket to answer on\n", __func__);
		return;
	}

	n = sendto(fd,
#if defined(WIN32)
		   (const char *)
#endif
		   pkt,
#if defined(WIN32)
		   (int)
#endif
		   len, 0, sa46_sockaddr(peer), sa46_socklen(peer));
	if (n < (ssize_t)len)
		lwsl_err("%s: answer send failed\n", __func__);
}

/*
 * The fake nameserver: "held.test" is never answered, and its first question
 * is when the nameserver goes away; "first.test" and "again.test" have our
 * addresses, and anything else is NXDOMAIN
 */

static int
callback_fake_ns(struct lws *wsi, enum lws_callback_reasons reason,
		 void *user, void *in, size_t len)
{
	const uint8_t *q = (const uint8_t *)in;
	uint8_t resp[512];
	char name[64];
	size_t o = 12, nl = 0;
	uint16_t qtype;

	(void)user;

	if (reason != LWS_CALLBACK_RAW_RX)
		return 0;

	/* walk the query's qname, which has no compression pointers */

	if (len < 12 || len > sizeof(resp) - 28)
		return 0;
	while (o < len && q[o]) {
		if (q[o] > 63 || o + 1 + q[o] >= len ||
		    nl + q[o] + 2 > sizeof(name))
			return 0;
		if (nl)
			name[nl++] = '.';
		memcpy(name + nl, q + o + 1, q[o]);
		nl += q[o];
		o += (size_t)q[o] + 1;
	}
	name[nl] = '\0';
	if (o + 5 > len)
		return 0;
	qtype = (uint16_t)((q[o + 1] << 8) | q[o + 2]);
	o += 5; /* the question section ends after QTYPE + QCLASS */

	if (!strcmp(name, names[LK_HELD])) {
		/* not from in here, where the resolver's socket is busy */
		if (!held_asked++)
			lws_sul_schedule(cx, 0, &sul_take_away,
					 sul_take_away_cb, 1);

		return 0;
	}

	memcpy(resp, q, o);
	resp[2] = 0x81;			/* QR + RD */
	resp[3] = 0x80;			/* RA, rcode NOERROR */
	memset(&resp[6], 0, 6);		/* no answer, authority, additional */

	if (strcmp(name, names[LK_FIRST]) && strcmp(name, names[LK_AGAIN]))
		resp[3] = 0x83;		/* NXDOMAIN */

	if (resp[3] != 0x80 ||
	    (qtype != LWS_ADNS_RECORD_A && qtype != LWS_ADNS_RECORD_AAAA)) {
		/* ... or NODATA */
		fake_send(wsi, resp, o);

		return 0;
	}

	/* one answer: a pointer to the qname, type, class, ttl, rdata */

	resp[7] = 1;
	resp[o++] = 0xc0;
	resp[o++] = 12;
	resp[o++] = 0;
	resp[o++] = (uint8_t)qtype;
	resp[o++] = 0;
	resp[o++] = 1;			/* IN */
	resp[o++] = 0;
	resp[o++] = 0;
	resp[o++] = 0;
	resp[o++] = 60;			/* ttl */
	resp[o++] = 0;
	if (qtype == LWS_ADNS_RECORD_A) {
		resp[o++] = sizeof(v4_ok);
		memcpy(&resp[o], v4_ok, sizeof(v4_ok));
		o += sizeof(v4_ok);
	} else {
		resp[o++] = sizeof(v6_ok);
		memcpy(&resp[o], v6_ok, sizeof(v6_ok));
		o += sizeof(v6_ok);
	}

	fake_send(wsi, resp, o);

	return 0;
}

static const struct lws_protocols protocols[] = {
	{ "fake-ns", callback_fake_ns, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static void
sul_watchdog_cb(lws_sorted_usec_list_t *sul)
{
	(void)sul;
	fail("timed out");
}

static void
sigint_handler(int sig)
{
	(void)sig;
	lws_default_loop_exit(cx);
}

static int
run_pass(int argc, const char **argv, int ns_port)
{
	struct lws_context_creation_info info;
	struct lws_vhost *vh;
	int n;

	lwsl_user("*** pass: %s\n", pass->name);

	memset(lookups, 0, sizeof(lookups));
	held_asked = 0;

#if !defined(WIN32)
	if (write_resolv_conf(from_platform())) {
		lwsl_err("Set LWS_ASYNCDNS_RESOLV_CONF to a writeable file\n");

		return 1;
	}
#endif

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);
	info.options = LWS_SERVER_OPTION_EXPLICIT_VHOSTS;
	cx = lws_create_context(&info);
	if (!cx) {
		lwsl_err("lws init failed\n");

		return 1;
	}

	/*
	 * Only our nameserver may be asked: one we add is asked in place of
	 * any the platform has
	 */

	if (pass->kind != PASS_RELOAD &&
	    !lws_async_dns_server_add(cx, &ns_sa46)) {
		lwsl_err("Unable to add nameserver " NS_ADS "\n");
		goto bail;
	}

	if (pass->kind == PASS_UNPINNED)
		/* ... and with that taken back, the platform's are again */
		lws_async_dns_server_remove(cx, &ns_sa46);

	info.protocols = protocols;
	info.port = CONTEXT_PORT_NO_LISTEN;
	info.vhost_name = "fake-ns";
	vh = lws_create_vhost(cx, &info);
	if (!vh) {
		lwsl_err("Failed to create vhost\n");
		goto bail;
	}

	if (!lws_create_adopt_udp(vh, NS_ADS, ns_port, LWS_CAUDP_BIND,
				  "fake-ns", NULL, NULL, NULL, NULL,
				  "fake-ns")) {
		lwsl_err("Unable to bind nameserver " NS_ADS ":%d\n", ns_port);
		goto bail;
	}

	lws_sul_schedule(cx, 0, &sul_watchdog, sul_watchdog_cb,
			 WATCHDOG_S * LWS_US_PER_SEC);

	ask(LK_FIRST);
	lws_context_default_loop_run_destroy(cx);
	cx = NULL;

	for (n = 0; n < LK_COUNT; n++) {
		if (n == LK_HELD && pass->kind == PASS_REMOVE_IN_CB)
			continue;
		if (lookups[n].calls != 1) {
			lwsl_err("%s: %s: called back %d times\n", pass->name,
				 names[n], lookups[n].calls);
			fails++;
		}
	}

	return 0;

bail:
	lws_context_destroy(cx);
	cx = NULL;

	return 1;
}

int main(int argc, const char **argv)
{
	const char *p = getenv("LWS_ASYNCDNS_PORT");
	int ns_port;
	size_t n;

	signal(SIGINT, sigint_handler);

	lwsl_user("LWS API selftest: async dns nameserver removed under lookups\n");

	ns_port = p ? atoi(p) : 0;
	if (ns_port <= 0 || ns_port > 65535) {
		lwsl_err("Set LWS_ASYNCDNS_PORT to a free udp port\n");

		return 1;
	}

	if (lws_sa46_parse_numeric_address(NS_ADS, &ns_sa46)) {
		lwsl_err("Unable to parse " NS_ADS "\n");

		return 1;
	}

	for (n = 0; n < LWS_ARRAY_SIZE(passes) && !fails; n++) {
		pass = &passes[n];
		if (run_pass(argc, argv, ns_port))
			return 1;
	}

	lwsl_user("Completed: %s\n", fails ? "FAIL" : "PASS");

	return !!fails;
}
