/*
 * lws-api-test-auth-dns-dnsbl-scope
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * With "dnsbl" configured, the authoritative-DNS plugin must never give out a
 * name or address a DNSBL lists, whatever kind of response gives it out, and
 * should not ask the DNSBLs again about what they answered recently.
 *
 * The context resolver is pinned to a stub here that answers at once: it
 * lists 9.8.7.66, as the DNSBLs are asked about it (66.7.8.9.<dnsbl>), and
 * says NXDOMAIN, not listed, for everything else.  One query at a time:
 *
 *  - clean.example.com A: answered, after the lookups
 *  - the same again: answered with no new lookups, the DNSBLs' answers being
 *    cached by the names they were looked up as
 *  - www.sub.example.com A, below a delegation whose name server's address
 *    is listed: the referral would give it out, so REFUSED
 *  - listed.example.com A, whose address is listed: REFUSED
 *  - www.ok.example.com A, below a delegation with nothing listed: referred
 */

#include <libwebsockets.h>

#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <dirent.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define TICK_US		(20 * LWS_US_PER_MS)
#define STEP_US		(3 * LWS_US_PER_SEC)

#define LISTED_PREFIX	"\00266\0017\0018\0019"	/* 66.7.8.9. as labels */

extern const struct lws_protocols lws_auth_dns_protocols[];

enum {
	EXP_ANSWER,	/* NOERROR with an answer */
	EXP_REFUSED,	/* REFUSED */
	EXP_REFERRAL,	/* NOERROR, no answer, NS in authority */
};

static const struct {
	const char	*qname;
	int		expect;
	int		no_new_lookups;
	const char	*what;
} steps[] = {
	{ "clean.example.com",	EXP_ANSWER,	0, "a clean answer is sent" },
	{ "clean.example.com",	EXP_ANSWER,	1, "the repeat needs no new "
						   "DNSBL lookups" },
	{ "www.sub.example.com", EXP_REFUSED,	0, "a referral giving out a "
						   "listed glue address is "
						   "refused" },
	{ "listed.example.com",	EXP_REFUSED,	0, "an answer giving out a "
						   "listed address is refused" },
	{ "www.ok.example.com",	EXP_REFERRAL,	0, "a clean referral is sent" },
};

static struct lws_context *context;
static lws_sorted_usec_list_t sul_drive;
static struct sockaddr_in auth_sa;
static int stub_fd = -1, cli_fd = -1, step, sent, lookups, lookups_at_send,
	   fails;
static lws_usec_t t_sent;

static size_t
mk_query(uint8_t *buf, size_t bufsize, uint16_t id, const char *name)
{
	const char *p = name;
	size_t o = 12;

	memset(buf, 0, 12);
	buf[0] = (uint8_t)(id >> 8);
	buf[1] = (uint8_t)id;
	buf[5] = 1;			/* QDCOUNT */

	while (*p) {
		const char *dot = strchr(p, '.');
		size_t l = dot ? (size_t)(dot - p) : strlen(p);

		if (!l || l > 63 || o + 1 + l + 5 > bufsize)
			return 0;
		buf[o++] = (uint8_t)l;
		memcpy(buf + o, p, l);
		o += l;
		p = dot ? dot + 1 : p + l;
	}
	buf[o++] = 0;
	buf[o++] = 0; buf[o++] = 1;	/* A */
	buf[o++] = 0; buf[o++] = 1;	/* IN */

	return o;
}

/* the stub resolver: listed for 9.8.7.66, NXDOMAIN for all else */

static void
stub_tick(void)
{
	struct sockaddr_storage peer;
	uint8_t buf[512], resp[512 + 16]; /* the query, then our A answer */
	socklen_t plen;
	ssize_t n;
	size_t o;

	while (1) {
		plen = sizeof(peer);
		n = recvfrom(stub_fd, buf, sizeof(buf), 0,
			     (struct sockaddr *)&peer, &plen);
		if (n < 17 || (size_t)n > sizeof(buf))
			return;

		lookups++;

		memcpy(resp, buf, (size_t)n);
		resp[2] = 0x81;		/* QR, RD */
		resp[3] = 0x80;		/* RA, NOERROR */
		resp[10] = resp[11] = 0;
		o = (size_t)n;

		if (!memcmp(buf + 12, LISTED_PREFIX, sizeof(LISTED_PREFIX) - 1)) {
			resp[7] = 1;	/* ANCOUNT */
			resp[o++] = 0xc0; resp[o++] = 0x0c;
			resp[o++] = 0; resp[o++] = 1;	/* A */
			resp[o++] = 0; resp[o++] = 1;	/* IN */
			resp[o++] = 0; resp[o++] = 0;
			resp[o++] = 0; resp[o++] = 60;	/* TTL */
			resp[o++] = 0; resp[o++] = 4;
			resp[o++] = 127; resp[o++] = 0;
			resp[o++] = 0; resp[o++] = 2;
		} else
			resp[3] = 0x83;	/* NXDOMAIN */

		if (sendto(stub_fd, resp, o, 0, (struct sockaddr *)&peer,
			   plen) < 0)
			lwsl_err("%s: sendto failed, errno %d\n", __func__,
				 errno);
	}
}

static int
check_reply(const uint8_t *r, ssize_t n)
{
	int rcode, ancount, nscount;

	if (n < 12 || (((r[0] << 8) | r[1]) != step + 1) || !(r[2] & 0x80))
		return -1; /* not the reply to this step */

	rcode	= r[3] & 0xf;
	ancount	= (r[6] << 8) | r[7];
	nscount	= (r[8] << 8) | r[9];

	switch (steps[step].expect) {
	case EXP_ANSWER:
		return !rcode && ancount;
	case EXP_REFUSED:
		return rcode == 5;
	default:
		return !rcode && !ancount && nscount;
	}
}

static void
drive_cb(lws_sorted_usec_list_t *sul)
{
	lws_usec_t now = lws_now_usecs();
	uint8_t buf[1500];
	ssize_t n;
	int ok;

	stub_tick();

	if (step == (int)LWS_ARRAY_SIZE(steps)) {
		lws_default_loop_exit(context);
		return;
	}

	if (!sent) {
		size_t ql = mk_query(buf, sizeof(buf), (uint16_t)(step + 1),
				     steps[step].qname);

		lookups_at_send = lookups;
		if (!ql || sendto(cli_fd, buf, ql, 0,
				  (struct sockaddr *)&auth_sa,
				  sizeof(auth_sa)) < 0) {
			lwsl_err("%s: query send failed\n", __func__);
			fails++;
			lws_default_loop_exit(context);
			return;
		}
		sent = 1;
		t_sent = now;
		goto again;
	}

	n = recv(cli_fd, buf, sizeof(buf), 0);
	if (n > 0) {
		ok = check_reply(buf, n);
		if (ok < 0)
			goto again;

		if (steps[step].no_new_lookups && lookups != lookups_at_send)
			ok = 0;

		if (ok)
			lwsl_user("ok: %s (%d lookups)\n", steps[step].what,
				  lookups - lookups_at_send);
		else {
			lwsl_err("FAILED: %s (rcode %d, an %d, ns %d, %d "
				 "lookups)\n", steps[step].what, buf[3] & 0xf,
				 (buf[6] << 8) | buf[7], (buf[8] << 8) | buf[9],
				 lookups - lookups_at_send);
			fails++;
		}
		step++;
		sent = 0;
		goto again;
	}

	if (now - t_sent > STEP_US) {
		lwsl_err("FAILED: %s (no reply)\n", steps[step].what);
		fails++;
		step++;
		sent = 0;
	}

again:
	lws_sul_schedule(context, 0, &sul_drive, drive_cb, TICK_US);
}

/* the plugin only serves an owner-only zone dir (F-055) */

static void
zone_modes(const char *zonedir)
{
	DIR *d = opendir(zonedir);
	struct dirent *de;
	char path[1024];

	if (chmod(zonedir, 0700))
		lwsl_err("%s: chmod %s failed\n", __func__, zonedir);
	if (!d)
		return;

	while ((de = readdir(d))) {
		size_t l = strlen(de->d_name);

		if (l < 6 || strcmp(de->d_name + l - 5, ".zone"))
			continue;
		lws_snprintf(path, sizeof(path), "%s/%s", zonedir, de->d_name);
		if (chmod(path, 0600))
			lwsl_err("%s: chmod %s failed\n", __func__, path);
	}
	closedir(d);
}

static int
udp_socket(int port)
{
	struct sockaddr_in sa;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);

	if (fd < 0)
		return -1;

	if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0)
		goto bail;

	if (port) {
		memset(&sa, 0, sizeof(sa));
		sa.sin_family		= AF_INET;
		sa.sin_port		= htons((uint16_t)port);
		sa.sin_addr.s_addr	= htonl(INADDR_LOOPBACK);
		if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)))
			goto bail;
	}

	return fd;

bail:
	close(fd);

	return -1;
}

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	static const char *dns[] = { "127.0.0.1", NULL };
	const struct lws_protocols my_protocols[] = {
		lws_auth_dns_protocols[0],
		LWS_PROTOCOL_LIST_TERM
	};
	struct lws_protocol_vhost_options pvo_dnsbl = {
		NULL, NULL, "dnsbl", "one.bl.test,two.bl.test"
	}, pvo_zonedir = {
		&pvo_dnsbl, NULL, "zone-dir", "zones-dnsbl-scope"
	}, pvo = {
		NULL, &pvo_zonedir, "protocol-lws-auth-dns", ""
	};
	int auth_port = 0, stub_port = 0, n = 0;
	char portstr[16];
	const char *p;

	lws_context_info_defaults(&info, NULL);
	info.fd_limit_per_thread = 0;
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	if ((p = lws_cmdline_option(argc, argv, "-p")))
		auth_port = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "-b")))
		stub_port = atoi(p);
	if (auth_port <= 0 || auth_port > 65535 ||
	    stub_port <= 0 || stub_port > 65535) {
		lwsl_err("usage: %s -p <auth dns port> -b <resolver stub "
			 "port>\n", argv[0]);
		return 1;
	}

	lwsl_user("LWS API selftest: auth dns DNSBL scope\n");

	zone_modes(pvo_zonedir.value);

	/* the context resolver asks only the stub */
	lws_snprintf(portstr, sizeof(portstr), "%d", stub_port);
	setenv("LWS_ASYNCDNS_PORT", portstr, 1);

	stub_fd = udp_socket(stub_port);
	cli_fd = udp_socket(0);
	if (stub_fd < 0 || cli_fd < 0) {
		lwsl_err("udp socket setup failed\n");
		goto bail;
	}

	info.port			= auth_port;
	info.options			= LWS_SERVER_OPTION_ADOPT_APPLY_LISTEN_ACCEPT_CONFIG;
	info.listen_accept_role		= "raw-skt";
	info.listen_accept_protocol	= "protocol-lws-auth-dns";
	info.protocols			= my_protocols;
	info.async_dns_servers		= dns;
	info.pvo			= &pvo;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		goto bail;
	}

	/* drop resolvers the platform found, so the stub is the only one */
	{
		lws_sockaddr46 sa46, pin;
		int index = 0;

		memset(&pin, 0, sizeof(pin));
		pin.sa4.sin_family = AF_INET;
		pin.sa4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

		while (!lws_plat_asyncdns_get_server(context, index++, &sa46))
			if (lws_sa46_compare_ads(&sa46, &pin))
				lws_async_dns_server_remove(context, &sa46);
	}

	memset(&auth_sa, 0, sizeof(auth_sa));
	auth_sa.sin_family	= AF_INET;
	auth_sa.sin_port	= htons((uint16_t)auth_port);
	auth_sa.sin_addr.s_addr	= htonl(INADDR_LOOPBACK);

	lws_sul_schedule(context, 0, &sul_drive, drive_cb, TICK_US);

	while (n >= 0)
		n = lws_service(context, 0);

	lws_sul_cancel(&sul_drive);
	lws_context_destroy(context);

	if (step != (int)LWS_ARRAY_SIZE(steps))
		fails++;

bail:
	if (cli_fd >= 0)
		close(cli_fd);
	if (stub_fd >= 0)
		close(stub_fd);

	lwsl_user("Completed: %s\n", fails || !context ? "FAIL" : "PASS");

	return fails || !context;
}
