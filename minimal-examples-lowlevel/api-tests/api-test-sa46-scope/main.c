/*
 * lws-api-test-sa46-scope
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * lws_sa46_scope() says how far an address reaches, so code can refuse to
 * send to an address somebody else chose when it leads somewhere they have no
 * business directing us.  Each address here, on and either side of the edges
 * of the special-purpose ranges, must get the scope it is listed with.
 */

#include <libwebsockets.h>
#include <string.h>

#define U	LWS_SA46_SCOPE_UNUSABLE
#define D	LWS_SA46_SCOPE_DOCUMENTATION
#define LO	LWS_SA46_SCOPE_LOOPBACK
#define LL	LWS_SA46_SCOPE_LINK_LOCAL
#define P	LWS_SA46_SCOPE_PRIVATE
#define G	LWS_SA46_SCOPE_GLOBAL

static const struct {
	const char		*ads;
	lws_sa46_scope_t	scope;
} cases[] = {
	{ "0.0.0.0",			U },
	{ "0.1.2.3",			U },
	{ "1.0.0.0",			G },
	{ "8.8.8.8",			G },
	{ "9.255.255.255",		G },
	{ "10.0.0.0",			P },
	{ "10.255.255.255",		P },
	{ "11.0.0.0",			G },
	{ "100.63.255.255",		G },
	{ "100.64.0.0",			P },
	{ "100.127.255.255",		P },
	{ "100.128.0.0",		G },
	{ "127.0.0.1",			LO },
	{ "127.255.255.255",		LO },
	{ "169.253.255.255",		G },
	{ "169.254.0.1",		LL },
	{ "169.255.0.0",		G },
	{ "172.15.255.255",		G },
	{ "172.16.0.0",			P },
	{ "172.31.255.255",		P },
	{ "172.32.0.0",			G },
	{ "192.0.0.170",		U },
	{ "192.0.1.0",			G },
	{ "192.0.2.1",			D },
	{ "192.88.99.1",		U },
	{ "192.167.255.255",		G },
	{ "192.168.1.1",		P },
	{ "192.169.0.0",		G },
	{ "198.17.255.255",		G },
	{ "198.18.0.1",			P },
	{ "198.19.255.255",		P },
	{ "198.20.0.0",			G },
	{ "198.51.100.7",		D },
	{ "203.0.113.1",		D },
	{ "223.255.255.255",		G },
	{ "224.0.0.1",			U },
	{ "240.0.0.1",			U },
	{ "255.255.255.255",		U },
#if defined(LWS_WITH_IPV6)
	{ "::",				U },
	{ "::1",			LO },
	{ "::2",			U },
	{ "::7f00:1",			U },	/* deprecated v4-compatible */
	{ "::ffff:8.8.8.8",		G },
	{ "::ffff:10.1.2.3",		P },
	{ "::ffff:127.0.0.1",		LO },
	{ "64:ff9b::808:808",		G },	/* NAT64 of 8.8.8.8 */
	{ "64:ff9b::a00:1",		P },	/* NAT64 of 10.0.0.1 */
	{ "64:ff9b::7f00:1",		LO },	/* NAT64 of 127.0.0.1 */
	{ "64:ff9b:1::1",		P },	/* local-use NAT64 */
	{ "100::1",			U },	/* discard */
	{ "2001::1",			G },	/* Teredo */
	{ "2001:2::1",			P },	/* benchmarking */
	{ "2001:3::1",			G },
	{ "2001:10::1",			U },	/* ORCHID */
	{ "2001:20::1",			U },	/* ORCHIDv2 */
	{ "2001:db8::1",		D },
	{ "2001:4860:4860::8888",	G },
	{ "2002:808:808::1",		G },	/* 6to4 of 8.8.8.8 */
	{ "2002:c0a8:101::1",		P },	/* 6to4 of 192.168.1.1 */
	{ "2002:7f00:1::1",		LO },	/* 6to4 of 127.0.0.1 */
	{ "2a00:1450::1",		G },
	{ "3ffe::1",			G },
	{ "3fff::1",			D },
	{ "4000::1",			U },	/* not assigned for unicast */
	{ "5f00::1",			U },	/* SRv6 SIDs */
	{ "fc00::1",			P },
	{ "fd12:3456::1",		P },
	{ "fe80::1",			LL },
	{ "febf::1",			LL },
	{ "fec0::1",			P },	/* deprecated site-local */
	{ "ff02::1",			U },
#endif
};

static const char * const names[] = {
	"unusable", "documentation", "loopback", "link-local", "private",
	"global"
};

int
main(int argc, const char **argv)
{
	lws_sockaddr46 sa46;
	lws_sa46_scope_t s;
	int fails = 0;
	size_t n;

	lws_set_log_level(LLL_USER | LLL_ERR | LLL_WARN, NULL);
	lwsl_user("LWS API Test - lws_sa46_scope\n");

	for (n = 0; n < LWS_ARRAY_SIZE(cases); n++) {
		memset(&sa46, 0, sizeof(sa46));
		if (lws_sa46_parse_numeric_address(cases[n].ads, &sa46)) {
			lwsl_err("%s: can't parse %s\n", __func__,
				 cases[n].ads);
			fails++;
			continue;
		}

		s = lws_sa46_scope(&sa46);
		if (s != cases[n].scope) {
			lwsl_err("%s: %s is %s, should be %s\n", __func__,
				 cases[n].ads, names[s],
				 names[cases[n].scope]);
			fails++;
		}
	}

	/* not an address at all */
	memset(&sa46, 0, sizeof(sa46));
	if (lws_sa46_scope(&sa46) != U) {
		lwsl_err("%s: AF_UNSPEC is usable\n", __func__);
		fails++;
	}

	lwsl_user("Completed: %s (%d of %d failed)\n", fails ? "FAIL" : "PASS",
		  fails, (int)LWS_ARRAY_SIZE(cases) + 1);

	return !!fails;
}
