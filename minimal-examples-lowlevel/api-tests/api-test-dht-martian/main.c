/*
 * lws-api-test-dht-martian
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * Any dht node can tell us of others, and we will send to them, so a node said
 * to be on our own host or network, or somewhere no node can be, must not get
 * into the routing table: that would have us probe there for whoever named it.
 * An address carrying another, NAT64 or 6to4, is judged by the address it
 * leads to.
 *
 * A public-only dht, as a node on the internet runs, takes only global
 * addresses.  One with allow_private_ads, for a LAN or tests on loopback, also
 * takes private ones, and documentation ones as stand-ins for public hosts,
 * but still nothing that is no unicast peer's.
 */

#include <libwebsockets.h>
#include <string.h>

static const struct {
	const char	*ads;
	int		kept_public;	/* by a public-only dht */
	int		kept_private;	/* by one with allow_private_ads */
} cases[] = {
	{ "8.8.8.8",			1, 1 },
	{ "10.0.0.1",			0, 1 },
	{ "100.64.1.1",			0, 1 },	/* CGNAT */
	{ "198.18.0.1",			0, 1 },	/* benchmarking */
	{ "203.0.113.5",		0, 1 },	/* documentation */
	{ "192.0.0.170",		0, 0 },	/* IETF protocol */
	{ "0.1.2.3",			0, 0 },
	{ "224.0.0.1",			0, 0 },
#if defined(LWS_WITH_IPV6)
	{ "2001:4860:4860::8888",	1, 1 },
	{ "64:ff9b::a00:1",		0, 1 },	/* NAT64 of 10.0.0.1 */
	{ "2002:a00:1::1",		0, 1 },	/* 6to4 of 10.0.0.1 */
	{ "fec0::1",			0, 1 },	/* site-local */
	{ "fd00::1",			0, 1 },
	{ "2001:db8::1",		0, 1 },	/* documentation */
	{ "64:ff9b::c000:aa",		0, 0 },	/* NAT64 of 192.0.0.170 */
	{ "fe80::1",			0, 0 },	/* link-local: no zone */
	{ "::ffff:8.8.8.8",		0, 0 },	/* IPv4 is listed as IPv4 */
	{ "ff02::1",			0, 0 },
#endif
};

static struct lws_dht_ctx *
dm_create(struct lws_vhost *vh, const char *name, int allow_private)
{
	struct lws_dht_info i;

	memset(&i, 0, sizeof(i));
	i.vhost			= vh;
	i.name			= name;
	i.port			= -1; /* no sockets: nothing is sent */
	i.ipv6			= 1;
	i.allow_private_ads	= (uint8_t)!!allow_private;

	return lws_dht_create(&i);
}

static int
dm_offer(struct lws_dht_ctx *dht, int n, const char *ads)
{
	lws_sockaddr46 sa46;
	lws_dht_hash_t *id;
	uint8_t idb[20];
	int r;

	memset(&sa46, 0, sizeof(sa46));
	if (lws_sa46_parse_numeric_address(ads, &sa46))
		return -1;
	sa46_sockport(&sa46, htons(6881));

	/* an id of its own, far from ours, which is random */
	memset(idb, 0x11, sizeof(idb));
	idb[19] = (uint8_t)n;
	id = lws_dht_hash_create(LWS_DHT_HASH_TYPE_SHA1, 20, idb);
	if (!id)
		return -1;

	r = lws_dht_insert_node(dht, id, (struct sockaddr *)&sa46,
				sa46_socklen(&sa46));
	lws_dht_hash_destroy(&id);

	return r;
}

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	struct lws_dht_ctx *dht[2] = { NULL, NULL };
	struct lws_context *context;
	struct lws_vhost *vh[2];
	int fails = 0, n, m, r, want;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);
	lwsl_user("LWS API Test - dht martian addresses\n");

	info.port	= CONTEXT_PORT_NO_LISTEN;
	info.options	= LWS_SERVER_OPTION_EXPLICIT_VHOSTS;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	/* a vhost has one dht, so each dht has a vhost of its own */
	info.vhost_name = "dht-public";
	vh[0] = lws_create_vhost(context, &info);
	info.vhost_name = "dht-private";
	vh[1] = lws_create_vhost(context, &info);
	if (!vh[0] || !vh[1])
		goto bail;

	dht[0] = dm_create(vh[0], "public", 0);
	dht[1] = dm_create(vh[1], "private", 1);
	if (!dht[0] || !dht[1]) {
		lwsl_err("%s: dht creation failed\n", __func__);
		goto bail;
	}

	for (m = 0; m < 2; m++)
		for (n = 0; n < (int)LWS_ARRAY_SIZE(cases); n++) {
			want = m ? cases[n].kept_private :
				   cases[n].kept_public;
			r = dm_offer(dht[m], n, cases[n].ads);
			if (r < 0 || r != want) {
				lwsl_err("%s: %s dht %s %s, should have %s\n",
					 __func__, m ? "private" : "public",
					 r < 0 ? "failed on" :
						 (r ? "kept" : "refused"),
					 cases[n].ads,
					 want ? "kept it" : "refused it");
				fails++;
			}
		}

	lws_dht_destroy(&dht[0]);
	lws_dht_destroy(&dht[1]);
	lws_context_destroy(context);

	lwsl_user("Completed: %s (%d of %d failed)\n", fails ? "FAIL" : "PASS",
		  fails, 2 * (int)LWS_ARRAY_SIZE(cases));

	return !!fails;

bail:
	if (dht[0])
		lws_dht_destroy(&dht[0]);
	if (dht[1])
		lws_dht_destroy(&dht[1]);
	lws_context_destroy(context);
	lwsl_user("Completed: FAIL\n");

	return 1;
}
