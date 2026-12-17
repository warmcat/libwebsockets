/*
 * lws-api-test-dht-extip-retry
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * A dht node asks its good nodes what its external address looks like from
 * where they are.  The first round goes out a few seconds after the node
 * starts, when it usually has nobody to ask yet, and the next round of every
 * family is ten minutes later.  A node with no agreed address can't wait for
 * that, since it may be unreachable meanwhile: it must keep asking, soon.
 *
 * Two dht nodes, A and B, on loopback.  A only hears of B after its first
 * probe round found nobody to ask, and nothing prompts A to probe again.  A
 * must still learn its address from B well before the next full round.
 *
 * The UDP ports are allocated uniquely at build time and passed in on the
 * command line, so parallel ctest instances do not collide.
 */

#include <libwebsockets.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

/* A's first probe round is 5s after it starts: introduce B after it */
#define INTRODUCE_US	(6500 * LWS_US_PER_MS)
/* long enough for a couple of retries, far short of the next full round */
#define DEADLINE_US	(30 * LWS_US_PER_SEC)

static struct lws_context *cx;
static struct lws_dht_ctx *dht_a, *dht_b;
static lws_sorted_usec_list_t sul_introduce, sul_deadline;
static struct sockaddr_in sa_a, sa_b;
static int introduced, retcode = 1;

static void
cb_a(void *closure, int event, const lws_dht_hash_t *info_hash,
     const void *data, size_t data_len, const struct sockaddr *from,
     size_t fromlen)
{
	const struct lws_dht_consensus_info *ci =
				(const struct lws_dht_consensus_info *)data;
	const struct sockaddr_in *sin;

	(void)closure;
	(void)info_hash;
	(void)from;
	(void)fromlen;

	if (event != LWS_DHT_EVENT_EXTERNAL_ADDR)
		return;

	if (!introduced) {
		lwsl_err("%s: an address with nobody to tell us one\n",
			 __func__);
		goto done;
	}

	if (!ci || data_len != sizeof(*ci)) {
		lwsl_err("%s: malformed consensus info\n", __func__);
		goto done;
	}

	/* B sees us at our loopback address and port, and says so */

	sin = (const struct sockaddr_in *)&ci->ss;
	if (sin->sin_family != AF_INET ||
	    sin->sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
	    sin->sin_port != sa_a.sin_port) {
		lwsl_err("%s: not A's address\n", __func__);
		goto done;
	}

	lwsl_user("%s: A learned its address without being prompted\n",
		  __func__);
	retcode = 0;

done:
	lws_default_loop_exit(cx);
}

static void
introduce_cb(lws_sorted_usec_list_t *sul)
{
	(void)sul;

	/* B answers, which makes it a good node of A's */

	introduced = 1;
	lws_dht_ping_node(dht_a, (struct sockaddr *)&sa_b, sizeof(sa_b));
}

static void
deadline_cb(lws_sorted_usec_list_t *sul)
{
	(void)sul;

	lwsl_err("%s: A never asked B for its address\n", __func__);
	lws_default_loop_exit(cx);
}

static void
sigint_handler(int sig)
{
	(void)sig;

	lws_default_loop_exit(cx);
}

static struct lws_dht_ctx *
dht_node(struct lws_vhost *vh, const char *name, int port, uint8_t fill,
	 lws_dht_callback_t *cb)
{
	struct lws_dht_ctx *dht;
	lws_dht_hash_t *id;
	lws_dht_info_t di;
	uint8_t raw[20];

	memset(raw, fill, sizeof(raw));
	id = lws_dht_hash_create(LWS_DHT_HASH_TYPE_SHA1, sizeof(raw), raw);
	if (!id)
		return NULL;

	memset(&di, 0, sizeof(di));
	di.allow_private_ads	= 1; /* the nodes are on loopback */
	di.vhost		= vh;
	di.cb			= cb;
	di.name			= name;
	di.port			= port;
	di.id			= id;

	dht = lws_dht_create(&di);
	lws_dht_hash_destroy(&id);

	return dht;
}

int main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	struct lws_vhost *vh_a, *vh_b;
	int port_a = 0, port_b = 0, n = 0;
	const char *p;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	if ((p = lws_cmdline_option(argc, argv, "--port-a")))
		port_a = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--port-b")))
		port_b = atoi(p);

	if (port_a < 1 || port_a > 65535 || port_b < 1 || port_b > 65535 ||
	    port_a == port_b) {
		lwsl_err("usage: --port-a <udp port> --port-b <udp port>\n");
		return 1;
	}

	lwsl_user("LWS API selftest: dht external address probe retry\n");

	signal(SIGINT, sigint_handler);

	memset(&sa_a, 0, sizeof(sa_a));
	sa_a.sin_family = AF_INET;
	sa_a.sin_port = htons((uint16_t)port_a);
	sa_a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	sa_b = sa_a;
	sa_b.sin_port = htons((uint16_t)port_b);

	info.port = CONTEXT_PORT_NO_LISTEN;

	cx = lws_create_context(&info);
	if (!cx) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	info.vhost_name = "dht-extip-retry-a";
	vh_a = lws_create_vhost(cx, &info);
	info.vhost_name = "dht-extip-retry-b";
	vh_b = lws_create_vhost(cx, &info);
	if (!vh_a || !vh_b) {
		lwsl_err("vhost creation failed\n");
		goto bail;
	}

	dht_a = dht_node(vh_a, "extip-retry-a", port_a, 0x11, cb_a);
	dht_b = dht_node(vh_b, "extip-retry-b", port_b, 0x22, NULL);
	if (!dht_a || !dht_b) {
		lwsl_err("dht creation failed\n");
		goto bail;
	}

	lws_sul_schedule(cx, 0, &sul_introduce, introduce_cb, INTRODUCE_US);
	lws_sul_schedule(cx, 0, &sul_deadline, deadline_cb, DEADLINE_US);

	while (n >= 0 && !lws_context_is_being_destroyed(cx))
		n = lws_service(cx, 0);

bail:
	lws_sul_cancel(&sul_introduce);
	lws_sul_cancel(&sul_deadline);
	if (dht_a)
		lws_dht_destroy(&dht_a);
	if (dht_b)
		lws_dht_destroy(&dht_b);
	lws_context_destroy(cx);

	lwsl_user("Completed: %s\n", retcode ? "FAIL" : "PASS");

	return retcode;
}
