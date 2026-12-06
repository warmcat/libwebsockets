/*
 * lws-api-test-dht-attach
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * A vhost has one dht, but several protocols can run over it: one creates it,
 * the others attach to it with lws_dht_attach(), and each gets the dht's
 * events at its own callback, with its own closure.
 *
 *  - attaching to a vhost with no dht gets nothing
 *
 *  - dht A, on its own vhost, is created by "owner" and attached to by
 *    "sharer".  Dht B, on another vhost, sends A a message with a verb
 *    nobody registered, which A raises as a DATA event: both must get it,
 *    each with its own closure
 *
 *  - sharer detaches, and B sends A another: now only owner gets it
 *
 * Both dhts are on loopback, at UDP ports allocated at build time so parallel
 * ctest instances do not collide.
 */

#include <libwebsockets.h>
#include <stdlib.h>
#include <string.h>

#define DA_POLL_US	(50 * LWS_US_PER_MS)
#define DA_DEADLINE_US	(10 * LWS_US_PER_SEC)

static const char * const da_msgs[] = {
	"HELLO 0102030405 0 0 ",	/* to both */
	"AGAIN 0102030405 0 0 ",	/* to owner, once sharer detached */
};

/* who heard what: a closure per consumer, so we can tell they got their own */

typedef struct da_consumer {
	const char	*name;
	int		got[LWS_ARRAY_SIZE(da_msgs)];
	int		wrong;		/* events that came with another's closure */
} da_consumer_t;

static da_consumer_t owner = { "owner", { 0 }, 0 },
		     sharer = { "sharer", { 0 }, 0 };

static struct lws_context *cx;
static struct lws_dht_ctx *dht_a, *dht_b, *dht_a_shared;
static struct sockaddr_in sa_a;
static lws_sorted_usec_list_t sul_poll, sul_deadline;
static int step, retcode = 1;

static void
da_note(da_consumer_t *c, void *closure, int event, const void *data,
	size_t len)
{
	size_t n;

	if (event != LWS_DHT_EVENT_DATA)
		return;

	if (closure != c) {
		c->wrong++;
		return;
	}

	for (n = 0; n < LWS_ARRAY_SIZE(da_msgs); n++)
		if (len == strlen(da_msgs[n]) && !memcmp(data, da_msgs[n], len))
			c->got[n]++;
}

static void
cb_owner(void *closure, int event, const lws_dht_hash_t *ih, const void *data,
	 size_t len, const struct sockaddr *from, size_t fromlen)
{
	da_note(&owner, closure, event, data, len);
}

static void
cb_sharer(void *closure, int event, const lws_dht_hash_t *ih,
	  const void *data, size_t len, const struct sockaddr *from,
	  size_t fromlen)
{
	da_note(&sharer, closure, event, data, len);
}

static void
cb_b(void *closure, int event, const lws_dht_hash_t *ih, const void *data,
     size_t len, const struct sockaddr *from, size_t fromlen)
{
	/* B only speaks to A: nothing it hears matters to the test */
}

static int
da_send(int n)
{
	return lws_dht_send_data(dht_b, (const struct sockaddr *)&sa_a,
				 da_msgs[n], strlen(da_msgs[n]));
}

static void
poll_cb(lws_sorted_usec_list_t *sul)
{
	switch (step) {
	case 0:
		if (da_send(0))
			goto fail;
		step++;
		break;

	case 1:
		if (!owner.got[0] || !sharer.got[0])
			break;

		/* both heard it: sharer leaves, and B speaks again */
		lws_dht_detach(&dht_a_shared, &sharer);
		if (dht_a_shared) {
			lwsl_err("%s: detach left the pointer\n", __func__);
			goto fail;
		}
		if (da_send(1))
			goto fail;
		step++;
		break;

	case 2:
		if (!owner.got[1])
			break;

		retcode = 0;
		lws_default_loop_exit(cx);
		return;
	}

	lws_sul_schedule(cx, 0, &sul_poll, poll_cb, DA_POLL_US);
	return;

fail:
	lws_default_loop_exit(cx);
}

static void
deadline_cb(lws_sorted_usec_list_t *sul)
{
	lwsl_err("%s: timed out at step %d\n", __func__, step);
	lws_default_loop_exit(cx);
}

static struct lws_dht_ctx *
da_create(struct lws_vhost *vh, const char *name, int port,
	  lws_dht_callback_t *cb, void *closure)
{
	lws_dht_info_t di;

	memset(&di, 0, sizeof(di));
	di.vhost		= vh;
	di.name			= name;
	di.port			= port;
	di.cb			= cb;
	di.closure		= closure;
	di.allow_private_ads	= 1; /* everything is on loopback */

	return lws_dht_create(&di);
}

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	struct lws_vhost *vh_a, *vh_b, *vh_none;
	int port = 0, n = 0;
	const char *p;
	size_t m;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	if ((p = lws_cmdline_option(argc, argv, "--port")))
		port = atoi(p);
	if (port < 1 || port > 65534) {
		lwsl_err("usage: --port <first of two free udp ports>\n");
		return 1;
	}

	lwsl_user("LWS API Test - dht attach\n");

	memset(&sa_a, 0, sizeof(sa_a));
	sa_a.sin_family		= AF_INET;
	sa_a.sin_port		= htons((uint16_t)port);
	sa_a.sin_addr.s_addr	= htonl(INADDR_LOOPBACK);

	info.port	= CONTEXT_PORT_NO_LISTEN;
	info.options	= LWS_SERVER_OPTION_EXPLICIT_VHOSTS;

	cx = lws_create_context(&info);
	if (!cx) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	info.vhost_name = "dht-a";
	vh_a = lws_create_vhost(cx, &info);
	info.vhost_name = "dht-b";
	vh_b = lws_create_vhost(cx, &info);
	info.vhost_name = "no-dht";
	vh_none = lws_create_vhost(cx, &info);
	if (!vh_a || !vh_b || !vh_none)
		goto bail;

	/* nothing to share */
	if (lws_dht_attach(vh_none, cb_sharer, &sharer)) {
		lwsl_err("%s: attached to a vhost with no dht\n", __func__);
		goto bail;
	}

	dht_a = da_create(vh_a, "a", port, cb_owner, &owner);
	dht_b = da_create(vh_b, "b", port + 1, cb_b, NULL);
	if (!dht_a || !dht_b) {
		lwsl_err("%s: dht creation failed\n", __func__);
		goto bail;
	}

	dht_a_shared = lws_dht_attach(vh_a, cb_sharer, &sharer);
	if (dht_a_shared != dht_a) {
		lwsl_err("%s: attach did not give the vhost's dht\n", __func__);
		goto bail;
	}

	lws_sul_schedule(cx, 0, &sul_deadline, deadline_cb, DA_DEADLINE_US);
	lws_sul_schedule(cx, 0, &sul_poll, poll_cb, DA_POLL_US);

	while (n >= 0)
		n = lws_service(cx, 0);

	for (m = 0; m < LWS_ARRAY_SIZE(da_msgs); m++)
		lwsl_user("%s: owner got %d, sharer got %d\n", da_msgs[m],
			  owner.got[m], sharer.got[m]);

	if (owner.wrong || sharer.wrong) {
		lwsl_err("events came with another's closure\n");
		retcode = 1;
	}
	if (owner.got[0] != 1 || sharer.got[0] != 1 || owner.got[1] != 1) {
		lwsl_err("each consumer must get each message once\n");
		retcode = 1;
	}
	if (sharer.got[1]) {
		lwsl_err("sharer got a message after it detached\n");
		retcode = 1;
	}

bail:
	lws_sul_cancel(&sul_poll);
	lws_sul_cancel(&sul_deadline);
	/* the vhosts take their dhts, and the attachment, with them */
	lws_context_destroy(cx);

	lwsl_user("Completed: %s\n", retcode ? "FAIL" : "PASS");

	return retcode;
}
