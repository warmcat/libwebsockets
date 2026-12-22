/*
 * lws-api-test-dht-dnssec-init-fail
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * lws frees the vh priv of a protocol whose PROTOCOL_INIT fails, and sends it
 * no PROTOCOL_DESTROY.  lws-dht-dnssec's init schedules its NOTIFY secret
 * rotation and points the context-wide instance pointer at its vhd before the
 * steps that can fail, so a failed init left both aimed at freed memory: the
 * rotation fired into it five minutes later, and anything looking for the
 * instance meanwhile was handed it.
 *
 * Here the plugin, built into this test, fails its init on the default vhost,
 * since its JWK can neither be loaded nor saved where it is told it is.
 *
 *  - no instance may be left behind for that vhost or the context
 *  - a second vhost, with a JWK path it can use, must then be able to
 *    instantiate it: a stale instance pointer would have refused it as a
 *    second instance in the context
 *
 * Under ASan or valgrind, the second vhost's own timers going on the list
 * also walk into the first one's rotation sul, if that was left scheduled.
 */

#include <libwebsockets.h>

#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>

#define LWS_PLUGIN_STATIC
#include "../../../plugins/protocol_lws_dht_dnssec/protocol_lws_dht_dnssec.c"

#define IFL_STORE	"./init-fail-store"
#define IFL_JWK_BAD	"./init-fail-no-such-dir/dht.jwk"
#define IFL_JWK_GOOD	"./init-fail-dht.jwk"

static struct lws_context *context;
static struct lws_context_creation_info info;
static struct lws_protocol_vhost_options pvo[5], pvo_wrap;
static lws_sorted_usec_list_t sul_step;
static struct lws_vhost *vh_bad;
static int fails, done;

static int
ifl_expect(int cond, const char *what)
{
	if (!cond) {
		lwsl_err("%s: FAILED: %s\n", __func__, what);
		fails++;

		return 1;
	}

	lwsl_user("%s: ok: %s\n", __func__, what);

	return 0;
}

static void
ifl_step_cb(lws_sorted_usec_list_t *sul)
{
	struct vhd_dht_dnssec *vhd;
	struct lws_vhost *vh_good;

	/* by the time the loop runs our sul, the default vhost tried its init */

	ifl_expect(!lws_protocol_vh_priv_get(vh_bad,
			lws_vhost_name_to_protocol(vh_bad, "lws-dht-dnssec")),
		   "the vhost whose init failed has no instance");
	if (ifl_expect(!global_dnssec_vhd,
		       "nothing points at the failed instance"))
		/* not safe to go on to use it */
		goto done;

	pvo[4].value = IFL_JWK_GOOD;
	info.vhost_name = "good";
	vh_good = lws_create_vhost(context, &info);
	if (ifl_expect(!!vh_good, "second vhost created"))
		goto done;

	vhd = (struct vhd_dht_dnssec *)lws_protocol_vh_priv_get(vh_good,
			lws_vhost_name_to_protocol(vh_good, "lws-dht-dnssec"));
	if (!ifl_expect(vhd && vhd->dht,
			"the plugin instantiates on the second vhost"))
		ifl_expect(get_dnssec_vhd(context, NULL) == vhd,
			   "and it is the context's instance");

	done = 1;

done:
	lws_default_loop_exit(context);
}

int
main(int argc, const char **argv)
{
	static const struct lws_protocols *pprotocols[] = {
		&lws_dht_dnssec_protocols[0], NULL
	};
	const char *port_a, *port_b;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	lwsl_user("LWS API selftest: dht-dnssec leaves nothing behind when "
		  "its init fails\n");

	port_a = lws_cmdline_option(argc, argv, "--port-a");
	port_b = lws_cmdline_option(argc, argv, "--port-b");
	if (!port_a || !port_b) {
		lwsl_err("%s: --port-a and --port-b <udp port> are required\n",
			 __func__);

		return 1;
	}

	lws_dir(IFL_STORE, NULL, lws_dir_rm_rf_cb);
	rmdir(IFL_STORE);
	unlink(IFL_JWK_GOOD);
	if (mkdir(IFL_STORE, 0700) && errno != EEXIST) {
		lwsl_err("%s: unable to create %s\n", __func__, IFL_STORE);

		return 1;
	}

	/* the default vhost's instance can't load or save its JWK */

	pvo[0].name = "dht-storage-path";
	pvo[0].value = IFL_STORE;
	pvo[0].next = &pvo[1];
	pvo[1].name = "dht-port";
	pvo[1].value = port_a;
	pvo[1].next = &pvo[2];
	pvo[2].name = "dht-allow-private";
	pvo[2].value = "1";
	pvo[2].next = &pvo[3];
	pvo[3].name = "target-ip";
	pvo[3].value = "127.0.0.1";
	pvo[3].next = &pvo[4];
	pvo[4].name = "dht-jwk";
	pvo[4].value = IFL_JWK_BAD;

	pvo_wrap.name = "lws-dht-dnssec";
	pvo_wrap.value = "";
	pvo_wrap.options = pvo;

	info.port = CONTEXT_PORT_NO_LISTEN;
	info.pprotocols = pprotocols;
	info.pvo = &pvo_wrap;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("%s: lws init failed\n", __func__);

		return 1;
	}

	vh_bad = lws_get_vhost_by_name(context, "default");
	if (!vh_bad) {
		lwsl_err("%s: no default vhost\n", __func__);
		fails++;
		goto bail;
	}

	/* the second vhost's instance is on its own port */
	pvo[1].value = port_b;

	lws_sul_schedule(context, 0, &sul_step, ifl_step_cb,
			 300 * LWS_US_PER_MS);

	while (lws_service(context, 0) >= 0)
		;

bail:
	lws_sul_cancel(&sul_step);
	lws_context_destroy(context);

	lws_dir(IFL_STORE, NULL, lws_dir_rm_rf_cb);
	rmdir(IFL_STORE);
	unlink(IFL_JWK_GOOD);

	lwsl_user("Completed: %s\n", fails || !done ? "FAIL" : "PASS");

	return fails || !done;
}
