/*
 * lws-api-test-system-vhost
 *
 * Written in 2010-2027 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * Every context has a vhost of lws's own, "system", for lws's own protocols,
 * eg, async dns and stdin.  It listens nowhere and no app can configure it.
 *
 * In a build with protocol plugins, every vhost lists every plugin protocol,
 * but one is only instantiated, ie, given its LWS_CALLBACK_PROTOCOL_INIT, on a
 * vhost that asks for it: by a pvo naming it, or all of them with
 * LWS_SERVER_OPTION_VH_INSTANTIATE_ALL_PROTOCOLS.  Nothing can ask "system"
 * for one, nor reach one there, so it must instantiate none.  It used to
 * instantiate them all, in every context: and what a plugin does when it is
 * instantiated can be expensive, eg, one prepares megabytes of test data.
 *
 * The probe is the plugin protocol "dumb-increment-protocol", which allocates
 * its per-vhost storage when it is instantiated:
 *
 *  - on a vhost of ours with a pvo naming it, it must be instantiated: that is
 *    what says the probe works
 *  - on "system", it must not be
 */

#include <libwebsockets.h>
#include <string.h>

#define SYSVH_PROBE		"dumb-increment-protocol"
#define SYSVH_DEADLINE_US	(10 * LWS_US_PER_SEC)

static const struct lws_switches switches[] = {
	{ "--help", "Show this help information" },
};

static const struct lws_protocol_vhost_options sysvh_pvo = {
	NULL, NULL, SYSVH_PROBE, ""
};

static struct lws_context *sysvh_cx;
static lws_sorted_usec_list_t sysvh_sul_deadline;
static int sysvh_expired;

static void
sysvh_deadline(lws_sorted_usec_list_t *sul)
{
	sysvh_expired = 1;
	lws_cancel_service(sysvh_cx);
}

/* nonzero if vh has the probe protocol and it was instantiated there */

static int
sysvh_instantiated(struct lws_vhost *vh)
{
	const struct lws_protocols *p = lws_vhost_name_to_protocol(vh,
								   SYSVH_PROBE);

	return p && lws_protocol_vh_priv_get(vh, p);
}

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	struct lws_vhost *vh, *sys;
	int m = 0, fails = 0;

	/* before the builtins, which have a --help of their own */
	if (lws_cmdline_option(argc, argv, switches[0].sw)) {
		lws_switches_print_help(argv[0], switches,
					LWS_ARRAY_SIZE(switches));
		return 0;
	}

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	lwsl_user("LWS API selftest: the system vhost and plugin protocols\n");

	info.options |= LWS_SERVER_OPTION_EXPLICIT_VHOSTS;

	sysvh_cx = lws_create_context(&info);
	if (!sysvh_cx) {
		lwsl_err("context creation failed\n");
		return 1;
	}

	sys = lws_get_vhost_by_name(sysvh_cx, "system");
	if (!sys) {
		lwsl_user("no system vhost on this platform\n");
		goto bail;
	}

	info.port		= CONTEXT_PORT_NO_LISTEN;
	info.vhost_name		= "probe";
	info.pvo		= &sysvh_pvo;
	vh = lws_create_vhost(sysvh_cx, &info);
	if (!vh) {
		lwsl_err("vhost creation failed\n");
		fails++;
		goto bail;
	}

	if (!lws_vhost_name_to_protocol(vh, SYSVH_PROBE)) {
		lwsl_user("no " SYSVH_PROBE " in this build to probe with\n");
		goto bail;
	}

	/* the vhost's protocols are instantiated as the event loop starts */

	lws_sul_schedule(sysvh_cx, 0, &sysvh_sul_deadline, sysvh_deadline,
			 SYSVH_DEADLINE_US);

	while (m >= 0 && !sysvh_expired && !sysvh_instantiated(vh))
		m = lws_service(sysvh_cx, 0);

	if (!sysvh_instantiated(vh)) {
		lwsl_err("FAIL: " SYSVH_PROBE " not instantiated on the vhost "
			 "that asked for it\n");
		fails++;
	} else
		lwsl_user("asked for by pvo: instantiated\n");

	if (sysvh_instantiated(sys)) {
		lwsl_err("FAIL: " SYSVH_PROBE " instantiated on the system "
			 "vhost\n");
		fails++;
	} else
		lwsl_user("system vhost: not instantiated\n");

bail:
	lws_sul_cancel(&sysvh_sul_deadline);
	lws_context_destroy(sysvh_cx);

	lwsl_user("Completed: %s\n", fails ? "FAIL" : "PASS");

	return !!fails;
}
