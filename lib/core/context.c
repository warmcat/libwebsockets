/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2020 Andy Green <andy@warmcat.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 */

#include "private-lib-core.h"
#include "lws_build_hash.h"

/* taken from git at make time, LWS_LIBRARY_VERSION is from configure time */
static const char *library_version = LWS_BUILT_VERSION;

#if defined(LWS_WITH_MBEDTLS)
extern const char *mbedtls_client_preload_filepath;
#endif

#if defined(LWS_HAVE_SYS_RESOURCE_H)
/* for setrlimit */
#include <sys/resource.h>
#endif

#if defined(LWS_WITH_NETWORK)
/* in ms */
static uint32_t default_backoff_table[] = { 1000, 3000, 9000, 17000 };
#endif

/**
 * lws_get_library_version: get version and git hash library built from
 *
 *	returns a const char * to a string like "1.1 178d78c"
 *	representing the library version followed by the git head hash it
 *	was built from
 */
const char *
lws_get_library_version(void)
{
	return library_version;
}

#if defined(LWS_WITH_NETWORK)

#if defined(LWS_WITH_SYS_STATE)

static const char * system_state_names[] = {
	"undef",
	"CONTEXT_CREATED",
	"PRE_PRIV_DROP",
	"INITIALIZED",
	"COLLECTING_STDIN",
	"IFACE_COLDPLUG",
	"DHCP",
	"CPD_PRE_TIME",
	"TIME_VALID",
	"CPD_POST_TIME",
	"POLICY_VALID",
	"REGISTERED",
	"AUTH1",
	"AUTH2",
	"ONE_TIME_UPDATES",
	"DNS",
	"OPERATIONAL",
	"POLICY_INVALID",
	"DESTROYING",
	"AWAITING_MODAL_UPDATING",
	"MODAL_UPDATING"
};


/*
 * Boot progress, see lws_boot_note() in private-lib-core.h
 */

void
lws_boot_wait(struct lws_context *cx, int target, const char *why)
{
	if (cx->boot_done || cx->boot_wait_state == target)
		return;

	cx->boot_wait_state = target;
	cx->us_boot_wait = lws_now_usecs();

	lwsl_cx_notice(cx, "boot: %s: waiting for %s",
		       system_state_names[target], why);
}

/* the boot arrived at a state on its way to OPERATIONAL */

static void
lws_boot_reached(struct lws_context *cx, int st)
{
#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
	lws_usec_t now = lws_now_usecs(), w;
#endif

	if (cx->boot_done || st <= LWS_SYSTATE_UNKNOWN ||
	    st > LWS_SYSTATE_OPERATIONAL)
		return;

#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
	if (cx->boot_wait_state == st) {
		w = now - cx->us_boot_wait;
		lwsl_cx_notice(cx, "boot: %s, after waiting %d.%ds",
			       system_state_names[st],
			       (int)(w / LWS_US_PER_SEC),
			       (int)((w / (LWS_US_PER_SEC / 10)) % 10));
	} else
		lwsl_cx_notice(cx, "boot: %s", system_state_names[st]);
#endif

	if (st != LWS_SYSTATE_OPERATIONAL)
		return;

#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
	w = now - cx->time_up;
	lwsl_cx_notice(cx, "boot: completed in %d.%ds",
		       (int)(w / LWS_US_PER_SEC),
		       (int)((w / (LWS_US_PER_SEC / 10)) % 10));
#endif
	cx->boot_done = 1;
}

#endif /* SYS_STATE */

void
lws_boot_note(struct lws_context *cx, const char *format, ...)
{
	char buf[192];
	va_list ap;

	va_start(ap, format);
	vsnprintf(buf, sizeof(buf), format, ap);
	va_end(ap);

	lwsl_cx_notice(cx, "%s: %s", cx->boot_done ? "net" : "boot", buf);
}

#if defined(LWS_WITH_SYS_STATE)

/*
 * Handle provoking protocol init when we pass through the right system state
 */

static int
lws_state_notify_protocol_init(struct lws_state_manager *mgr,
			       struct lws_state_notify_link *link, int current,
			       int target)
{
	struct lws_context *context = lws_container_of(mgr, struct lws_context,
						       mgr_system);
#if defined(LWS_WITH_SECURE_STREAMS) && \
    defined(LWS_WITH_SECURE_STREAMS_SYS_AUTH_API_AMAZON_COM)
	lws_system_blob_t *ab0, *ab1;
#endif
	int n;

	if (current == target)
		lws_boot_reached(context, current);

	/*
	 * Deal with any attachments that were waiting for the right state
	 * to come along
	 */

	for (n = 0; n < context->count_threads; n++)
		lws_system_do_attach(&context->pt[n]);

	if (target == LWS_SYSTATE_COLLECTING_STDIN &&
	    (!context->system_ops || !context->system_ops->stdin_rx))
		return 0; /* move on */

#if defined(LWS_WITH_DRIVERS) && defined(LWS_WITH_NETWORK)
	/*
	 * With lws netdevs, eg, wifi on an embedded device, wait here for one
	 * of them to get an address.  If it may not, eg, it has no wifi
	 * credentials it can use, lws_netdev_boot_dhcp() also arranges for us
	 * to be an AP to be given some.
	 */
	if (target == LWS_SYSTATE_DHCP && lws_netdev_boot_dhcp(context))
		return 1;
#endif

#if defined(LWS_WITH_SYS_DHCP_CLIENT)
	if (target == LWS_SYSTATE_DHCP) {
		/*
		 * With interfaces given to the lws dhcp client, don't let it
		 * past here until one of them has a lease.  With none, eg, the
		 * client is built in but the OS looks after the network, there
		 * is nothing to wait for.
		 */

		if (context->dhcpc_owner.count &&
		    !lws_dhcpc_status(context, NULL)) {
			lws_boot_wait(context, target, "lws dhcp client");
			return 1;
		}
	}
#endif

#if defined(LWS_WITH_SYS_NTPCLIENT)
	if (target == LWS_SYSTATE_TIME_VALID) {
		if (lws_now_secs() < LWS_SYSTEM_TIME_PLAUSIBLE_SECS) {
			lws_boot_wait(context, target, "the time, by ntp");
			lws_ntpc_trigger(context);

			return 1;
		}

		/*
		 * The time came from an rtc chip: we can go on with it, but
		 * ask ntp in the background anyway, which sets the chip right
		 * too when it answers
		 */
		if (context->systime_src == LWS_SYSTIME_SRC_RTC)
			lws_ntpc_trigger(context);
	}
#else
	/*
	 * Nothing in lws can set the time: say so, rather than seem to have
	 * found it
	 */
	if (target == LWS_SYSTATE_TIME_VALID &&
	    lws_now_secs() < LWS_SYSTEM_TIME_PLAUSIBLE_SECS)
		lws_boot_note(context, "TIME_VALID: the clock is unset, and "
			      "there's no ntp client built in to set it");
#endif

#if defined(LWS_WITH_OTA)
	if (target == LWS_SYSTATE_OPERATIONAL) {
		uint16_t b = 0;

		/*
		 * We add jitter, so possibly large numbers of devices don't
		 * all wake up and check for updates at the same moment after a
		 * power outage.  If we can't get random, b stays 0 rather than
		 * being an uninitialized stack value.
		 */

		if (lws_get_random(context, &b, 2) != 2)
			b = 0;
		lws_sul_schedule(context, 0, &context->sul_ota_periodic,
				 lws_ota_periodic_cb, (/* 30 + */ (b % 1000) *
							LWS_US_PER_MS));
	}
#endif

#if defined(LWS_WITH_ROUTING)
	/*
	 * If we're going to use netlink routing data for DNS, we have to
	 * wait to collect it asynchronously from the platform first.  The
	 * end of netlink's dump of the existing routes sets nl_initial_done
	 * and tries to move us to OPERATIONAL (netlink role init also starts
	 * a ctx sul to do it anyway, if the end of the dump never comes)
	 */

	if (target == LWS_SYSTATE_IFACE_COLDPLUG &&
	    context->netlink &&
	    !context->nl_initial_done) {
		lwsl_cx_info(context, "waiting for netlink coldplug");
		lws_boot_wait(context, target, "the routes, by netlink");

		return 1;
	}
#endif

#if defined(LWS_WITH_SYS_ASYNC_DNS)
	/*
	 * Don't let it past here until the async dns resolver actually has
	 * at least one DNS server, either acquired from the platform or
	 * pinned by user code.  lws_adns_gate_ok() also bounds how long we
	 * will hold the walk if the platform never produces one, so an
	 * offline or restricted environment can't wedge the context
	 * pre-OPERATIONAL.  While denying, lws_adns_kick() arranges for an
	 * acquisition pass and a transition re-attempt shortly.
	 */

	if (target == LWS_SYSTATE_DNS && !lws_adns_gate_ok(context)) {
		lwsl_cx_info(context, "waiting for async dns servers");
		lws_boot_wait(context, target, "dns servers");

		lws_adns_kick(context);

		return 1;
	}
#endif

#if defined(LWS_WITH_SECURE_STREAMS) && \
    defined(LWS_WITH_SECURE_STREAMS_SYS_AUTH_API_AMAZON_COM)
	/*
	 * Skip this if we are running something without the policy for it
	 *
	 * If root token is empty, skip too.
	 */

	ab0 = lws_system_get_blob(context, LWS_SYSBLOB_TYPE_AUTH, 0);
	ab1 = lws_system_get_blob(context, LWS_SYSBLOB_TYPE_AUTH, 1);

	if (target == LWS_SYSTATE_AUTH1 &&
	    context->pss_policies && ab0 && ab1 &&
	    !lws_system_blob_get_size(ab0) &&
	    lws_system_blob_get_size(ab1)) {
		lwsl_cx_info(context,
			     "AUTH1 state triggering api.amazon.com auth");
		/*
		 * Start trying to acquire it if it's not already in progress
		 * returns nonzero if we determine it's not needed
		 */
		if (!lws_ss_sys_auth_api_amazon_com(context))
			return 1;
	}
#endif

#if defined(LWS_WITH_SECURE_STREAMS)
#if defined(LWS_WITH_DRIVERS)
	/*
	 * See if we should do the SS Captive Portal Detection
	 */
	if (target == LWS_SYSTATE_CPD_PRE_TIME) {
		if (lws_system_cpd_state_get(context) == LWS_CPD_INTERNET_OK)
			return 0; /* allow it */

		/*
		 * We may be on a platform where the platform stack already
		 * did the DHCP and told us about it via SMD "ipacq", in which
		 * case we already have an IP on an interface by now, and
		 * holding system progress here waiting on our own CPD answer
		 * is superfluous: if the CPD attempt itself can't complete, we
		 * would wedge the context pre-OPERATIONAL indefinitely.  The
		 * CPD outcome stays available via SMD and
		 * lws_system_cpd_state_get() for consumers that care about it,
		 * but it is advisory for system state progression.
		 */

		if (context->ipacq_seen)
			return 0;

		/*
		 * Don't allow it to move past here until we get an IP on some
		 * interface, driven by SMD
		 */

		lws_boot_wait(context, target, "an address on an interface");

		return 1;
	}
#endif

#if !defined(LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY)
	/*
	 * Skip this if we are running something without the policy for it
	 */
	if (target == LWS_SYSTATE_POLICY_VALID &&
	    context->pss_policies && !context->policy_updated) {

		if (context->hss_fetch_policy)
			return 1;

		lwsl_cx_debug(context, "starting policy fetch");
		/*
		 * Start trying to acquire it if it's not already in progress
		 * returns nonzero if we determine it's not needed
		 */
		if (!lws_ss_sys_fetch_policy(context)) {
			/* we have it */
		} else {
			/* deny while we fetch it */
			return 1;
		}
	}
#endif
#endif

	/* protocol part */

	if (context->protocol_init_done)
		return 0;

	if (target != LWS_SYSTATE_POLICY_VALID)
		return 0;

	lwsl_cx_info(context, "doing protocol init on POLICY_VALID\n");

	return lws_protocol_init(context);
}

static void
lws_context_creation_completion_cb(lws_sorted_usec_list_t *sul)
{
	struct lws_context *context = lws_container_of(sul, struct lws_context,
						       sul_system_state);

	/* if nothing is there to intercept anything, go all the way */
	lws_state_transition_steps(&context->mgr_system,
				   LWS_SYSTATE_OPERATIONAL);
}
#endif /* WITH_SYS_STATE */

#if defined(LWS_WITH_SYS_SMD)
static void
lws_system_cpd_check_address(struct lws_context *cx, const char *ads,
			     size_t len);

static int
lws_system_smd_cb(void *opaque, lws_smd_class_t _class, lws_usec_t timestamp,
		  void *buf, size_t len)
{
	struct lws_context *cx = (struct lws_context *)opaque;

	if (_class != LWSSMDCL_NETWORK)
		return 0;

#if defined(LWS_WITH_SECURE_STREAMS)
	/*
	 * A route appearing, or an address being acquired, may be what
	 * streams waiting to retry a failed connection were missing
	 */
	if (!lws_json_simple_strcmp(buf, len, "\"rt\":", "add") ||
	    !lws_json_simple_strcmp(buf, len, "\"type\":", "ipacq"))
		lws_ss_network_improved(cx);
#endif

	/*
	 * What we knew about each family's internet went with the link: the
	 * next addresses' checks will tell us again
	 */
	if (!lws_json_simple_strcmp(buf, len, "\"type\":", "linkdown")) {
		cx->cpd_fam_res[0] = cx->cpd_fam_res[1] = LWS_CPD_UNKNOWN;
		cx->cpd_pend_ads[0][0] = cx->cpd_pend_ads[1][0] = '\0';
	}

	/* something external requested CPD check */

	if (!lws_json_simple_strcmp(buf, len, "\"trigger\":", "cpdcheck"))
		lws_system_cpd_start(cx);
	else
		/*
		 * IP acquisition on any interface triggers captive portal
		 * check on default route
		 */
		if (!lws_json_simple_strcmp(buf, len, "\"type\":", "ipacq")) {
			/*
			 * The platform already did the DHCP and gave us an IP
			 * on an interface, so system progress can continue
			 * without waiting on the CPD answer
			 */
			const char *i, *a;
			size_t il = 0, al = 0;
			int v6 = 0;

			i = lws_json_simple_find(buf, len, "\"if\":", &il);
			a = lws_json_simple_find(buf, len, "\"ipv4\":", &al);
			if (!a) {
				a = lws_json_simple_find(buf, len, "\"ipv6\":",
							 &al);
				v6 = 1;
			}
			if (i && a)
				lws_boot_note(cx, "%.*s has %s %.*s", (int)il, i,
					      v6 ? "IPv6" : "IPv4", (int)al, a);

			cx->ipacq_seen = 1;
			if (a)
				/* check the internet from the new address */
				lws_system_cpd_check_address(cx, a, al);
			else
				lws_system_cpd_start(cx);
#if defined(LWS_WITH_SYS_STATE)
			lws_state_transition_steps(&cx->mgr_system,
						   LWS_SYSTATE_OPERATIONAL);
#endif
		}

#if defined(LWS_WITH_SYS_NTPCLIENT)
	/*
	 * Captive portal detect showing internet workable triggers NTP Client
	 */
	if (!lws_json_simple_strcmp(buf, len, "\"type\":", "cpd") &&
	    !lws_json_simple_strcmp(buf, len, "\"result\":", "OK") &&
	    lws_now_secs() < 1594017754) /* 06:42 Mon Jul 6 2020 UTC */
		lws_ntpc_trigger(cx);
#endif

#if defined(LWS_WITH_SYS_DHCP_CLIENT) && 0
	/*
	 * Any network interface linkup triggers DHCP
	 */
	if (!lws_json_simple_strcmp(buf, len, "\"type\":", "linkup"))
		lws_ntpc_trigger(cx);

#endif

#if defined(LWS_WITH_DRIVERS) && defined(LWS_WITH_NETWORK)
	lws_netdev_smd_cb(opaque, _class, timestamp, buf, len);
#endif

	return 0;
}
#endif



#endif /* NETWORK */

#if !defined(LWS_WITH_NO_LOGS)

static const char * const opts_str =
#if defined(LWS_WITH_NETWORK)
			"NET "
#else
			"NoNET "
#endif
#if defined(LWS_WITH_CLIENT)
			"CLI "
#endif
#if defined(LWS_WITH_SERVER)
			"SRV "
#endif
#if defined(LWS_ROLE_H1)
			"H1 "
#endif
#if defined(LWS_ROLE_H2)
			"H2 "
#endif
#if defined(LWS_ROLE_H3)
			"H3 "
#endif
#if defined(LWS_ROLE_WS)
			"WS "
#endif
#if defined(LWS_ROLE_MQTT)
			"MQTT "
#endif
#if defined(LWS_WITH_SECURE_STREAMS) && !defined(LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY)
			"SS-JSON-POL "
#endif
#if defined(LWS_WITH_SECURE_STREAMS) && defined(LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY)
			"SS-STATIC-POL "
#endif
#if defined(LWS_WITH_SECURE_STREAMS_PROXY_API)
			"SSPROX "
#endif
#if defined(LWS_WITH_CONMON)
			"ConMon "
#endif
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
			"FLTINJ "
#endif
#if defined(LWS_WITH_SYS_ASYNC_DNS)
			"ASYNC_DNS "
#endif
#if defined(LWS_WITH_SYS_NTPCLIENT)
			"NTPCLIENT "
#endif
#if defined(LWS_WITH_SYS_DHCP_CLIENT)
			"DHCP_CLIENT "
#endif
;

#endif

#if defined(LWS_WITH_NETWORK) && defined(LWS_WITH_EVLIB_PLUGINS) && defined(LWS_WITH_EVENT_LIBS)
static const struct lws_evlib_map {
	uint64_t	flag;
	const char	*name;
} map[] = {
	{ LWS_SERVER_OPTION_LIBUV,    "evlib_uv" },
	{ LWS_SERVER_OPTION_LIBEVENT, "evlib_event" },
	{ LWS_SERVER_OPTION_GLIB,     "evlib_glib" },
	{ LWS_SERVER_OPTION_LIBEV,    "evlib_ev" },
	{ LWS_SERVER_OPTION_SDEVENT,  "evlib_sd" },
	{ LWS_SERVER_OPTION_ULOOP,    "evlib_uloop" },
};
/*
 * Deliberately NOT "." here: the process cwd is not a trustworthy place to
 * load code from.  dlopen() runs the .so's constructors before any of the
 * plugin magic / build hash / class checks get a chance to reject it, and
 * this happens during context creation, ie, before any privilege drop.  So
 * anyone able to create a file in our cwd could run code as us.
 *
 * An app that needs to look somewhere else can say so explicitly in
 * info->plugin_dirs, which is checked ahead of the install dir below.
 */
static const char * const dlist[] = {
	LWS_INSTALL_LIBDIR,		/* plugins in install dir */
	NULL
};
#endif

#if defined(LWS_WITH_NETWORK) && defined(LWS_WITH_EVENT_LIBS)
#define LWS_EVLIB_OPTION_MASK (LWS_SERVER_OPTION_LIBUV | \
			       LWS_SERVER_OPTION_LIBEVENT | \
			       LWS_SERVER_OPTION_GLIB | \
			       LWS_SERVER_OPTION_LIBEV | \
			       LWS_SERVER_OPTION_SDEVENT | \
			       LWS_SERVER_OPTION_ULOOP)

/*
 * If the app did not pick an event library, let the LWS_EVLIB environment
 * variable pick one ("uv", "event", "ev", "glib", "sd" or "uloop", the same
 * names as the --xxx switches the examples take).  This is applied here, in
 * context creation, rather than in the cmdline helper, because most examples
 * assign info.options wholesale after calling that helper.  It lets an entire
 * ctest run be pointed at a built-in event library without editing any test:
 * LWS_EVLIB=uv ctest ...
 *
 * Any event library choice the app made itself wins: an evlib option bit, a
 * custom event lib, or foreign loops.  Foreign loop objects are typed by the
 * event lib the app built them for (eg, a custom lib's own struct), so handing
 * them to a different event lib is type confusion, not a preference.  And like
 * LD_LIBRARY_PATH for the plugin scan, the environment of a set-id process
 * does not get to choose what event lib code it runs.
 */

static uint64_t
lws_evlib_options_from_env(const struct lws_context_creation_info *info)
{
	static const struct {
		const char	*name;
		uint64_t	option;
	} names[] = {
		{ "uv",		LWS_SERVER_OPTION_LIBUV },
		{ "event",	LWS_SERVER_OPTION_LIBEVENT },
		{ "ev",		LWS_SERVER_OPTION_LIBEV },
		{ "glib",	LWS_SERVER_OPTION_GLIB },
		{ "sd",		LWS_SERVER_OPTION_SDEVENT },
		{ "uloop",	LWS_SERVER_OPTION_ULOOP },
	};
	const char *e = getenv("LWS_EVLIB");
	uint64_t options = info->options;
	size_t n;

	if (!e || !*e || (options & LWS_EVLIB_OPTION_MASK))
		return options;

	if (info->event_lib_custom || info->foreign_loops) {
		lwsl_notice("%s: ignoring LWS_EVLIB, app chose its event lib\n",
			    __func__);
		return options;
	}

	if (lws_environment_untrusted()) {
		lwsl_notice("%s: ignoring LWS_EVLIB in set-id process\n",
			    __func__);
		return options;
	}

	for (n = 0; n < LWS_ARRAY_SIZE(names); n++)
		if (!strcmp(e, names[n].name))
			return options | names[n].option;

	lwsl_err("%s: unknown LWS_EVLIB '%s'\n", __func__, e);

	return options;
}
#endif

#if defined(LWS_WITH_NETWORK)
/*
 * The protocol plugins in the context, in the order their .init is called:
 * the ones the application composed into itself first, then the ones lws
 * found (built in, or dlopened).  NULL past the end.
 */
static const lws_plugin_protocol_t *
lws_plugins_protocol_nth(struct lws_context *cx, int n)
{
#if defined(LWS_WITH_PROTOCOL_PLUGINS)
	struct lws_plugin *p;
#endif
	int m = 0;

	if (cx->plugins_composed)
		while (cx->plugins_composed[m]) {
			if (m == n)
				return cx->plugins_composed[m];
			m++;
		}

	n -= m;

#if defined(LWS_WITH_PROTOCOL_PLUGINS)
	for (p = cx->plugin_list; p; p = p->list)
		if (!n--)
			return (const lws_plugin_protocol_t *)p->hdr;
#endif

	return NULL;
}

/*
 * One .init per plugin per context, however it arrived and however many
 * vhosts, if any, later instantiate its protocols
 */
static int
lws_plugins_protocol_init(struct lws_context *cx)
{
	const lws_plugin_protocol_t *plpr;

	while ((plpr = lws_plugins_protocol_nth(cx, cx->plugins_inited))) {
		if (plpr->hdr.api_magic >= 193 && plpr->init &&
		    plpr->init(cx)) {
			lwsl_cx_err(cx, "plugin '%s' failed init",
				    plpr->hdr.name);

			return 1;
		}
		cx->plugins_inited++;
	}

	return 0;
}

static void
lws_plugins_protocol_deinit(struct lws_context *cx)
{
	const lws_plugin_protocol_t *plpr;

	while (cx->plugins_inited) {
		plpr = lws_plugins_protocol_nth(cx, --cx->plugins_inited);
		if (plpr && plpr->hdr.api_magic >= 193 && plpr->deinit)
			plpr->deinit(cx);
	}
}

#if defined(LWS_WITH_PROTOCOL_PLUGINS)
/*
 * A plugin the application composed into itself wins over a builtin or
 * dlopened one of the same name: drop those, before anything saw them
 */
static void
lws_plugins_drop_composed(struct lws_context *cx)
{
	const lws_plugin_protocol_t * const *c = cx->plugins_composed;
	struct lws_plugin **pp, *p;

	for (; c && *c; c++) {
		pp = &cx->plugin_list;
		while (*pp) {
			if (strcmp((*pp)->hdr->name, (*c)->hdr.name)) {
				pp = &(*pp)->list;
				continue;
			}

			lwsl_cx_info(cx, "plugin '%s': using the app's own copy",
				     (*c)->hdr.name);
			p = *pp;
			*pp = p->list;
			p->list = NULL;
			lws_plugins_destroy(&p, NULL, NULL);
		}
	}
}
#endif
#endif

struct lws_context *
lws_create_context(const struct lws_context_creation_info *info)
{
	struct lws_context *context = NULL;
#if !defined(LWS_WITH_NO_LOGS)
	const char *s = "IPv6-absent";
	(void)s;
#endif
#if defined(LWS_WITH_FILE_OPS)
	struct lws_plat_file_ops *prev;
#endif
#ifndef LWS_NO_DAEMONIZE
	pid_t pid_daemon = get_daemonize_pid();
#endif
#if defined(LWS_WITH_NETWORK)
	const lws_plugin_evlib_t *plev = NULL;
#if defined(LWS_WITH_EVENT_LIBS)
	uint64_t ev_options = lws_evlib_options_from_env(info);
#endif
	unsigned short count_threads = 1;
	uint8_t *u;
	uint16_t us_wait_resolution = 0;
#if (defined(LWS_WITH_CACHE_NSCOOKIEJAR) && defined(LWS_WITH_CLIENT)) || \
    defined(LWS_WITH_DLO_ASSET_CACHE)
	struct lws_cache_creation_info ci;
#endif

#if defined(__ANDROID__)
	struct rlimit rt;
#endif
#if defined(LWS_PLAT_FREERTOS)
		/* smaller default, can set in info->pt_serv_buf_size */
		size_t s1 = 2048;
#else
		size_t s1 = 4096;
#endif
#endif
	size_t size = sizeof(struct lws_context);
#if !defined(LWS_PLAT_BAREMETAL) && defined(LWS_WITH_NETWORK)
	int n, m;
#endif
	unsigned int lpf = info->fd_limit_per_thread;
#if defined(LWS_WITH_NETWORK) && defined(LWS_WITH_EVLIB_PLUGINS) && defined(LWS_WITH_EVENT_LIBS)
	struct lws_plugin		*evlib_plugin_list = NULL;
	const char * const		*dp = dlist;
#if defined(LWS_WITH_PLUGINS)
	const char			*dl[8];
#endif
#if (_LWS_ENABLED_LOGS & LLL_INFO)
	char		*ld_env;
#endif
#endif
#if defined(LWS_WITH_LIBUV)
	char fatal_exit_defer = 0;
#endif


	if (lws_fi(&info->fic, "ctx_createfail1"))
		goto early_bail;

#if defined(LWS_WITH_NETWORK)
	/* a table of requests from the embedder must be one we can use */
	if (info->io_ops && lws_io_ops_check(info->io_ops))
		goto early_bail;
#endif

	/*
	 * A nonzero fd_limit_per_thread is the whole per-thread fds table,
	 * including what lws holds itself (LWS_FD_LIMIT_INTERNAL): below that
	 * nothing could be connected, so it is the floor.
	 */
	if (lpf && lpf < LWS_FD_LIMIT_INTERNAL) {
		lwsl_notice("%s: fd_limit_per_thread %u raised to %u\n",
			    __func__, lpf, (unsigned int)LWS_FD_LIMIT_INTERNAL);
		lpf = LWS_FD_LIMIT_INTERNAL;
	}

#if defined(LWS_WITH_IPV6) && !defined(LWS_WITH_NO_LOGS)
	if (!lws_check_opt(info->options, LWS_SERVER_OPTION_DISABLE_IPV6))
		s = "IPV6-on";
	else
		s = "IPV6-off";
#endif
#if defined(LWS_WITH_IPV4) && !defined(LWS_WITH_NO_LOGS)
	if (lws_check_opt(info->options, LWS_SERVER_OPTION_DISABLE_IPV4))
		s = "IPV4-off";
#endif

	if (lws_plat_context_early_init())
		goto early_bail;

#if defined(LWS_WITH_NETWORK)
	if (info->count_threads)
		count_threads = (unsigned short)info->count_threads;

	if (count_threads > LWS_MAX_SMP)
		count_threads = LWS_MAX_SMP;

	if (info->pt_serv_buf_size)
		s1 = info->pt_serv_buf_size;

	/*
	 * Enforce a floor... lots of consumers do arithmetic like
	 * "pt_serv_buf_size - LWS_PRE" or "(pt_serv_buf_size / 2) - LWS_PRE"
	 * in unsigned types, so anything at or below LWS_PRE wraps to a
	 * ~4GB "end" pointer and defeats every bounds check made against it.
	 * Nothing in lws can usefully serve out of less than this anyway.
	 */

	if (s1 < LWS_PRE + 1024) {
		lwsl_err("%s: pt_serv_buf_size %u too small, using %u\n",
			 __func__, (unsigned int)s1,
			 (unsigned int)(LWS_PRE + 1024));
		s1 = LWS_PRE + 1024;
	}

	/*
	 * ... and a ceiling.  Each pt takes 2 x pt_serv_buf_size after the
	 * context, and the carve-up below steps through it in the unsigned
	 * int context->pt_serv_buf_size: from 2GiB that wraps and puts the
	 * pt fake wsi and evlib part inside serv_buf, where network reads
	 * land, and on 32-bit the allocation size wraps first.  Nothing uses
	 * serv_buf in chunks anywhere near this size.
	 */

	if (s1 > LWS_PT_SERV_BUF_SIZE_MAX) {
		lwsl_err("%s: pt_serv_buf_size %u too large, using %u\n",
			 __func__, (unsigned int)s1,
			 (unsigned int)LWS_PT_SERV_BUF_SIZE_MAX);
		s1 = LWS_PT_SERV_BUF_SIZE_MAX;
	}

	/*
	 * pt fakewsi and the pt serv buf allocations ride after the context.
	 * Each pt gets two pt_serv_buf_size halves: serv_buf for IO's reads and
	 * the tx pulls, compose_buf above it for the composers, which may be
	 * called from a callback while a read is still live in serv_buf
	 */
	size += count_threads * s1 * 2;
#if !defined(LWS_PLAT_FREERTOS)
	size += (count_threads * sizeof(struct lws));
#endif
	/* the made-up wsis' IO half, first after the context: aligned */
	size += sizeof(struct lws_io_adjunct);

	if (info->event_lib_custom) {
		plev = info->event_lib_custom;
		us_wait_resolution = 0;
	}
#if defined(LWS_WITH_POLL)
	else {
		extern const lws_plugin_evlib_t evlib_poll;
		plev = &evlib_poll;
#if !defined(LWS_PLAT_FREERTOS)
		/*
		 * ... freertos has us-resolution select()...
		 * others are to ms-resolution poll()
		 */
		us_wait_resolution = 1000;
#endif
	}
#endif

#if defined(LWS_WITH_EVLIB_PLUGINS) && defined(LWS_WITH_EVENT_LIBS)

	/*
	 * New style dynamically loaded event lib support
	 *
	 * We have to pick and load the event lib plugin before we allocate
	 * the context object, so we can overallocate it correctly
	 */

#if (_LWS_ENABLED_LOGS & LLL_INFO)
	ld_env = getenv("LD_LIBRARY_PATH");
	lwsl_info("%s: ev lib path %s, '%s'\n", __func__,
			LWS_INSTALL_LIBDIR, ld_env ? ld_env : "");
#endif

#if defined(LWS_WITH_PLUGINS)
	/*
	 * If the app named explicit, trusted plugin dirs, look in those before
	 * the install dir (see the comment on dlist[] about why "." is not in
	 * the search list)
	 */

	if (info->plugin_dirs && *info->plugin_dirs) {
		const char * const *q = info->plugin_dirs;
		size_t dn = 0;

		while (*q && dn < LWS_ARRAY_SIZE(dl) - 2)
			dl[dn++] = *q++;

		dl[dn++] = LWS_INSTALL_LIBDIR;
		dl[dn] = NULL;

		dp = dl;
	}
#endif

	for (n = 0; n < (int)LWS_ARRAY_SIZE(map); n++) {
		char ok = 0;

		if (!lws_check_opt(ev_options, map[n].flag))
			continue;

#if defined(LWS_WITH_LIBUV_INTERNAL)
		if (!n) {
			/*
			 * libuv is built into the lib (eg, for lwsws), so its
			 * evlib is already here: loading the plugin too would
			 * put a second copy of the same code and globals in
			 * the process, beside the one the lib's uv apis use
			 */
			extern const lws_plugin_evlib_t evlib_uv;

			plev = &evlib_uv;
			fatal_exit_defer = !!info->foreign_loops;
			break;
		}
#endif

		if (!lws_plugins_init(&evlib_plugin_list,
				     dp, "lws_evlib_plugin",
				     map[n].name, NULL, NULL))
			ok = 1;

		if (!ok || lws_fi(&info->fic, "ctx_createfail_plugin_init")) {
			lwsl_err("%s: failed to load %s\n", __func__,
					map[n].name);
			goto free_context_fail;
		}

#if defined(LWS_WITH_LIBUV)
		if (!n) /* libuv */
			fatal_exit_defer = !!info->foreign_loops;
#endif

		if (!evlib_plugin_list ||
		    lws_fi(&info->fic, "ctx_createfail_evlib_plugin")) {
			lwsl_err("%s: unable to load evlib plugin %s\n",
					__func__, map[n].name);

			goto free_context_fail;
		}
		plev = (const lws_plugin_evlib_t *)evlib_plugin_list->hdr;
		break;
	}
#else
#if defined(LWS_WITH_EVENT_LIBS)
	/*
	 * set the context event loops ops struct
	 *
	 * after this, all event_loop actions use the generic ops
	 */

	/*
	 * oldstyle built-in event lib support
	 *
	 * We have composed them into the libwebsockets lib itself, we can
	 * just pick the ops we want and done
	 */

#if defined(LWS_WITH_LIBUV)
	if (lws_check_opt(ev_options, LWS_SERVER_OPTION_LIBUV)) {
		extern const lws_plugin_evlib_t evlib_uv;
		plev = &evlib_uv;
		fatal_exit_defer = !!info->foreign_loops;
		us_wait_resolution = 0;
	}
#else
	if (lws_check_opt(ev_options, LWS_SERVER_OPTION_LIBUV)) {
		lwsl_err("%s: Application wants libuv, but lws not built with it\n",
			 __func__);
		goto bail;
	}
#endif

#if defined(LWS_WITH_LIBEVENT)
	if (lws_check_opt(ev_options, LWS_SERVER_OPTION_LIBEVENT)) {
		extern const lws_plugin_evlib_t evlib_event;
		plev = &evlib_event;
		us_wait_resolution = 0;
	}
#else
	if (lws_check_opt(ev_options, LWS_SERVER_OPTION_LIBEVENT)) {
		lwsl_err("%s: Application wants libevent, but lws not built with it\n",
			 __func__);
		goto bail;
	}
#endif

#if defined(LWS_WITH_GLIB)
	if (lws_check_opt(ev_options, LWS_SERVER_OPTION_GLIB)) {
		extern const lws_plugin_evlib_t evlib_glib;
		plev = &evlib_glib;
		us_wait_resolution = 0;
	}
#else
	if (lws_check_opt(ev_options, LWS_SERVER_OPTION_GLIB)) {
		lwsl_err("%s: Application wants glib, but lws not built with it\n",
			 __func__);
		goto bail;
	}
#endif

#if defined(LWS_WITH_LIBEV)
	if (lws_check_opt(ev_options, LWS_SERVER_OPTION_LIBEV)) {
		extern const lws_plugin_evlib_t evlib_ev;
		plev = &evlib_ev;
		us_wait_resolution = 0;
	}
#else
	if (lws_check_opt(ev_options, LWS_SERVER_OPTION_LIBEV)) {
		lwsl_err("%s: Application wants libev, but lws not built with it\n",
			 __func__);
		goto bail;
	}
#endif

#if defined(LWS_WITH_SDEVENT)
    if (lws_check_opt(ev_options, LWS_SERVER_OPTION_SDEVENT)) {
        extern const lws_plugin_evlib_t evlib_sd;
        plev = &evlib_sd;
        us_wait_resolution = 0;
    }
#else
	if (lws_check_opt(ev_options, LWS_SERVER_OPTION_SDEVENT)) {
		lwsl_err("%s: Application wants sdevent, but lws not built with it\n",
			 __func__);
		goto bail;
	}
#endif

#if defined(LWS_WITH_ULOOP)
    if (lws_check_opt(ev_options, LWS_SERVER_OPTION_ULOOP)) {
        extern const lws_plugin_evlib_t evlib_uloop;
        plev = &evlib_uloop;
        us_wait_resolution = 0;
    }
#else
	if (lws_check_opt(ev_options, LWS_SERVER_OPTION_ULOOP)) {
		lwsl_err("%s: Application wants uloop, but lws not built with it\n",
			 __func__);
		goto bail;
	}
#endif

#endif /* with event libs */

#endif /* not with ev plugins */

	if (!plev || lws_fi(&info->fic, "ctx_createfail_evlib_sel"))
		goto fail_event_libs;
#endif /* LWS_WITH_NETWORK */

#if defined(LWS_WITH_NETWORK)
	size += (size_t)plev->ops->evlib_size_ctx /* the ctx evlib priv */ +
		(count_threads * (size_t)plev->ops->evlib_size_pt) /* the pt evlib priv */;
#endif

	context = lws_zalloc(size, "context");
	if (!context || lws_fi(&info->fic, "ctx_createfail_oom_ctx")) {
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
		lws_free_set_NULL(context);
#endif
		lwsl_err("OOM");
		goto free_context_fail2;
	}

#if defined(LWS_WITH_FOOTPRINT)
	lws_footprint_context_init(context);
#endif

	context->name			= info->vhost_name;
	if (info->log_cx)
		context->log_cx = info->log_cx;
	else
		context->log_cx = &log_cx;
	lwsl_refcount_cx(context->log_cx, 1);

#if defined(LWS_WITH_NETWORK)

#if defined(LWS_WITH_SYS_STATE)
   // NOTE: we need to init this fields because they may be used in logger when context destroying
	context->mgr_system.state_names = system_state_names;
	context->mgr_system.context = context;
#endif

#if defined(LWS_WITH_NETWORK)
	context->event_loop_ops = plev->ops;
	context->wsi_io_size = sizeof(struct lws_io_adjunct) +
					plev->ops->evlib_size_wsi;
	context->us_wait_resolution = us_wait_resolution;
	context->wol_if = info->wol_if;
	context->lws_stub = info->lws_stub;
#if defined(LWS_WITH_TLS_JIT_TRUST)
	{
		struct lws_cache_creation_info ci;

		memset(&ci, 0, sizeof(ci));
		ci.cx = context;
		ci.ops = &lws_cache_ops_heap;
		ci.name = "jitt";
		ci.max_footprint = info->jitt_cache_max_footprint;
		/* a hostile chain per connection must not grow this unbounded */
		ci.max_items = 32;
		context->trust_cache = lws_cache_create(&ci);
	}
#endif
#endif
#if defined(LWS_WITH_EVENT_LIBS)
	/* at the very end */
	context->evlib_ctx = (uint8_t *)context + size -
					plev->ops->evlib_size_ctx;
#endif
#if defined(LWS_WITH_EVLIB_PLUGINS) && defined(LWS_WITH_EVENT_LIBS)
	context->evlib_plugin_list = evlib_plugin_list;
#endif

#if !defined(LWS_PLAT_FREERTOS)
	context->uid = info->uid;
	context->gid = info->gid;
	context->username = info->username;
	context->groupname = info->groupname;
#endif
#if !defined(LWS_PLAT_FREERTOS) && !defined(LWS_PLAT_BAREMETAL)
	context->argc			= info->argc;
	context->argv			= info->argv;
#endif

	context->system_ops = info->system_ops;

	context->quic_tx_credit_cb = info->quic_tx_credit_cb;
	context->quic_cc_ops = info->quic_cc_ops;
	context->quic_initial_cwnd = info->quic_initial_cwnd;
	context->quic_0rtt_max_size = info->quic_0rtt_max_size;
	context->quic_rx_window = info->quic_rx_window;

	context->pt_serv_buf_size = (unsigned int)s1;
	context->protocols_copy = info->protocols;
#if defined(LWS_WITH_TLS_JIT_TRUST)
	context->vh_idle_grace_ms = info->vh_idle_grace_ms ?
			info->vh_idle_grace_ms : 5000;
#endif

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	/*
	 * random_prng: lws_get_random() is a PRNG seeded from the creation
	 * info's fault PRNG (--fault-seed), before the import below draws on
	 * it, so the context's random is reproducible from the start
	 */
	if (lws_fi(&info->fic, "random_prng"))
		lws_fi_random_seed(context,
				   lws_xos((lws_xos_t *)&info->fic.xos));

	context->fic.name = "ctx";
	if (lws_dll2_count(&info->fic.fi_owner))
		/*
		 * This moves all the lws_fi_t from info->fi to the context fi,
		 * leaving it empty, so no injection added to default vhost
		 */
		lws_fi_import(&context->fic, &info->fic);
#endif


#if defined(LWS_WITH_DRIVERS) && defined(LWS_WITH_NETWORK) && \
    defined(LWS_WITH_SERVER) && defined(LWS_WITH_SYS_SMD)
	context->wifi_prov_info = info->wifi_provision;
	context->wifi_prov_disable = !!info->wifi_provision_disable;
#endif

#if defined(LWS_WITH_SYS_SMD)
	context->smd_ttl_us = info->smd_ttl_us ? info->smd_ttl_us :
#if defined(LWS_PLAT_FREERTOS)
			5000000;
#else
			2000000;
#endif
	context->smd_queue_depth = (uint16_t)(info->smd_queue_depth ?
						info->smd_queue_depth :
#if defined(LWS_PLAT_FREERTOS)
						20);
#else
						40);
#endif
#endif

#if defined(LWS_WITH_NETWORK)
	context->lcg[LWSLCG_WSI].tag_prefix = "wsi";
	context->lcg[LWSLCG_VHOST].tag_prefix = "vh";
	context->lcg[LWSLCG_WSI_SERVER].tag_prefix = "wsisrv"; /* adopted */

#if defined(LWS_ROLE_H2) || defined(LWS_ROLE_MQTT) || defined(LWS_ROLE_QUIC)
	context->lcg[LWSLCG_WSI_MUX].tag_prefix = "mux"; /* a mux child wsi */
#endif

#if defined(LWS_WITH_CLIENT)
	context->lcg[LWSLCG_WSI_CLIENT].tag_prefix = "wsicli";
#endif

#if defined(LWS_WITH_SECURE_STREAMS)
#if defined(LWS_WITH_CLIENT)
	context->lcg[LWSLCG_SS_CLIENT].tag_prefix = "SScli";
#endif
#if defined(LWS_WITH_SERVER)
	context->lcg[LWSLCG_SS_SERVER].tag_prefix = "SSsrv";
#endif
#if defined(LWS_WITH_CLIENT)
	context->lcg[LWSLCG_WSI_SS_CLIENT].tag_prefix = "wsiSScli";
#endif
#if defined(LWS_WITH_SERVER)
	context->lcg[LWSLCG_WSI_SS_SERVER].tag_prefix = "wsiSSsrv";
#endif
#endif
#endif

#if defined(LWS_WITH_SYS_METRICS)
	/*
	 * If we're not using secure streams, we can still pass in a linked-
	 * list of metrics policies
	 */
	context->metrics_policies = info->metrics_policies;
	context->metrics_prefix = info->metrics_prefix;
#if defined(LWS_WITH_NETWORK) && LWS_MAX_SMP > 1
	lws_mutex_refcount_init(&context->mr_metrics);
#endif

	context->mt_service = lws_metric_create(context,
					LWSMTFL_REPORT_DUTY_WALLCLOCK_US |
					LWSMTFL_REPORT_ONLY_GO, "cpu.svc");

#if defined(LWS_WITH_CLIENT)

	context->mt_conn_dns = lws_metric_create(context,
						 LWSMTFL_REPORT_MEAN |
						 LWSMTFL_REPORT_DUTY_WALLCLOCK_US,
						 "n.cn.dns");
	context->mt_conn_tcp = lws_metric_create(context,
						 LWSMTFL_REPORT_MEAN |
						 LWSMTFL_REPORT_DUTY_WALLCLOCK_US,
						 "n.cn.tcp");
	context->mt_conn_tls = lws_metric_create(context,
						 LWSMTFL_REPORT_MEAN |
						 LWSMTFL_REPORT_DUTY_WALLCLOCK_US,
						 "n.cn.tls");
#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2)
	context->mt_http_txn = lws_metric_create(context,
						 LWSMTFL_REPORT_MEAN |
						 LWSMTFL_REPORT_DUTY_WALLCLOCK_US,
						 "n.http.txn");
#endif

	context->mth_conn_failures = lws_metric_create(context,
					LWSMTFL_REPORT_HIST, "n.cn.failures");

#if defined(LWS_WITH_SYS_ASYNC_DNS)
	context->mt_adns_cache = lws_metric_create(context,
						   LWSMTFL_REPORT_MEAN |
						   LWSMTFL_REPORT_DUTY_WALLCLOCK_US,
						   "n.cn.adns");
#endif
#if defined(LWS_WITH_SECURE_STREAMS)
	context->mth_ss_conn = lws_metric_create(context, LWSMTFL_REPORT_HIST,
						 "n.ss.conn");
#endif
#if defined(LWS_WITH_SECURE_STREAMS_PROXY_API)
	context->mt_ss_cliprox_conn = lws_metric_create(context,
			LWSMTFL_REPORT_HIST,
							"n.ss.cliprox.conn");
	context->mt_ss_cliprox_paylat = lws_metric_create(context,
							  LWSMTFL_REPORT_MEAN |
							  LWSMTFL_REPORT_DUTY_WALLCLOCK_US,
							  "n.ss.cliprox.paylat");
	context->mt_ss_proxcli_paylat = lws_metric_create(context,
							  LWSMTFL_REPORT_MEAN |
							  LWSMTFL_REPORT_DUTY_WALLCLOCK_US,
							  "n.ss.proxcli.paylat");
#endif

#endif /* network + metrics + client */

#if defined(LWS_WITH_SERVER)
	context->mth_srv = lws_metric_create(context,
					     LWSMTFL_REPORT_HIST, "n.srv");
#endif /* network + metrics + server */

#endif /* network + metrics */

#endif /* network */

#if defined(LWS_WITH_MBEDTLS)
	{
		char mbedtls_version[32];

#if defined(MBEDTLS_VERSION_C)
#if defined(LWS_HAVE_MBEDTLS_V4)
		lws_snprintf(mbedtls_version, sizeof(mbedtls_version), "%s", mbedtls_version_get_string());
#else
		mbedtls_version_get_string(mbedtls_version);
#endif
#else
		lws_snprintf(mbedtls_version, sizeof(mbedtls_version), "%s", MBEDTLS_VERSION_STRING);
#endif

#if defined(LWS_HAVE_mbedtls_ssl_set_quic_transport_ops)
		{
			size_t l = strlen(mbedtls_version);
			lws_snprintf(mbedtls_version + l, sizeof(mbedtls_version) - l, "+LWSQUIC");
		}
#endif

		lwsl_cx_notice(context, "LWS: %s, MbedTLS-%s %s%s", library_version, mbedtls_version, opts_str, s);
	}
#else
#if defined(LWS_WITH_SCHANNEL)
	lwsl_cx_notice(context, "LWS: %s, SChannel, %s%s", library_version, opts_str, s);
#else
#if defined(LWS_WITH_TLS)
#if defined(USE_WOLFSSL)
	lwsl_cx_notice(context, "LWS: %s, wolfSSL %s, %s%s", library_version, wolfSSL_lib_version(), opts_str, s);
#elif defined(LWS_WITH_GNUTLS)
	lwsl_cx_notice(context, "LWS: %s, GnuTLS %s, %s%s", library_version, gnutls_check_version(NULL), opts_str, s);
#elif defined(LWS_WITH_BORINGSSL)
	lwsl_cx_notice(context, "LWS: %s, BoringSSL, %s%s", library_version, opts_str, s);
#elif defined(LWS_WITH_AWSLC)
	lwsl_cx_notice(context, "LWS: %s, AWS-LC, %s%s", library_version, opts_str, s);
#elif defined(LWS_WITH_BEARSSL)
	lwsl_cx_notice(context, "LWS: %s, BearSSL, %s%s", library_version, opts_str, s);
#elif defined(OPENSSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x10100000L)
	lwsl_cx_notice(context, "LWS: %s, %s, %s%s", library_version, OpenSSL_version(OPENSSL_VERSION), opts_str, s);
#elif defined(OPENSSL_VERSION_NUMBER)
	lwsl_cx_notice(context, "LWS: %s, %s, %s%s", library_version, SSLeay_version(SSLEAY_VERSION), opts_str, s);
#else
	lwsl_cx_notice(context, "LWS: %s, OpenSSL, %s%s", library_version, opts_str, s);
#endif
#else
	lwsl_cx_notice(context, "LWS: %s, %s%s", library_version, opts_str, s);
#endif
#endif
#endif

#if defined(LWS_WITH_NETWORK)
	lwsl_cx_info(context, "Event loop: %s", plev->ops->name);
#endif

	/*
	 * Proxy group
	 */

#if defined(LWS_WITH_SECURE_STREAMS_PROXY_API)
#if defined(LWS_WITH_CLIENT)
	context->lcg[LWSLCG_SSP_CLIENT].tag_prefix = "SSPcli";
#endif
#if defined(LWS_WITH_SERVER)
	context->lcg[LWSLCG_SSP_ONWARD].tag_prefix = "SSPonw";
#endif
#if defined(LWS_WITH_CLIENT)
	context->lcg[LWSLCG_WSI_SSP_CLIENT].tag_prefix = "wsiSSPcli";
#endif
#if defined(LWS_WITH_SERVER)
	context->lcg[LWSLCG_WSI_SSP_ONWARD].tag_prefix = "wsiSSPonw";
#endif
#endif

#if defined(LWS_WITH_SERVER)
	context->lcg[LWSLCG_WSI_SSP_SINK].tag_prefix = "SSsink";
	context->lcg[LWSLCG_WSI_SSP_SOURCE].tag_prefix = "SSsrc";
#endif

#if defined(LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY)
	/* directly use the user-provided policy object list */
	context->pss_policies = info->pss_policies;
#endif

#if defined(LWS_WITH_SECURE_STREAMS_PROXY_API) && defined(LWS_WITH_CLIENT)
	context->ss_proxy_bind = info->ss_proxy_bind;
	context->ss_proxy_port = info->ss_proxy_port;
	context->ss_proxy_address = info->ss_proxy_address;
	context->ss_proxy_perms = info->ss_proxy_perms;
	context->ss_proxy_tcp_allow_remote = info->ss_proxy_tcp_allow_remote;

	if (info->txp_ops_ssproxy)
		context->txp_ppath.ops_onw = info->txp_ops_ssproxy;
	else
		context->txp_ppath.ops_onw = &txp_ops_ssproxy_wsi;
	if (info->txp_ops_sspc)
		context->txp_cpath.ops_onw = info->txp_ops_sspc;
	else
		context->txp_cpath.ops_onw = &txp_ops_sspc_wsi;

	context->txp_ssproxy_info = info->txp_ssproxy_info;

	if (context->ss_proxy_bind && context->ss_proxy_address)
		lwsl_cx_notice(context, "ss proxy bind '%s', port %d, ads '%s'",
			context->ss_proxy_bind, context->ss_proxy_port,
			context->ss_proxy_address);
#endif

#if defined(LWS_WITH_NETWORK)
	context->undestroyed_threads = count_threads;
	context->count_threads = count_threads;

#if defined(LWS_ROLE_WS) && defined(LWS_WITHOUT_EXTENSIONS)
        if (info->extensions)
                lwsl_cx_warn(context, "WITHOUT_EXTENSIONS but exts ptr set");
#endif
#if defined(LWS_ROLE_WS) && !defined(LWS_WITHOUT_EXTENSIONS)
        context->extensions = info->extensions;
#endif

#endif /* network */

#if defined(LWS_WITH_SECURE_STREAMS)
#if !defined(LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY)
	context->pss_policies_json = info->pss_policies_json;
#endif
#endif

	/* if he gave us names, set the uid / gid */
	if (lws_plat_drop_app_privileges(context, 0) ||
	    lws_fi(&context->fic, "ctx_createfail_privdrop"))
		goto free_context_fail2;

#if defined(LWS_WITH_TLS) && defined(LWS_WITH_NETWORK)
#if defined(LWS_WITH_MBEDTLS)
	context->tls_ops = &tls_ops_mbedtls;

	mbedtls_client_preload_filepath = info->mbedtls_client_preload_filepath;
#else
#if defined(LWS_WITH_SCHANNEL)
	context->tls_ops = &tls_ops_schannel;
#elif defined(LWS_WITH_GNUTLS)
	context->tls_ops = &tls_ops_gnutls;
#elif defined(LWS_WITH_BEARSSL)
	context->tls_ops = &tls_ops_bearssl;
#elif defined(LWS_WITH_OPENHITLS)
	context->tls_ops = &tls_ops_openhitls;
#else
	context->tls_ops = &tls_ops_openssl;
#endif
#endif
#endif

#if defined(LWS_WITH_NETWORK) && LWS_MAX_SMP > 1
	lws_mutex_refcount_init(&context->mr);
#endif
#if defined(LWS_WITH_TLS) && defined(LWS_WITH_NETWORK) && LWS_MAX_SMP > 1
	lws_mutex_init(context->tls_restrict_lock);
#endif

#if defined(LWS_PLAT_FREERTOS)
	context->last_free_heap = (uint32_t)lws_plat_free_heap();
#endif

#if defined(LWS_WITH_FILE_OPS)
	/* default to just the platform fops implementation */

	context->fops_platform.LWS_FOP_OPEN	= _lws_plat_file_open;
	context->fops_platform.LWS_FOP_CLOSE	= _lws_plat_file_close;
	context->fops_platform.LWS_FOP_SEEK_CUR	= _lws_plat_file_seek_cur;
	context->fops_platform.LWS_FOP_READ	= _lws_plat_file_read;
	context->fops_platform.LWS_FOP_WRITE	= _lws_plat_file_write;
	context->fops_platform.fi[0].sig	= NULL;
	context->fops_platform.cx		= context;

	/*
	 *  arrange a linear linked-list of fops starting from context->fops
	 *
	 * platform fops
	 * [ -> fops_zip (copied into context so .next settable) ]
	 * [ -> info->fops ]
	 */

	context->fops = &context->fops_platform;
	prev = (struct lws_plat_file_ops *)context->fops;

#if defined(LWS_WITH_ZIP_FOPS)
	/* make a soft copy so we can set .next */
	context->fops_zip = fops_zip;
	prev->next = &context->fops_zip;
	context->fops_zip.cx = context;
	/* the fops list is singly-linked struct lws_plat_file_ops, not dll2 */
	prev = (struct lws_plat_file_ops *)prev->next;
#endif

	/* if user provided fops, tack them on the end of the list */
	if (info->fops)
		prev->next = info->fops;
#endif

#if defined(LWS_WITH_SERVER)
#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2)
	context->reject_service_keywords = info->reject_service_keywords;
#endif
#endif
	if (info->external_baggage_free_on_destroy)
		context->external_baggage_free_on_destroy =
			info->external_baggage_free_on_destroy;
#if defined(LWS_WITH_NETWORK)
	context->time_up = lws_now_usecs();
#endif
	context->pcontext_finalize = info->pcontext;

#if defined(LWS_WITH_TLS) && defined(LWS_WITH_NETWORK)
	context->simultaneous_ssl_restriction =
			info->simultaneous_ssl_restriction;
	context->simultaneous_ssl_handshake_restriction =
			info->simultaneous_ssl_handshake_restriction;
#endif

	context->options = info->options;
#if defined(LWS_WITH_NETWORK)
	context->io_ops = info->io_ops ? info->io_ops : &lws_io_ops_default;
	context->io_plumbing = &lws_io_plumbing_default;
#else
	context->io_ops = info->io_ops;
#endif
#if defined(LWS_WITH_NETWORK) && defined(LWS_WITH_EVENT_LIBS)
	/* carry an LWS_EVLIB-chosen event library into the context options */
	context->options |= ev_options & LWS_EVLIB_OPTION_MASK;
#endif

#if defined(LWS_HAVE_SYS_RESOURCE_H) && !defined(LWS_PLAT_FREERTOS) && !defined(LWS_PLAT_OPTEE) && !defined(WIN32) && !defined(LWS_PLAT_BAREMETAL)
	/*
	 * If asked, try to set the rlimit / ulimit for process sockets / files.
	 * We read the effective limit in a moment, so we will find out the
	 * real limit according to system constraints then.
	 */
	if (info->rlimit_nofile) {
		struct rlimit rl;

		rl.rlim_cur = (unsigned int)info->rlimit_nofile;
		rl.rlim_max = (unsigned int)info->rlimit_nofile;
		setrlimit(RLIMIT_NOFILE, &rl);
	}
#endif

#ifndef LWS_NO_DAEMONIZE
	if (pid_daemon) {
		context->started_with_parent = pid_daemon;
		lwsl_cx_info(context, " Started with daemon pid %u",
				(unsigned int)pid_daemon);
	}
#endif
#if defined(__ANDROID__)
	n = getrlimit(RLIMIT_NOFILE, &rt);
	if (n == -1) {
		lwsl_cx_err(context, "Get RLIMIT_NOFILE failed!");

		goto free_context_fail2;
	}
	context->max_fds = (unsigned int)rt.rlim_cur;
#else
#if defined(WIN32) || defined(_WIN32) || defined(LWS_AMAZON_RTOS) || defined(LWS_ESP_PLATFORM)
	context->max_fds = getdtablesize();
#else
	{
		long l = sysconf(_SC_OPEN_MAX);

		context->max_fds = 2560;

		if (l > 10000000)
			lwsl_cx_warn(context, "unreasonable ulimit -n workaround");
		else
			if (l != -1l)
				context->max_fds = (unsigned int)l;
	}
#endif
	if ((int)context->max_fds < 0 ||
	     lws_fi(&context->fic, "ctx_createfail_maxfds")) {
		lwsl_cx_err(context, "problem getting process max files");

		goto free_context_fail2;
	}
#endif

	/*
	 * deal with any max_fds override, if it's reducing (setting it to
	 * more than ulimit -n is meaningless).  The platform init will
	 * figure out what if this is something it can deal with.
	 */
	if (info->fd_limit_per_thread) {
		unsigned int mf = lpf * context->count_threads;

		if (mf < context->max_fds) {
			context->max_fds_unrelated_to_ulimit = 1;
			context->max_fds = mf;
		}
	}

#if defined(LWS_WITH_NETWORK)
#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2)
	context->token_limits = info->token_limits;
#endif
#endif


#if defined(LWS_WITH_TLS) && defined(LWS_WITH_NETWORK)
	time(&context->tls.last_cert_check_s);
	if (info->alpn)
		context->tls.alpn_default = info->alpn;
	else {
		char *p = context->tls.alpn_discovered, first = 1;
		char *lim = context->tls.alpn_discovered +
			    sizeof(context->tls.alpn_discovered) - 2;

		LWS_FOR_EVERY_ROLE_START(ar) {
			if (ar->alpn) {
				/*
				 * lws_snprintf() returns the size it was
				 * given when it truncated, so p can arrive
				 * here already at lim... the separator has to
				 * be bounds-checked like the copy is
				 */
				if (p >= lim)
					break;
				if (!first)
					*p++ = ',';
				p += lws_snprintf(p, lws_ptr_diff_size_t(lim, p),
						  "%s", ar->alpn);
				first = 0;
			}
		} LWS_FOR_EVERY_ROLE_END;

		context->tls.alpn_default = context->tls.alpn_discovered;
	}

#endif

	context->timeout_secs = 15;

#if defined(LWS_WITH_NETWORK)
#if defined(WIN32)
	if (!info->win32_connect_check_interval_usec)
		context->win32_connect_check_interval_usec = 1000;
	else
		context->win32_connect_check_interval_usec =
				info->win32_connect_check_interval_usec;
#endif
	if (info->timeout_secs)
		context->timeout_secs = info->timeout_secs;
#endif /* WITH_NETWORK */

#if defined(LWS_WITH_NETWORK) && (defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3))
	if (info->max_http_header_data)
		context->max_http_header_data = info->max_http_header_data;
	else
		if (info->max_http_header_data2)
			context->max_http_header_data =
					(unsigned short)info->max_http_header_data2;
		else
			context->max_http_header_data = LWS_DEF_HEADER_LEN;

	if (context->max_http_header_data > 32768) {
		lwsl_warn("%s: capping max http header data to 32KB\n", __func__);
		context->max_http_header_data = 32768;
	}

	if (info->max_http_header_pool)
		context->max_http_header_pool = info->max_http_header_pool;
	else
		if (info->max_http_header_pool2)
			context->max_http_header_pool =
					(unsigned short)info->max_http_header_pool2;
		else
#if defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3)
			/*
			 * A mux connection has many streams, each needing a
			 * header table while its request is received and
			 * dispatched (it is released after that), so allow
			 * for more than one per fd.  The pool only caps how
			 * many may exist at once; tables are made on demand.
			 */
			context->max_http_header_pool = (unsigned short)
				(context->max_fds >= 16384 ? 65535 :
						     context->max_fds * 4);
#else
			context->max_http_header_pool = context->max_fds;
#endif
#endif

	if (info->fd_limit_per_thread)
		context->fd_limit_per_thread = lpf;
	else
		if (context->count_threads)
			context->fd_limit_per_thread = context->max_fds /
							context->count_threads;

#if defined(LWS_WITH_NETWORK) && (defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3))
	/*
	 * One h2 / h3 connection's streams waiting on the peer, eg, for their
	 * bodies, may only hold so much of a thread's ah pool at once
	 * (G-028).  By default, one less than the pool's ahs per fd, so a
	 * connection's own ah and its streams' are its share of the pool, but
	 * at least 8: lws' own client sends 8 POSTs on one connection at once
	 * (minimal-http-client-multi), and like browsers it does not retry a
	 * refused stream.  With the default pool of 4 per fd, connections then
	 * need nearly half the fds to fill the pool, each keeping 8 bodies
	 * coming at the vhost's minimum body rate.
	 */
	if (info->max_http_header_pool_per_mux)
		context->max_http_header_pool_per_mux =
				info->max_http_header_pool_per_mux;
	else {
		unsigned int per_fd = context->fd_limit_per_thread ?
				context->max_http_header_pool /
					context->fd_limit_per_thread : 0;

		context->max_http_header_pool_per_mux =
				per_fd > 9 ? per_fd - 1 : 8;
	}
#endif

#if defined(LWS_WITH_SYS_SMD)
	lws_mutex_init(context->smd.lock_messages);
	lws_mutex_init(context->smd.lock_peers);

	/* lws_system smd participant */

	if (!lws_smd_register(context, context, 0, LWSSMDCL_NETWORK,
			      lws_system_smd_cb)) {
		lwsl_cx_err(context, "early smd register failed");
	}

	/* user smd participant */

	if (info->early_smd_cb &&
	    !lws_smd_register(context, info->early_smd_opaque, 0,
			      info->early_smd_class_filter,
			      info->early_smd_cb)) {
		lwsl_cx_err(context, "early smd register failed");
	}
#endif

#if !defined(LWS_PLAT_BAREMETAL) && defined(LWS_WITH_NETWORK)
#endif
#if defined(LWS_WITH_NETWORK)

	context->default_retry.retry_ms_table = default_backoff_table;
	context->default_retry.conceal_count =
			context->default_retry.retry_ms_table_count =
					LWS_ARRAY_SIZE(default_backoff_table);
	context->default_retry.jitter_percent = 20;
	context->default_retry.secs_since_valid_ping = 40;
	context->default_retry.secs_since_valid_hangup = 50;

#if defined(LWS_WITH_ASYNC_QUEUE)
	pthread_mutex_init(&context->async_worker_mutex, NULL);
	pthread_cond_init(&context->async_worker_cond, NULL);
	context->count_async_threads = info->count_async_threads ? info->count_async_threads : 1;
#endif

	if (info->retry_and_idle_policy &&
	    info->retry_and_idle_policy->secs_since_valid_ping) {
		context->default_retry.secs_since_valid_ping =
				info->retry_and_idle_policy->secs_since_valid_ping;
		context->default_retry.secs_since_valid_hangup =
				info->retry_and_idle_policy->secs_since_valid_hangup;
	}

	/*
	 * Allocate the per-thread storage for scratchpad buffers,
	 * and header data pool
	 */
	u = (uint8_t *)&context[1];

	context->fake_io = (struct lws_io_adjunct *)u;
	u += sizeof(struct lws_io_adjunct);
	memset(context->fake_io, 0, sizeof(*context->fake_io));
	lws_io_adjunct_setup(context->fake_io);

	for (n = 0; n < context->count_threads; n++) {
		context->pt[n].serv_buf = u;
		context->pt[n].compose_buf = u + context->pt_serv_buf_size;
		u += 2 * (size_t)context->pt_serv_buf_size;
#if defined(LWS_WITH_SERVBUF_CHECK)
		/* one region over both halves: an overrun of either is seen */
		lws_region_init(&context->pt[n].servbuf_region, "serv_buf",
				context->pt[n].serv_buf,
				2 * context->pt_serv_buf_size,
				context->pt[n].servbuf_claims,
				LWS_ARRAY_SIZE(context->pt[n].servbuf_claims),
				LWS_REGION_F_ABORT);
#endif

		context->pt[n].context = context;
		context->pt[n].tid = (uint8_t)n;
		for (m = 0; m < LWS_COUNT_PT_SUL_OWNERS; m++)
			context->pt[n].pt_sul_owner[m].pt = &context->pt[n];

		/*
		 * The cancel-pipe fds are valid kernel fds (which may legitimately
		 * be 0, e.g. on a daemonized process whose stdin was closed and the
		 * fd recycled by pipe2()/eventfd()/socket()).  Initialize them to the
		 * invalid sentinel so the close paths can test != LWS_SOCK_INVALID
		 * without an additional truthiness term that would wrongly treat
		 * a valid fd 0 as "no pipe created".
		 */
		context->pt[n].dummy_pipe_fds[0] = LWS_SOCK_INVALID;
		context->pt[n].dummy_pipe_fds[1] = LWS_SOCK_INVALID;

#if !defined(LWS_PLAT_FREERTOS)
		/*
		 * We overallocated for a fakewsi (can't compose it in the
		 * pt because size isn't known at that time).  point to it
		 * and zero it down.  Fakewsis are needed to make callbacks work
		 * when the source of the callback is not actually from a wsi
		 * context.
		 */
		context->pt[n].fake_wsi = (struct lws *)u;
		u += sizeof(struct lws);

#if !defined(__COVERITY__)
		memset((void *)context->pt[n].fake_wsi, 0, sizeof(struct lws));
#endif
		context->pt[n].fake_wsi->io = context->fake_io;
#endif

		context->pt[n].evlib_pt = u;
		u += plev->ops->evlib_size_pt;

#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2)
		lws_dll2_owner_clear(&context->pt[n].http.ah_owner);
#endif
		lws_pt_mutex_init(&context->pt[n]);
		lws_pt_handoff_init(&context->pt[n]);

#if defined(LWS_WITH_CGI)
		if (lws_rops_fidx(&role_ops_cgi, LWS_ROPS_pt_init_destroy))
			(lws_rops_func_fidx(&role_ops_cgi, LWS_ROPS_pt_init_destroy)).
				pt_init_destroy(context, info,
						&context->pt[n], 0);
#endif
	}

	if (!info->ka_interval && info->ka_time > 0) {
		lwsl_cx_err(context, "info->ka_interval can't be 0 if ka_time used");
		goto free_context_fail;
	}

#if defined(LWS_WITH_PEER_LIMITS)
	/* scale the peer hash table according to the max fds for the process,
	 * so that the max list depth averages 16.  Eg, 1024 fd -> 64,
	 * 102400 fd -> 6400
	 */

	context->pl_hash_elements =
		(context->count_threads * context->fd_limit_per_thread) / 16;

	/*
	 * ... but with a small fd budget that division gives 0, and
	 * lws_get_or_create_peer_sa46() then bails on !pl_hash_elements, ie,
	 * the per-host limits the app asked for would be silently not enforced
	 */

	if (!context->pl_hash_elements)
		context->pl_hash_elements = 1;

	context->pl_hash_table = lws_zalloc(sizeof(lws_dll2_owner_t) *
			context->pl_hash_elements, "peer limits hash table");
	if (!context->pl_hash_table) {
		lwsl_cx_err(context, "OOM on peer limits hash table");
		goto free_context_fail;
	}

	context->ip_limit_ah = info->ip_limit_ah;
	context->ip_limit_wsi = info->ip_limit_wsi;
	context->unproven_limit_wsi = info->unproven_limit_wsi;
	context->pl_notify_cb = info->pl_notify_cb;
#endif

	/*
	 * fds table contains pollfd structs for as many pollfds as we can
	 * handle... spread across as many service threads as we have going
	 */
	n = (int)(sizeof(struct lws_pollfd) * context->count_threads *
	    context->fd_limit_per_thread);
	context->pt[0].fds = lws_zalloc((unsigned int)n, "fds table");
	if (context->pt[0].fds == NULL ||
	    lws_fi(&context->fic, "ctx_createfail_oom_fds")) {
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
		lws_free(context->pt[0].fds);
#endif
		lwsl_cx_err(context, "OOM allocating %d fds\n", context->max_fds);
		goto free_context_fail;
	}
#endif

	lwsl_cx_info(context, "ctx: %5luB (%ld ctx + pt(%ld thr x %d)), "
		  "pt-fds: %d",
		  (long)sizeof(struct lws_context) +
		  (context->count_threads * 2 * context->pt_serv_buf_size),
		  (long)sizeof(struct lws_context),
		  (long)context->count_threads,
		  2 * context->pt_serv_buf_size,
		  context->fd_limit_per_thread);

#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2)
	lwsl_cx_info(context, " http: ah_data: %u, ah: %lu, max count %u",
		    context->max_http_header_data,
		    (long)sizeof(struct allocated_headers),
		    context->max_http_header_pool);
#endif

#if defined(LWS_WITH_NETWORK)
#if defined(LWS_WITH_SERVER)
#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2)
	if (info->server_string) {
		context->server_string = info->server_string;
		context->server_string_len = (short)
				strlen(context->server_string);
	}
#endif
#endif
#endif

#if defined(LWS_WITH_NETWORK) && LWS_MAX_SMP > 1
	/* each thread serves his own chunk of fds */
	for (n = 1; n < (int)context->count_threads; n++)
		context->pt[n].fds = context->pt[n - 1].fds +
				     context->fd_limit_per_thread;
#endif


	/*
	 * Past here, we may have added handles to the event lib
	 * loop and if libuv,  have to take care about how to unpick them...
	 */

#if defined(LWS_WITH_NETWORK)
	context->plugins_composed = info->plugins;
#endif

	if (lws_plat_init(context, info) ||
	    lws_fi(&context->fic, "ctx_createfail_plat_init"))
		goto bail_libuv_aware;

#if defined(LWS_WITH_PEER_LIMITS)
	/*
	 * This keys the peer limits bucket hash, so that nobody can predict
	 * which addresses share a bucket (see lws_pl_hash()).  It needs the
	 * platform's random source, and must be set before any listener can
	 * accept a connection to hash.
	 *
	 * It is the platform's even when lws_get_random() is a seeded PRNG
	 * (lws_fi_random_seed()): nothing outside sees the key, and drawing it
	 * from the stream would move all that is drawn after it, the CIDs
	 * and tokens a test reproduces, by whether peer limits are built.
	 */

	if (lws_plat_get_random(context, context->pl_hash_key,
				sizeof(context->pl_hash_key)) !=
					sizeof(context->pl_hash_key)) {
		lwsl_cx_err(context, "unable to get random for peer hash");
		goto bail_libuv_aware;
	}
#endif

#if defined(LWS_WITH_NETWORK) && defined(LWS_WITH_PROTOCOL_PLUGINS)
	lws_plugins_drop_composed(context);
#endif

#if defined(LWS_WITH_NETWORK)

	if (lws_fi(&context->fic, "ctx_createfail_evlib_init"))
		goto bail_libuv_aware;

	if (context->event_loop_ops->init_context)
		if (context->event_loop_ops->init_context(context, info))
			goto bail_libuv_aware;

	if (lws_fi(&context->fic, "ctx_createfail_evlib_pt"))
		goto bail_libuv_aware;

	if (context->event_loop_ops->init_pt)
		for (n = 0; n < context->count_threads; n++) {
			void *lp = NULL;

			if (info->foreign_loops)
				lp = info->foreign_loops[n];

			if (context->event_loop_ops->init_pt(context, lp, n))
				goto bail_libuv_aware;
		}

	lws_context_lock(context, __func__);
	n = __lws_create_event_pipes(context);
	lws_context_unlock(context);
	if (n)
		goto bail_libuv_aware;

	for (n = 0; n < context->count_threads; n++) {
		LWS_FOR_EVERY_ROLE_START(ar) {
			if (lws_rops_fidx(ar, LWS_ROPS_pt_init_destroy))
				(lws_rops_func_fidx(ar, LWS_ROPS_pt_init_destroy)).
					pt_init_destroy(context, info,
							&context->pt[n], 0);
		} LWS_FOR_EVERY_ROLE_END;
	}
#endif

	lws_context_init_ssl_library(context, info);

	context->user_space = info->user;

#if defined(LWS_WITH_SERVER)
	strcpy(context->canonical_hostname, "unknown");
#if defined(LWS_WITH_NETWORK)
	lws_server_get_canonical_hostname(context, info);
#endif
#endif

#if defined(LWS_HAVE_SYS_CAPABILITY_H) && defined(LWS_HAVE_LIBCAP)
	memcpy(context->caps, info->caps, sizeof(context->caps));
	context->count_caps = info->count_caps;
#endif

#if defined(LWS_WITH_SYS_ASYNC_DNS)
#endif


#if defined(LWS_WITH_NETWORK)

	{
		/*
		 * system vhost
		 */

		struct lws_context_creation_info ii;
		const struct lws_protocols *pp[8], *ccop;
		struct lws_vhost *vh;
#if defined(LWS_WITH_SYS_ASYNC_DNS)
		extern const struct lws_protocols lws_async_dns_protocol;
#endif
#if defined(LWS_WITH_SYS_NTPCLIENT)
		extern const struct lws_protocols lws_system_protocol_ntpc;
#endif
#if defined(LWS_WITH_SYS_DHCP_CLIENT)
		extern const struct lws_protocols lws_system_protocol_dhcpc4;
#endif
#if defined(LWS_WITH_SYS_CAPTIVE_DNS)
		extern const struct lws_protocols lws_system_protocol_captive_dns;
#endif
#if defined(LWS_WITH_SYS_WHOIS)
		extern const struct lws_protocols lws_system_protocol_whois;
#endif
#if !defined(LWS_PLAT_FREERTOS) && !defined(LWS_PLAT_BAREMETAL) && !defined(LWS_PLAT_ANDROID) && defined(LWS_WITH_NETWORK)
		extern const struct lws_protocols lws_system_protocol_stdin;
#endif
#if defined(LWS_WITH_DIR)
		extern const struct lws_protocols protocol_lws_dir_notify;
#endif

		n = 0;
#if defined(LWS_WITH_SYS_ASYNC_DNS)
		pp[n++] = &lws_async_dns_protocol;
#endif
#if defined(LWS_WITH_SYS_NTPCLIENT)
		pp[n++] = &lws_system_protocol_ntpc;
#endif
#if defined(LWS_WITH_SYS_DHCP_CLIENT)
		pp[n++] = &lws_system_protocol_dhcpc4;
#endif
#if defined(LWS_WITH_SYS_CAPTIVE_DNS)
		pp[n++] = &lws_system_protocol_captive_dns;
#endif
#if !defined(LWS_PLAT_FREERTOS) && !defined(LWS_PLAT_BAREMETAL) && !defined(LWS_PLAT_ANDROID) && defined(LWS_WITH_NETWORK)
		pp[n++] = &lws_system_protocol_stdin;
#endif
#if defined(LWS_WITH_SYS_WHOIS)
		pp[n++] = &lws_system_protocol_whois;
#endif
#if defined(LWS_WITH_DIR)
		pp[n++] = &protocol_lws_dir_notify;
#endif
		pp[n] = NULL;

		if (n) {
			memset(&ii, 0, sizeof(ii));
			ii.vhost_name	= "system";
			ii.pprotocols	= pp;
			ii.port		= CONTEXT_PORT_NO_LISTEN;
			/*
			 * No pvos, so all of the vhost's own protocols are
			 * instantiated.  It must not ask for that with
			 * LWS_SERVER_OPTION_VH_INSTANTIATE_ALL_PROTOCOLS:
			 * that instantiates every plugin protocol as well,
			 * in every context, on a vhost nobody can reach.
			 */

			ccop = context->protocols_copy;
			context->protocols_copy = NULL;

			if (lws_fi(&context->fic, "ctx_createfail_sys_vh"))
				vh = NULL;
			else
				vh = lws_create_vhost(context, &ii);
			if (!vh) {
				lwsl_cx_err(context, "failed to create system vhost");
				goto bail_libuv_aware;
			}

			context->protocols_copy = ccop;

			vh->internal = 1;
			context->vhost_system = vh;

			if (lws_protocol_init_vhost(vh, NULL) ||
			    lws_fi(&context->fic, "ctx_createfail_sys_vh_init")) {
				lwsl_cx_err(context, "failed to init system vhost");
				goto bail_libuv_aware;
			}
#if defined(LWS_WITH_SYS_ASYNC_DNS)
			lws_async_dns_init(context);
#endif
		}
	}

	if (lws_plugins_protocol_init(context))
		goto bail_libuv_aware;

#if defined(LWS_WITH_SYS_STATE)
	/*
	 * init the lws_state mgr for the system state
	 */

	context->mgr_system.name		= "system";
	context->mgr_system.state		= LWS_SYSTATE_CONTEXT_CREATED;
	context->mgr_system.parent		= context;
#if defined(LWS_WITH_SYS_SMD)
	context->mgr_system.smd_class		= LWSSMDCL_SYSTEM_STATE;
#endif

	context->protocols_notify.name		= "prot_init";
	context->protocols_notify.notify_cb	= lws_state_notify_protocol_init;

	lws_state_reg_notifier(&context->mgr_system, &context->protocols_notify);

	/*
	 * insert user notifiers here so they can participate with vetoing us
	 * trying to jump straight to operational, or at least observe us
	 * reaching 'operational', before we returned from context creation.
	 */

	lws_state_reg_notifier_list(&context->mgr_system,
				    info->register_notifier_list);
#endif

	/*
	 * if he's not saying he'll make his own vhosts later then act
	 * compatibly and make a default vhost using the data in the info
	 */
	if (!lws_check_opt(info->options, LWS_SERVER_OPTION_EXPLICIT_VHOSTS)
			|| info->pprotocols) {
		if (!lws_create_vhost(context, info) ||
		    lws_fi(&context->fic, "ctx_createfail_def_vh")) {
			lwsl_cx_err(context, "Failed to create default vhost");

			goto bail;
		}
	}

#if defined(LWS_WITH_CACHE_NSCOOKIEJAR) && defined(LWS_WITH_CLIENT)
	if (info->http_nsc_filepath) {
		memset(&ci, 0, sizeof(ci));

		ci.cx			   = context;
		ci.ops			   = &lws_cache_ops_nscookiejar;
		ci.name			   = "NSC";
		ci.u.nscookiejar.filepath  = info->http_nsc_filepath;

		context->nsc = lws_cache_create(&ci);
		if (!context->nsc)
			goto bail;

		ci.ops			  = &lws_cache_ops_heap;
		ci.name			  = "L1";
		ci.parent		  = context->nsc;
		ci.max_footprint	  = info->http_nsc_heap_max_footprint;
		ci.max_items		  = info->http_nsc_heap_max_items;
		ci.max_payload		  = info->http_nsc_heap_max_payload;

		context->l1 = lws_cache_create(&ci);
		if (!context->l1) {
			lwsl_cx_err(context, "Failed to init cookiejar");
			goto bail;
		}
	}
#endif

#if defined(LWS_WITH_DLO_ASSET_CACHE)
#if defined(LWS_WITH_CACHE_BLOB)
	if (info->dlo_asset_cache_dir) {
		memset(&ci, 0, sizeof(ci));

		/* the file-backed outer level keeps itself under the limit */

		ci.cx			   = context;
		ci.ops			   = &lws_cache_ops_blob;
		ci.name			   = "ASSET_BLOB";
		ci.u.blob.dir		   = info->dlo_asset_cache_dir;
		ci.max_footprint	   = info->dlo_asset_cache_max_footprint ?
					   info->dlo_asset_cache_max_footprint :
					   LWS_DLO_ASSET_BLOB_DEFAULT_MAX_FOOTPRINT;
		ci.max_payload		   = LWS_DLO_ASSET_BLOB_MAX_PAYLOAD;

		context->dlo_asset_cache_blob = lws_cache_create(&ci);
		if (!context->dlo_asset_cache_blob) {
			lwsl_cx_err(context, "Failed to init asset cache");
			goto bail;
		}

		ci.ops			  = &lws_cache_ops_heap;
		ci.name			  = "ASSET_L1";
		ci.parent		  = context->dlo_asset_cache_blob;
		ci.max_footprint	  = LWS_DLO_ASSET_L1_MAX_FOOTPRINT;
		ci.max_items		  = LWS_DLO_ASSET_L1_MAX_ITEMS;

		context->dlo_asset_l1 = lws_cache_create(&ci);
		if (!context->dlo_asset_l1) {
			lwsl_cx_err(context, "Failed to init asset L1");
			goto bail;
		}
		context->dlo_asset_max_payload = LWS_DLO_ASSET_BLOB_MAX_PAYLOAD;
	} else
#endif
	if (info->dlo_asset_cache_max_footprint) {

		/*
		 * The in-memory level alone, eg, with no filesystem to put the
		 * outer level in.  It's sized to leave the heap for whatever
		 * lws is serving, so it only takes assets that are a fraction
		 * of it: one big one would push out all the small ones
		 */

		memset(&ci, 0, sizeof(ci));
		ci.cx			  = context;
		ci.ops			  = &lws_cache_ops_heap;
		ci.name			  = "ASSET_L1";
		ci.max_footprint	  = info->dlo_asset_cache_max_footprint;
		ci.max_items		  = LWS_DLO_ASSET_L1_MAX_ITEMS;

		context->dlo_asset_l1 = lws_cache_create(&ci);
		if (!context->dlo_asset_l1) {
			lwsl_cx_err(context, "Failed to init asset L1");
			goto bail;
		}
		context->dlo_asset_max_payload =
				info->dlo_asset_cache_max_footprint /
					LWS_DLO_ASSET_HEAP_PAYLOAD_DIV;
	}
#endif

#if defined(LWS_WITH_CLIENT)
	{
		struct lws_cache_creation_info cci;
		memset(&cci, 0, sizeof(cci));

		cci.cx			= context;
		cci.ops			= &lws_cache_ops_heap;
		cci.name		= "ALPN";
		cci.max_footprint	= 4096;
		cci.max_items		= 256;
		cci.max_payload		= 16;

		context->alpn_cache = lws_cache_create(&cci);
		if (!context->alpn_cache) {
			lwsl_cx_err(context, "Failed to init ALPN cache");
			goto bail;
		}

		cci.name		= "H3CAP";
		cci.max_footprint	= 4096;
		cci.max_items		= 256;
		cci.max_payload		= sizeof(lws_h3_cap_info_t);

		context->h3_cap_cache = lws_cache_create(&cci);
		if (!context->h3_cap_cache) {
			lwsl_cx_err(context, "Failed to init H3CAP cache");
			goto bail;
		}

		/* learned RFC 7838 alt-svc h3 endpoints, keyed by origin
		 * address + port, payload is the u16 alt port */
		cci.name		= "ALTSVC";
		cci.max_payload		= 2;

		context->altsvc_cache = lws_cache_create(&cci);
		if (!context->altsvc_cache) {
			lwsl_cx_err(context, "Failed to init ALTSVC cache");
			goto bail;
		}
	}
#endif


#if defined(LWS_WITH_SYS_ASYNC_DNS)
	if (info->async_dns_servers) {
		const char **dsrv = info->async_dns_servers;
		while (*dsrv) {
			lws_sockaddr46 sa46;
			if (!lws_sa46_parse_numeric_address(*dsrv, &sa46)) {
				lwsl_cx_info(context, "Adding DNS %s", *dsrv);
				lws_async_dns_server_add(context, &sa46);
			}
			dsrv++;
		}
	}
#endif

#if defined(LWS_WITH_SECURE_STREAMS)

#if !defined(LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY)

		/*
		 * You must create your context with the explicit vhosts flag
		 * in order to use secure streams
		 */
	if (lws_check_opt(info->options,
		       LWS_SERVER_OPTION_EXPLICIT_VHOSTS)) {

		if (!context->pss_policies_json)
			context->pss_policies_json =
	"{\n"
		"\"release\": \"1\",\n"
		"\"product\": \"lws_default\",\n"
		"\"schema-version\": 1,\n"
		"\"retry\": [{\n"
			"\"default\": {\n"
				"\"backoff\": [1000, 2000, 3000, 5000, 10000],\n"
				"\"conceal\": 5,\n"
				"\"jitterpc\": 20,\n"
				"\"svalidping\": 30,\n"
				"\"svalidhup\": 35\n"
			"}\n"
		"}],\n"
		"\"s\": [\n"
			"{\n"
				"\"__default\": {\n"
					"\"endpoint\": \"${endpoint}\",\n"
					"\"port\": 443,\n"
#if defined(LWS_WITH_HTTP2)
					"\"protocol\": \"h2\",\n"
#else
					"\"protocol\": \"h1\",\n"
#endif
					"\"http_method\": \"GET\",\n"
					"\"http_url\": \"\",\n"
					"\"metadata\": [{\n"
						"\"endpoint\":"      "\"\",\n"
						"\"acc\":"      "\"accept\",\n"
						"\"ua\":"	"\"user-agent\"\n"
					"}],\n"
					"\"tls\": true,\n"
					"\"allow_redirects\": true,\n"
					"\"nghttp2_quirk_end_stream\": true,\n"
					"\"h2q_oflow_txcr\": true,\n"
					"\"direct_proto_str\": true,\n"
					"\"opportunistic\": true,\n"
					"\"retry\": \"default\",\n"
					"\"timeout_ms\": 2000\n"
				"},\n"
		                    "\"captive_portal_detect\": {"
		                        "\"endpoint\":"         "\"connectivitycheck.android.com\","
		                        "\"http_url\":"         "\"generate_204\","
		                        "\"port\":"             "80,"
		                        "\"protocol\":"         "\"h1\","
		                        "\"http_method\":"      "\"GET\","
		                        "\"opportunistic\":"    "true,"
		                        "\"http_expect\":"      "204,"
		                        "\"http_fail_redirect\": true\n"
				"}\n"
			"}\n"
		"]\n"
	"}\n";

		if (lws_ss_policy_parse_begin(context, 0) ||
		    lws_fi(&context->fic, "ctx_createfail_ss_pol1")) {
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
			lws_ss_policy_parse_abandon(context);
#endif
			goto bail_libuv_aware;
		}

		n = lws_ss_policy_parse(context,
					(uint8_t *)context->pss_policies_json,
					strlen(context->pss_policies_json));
		if ((n != LEJP_CONTINUE && n < 0) ||
		    lws_fi(&context->fic, "ctx_createfail_ss_pol2")) {
			lwsl_err("%s: policy_parse came back with %d\n", __func__, n);
			lws_ss_policy_parse_abandon(context);
			goto bail_libuv_aware;
		}

		if (lws_ss_policy_set(context, "hardcoded") ||
		    lws_fi(&context->fic, "ctx_createfail_ss_pol3")) {
			lwsl_cx_err(context, "policy set failed");
			goto bail_libuv_aware;
		}
	}
#else
	if (context->pss_policies) {
		/* user code set the policy objects directly, no parsing step */

		/* you must set this content option to use SS */
		assert(lws_check_opt(info->options,
				       LWS_SERVER_OPTION_EXPLICIT_VHOSTS));

		if (lws_ss_policy_set(context, "hardcoded") ||
		    lws_fi(&context->fic, "ctx_createfail_ss_pol3")) {
			lwsl_cx_err(context, "policy set failed");
			goto bail_libuv_aware;
		}
	} else if (lws_check_opt(info->options,
				 LWS_SERVER_OPTION_EXPLICIT_VHOSTS)) {
		/*
		 * lws_context_info_defaults() sets EXPLICIT_VHOSTS and, in
		 * a JSON policy build, the built-in default policy above then
		 * provides the vhost such an application's clients bind to.
		 * With static policies only and none given, provide the same
		 * no-trust-store vhost the policy code would, else the
		 * application has no vhost at all and its clients fail
		 */
		struct lws_context_creation_info ii;
		struct lws_vhost *dvh;

		memset(&ii, 0, sizeof(ii));
		ii.options	= context->options;
		ii.vhost_name	= "_ss_default";
		ii.port		= CONTEXT_PORT_NO_LISTEN;

		dvh = lws_create_vhost(context, &ii);
		if (!dvh || lws_fi(&context->fic, "ctx_createfail_def_vh")) {
			lwsl_cx_err(context, "failed to create default vhost");
			goto bail_libuv_aware;
		}
		dvh->internal = 1;
	}
#endif
#endif

	lws_context_init_extensions(info, context);

	lwsl_cx_info(context, " mem: per-conn:        %5lu bytes + protocol rx buf",
		    (unsigned long)sizeof(struct lws));

	/*
	 * drop any root privs for this process
	 * to listen on port < 1023 we would have needed root, but now we are
	 * listening, we don't want the power for anything else
	 */
	if (!lws_check_opt(info->options, LWS_SERVER_OPTION_EXPLICIT_VHOSTS)) {
#if defined(LWS_WITH_SYS_STATE) && defined(LWS_WITH_NETWORK)
		lws_state_transition(&context->mgr_system, LWS_SYSTATE_PRE_PRIV_DROP);
#endif
		if (lws_plat_drop_app_privileges(context, 1) ||
		    lws_fi(&context->fic, "ctx_createfail_privdrop"))
			goto bail_libuv_aware;
	}

#if defined(LWS_WITH_SYS_STATE) && defined(LWS_WITH_NETWORK)
	/*
	 * We want to move on the syste, state as far as it can go towards
	 * OPERATIONAL now.  But we have to return from here first so the user
	 * code that called us can set its copy of context, which it may be
	 * relying on to perform operations triggered by the state change.
	 *
	 * We set up a sul to come back immediately and do the state change.
	 */

	lws_sul_schedule(context, 0, &context->sul_system_state,
			 lws_context_creation_completion_cb, 1);
#endif

	/* expedite post-context init (eg, protocols) */
	lws_cancel_service(context);
#endif

#if defined(LWS_ROLE_QUIC)
	/*
	 * This keys the QUIC Retry token... if we silently accepted a failed
	 * or short read here, the secret would stay all-zeros from the
	 * context zalloc and Retry tokens could be forged offline, ie, the
	 * address validation it exists for would be worth nothing
	 */

	if (lws_get_random(context, context->quic_retry_secret,
			   sizeof(context->quic_retry_secret)) !=
					sizeof(context->quic_retry_secret)) {
		lwsl_cx_err(context, "unable to get random for retry secret");
		goto bail_libuv_aware;
	}
#endif

	return context;

early_bail:
	lws_fi_destroy(&info->fic);

	return NULL;

#if defined(LWS_WITH_NETWORK)
bail:
	lws_fi_destroy(&info->fic);
	lws_context_destroy(context);

	return NULL;
#endif

bail_libuv_aware:
	lws_context_destroy(context);
#if defined(LWS_WITH_LIBUV)
	return fatal_exit_defer ? context : NULL;
#else
	return NULL;
#endif

#if defined(LWS_WITH_NETWORK)
fail_event_libs:
	/* we come here before the context is allocated */
	lwsl_err("%s: Requested event library support not configured\n",
		 __func__);
#endif

#if defined(LWS_WITH_NETWORK)
free_context_fail:
	if (context) {
#if defined(LWS_WITH_SYS_SMD)
#if defined(LWS_WITH_SYS_ASYNC_DNS)
		lws_adns_smd_destroy(context);
#endif
		_lws_smd_destroy(context);
#endif
	}
#endif
free_context_fail2:
	/*
	 * Everything allocated since the context was, up to where the
	 * failures start going to bail / bail_libuv_aware (which hand the
	 * whole context to lws_context_destroy()), is freed here
	 */
	if (context) {
#if defined(LWS_WITH_PEER_LIMITS)
		/* no peers can exist yet, only the table */
		lws_free_set_NULL(context->pl_hash_table);
#endif
#if defined(LWS_WITH_NETWORK) && defined(LWS_WITH_TLS_JIT_TRUST)
		lws_cache_destroy(&context->trust_cache);
#endif
#if defined(LWS_WITH_SYS_METRICS)
		lws_metrics_destroy(context);
#endif
#if defined(LWS_WITH_SYS_STATE) && defined(LWS_WITH_NETWORK)
		while(!lws_dll2_is_empty(&context->mgr_system.notify_list))
			lws_dll2_remove(lws_dll2_get_head(&context->mgr_system.notify_list));
#endif
		lws_fi_destroy(&context->fic);
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
		lws_fi_random_destroy(context);
#endif
	}
	lws_fi_destroy(&info->fic);
#if defined(LWS_WITH_NETWORK) && defined(LWS_WITH_EVLIB_PLUGINS) && defined(LWS_WITH_EVENT_LIBS)
	/* the same list as context->evlib_plugin_list, if we got that far */
	if (evlib_plugin_list)
		lws_plugins_destroy(&evlib_plugin_list, NULL, NULL);
#endif
	if (context) {
#if defined(LWS_WITH_FOOTPRINT)
		lws_footprint_context_destroy(context);
#endif
		lwsl_refcount_cx(context->log_cx, -1);
		lws_free(context);
	}

	return NULL;
}

#if defined(LWS_WITH_NETWORK)

/* the boot notes say it too */
static const char *cname[] = { "Unknown", "OK", "Captive", "No internet" };

/* 0 for IPv4, 1 for IPv6, -1 if we can't tell */

static int
lws_cpd_fam(int af)
{
	if (af == AF_INET)
		return 0;
#if defined(LWS_WITH_IPV6)
	if (af == AF_INET6)
		return 1;
#endif
	return -1;
}

static int
lws_cpd_ads_fam(const char *ads)
{
	lws_sockaddr46 sa46;

	if (lws_sa46_parse_numeric_address(ads, &sa46))
		return -1;

	return lws_cpd_fam(sa46.sa4.sin_family);
}

static const char *fname[] = { "IPv4", "IPv6" };

/*
 * Start a check, bound to source address ads, or over anything if ads is
 * NULL.  Only one runs at a time: the per-address ones wait their turn in
 * cx->cpd_pend_ads, and are started again when the running one ends.
 */

static int
lws_system_cpd_run(struct lws_context *cx, const char *ads)
{
	if (cx->options & LWS_SERVER_OPTION_CPD_BYPASS) {
		lws_system_cpd_set(cx, LWS_CPD_INTERNET_OK);
		return 0;
	}

#if defined(LWS_WITH_SECURE_STREAMS)
	if (cx->ss_cpd) {
		lwsl_cx_info(cx, "CPD already ongoing");
		return 0;
	}
#endif

	cx->cpd_reported = 0;
	cx->cpd_af = 0;
	lws_strncpy(cx->cpd_ads, ads ? ads : "", sizeof(cx->cpd_ads));

	/*
	 * A check over anything starts over.  One for a new address can only
	 * add to what we know, about its family, so we keep the overall
	 * result we have meanwhile.
	 */
	if (!ads)
		cx->captive_portal_detect = LWS_CPD_UNKNOWN;

	/* if there's a platform implementation, use it */

	if (lws_system_get_ops(cx) &&
	    lws_system_get_ops(cx)->captive_portal_detect_request)
		return lws_system_get_ops(cx)->captive_portal_detect_request(cx);

#if defined(LWS_WITH_SECURE_STREAMS)
	/*
	 * Otherwise try to use SS "captive_portal_detect" if that's enabled
	 */
	return lws_ss_sys_cpd(cx);
#else
	return 0;
#endif
}

int
lws_system_cpd_start(struct lws_context *cx)
{
	return lws_system_cpd_run(cx, NULL);
}

static void
lws_system_cpd_next_cb(lws_sorted_usec_list_t *sul)
{
	struct lws_context *cx =
		     lws_container_of(sul, struct lws_context, sul_cpd_next);
	char ads[sizeof(cx->cpd_ads)];
	int n;

	if (cx->being_destroyed)
		return;

#if defined(LWS_WITH_SECURE_STREAMS)
	if (cx->ss_cpd)
		return; /* we'll come back when it's done */
#endif

	for (n = 0; n < 2; n++)
		if (cx->cpd_pend_ads[n][0]) {
			lws_strncpy(ads, cx->cpd_pend_ads[n], sizeof(ads));
			cx->cpd_pend_ads[n][0] = '\0';
			lws_system_cpd_run(cx, ads);
			return;
		}
}

/*
 * The running check ended (lws' own SS check calls this as it goes): if any
 * new address is still waiting for its check, start the next one
 */

void
lws_system_cpd_kick(struct lws_context *cx)
{
	lws_sul_schedule(cx, 0, &cx->sul_cpd_next, lws_system_cpd_next_cb, 1);
}

/*
 * An interface got address ads: check the internet from it, so we learn
 * about its family.  A platform's own check, or a bypass, can't be bound to
 * an address, so they just run as they did.
 */

#if defined(LWS_WITH_SYS_SMD)
static void
lws_system_cpd_check_address(struct lws_context *cx, const char *ads,
			     size_t len)
{
	char a[sizeof(cx->cpd_ads)];
	int fam;

	lws_strnncpy(a, ads, len, sizeof(a));
	fam = lws_cpd_ads_fam(a);

	if (fam < 0 || (cx->options & LWS_SERVER_OPTION_CPD_BYPASS) ||
	    (lws_system_get_ops(cx) &&
	     lws_system_get_ops(cx)->captive_portal_detect_request)) {
		lws_system_cpd_start(cx);
		return;
	}

	/* the newest address of a family is the one we want to know about */
	lws_strncpy(cx->cpd_pend_ads[fam], a, sizeof(cx->cpd_pend_ads[fam]));
	lws_system_cpd_kick(cx);
}
#endif

static void
lws_system_deferred_cb(lws_sorted_usec_list_t *sul)
{
	struct lws_context *cx =
		     lws_container_of(sul, struct lws_context, sul_cpd_defer);

	lws_system_cpd_start(cx);
}

void
lws_system_cpd_start_defer(struct lws_context *cx, lws_usec_t defer_us)
{
	lws_sul_schedule(cx, 0, &cx->sul_cpd_defer,
			 lws_system_deferred_cb, defer_us);
}

void
lws_system_cpd_set(struct lws_context *cx, lws_cpd_result_t result)
{
	lws_cpd_result_t overall = result;
	char also[24];
	int fam, n;

	/* the first result a check reports is its answer */
	if (cx->cpd_reported)
		return;
	cx->cpd_reported = 1;

#if (_LWS_ENABLED_LOGS & LLL_INFO)
	lwsl_cx_info(cx, "setting CPD result %s", cname[result]);
#endif

	also[0] = '\0';

	if (cx->cpd_ads[0]) {
		/*
		 * A check from a new address only tells us about its own
		 * family.  The internet is still OK if another family gets
		 * there, eg, a network giving out IPv6 addresses that don't
		 * get anywhere mustn't make it look like IPv4 is down too.
		 */
		fam = lws_cpd_ads_fam(cx->cpd_ads);
		if (fam >= 0)
			cx->cpd_fam_res[fam] = (uint8_t)result;

		for (n = 0; n < 2; n++)
			if (cx->cpd_fam_res[n] == LWS_CPD_INTERNET_OK) {
				if (result != LWS_CPD_INTERNET_OK)
					lws_snprintf(also, sizeof(also),
						     " (%s is OK)", fname[n]);
				overall = LWS_CPD_INTERNET_OK;
			}

		lws_boot_note(cx, "internet check from %s: %s%s",
			      cx->cpd_ads, cname[result], also);
	} else {
		/*
		 * A check over anything goes over whichever family wins the
		 * connect race, so say which.  If it got nowhere, neither did.
		 */
		fam = lws_cpd_fam(cx->cpd_af);
		if (fam >= 0)
			cx->cpd_fam_res[fam] = (uint8_t)result;
		else
			cx->cpd_fam_res[0] = cx->cpd_fam_res[1] = (uint8_t)result;

		lws_boot_note(cx, "internet check: %s%s%s", cname[result],
			      fam >= 0 ? ", over " : "",
			      fam >= 0 ? fname[fam] : "");
	}

	cx->captive_portal_detect = (uint8_t)overall;

#if defined(LWS_WITH_SYS_STATE)
#if defined(LWS_WITH_SYS_SMD)
	lws_smd_msg_printf(cx, LWSSMDCL_NETWORK,
			   "{\"type\":\"cpd\",\"result\":\"%s\"}",
			   cname[cx->captive_portal_detect]);
#endif

	/* if nothing is there to intercept anything, go all the way */
	if (cx->mgr_system.state != LWS_SYSTATE_POLICY_INVALID)
		lws_state_transition_steps(&cx->mgr_system,
					   LWS_SYSTATE_OPERATIONAL);
#endif
}

lws_cpd_result_t
lws_system_cpd_state_get(struct lws_context *cx)
{
	return (lws_cpd_result_t)cx->captive_portal_detect;
}

#endif

int
lws_context_is_deprecated(struct lws_context *cx)
{
	return cx->deprecated;
}

/*
 * When using an event loop, the context destruction is in three separate
 * parts.  This is to cover both internal and foreign event loops cleanly.
 *
 *  - lws_context_destroy() simply starts a soft close of all wsi and
 *     related allocations.  The event loop continues.
 *
 *     As the closes complete in the event loop, reference counting is used
 *     to determine when everything is closed.  It then calls
 *     lws_context_destroy2().
 *
 *  - lws_context_destroy2() cleans up the rest of the higher-level logical
 *     lws pieces like vhosts.  If the loop was foreign, it then proceeds to
 *     lws_context_destroy3().  If it the loop is internal, it stops the
 *     internal loops and waits for lws_context_destroy() to be called again
 *     outside the event loop (since we cannot destroy the loop from
 *     within the loop).  That will cause lws_context_destroy3() to run
 *     directly.
 *
 *  - lws_context_destroy3() destroys any internal event loops and then
 *     destroys the context itself, setting what was info.pcontext to NULL.
 */


#if defined(LWS_WITH_NETWORK)
static void
lws_pt_destroy(struct lws_context_per_thread *pt)
{
	struct lws_foreign_thread_pollfd *ftp;
	volatile struct lws_context_per_thread *vpt;
#if defined(LWS_WITH_CGI)
	lws_ctx_t ctx = pt->context;

	if (lws_rops_fidx(&role_ops_cgi, LWS_ROPS_pt_init_destroy))
		(lws_rops_func_fidx(&role_ops_cgi, LWS_ROPS_pt_init_destroy)).
			pt_init_destroy(ctx, NULL, pt, 1);
#endif
#if defined(LWS_WITH_SPAWN) && !defined(WIN32)
	/* the spawns' children nobody was left to collect */
	lws_spawn_orphans_destroy(pt);
#endif

	vpt = (volatile struct lws_context_per_thread *)pt;
	/* helpers take non-volatile owner pointers: keep the direct reads via
	 * the volatile pt view */
	while (vpt->foreign_pfd_owner.head) {
		ftp = lws_container_of(vpt->foreign_pfd_owner.head,
				       struct lws_foreign_thread_pollfd, list);
		lws_dll2_remove(&ftp->list);
		lws_free((void *)ftp);
	}

	/* nothing more will be done on this pt */
	lws_pt_handoff_destroy(pt);

	lws_pt_lock(pt, __func__);

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
			      lws_dll2_get_head(&pt->pre_natal_wsi_owner)) {
		struct lws *wsi = lws_container_of(d, struct lws, pre_natal);

		lwsl_wsi_info(wsi, "pt pre_natal cleanup");
		__lws_io_close_transport(wsi, LWS_IOCLOSE_RELEASE);
		__lws_free_wsi(wsi);

	} lws_end_foreach_dll_safe(d, d1);

	if (pt->pipe_wsi) {
		lws_destroy_event_pipe(pt->pipe_wsi);
		pt->pipe_wsi = NULL;
	}

	if (pt->dummy_pipe_fds[0] != LWS_SOCK_INVALID ||
	    pt->dummy_pipe_fds[1] != LWS_SOCK_INVALID) {
#if defined(__COVERITY__)
		struct lws wsi = { 0 };
#else
		struct lws wsi;

#if !defined(__COVERITY__)
		memset((void *)&wsi, 0, sizeof(wsi));
#endif
#endif
		wsi.a.context = pt->context;
		wsi.io = pt->context->fake_io;
		wsi.tsi = (char)pt->tid;
		lws_plat_pipe_close(&wsi);
	}

#if defined(LWS_WITH_SECURE_STREAMS)
	while(!lws_dll2_is_empty(&pt->ss_owner))
		lws_ss_destroy_dll(lws_dll2_get_head(&pt->ss_owner), NULL);

#if defined(LWS_WITH_SECURE_STREAMS_PROXY_API) && defined(LWS_WITH_CLIENT)
	lws_dll2_foreach_safe(&pt->ss_client_owner, NULL, lws_sspc_destroy_dll);
#endif
#endif

	/*
	 * This was nested inside the LWS_WITH_SECURE_STREAMS block above,
	 * which the indentation shows was not the intention... ah has nothing
	 * to do with SS.  Both call sites drain the ah owner themselves
	 * beforehand, so this is normally a no-op, but it must not be
	 * conditional on SS being enabled.
	 */

#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2)
	while (!lws_dll2_is_empty(&pt->http.ah_owner))
		_lws_destroy_ah(pt, lws_container_of(
				lws_dll2_get_head(&pt->http.ah_owner),
				struct allocated_headers, list));
#endif

	lws_pt_unlock(pt);
	pt->pipe_wsi = NULL;

}
#endif

/*
 * Context destruction is now a state machine that's aware of SMP pts and
 * various event lib approaches.
 *
 * lws_context_destroy() expects to be called at the end of the user code's
 * usage of it.  But it can also be called non-finally, as a way to stop
 * service and exit the outer user service loop, and then complete in the
 * final call.
 *
 * For libuv, with async close, it must decide by refcounting the hamdles on
 * the loop if it has extricated itself from the loop and can be destroyed.
 *
 * The various entry states for the staged destroy
 *
 * LWSCD_NO_DESTROY: begin destroy process
 * 	- mark context as starting destroy process
 * 	- start vhost destroy
 * 	- stop any further user protocol service
 *
 * LWSCD_PT_WAS_DEFERRED: come back here if any pt inside service
 * 	- Check for pts that are inside service loop, mark deferral needed if so
 * 	- If not, close all wsi on the pt loop and start logical pt destroy
 * 	- If any deferred, set state to LWSCD_PT_WAS_DEFERRED and exit
 *
 * LWSCD_PT_WAIT_ALL_DESTROYED: come back here for async loop / pt closes
 * 	- exit if any pt not marked as unused, or destroyed
 * 	- if all pt down, call into evlib to advance context destroy
 * 	- finalize vhost destruction
 * 	- finalize pt destruction
 *	- if foreign loops, set state to LWSCD_FINALIZATION and exit
 *
 * LWSCD_FINALIZATION: come back here at final lws_destroy_context() call
 *	- destroy sundries
 *	- destroy and free the actual context
 */

void
lws_context_destroy(struct lws_context *context)
{
	struct lws_context **pcontext_finalize;
#if defined(LWS_WITH_NETWORK)
	struct lws_context_per_thread *pt;
	struct lws_vhost *vh = NULL, *vh1;
	int alive = 0, deferred_pt = 0;
#endif
#if defined(LWS_WITH_PEER_LIMITS)
	uint32_t nu;
#endif
	int n;

	if (!context || context->inside_context_destroy)
		return;

	pcontext_finalize = context->pcontext_finalize;

	lws_context_lock(context, __func__);
	context->inside_context_destroy = 1;

	if (context->destroy_state == LWSCD_NO_DESTROY)
		/*
		 * Only log the actual initiation of the destroy flow, not the
		 * later state machine re-entries.  If this appears without a
		 * preceding libuv / signal initiation notice, the caller is
		 * outside those paths (app or plugin code).
		 */
		lwsl_cx_notice(context, "%s: initiated", __func__);

	lwsl_cx_info(context, "destroy_state %d", context->destroy_state);

	switch (context->destroy_state) {
	case LWSCD_NO_DESTROY:
		/*
		 * We're getting started
		 */

		lwsl_cx_info(context, "starting context destroy flow");
		context->being_destroyed = 1;

#if defined(LWS_WITH_NETWORK)

		/*
		 * Close any vhost listen wsi
		 *
		 * inform all the protocols that they are done and will have no
		 * more callbacks.
		 *
		 * We can't free things until after the event loop shuts down.
		 */

		/* its fds go with the vhosts, nothing must re-arm it */
		lws_tls_cert_watch_destroy(context);

#if defined(LWS_WITH_DRIVERS) && defined(LWS_WITH_SERVER) && \
    defined(LWS_WITH_SYS_SMD)
		/* the AP we became at boot, if we're still one, and its vhost */
		if (context->wifi_prov_owned)
			lws_wifi_provision_destroy(&context->wifi_prov);
#endif

		if (context->protocol_init_done)
			vh = lws_vhost_first(context);

		while (vh) {
			lwsl_vhost_info(vh, "start close");
			vh1 = lws_vhost_next(vh);
			lws_vhost_destroy1(vh);
			vh = vh1;
		}
#endif

		lws_plat_context_early_destroy(context);

		context->service_no_longer_possible = 1;
		context->requested_stop_internal_loops = 1;

		/* fallthru */

	case LWSCD_PT_WAS_DEFERRED:

#if defined(LWS_WITH_NETWORK)

		/*
		 * We want to mark the pts as their destruction having been
		 * initiated, so they will reject any new wsi, and iterate all
		 * existing pt wsi starting to close them.
		 *
		 * If the event loop has async close, we have to return after
		 * this and try again when all the loops stop after all the
		 * refcounted wsi are gone.
		 */

		pt = context->pt;
		for (n = 0; n < context->count_threads; n++) {
			lws_pt_lock(pt, __func__);

			/* evlib will realize it needs to destroy pt */
			pt->destroy_self = 1;

			if (pt->inside_lws_service) {
				pt->event_loop_pt_unused = 1;
				deferred_pt = 1;
				goto next_l;
			}

			/*
			 * Close every handle in the fds
			 */

			while (pt->fds_count) {
				struct lws *wsi = wsi_from_fd_tsi(context,
							(int)pt->tid,
							pt->fds[0].fd);

				if (wsi) {

					lwsl_cx_debug(context,
						"pt %d: closing wsi %p: role %s",
						n, wsi, wsi->role_ops->name);

					lws_close_free_wsi(wsi,
						LWS_CLOSE_STATUS_NOSTATUS_CONTEXT_DESTROY,
						"ctx destroy"
						/* no protocol close */);

					if (pt->pipe_wsi == wsi)
						pt->pipe_wsi = NULL;
				}
			}

			/*
			 * A wsi with no socket yet, eg, a client waiting on
			 * its dns, isn't in the fds.  Close those now too,
			 * while the vhosts they are bound to still exist: an
			 * evlib with async close only destroys the pt, which
			 * would otherwise free them, after the vhosts are
			 * gone.  A close may free others on the list, so start
			 * again after each; ones already closing are skipped.
			 */
again:
			lws_start_foreach_dll(struct lws_dll2 *, d,
				lws_dll2_get_head(&pt->pre_natal_wsi_owner)) {
				struct lws *wsi = lws_container_of(d,
							struct lws, pre_natal);

				if (lwsi_close(wsi) < LCS_DEAD_SOCKET) {
					lws_close_free_wsi(wsi,
						LWS_CLOSE_STATUS_NOSTATUS_CONTEXT_DESTROY,
						"ctx destroy");
					goto again;
				}
			} lws_end_foreach_dll(d);

#if defined(LWS_WITH_CGI)
			(lws_rops_func_fidx(&role_ops_cgi,
					    LWS_ROPS_pt_init_destroy)).
					    pt_init_destroy(context, NULL,
							    pt, 1);
#endif

			/*
			 * This closes handles that belong to the evlib pt
			 * footprint, eg, timers, idle
			 */

			if (context->event_loop_ops->destroy_pt) {
				lwsl_cx_info(context,
					     "calling evlib destroy_pt %d\n", n);
				context->event_loop_ops->destroy_pt(context, n);
			}

next_l:
			lws_pt_unlock(pt);

			pt++;
		}

		if (deferred_pt) {
			context->destroy_state = LWSCD_PT_WAS_DEFERRED;
			lwsl_cx_notice(context, "destroy from inside service");
			lws_cancel_service(context);
			goto bail;
		}
#endif
		context->destroy_state = LWSCD_PT_WAIT_ALL_DESTROYED;

		/*
		 * We have different needs depending if foreign loop or not.
		 *
		 * 1) If foreign loop, we really want to advance the
		 *    destroy_context() past here, and block only for libuv-
		 *    style async close completion.
		 *
		 * 2a) If poll, and we exited by ourselves and are calling a
		 *     final destroy_context() outside of any service already,
		 *     we want to advance all the way in one step.
		 *
		 * 2b) If poll, and we are reacting to a SIGINT, service
		 *     thread(s) may be in poll wait or servicing.  We can't
		 *     advance the destroy_context() to the point it's freeing
		 *     things; we have to leave that for the final
		 *     destroy_context() after the service thread(s) are
		 *     finished calling for service.
		 */

#if defined(LWS_WITH_NETWORK)

#if defined(LWS_WITH_SECURE_STREAMS_PROXY_API)
		lws_ss_proxy_destroy(context);
#endif

		if (context->event_loop_ops->destroy_context1) {
			lwsl_cx_info(context, "do evlib destroy_context1 and wait");
			context->event_loop_ops->destroy_context1(context);

			/*
			 * That may have run the loop (libuv: uv_run NOWAIT
			 * until the pending closes drained) and so completed
			 * the pt teardown right here, in which case the evlib
			 * tried to resume us from its last-handle callback and
			 * was refused as re-entrant.  So don't leave
			 * unconditionally: let the PT_WAIT_ALL_DESTROYED
			 * check below decide.  If pts are still closing
			 * asynchronously it breaks out as before and the
			 * evlib resumes us when the last handle is gone.
			 */
		} else {

		/*
		 * ...if the more typical sync close, we can clean up the pts
		 * now ourselves...
		 */

		lwsl_cx_info(context, "manually destroying pts");

		pt = context->pt;
		for (n = 0; n < context->count_threads; n++, pt++) {
			pt->event_loop_pt_unused = 1;
			lws_pt_destroy(pt);
		}
		}
#endif
		/* fallthru */

	case LWSCD_PT_WAIT_ALL_DESTROYED:

#if defined(LWS_WITH_NETWORK)

		for (n = 0; n < context->count_threads; n++)
			if (!context->pt[n].is_destroyed &&
			    !context->pt[n].event_loop_pt_unused)
				alive++;

		lwsl_cx_info(context, "PT_WAIT_ALL_DESTROYED: %d alive", alive);

		if (alive)
			break;

		/*
		 * With foreign loops, removing all our fds from the loop
		 * means there are no more ways for the foreign loop to give
		 * us any further CPU once we leave here... so we must make
		 * sure related service threads are exiting so we can pick up
		 * again at the original app thread and do the context
		 * destroy completion
		 */

		/*
		 * evlib specific loop destroy?
		 */
		if (context->event_loop_ops->destroy_context2)
			/*
			 * He returns nonzero to indicate the evlib must
			 * continue around the loop before destroy of it is
			 * completed so it can be freed
			 */
			context->event_loop_ops->destroy_context2(context);
		context->requested_stop_internal_loops = 1;
#endif

		/*
		 * Every pt and wsi that may depend on the logical vhosts
		 * is destroyed.  We can remove the logical vhosts.
		 */

#if defined(LWS_WITH_SYS_STATE) && defined(LWS_WITH_NETWORK)
	lws_state_transition(&context->mgr_system, LWS_SYSTATE_POLICY_INVALID);
#endif

#if defined(LWS_WITH_NETWORK) && defined(LWS_WITH_SYS_WHOIS)
		/*
		 * whois queries still in flight can only fail now.  Their
		 * callers hear it before the vhosts go, while whatever the
		 * callback refers to, in a plugin's per-vhost state, say, is
		 * still there
		 */
		lws_whois_destroy_all(context);
#endif

#if defined(LWS_WITH_NETWORK)
		/*
		 * free all the per-vhost allocations
		 *
		 * destroy2() of a vhost issues PROTOCOL_DESTROY to its
		 * protocols; that can synchronously close wsi on other vhosts
		 * (eg, piped spawn stdwsi) and unbind the last one from a vhost
		 * already marked being destroyed, triggering re-entrant
		 * destroy2() that removes and frees other vhosts from
		 * context->vhost_list.  So it's not safe to hold a pointer to
		 * the next vhost across the call... instead always destroy the
		 * current list head until the list is empty.  The vhost being
		 * destroyed cannot re-enter itself, since destroy2() clears
		 * being_destroyed before issuing PROTOCOL_DESTROY, and it
		 * removes itself from vhost_list before it returns.
		 */

		while (lws_vhost_first(context))
			__lws_vhost_destroy2(lws_vhost_first(context));

		/* remove ourselves from the pending destruction list */

		while(!lws_dll2_is_empty(&context->vhost_pending_destruction_owner))
			/* removes itself from list */
			__lws_vhost_destroy2(lws_container_of(
					lws_dll2_get_head(&context->vhost_pending_destruction_owner),
					struct lws_vhost, vhost_list));
#endif

#if defined(LWS_WITH_NETWORK)
		/* every vhost, and so every user of plugin state, is gone */
		lws_plugins_protocol_deinit(context);
		lws_ssl_context_destroy(context);
#endif
		lws_plat_context_late_destroy(context);

#if defined(LWS_WITH_PEER_LIMITS)
		if (context->pl_hash_table)
			for (nu = 0; nu < context->pl_hash_elements; nu++)	{
				while (context->pl_hash_table[nu].head) {
					struct lws_peer *df = lws_container_of(
						context->pl_hash_table[nu].head,
						struct lws_peer, hash_list);
					lws_dll2_remove(&df->hash_list);
					lws_free(df);
				}
			}
		lws_free(context->pl_hash_table);
#endif

#if defined(LWS_WITH_NETWORK)

		for (n = 0; n < context->count_threads; n++) {
			struct lws_context_per_thread *pt = &context->pt[n];

			(void)pt;

			LWS_FOR_EVERY_ROLE_START(ar) {
				if (lws_rops_fidx(ar, LWS_ROPS_pt_init_destroy))
					(lws_rops_func_fidx(ar, LWS_ROPS_pt_init_destroy)).
						pt_init_destroy(context, NULL, pt, 1);
			} LWS_FOR_EVERY_ROLE_END;

#if defined(LWS_WITH_CGI)
			lws_rops_func_fidx(&role_ops_cgi,
					   LWS_ROPS_pt_init_destroy).
					        pt_init_destroy(context, NULL,
					        		pt, 1);
#endif

#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2)
			while(!lws_dll2_is_empty(&pt->http.ah_owner))
				_lws_destroy_ah(pt, lws_container_of(
						lws_dll2_get_head(&pt->http.ah_owner),
						struct allocated_headers, list));
#endif
			lwsl_cx_info(context, "pt destroy %d", n);
			lws_pt_destroy(pt);
		}
#endif /* NETWORK */

		context->destroy_state = LWSCD_FINALIZATION;

#if defined(LWS_WITH_NETWORK)

		if (context->pt[0].event_loop_foreign &&
		    context->event_loop_ops->destroy_context1) {

			lwsl_cx_info(context,
				    "leaving final context destruction"
					" for final call");
			goto bail;
		}

		/*
		 * An event library's internal loop: if we got here from inside
		 * it (a signal watcher, or a destroy deferred from a callback
		 * and resumed by the evlib), the finalization below cannot run
		 * yet, it destroys the loop and dlcloses the evlib plugin
		 * whose callback we are in.  destroy_context2() above already
		 * stopped the loop, so lws_service() is about to return -1 to
		 * the app, whose final lws_context_destroy() finishes the job
		 * from outside the loop.  Only wait while the loop is really
		 * being run: this is also the path of that final call, and of
		 * a failed lws_create_context(), where nothing would ever
		 * come back for us.
		 */

		if (!context->pt[0].event_loop_foreign &&
		    context->event_loop_ops->run_pt) {
			int inside = 0;

			for (n = 0; n < context->count_threads; n++)
				if (context->pt[n].inside_service)
					inside = 1;

			if (inside) {
				lwsl_cx_notice(context,
					       "waiting for internal loop exit");

				goto bail;
			}
		}
#endif
		/* fallthru */

	case LWSCD_FINALIZATION:

#if defined(LWS_WITH_SYS_METRICS)
		lws_metrics_dump(context);
#endif

		context->evlib_finalize_destroy_after_int_loops_stop = 1;

#if defined(LWS_WITH_NETWORK)
		if (context->event_loop_ops->destroy_context2)
			context->event_loop_ops->destroy_context2(context);
#if defined(LWS_WITH_SYS_STATE)
		lws_state_transition_steps(&context->mgr_system,
					   LWS_SYSTATE_CONTEXT_DESTROYING);
#endif
		/*
		 * finalize destroy of pt and things hanging off it
		 */

		for (n = 0; n < context->count_threads; n++) {
			struct lws_context_per_thread *pt = &context->pt[n];

			/*
			 * Destroy the pt-roles
			 */

			LWS_FOR_EVERY_ROLE_START(ar) {
				if (lws_rops_fidx(ar, LWS_ROPS_pt_init_destroy))
					(lws_rops_func_fidx(ar, LWS_ROPS_pt_init_destroy)).
							pt_init_destroy(context, NULL, pt, 1);
			} LWS_FOR_EVERY_ROLE_END;

		#if defined(LWS_WITH_CGI)
			lws_rops_func_fidx(&role_ops_cgi, LWS_ROPS_pt_init_destroy).
						pt_init_destroy(context, NULL, pt, 1);
		#endif

			/* the pt lock itself goes at the very end, see there */
			assert(!pt->is_destroyed);
			pt->destroy_self = 0;
			pt->is_destroyed = 1;

			lwsl_cx_info(context, "pt %d fully destroyed",
					(int)(pt - pt->context->pt));
		}

		/*
		 * wsis are gone, pts are gone, vhosts are gone.
		 *
		 * clean up the context and things hanging off it
		 */

#if defined(LWS_WITH_TLS_JIT_TRUST)
		lws_cache_destroy(&context->trust_cache);
		lws_tls_jit_trust_inflight_destroy_all(context);
#endif

#if defined(LWS_WITH_CACHE_NSCOOKIEJAR) && defined(LWS_WITH_CLIENT)
		/* the L1 level first, it refers to its nscookiejar parent */
		lws_cache_destroy(&context->l1);
		lws_cache_destroy(&context->nsc);
#endif

#if defined(LWS_WITH_DLO) && defined(LWS_WITH_SECURE_STREAMS) && \
    defined(LWS_WITH_FOOTPRINT)
		lws_footprint_unregister(&context->fp_dlo_assets);
#endif
#if defined(LWS_WITH_DLO_ASSET_CACHE)
		lws_cache_destroy(&context->dlo_asset_l1);
#endif
#if defined(LWS_WITH_CACHE_BLOB)
		lws_cache_destroy(&context->dlo_asset_cache_blob);
#endif

#if defined(LWS_WITH_CLIENT)
		lws_cache_destroy(&context->alpn_cache);
		lws_cache_destroy(&context->h3_cap_cache);
		lws_cache_destroy(&context->altsvc_cache);
#endif


#if defined(LWS_WITH_SYS_SMD)
		/*
		 * The async dns watcher may emit SMD from a non-service thread
		 * (eg, from macOS GCD), and holds an SMD peer... both must be
		 * gone before the SMD locks and peers are destroyed below.
		 */
#if defined(LWS_WITH_SYS_ASYNC_DNS)
		lws_adns_smd_destroy(context);
#endif
		_lws_smd_destroy(context);
#endif

#if defined(LWS_WITH_SYS_ASYNC_DNS)
		lws_async_dns_deinit(&context->async_dns);
#endif
#if defined(LWS_WITH_TLS_PASSTHROUGH) && defined(LWS_ROLE_QUIC)
		lws_quic_passthrough_context_destroy(context);
#endif
#if defined(LWS_WITH_SYS_DHCP_CLIENT)
		lws_dhcpc_remove(context, NULL);
#endif

#if defined(LWS_WITH_DLO)
		lws_fonts_destroy(context);
		lws_dlo_file_destroy(context);
#endif

		if (context->pt[0].fds)
			lws_free_set_NULL(context->pt[0].fds);
#endif
		lws_context_deinit_ssl_library(context);

#if defined(LWS_WITH_DETAILED_LATENCIES)
		if (context->latencies_fd != -1)
			compatible_close(context->latencies_fd);
#endif

		for (n = 0; n < LWS_SYSBLOB_TYPE_COUNT; n++)
			lws_system_blob_destroy(
					lws_system_get_blob(context, (lws_system_blob_item_t)n, 0));

#if defined(LWS_WITH_NETWORK) && defined(LWS_WITH_SECURE_STREAMS) && \
	!defined(LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY)

		/*
		 * A policy parse may still be pending, eg, a fetched policy
		 * waiting to be set, or an overlay... give it up first, so its
		 * args and lwsac go, and the server DER list is only what the
		 * policy in force kept
		 */
		lws_ss_policy_parse_abandon(context);

		while (context->server_der_list) {
			struct lws_ss_x509 *x = context->server_der_list;

			context->server_der_list = x->next;
			lws_free((void *)x->ca_der);
		}

		if (context->ac_policy)
			lwsac_free(&context->ac_policy);

#if defined(LWS_WITH_SERVER)
		/* ... for every sink... */
		lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				      lws_dll2_get_head(&context->sinks)) {
			lws_ss_sinks_t *sn = lws_container_of(d, lws_ss_sinks_t,
							      list);

			assert(!lws_dll2_count(&sn->accepts));

			lws_dll2_remove(&sn->list);
			lws_free(sn);

		} lws_end_foreach_dll_safe(d, d1);
#endif
#endif
#if !defined(LWS_PLAT_FREERTOS) && !defined(LWS_PLAT_BAREMETAL)
		/* stdin still being collected, or collection failed */
		lws_buflist_destroy_all_segments(&context->stdin_buflist);
		lws_free(context->stdin_linear);
#endif
		/*
		 * Context lock is about to go away
		 */

		lws_context_unlock(context);

#if defined(LWS_WITH_NETWORK) && LWS_MAX_SMP > 1
		/*
		 * The pt locks go with the context lock, after everything
		 * above: tearing down the caches, adns, dhcpc and the rest can
		 * still take a pt lock, eg, a cache item destroy reschedules
		 * the cache's sul on its pt while items with an expiry remain
		 */
		for (n = 0; n < context->count_threads; n++)
			lws_pt_mutex_destroy(&context->pt[n]);

		lws_mutex_refcount_destroy(&context->mr);
#endif
#if defined(LWS_WITH_TLS) && defined(LWS_WITH_NETWORK) && LWS_MAX_SMP > 1
		lws_mutex_destroy(context->tls_restrict_lock);
#endif
#if defined(LWS_WITH_NETWORK)
		/* likewise the handoff locks, which the wsi frees above take */
		for (n = 0; n < context->count_threads; n++)
			lws_pt_handoff_lock_destroy(&context->pt[n]);
#endif
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
		lws_fi_random_destroy(context);
#endif

#if defined(LWS_WITH_SYS_METRICS) && defined(LWS_WITH_NETWORK)
		lws_metrics_destroy(context);
#if LWS_MAX_SMP > 1
		lws_mutex_refcount_destroy(&context->mr_metrics);
#endif
#endif

		free(context->external_baggage_free_on_destroy);

#if defined(LWS_PLAT_FREERTOS)
		context->last_free_heap = (uint32_t)lws_plat_free_heap();
#endif

#if defined(LWS_WITH_NETWORK) && defined(LWS_WITH_EVLIB_PLUGINS) && defined(LWS_WITH_EVENT_LIBS)
		if (context->evlib_plugin_list)
			lws_plugins_destroy(&context->evlib_plugin_list,
					    NULL, NULL);
#endif

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
		lws_fi_destroy(&context->fic);
#endif

#if defined(LWS_WITH_ASYNC_QUEUE)
		/* Ensure no threads are running before destroying */
		pthread_mutex_lock(&context->async_worker_mutex);
		pthread_cond_broadcast(&context->async_worker_cond);
		pthread_mutex_unlock(&context->async_worker_mutex);

		while (context->async_worker_threads_active > 0)
			usleep(1000);

		pthread_mutex_destroy(&context->async_worker_mutex);
		pthread_cond_destroy(&context->async_worker_cond);
#endif

#if defined(LWS_WITH_SYS_STATE) && defined(LWS_WITH_NETWORK)
		while(!lws_dll2_is_empty(&context->mgr_system.notify_list))
			lws_dll2_remove(lws_dll2_get_head(&context->mgr_system.notify_list));
#endif

#if defined(LWS_WITH_NETWORK)
		/*
		 * Any sul still scheduled on the pt sul lists at this point
		 * lives in an object that outlives the context, eg, a static
		 * sul in the app.  The context, and so the pt sul owner lists,
		 * are about to be freed... detach the suls from the lists so
		 * their dll2 doesn't point into freed heap, which would make a
		 * later lws_sul_cancel() from the app a write-after-free.
		 * Detaching leaves lws_sul_cancel() on them a NOP.  Their
		 * callbacks are not, and must not be, called from here.  The
		 * pt locks are already gone, and no service thread is left,
		 * so they are unlinked directly, not with lws_sul_cancel(),
		 * which would take them.
		 */

		for (n = 0; n < context->count_threads; n++) {
			int m;

			pt = &context->pt[n];

			for (m = 0; m < LWS_COUNT_PT_SUL_OWNERS; m++)
				while (lws_dll2_get_head(&pt->pt_sul_owner[m].owner)) {
					lws_sorted_usec_list_t *sul =
					   lws_container_of(lws_dll2_get_head(
						       &pt->pt_sul_owner[m].owner),
						lws_sorted_usec_list_t, list);

					lwsl_cx_info(context, "pt %d: detaching "
						     "sul (list %d) cb %p",
						     n, m, sul->cb);

					lws_dll2_remove(&sul->list);
					sul->us = 0;
				}
		}
#endif

#if !(defined(LWS_PLAT_OPTEE) && !defined(LWS_WITH_NETWORK))
		/*
		 * If a log spew was in progress, get its retained tail out
		 * now, there may be no further log to trigger the replay
		 */
		lws_log_spew_flush(context->log_cx);
#endif

#if defined(LWS_WITH_FOOTPRINT)
		lws_footprint_context_destroy(context);
#endif
		lwsl_refcount_cx(context->log_cx, -1);

		lws_free(context);

		if (pcontext_finalize)
			*pcontext_finalize = NULL;

		return;
	}

#if defined(LWS_WITH_NETWORK)
bail:
#endif
	lwsl_cx_info(context, "leaving");
	context->inside_context_destroy = 0;
	lws_context_unlock(context);
}

int
lws_context_is_being_destroyed(struct lws_context *context)
{
	return !!context->being_destroyed;
}

#if defined(LWS_WITH_SYS_STATE)
struct lws_context *
lws_system_context_from_system_mgr(lws_state_manager_t *mgr)
{
#if defined(LWS_WITH_NETWORK)
	return mgr->context;
#else
	return NULL;
#endif
}
#endif

/*
 * The context's process and its default loop, for the app: dropping the
 * initial privileges once the protocols are up (the platform does it), and
 * running the loop until told to stop.  They need the service and the
 * platform, so they are here with the context's creation rather than among
 * the utilities of libwebsockets.c.
 */

int
lws_finalize_startup(struct lws_context *context, const char *where)
{
	if (lws_check_opt(context->options, LWS_SERVER_OPTION_EXPLICIT_VHOSTS)) {
		lwsl_info("%s: dropping app privs: %s\n", __func__, where);
#if defined(LWS_WITH_SYS_STATE) && defined(LWS_WITH_NETWORK)
		lws_state_transition(&context->mgr_system, LWS_SYSTATE_PRE_PRIV_DROP);
#endif

		if (lws_plat_drop_app_privileges(context, 1) ||
		    lws_fi(&context->fic, "ctx_privdrop_finalize")) {
			/*
			 * The context exists and is about to serve, so there
			 * is no creation left to fail.  But the process may
			 * now be part dropped (eg, the target group set, but
			 * still uid 0), or still root, when it was configured
			 * to run unprivileged: it must not carry on with
			 * either.  Nor should anything of the app's, like its
			 * atexit() handlers, run in that state.
			 */
			lwsl_cx_err(context, "unable to drop privileges (%s): "
					     "exiting", where);
#if defined(LWS_PLAT_UNIX)
			_exit(1);
#else
			return 1;
#endif
		}
	}

	return 0;
}

void
lws_default_loop_exit(struct lws_context *cx)
{
	if (cx) {
		cx->interrupted = 1;
#if defined(LWS_WITH_NETWORK)
		lws_cancel_service(cx);
#endif
	}
}

#if defined(LWS_WITH_NETWORK)
void
lws_context_default_loop_run_destroy(struct lws_context *cx)
{
        /* the default event loop, since we didn't provide an alternative one */

        while (!cx->interrupted && lws_service(cx, 0) >= 0)
        	;

        lws_context_destroy(cx);
}
#endif
