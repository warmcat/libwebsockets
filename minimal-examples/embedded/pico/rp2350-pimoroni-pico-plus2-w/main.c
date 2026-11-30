/*
 * lws on the Pimoroni Pico Plus 2 W (RP2350): FreeRTOS on core 0 runs cyw43 +
 * lwIP + lws.
 *
 * It boots like the lhp examples, but headless: lws' boot flow does it all,
 * with only the logs to say how it's going.  The wifi netdev joins the best
 * AP it has credentials for, stored in the lws-kv partition.  If it has none
 * it can use, lws makes it an AP named for the device, with the wifi settings
 * served on http://192.168.4.1/ to be given some, and every name resolving
 * there, so phones show them as a sign-in page.  Once it has an address, the
 * system goes on to OPERATIONAL, and we serve a trivial page on port 80.
 *
 * Built with LWS_DEMO_WITH_OTA, lws_ota checks for signed updates, and installs
 * them into the other A/B partition.  An image that came by OTA is on trial
 * (see lib/plat/freertos/pico/pico-lws_ota.c in lws): we report it good once
 * it has completed an update check, ie, it can still get on the network,
 * talk tls to the update server and validate a signed manifest.  Otherwise
 * it rolls back to the image it came from.
 */
#include <stdio.h>
#include <string.h>

#include "pico/stdlib.h"

#include "FreeRTOS.h"
#include "task.h"

#include <libwebsockets.h>

#if defined(LWS_WITH_OTA)

/* we use JIT trust, so we don't need explicit CA trust in the policy */
static const char * const ss_policy =
	"{"
	  "\"release\":"			"\"01234567\","
	  "\"product\":"			"\"lws-demo\","
	  "\"schema-version\":"		"1,"
	  "\"retry\": [{\"default\": {"
		"\"backoff\": [1000, 2000, 3000, 5000, 10000],"
		"\"conceal\":"		"25,"
		"\"jitterpc\":"		"20,"
		"\"svalidping\":"		"30,"
		"\"svalidhup\":"		"35"
	  "}}],"
	  "\"s\": [{\"ota\": {"
		"\"endpoint\":"		"\"" LWS_DEMO_OTA_SERVER "\","
		"\"port\":"			"443,"
		"\"protocol\":"		"\"h1\","
		"\"http_method\":"		"\"GET\","
		"\"http_url\":"		"\"" LWS_DEMO_OTA_PATH
						"${ota_variant}/${file}\","
		"\"metadata\": [{"
			"\"ota_variant\":"	"\"\","
			"\"file\":"		"\"\""
		"}],"
		"\"tls\":"			"true,"
		"\"allow_redirects\":"	"true,"
		"\"opportunistic\":"		"true,"
		"\"retry\":"			"\"default\""
	  "}}]"
	"}";

static const uint8_t jit_trust_blob[] = {
#include "libwebsockets/minimal-examples/embedded/lhp/trust_blob.h"
};

static int
jit_trust_query(struct lws_context *cx, const uint8_t *skid,
		size_t skid_len, void *got_opaque)
{
	const uint8_t *der = NULL;
	size_t der_len = 0;

	if (lws_tls_jit_trust_blob_queury_skid(jit_trust_blob,
					       sizeof(jit_trust_blob), skid,
					       skid_len, &der, &der_len)) {
		der = NULL;
		der_len = 0;
	}

	return lws_tls_jit_trust_got_cert_cb(cx, got_opaque, skid, skid_len,
					     der, der_len);
}

/*
 * Our mbedtls_config.h says mbedtls_ms_time() is ours: mbedtls only knows
 * how to get it on unix and windows
 */
#include <mbedtls/platform_time.h>

mbedtls_ms_time_t
mbedtls_ms_time(void)
{
	return (mbedtls_ms_time_t)(time_us_64() / 1000);
}

static int
ota_progress(lws_ota_ret_t state, int percent)
{
	switch (state) {
	case LWSOTARET_UP_TO_DATE:
	case LWSOTARET_UPDATE_AVAILABLE:
		/*
		 * We got and validated the signed manifest: if we are a
		 * trial image, we're good enough to keep
		 */
		lws_plat_ota_report_current(NULL, 0);
		break;
	case LWSOTARET_PROGRESS:
		lwsl_notice("ota: %d%%\n", percent);
		break;
	case LWSOTARET_COMPLETED:
		lwsl_notice("ota: completed, rebooting into it\n");
		break;
	case LWSOTARET_FAILED:
		lwsl_warn("ota: check or update failed\n");
		break;
	default:
		break;
	}

	return 0;
}
#endif

static lws_system_ops_t system_ops = {
	/* after an OTA, reboots into the new image to try it */
	.reboot				= lws_pico_reboot,
#if defined(LWS_WITH_OTA)
	.ota_ops			= {
		.ota_start		= lws_plat_ota_start,
		.ota_queue		= lws_plat_ota_queue,
		.ota_detach		= lws_plat_ota_detach,
		.ota_report_current	= lws_plat_ota_report_current,
		.ota_get_last_fw_unixtime = lws_plat_ota_get_last_fw_unixtime,
		.ota_progress		= ota_progress,
		.ota_periodic_check_secs = 24 * 3600,
	},
	.jit_trust_query		= jit_trust_query,
#endif
};

static const char page[] =
	"<!doctype html><html><body><h1>lws on rp2350</h1>"
	"<p>lws on FreeRTOS + lwIP + cyw43</p></body></html>";

static int
callback_http(struct lws *wsi, enum lws_callback_reasons reason,
	      void *user, void *in, size_t len)
{
	uint8_t buf[LWS_PRE + 256], *start = &buf[LWS_PRE], *p = start,
		*end = &buf[sizeof(buf) - 1];

	switch (reason) {
	case LWS_CALLBACK_HTTP:
		if (lws_add_http_common_headers(wsi, HTTP_STATUS_OK,
						"text/html", sizeof(page) - 1,
						&p, end))
			return 1;
		if (lws_finalize_write_http_header(wsi, start, &p, end))
			return 1;
		lws_callback_on_writable(wsi);
		return 0;

	case LWS_CALLBACK_HTTP_WRITEABLE:
		if (lws_write(wsi, (uint8_t *)page, sizeof(page) - 1,
			      LWS_WRITE_HTTP_FINAL) != (int)sizeof(page) - 1)
			return 1;
		if (lws_http_transaction_completed(wsi))
			return -1;
		return 0;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static const struct lws_protocols protocols[] = {
	{ "http", callback_http, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static const lws_settings_ops_t settings_ops = {
	lws_settings_ops_plat
};

static const lws_netdev_ops_t wifi_ops = {
	lws_netdev_wifi_plat_ops
};

static struct lws_context *cx;
static char served;

/* once we're OPERATIONAL, ie, on the network, serve our page */

static int
system_notify_cb(lws_state_manager_t *mgr, lws_state_notify_link_t *link,
		 int current, int target)
{
	struct lws_context_creation_info info;

	if (current != target || current != LWS_SYSTATE_OPERATIONAL || served)
		return 0;

	served = 1;

	memset(&info, 0, sizeof(info));
	info.vhost_name = "demo";
	info.port = 80;
	info.protocols = protocols;
	info.options = LWS_SERVER_OPTION_HTTP_HEADERS_SECURITY_BEST_PRACTICES_ENFORCE;

	if (!lws_create_vhost(cx, &info))
		lwsl_err("%s: unable to serve our page\n", __func__);

	return 0;
}

static void
lws_task(void *arg)
{
	lws_state_notify_link_t notifier = { { NULL, NULL, NULL },
					     system_notify_cb, "demo" };
	lws_state_notify_link_t *na[] = { &notifier, NULL };
	struct lws_context_creation_info info;
	lws_netdev_instance_wifi_t *wnd = NULL;
	lws_settings_instance_t *si = NULL;

	(void)arg;

	if (lws_netdev_plat_init() || lws_netdev_plat_wifi_init())
		vTaskDelete(NULL);

	/*
	 * The context first: if we're an OTA image on trial, creating it takes
	 * over the bootrom's ~16s trial watchdog, before we spend time getting
	 * on the network
	 */

	memset(&info, 0, sizeof(info));
	info.port = CONTEXT_PORT_NO_LISTEN;
	info.options = LWS_SERVER_OPTION_EXPLICIT_VHOSTS;
	info.system_ops = &system_ops;
	info.register_notifier_list = na;
#if defined(LWS_WITH_OTA)
	info.options |= LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;
	info.pss_policies_json = ss_policy;
#endif

	cx = lws_create_context(&info);
	if (!cx) {
		lwsl_err("lws context creation failed\n");
		vTaskDelete(NULL);
	}

	/*
	 * Our devices, before the event loop starts the boot flow: the wifi
	 * credentials etc are in the kv store, and the wifi netdev
	 */

	si = lws_settings_init(&settings_ops, NULL);
	if (!si) {
		lwsl_err("unable to create settings\n");
		goto bail;
	}
	lws_netdevs_from_ctx(cx)->si = si;

	wnd = (lws_netdev_instance_wifi_t *)wifi_ops.create(cx, &wifi_ops,
							    "wl0", NULL);
	if (!wnd) {
		lwsl_err("unable to create wifi netdev\n");
		goto bail;
	}
	wnd->flags |= LNDIW_MODE_STA;
	wifi_ops.up(&wnd->inst);

	while (lws_service(cx, 0) >= 0)
		;

bail:
	if (wnd)
		wifi_ops.destroy((struct lws_netdev_instance **)&wnd);
	lws_netdevs_from_ctx(cx)->si = NULL;
	lws_context_destroy(cx);
	if (si)
		lws_settings_deinit(&si);
	vTaskDelete(NULL);
}

int
main(void)
{
	stdio_init_all();

	lws_set_log_level(LLL_USER | LLL_ERR | LLL_WARN | LLL_NOTICE, NULL);

	xTaskCreate(lws_task, "lws", 8192, NULL, tskIDLE_PRIORITY + 2, NULL);
	vTaskStartScheduler();

	return 0;
}

/* FreeRTOS hooks */
void
vApplicationMallocFailedHook(void)
{
	panic("malloc failed");
}

void
vApplicationStackOverflowHook(TaskHandle_t t, char *name)
{
	(void)t;
	panic("stack overflow %s", name);
}
