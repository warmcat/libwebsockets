/*
 * lws-api-test-ss-reconnect-in-state
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * A Secure Stream whose state callback connects again from inside
 * LWSSSCS_DISCONNECTED, over ws to a ws server of our own in this process.
 *
 *  - the server hangs up on the stream's first connection.  The stream
 *    connects again from inside DISCONNECTED, while that connection is still
 *    being closed, and the new connection is the stream's from then on: what
 *    the stream asks to send goes out on it, and the server's echo comes back
 *
 *  - the stream is then destroyed while it's connected, which gives it
 *    DISCONNECTED as well.  Connecting from inside that, or asking to send
 *    from inside DESTROYING, is refused with LWSSSSRET_DESTROY_ME, and no
 *    connection is started for a stream that is about to be freed
 */

#include <libwebsockets.h>
#include <string.h>
#include <signal.h>

#define MSG_MAX		16
/* how long we watch for a connection nobody should be making */
#define QUIET_US	(300 * LWS_US_PER_MS)
#define NOT_ASKED	(-100)

static struct lws_context *context;
static lws_sorted_usec_list_t sul_step, sul_timeout;
static lws_state_notify_link_t nl;
static struct lws_ss_handle *ss;
static const char *server = "127.0.0.1";
static int port = 7691, srv_conns, connected, disconnected, echoed, in_destroy,
	   r_first = NOT_ASKED, r_disconnected = NOT_ASKED,
	   r_destroying = NOT_ASKED, result = 1;

/*
 * The ws server: it hangs up on its first connection when that says
 * something, and echoes what the later ones say
 */

typedef struct {
	uint8_t		buf[LWS_PRE + MSG_MAX];
	size_t		len;
	char		first;
} srv_pss_t;

static int
callback_srv(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	     void *in, size_t len)
{
	srv_pss_t *pss = (srv_pss_t *)user;

	switch (reason) {
	case LWS_CALLBACK_ESTABLISHED:
		pss->first = !srv_conns++;
		pss->len = 0;
		break;

	case LWS_CALLBACK_RECEIVE:
		if (pss->first || len > MSG_MAX)
			return -1;
		memcpy(pss->buf + LWS_PRE, in, len);
		pss->len = len;
		lws_callback_on_writable(wsi);
		break;

	case LWS_CALLBACK_SERVER_WRITEABLE:
		if (!pss->len)
			break;
		if (lws_write(wsi, pss->buf + LWS_PRE, pss->len,
			      LWS_WRITE_TEXT) != (int)pss->len)
			return -1;
		pss->len = 0;
		break;

	default:
		break;
	}

	return 0;
}

static const struct lws_protocols protocols_srv[] = {
	{ "srv-echo", callback_srv, sizeof(srv_pss_t), 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static void
finish(int ok)
{
	if (ok)
		result = 0;
	lws_default_loop_exit(context);
}

/* the stream went a while ago: did anything connect on its behalf since? */

static void
quiet_cb(lws_sorted_usec_list_t *sul)
{
	if (srv_conns != 2)
		lwsl_err("%s: %d connections reached the server, not 2\n",
			 __func__, srv_conns);

	finish(srv_conns == 2);
}

/* the stream is connected and working: it goes, from outside its callbacks */

static void
destroy_cb(lws_sorted_usec_list_t *sul)
{
	in_destroy = 1;
	lws_ss_destroy(&ss);
	in_destroy = 0;

	if (r_disconnected != LWSSSSRET_DESTROY_ME ||
	    r_destroying != LWSSSSRET_DESTROY_ME) {
		lwsl_err("%s: inside destroy, connect in DISCONNECTED gave %d, "
			 "request_tx in DESTROYING %d\n", __func__,
			 r_disconnected, r_destroying);
		finish(0);
		return;
	}

	lws_sul_schedule(context, 0, &sul_step, quiet_cb, QUIET_US);
}

/*
 * The Secure Streams client
 */

LWS_SS_USER_TYPEDEF
	int			unused;
} rc_t;

static lws_ss_state_return_t
rc_rx(void *userobj, const uint8_t *buf, size_t len, int flags)
{
	if (connected != 2 || len != 3 || memcmp(buf, "two", 3)) {
		lwsl_err("%s: unexpected rx\n", __func__);
		finish(0);

		return LWSSSSRET_OK;
	}

	/* the connection made inside DISCONNECTED carried it both ways */
	echoed = 1;
	lws_sul_schedule(context, 0, &sul_step, destroy_cb, 1);

	return LWSSSSRET_OK;
}

static lws_ss_state_return_t
rc_tx(void *userobj, lws_ss_tx_ordinal_t ord, uint8_t *buf, size_t *len,
      int *flags)
{
	if (*len < 3)
		return LWSSSSRET_TX_DONT_SEND;

	memcpy(buf, connected == 1 ? "one" : "two", 3);
	*len = 3;
	*flags = LWSSS_FLAG_SOM | LWSSS_FLAG_EOM;

	return LWSSSSRET_OK;
}

static lws_ss_state_return_t
rc_state(void *userobj, void *h_src, lws_ss_constate_t state,
	 lws_ss_tx_ordinal_t ack)
{
	rc_t *m = (rc_t *)userobj;

	lwsl_user("%s: %s\n", __func__, lws_ss_state_name(state));

	switch (state) {
	case LWSSSCS_CONNECTED:
		connected++;
		/* the first is hung up on for it, the second echoed */
		return lws_ss_request_tx(m->ss);

	case LWSSSCS_DISCONNECTED:
		disconnected++;
		/* the pattern under test: connect again from in here */
		if (in_destroy)
			r_disconnected = (int)lws_ss_client_connect(m->ss);
		else
			r_first = (int)lws_ss_client_connect(m->ss);
		break;

	case LWSSSCS_DESTROYING:
		r_destroying = (int)lws_ss_request_tx(m->ss);
		break;

	default:
		break;
	}

	return LWSSSSRET_OK;
}

static LWS_SS_INFO("rc", rc_t)
	.rx				= rc_rx,
	.tx				= rc_tx,
	.state				= rc_state,
};

static void
start_cb(lws_sorted_usec_list_t *sul)
{
	if (lws_ss_create(context, 0, &ssi_rc_t, NULL, &ss, NULL, NULL) ||
	    lws_ss_client_connect(ss)) {
		lwsl_err("%s: unable to start the stream\n", __func__);
		finish(0);
	}
}

static int
app_system_state_nf(lws_state_manager_t *mgr, lws_state_notify_link_t *link,
		    int current, int target)
{
	if (current != LWS_SYSTATE_OPERATIONAL ||
	    target != LWS_SYSTATE_OPERATIONAL)
		return 0;

	/* from the event loop, so the server is certainly listening by then */
	lws_sul_schedule(context, 0, &sul_step, start_cb, 1);

	return 0;
}

static lws_state_notify_link_t * const app_notifier_list[] = {
	&nl, NULL
};

static void
timeout_cb(lws_sorted_usec_list_t *sul)
{
	lwsl_err("%s: timeout: %d connected, %d disconnected, echoed %d, "
		 "connect in the first DISCONNECTED gave %d\n", __func__,
		 connected, disconnected, echoed, r_first);
	finish(0);
}

static void
sigint_handler(int sig)
{
	finish(0);
}

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	char policy[512];
	const char *p;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	if ((p = lws_cmdline_option(argc, argv, "-p")))
		port = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--server")))
		server = p;

	signal(SIGINT, sigint_handler);

	lwsl_user("LWS API selftest: ss connecting again from inside its "
		  "state callback\n");

	/* no retries: the only one to connect again is the state callback */

	lws_snprintf(policy, sizeof(policy),
		"{\"release\":\"1\",\"product\":\"ss-reconnect-in-state\","
		 "\"schema-version\":1,"
		 "\"retry\":[{\"none\":{\"backoff\":[],"
			"\"conceal\":0,\"jitterpc\":0,"
			"\"svalidping\":30,\"svalidhup\":35}}],"
		 "\"s\":[{\"rc\":{"
			"\"endpoint\":\"%s\","
			"\"port\":%d,"
			"\"protocol\":\"ws\","
			"\"ws_subprotocol\":\"srv-echo\","
			"\"http_url\":\"\","
			"\"tls\":false,"
			"\"retry\":\"none\""
		 "}}]}", server, port);

	nl.name				= "app";
	nl.notify_cb			= app_system_state_nf;

	info.options			= LWS_SERVER_OPTION_EXPLICIT_VHOSTS;
	info.port			= CONTEXT_PORT_NO_LISTEN;
	info.pss_policies_json		= policy;
	info.register_notifier_list	= app_notifier_list;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	info.protocols			= protocols_srv;
	info.options			= 0;
	info.vhost_name			= "srv";
	info.port			= port;
	if (!lws_create_vhost(context, &info)) {
		lwsl_err("Failed to create the server vhost\n");
		lws_context_destroy(context);
		return 1;
	}

	lws_sul_schedule(context, 0, &sul_timeout, timeout_cb,
			 10 * LWS_US_PER_SEC);

	lws_context_default_loop_run_destroy(context);

	if (!result && (connected != 2 || disconnected != 2 ||
			r_first != LWSSSSRET_OK)) {
		lwsl_err("%s: %d connected, %d disconnected, connect in the "
			 "first DISCONNECTED gave %d\n", __func__, connected,
			 disconnected, r_first);
		result = 1;
	}

	lwsl_user("Completed: %s\n", result ? "FAIL" : "PASS");

	return result;
}
