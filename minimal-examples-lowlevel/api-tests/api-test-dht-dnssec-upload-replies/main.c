/*
 * lws-api-test-dht-dnssec-upload-replies
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * When the lws-dht-dnssec plugin publishes a zone, it asks one node what it
 * can do (CAP_REQ), then sends it the zone in chunks (PUT).  The answers,
 * CAP_RSP, ACK and ERR, decide whether the publish goes ahead, is done, or
 * failed, and nothing authenticates them: anybody can send them.  So only
 * those from the node, address and port, the upload is going to count.
 *
 * The plugin is built into this test, and its handlers are driven directly
 * with answers from made-up senders, so no network is needed.  For each of
 * CAP_RSP, ACK and ERR:
 *
 *  - one from another host, and one from another port of the target's host,
 *    are ignored: the upload is not finished
 *  - the same from the target is acted on: the upload finishes, ok for the
 *    ACK of the last chunk, failed for the CAP_RSP of a node that can't take
 *    it, and for the ERR
 *
 * And for our fetch of a zone:
 *
 *  - an RSP declaring more than the plugin will hold, from a host the fetch
 *    did not ask or from one it did, is refused without failing the fetch,
 *    since another host it asked may have the zone
 */

#include <libwebsockets.h>

#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>

#define LWS_PLUGIN_STATIC
#include "../../../plugins/protocol_lws_dht_dnssec/protocol_lws_dht_dnssec.c"

#define UR_STORE	"./upload-replies-store"
#define UR_TOTAL	100
#define UR_PORT		7000

static struct lws_context *context;
static lws_sorted_usec_list_t sul_wait;
static lws_usec_t t_start;
static int fails, completions, completion_result;

static int
ur_expect(int cond, const char *what)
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
ur_completion(void *closure, int result)
{
	completions++;
	completion_result = result;
}

static void
ur_v4(lws_sockaddr46 *sa46, uint8_t last, uint16_t port)
{
	memset(sa46, 0, sizeof(*sa46));
	sa46->sa4.sin_family = AF_INET;
	/* TEST-NET-3: never routed, so what the plugin sends back goes nowhere */
	sa46->sa4.sin_addr.s_addr = htonl(0xcb007100u | last);
	sa46->sa4.sin_port = htons(port);
}

static void
ur_hash(char *hash)
{
	memset(hash, 'c', 64);
	hash[64] = '\0';
}

/* an upload of hash to target, its CAP_REQ sent, and the PUT if put_started */

static void
ur_upload(struct vhd_dht_dnssec *vhd, const char *hash,
	  const lws_sockaddr46 *target, int put_started)
{
	vhd->cli_put_file	= "zone.jws";
	vhd->put_started	= put_started;
	vhd->bulk_sent		= 0;
	vhd->bulk_total		= UR_TOTAL;
	vhd->upload_sa		= *target;
	lws_strncpy(vhd->current_fragment_hash, hash,
		    sizeof(vhd->current_fragment_hash));
	completions		= 0;
	completion_result	= -1;
}

static int
ur_answer(struct vhd_dht_dnssec *vhd, const char *verb, const char *hash,
	  unsigned long long len, const char *payload,
	  const lws_sockaddr46 *from)
{
	struct lws_dht_verb_dispatch_args args;
	struct lws_dht_msg msg;

	memset(&msg, 0, sizeof(msg));
	lws_strncpy(msg.verb, verb, sizeof(msg.verb));
	lws_strncpy(msg.hash, hash, sizeof(msg.hash));
	msg.len		= len;
	msg.payload	= payload;
	msg.payload_len	= payload ? strlen(payload) : 0;

	memset(&args, 0, sizeof(args));
	args.ctx	= vhd->dht;
	args.msg	= &msg;
	args.from	= (const struct sockaddr *)from;
	args.fromlen	= sizeof(struct sockaddr_in);

	if (!strcmp(verb, "ACK"))
		return verb_ack_handler(vhd, &args);
	if (!strcmp(verb, "CAP_RSP"))
		return verb_cap_rsp_handler(vhd, &args);
	if (!strcmp(verb, "ERR"))
		return verb_err_handler(vhd, &args);

	return verb_rsp_handler(vhd, &args);
}

static void
ur_upload_cases(struct vhd_dht_dnssec *vhd)
{
	static const char *cap_store = "{\"protocols\":[\"lws-dht-store\"]}";
	static const struct {
		const char	*verb;
		int		put_started;
		const char	*payload;
		int		result;	/* the upload's, when the target sends it */
	} v[] = {
		{ "CAP_RSP",	0, NULL,	1 },
		{ "ACK",	1, NULL,	0 },
		{ "ERR",	1, NULL,	1 },
	};
	lws_sockaddr46 target, stranger, other_port;
	char hash[65], what[128];
	size_t n;

	ur_hash(hash);
	ur_v4(&target, 1, UR_PORT);
	ur_v4(&stranger, 2, UR_PORT);
	ur_v4(&other_port, 1, UR_PORT + 1);

	vhd->cb_completion = ur_completion;

	for (n = 0; n < LWS_ARRAY_SIZE(v); n++) {
		const char *pl = v[n].payload;
		unsigned long long len = UR_TOTAL;

		if (!strcmp(v[n].verb, "CAP_RSP"))
			pl = cap_store;

		ur_upload(vhd, hash, &target, v[n].put_started);

		ur_answer(vhd, v[n].verb, hash, len, pl, &stranger);
		lws_snprintf(what, sizeof(what), "%s from another host is "
			     "ignored", v[n].verb);
		ur_expect(!completions && vhd->current_fragment_hash[0], what);

		ur_answer(vhd, v[n].verb, hash, len, pl, &other_port);
		lws_snprintf(what, sizeof(what), "%s from another port of the "
			     "target's host is ignored", v[n].verb);
		ur_expect(!completions && vhd->current_fragment_hash[0], what);

		ur_answer(vhd, v[n].verb, hash, len, pl, &target);
		lws_snprintf(what, sizeof(what), "%s from the target finishes "
			     "the upload, %s", v[n].verb,
			     v[n].result ? "failed" : "ok");
		ur_expect(completions == 1 &&
			  completion_result == v[n].result, what);
	}

	vhd->cli_put_file	= NULL;
	vhd->cb_completion	= NULL;
}

static void
ur_fetch_cases(struct vhd_dht_dnssec *vhd)
{
	struct lws_dht_dnssec_fetch_req *req = calloc(1, sizeof(*req));
	lws_sockaddr46 asked, stranger;
	char hash[65];

	if (!req) {
		ur_expect(0, "fetch allocated");
		return;
	}

	ur_hash(hash);
	ur_v4(&asked, 10, UR_PORT);
	ur_v4(&stranger, 11, UR_PORT);

	lws_strncpy(req->domain, "zone.example", sizeof(req->domain));
	lws_strncpy(req->target_hash, hash, sizeof(req->target_hash));
	req->vhd		= vhd;
	req->asked[0]		= asked;
	req->asked_count	= 1;
	lws_dll2_add_tail(&req->list, &vhd->fetch_reqs);

	vhd->cb_completion	= ur_completion;
	completions		= 0;

	ur_answer(vhd, "RSP", hash, 200000, "eyJhbGciOi", &stranger);
	ur_expect(!completions && !vhd->fragments.count,
		  "an oversize RSP from a host we did not ask fails nothing");

	ur_answer(vhd, "RSP", hash, 200000, "eyJhbGciOi", &asked);
	ur_expect(!completions && !vhd->fragments.count,
		  "an oversize RSP from a host we asked is refused, the fetch "
		  "goes on");

	vhd->cb_completion = NULL;
	lws_dll2_remove(&req->list);
	free(req);
}

static void
ur_wait_cb(lws_sorted_usec_list_t *sul)
{
	struct vhd_dht_dnssec *vhd = get_dnssec_vhd(context,
			lws_get_vhost_by_name(context, "default"));

	if (!vhd || !vhd->dht) {
		if (lws_now_usecs() - t_start < 10 * LWS_US_PER_SEC) {
			lws_sul_schedule(context, 0, &sul_wait, ur_wait_cb,
					 50 * LWS_US_PER_MS);
			return;
		}
		ur_expect(0, "plugin instantiated");
	} else {
		ur_upload_cases(vhd);
		ur_fetch_cases(vhd);
	}

	lws_default_loop_exit(context);
}

int
main(int argc, const char **argv)
{
	static const struct lws_protocols *pprotocols[] = {
		&lws_dht_dnssec_protocols[0], NULL
	};
	struct lws_protocol_vhost_options pvo[3], pvo_wrap;
	struct lws_context_creation_info info;
	const char *port;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	lwsl_user("LWS API selftest: dht-dnssec upload replies\n");

	port = lws_cmdline_option(argc, argv, "--port");
	if (!port || atoi(port) <= 0 || atoi(port) > 65535) {
		lwsl_err("%s: --port <udp port> is required\n", __func__);

		return 1;
	}

	lws_dir(UR_STORE, NULL, lws_dir_rm_rf_cb);
	rmdir(UR_STORE);
	if (mkdir(UR_STORE, 0700) && errno != EEXIST) {
		lwsl_err("%s: unable to create %s\n", __func__, UR_STORE);

		return 1;
	}

	memset(pvo, 0, sizeof(pvo));
	pvo[0].name	= "dht-storage-path";
	pvo[0].value	= UR_STORE;
	pvo[0].next	= &pvo[1];
	pvo[1].name	= "dht-port";
	pvo[1].value	= port;
	pvo[1].next	= &pvo[2];
	pvo[2].name	= "dht-allow-private";
	pvo[2].value	= "1";

	memset(&pvo_wrap, 0, sizeof(pvo_wrap));
	pvo_wrap.name		= "lws-dht-dnssec";
	pvo_wrap.value		= "";
	pvo_wrap.options	= pvo;

	info.port	= CONTEXT_PORT_NO_LISTEN;
	info.pprotocols	= pprotocols;
	info.pvo	= &pvo_wrap;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("%s: lws init failed\n", __func__);

		return 1;
	}

	t_start = lws_now_usecs();
	lws_sul_schedule(context, 0, &sul_wait, ur_wait_cb, 50 * LWS_US_PER_MS);

	while (lws_service(context, 0) >= 0)
		;

	lws_sul_cancel(&sul_wait);
	lws_context_destroy(context);

	lws_dir(UR_STORE, NULL, lws_dir_rm_rf_cb);
	rmdir(UR_STORE);

	lwsl_user("Completed: %s\n", fails ? "FAIL" : "PASS");

	return !!fails;
}
