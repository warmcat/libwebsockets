/*
 * lws-api-test-http-cgi-stdin
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * Tests the CGI stdin proxying path end-to-end at its boundary condition.
 *
 * A server vhost mounts a CGI script (cgi.sh next to this file, a small
 * POSIX sh script that counts the bytes arriving on its stdin and answers
 * with that count).  An h1 client POSTs a body sized in exact multiples of
 * the server's largest possible single h1 body read on the direct-read
 * path (pt_serv_buf_size - LWS_PRE bytes), so that body chunks are handed
 * to LWS_CALLBACK_CGI_STDIN_DATA ending exactly at the end of pt->serv_buf.
 *
 * This is the exact shaping of security audit finding F-001: the CGI stdin
 * handling in lws_callback_http_dummy() historically NUL-terminated
 * args->data[args->len] there, writing one byte past pt->serv_buf into the
 * same pt's fakewsi.  The regression guard here is that the CGI process
 * receives the complete body intact (exact byte count reported back) and
 * the http transaction completes normally with 200.
 *
 * With --chunked, the client sends the same body with Transfer-Encoding:
 * chunked instead of a Content-Length, one chunk per write: the server must
 * decode it, hand the CGI only the payload, and close the CGI's stdin at the
 * last-chunk so the script's read sees EOF.
 *
 * With --put, the same body goes as an h1 PUT; with --h2-post as an h2 POST,
 * and with --h2-post-stream as an h2 POST with no Content-Length, ended by
 * the stream: whatever the method or http version, the script must get the
 * whole body, see its end, and be told its Content-Length if it had one.
 * --h2-post-stream-end is the same, but the stream is ended by a DATA frame
 * of its own, with no body in it, after the last of the body, the way git
 * ends a request body it streams: that frame is all that ends the body.
 *
 * With --no-headers, the script exits without writing anything: the
 * transaction must fail once the script is gone, not after the cgi timeout,
 * and without the service loop spinning on the hangup of the script's stdout
 * meanwhile.  How long the script takes to start isn't ours to judge: on a
 * loaded builder, starting a shell can take seconds.  So the mount's cgi
 * timeout, CGI_TIMEOUT_S, is long, and the transaction only has to end well
 * inside it, in NO_ANSWER_MAX_S.
 *
 * With --h2-starve, an h2 client GETs a 32KB answer from the script, but
 * opens its stream window only 1KB wide, and only opens it the rest of the
 * way a second after the answer started.  The script has long finished and
 * gone by then, its answer waiting in the stdout pipe: that wait must be
 * spent sleeping in poll(), not spinning, and all of the answer must arrive
 * once the window opens.
 *
 * With --query, the client GETs the script with URI arguments holding a UTF-8
 * character and a space, percent-encoded: the script must see them in its
 * QUERY_STRING percent-encoded again, byte for byte, the space as '+'.
 *
 * With --fd-budget, the client GETs the script over and over, each time in a
 * new context with one less place in its fds table, starting from a budget
 * with room for everything.  The cgi's three stdio pipes each need a place
 * as well as the connection: the first budget that does not answer 200 must
 * be one that still took the connection but had no room for all the pipes,
 * and it must answer 500, with nothing left behind by the failed spawn.
 *
 * With --pipelined, a raw client sends two bodyless GETs for the script in
 * one write.  The first's cgi has the connection to itself until its answer
 * is complete, with the second request parked behind it: no second cgi may
 * be spawned on the connection while the first is still running.  That used
 * to happen as soon as the second request was parsed, over the first, which
 * was left orphaned on the thread's cgi list pointing at a connection that
 * then closed.  The first answer must arrive whole; the second is answered
 * in its turn if the connection is kept alive (today an h1 connection is
 * closed after a cgi answer, and the parked request goes with it).
 *
 * With --post-cl0 (h1) and --h2-post-cl0, the POST says Content-Length: 0
 * and sends nothing: the script must see the end of its empty stdin, and
 * answer at once that it got no bytes, told its Content-Length is 0.
 * --put-cl0 and --h2-put-cl0 are the same as a PUT: it is the framing that
 * says there is no body, not the method.
 *
 * With --expect-continue, a raw h1 client POSTs the body with Expect:
 * 100-continue, and holds the body back until the 100 Continue comes, or
 * CONTINUE_WAIT_MS has passed without one.  The 100 must come, and the
 * script must get the whole body.
 *
 * With --abandon, a client GETs a script that sends its headers and then
 * sleeps, and goes away as soon as it has the headers, ABANDONS times over,
 * one after the other.  Every other time, the script ignores SIGTERM, as
 * does its sleep.  Each abandoned script must still be collected, and one
 * ignoring SIGTERM killed, so that within ABANDON_DRAIN_S of the last one
 * the process has no children left at all, neither running nor zombies.
 *
 * With --slow-post and --h2-slow-post, the script takes the whole body, then
 * says nothing for longer than the context's timeout_secs, here only
 * SLOW_CTX_TIMEOUT_S, before it answers, as git-http-backend does while it
 * packs a big fetch.  The mount's cgi timeout is what the script has to
 * answer in once the body is all here, not the context's timeout_secs: the
 * answer must arrive.  That used to be the timeout_secs, which killed every
 * git fetch that took longer than 15s to start answering.
 *
 * With --nolen, the script answers a GET with no Content-Length: the answer
 * must arrive whole, with the script's own content-type.  --h3-nolen is the
 * same over h3, where lws must send the status, its own headers and the
 * script's as one QPACK block in one HEADERS frame (there is no
 * CONTINUATION), and with no transfer-encoding; --h3-post is --post over
 * h3.  The h3 cases need --cert and --key for the server.
 *
 * With JOSE in the build, the CGI mount is also gated by a tiny mount
 * interceptor that lets every request through but stamps an onward header
 * on it, the way lws-login stamps its login state; the client sends its
 * own copy of the same header.  The script reports the header as it
 * reached its env, and it must be the interceptor's value: stamped headers
 * go to CGI scripts as they go to a reverse-proxied backend, and the
 * peer's own copy never does.
 *
 * The test fails if
 *  - the client connection or transaction errors out (except where it is
 *    what is expected),
 *  - the response status is not the one expected,
 *  - (--nolen, h3) the answer lacks the script's content-type or its body,
 *  - the CGI does not report receiving every byte of the POST body,
 *  - (--pipelined) the first answer does not arrive whole, or a cgi is
 *    spawned on the connection while its earlier one is still running,
 *  - (--expect-continue) no 100 Continue was sent,
 *  - (--abandon) children are left running or uncollected afterwards,
 *  - (JOSE) the CGI did not see the interceptor's stamped header value,
 *  - no completion is seen inside the watchdog period,
 *  - the service loop went around more than MAX_PASSES times, ie, it spun,
 *  - any of the server vhost's wsi, the cgi's stdio pipes included, was
 *    bound to a protocol the server vhost does not have.
 */

#include <libwebsockets.h>
#include <string.h>
#include <stdlib.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <errno.h>

/*
 * This must match info.pt_serv_buf_size set in main(): the biggest body
 * chunk the server can deliver in one go from the direct read path fills
 * pt->serv_buf from LWS_PRE to the end, exactly.
 */
#define SERV_BUF_SIZE	4096
#define CHUNK		(SERV_BUF_SIZE - LWS_PRE)
#define CHUNKS		4

/* the fds budget --fd-budget starts from, with room for everything */
#define FD_BUDGET_START	16

/* what the script answers /big with, and the h2 window we open at first */
#define BIG_BODY	32768
#define STARVE_WINDOW	1024

/*
 * A transaction here takes some tens of trips around the service loop, or
 * some hundreds when a timer comes due inside the millisecond granularity of
 * the poll() wait.  One whose wait spins instead of sleeping takes tens of
 * thousands a second.
 */
#define MAX_PASSES	5000

/*
 * --abandon: how many scripts are walked away from, and how long after the
 * last the process may still have children: SIGTERM is ignored by every
 * other one, and lws gives a child a few seconds' grace before SIGKILL
 */
#define ABANDONS	4
#define ABANDON_DRAIN_S	12

/*
 * --expect-continue: how long the client holds its body back for the 100
 * Continue.  The cgi has given its request headers back by when lws decides
 * to send the 100, so that decision must not need them.
 */
#define CONTINUE_WAIT_MS	1000

enum body_type {
	BODY_NONE,
	BODY_CONTENT_LENGTH,
	BODY_CHUNKED,
	BODY_STREAM,		/* h2: no length, the stream ends it */
	BODY_STREAM_END,	/* ... with an empty DATA after the body */
	BODY_CL0,		/* an explicit Content-Length: 0, no body */
};

enum expect {
	EXPECT_BODY_COUNT,	/* 200, and the script counted our body */
	EXPECT_FD_BUDGET,	/* 200s, then a 500 as the budget shrinks */
	EXPECT_NO_ANSWER,	/* the connection goes, with no response */
	EXPECT_BIG_BODY,	/* 200 and all of the script's /big answer */
	EXPECT_QUERY,		/* 200 and the QUERY_STRING the script saw */
	EXPECT_PIPELINED,	/* a raw client's two GETs in one write: the
				 * first answered 200 whole before any cgi
				 * runs for the second */
	EXPECT_ABANDON,		/* clients walk away from lingering scripts,
				 * and no children are left afterwards */
	EXPECT_CONTINUE,	/* a raw client's POST with Expect:
				 * 100-continue: 200, and the script counted
				 * the body, sent after the 100 or after
				 * CONTINUE_WAIT_MS without one */
	EXPECT_NOLEN,		/* 200 and the script's answer that had no
				 * content-length, whole */
};

struct tcase {
	const char	*name;
	const char	*method;
	const char	*path;
	enum body_type	body;
	enum expect	expect;
	int		h2;		/* h2 with prior knowledge */
	int		starve;		/* hold the h2 stream window shut */
	int		h3;		/* over h3, tls with --cert / --key */
};

/*
 * The context's timeout_secs for the cases asking for /slow, shorter than the
 * SLOW_QUIET_S cgi.sh says nothing for there before answering
 */
#define SLOW_CTX_TIMEOUT_S	2

/*
 * ... which the client shares, being in the same context: lws arms its wait
 * for the answer from it once its body has gone.  A real client, like git,
 * waits as long as the answer takes, so until the answer comes, the client
 * gives itself SLOW_CLI_WAIT_S again every second, whenever lws armed it.
 * On h2 the connection under the stream has a wait of its own for the server
 * to say something, from timeout_secs too, and gets the same.
 */
#define SLOW_CLI_WAIT_S		20

static const struct tcase cases[] = {
	{ "post", "POST", "/", BODY_CONTENT_LENGTH, EXPECT_BODY_COUNT,
	  0, 0, 0 },
	{ "chunked", "POST", "/", BODY_CHUNKED, EXPECT_BODY_COUNT, 0, 0, 0 },
#if defined(LWS_WITH_HTTP_UNCOMMON_HEADERS)
	{ "put", "PUT", "/", BODY_CONTENT_LENGTH, EXPECT_BODY_COUNT,
	  0, 0, 0 },
#endif
	{ "fd-budget", "GET", "/", BODY_NONE, EXPECT_FD_BUDGET, 0, 0, 0 },
	{ "no-headers", "GET", "/nohdr", BODY_NONE, EXPECT_NO_ANSWER, 0, 0, 0 },
	{ "query", "GET", "/?x=%C3%A9&y=a%20b", BODY_NONE, EXPECT_QUERY,
	  0, 0, 0 },
	{ "pipelined", "GET", "/", BODY_NONE, EXPECT_PIPELINED, 0, 0, 0 },
	{ "abandon", "GET", "/linger", BODY_NONE, EXPECT_ABANDON, 0, 0, 0 },
	{ "post-cl0", "POST", "/", BODY_CL0, EXPECT_BODY_COUNT, 0, 0, 0 },
#if defined(LWS_WITH_HTTP_UNCOMMON_HEADERS)
	{ "put-cl0", "PUT", "/", BODY_CL0, EXPECT_BODY_COUNT, 0, 0, 0 },
#endif
	{ "expect-continue", "POST", "/", BODY_CONTENT_LENGTH, EXPECT_CONTINUE,
	  0, 0, 0 },
	{ "nolen", "GET", "/nolen", BODY_NONE, EXPECT_NOLEN, 0, 0, 0 },
	{ "slow-post", "POST", "/slow", BODY_CONTENT_LENGTH, EXPECT_BODY_COUNT,
	  0, 0, 0 },
#if defined(LWS_ROLE_H2)
	{ "h2-starve", "GET", "/big", BODY_NONE, EXPECT_BIG_BODY, 1, 1, 0 },
	{ "h2-post", "POST", "/", BODY_CONTENT_LENGTH, EXPECT_BODY_COUNT,
	  1, 0, 0 },
	{ "h2-post-stream", "POST", "/", BODY_STREAM, EXPECT_BODY_COUNT,
	  1, 0, 0 },
	{ "h2-post-stream-end", "POST", "/", BODY_STREAM_END, EXPECT_BODY_COUNT,
	  1, 0, 0 },
	{ "h2-post-cl0", "POST", "/", BODY_CL0, EXPECT_BODY_COUNT, 1, 0, 0 },
	{ "h2-slow-post", "POST", "/slow", BODY_CONTENT_LENGTH,
	  EXPECT_BODY_COUNT, 1, 0, 0 },
#if defined(LWS_WITH_HTTP_UNCOMMON_HEADERS)
	{ "h2-put-cl0", "PUT", "/", BODY_CL0, EXPECT_BODY_COUNT, 1, 0, 0 },
#endif
#endif
#if defined(LWS_ROLE_H3)
	{ "h3-post", "POST", "/", BODY_CONTENT_LENGTH, EXPECT_BODY_COUNT,
	  0, 0, 1 },
	{ "h3-nolen", "GET", "/nolen", BODY_NONE, EXPECT_NOLEN, 0, 0, 1 },
#endif
};

/* what the script answers /nolen with */
#define NOLEN_BODY	"no content-length here\n"

/* what one client transaction came to */

struct run {
	char		rx[128];
	char		ctype[32];	/* the answer's content-type */
	size_t		rx_len;
	size_t		rx_total;
	uint8_t		raw[1024];	/* --pipelined: the raw client's rx */
	size_t		raw_len;
	int		responses;	/* ... and the whole answers in it */
	int		cgi_overlap;	/* cgis spawned on a connection whose
					 * earlier cgi was still running */
	int		foreign_pcol;	/* srv wsi bound to a protocol that
					 * srv does not have */
	lws_usec_t	us_start;
	lws_usec_t	us_end;
	struct lws	*cli;
	int		passes;
	int		status;
	int		completed;
	int		not_x;
	int		done;
	int		got_continue;	/* --expect-continue: a 100 came */
	char		body_sent;	/* --expect-continue */
};

static const struct tcase *tc;
static struct lws_context *context;
static struct run run;
static int port_tcp = 7681;
static const char *server = "127.0.0.1";
static const char *cert, *key;
static lws_sorted_usec_list_t sul_timeout, sul_grant, sul_children, sul_wait;

static uint8_t body[LWS_PRE + CHUNK];

static const char cgi_script_path[] = CGI_SCRIPT_PATH;

/* what --query's URI arguments must come to in the script's QUERY_STRING */
#define QUERY_SEEN	"qs=x=%C3%A9&y=a+b\n"

#define STAMP_HDR	"x-test-stamp"
#define STAMP_VAL	"42"

#if defined(LWS_WITH_JOSE)
static const struct lws_http_mount mount_stamp = {
	.mountpoint		= "/stamp",
	.protocol		= "stamp",
	.origin_protocol	= LWSMPRO_CALLBACK,
	.mountpoint_len		= 6,
};
#endif

/*
 * --no-headers: the transaction must end inside NO_ANSWER_MAX_S, so well
 * before the cgi timeout would end it, however slowly the script started
 */
#define CGI_TIMEOUT_S		30
#define NO_ANSWER_MAX_S		15

static const struct lws_http_mount mount = {
#if defined(LWS_WITH_JOSE)
	.mount_next		= &mount_stamp,
	.interceptor_path	= "/stamp",
#endif
	.mountpoint		= "/",			/* mountpoint URL */
	.origin			= cgi_script_path,	/* cgi script */
	.def			= "/",
	.origin_protocol	= LWSMPRO_CGI,
	.cgi_timeout		= CGI_TIMEOUT_S,
	.mountpoint_len		= 1,			/* char count */
};

struct pss {
	int chunks_done;
};

/* server side, per connection */
struct pss_srv {
	int cgi_live;		/* cgis spawned and not yet terminated */
};

static void
run_done(void)
{
	if (!run.done)
		run.us_end = lws_now_usecs();
	run.done = 1;
	lws_cancel_service(context);
}

/* /slow: the client waits for its answer longer than timeout_secs */

static void
sul_wait_cb(lws_sorted_usec_list_t *sul)
{
	struct lws *nwsi = lws_get_network_wsi(run.cli);

	lws_set_timeout(run.cli, PENDING_TIMEOUT_AWAITING_SERVER_RESPONSE,
			SLOW_CLI_WAIT_S);
	if (nwsi && nwsi != run.cli)
		lws_set_timeout(nwsi, PENDING_TIMEOUT_HTTP_CONTENT,
				SLOW_CLI_WAIT_S);
	lws_sul_schedule(context, 0, &sul_wait, sul_wait_cb, LWS_US_PER_SEC);
}

/* the client's body has all gone: it waits for the answer from now */

static void
cli_body_sent(struct lws *wsi)
{
	if (strcmp(tc->path, "/slow"))
		return;

	run.cli = wsi;
	lws_sul_schedule(context, 0, &sul_wait, sul_wait_cb, LWS_US_PER_SEC);
}

#if defined(LWS_ROLE_H2)
/* --h2-starve: open the stream window the rest of the way */

static void
sul_grant_cb(lws_sorted_usec_list_t *sul)
{
	lwsl_user("%s: opening the window after %d service passes\n",
		  __func__, run.passes);

	if (run.cli && lws_wsi_tx_credit(run.cli, LWSTXCR_PEER_TO_US, BIG_BODY))
		lwsl_err("%s: unable to open the window\n", __func__);
}
#endif

static void
sul_timeout_cb(lws_sorted_usec_list_t *sul)
{
	lwsl_err("--- watchdog: cgi transaction did not complete ---\n");
	run_done();
}

/*
 * The script's answer to a request with a body: did it get all of it, and
 * was it told its length if it had one?
 */

static int
check_body_count(void)
{
	const char *p = strstr(run.rx, "bytes=");
	unsigned long expect = tc->body == BODY_CL0 ? 0 :
					(unsigned long)CHUNKS * CHUNK, seen = 0;
	char clen[32];

	if (!p) {
		lwsl_err("--- no byte count in response, rx '%s' ---\n", run.rx);
		return 1;
	}

	for (p += 6; *p >= '0' && *p <= '9'; p++)
		seen = (seen * 10) + (unsigned long)(*p - '0');

	if (seen != expect) {
		lwsl_err("--- cgi received %lu bytes, expected %lu ---\n",
			 seen, expect);
		return 1;
	}

	if (tc->body == BODY_CONTENT_LENGTH || tc->body == BODY_CL0)
		lws_snprintf(clen, sizeof(clen), "clen=%lu\n", expect);
	else
		lws_strncpy(clen, "clen=\n", sizeof(clen));

	if (!strstr(run.rx, clen)) {
		lwsl_err("--- cgi env CONTENT_LENGTH wrong, rx '%s' ---\n",
			 run.rx);
		return 1;
	}

#if defined(LWS_WITH_JOSE)
	p = strstr(run.rx, "stamp=");
	if (!p || strncmp(p + 6, STAMP_VAL "\n", strlen(STAMP_VAL) + 1)) {
		lwsl_err("--- cgi env lacks the stamped header, rx '%s' ---\n",
			 run.rx);
		return 1;
	}
#endif

	lwsl_user("--- cgi stdin received all %lu bytes ---\n", seen);

	return 0;
}

static int
callback_cli(struct lws *wsi, enum lws_callback_reasons reason,
	     void *user, void *in, size_t len)
{
	struct pss *pss = (struct pss *)user;
	char buf[LWS_PRE + 1024], *start = &buf[LWS_PRE];
	uint8_t **pp, *end;
	int n;

	switch (reason) {

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_user("%s: client: connection error: %s\n", __func__,
			  in ? (const char *)in : "(null)");
		lws_sul_cancel(&sul_wait);
		run_done();
		break;

	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
		/* the answer is here: lws has its own timeouts from now */
		lws_sul_cancel(&sul_wait);
		run.status = (int)lws_http_client_http_response(wsi);
		lwsl_user("%s: client established, response status %d\n",
			  __func__, run.status);
		if (lws_hdr_copy(wsi, run.ctype, sizeof(run.ctype),
				 WSI_TOKEN_HTTP_CONTENT_TYPE) < 0)
			run.ctype[0] = '\0';
		if (tc->expect == EXPECT_ABANDON)
			/* walk away from the script while it still runs */
			return -1;
#if defined(LWS_ROLE_H2)
		if (tc->starve) {
			run.cli = wsi;
			lws_sul_schedule(context, 0, &sul_grant, sul_grant_cb,
					 LWS_US_PER_SEC);
		}
#endif
		break;

	/* ...callbacks related to generating the POST body... */

	case LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER:
		pp = (uint8_t **)in;
		end = (*pp) + len;

		/*
		 * our own copy of the header the interceptor stamps: it must
		 * not be what the script sees
		 */
		if (lws_add_http_header_by_name(wsi,
				(const uint8_t *)STAMP_HDR ":",
				(const uint8_t *)"evil", 4, pp, end))
			return -1;

		switch (tc->body) {
		case BODY_NONE:
			return 0;
		case BODY_CL0:
			/* says it has a body, of nothing: none follows */
			if (lws_add_http_header_content_length(wsi, 0, pp, end))
				return -1;
			return 0;
		case BODY_CHUNKED:
			if (lws_add_http_header_by_token(wsi,
					WSI_TOKEN_HTTP_TRANSFER_ENCODING,
					(const uint8_t *)"chunked", 7, pp, end))
				return -1;
			break;
		case BODY_CONTENT_LENGTH:
			/*
			 * Give the exact body size, so the server side takes
			 * the bounded content-length path through LRS_BODY
			 */
			if (lws_add_http_header_content_length(wsi,
						(lws_filepos_t)CHUNKS * CHUNK,
						pp, end))
				return -1;
			break;
		case BODY_STREAM:
		case BODY_STREAM_END:
			/* nothing: the END_STREAM on the last DATA ends it */
			break;
		}

		/* ... we are going to send the body next ... */
		lws_client_http_body_pending(wsi, 1);
		lws_callback_on_writable(wsi);
		break;

	case LWS_CALLBACK_CLIENT_HTTP_WRITEABLE:
		if (tc->body == BODY_NONE || tc->body == BODY_CL0 ||
		    pss->chunks_done > CHUNKS ||
		    (pss->chunks_done == CHUNKS && tc->body != BODY_STREAM_END))
			return 0;

		if (pss->chunks_done == CHUNKS) {
			/*
			 * The body has all gone: end the stream with a DATA
			 * frame of its own, with nothing in it
			 */
			lws_client_http_body_pending(wsi, 0);
			if (lws_write(wsi, &body[LWS_PRE], 0, LWS_WRITE_HTTP_FINAL))
				return -1;
			pss->chunks_done++;
			cli_body_sent(wsi);

			return 0;
		}

		/*
		 * Send the body one serv_buf-sized chunk per trip around
		 * the event loop, so the server meets body reads that fill
		 * its read buffer exactly
		 */
		n = LWS_WRITE_HTTP;
		if (pss->chunks_done == CHUNKS - 1 &&
		    tc->body != BODY_STREAM_END) {
			/* this is the last piece */
			lws_client_http_body_pending(wsi, 0);
			n = LWS_WRITE_HTTP_FINAL;
		}

		if (tc->body == BODY_CHUNKED) {
			/*
			 * Frame this piece as one chunk, with the last-chunk
			 * and trailer terminator after the final piece
			 */
			static uint8_t fbuf[LWS_PRE + 16 + CHUNK + 8];
			size_t o;

			o = (size_t)lws_snprintf((char *)&fbuf[LWS_PRE], 16,
						 "%x\x0d\x0a", (unsigned int)CHUNK);
			memcpy(&fbuf[LWS_PRE + o], &body[LWS_PRE], CHUNK);
			o += CHUNK;
			fbuf[LWS_PRE + o++] = '\x0d';
			fbuf[LWS_PRE + o++] = '\x0a';
			if (n == LWS_WRITE_HTTP_FINAL) {
				memcpy(&fbuf[LWS_PRE + o], "0\x0d\x0a\x0d\x0a", 5);
				o += 5;
			}

			if (lws_write(wsi, &fbuf[LWS_PRE], o,
				      (enum lws_write_protocol)n) != (int)o)
				return -1;
		} else
			if (lws_write(wsi, &body[LWS_PRE], CHUNK,
				      (enum lws_write_protocol)n) != CHUNK)
				return -1;

		pss->chunks_done++;

		if (n != LWS_WRITE_HTTP_FINAL)
			lws_callback_on_writable(wsi);
		else
			cli_body_sent(wsi);
		break;

	/* ...callbacks related to receiving the result... */

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP_READ: {
		size_t o = 0;

		/* accumulate the start of the cgi response body */
		while (o < len && run.rx_len + 1 < sizeof(run.rx))
			run.rx[run.rx_len++] = ((const char *)in)[o++];
		run.rx[run.rx_len] = '\0';

		/* ... and count all of it, and what is not 'x' in it */
		for (o = 0; o < len; o++)
			if (((const char *)in)[o] != 'x')
				run.not_x++;
		run.rx_total += len;

		lwsl_user("%s: read %d\n", __func__, (int)len);

		return 0; /* don't passthru */
	}

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
		n = (int)(sizeof(buf) - LWS_PRE);
		if (lws_http_client_read(wsi, &start, &n) < 0)
			return -1;

		return 0; /* don't passthru */

	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:
		run.completed = 1;
		run_done();
		break;

	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		lws_sul_cancel(&sul_wait);
		run_done();
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

/*
 * --pipelined: how many whole answers start the raw client's rx, 0 .. 2,
 * each a 200 with a Content-Length whose body is the script's for a GET;
 * -1 if what is there is not that
 */

static int
raw_hdr_is(const uint8_t *p, const uint8_t *end, const char *name)
{
	size_t n = strlen(name), i;

	if ((size_t)(end - p) < n)
		return 0;

	for (i = 0; i < n; i++) {
		uint8_t c = p[i];

		if (c >= 'A' && c <= 'Z')
			c = (uint8_t)(c + ('a' - 'A'));
		if (c != (uint8_t)name[i])
			return 0;
	}

	return 1;
}

static int
raw_responses(void)
{
	const uint8_t *p = run.raw, *end = run.raw + run.raw_len, *h, *e;
	int count = 0;

	while (count < 2) {
		long cl = -1;

		/* the end of this answer's headers */
		for (e = p; e + 4 <= end; e++)
			if (!memcmp(e, "\r\n\r\n", 4))
				break;
		if (e + 4 > end)
			break;

		if (end - p < 12 || memcmp(p, "HTTP/1.1 200", 12))
			return -1;

		/* its Content-Length, at the start of one of its lines */
		for (h = p; h < e; h++)
			if (h[0] == '\n' &&
			    raw_hdr_is(h + 1, e, "content-length:")) {
				h += 1 + strlen("content-length:");
				while (h < e && *h == ' ')
					h++;
				cl = 0;
				while (h < e && *h >= '0' && *h <= '9' &&
				       cl < (long)sizeof(run.raw))
					cl = (cl * 10) + (*h++ - '0');
				break;
			}
		if (cl < 8 || cl >= (long)sizeof(run.raw))
			return -1;

		e += 4;
		if ((size_t)(end - e) < (size_t)cl)
			break;

		/* the script's answer to a GET starts with its stdin count */
		if (memcmp(e, "bytes=0\n", 8))
			return -1;

		count++;
		p = e + cl;
	}

	return count;
}

/*
 * --expect-continue: the POST's body, sent after the 100 Continue or after
 * CONTINUE_WAIT_MS without one
 */
static int
raw_send_body(struct lws *wsi)
{
	size_t bl = (size_t)CHUNKS * CHUNK, o;
	uint8_t *b;
	int r;

	if (run.body_sent)
		return 0;
	run.body_sent = 1;

	b = malloc(LWS_PRE + bl);
	if (!b)
		return -1;
	for (o = 0; o < CHUNKS; o++)
		memcpy(b + LWS_PRE + (o * CHUNK), &body[LWS_PRE], CHUNK);

	r = lws_write(wsi, b + LWS_PRE, bl, LWS_WRITE_RAW) != (int)bl;
	free(b);

	return r ? -1 : 0;
}

/*
 * --expect-continue: what the server sent, from the start of run.raw.
 * A 100 Continue ahead of the body is taken off it, and the body sent; then
 * the final answer must be a 200 with a Content-Length, whose body goes in
 * run.rx.  Returns 1 when the answer is whole, 0 for more, -1 if it is not
 * one we can take.
 */
static int
raw_continue_rx(struct lws *wsi)
{
	static const char cont[] = "HTTP/1.1 100 Continue\r\n\r\n";
	const uint8_t *p = run.raw, *end = run.raw + run.raw_len, *h, *e;
	long cl = -1;

	if (!run.body_sent && run.raw_len >= sizeof(cont) - 1 &&
	    !memcmp(run.raw, cont, sizeof(cont) - 1)) {
		run.got_continue = 1;
		run.raw_len -= sizeof(cont) - 1;
		memmove(run.raw, run.raw + sizeof(cont) - 1, run.raw_len);
		end = run.raw + run.raw_len;
		lwsl_user("%s: raw client: 100 Continue\n", __func__);
		if (raw_send_body(wsi))
			return -1;
	}

	for (e = p; e + 4 <= end; e++)
		if (!memcmp(e, "\r\n\r\n", 4))
			break;
	if (e + 4 > end)
		return 0;

	if (end - p < 12 || memcmp(p, "HTTP/1.1 200", 12))
		return -1;

	for (h = p; h < e; h++)
		if (h[0] == '\n' && raw_hdr_is(h + 1, e, "content-length:")) {
			h += 1 + strlen("content-length:");
			while (h < e && *h == ' ')
				h++;
			cl = 0;
			while (h < e && *h >= '0' && *h <= '9' &&
			       cl < (long)sizeof(run.rx))
				cl = (cl * 10) + (*h++ - '0');
			break;
		}
	if (cl < 0 || cl >= (long)sizeof(run.rx))
		return -1;

	e += 4;
	if ((size_t)(end - e) < (size_t)cl)
		return 0;

	memcpy(run.rx, e, (size_t)cl);
	run.rx[cl] = '\0';
	run.rx_len = (size_t)cl;

	return 1;
}

static int
callback_raw(struct lws *wsi, enum lws_callback_reasons reason,
	     void *user, void *in, size_t len)
{
	char buf[LWS_PRE + 256];
	int n;

	switch (reason) {

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_user("%s: raw client: connection error: %s\n", __func__,
			  in ? (const char *)in : "(null)");
		run_done();
		break;

	case LWS_CALLBACK_RAW_CONNECTED:
		if (tc->expect == EXPECT_CONTINUE) {
			/* the head alone: the body waits for the 100 */
			n = lws_snprintf(buf + LWS_PRE, sizeof(buf) - LWS_PRE,
					 "POST %s HTTP/1.1\r\nHost: %s\r\n"
					 "Content-Length: %u\r\n"
					 "Expect: 100-continue\r\n\r\n",
					 tc->path, server,
					 (unsigned int)(CHUNKS * CHUNK));
			if (lws_write(wsi, (uint8_t *)buf + LWS_PRE, (size_t)n,
				      LWS_WRITE_RAW) != n)
				return -1;
			lws_set_timer_usecs(wsi, CONTINUE_WAIT_MS *
						 LWS_US_PER_MS);
			break;
		}

		/* two bodyless GETs for the script, in one write */
		n = lws_snprintf(buf + LWS_PRE, sizeof(buf) - LWS_PRE,
				 "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n"
				 "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n",
				 tc->path, server, tc->path, server);
		if (lws_write(wsi, (uint8_t *)buf + LWS_PRE, (size_t)n,
			      LWS_WRITE_RAW) != n)
			return -1;
		break;

	case LWS_CALLBACK_RAW_RX:
		if (run.raw_len + len > sizeof(run.raw)) {
			lwsl_err("%s: raw client: too much rx\n", __func__);
			return -1;
		}
		memcpy(run.raw + run.raw_len, in, len);
		run.raw_len += len;

		if (tc->expect == EXPECT_CONTINUE) {
			n = raw_continue_rx(wsi);
			if (n < 0) {
				lwsl_err("%s: raw client: unexpected answer\n",
					 __func__);
				lwsl_hexdump_err(run.raw, run.raw_len);
				return -1;
			}
			if (!n)
				break;
			run.status = 200;
			run.completed = 1;
			run_done();

			return -1; /* done: close */
		}

		n = raw_responses();
		if (n < 0) {
			lwsl_err("%s: raw client: unexpected answer\n",
				 __func__);
			lwsl_hexdump_err(run.raw, run.raw_len);
			return -1;
		}
		run.responses = n;
		if (!n)
			break;

		/* the first answer is whole: the server may close after it */
		run.status = 200;
		run.completed = 1;
		if (n < 2)
			break;

		run_done();

		return -1; /* done: close */

	case LWS_CALLBACK_TIMER:
		/* no 100 Continue came in time: the body goes anyway */
		if (tc->expect == EXPECT_CONTINUE && !run.body_sent) {
			lwsl_user("%s: raw client: no 100 Continue in %dms\n",
				  __func__, CONTINUE_WAIT_MS);
			if (raw_send_body(wsi))
				return -1;
		}
		break;

	case LWS_CALLBACK_RAW_CLOSE:
		if (tc->expect != EXPECT_CONTINUE)
			lwsl_user("%s: raw client: closed after %d answers\n",
				  __func__, run.responses);
		run_done();
		break;

	default:
		break;
	}

	return 0;
}

/*
 * The cgi mount's protocol: lws_callback_http_dummy() does the work, we only
 * watch the cgis come and go on each connection, since a cgi spawned while
 * the connection's earlier one still runs is what --pipelined must not see.
 *
 * Being srv's first protocol, we are also told of every srv wsi's end,
 * the cgi's stdio pipes included: each must be bound to one of srv's own
 * protocols, or a callback looking up its per-vhost data by the wsi's
 * protocol, the usual way, finds none.
 */
static int
callback_srv(struct lws *wsi, enum lws_callback_reasons reason,
	     void *user, void *in, size_t len)
{
	struct pss_srv *pss = (struct pss_srv *)user;
	const struct lws_protocols *p;

	switch (reason) {
	case LWS_CALLBACK_WSI_DESTROY:
		p = lws_get_protocol(wsi);
		if (p && lws_vhost_name_to_protocol(lws_get_vhost(wsi),
						    p->name) != p) {
			lwsl_wsi_err(wsi, "bound to protocol %s, not srv's",
				     p->name);
			run.foreign_pcol++;
		}
		break;

	case LWS_CALLBACK_CGI_PROCESS_ATTACH:
		if (pss) {
			if (pss->cgi_live) {
				lwsl_wsi_err(wsi, "cgi spawned over a live one");
				run.cgi_overlap++;
			}
			pss->cgi_live++;
		}
		break;

	case LWS_CALLBACK_CGI_TERMINATED:
		if (pss && pss->cgi_live)
			pss->cgi_live--;
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

#if defined(LWS_WITH_JOSE)
/*
 * The interceptor on the CGI mount: passes everything, stamping the
 * header the script reports
 */
static int
callback_stamp(struct lws *wsi, enum lws_callback_reasons reason,
	       void *user, void *in, size_t len)
{
	if (reason == LWS_CALLBACK_HTTP_INTERCEPTOR_CHECK) {
		if (lws_http_add_onward_header(wsi, STAMP_HDR, STAMP_VAL))
			return 1;

		return 0;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}
#endif

static const struct lws_protocols protocols_srv[] = {
	{ "http", callback_srv, sizeof(struct pss_srv), 0, 0, NULL, 0 },
#if defined(LWS_WITH_JOSE)
	{ "stamp", callback_stamp, 0, 0, 0, NULL, 0 },
#endif
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocols protocols_cli[] = {
	{ "http", callback_cli, sizeof(struct pss), 0, 0, NULL, 0 },
	{ "raw", callback_raw, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

void sigint_handler(int sig)
{
	run_done();
}

/*
 * --abandon: does this process have any children left, running or waiting to
 * be collected?  WNOWAIT leaves a zombie for lws to collect: we only look.
 */
static int
children_left(void)
{
	siginfo_t si;

	memset(&si, 0, sizeof(si));
	if (waitid(P_ALL, 0, &si, WEXITED | WNOHANG | WNOWAIT))
		return errno != ECHILD;

	return 1; /* running ones, or si.si_pid waiting to be collected */
}

static void
sul_children_cb(lws_sorted_usec_list_t *sul)
{
	if (!children_left()) {
		lwsl_user("--- no children left ---\n");
		run.completed = 1;
		run_done();
		return;
	}

	lws_sul_schedule(context, 0, &sul_children, sul_children_cb,
			 100 * LWS_US_PER_MS);
}

/*
 * --abandon: walk away from ABANDONS lingering scripts in turn, every other
 * one ignoring SIGTERM, then give the server ABANDON_DRAIN_S to have no
 * children left
 */
static int
abandon_and_drain(struct lws_client_connect_info *i)
{
	int k;

	for (k = 0; k < ABANDONS; k++) {
		memset(&run, 0, sizeof(run));
		i->path = k & 1 ? "/linger-stubborn" : "/linger";

		lws_sul_schedule(context, 0, &sul_timeout, sul_timeout_cb,
				 20 * LWS_US_PER_SEC);
		if (!lws_client_connect_via_info(i)) {
			lwsl_err("client connect failed\n");
			return 1;
		}

		while (!run.done && lws_service(context, 0) >= 0)
			;

		if (run.status != 200) {
			lwsl_err("--- %s: status %d, wanted 200 ---\n",
				 i->path, run.status);
			return 1;
		}
	}

	memset(&run, 0, sizeof(run));
	run.us_start = lws_now_usecs();
	lws_sul_schedule(context, 0, &sul_timeout, sul_timeout_cb,
			 ABANDON_DRAIN_S * LWS_US_PER_SEC);
	lws_sul_schedule(context, 0, &sul_children, sul_children_cb,
			 100 * LWS_US_PER_MS);

	while (!run.done && lws_service(context, 0) >= 0)
		run.passes++;

	if (!run.completed) {
		lwsl_err("--- children left %ds after the last abandon ---\n",
			 ABANDON_DRAIN_S);
		return 1;
	}

	lwsl_user("--- all collected %dms after the last abandon ---\n",
		  (int)((run.us_end - run.us_start) / LWS_US_PER_MS));

	return 0;
}

/*
 * One client transaction against the cgi mount, in a context of its own
 * whose fds table has fd_limit places (0 = the process limit).  Returns
 * nonzero if the context or its vhosts could not be created.
 */

static int
run_one(struct lws_context_creation_info *info, unsigned int fd_limit)
{
	struct lws_client_connect_info i;
	struct lws_vhost *vh;
	int ret = 1;

	memset(&run, 0, sizeof(run));

	info->port = CONTEXT_PORT_NO_LISTEN;
	info->vhost_name = NULL;
	info->protocols = NULL;
	info->mounts = NULL;
	info->fd_limit_per_thread = fd_limit;

	context = lws_create_context(info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	/* server vhost serving the cgi script at / */

	info->port = port_tcp;
	info->vhost_name = "srv";
	info->protocols = protocols_srv;
	info->mounts = &mount;
	if (tc->h3) {
		/* an alpn naming h3 brings up a quic listener on the port */
		info->ssl_cert_filepath = cert;
		info->ssl_private_key_filepath = key;
		info->alpn = "h2,http/1.1,h3";
	}
#if defined(LWS_ROLE_H2)
	if (tc->h2)
		info->options |= LWS_SERVER_OPTION_H2_PRIOR_KNOWLEDGE;
#endif

	vh = lws_create_vhost(context, info);
#if defined(LWS_ROLE_H2)
	info->options &= ~(uint64_t)LWS_SERVER_OPTION_H2_PRIOR_KNOWLEDGE;
#endif
	info->ssl_cert_filepath = NULL;
	info->ssl_private_key_filepath = NULL;
	info->alpn = NULL;
	if (!vh) {
		lwsl_err("Failed to create server vhost\n");
		goto bail;
	}

	/* client vhost, no listener */

	info->port = CONTEXT_PORT_NO_LISTEN;
	info->vhost_name = "cli";
	info->protocols = protocols_cli;
	info->mounts = NULL;

	vh = lws_create_vhost(context, info);
	if (!vh) {
		lwsl_err("Failed to create client vhost\n");
		goto bail;
	}

	memset(&i, 0, sizeof(i));
	i.context = context;
	i.vhost = vh;
	i.address = server;
	i.port = port_tcp;
	i.path = tc->path;
	i.host = server;
	i.origin = server;
	i.method = tc->method;
	i.protocol = protocols_cli[0].name;
	if (tc->expect == EXPECT_PIPELINED || tc->expect == EXPECT_CONTINUE) {
		/*
		 * a raw client that pipelines its two requests itself, or
		 * that waits for the 100 Continue before sending its body
		 */
		i.method = "RAW";
		i.local_protocol_name = protocols_cli[1].name;
	}
#if defined(LWS_ROLE_H2)
	if (tc->h2)
		i.ssl_connection |= LCCSCF_H2_PRIOR_KNOWLEDGE;
	if (tc->starve) {
		i.ssl_connection |= LCCSCF_H2_MANUAL_RXFLOW;
		i.manual_initial_tx_credit = STARVE_WINDOW;
	}
#endif
	if (tc->h3) {
		i.alpn = "h3";
		i.ssl_connection |= LCCSCF_USE_SSL | LCCSCF_ALLOW_SELFSIGNED |
				    LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK;
		/* it must be decided on h3, not by a fallback to tcp */
		i.disable_h3_fallback = 1;
	}

	if (tc->expect == EXPECT_ABANDON) {
		ret = abandon_and_drain(&i);
		goto bail;
	}

	lws_sul_schedule(context, 0, &sul_timeout, sul_timeout_cb,
			 20 * LWS_US_PER_SEC);

	run.us_start = lws_now_usecs();

	if (!lws_client_connect_via_info(&i)) {
		lwsl_err("client connect failed\n");
		goto bail;
	}

	while (!run.done && lws_service(context, 0) >= 0)
		run.passes++;

	lwsl_user("--- %d service passes in %dms ---\n", run.passes,
		  (int)((run.us_end - run.us_start) / LWS_US_PER_MS));

	ret = run.passes > MAX_PASSES;
	if (ret)
		lwsl_err("--- the service loop spun ---\n");

bail:
	lws_sul_cancel(&sul_timeout);
	lws_sul_cancel(&sul_grant);
	lws_sul_cancel(&sul_children);
	lws_sul_cancel(&sul_wait);
	lws_context_destroy(context);
	context = NULL;

	if (run.foreign_pcol) {
		lwsl_err("--- %d srv wsi bound to another vhost's protocol ---\n",
			 run.foreign_pcol);
		ret = 1;
	}

	return ret;
}

int main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	unsigned int budget;
	int result = 1, a;
	const char *p;
	size_t n;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	if ((p = lws_cmdline_option(argc, argv, "-p")))
		port_tcp = atoi(p);
	if ((p = lws_cmdline_option(argc, argv, "--server")))
		server = p;
	cert = lws_cmdline_option(argc, argv, "--cert");
	key = lws_cmdline_option(argc, argv, "--key");

	/* the case is named by a --<name> switch, the whole of it */

	tc = &cases[0];
	for (a = 1; a < argc; a++)
		for (n = 1; n < LWS_ARRAY_SIZE(cases); n++)
			if (!strncmp(argv[a], "--", 2) &&
			    !strcmp(argv[a] + 2, cases[n].name))
				tc = &cases[n];

	signal(SIGINT, sigint_handler);

	lwsl_user("LWS API selftest: CGI (%s)\n", tc->name);

	if (tc->h3 && (!cert || !key)) {
		lwsl_err("--%s needs --cert and --key\n", tc->name);
		return 1;
	}

	/* deterministic body content */
	for (n = 0; n < CHUNK; n++)
		body[LWS_PRE + n] = (uint8_t)('A' + (n % 26));

	/*
	 * Pin the server read buffer size, so the body chunk boundary math
	 * above stays valid
	 */
	info.pt_serv_buf_size = SERV_BUF_SIZE;
	if (!strcmp(tc->path, "/slow"))
		info.timeout_secs = SLOW_CTX_TIMEOUT_S;
	info.options = LWS_SERVER_OPTION_EXPLICIT_VHOSTS;
	if (tc->h3)
		info.options |= LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;

	switch (tc->expect) {
	case EXPECT_BODY_COUNT:
	case EXPECT_CONTINUE:
	case EXPECT_BIG_BODY:
	case EXPECT_QUERY:
	case EXPECT_PIPELINED:
	case EXPECT_NOLEN:
		if (run_one(&info, info.fd_limit_per_thread) || !run.completed)
			goto done;

		if (run.status != 200) {
			lwsl_err("--- response status %d ---\n", run.status);
			goto done;
		}

		/* the script's own header came through, recoded or not */
		if ((tc->h3 || tc->expect == EXPECT_NOLEN) &&
		    strcmp(run.ctype, "text/plain")) {
			lwsl_err("--- content-type '%s', not the script's ---\n",
				 run.ctype);
			goto done;
		}

		switch (tc->expect) {
		case EXPECT_BODY_COUNT:
			if (check_body_count())
				goto done;
			break;
		case EXPECT_CONTINUE:
			if (check_body_count())
				goto done;
			if (!run.got_continue) {
				lwsl_err("--- no 100 Continue ---\n");
				goto done;
			}
			lwsl_user("--- 100 Continue, then the body ---\n");
			break;
		case EXPECT_BIG_BODY:
			if (run.rx_total != BIG_BODY || run.not_x) {
				lwsl_err("--- got %u bytes (%d wrong), "
					 "expected %u ---\n",
					 (unsigned int)run.rx_total, run.not_x,
					 (unsigned int)BIG_BODY);
				goto done;
			}
			break;
		case EXPECT_NOLEN:
			if (strcmp(run.rx, NOLEN_BODY)) {
				lwsl_err("--- rx '%s', not the script's ---\n",
					 run.rx);
				goto done;
			}
			break;
		case EXPECT_PIPELINED:
			if (run.cgi_overlap) {
				lwsl_err("--- %d cgi spawned over a running "
					 "one ---\n", run.cgi_overlap);
				goto done;
			}
			lwsl_user("--- %d whole answers, no cgi overlap ---\n",
				  run.responses);
			break;
		default:
			if (!strstr(run.rx, QUERY_SEEN)) {
				lwsl_err("--- script saw the wrong QUERY_STRING,"
					 " rx '%s' ---\n", run.rx);
				goto done;
			}
			break;
		}

		result = 0;
		goto done;

	case EXPECT_NO_ANSWER:
		/*
		 * The script is gone at once: so must the transaction be,
		 * well inside the mount's cgi timeout, with no response
		 */
		if (run_one(&info, info.fd_limit_per_thread))
			goto done;

		if (run.completed || run.status) {
			lwsl_err("--- a response (%d) with no cgi headers ---\n",
				 run.status);
			goto done;
		}

		if (run.us_end - run.us_start >
				(lws_usec_t)NO_ANSWER_MAX_S * LWS_US_PER_SEC) {
			lwsl_err("--- the transaction outlived its script ---\n");
			goto done;
		}

		result = 0;
		goto done;

	case EXPECT_ABANDON:
		result = run_one(&info, info.fd_limit_per_thread);
		goto done;

	case EXPECT_FD_BUDGET:
		break;
	}

	/*
	 * Take one place away from the fds table each time, until the cgi
	 * no longer gets its 200: that budget has room for the connection
	 * but not for all three of the cgi's stdio pipes, and must be told
	 * so with a 500
	 */

	for (budget = FD_BUDGET_START; budget > 1; budget--) {
		if (run_one(&info, budget) || !run.completed) {
			lwsl_err("--- budget %u: no answer ---\n", budget);
			goto done;
		}

		lwsl_user("--- budget %u: status %d ---\n", budget, run.status);

		if (run.status == 200)
			continue;

		if (budget == FD_BUDGET_START)
			lwsl_err("--- no room for the cgi at the start ---\n");
		else if (run.status != 500)
			lwsl_err("--- failed spawn answered %d, not 500 ---\n",
				 run.status);
		else
			result = 0;

		break;
	}

done:
	lwsl_user("Completed: %s\n", result ? "FAIL" : "PASS");

	return result;
}
