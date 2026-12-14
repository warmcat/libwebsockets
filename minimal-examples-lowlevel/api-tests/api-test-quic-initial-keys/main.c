/*
 * lws-api-test-quic-initial-keys
 *
 * Written in 2010 - 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * Which keys protect a connection's Initial packets, checked from outside.
 * Two lws ends that agree with each other can both be wrong, so an h3 server
 * and its client are in this process with a udp relay between them, and the
 * relay opens every Initial that passes, both ways, with keys it derives
 * itself from the RFCs' constants:
 *
 *  - an Initial's keys are made from the DCID of the client's first Initial,
 *    or once the client took a Retry, from the CID the server chose in it
 *    (RFC 9001 5.2), with the salt and the labels of the packet's version
 *    (RFC 9001 5.2, RFC 9369 3.3.1, 3.3.2)
 *
 *  - a Retry's integrity tag is made with the key and nonce of its version
 *    (RFC 9001 5.8, RFC 9369 3.3.3), over the DCID of the Initial it
 *    answers, and a Retry is in the version of that Initial (RFC 9369 4.1)
 *
 *  - a client takes only the first Retry (RFC 9000 17.2.5.2).  A ClientHello
 *    too big for one datagram, as one with a post-quantum key share is, is
 *    two or more Initials, and a stateless server answers each of them with
 *    a Retry of its own: the client's Initials after it are keyed from the
 *    first one's CID, never a later one's
 *
 *  - each end's Initial packet numbers only go up: a packet number is never
 *    used twice in a space (RFC 9000 12.3), and a client goes on with them
 *    after a Retry, under its new keys (RFC 9000 17.2.5.3)
 *
 * --retry: the server answers the client's first Initials with a Retry (run
 *	    with LWS_QUIC_FORCE_RETRY in the environment)
 *
 * --v2: both ends offer QUIC v2 (LWS_SERVER_OPTION_QUIC_LATEST_VERSION).  The
 *	 client starts in v1 and offers v2 in its transport parameters, the
 *	 server chooses v2 from its ClientHello (RFC 9368 compatible version
 *	 negotiation), so the server's Initials are in v2, and any the client
 *	 sends once it heard one.  Handshake packets are v2 both ways (RFC
 *	 9369 4.1).  Their keys come from TLS, which the relay doesn't have,
 *	 but the handshake only completes if both ends made them with v2's
 *	 labels.
 *
 * --v2 --fault-injection "wsi/quic_tp_chosen_original": the server's
 *	 transport parameters name v1 as the version it chose, though its
 *	 packets are in v2.  The client must refuse the connection (RFC 9368
 *	 4), and get no answer.
 *
 * Otherwise each Initial must open with the keys it should have, and the
 * client must get its answer over the connection.
 */

#include <libwebsockets.h>
#include <string.h>
#include <stdlib.h>
#include <signal.h>

#define QIK_TIMEOUT_S		20
#define QIK_MAX_DGRAM		1600

#define QIK_V1			0x00000001u
#define QIK_V2			0x6b3343cfu

/* a long header's type, as v1 numbers them */
enum {
	QIK_INITIAL,
	QIK_0RTT,
	QIK_HANDSHAKE,
	QIK_RETRY,
};

/* what each version protects its Initials and Retries with */
static const struct qik_ver {
	uint32_t	version;
	const char	*name;
	uint8_t		salt[20];
	const char	*l_key, *l_iv, *l_hp;
	uint8_t		retry_key[16];
	uint8_t		retry_nonce[12];
} vers[] = {
	{ QIK_V1, "v1",
	  /* RFC 9001 5.2 */
	  { 0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a },
	  "quic key", "quic iv", "quic hp",
	  /* RFC 9001 5.8 */
	  { 0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
	    0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e },
	  { 0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2,
	    0x23, 0x98, 0x25, 0xbb } },
	{ QIK_V2, "v2",
	  /* RFC 9369 3.3.1 */
	  { 0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
	    0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9 },
	  /* RFC 9369 3.3.2 */
	  "quicv2 key", "quicv2 iv", "quicv2 hp",
	  /* RFC 9369 3.3.3 */
	  { 0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2,
	    0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92 },
	  { 0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99,
	    0x90, 0xef, 0xb0, 0x4a } },
};

#define QIK_NVERS LWS_ARRAY_SIZE(vers)

struct qik_cid {
	uint8_t		len;
	uint8_t		id[20];
};

static struct lws_context *cx;
static lws_sorted_usec_list_t sul_watchdog;
static struct lws *relay_cli, *relay_srv;
static lws_sockaddr46 client_sa, server_sa;
static struct qik_cid odcid, key_dcid, retry_scid;
static uint32_t first_version;
static int port_srv = 7730, do_retry, do_v2, bad_chosen, have_odcid, timed_out,
	   completed, conn_error, fails,
	   retries_ok, retries_later, retries_bad, initials_bad, foreign, pn_reused;
/* the highest Initial packet number each end sent, and if it sent one yet */
static uint64_t initial_pn_top[2];
static int initial_pn_any[2];
/* Initials that opened, by direction (0 client, 1 server) and version */
static int initials[2][QIK_NVERS], initials_after_retry[2],
	   handshakes[2][QIK_NVERS];

static void
check(int ok, const char *what)
{
	if (ok)
		lwsl_user("  PASS: %s\n", what);
	else {
		lwsl_err("  FAIL: %s\n", what);
		fails++;
	}
}

static unsigned int
local_port(struct lws *wsi)
{
	lws_sockfd_type fd = lws_get_socket_fd(wsi);
	lws_sockaddr46 sa46;
	socklen_t sl = sizeof(sa46);

	if (fd == LWS_SOCK_INVALID)
		return 0;

	memset(&sa46, 0, sizeof(sa46));
	if (getsockname(fd, (struct sockaddr *)&sa46, &sl))
		return 0;

	return ntohs(sa46.sa4.sin_port);
}

static const struct qik_ver *
ver_find(uint32_t version, int *idx)
{
	size_t n;

	for (n = 0; n < QIK_NVERS; n++)
		if (vers[n].version == version) {
			*idx = (int)n;
			return &vers[n];
		}

	return NULL;
}

static size_t
varint(const uint8_t *p, size_t len, uint64_t *v)
{
	size_t n, i;

	if (!len)
		return 0;
	n = (size_t)1 << (p[0] >> 6);
	if (n > len)
		return 0;
	*v = p[0] & 0x3f;
	for (i = 1; i < n; i++)
		*v = (*v << 8) | p[i];

	return n;
}

/* ------------------------------------------------------- packet protection */

/*
 * Open one Initial in place: pkt is the whole packet, pn_offset where its
 * packet number is.  Its keys are the client's or the server's, made from
 * dcid with the version's salt and labels.  Returns 0 if it authenticated,
 * with its packet number in *ppn.
 */
static int
open_initial(const struct qik_ver *v, int from_server,
	     const struct qik_cid *dcid, uint8_t *pkt, size_t len,
	     size_t pn_offset, uint64_t *ppn)
{
	uint8_t initial[32], secret[32], key[16], iv[12], hp[16], mask[16],
		tag[16];
	struct lws_gencrypto_keyelem el_hp = { hp, sizeof(hp) },
				     el_key = { key, sizeof(key) };
	struct lws_genaes_ctx ctx;
	size_t ivl = sizeof(iv), pn_len, hdr_len;
	uint64_t pn = 0;
	int n, r = 1;

	/* the sample is 16 bytes from 4 past the packet number's start */
	if (len < pn_offset + 4 + 16)
		return 1;

	if (lws_genhkdf_extract(LWS_GENHMAC_TYPE_SHA256, v->salt,
				sizeof(v->salt), dcid->id, dcid->len,
				initial) ||
	    lws_genhkdf_expand_label(LWS_GENHMAC_TYPE_SHA256, initial, 32,
				     from_server ? "server in" : "client in",
				     NULL, 0, secret, 32) ||
	    lws_genhkdf_expand_label(LWS_GENHMAC_TYPE_SHA256, secret, 32,
				     v->l_key, NULL, 0, key, sizeof(key)) ||
	    lws_genhkdf_expand_label(LWS_GENHMAC_TYPE_SHA256, secret, 32,
				     v->l_iv, NULL, 0, iv, sizeof(iv)) ||
	    lws_genhkdf_expand_label(LWS_GENHMAC_TYPE_SHA256, secret, 32,
				     v->l_hp, NULL, 0, hp, sizeof(hp)))
		goto bail;

	if (lws_genaes_create(&ctx, LWS_GAESO_ENC, LWS_GAESM_ECB, &el_hp,
			      LWS_GAESP_NO_PADDING, NULL))
		goto bail;
	n = lws_genaes_crypt(&ctx, &pkt[pn_offset + 4], 16, mask, NULL, NULL,
			     NULL, 0);
	lws_genaes_destroy(&ctx, NULL, 0);
	if (n)
		goto bail;

	pkt[0] ^= mask[0] & 0x0f;
	pn_len = (size_t)(pkt[0] & 3) + 1;
	for (n = 0; n < (int)pn_len; n++) {
		pkt[pn_offset + (size_t)n] ^= mask[1 + n];
		pn = (pn << 8) | pkt[pn_offset + (size_t)n];
	}
	hdr_len = pn_offset + pn_len;
	if (len < hdr_len + sizeof(tag))
		goto bail;

	/*
	 * The nonce is the iv xor the packet number.  A connection's first
	 * Initials have packet numbers small enough that the truncated one
	 * is the whole of it.
	 */
	for (n = 0; n < 8; n++)
		iv[11 - n] ^= (uint8_t)(pn >> (n * 8));
	memcpy(tag, &pkt[len - sizeof(tag)], sizeof(tag));

	if (lws_genaes_create(&ctx, LWS_GAESO_DEC, LWS_GAESM_GCM, &el_key,
			      LWS_GAESP_NO_PADDING, NULL))
		goto bail;
	if (!lws_genaes_crypt(&ctx, pkt, hdr_len, NULL, iv, tag, &ivl,
			      sizeof(tag)) &&
	    !lws_genaes_crypt(&ctx, &pkt[hdr_len], len - hdr_len - sizeof(tag),
			      &pkt[hdr_len], iv, tag, &ivl, sizeof(tag)))
		r = 0;
	if (lws_genaes_destroy(&ctx, NULL, 0))
		r = 1;
	*ppn = pn;

bail:
	lws_explicit_bzero(initial, sizeof(initial));
	lws_explicit_bzero(secret, sizeof(secret));
	lws_explicit_bzero(key, sizeof(key));

	return r;
}

/*
 * A Retry's tag is AES-128-GCM with nothing to encrypt, over the DCID of
 * the Initial it answers and the Retry up to its tag (RFC 9001 5.8)
 */
static int
retry_tag_ok(const struct qik_ver *v, const struct qik_cid *answers,
	     const uint8_t *pkt, size_t len)
{
	struct lws_gencrypto_keyelem el = { (uint8_t *)v->retry_key,
					    sizeof(v->retry_key) };
	uint8_t pseudo[1 + 20 + QIK_MAX_DGRAM], nonce[12], tag[16];
	struct lws_genaes_ctx ctx;
	size_t ivl = sizeof(nonce), pl;

	if (len < 16 || len - 16 > QIK_MAX_DGRAM)
		return 0;

	pseudo[0] = answers->len;
	memcpy(pseudo + 1, answers->id, answers->len);
	memcpy(pseudo + 1 + answers->len, pkt, len - 16);
	pl = 1 + answers->len + len - 16;
	memcpy(nonce, v->retry_nonce, sizeof(nonce));

	if (lws_genaes_create(&ctx, LWS_GAESO_ENC, LWS_GAESM_GCM, &el,
			      LWS_GAESP_NO_PADDING, NULL))
		return 0;
	if (lws_genaes_crypt(&ctx, pseudo, pl, NULL, nonce, tag, &ivl, 16)) {
		lws_genaes_destroy(&ctx, NULL, 0);
		return 0;
	}
	if (lws_genaes_destroy(&ctx, tag, sizeof(tag)))
		return 0;

	return !memcmp(tag, pkt + len - 16, sizeof(tag));
}

/* ------------------------------------------------------------- relay */

static int
read_cid(const uint8_t *p, size_t len, size_t *pos, struct qik_cid *cid)
{
	size_t l;

	if (*pos >= len)
		return 1;

	l = p[*pos];
	if (l > sizeof(cid->id) || l > len - *pos - 1)
		return 1;

	cid->len = (uint8_t)l;
	memcpy(cid->id, p + *pos + 1, l);
	*pos += 1 + l;

	return 0;
}

/* each long header packet in a datagram, as it passes */
static void
relay_inspect(int from_server, const uint8_t *in, size_t len)
{
	static uint8_t pkt[QIK_MAX_DGRAM];
	const struct qik_ver *v;
	struct qik_cid dcid, scid;
	size_t pos, c, plen;
	uint64_t u, pn;
	int vi, type;

	while (len >= 7 && (in[0] & 0x80)) {
		v = ver_find(lws_ser_ru32be(in + 1), &vi);
		if (!v) {
			lwsl_err("  relay: a long header in version 0x%08x\n",
				 (unsigned int)lws_ser_ru32be(in + 1));
			foreign++;
			return;
		}

		/* RFC 9369 3.2: v2 numbers the types one on from v1 */
		type = (in[0] >> 4) & 3;
		if (v->version == QIK_V2)
			type = (type + 3) & 3;

		pos = 5;
		if (read_cid(in, len, &pos, &dcid) ||
		    read_cid(in, len, &pos, &scid))
			return;

		if (type == QIK_RETRY) {
			if (!from_server)
				return;
			/*
			 * It answers the client's first Initials, in their
			 * version.  The client takes the first one, and from
			 * then on its Initial keys come from the CID that one
			 * chose.  A later one answers another of the Initials
			 * the client sent before it heard, and is dropped.
			 */
			if (have_odcid && v->version == first_version &&
			    retry_tag_ok(v, &odcid, in, len)) {
				if (retry_scid.len) {
					lwsl_user("  relay: a later %s Retry, "
						  "for the client to drop\n",
						  v->name);
					retries_later++;
					return;
				}
				lwsl_user("  relay: a %s Retry, its tag is "
					  "the RFC's\n", v->name);
				retries_ok++;
				retry_scid = scid;
				key_dcid = scid;
			} else {
				lwsl_err("  relay: a %s Retry, not as the "
					 "RFC has it\n", v->name);
				retries_bad++;
			}
			return;
		}

		if (type == QIK_INITIAL) {
			c = varint(in + pos, len - pos, &u);
			if (!c || u > len - pos - c)
				return;
			pos += c + (size_t)u;
		}

		c = varint(in + pos, len - pos, &u);
		if (!c || u > len - pos - c)
			return;
		pos += c;
		plen = pos + (size_t)u;

		if (type == QIK_HANDSHAKE)
			handshakes[from_server][vi]++;

		if (type == QIK_INITIAL) {
			if (!from_server && !have_odcid) {
				odcid = dcid;
				key_dcid = dcid;
				first_version = v->version;
				have_odcid = 1;
			}

			memcpy(pkt, in, plen);
			if (have_odcid && !open_initial(v, from_server,
					&key_dcid, pkt, plen, pos, &pn)) {
				initials[from_server][vi]++;
				if (retry_scid.len)
					initials_after_retry[from_server]++;

				if (initial_pn_any[from_server] &&
				    pn <= initial_pn_top[from_server]) {
					lwsl_err("  relay: a %s Initial with "
						 "PN %llu, after PN %llu\n",
						 from_server ? "server" :
							       "client",
						 (unsigned long long)pn,
						 (unsigned long long)
						 initial_pn_top[from_server]);
					pn_reused++;
				} else
					initial_pn_top[from_server] = pn;
				initial_pn_any[from_server] = 1;
			} else {
				lwsl_err("  relay: a %s %s Initial did not "
					 "open with the keys it should have\n",
					 from_server ? "server" : "client",
					 v->name);
				initials_bad++;
			}
		}

		in += plen;
		len -= plen;
	}
}

static int
callback_relay(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	       void *in, size_t len)
{
	lws_sockfd_type fd;
	struct lws *to;
	lws_sockaddr46 *sa;

	(void)user;

	if (reason != LWS_CALLBACK_RAW_RX || !lws_get_udp(wsi) || !len ||
	    len > QIK_MAX_DGRAM)
		return 0;

	if (wsi == relay_cli) {
		client_sa = lws_get_udp(wsi)->sa46;
		relay_inspect(0, in, len);
		to = relay_srv;
		sa = &server_sa;
	} else if (wsi == relay_srv) {
		relay_inspect(1, in, len);
		to = relay_cli;
		sa = &client_sa;
	} else
		return 0;

	fd = lws_get_socket_fd(to);
	if (sa->sa4.sin_family && fd != LWS_SOCK_INVALID)
		(void)sendto(fd, (const char *)in, LWS_POSIX_LENGTH_CAST(len), 0,
			     sa46_sockaddr(sa), sa46_socklen(sa));

	return 0;
}

/* ------------------------------------------------------------- server */

static int
callback_srv(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	     void *in, size_t len)
{
	uint8_t buf[LWS_PRE + 256], *start = &buf[LWS_PRE], *p = start,
		*end = &buf[sizeof(buf) - 1];

	switch (reason) {
	case LWS_CALLBACK_HTTP:
		if (lws_add_http_common_headers(wsi, HTTP_STATUS_OK,
						"text/plain", 2, &p, end) ||
		    lws_finalize_write_http_header(wsi, start, &p, end))
			return 1;
		lws_callback_on_writable(wsi);
		return 0;

	case LWS_CALLBACK_HTTP_WRITEABLE:
		memcpy(start, "ok", 2);
		if (lws_write(wsi, start, 2, LWS_WRITE_HTTP_FINAL) < 0)
			return -1;
		return lws_http_transaction_completed(wsi) ? -1 : 0;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

/* ------------------------------------------------------------- client */

static int
callback_cli(struct lws *wsi, enum lws_callback_reasons reason, void *user,
	     void *in, size_t len)
{
	char buf[LWS_PRE + 256], *px = buf + LWS_PRE;
	int lenx = (int)sizeof(buf) - LWS_PRE;

	switch (reason) {
	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
		if (lws_http_client_read(wsi, &px, &lenx) < 0)
			return -1;
		return 0;

	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:
		completed = 1;
		lws_default_loop_exit(cx);
		break;

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		lwsl_notice("%s: connection error: %s\n", __func__,
			    in ? (const char *)in : "(null)");
		conn_error = 1;
		lws_default_loop_exit(cx);
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static const struct lws_protocols
	pcol_srv = { "qik-srv", callback_srv, 0, 0, 0, NULL, 0 },
	pcol_cli = { "qik-cli", callback_cli, 0, 0, 0, NULL, 0 },
	pcol_relay = { "qik-relay", callback_relay, 0, 0, 0, NULL, 0 };

static const struct lws_protocols
	*pp_srv[] = { &pcol_srv, NULL },
	*pp_cli[] = { &pcol_cli, &pcol_relay, NULL };

static void
watchdog_cb(lws_sorted_usec_list_t *sul)
{
	(void)sul;
	timed_out = 1;
	lws_default_loop_exit(cx);
}

static void
sigint_handler(int sig)
{
	(void)sig;
	lws_default_loop_exit(cx);
}

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	struct lws_client_connect_info i;
	const char *p, *cert, *key;
	struct lws_vhost *vh_cli;
	size_t n;

	lws_context_info_defaults(&info, NULL);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	if ((p = lws_cmdline_option(argc, argv, "-p")))
		port_srv = atoi(p);
	cert = lws_cmdline_option(argc, argv, "--cert");
	key = lws_cmdline_option(argc, argv, "--key");
	do_retry = !!lws_cmdline_option(argc, argv, "--retry");
	do_v2 = !!lws_cmdline_option(argc, argv, "--v2");
	p = lws_cmdline_option(argc, argv, "--fault-injection");
	bad_chosen = p && strstr(p, "quic_tp_chosen_original");
	if (!cert || !key || port_srv < 1 || port_srv > 65535) {
		lwsl_err("Usage: %s -p <port> --cert <cert> --key <key> "
			 "[--retry] [--v2]\n", argv[0]);
		return 1;
	}
	if (do_retry && !getenv("LWS_QUIC_FORCE_RETRY")) {
		lwsl_err("--retry needs LWS_QUIC_FORCE_RETRY in the "
			 "environment\n");
		return 1;
	}

	signal(SIGINT, sigint_handler);

	lwsl_user("LWS API selftest: QUIC Initial keys%s%s\n",
		  do_retry ? ", after a Retry" : "",
		  do_v2 ? ", moving to v2" : "");

	info.fd_limit_per_thread = 0;
	info.options = LWS_SERVER_OPTION_EXPLICIT_VHOSTS |
		       LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;
	if (do_v2)
		/* client and server offer v2 */
		info.options |= LWS_SERVER_OPTION_QUIC_LATEST_VERSION;
	cx = lws_create_context(&info);
	if (!cx) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	/* an alpn naming h3 has the vhost bring up a quic listener too */
	info.port			= port_srv;
	info.pprotocols			= pp_srv;
	info.vhost_name			= "localhost";
	info.ssl_cert_filepath		= cert;
	info.ssl_private_key_filepath	= key;
	info.alpn			= "h3";
	if (!lws_create_vhost(cx, &info)) {
		lwsl_err("Failed to create the server vhost\n");
		goto bail;
	}

	info.port			= CONTEXT_PORT_NO_LISTEN;
	info.pprotocols			= pp_cli;
	info.vhost_name			= "qik-cli";
	info.ssl_cert_filepath		= NULL;
	info.ssl_private_key_filepath	= NULL;
	info.alpn			= NULL;
	vh_cli = lws_create_vhost(cx, &info);
	if (!vh_cli) {
		lwsl_err("Failed to create the client vhost\n");
		goto bail;
	}

	/* the relay's two sockets, on ports the kernel picks */
	relay_cli = lws_create_adopt_udp(vh_cli, "127.0.0.1", 0, LWS_CAUDP_BIND,
					 "qik-relay", NULL, NULL, NULL, NULL,
					 NULL);
	relay_srv = lws_create_adopt_udp(vh_cli, "127.0.0.1", 0, LWS_CAUDP_BIND,
					 "qik-relay", NULL, NULL, NULL, NULL,
					 NULL);
	if (!relay_cli || !relay_srv || !local_port(relay_cli)) {
		lwsl_err("Failed to create the relay\n");
		goto bail;
	}
	memset(&server_sa, 0, sizeof(server_sa));
	if (lws_sa46_parse_numeric_address("127.0.0.1", &server_sa)) {
		lwsl_err("Failed to create the relay\n");
		goto bail;
	}
	sa46_sockport(&server_sa, htons((uint16_t)port_srv));

	lws_sul_schedule(cx, 0, &sul_watchdog, watchdog_cb,
			 QIK_TIMEOUT_S * LWS_US_PER_SEC);

	memset(&i, 0, sizeof(i));
	i.context		= cx;
	i.vhost			= vh_cli;
	i.address		= "127.0.0.1";
	i.port			= (int)local_port(relay_cli);
	i.host			= "localhost";
	i.origin		= "localhost";
	i.path			= "/";
	i.method		= "GET";
	i.alpn			= "h3";
	i.protocol		= "qik-cli";
	i.ssl_connection	= LCCSCF_USE_SSL | LCCSCF_ALLOW_SELFSIGNED |
				  LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK;
	/* this is about the quic connection, not a fallback to tcp */
	i.disable_h3_fallback	= 1;
	if (!lws_client_connect_via_info(&i)) {
		lwsl_err("The connection could not be started\n");
		goto bail;
	}

	while (lws_service(cx, 0) >= 0)
		;

bail:
	lws_sul_cancel(&sul_watchdog);
	lws_context_destroy(cx);

	for (n = 0; n < QIK_NVERS; n++)
		lwsl_user("%s: Initials client %d, server %d; Handshakes "
			  "client %d, server %d\n", vers[n].name,
			  initials[0][n], initials[1][n], handshakes[0][n],
			  handshakes[1][n]);

	check(!timed_out, "it completed in time");

	if (bad_chosen) {
		check(!completed && conn_error,
		      "the client refused a connection whose server named "
		      "another version than it chose");
		goto done;
	}

	check(completed, "the client got its answer");
	check(!initials_bad, "every Initial opened with the keys the RFCs "
			     "give it");
	check(!foreign, "nothing went in a version nobody offered");
	check(!pn_reused, "each end's Initial packet numbers only went up");
	check(first_version == QIK_V1, "the client started in v1");

	if (do_v2) {
		/*
		 * The server may answer Initials that came before it had the
		 * whole ClientHello in v1 (RFC 9369 4.1), but what it sends
		 * after is v2.  The client's Handshake packets show it moved:
		 * it may send no Initial after it heard, as the server's
		 * Handshake packets come with its Initial, and they end its
		 * Initials.
		 */
		check(initials[1][1] > 0, "the server's Initials went in v2");
		check(!handshakes[0][0] && !handshakes[1][0] &&
		      handshakes[0][1] > 0 && handshakes[1][1] > 0,
		      "Handshake packets went both ways, only in v2");
	} else {
		check(initials[0][0] > 0 && initials[1][0] > 0 &&
		      !initials[0][1] && !initials[1][1],
		      "Initials went both ways, only in v1");
		check(handshakes[0][0] > 0 && handshakes[1][0] > 0 &&
		      !handshakes[0][1] && !handshakes[1][1],
		      "Handshake packets went both ways, only in v1");
	}

	if (do_retry) {
		/* any later ones are checked by the client keeping its keys */
		check(retries_ok == 1 && !retries_bad,
		      "a Retry came, each with its tag made as RFC 9001 5.8 "
		      "has it");
		check(initials_after_retry[0] > 0 &&
		      initials_after_retry[1] > 0,
		      "Initials went both ways after it, with keys from the "
		      "CID it chose");
	} else
		check(!retries_ok && !retries_later && !retries_bad,
		      "no Retry came");

done:
	lwsl_user("Completed: %s\n", fails ? "FAIL" : "PASS");

	return !!fails;
}
