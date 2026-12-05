/*
 * lws-api-test-quic-frame-gate
 *
 * Written in 2010 - 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * Which packets a QUIC frame may come in is RFC 9000 12.4's Table 3: an
 * Initial or Handshake packet carries only PADDING, PING, ACK, CRYPTO and
 * QUIC's own CONNECTION_CLOSE, and another frame in one is a connection
 * error of type PROTOCOL_VIOLATION.  A frame of a type nobody knows is
 * FRAME_ENCODING_ERROR wherever it comes.
 *
 * We are a client that never does a handshake: from a udp socket of our own
 * we send the server Initials, each the first of a connection of its own,
 * protected as a client's are (lws_quic_seal_client_initial()), each
 * carrying one frame and PADDING.  The server's Initial keys come from our
 * DCID too (RFC 9001 5.2), so we can open what it sends back and find its
 * CONNECTION_CLOSE, and check its error code and the frame type it names.
 *
 *  - MAX_DATA, HANDSHAKE_DONE and NEW_TOKEN: closed, PROTOCOL_VIOLATION,
 *    naming the frame
 *
 *  - a frame type nobody knows: closed, FRAME_ENCODING_ERROR (it used to
 *    be PROTOCOL_VIOLATION in an Initial)
 *
 *  - a PING: not closed
 *
 * 0-RTT's own rules (no ACK, CRYPTO, HANDSHAKE_DONE, NEW_TOKEN,
 * PATH_RESPONSE or RETIRE_CONNECTION_ID; QUIC's CONNECTION_CLOSE and a
 * PATH_CHALLENGE allowed) need 0-RTT keys, from a resumed session, which
 * this test doesn't make.
 */

#include <libwebsockets.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define QFG_TIMEOUT_S		20
#define QFG_TICK_US		(5 * LWS_US_PER_MS)
/* how long a case waits for the server's CONNECTION_CLOSE, or its absence */
#define QFG_WAIT_US		(1500 * LWS_US_PER_MS)

#define QFG_DGRAM		1200
#define QFG_PN_OFFSET		26	/* 1 + 4 + 1 + 8 + 1 + 8 + 1 + 2 */
#define QFG_PN_LEN		4
#define QFG_TAG			16

#define ERR_FRAME_ENCODING	0x07
#define ERR_PROTOCOL_VIOLATION	0x0a
#define NOT_CLOSED		-1

static const struct qfg_case {
	const char	*name;
	uint8_t		frame[4];
	uint8_t		len;
	int		error;		/* the CONNECTION_CLOSE's, or NOT_CLOSED */
	uint8_t		frame_type;	/* the type it must name */
} cases[] = {
	{ "MAX_DATA",		{ 0x10, 0x44, 0x00 },	3,
				ERR_PROTOCOL_VIOLATION, 0x10 },
	{ "HANDSHAKE_DONE",	{ 0x1e },		1,
				ERR_PROTOCOL_VIOLATION, 0x1e },
	{ "NEW_TOKEN",		{ 0x07, 0x01, 0xaa },	3,
				ERR_PROTOCOL_VIOLATION, 0x07 },
	{ "an unknown type",	{ 0x1f },		1,
				ERR_FRAME_ENCODING, 0x1f },
	{ "PING",		{ 0x01 },		1,
				NOT_CLOSED, 0 },
};

static const uint8_t salt_v1[] = {
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
};

static const uint8_t scid[8] = { 'q', 'f', 'g', 's', 'c', 'i', 'd', '0' };

static struct lws_context *context;
static lws_sorted_usec_list_t sul_tick, sul_watchdog;
static struct sockaddr_in srv;
static lws_usec_t case_started;
static size_t current;
static int fd = -1, failed, done, got_error, got_frame_type, sent;

static void
dcid_for(size_t c, uint8_t *dcid)
{
	memcpy(dcid, "qfgdcid", 7);
	dcid[7] = (uint8_t)('0' + c);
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

/* one connection's first Initial, carrying the case's frame and PADDING */
static int
send_initial(size_t c)
{
	uint8_t pkt[QFG_DGRAM], *p = pkt, dcid[8];
	size_t plen = QFG_DGRAM - QFG_PN_OFFSET - QFG_PN_LEN - QFG_TAG;
	uint16_t length = (uint16_t)(QFG_PN_LEN + plen + QFG_TAG);
	int n;

	dcid_for(c, dcid);
	memset(pkt, 0, sizeof(pkt));
	*p++ = 0xc0;
	*p++ = 0; *p++ = 0; *p++ = 0; *p++ = 1;
	*p++ = sizeof(dcid);
	memcpy(p, dcid, sizeof(dcid));
	p += sizeof(dcid);
	*p++ = sizeof(scid);
	memcpy(p, scid, sizeof(scid));
	p += sizeof(scid);
	*p++ = 0;				/* no token */
	*p++ = (uint8_t)(0x40 | (length >> 8));
	*p++ = (uint8_t)length;
	p += QFG_PN_LEN;			/* packet number 0 */
	memcpy(p, cases[c].frame, cases[c].len);

	n = lws_quic_seal_client_initial(pkt, QFG_DGRAM - QFG_TAG,
					 QFG_PN_OFFSET, QFG_PN_LEN, 0, NULL, 0);
	if (n != QFG_DGRAM) {
		lwsl_err("%s: sealing failed\n", __func__);
		return 1;
	}

	if (sendto(fd, pkt, (size_t)n, 0, (struct sockaddr *)&srv,
		   sizeof(srv)) != n) {
		lwsl_err("%s: sendto failed\n", __func__);
		return 1;
	}

	return 0;
}

/* the server's Initial keys for the connection of case c */
static int
server_keys(size_t c, uint8_t *key, uint8_t *iv, uint8_t *hp)
{
	uint8_t initial[32], secret[32], dcid[8];
	int r;

	dcid_for(c, dcid);
	r = lws_genhkdf_extract(LWS_GENHMAC_TYPE_SHA256, salt_v1,
				sizeof(salt_v1), dcid, sizeof(dcid), initial) ||
	    lws_genhkdf_expand_label(LWS_GENHMAC_TYPE_SHA256, initial, 32,
				     "server in", NULL, 0, secret, 32) ||
	    lws_genhkdf_expand_label(LWS_GENHMAC_TYPE_SHA256, secret, 32,
				     "quic key", NULL, 0, key, 16) ||
	    lws_genhkdf_expand_label(LWS_GENHMAC_TYPE_SHA256, secret, 32,
				     "quic iv", NULL, 0, iv, 12) ||
	    lws_genhkdf_expand_label(LWS_GENHMAC_TYPE_SHA256, secret, 32,
				     "quic hp", NULL, 0, hp, 16);

	lws_explicit_bzero(initial, sizeof(initial));
	lws_explicit_bzero(secret, sizeof(secret));

	return r;
}

/* the frames of an opened Initial: a CONNECTION_CLOSE's code and type */
static void
frames(const uint8_t *p, size_t len)
{
	uint64_t t, v, count = 0, i;
	size_t pos = 0, n;

	while (pos < len) {
		n = varint(p + pos, len - pos, &t);
		if (!n)
			return;
		pos += n;

		switch (t) {
		case 0x00: /* PADDING */
		case 0x01: /* PING */
			break;
		case 0x02: /* ACK */
		case 0x03:
			/* largest, delay, range count, first range */
			for (i = 0; i < 4; i++) {
				n = varint(p + pos, len - pos, &v);
				if (!n)
					return;
				pos += n;
				if (i == 2)
					count = v;
			}
			/* a gap and a length each, and the ECN counts */
			for (i = 0; i < count * 2 + (t == 3 ? 3 : 0); i++) {
				n = varint(p + pos, len - pos, &v);
				if (!n)
					return;
				pos += n;
			}
			break;
		case 0x06: /* CRYPTO: offset, length, data */
			n = varint(p + pos, len - pos, &v);
			if (!n)
				return;
			pos += n;
			n = varint(p + pos, len - pos, &v);
			if (!n || v > len - pos - n)
				return;
			pos += n + (size_t)v;
			break;
		case 0x1c: /* CONNECTION_CLOSE: code, frame type */
			n = varint(p + pos, len - pos, &v);
			if (!n)
				return;
			pos += n;
			got_error = (int)v;
			n = varint(p + pos, len - pos, &v);
			if (!n)
				return;
			got_frame_type = (int)v;
			return;
		default:
			return;
		}
	}
}

/* takes header protection off a server Initial to us, and opens it */
static void
open_initial(uint8_t *d, size_t len)
{
	struct lws_gencrypto_keyelem el_hp, el_key;
	uint8_t key[16], iv[12], hp[16], mask[16], tag[16];
	size_t pos = 6, pn_offset, pn_len, ivl = sizeof(iv), plen, i;
	struct lws_genaes_ctx ctx;
	uint64_t v, length;
	int n, ok = 0;

	/* a v1 Initial, to our SCID */
	if (len < 7 || (d[0] & 0xf0) != 0xc0 || d[1] || d[2] || d[3] ||
	    d[4] != 1 || d[5] != sizeof(scid) || len < pos + sizeof(scid) + 1 ||
	    memcmp(d + pos, scid, sizeof(scid)))
		return;
	pos += sizeof(scid);
	pos += 1u + d[pos];			/* the server's SCID */
	if (pos >= len)
		return;
	n = (int)varint(d + pos, len - pos, &v);	/* its token */
	if (!n || v > len - pos - (size_t)n)
		return;
	pos += (size_t)n + (size_t)v;
	n = (int)varint(d + pos, len - pos, &length);
	if (!n)
		return;
	pn_offset = pos + (size_t)n;
	/* it reaches the sample, 4 past the packet number's start */
	if (length > len - pn_offset || length < 4 + 16 ||
	    server_keys(current, key, iv, hp))
		return;

	el_hp.buf = hp;
	el_hp.len = sizeof(hp);
	if (lws_genaes_create(&ctx, LWS_GAESO_ENC, LWS_GAESM_ECB, &el_hp,
			      LWS_GAESP_NO_PADDING, NULL))
		goto bail;
	n = lws_genaes_crypt(&ctx, &d[pn_offset + 4], 16, mask, NULL, NULL,
			     NULL, 0);
	lws_genaes_destroy(&ctx, NULL, 0);
	if (n)
		goto bail;

	/*
	 * The nonce is the IV xor the packet number.  The server's first
	 * packets are numbered from 0, so the truncated number is the number
	 */
	d[0] ^= mask[0] & 0x0f;
	pn_len = (size_t)(d[0] & 3) + 1;
	for (i = 0; i < pn_len; i++) {
		d[pn_offset + i] ^= mask[1 + i];
		iv[11 - (pn_len - 1 - i)] ^= d[pn_offset + i];
	}

	plen = (size_t)length - pn_len - 16;
	memcpy(tag, d + pn_offset + pn_len + plen, sizeof(tag));
	el_key.buf = key;
	el_key.len = sizeof(key);
	if (lws_genaes_create(&ctx, LWS_GAESO_DEC, LWS_GAESM_GCM, &el_key,
			      LWS_GAESP_NO_PADDING, NULL))
		goto bail;
	if (!lws_genaes_crypt(&ctx, d, pn_offset + pn_len, NULL, iv, tag, &ivl,
			      sizeof(tag)) &&
	    !lws_genaes_crypt(&ctx, d + pn_offset + pn_len, plen,
			      d + pn_offset + pn_len, iv, tag, &ivl,
			      sizeof(tag)))
		ok = 1;
	if (lws_genaes_destroy(&ctx, NULL, 0))
		ok = 0;

	if (ok)
		frames(d + pn_offset + pn_len, plen);

bail:
	lws_explicit_bzero(key, sizeof(key));
	lws_explicit_bzero(hp, sizeof(hp));
}

static void
next_case(void)
{
	const struct qfg_case *c = &cases[current];

	if (c->error == NOT_CLOSED) {
		if (got_error >= 0) {
			lwsl_err("FAIL: %s: closed with %#x\n", c->name,
				 got_error);
			failed = 1;
		} else
			lwsl_user("%s: not closed, as it should not be\n",
				  c->name);
	} else if (got_error != c->error || got_frame_type != c->frame_type) {
		lwsl_err("FAIL: %s: closed with %#x naming %#x, not %#x "
			 "naming %#x\n", c->name, got_error, got_frame_type,
			 c->error, c->frame_type);
		failed = 1;
	} else
		lwsl_user("%s: closed with %#x naming %#x\n", c->name,
			  got_error, got_frame_type);

	if (++current == LWS_ARRAY_SIZE(cases)) {
		done = 1;
		lws_cancel_service(context);
		return;
	}
	sent = 0;
}

static void
tick_cb(lws_sorted_usec_list_t *sul)
{
	uint8_t d[2048];
	ssize_t n;

	if (done)
		return;

	if (!sent) {
		got_error = got_frame_type = NOT_CLOSED;
		if (send_initial(current)) {
			failed = done = 1;
			lws_cancel_service(context);
			return;
		}
		sent = 1;
		case_started = lws_now_usecs();
	}

	while ((n = recv(fd, d, sizeof(d), 0)) > 0)
		if (got_error < 0)
			open_initial(d, (size_t)n);

	if (got_error >= 0 || lws_now_usecs() - case_started > QFG_WAIT_US)
		next_case();

	lws_sul_schedule(context, 0, &sul_tick, tick_cb, QFG_TICK_US);
}

static void
watchdog_cb(lws_sorted_usec_list_t *sul)
{
	lwsl_err("FAIL: timed out at case %u\n", (unsigned int)current);
	failed = done = 1;
	lws_cancel_service(context);
}

static const struct lws_protocols protocols[] = {
	{ "qfg", lws_callback_http_dummy, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static void
sigint_handler(int sig)
{
	done = failed = 1;
	lws_cancel_service(context);
}

int
main(int argc, const char **argv)
{
	struct lws_context_creation_info info;
	const char *p, *cert = NULL, *key = NULL;
	int port = 7690, result = 1;

	memset(&info, 0, sizeof info);
	lws_cmdline_option_handle_builtin(argc, argv, &info);

	if ((p = lws_cmdline_option(argc, argv, "-p")))
		port = atoi(p);
	cert = lws_cmdline_option(argc, argv, "--cert");
	key = lws_cmdline_option(argc, argv, "--key");
	if (!cert || !key) {
		lwsl_err("--cert and --key are required\n");
		return 1;
	}

	signal(SIGINT, sigint_handler);
	lwsl_user("LWS API selftest: which packets a QUIC frame may come in\n");

	info.options |= LWS_SERVER_OPTION_EXPLICIT_VHOSTS |
			LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT |
			LWS_SERVER_OPTION_CPD_BYPASS;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	/* the server: an alpn naming h3 brings up a quic listener too */
	info.port			= port;
	info.protocols			= protocols;
	info.ssl_cert_filepath		= cert;
	info.ssl_private_key_filepath	= key;
	info.alpn			= "h3";
	info.vhost_name			= "localhost";
	if (!lws_create_vhost(context, &info)) {
		lwsl_err("Failed to create the server vhost\n");
		goto bail;
	}

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0 || fcntl(fd, F_SETFL, O_NONBLOCK)) {
		lwsl_err("Failed to make the client's socket\n");
		goto bail;
	}
	memset(&srv, 0, sizeof(srv));
	srv.sin_family = AF_INET;
	srv.sin_port = htons((uint16_t)port);
	srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	lws_sul_schedule(context, 0, &sul_watchdog, watchdog_cb,
			 QFG_TIMEOUT_S * LWS_US_PER_SEC);
	lws_sul_schedule(context, 0, &sul_tick, tick_cb, QFG_TICK_US);

	while (!done && lws_service(context, 0) >= 0)
		;

	if (!failed)
		result = 0;

bail:
	lws_sul_cancel(&sul_tick);
	lws_sul_cancel(&sul_watchdog);
	if (fd >= 0)
		close(fd);
	lws_context_destroy(context);

	lwsl_user("Completed: %s\n", result ? "FAIL" : "PASS");

	return result;
}
