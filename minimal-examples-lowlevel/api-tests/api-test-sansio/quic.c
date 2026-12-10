/*
 * lws-api-test-sansio: quic over the datagram edge
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * An lws h3 client and an lws h3 server in one context, the network between
 * them this test's: each end's datagrams go through a transport
 * (lws_set_transport() on the server's udp listener, the transport of
 * lws_client_connect_info for the client), and arrive at the other end a
 * fixed latency later, by the test's clock (lws_service_set_now()).  Nothing
 * goes on a socket and nothing is polled.
 *
 * Each connection is recorded twice, once from each end, as a quic
 * transcript (transcripts/README.md, "QUIC transcripts"): every datagram
 * with its time and peer, and each packet in it opened, its header, its
 * packet number and its frames, with the secrets each end's tls gave it as
 * it got them.  The test opens the packets itself, from the secrets the
 * library's quic taps give it (lws_quic_set_taps(), in fault injection
 * builds) and the Initial keys it derives from the RFCs' constants, as a
 * packet analyser with a keylog would.
 *
 * The tls library's bytes differ every run, so what is checked against the
 * stored transcripts is everything but those: the protected datagrams, the
 * secrets and the data in CRYPTO frames are free, and everything else,
 * the times, the headers, the packet numbers, every other frame and the
 * CRYPTO frames' offsets and lengths, must be as recorded.  The context's
 * random is seeded from its creation, so the CIDs, the Retry token and the
 * stateless reset tokens are the same each run.  A transcript recorded with
 * another tls library is not checked.
 *
 * The cases:
 *
 *  quic-h3-get:   the client GETs /x over h3, the server answers 200
 *		   "sansio ok\n", and the client, kept warm 5s with nothing
 *		   joining it, closes the connection
 *
 *  quic-h3-retry: as quic-h3-get, on a vhost that validates every client's
 *		   address with a Retry first
 *
 *  quic-h3-v2:    as quic-h3-get, with both ends offering QUIC v2: the client
 *		   starts in v1, and the server moves the connection to v2
 *		   from its ClientHello (RFC 9368, RFC 9369)
 *
 *  quic-h3-key-update: as quic-h3-get, the server starting a key update
 *		   (RFC 9001 6) as it answers
 *
 *  quic-h3-idle:  as quic-h3-get, both ends advertising a 2s idle timeout,
 *		   which ends the connection silently before the client's
 *		   5s of keeping it warm do
 *
 *  quic-handshake-lost: the network loses all the server sends, so the
 *		   client's Initials go unanswered, it probes until its
 *		   connect times out, and the server's handshakes meet their
 *		   deadline, each 5s here
 *
 *  quic-h3-close-lost: as quic-h3-get, the server reaping the connection 2s
 *		   after its request, and the network losing its
 *		   CONNECTION_CLOSE: the client acks the GOAWAY that went
 *		   before it, and the server, closing for three PTOs after
 *		   (RFC 9000 10.2.1), answers with its CONNECTION_CLOSE again,
 *		   which ends the connection on the client without another
 *		   word from it (10.2.2)
 *
 *  quic-h3-reset: as quic-h3-close-lost, but the client's ack is held up a
 *		   second, past the server's closing: the server, which has
 *		   forgotten the connection by then, answers with a stateless
 *		   reset (10.3), which ends it on the client too
 *
 *  quic-h3-drain: as quic-h3-get, the network bringing the client's
 *		   CONNECTION_CLOSE twice: the server is draining when the
 *		   second comes, and answers nothing (10.2.2)
 *
 * An end that had its peer's CONNECTION_CLOSE, or a stateless reset, must
 * send nothing more.  A datagram with an Initial in it, from the server one
 * with an ack-eliciting Initial, must be 1200 bytes at least (RFC 9000 14.1).  A datagram coming to a client that has closed goes
 * nowhere, as it would to its closed socket.
 */

#include <libwebsockets.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "sansio-quic.h"

#if defined(LWS_ROLE_QUIC) && defined(LWS_ROLE_H3) && \
    defined(LWS_WITH_CLIENT) && defined(LWS_WITH_TLS) && \
    defined(LWS_WITH_QUIC_TAPS) && defined(LWS_WITH_SYS_FAULT_INJECTION) && \
    defined(LWS_WITH_GENCRYPTO)

#define QT_T0_US	((lws_usec_t)1000 * LWS_US_PER_SEC)
#define QT_T0_WALL	((time_t)1767225600) /* 2026-01-01 00:00:00 UTC */
/* the fault injection seed the context's random is made from */
#define QT_SEED		1
/* each datagram arrives this long after it was sent */
#define QT_LATENCY_US	((lws_usec_t)10 * LWS_US_PER_MS)
/* how long a case may run, by the test's clock */
#define QT_LIMIT_US	((lws_usec_t)300 * LWS_US_PER_SEC)

#define QT_DGRAM_MAX	1500
#define QT_INFLIGHT	64
/* every CID lws issues is 8 bytes: a short header's DCID is one */
#define QT_CID_LEN	8

#define QT_SRV_ADS	"192.0.2.1"
#define QT_SRV_PORT	443
#define QT_CLI_ADS	"192.0.2.2"
#define QT_CLI_PORT	50000

#define QT_V1		0x00000001u
#define QT_V2		0x6b3343cfu

#if defined(LWS_WITH_GNUTLS)
#define QT_TLS		"gnutls"
#elif defined(LWS_WITH_MBEDTLS)
#define QT_TLS		"mbedtls"
#elif defined(LWS_WITH_SCHANNEL)
#define QT_TLS		"schannel"
#elif defined(LWS_WITH_BORINGSSL)
#define QT_TLS		"boringssl"
#elif defined(LWS_WITH_AWSLC)
#define QT_TLS		"aws-lc"
#elif defined(LWS_WITH_WOLFSSL)
#define QT_TLS		"wolfssl"
#elif defined(LWS_WITH_OPENHITLS)
#define QT_TLS		"openhitls"
#else
#define QT_TLS		"openssl"
#endif

#if defined(LWS_WITH_GNUTLS)
/*
 * The groups and signature algorithms both ends offer, in the order the
 * transcripts were recorded with them.  Left to NORMAL, a gnutls built with
 * post-quantum support, or a system crypto policy, adds the hybrid ML-KEM
 * groups, and gnutls 3.8.10 on adds the ML-DSA signatures, either of which
 * grows the ClientHello and so its CRYPTO frame's length
 */
#define QT_PRIORITY	"NORMAL:-GROUP-ALL:+GROUP-SECP256R1:+GROUP-SECP384R1:" \
			"+GROUP-SECP521R1:+GROUP-X25519:+GROUP-X448:" \
			"+GROUP-FFDHE2048:+GROUP-FFDHE3072:+GROUP-FFDHE4096:" \
			"+GROUP-FFDHE6144:+GROUP-FFDHE8192:" \
			"-SIGN-ALL:+SIGN-RSA-SHA256:+SIGN-RSA-PSS-SHA256:" \
			"+SIGN-RSA-PSS-RSAE-SHA256:+SIGN-ECDSA-SECP256R1-SHA256:" \
			"+SIGN-EDDSA-ED25519:+SIGN-RSA-SHA384:" \
			"+SIGN-RSA-PSS-SHA384:+SIGN-RSA-PSS-RSAE-SHA384:" \
			"+SIGN-ECDSA-SECP384R1-SHA384:+SIGN-EDDSA-ED448:" \
			"+SIGN-RSA-SHA512:+SIGN-RSA-PSS-SHA512:" \
			"+SIGN-RSA-PSS-RSAE-SHA512:+SIGN-ECDSA-SECP521R1-SHA512:" \
			"+SIGN-RSA-SHA1:+SIGN-ECDSA-SHA1"
#endif

/* a long header's type, as v1 numbers them */
enum {
	QT_LH_INITIAL,
	QT_LH_0RTT,
	QT_LH_HANDSHAKE,
	QT_LH_RETRY,
};

/* the packet number spaces, and the levels of packets */
enum {
	QT_SP_INITIAL,
	QT_SP_HANDSHAKE,
	QT_SP_APP,
	QT_SPACES
};

/* what each version derives its Initial and packet keys with */
static const struct qt_ver {
	uint32_t	version;
	uint8_t		salt[20];
	const char	*l_key, *l_iv, *l_hp, *l_ku;
} vers[] = {
	{ QT_V1,
	  /* RFC 9001 5.2 */
	  { 0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a },
	  "quic key", "quic iv", "quic hp", "quic ku" },
	{ QT_V2,
	  /* RFC 9369 3.3.1, 3.3.2 */
	  { 0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
	    0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9 },
	  "quicv2 key", "quicv2 iv", "quicv2 hp", "quicv2 ku" },
};

/* a case */
struct qt_spec {
	const char	*name;
	uint64_t	cx_options;	/* the context's, for both ends */
	uint64_t	srv_options;	/* the server vhost's */
	uint32_t	idle_ms;	/* both vhosts', 0 for the default */
	unsigned int	timeout_secs;	/* the server's handshake deadline and
					 * the client's connect's, 0 for the
					 * defaults */
	uint8_t		key_update;	/* the server starts one as it answers */
	uint8_t		lose_srv;	/* the network loses all it sends, and
					 * the client never gets an answer */
	uint8_t		lose_srv_close;	/* the network loses its first
					 * CONNECTION_CLOSE, and the client
					 * must have it again, or be reset */
	uint8_t		dup_cli_close;	/* the network brings the client's
					 * CONNECTION_CLOSE twice */
	unsigned int	late_cli_ms;	/* what the client sends after the
					 * loss comes this much later */
	unsigned int	keepalive_secs;	/* the server vhost's, 0 for the
					 * default */
	uint8_t		split_hello;	/* the server's ServerHello goes in
					 * several Initials, as one too long
					 * for a packet does */
};

/* a traffic secret, as the taps gave it */
struct qt_secret {
	uint8_t			s[48];
	uint8_t			len;	/* 0: not had it yet */
	enum lws_tls_quic_aead	aead;
};

/* one end's transcript, as it is made */
struct qtr {
	char		*js;
	size_t		len, size;
	int		steps;
	int		fails;
	int		has_close;	/* a CONNECTION_CLOSE was rendered */
	int		has_reset;	/* a stateless reset was */
	int		eliciting;	/* the last packet was ack-eliciting */
	int		initial;	/* an Initial packet was rendered */
	int		initial_ae;	/* an ack-eliciting one was */
};

/*
 * One end of the connection: the server (its udp listener) or the client.
 * Each direction's packets are opened with what the end sending them knows:
 * dir 0 is what the client sends, 1 what the server sends.
 */
struct qt_end {
	const char	*name;		/* "server" or "client" */
	lws_sockaddr46	self;
	int		fd;		/* its place in the poll set */
	struct lws	*conn;		/* the wsi its connection is on now */
	int		live;		/* its connection is still there */
	int		got_close;	/* it had its peer's CONNECTION_CLOSE */
	struct qtr	tr;
};

struct qt_dgram {
	lws_usec_t	at;		/* when it arrives */
	struct qt_end	*to;
	uint8_t		buf[QT_DGRAM_MAX];
	size_t		len;
	char		*packets;	/* its packets, as the transcript has
					 * them, for the end it arrives at */
	int		reset;		/* it is a stateless reset */
	int		has_close;	/* it has a CONNECTION_CLOSE */
};

static struct {
	const struct qt_spec	*spec;
	struct lws_context	*cx;
	struct lws_vhost	*vh_srv, *vh_cli;
	struct lws		*listener;
	struct qt_end		srv, cli;
	lws_usec_t		now;

	struct qt_dgram		*inflight[QT_INFLIGHT];
	int			ninflight;
	unsigned int		nsent;		/* datagrams either end sent,
						 * the ones the network lost
						 * too */

	/* what opens each direction's packets */
	const struct qt_ver	*ver;		/* the last long header's,
						 * which 1-RTT goes on in */
	uint8_t			ikey_cid[20];	/* the CID their keys come */
	uint8_t			ikey_cid_len;	/* from, 0 until the first */
	struct qt_secret	hs[2], app[2];
	unsigned int		key_updates[2];
	uint64_t		largest_pn[2][QT_SPACES];
	int			any_pn[2][QT_SPACES];

	size_t			body_len;	/* what the client got */
	char			body_buf[64];
	/*
	 * The stateless reset tokens the server gave, in its transport
	 * parameters, which come in its EncryptedExtensions, the start of its
	 * Handshake CRYPTO data, and in NEW_CONNECTION_ID frames
	 */
	uint8_t			srv_hs[4096];
	size_t			srv_hs_len;
	uint8_t			tokens[16][16];
	int			ntokens;

	int			cli_reset;	/* one reached the client */
	int			close_lost;	/* the server's first
						 * CONNECTION_CLOSE was */
	int			completed;
	int			conn_error;	/* the client's connect failed */
	int			errors;
} q;

/* -------------------------------------------------------------- transcript */

static void
qtr_append(struct qtr *t, const char *fmt, ...) LWS_FORMAT(2);

static void
qtr_append(struct qtr *t, const char *fmt, ...)
{
	va_list ap;
	size_t n;
	char *p;
	int m;

	if (t->fails)
		return;

	for (n = 0; n < 2; n++) {
		va_start(ap, fmt);
		m = vsnprintf(t->js ? t->js + t->len : NULL,
			      t->js ? t->size - t->len : 0, fmt, ap);
		va_end(ap);
		if (m < 0)
			goto oom;
		if (t->js && t->len + (size_t)m < t->size) {
			t->len += (size_t)m;
			return;
		}
		p = realloc(t->js, t->size + (size_t)m + 16384);
		if (!p)
			goto oom;
		t->js = p;
		t->size += (size_t)m + 16384;
	}

oom:
	lwsl_err("quic transcript: OOM\n");
	t->fails++;
}

static void
qtr_hex(struct qtr *t, const uint8_t *buf, size_t len)
{
	size_t n;

	for (n = 0; n < len; n++)
		qtr_append(t, "%02x", buf[n]);
}

/* an address as the transcript has it, a.b.c.d:port */
static void
qt_ads(const lws_sockaddr46 *sa46, char *buf, size_t len)
{
	char a[64];

	if (lws_sa46_write_numeric_address((lws_sockaddr46 *)sa46, a,
					   sizeof(a)) < 0)
		lws_strncpy(a, "?", sizeof(a));
	lws_snprintf(buf, len, "%s:%u", a,
		     (unsigned int)ntohs(sa46->sa4.sin_port));
}

static void
qtr_begin(struct qt_end *e, const char *cs, const struct qt_end *peer)
{
	char self[80], other[80];

	memset(&e->tr, 0, sizeof(e->tr));
	qt_ads(&e->self, self, sizeof(self));
	qt_ads(&peer->self, other, sizeof(other));

	qtr_append(&e->tr, "{\n \"format\": \"lws-quic-transcript/1\",\n"
		   " \"case\": \"%s-%s\",\n \"side\": \"%s\",\n"
		   " \"t0_us\": %lld,\n \"t0_wall\": %lld,\n"
		   " \"seed\": %d,\n \"tls\": \"%s\",\n"
		   " \"local\": \"%s\",\n \"peer\": \"%s\",\n"
		   " \"latency_us\": %lld,\n \"steps\": [",
		   cs, e->name, e->name, (long long)QT_T0_US,
		   (long long)QT_T0_WALL, QT_SEED, QT_TLS, self, other,
		   (long long)QT_LATENCY_US);
}

/* a step starts: its time and kind */
static void
qtr_step(struct qt_end *e, const char *kind)
{
	qtr_append(&e->tr, "%s\n  {\"t\": %lld, \"%s\": ",
		   e->tr.steps++ ? "," : "",
		   (long long)(q.now - QT_T0_US), kind);
}


/* ------------------------------------------------------- packet protection */

/* the keys one secret makes, for one direction of one level */
struct qt_keys {
	uint8_t		key[32], iv[12], hp[32];
	size_t		kl;
};

static const struct qt_ver *
qt_ver_find(uint32_t version)
{
	size_t n;

	for (n = 0; n < LWS_ARRAY_SIZE(vers); n++)
		if (vers[n].version == version)
			return &vers[n];

	return NULL;
}

/*
 * The keys of a traffic secret (RFC 9001 5.1), with the version's labels,
 * the AEAD's key and iv moved on key_updates times (RFC 9001 6.1); the hp
 * key is always the first secret's.  Only the AES-GCM suites, whose header
 * protection is AES too.
 */
static int
qt_keys_make(const struct qt_ver *v, const uint8_t *secret, size_t secret_len,
	     enum lws_tls_quic_aead aead, unsigned int key_updates,
	     struct qt_keys *k)
{
	enum lws_genhmac_types ht;
	uint8_t s[48], ns[48];
	int r = 1;

	switch (aead) {
	case LWS_TLS_QUIC_AEAD_AES_128_GCM:
		k->kl = 16;
		break;
	case LWS_TLS_QUIC_AEAD_AES_256_GCM:
		k->kl = 32;
		break;
	default:
		lwsl_err("quic: the recorder opens only AES-GCM packets\n");
		return 1;
	}

	if (secret_len == 32)
		ht = LWS_GENHMAC_TYPE_SHA256;
	else if (secret_len == 48)
		ht = LWS_GENHMAC_TYPE_SHA384;
	else
		return 1;

	memcpy(s, secret, secret_len);
	if (lws_genhkdf_expand_label(ht, s, secret_len, v->l_hp, NULL, 0,
				     k->hp, k->kl))
		goto bail;
	while (key_updates--) {
		if (lws_genhkdf_expand_label(ht, s, secret_len, v->l_ku, NULL,
					     0, ns, secret_len))
			goto bail;
		memcpy(s, ns, secret_len);
	}
	if (!lws_genhkdf_expand_label(ht, s, secret_len, v->l_key, NULL, 0,
				      k->key, k->kl) &&
	    !lws_genhkdf_expand_label(ht, s, secret_len, v->l_iv, NULL, 0,
				      k->iv, sizeof(k->iv)))
		r = 0;

bail:
	lws_explicit_bzero(s, sizeof(s));
	lws_explicit_bzero(ns, sizeof(ns));

	return r;
}

/* an Initial's keys, the client's or the server's, from the CID (RFC 9001 5.2) */
static int
qt_keys_initial(const struct qt_ver *v, int from_server, struct qt_keys *k)
{
	uint8_t initial[32], secret[32];
	int r = 1;

	if (!lws_genhkdf_extract(LWS_GENHMAC_TYPE_SHA256, v->salt,
				 sizeof(v->salt), q.ikey_cid, q.ikey_cid_len,
				 initial) &&
	    !lws_genhkdf_expand_label(LWS_GENHMAC_TYPE_SHA256, initial, 32,
				      from_server ? "server in" : "client in",
				      NULL, 0, secret, 32))
		r = qt_keys_make(v, secret, 32, LWS_TLS_QUIC_AEAD_AES_128_GCM,
				 0, k);

	lws_explicit_bzero(initial, sizeof(initial));
	lws_explicit_bzero(secret, sizeof(secret));

	return r;
}

/*
 * Take the header protection off pkt in place: its first byte, and its
 * packet number at pn_offset, whose truncated value and length are
 * returned
 */
static int
qt_unprotect(const struct qt_keys *k, uint8_t *pkt, size_t len,
	     size_t pn_offset, uint64_t *tpn, size_t *pn_len)
{
	struct lws_gencrypto_keyelem el = { (uint8_t *)k->hp, (uint32_t)k->kl };
	struct lws_genaes_ctx ctx;
	uint8_t mask[16];
	size_t n;
	int m;

	/* the sample is 16 bytes from 4 past the packet number's start */
	if (len < pn_offset + 4 + 16)
		return 1;

	if (lws_genaes_create(&ctx, LWS_GAESO_ENC, LWS_GAESM_ECB, &el,
			      LWS_GAESP_NO_PADDING, NULL))
		return 1;
	m = lws_genaes_crypt(&ctx, &pkt[pn_offset + 4], 16, mask, NULL, NULL,
			     NULL, 0);
	lws_genaes_destroy(&ctx, NULL, 0);
	if (m)
		return 1;

	pkt[0] ^= mask[0] & ((pkt[0] & 0x80) ? 0x0f : 0x1f);
	*pn_len = (size_t)(pkt[0] & 3) + 1;
	*tpn = 0;
	for (n = 0; n < *pn_len; n++) {
		pkt[pn_offset + n] ^= mask[1 + n];
		*tpn = (*tpn << 8) | pkt[pn_offset + n];
	}

	return 0;
}

/*
 * Open the payload after the unprotected header of hdr_len, the AEAD tag
 * ending the packet, into out: 0 if it authenticated
 */
static int
qt_decrypt(const struct qt_keys *k, const uint8_t *pkt, size_t hdr_len,
	   size_t len, uint64_t pn, uint8_t *out)
{
	struct lws_gencrypto_keyelem el = { (uint8_t *)k->key, (uint32_t)k->kl };
	uint8_t iv[12], tag[16];
	struct lws_genaes_ctx ctx;
	size_t ivl = sizeof(iv);
	int n, r = 1;

	if (len < hdr_len + sizeof(tag))
		return 1;

	memcpy(iv, k->iv, sizeof(iv));
	for (n = 0; n < 8; n++)
		iv[11 - n] ^= (uint8_t)(pn >> (n * 8));
	memcpy(tag, &pkt[len - sizeof(tag)], sizeof(tag));

	if (lws_genaes_create(&ctx, LWS_GAESO_DEC, LWS_GAESM_GCM, &el,
			      LWS_GAESP_NO_PADDING, NULL))
		return 1;
	if (!lws_genaes_crypt(&ctx, pkt, hdr_len, NULL, iv, tag, &ivl,
			      sizeof(tag)) &&
	    !lws_genaes_crypt(&ctx, &pkt[hdr_len], len - hdr_len - sizeof(tag),
			      out, iv, tag, &ivl, sizeof(tag)))
		r = 0;
	if (lws_genaes_destroy(&ctx, NULL, 0))
		r = 1;

	return r;
}

/* the whole packet number nearest the next one expected (RFC 9000 A.3) */
static uint64_t
qt_pn_expand(int dir, int space, uint64_t tpn, size_t pn_len)
{
	uint64_t expected = q.any_pn[dir][space] ?
				q.largest_pn[dir][space] + 1 : 0,
		 win = (uint64_t)1 << (pn_len * 8), hwin = win / 2,
		 cand = (expected & ~(win - 1)) | tpn;

	if (cand + hwin <= expected && cand < ((uint64_t)1 << 62) - win)
		return cand + win;
	if (cand > expected + hwin && cand >= win)
		return cand - win;

	return cand;
}

/* ------------------------------------------------------------------ frames */

static size_t
qt_varint(const uint8_t *p, const uint8_t *end, uint64_t *v)
{
	size_t n, l;

	if (p >= end)
		return 0;
	l = (size_t)1 << (*p >> 6);
	if ((size_t)(end - p) < l)
		return 0;
	*v = *p & 0x3f;
	for (n = 1; n < l; n++)
		*v = (*v << 8) | p[n];

	return l;
}

/* skip count varints at *p; 0 if they run past end */
static int
qt_skip_varints(const uint8_t **p, const uint8_t *end, int count)
{
	uint64_t v;
	size_t l;

	while (count--) {
		l = qt_varint(*p, end, &v);
		if (!l)
			return 0;
		*p += l;
	}

	return 1;
}

/* skip a varint length, and that many bytes after it */
static int
qt_skip_counted(const uint8_t **p, const uint8_t *end)
{
	uint64_t v;
	size_t l = qt_varint(*p, end, &v);

	if (!l || v > (uint64_t)(end - *p) - l)
		return 0;
	*p += l + (size_t)v;

	return 1;
}

/*
 * The frames of a payload, each one a hex string, a run of PADDING as one:
 * RFC 9000 19, and DATAGRAM (RFC 9221).  -1 for a frame this doesn't know,
 * or one running past the payload.
 */
static int
qt_frames(int dir, struct qtr *t, const uint8_t *pl, size_t len)
{
	const uint8_t *p = pl, *end = pl + len, *f;
	uint64_t type, count;
	size_t l;
	int ok;

	qtr_append(t, "[");
	while (p < end) {
		f = p;
		l = qt_varint(p, end, &type);
		if (!l)
			return -1;
		p += l;

		switch (type) {
		case 0x00: /* PADDING: the run */
			while (p < end && !*p)
				p++;
			ok = 1;
			break;
		case 0x01: /* PING */
		case 0x1e: /* HANDSHAKE_DONE */
			ok = 1;
			break;
		case 0x02: /* ACK */
		case 0x03:
			ok = qt_skip_varints(&p, end, 2);
			if (!ok)
				break;
			l = qt_varint(p, end, &count);
			if (!l || count > 512) {
				ok = 0;
				break;
			}
			p += l;
			ok = qt_skip_varints(&p, end, 1 + 2 * (int)count);
			if (ok && type == 0x03) /* ECN counts */
				ok = qt_skip_varints(&p, end, 3);
			break;
		case 0x04: /* RESET_STREAM */
			ok = qt_skip_varints(&p, end, 3);
			break;
		case 0x05: /* STOP_SENDING */
		case 0x11: /* MAX_STREAM_DATA */
		case 0x15: /* STREAM_DATA_BLOCKED */
			ok = qt_skip_varints(&p, end, 2);
			break;
		case 0x06: /* CRYPTO */
			ok = qt_skip_varints(&p, end, 1) &&
			     qt_skip_counted(&p, end);
			break;
		case 0x07: /* NEW_TOKEN */
			ok = qt_skip_counted(&p, end);
			break;
		case 0x10: /* MAX_DATA */
		case 0x12: /* MAX_STREAMS */
		case 0x13:
		case 0x14: /* DATA_BLOCKED */
		case 0x16: /* STREAMS_BLOCKED */
		case 0x17:
		case 0x19: /* RETIRE_CONNECTION_ID */
			ok = qt_skip_varints(&p, end, 1);
			break;
		case 0x18: /* NEW_CONNECTION_ID */
			ok = qt_skip_varints(&p, end, 2) && p < end &&
			     *p >= 1 && *p <= 20 &&
			     (size_t)(end - p) >= 1u + *p + 16u;
			if (ok) {
				p += 1 + *p + 16;
				/* its stateless reset token ends it */
				if (dir && q.ntokens < (int)LWS_ARRAY_SIZE(q.tokens))
					memcpy(q.tokens[q.ntokens++], p - 16, 16);
			}
			break;
		case 0x1a: /* PATH_CHALLENGE */
		case 0x1b: /* PATH_RESPONSE */
			ok = end - p >= 8;
			if (ok)
				p += 8;
			break;
		case 0x1c: /* CONNECTION_CLOSE */
			ok = qt_skip_varints(&p, end, 2) &&
			     qt_skip_counted(&p, end);
			t->has_close = 1;
			break;
		case 0x1d: /* CONNECTION_CLOSE, the application's */
			ok = qt_skip_varints(&p, end, 1) &&
			     qt_skip_counted(&p, end);
			t->has_close = 1;
			break;
		case 0x30: /* DATAGRAM, to the end of the payload */
			p = end;
			ok = 1;
			break;
		case 0x31: /* DATAGRAM, with its length */
			ok = qt_skip_counted(&p, end);
			break;
		default:
			if (type >= 0x08 && type <= 0x0f) { /* STREAM */
				ok = qt_skip_varints(&p, end, 1);
				if (ok && (type & 4)) /* OFF */
					ok = qt_skip_varints(&p, end, 1);
				if (!ok)
					break;
				if (type & 2) /* LEN */
					ok = qt_skip_counted(&p, end);
				else
					p = end;
				break;
			}
			lwsl_err("quic: a frame of type 0x%llx the recorder "
				 "doesn't know\n", (unsigned long long)type);
			return -1;
		}

		if (!ok) {
			lwsl_err("quic: a frame of type 0x%llx runs past its "
				 "packet\n", (unsigned long long)type);
			return -1;
		}

		/* all but PADDING, ACK and CONNECTION_CLOSE (RFC 9002 2) */
		if (type == 0x01 || (type > 0x03 && type != 0x1c && type != 0x1d))
			t->eliciting = 1;

		qtr_append(t, "%s\"", f == pl ? "" : ", ");
		qtr_hex(t, f, (size_t)(p - f));
		qtr_append(t, "\"");
	}
	qtr_append(t, "]");

	return 0;
}

/* ----------------------------------------------------------------- packets */

static const char * const levels[] = { "initial", "handshake", "1rtt" };

/*
 * The server's stateless_reset_token transport parameter (RFC 9000 18.2),
 * from its EncryptedExtensions, the first of its Handshake CRYPTO data.
 * Returns 0 and the token, or nonzero if it has not come or gave none.
 */
static int
qt_tp_reset_token(uint8_t *token)
{
	const uint8_t *b = q.srv_hs, *end, *x;
	uint64_t id, l;
	size_t n, el;

	/* EncryptedExtensions (8), its length, its extensions' length */
	if (q.srv_hs_len < 6 || b[0] != 8)
		return 1;
	n = 4 + ((size_t)b[1] << 16 | (size_t)b[2] << 8 | b[3]);
	if (n > q.srv_hs_len)
		return 1;
	end = b + n;
	b += 6;

	while (end - b >= 4) {
		el = (size_t)b[2] << 8 | b[3];
		if ((size_t)(end - b - 4) < el)
			return 1;
		if (lws_ser_ru16be(b) == 0x39) { /* quic_transport_parameters */
			x = b + 4;
			while (x < b + 4 + el) {
				n = qt_varint(x, b + 4 + el, &id);
				if (!n)
					return 1;
				x += n;
				n = qt_varint(x, b + 4 + el, &l);
				if (!n)
					return 1;
				x += n;
				if (l > (uint64_t)(b + 4 + el - x))
					return 1;
				if (id == 2 && l == 16) {
					memcpy(token, x, 16);
					return 0;
				}
				x += l;
			}
			return 1;
		}
		b += 4 + el;
	}

	return 1;
}

/*
 * A datagram from the server that won't open is a stateless reset if it
 * ends with a token the server gave (RFC 9000 10.3.1)
 */
static int
qt_is_reset(const uint8_t *dgram, size_t dlen)
{
	uint8_t tok[16];
	int n;

	if (dlen < 21 || (dgram[0] & 0xc0) != 0x40)
		return 0;
	if (!qt_tp_reset_token(tok) && !memcmp(tok, dgram + dlen - 16, 16))
		return 1;
	for (n = 0; n < q.ntokens; n++)
		if (!memcmp(q.tokens[n], dgram + dlen - 16, 16))
			return 1;

	return 0;
}

/*
 * Each packet in a datagram dir sent (0: the client, 1: the server), opened
 * and rendered as the transcript has it into t.  Returns nonzero if one
 * could not be.
 */
static int
qt_dgram_render(int dir, const uint8_t *dgram, size_t dlen, struct qtr *t)
{
	static uint8_t pkt[QT_DGRAM_MAX], pl[QT_DGRAM_MAX];
	size_t pos = 0, pn_offset, plen, l, pn_len, hdr_len;
	const struct qt_ver *v = q.ver;
	uint64_t u, tpn, pn;
	struct qt_keys k;
	int space, type, first = 1, r = -1, m, next;
	struct qt_secret *sec;

	qtr_append(t, "[");

	while (pos < dlen) {
		const uint8_t *in = dgram + pos;
		size_t left = dlen - pos, dcl, scl;

		qtr_append(t, "%s\n    {", first ? "" : ",");
		first = 0;

		if (!(in[0] & 0x80)) {
			/* a short header: 1-RTT, to the end of the datagram */
			space = QT_SP_APP;
			pn_offset = 1 + QT_CID_LEN;
			plen = left;
			sec = &q.app[dir];
			if (!sec->len || !v) {
				lwsl_err("quic: a 1-RTT packet before its "
					 "secret\n");
				goto bail;
			}
		} else {
			if (left < 7)
				goto bail;
			if (!lws_ser_ru32be(in + 1)) {
				/* Version Negotiation, the rest of it */
				qtr_append(t, "\"level\": \"vn\", \"hdr\": \"");
				qtr_hex(t, in, left);
				qtr_append(t, "\"}");
				break;
			}
			v = qt_ver_find(lws_ser_ru32be(in + 1));
			if (!v) {
				lwsl_err("quic: a packet in version 0x%08x\n",
					 (unsigned int)lws_ser_ru32be(in + 1));
				goto bail;
			}
			q.ver = v; /* 1-RTT uses the last long header's */

			/* RFC 9369 3.2: v2 numbers the types one on from v1 */
			type = (in[0] >> 4) & 3;
			if (v->version == QT_V2)
				type = (type + 3) & 3;

			dcl = in[5];
			if (dcl > 20 || left < 7 + dcl)
				goto bail;
			scl = in[6 + dcl];
			if (scl > 20 || left < 7 + dcl + scl)
				goto bail;
			pn_offset = 7 + dcl + scl;

			if (type == QT_LH_RETRY) {
				/*
				 * Its tag ends the datagram; from now the
				 * Initials' keys come from the CID it chose
				 * (RFC 9001 5.2)
				 */
				memcpy(q.ikey_cid, in + 7 + dcl, scl);
				q.ikey_cid_len = (uint8_t)scl;
				qtr_append(t, "\"level\": \"retry\", \"hdr\": \"");
				qtr_hex(t, in, left);
				qtr_append(t, "\"}");
				break;
			}

			if (type == QT_LH_INITIAL) {
				/* the client's first Initial's DCID */
				if (!dir && !q.ikey_cid_len) {
					memcpy(q.ikey_cid, in + 6, dcl);
					q.ikey_cid_len = (uint8_t)dcl;
				}
				l = qt_varint(in + pn_offset, in + left, &u);
				if (!l || u > left - pn_offset - l)
					goto bail;
				pn_offset += l + (size_t)u;
			}

			l = qt_varint(in + pn_offset, in + left, &u);
			if (!l || u > left - pn_offset - l)
				goto bail;
			pn_offset += l;
			plen = pn_offset + (size_t)u;

			switch (type) {
			case QT_LH_INITIAL:
				space = QT_SP_INITIAL;
				sec = NULL;
				break;
			case QT_LH_HANDSHAKE:
				space = QT_SP_HANDSHAKE;
				sec = &q.hs[dir];
				if (!sec->len) {
					lwsl_err("quic: a Handshake packet "
						 "before its secret\n");
					goto bail;
				}
				break;
			default:
				lwsl_err("quic: 0-RTT is not recorded yet\n");
				goto bail;
			}
		}

		memcpy(pkt, in, plen);

		if (sec)
			m = qt_keys_make(v, sec->s, sec->len, sec->aead,
					 space == QT_SP_APP ?
						q.key_updates[dir] : 0, &k);
		else
			m = qt_keys_initial(v, dir, &k);
		if (m || qt_unprotect(&k, pkt, plen, pn_offset, &tpn, &pn_len))
			goto bail;
		hdr_len = pn_offset + pn_len;
		pn = qt_pn_expand(dir, space, tpn, pn_len);

		next = space == QT_SP_APP &&
		       !!(pkt[0] & 4) != (q.key_updates[dir] & 1);
		/* the next key phase: the keys of the next update */
		if (next && qt_keys_make(v, sec->s, sec->len, sec->aead,
					 q.key_updates[dir] + 1, &k))
			goto bail;
		if (qt_decrypt(&k, pkt, hdr_len, plen, pn, pl)) {
			if (dir && space == QT_SP_APP && !pos &&
			    qt_is_reset(dgram, dlen)) {
				/* RFC 9000 10.3: nothing to open, all of it */
				qtr_append(t, "\"level\": \"reset\", "
					   "\"hdr\": \"");
				qtr_hex(t, dgram, dlen);
				qtr_append(t, "\"}");
				t->has_reset = 1;
				break;
			}
			lwsl_err("quic: a %s packet, pn %llu, did not open\n",
				 levels[space], (unsigned long long)pn);
			goto bail;
		}
		if (next)
			q.key_updates[dir]++;
		if (!q.any_pn[dir][space] || pn > q.largest_pn[dir][space])
			q.largest_pn[dir][space] = pn;
		q.any_pn[dir][space] = 1;

		qtr_append(t, "\"level\": \"%s\", \"hdr\": \"", levels[space]);
		qtr_hex(t, pkt, hdr_len);
		qtr_append(t, "\", \"pn\": %llu,\n     \"frames\": ",
			   (unsigned long long)pn);
		t->eliciting = 0;
		if (qt_frames(dir, t, pl, plen - hdr_len - 16))
			goto bail;
		qtr_append(t, "}");
		if (space == QT_SP_INITIAL) {
			t->initial = 1;
			if (t->eliciting)
				t->initial_ae = 1;
		}

		pos += plen;
	}
	r = 0;

bail:
	lws_explicit_bzero(&k, sizeof(k));
	qtr_append(t, "]");
	if (r)
		lwsl_err("quic: a datagram from the %s did not open\n",
			 dir ? "server" : "client");

	return r || t->fails;
}

/* ---------------------------------------------------------------- network */

static struct qt_end *
qt_other(const struct qt_end *e)
{
	return e == &q.srv ? &q.cli : &q.srv;
}

static int
qt_recv_dgram(struct lws *wsi, void *opaque, uint8_t *buf, size_t len,
	      lws_sockaddr46 *peer, uint8_t *ecn)
{
	struct qt_end *e = (struct qt_end *)opaque;
	struct qt_dgram *d = NULL;
	char ads[80];
	int n;

	(void)wsi;

	/* the first to arrive of those for this end that have, by now */
	for (n = 0; n < q.ninflight; n++)
		if (q.inflight[n]->to == e && q.inflight[n]->at <= q.now) {
			d = q.inflight[n];
			break;
		}
	if (!d)
		return 0;

	memmove(&q.inflight[n], &q.inflight[n + 1],
		(size_t)(q.ninflight - n - 1) * sizeof(q.inflight[0]));
	q.ninflight--;

	/* a datagram bigger than the buffer is cut short, as recv would */
	if (len > d->len)
		len = d->len;
	memcpy(buf, d->buf, len);
	*peer = qt_other(e)->self;
	*ecn = 0;

	qt_ads(peer, ads, sizeof(ads));
	qtr_step(e, "rx");
	qtr_append(&e->tr, "{\"peer\": \"%s\",\n   \"dgram\": \"", ads);
	qtr_hex(&e->tr, d->buf, d->len);
	qtr_append(&e->tr, "\",\n   \"packets\": %s}}", d->packets);

	if (d->reset && e == &q.cli)
		q.cli_reset = 1;
	if (d->has_close)
		e->got_close = 1;

	free(d->packets);
	free(d);

	return (int)len;
}

static int
qt_send_dgram(struct lws *wsi, void *opaque, const uint8_t *buf, size_t len,
	      const lws_sockaddr46 *dest)
{
	struct qt_end *e = (struct qt_end *)opaque, *o = qt_other(e);
	struct qtr pk;
	struct qt_dgram *d;
	char ads[80];

	(void)wsi;

	if (e == &q.cli && q.cli_reset) {
		/* RFC 9000 10.3.1: nothing more may be sent on it */
		lwsl_err("quic: the client sent after a stateless reset\n");
		q.errors++;
	}
	if (e->got_close) {
		/* RFC 9000 10.2.2: draining, nothing more may be sent */
		lwsl_err("quic: the %s sent after its peer's "
			 "CONNECTION_CLOSE\n", e->name);
		q.errors++;
	}

	if (dest && (lws_sa46_compare_ads(dest, &o->self) ||
		     dest->sa4.sin_port != o->self.sa4.sin_port)) {
		qt_ads(dest, ads, sizeof(ads));
		lwsl_err("quic: the %s sent to %s, where nobody is\n",
			 e->name, ads);
		q.errors++;
		return (int)len;
	}
	if (len > QT_DGRAM_MAX || q.ninflight == QT_INFLIGHT) {
		lwsl_err("quic: the network can't carry it\n");
		q.errors++;
		return (int)len;
	}

	q.nsent++;

	memset(&pk, 0, sizeof(pk));
	if (qt_dgram_render(e == &q.srv, buf, len, &pk)) {
		lwsl_hexdump_err(buf, len);
		q.errors++;
		free(pk.js);
		return (int)len;
	}

	/*
	 * RFC 9000 14.1: a client's datagram with an Initial in it, and a
	 * server's with an ack-eliciting one, is 1200 bytes at least
	 */
	if (len < 1200 && (e == &q.cli ? pk.initial : pk.initial_ae)) {
		lwsl_err("quic: the %s sent an Initial in a datagram of only "
			 "%d bytes\n", e->name, (int)len);
		q.errors++;
	}

	if (e == &q.srv && (q.spec->lose_srv ||
			    (q.spec->lose_srv_close && pk.has_close &&
			     !q.close_lost))) {
		/* the network loses it: it goes nowhere */
		if (pk.has_close)
			q.close_lost = 1;
		qt_ads(&o->self, ads, sizeof(ads));
		qtr_step(e, "tx");
		qtr_append(&e->tr, "{\"peer\": \"%s\", \"lost\": true,\n"
			   "   \"dgram\": \"", ads);
		qtr_hex(&e->tr, buf, len);
		qtr_append(&e->tr, "\",\n   \"packets\": %s}}", pk.js);
		free(pk.js);

		return (int)len;
	}

	d = malloc(sizeof(*d));
	if (!d) {
		free(pk.js);
		q.errors++;
		return (int)len;
	}
	d->at = q.now + QT_LATENCY_US;
	if (e == &q.cli && q.close_lost)
		d->at += (lws_usec_t)q.spec->late_cli_ms * LWS_US_PER_MS;
	d->to = o;
	memcpy(d->buf, buf, len);
	d->len = len;
	d->packets = pk.js;
	d->reset = pk.has_reset;
	d->has_close = pk.has_close;
	q.inflight[q.ninflight++] = d;

	if (e == &q.cli && q.spec->dup_cli_close && pk.has_close &&
	    q.ninflight < QT_INFLIGHT) {
		/* the network brings it again, a little later */
		struct qt_dgram *d2 = malloc(sizeof(*d2));

		if (d2) {
			*d2 = *d;
			d2->at += QT_LATENCY_US;
			d2->packets = strdup(d->packets);
			if (d2->packets)
				q.inflight[q.ninflight++] = d2;
			else
				free(d2);
		}
	}

	qt_ads(&o->self, ads, sizeof(ads));
	qtr_step(e, "tx");
	qtr_append(&e->tr, "{\"peer\": \"%s\",\n   \"dgram\": \"", ads);
	qtr_hex(&e->tr, buf, len);
	qtr_append(&e->tr, "\",\n   \"packets\": %s}}", d->packets);

	return (int)len;
}

static const lws_transport_ops_t qt_tops = {
	.recv_dgram	= qt_recv_dgram,
	.send_dgram	= qt_send_dgram,
};

/* ------------------------------------------------------------------- taps */

static const char *
qt_aead_name(enum lws_tls_quic_aead aead)
{
	switch (aead) {
	case LWS_TLS_QUIC_AEAD_AES_128_GCM:
		return "aes-128-gcm";
	case LWS_TLS_QUIC_AEAD_AES_256_GCM:
		return "aes-256-gcm";
	case LWS_TLS_QUIC_AEAD_CHACHA20_POLY1305:
		return "chacha20-poly1305";
	default:
		return "unknown";
	}
}

/*
 * A connection installed a secret: the end whose it is gets a step, and
 * what opens its direction's packets is kept.  Both ends install each one,
 * as their tls makes it.
 */
static void
qt_tap_secret(struct lws *wsi, const uint8_t *peer_scid, size_t peer_scid_len,
	      enum lws_tls_quic_secret_type type, enum lws_tls_quic_aead aead,
	      const uint8_t *secret, size_t secret_len)
{
	static const char * const names[] = {
		"client_early", "client_handshake", "server_handshake",
		"client_1rtt", "server_1rtt"
	};
	struct qt_end *e = lws_get_vhost(wsi) == q.vh_srv ? &q.srv : &q.cli;
	struct qt_secret *s = NULL;

	(void)peer_scid;
	(void)peer_scid_len;

	/* the connection is on the wsi its secrets come to, for now */
	if (!e->conn)
		e->conn = wsi;

	if ((unsigned int)type >= LWS_ARRAY_SIZE(names) ||
	    secret_len > sizeof(s->s)) {
		q.errors++;
		return;
	}

	switch (type) {
	case LWS_TLS_QUIC_SECRET_CLIENT_HANDSHAKE:
		s = &q.hs[0];
		break;
	case LWS_TLS_QUIC_SECRET_SERVER_HANDSHAKE:
		s = &q.hs[1];
		break;
	case LWS_TLS_QUIC_SECRET_CLIENT_APPLICATION:
		s = &q.app[0];
		break;
	case LWS_TLS_QUIC_SECRET_SERVER_APPLICATION:
		s = &q.app[1];
		break;
	default:
		break;
	}
	if (s) {
		memcpy(s->s, secret, secret_len);
		s->len = (uint8_t)secret_len;
		s->aead = aead;
	}

	qtr_step(e, "keys");
	qtr_append(&e->tr, "{\"type\": \"%s\", \"aead\": \"%s\", "
		   "\"secret\": \"", names[type], qt_aead_name(aead));
	qtr_hex(&e->tr, secret, secret_len);
	qtr_append(&e->tr, "\"}}");
}

/* the server's Handshake CRYPTO data, as its tls gives it */
static void
qt_tap_crypto_tx(struct lws *wsi, const uint8_t *peer_scid,
		 size_t peer_scid_len, int level, const uint8_t *buf,
		 size_t len)
{
	(void)peer_scid;
	(void)peer_scid_len;

	if (lws_get_vhost(wsi) != q.vh_srv || level != 2)
		return;
	if (len > sizeof(q.srv_hs) - q.srv_hs_len)
		len = sizeof(q.srv_hs) - q.srv_hs_len;
	memcpy(q.srv_hs + q.srv_hs_len, buf, len);
	q.srv_hs_len += len;
}

static const lws_quic_taps_t qt_taps = {
	.secret		= qt_tap_secret,
	.crypto_tx	= qt_tap_crypto_tx,
};

/* ------------------------------------------------------------ applications */

/* the server answers any request 200, text/plain, "sansio ok\n" */
static int
qt_callback_srv(struct lws *wsi, enum lws_callback_reasons reason, void *user,
		void *in, size_t len)
{
	uint8_t buf[LWS_PRE + 256], *p = buf + LWS_PRE, *end = buf + sizeof(buf);
	static const char body[] = "sansio ok\n";

	switch (reason) {
	case LWS_CALLBACK_HTTP:
		if (q.spec->key_update && lws_quic_initiate_key_update(wsi)) {
			lwsl_err("quic: the server could not start a key "
				 "update\n");
			q.errors++;
		}
		if (lws_add_http_common_headers(wsi, HTTP_STATUS_OK, "text/plain",
						sizeof(body) - 1, &p, end) ||
		    lws_finalize_write_http_header(wsi, buf + LWS_PRE, &p, end))
			return 1;
		lws_callback_on_writable(wsi);
		return 0;

	case LWS_CALLBACK_HTTP_WRITEABLE:
		memcpy(p, body, sizeof(body) - 1);
		if (lws_write(wsi, p, sizeof(body) - 1, LWS_WRITE_HTTP_FINAL) !=
							(int)sizeof(body) - 1)
			return 1;
		if (lws_http_transaction_completed(wsi))
			return -1;
		return 0;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

/* the client pulls the response body as it comes */
static int
qt_callback_cli(struct lws *wsi, enum lws_callback_reasons reason, void *user,
		void *in, size_t len)
{
	char buf[LWS_PRE + 256], *px = buf + LWS_PRE;
	int lenx = (int)sizeof(buf) - LWS_PRE;

	switch (reason) {
	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
		if (lws_http_client_read(wsi, &px, &lenx) < 0)
			return -1;
		return 0;

	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP_READ:
		qtr_step(&q.cli, "app_rx");
		qtr_append(&q.cli.tr, "\"");
		qtr_hex(&q.cli.tr, in, len);
		qtr_append(&q.cli.tr, "\"}");
		if (len > sizeof(q.body_buf) - q.body_len)
			len = sizeof(q.body_buf) - q.body_len;
		memcpy(q.body_buf + q.body_len, in, len);
		q.body_len += len;
		return 0;

	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:
		q.completed = 1;
		break;

	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		if (q.spec->lose_srv) {
			/* what it should come to, when nothing is answered */
			lwsl_user("quic: the client's connect failed: %s\n",
				  in ? (const char *)in : "(null)");
			q.conn_error = 1;
			break;
		}
		lwsl_err("quic: client connection error: %s\n",
			 in ? (const char *)in : "(null)");
		q.errors++;
		break;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static const struct lws_protocols qt_protocols_srv[] = {
	{ "http", qt_callback_srv, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

static const struct lws_protocols qt_protocols_cli[] = {
	{ "client", qt_callback_cli, 0, 0, 0, NULL, 0 },
	LWS_PROTOCOL_LIST_TERM
};

/*
 * Each end's connection is on the wsi the taps first gave its secrets to,
 * until it goes on as another (the network wsi quic moves it to): its
 * release is the connection's close
 */
static int
qt_transfer(struct lws *from, struct lws *to)
{
	if (q.srv.conn == from)
		q.srv.conn = to;
	if (q.cli.conn == from)
		q.cli.conn = to;

	return lws_io_ops_default.transfer(from, to);
}

static int
qt_close(struct lws *wsi, int phase)
{
	struct qt_end *e = NULL;

	if (phase == LWS_IOCLOSE_RELEASE && q.cx && wsi) {
		if (q.srv.live && wsi == q.srv.conn)
			e = &q.srv;
		if (q.cli.live && wsi == q.cli.conn)
			e = &q.cli;
		if (e) {
			e->live = 0;
			e->conn = NULL;
			qtr_step(e, "close");
			qtr_append(&e->tr, "\"\"}");
		}
	}

	return lws_io_ops_default.close(wsi, phase);
}

static lws_io_ops_t qt_io_ops;

/* ------------------------------------------------------------------- run */

/* is a datagram waiting for this end by now */
static int
qt_waiting(const struct qt_end *e)
{
	int n;

	for (n = 0; n < q.ninflight; n++)
		if (q.inflight[n]->to == e && q.inflight[n]->at <= q.now)
			return 1;

	return 0;
}

/* each end is offered what has arrived for it and a turn to send, until
 * nothing more moves */
static void
qt_pump(void)
{
	struct qt_end *ends[] = { &q.srv, &q.cli };
	struct lws_pollfd pfd;
	int n, m, moved;

	for (n = 0; n < 256; n++) {
		moved = 0;
		for (m = 0; m < 2; m++) {
			struct qt_end *e = ends[m];
			unsigned int before = q.nsent;
			int waiting;

			/* the client's fd went with its connection */
			if (e == &q.cli && !e->live)
				continue;

			waiting = qt_waiting(e);
			pfd.fd = e->fd;
			pfd.events = LWS_POLLIN | LWS_POLLOUT;
			pfd.revents = (short)((waiting ? LWS_POLLIN : 0) |
					      LWS_POLLOUT);
			lws_service_fd(q.cx, &pfd);

			/*
			 * It sent, or took what was waiting.  A datagram the
			 * network lost was sent all the same: the end may have
			 * more to send behind it, as it would on a socket that
			 * stays writeable
			 */
			if (q.nsent != before || (waiting && !qt_waiting(e)))
				moved = 1;
		}
		if (!moved)
			return;
	}
}

static void
qt_set_now(lws_usec_t now, lws_usec_t *next_timer)
{
	lws_usec_t d;

	q.now = now;
	d = lws_service_set_now(q.cx, 0, now, QT_T0_WALL +
				(time_t)((now - QT_T0_US) / LWS_US_PER_SEC));
	if (next_timer)
		*next_timer = d;
}

/* what comes to the client after it closed goes nowhere */
static void
qt_drop_to_closed(void)
{
	int n = 0;

	while (n < q.ninflight) {
		struct qt_dgram *d = q.inflight[n];

		if (d->to != &q.cli || q.cli.live || d->at > q.now) {
			n++;
			continue;
		}

		memmove(&q.inflight[n], &q.inflight[n + 1],
			(size_t)(q.ninflight - n - 1) * sizeof(q.inflight[0]));
		q.ninflight--;
		free(d->packets);
		free(d);
	}
}

/* until both ends' connections are gone and nothing is in flight */
static void
qt_run(void)
{
	lws_usec_t next, d;
	int n;

	while (q.now - QT_T0_US < QT_LIMIT_US && !q.errors) {
		qt_set_now(q.now, &d);
		qt_pump();
		qt_drop_to_closed();
		if (!q.cli.live && !q.srv.live && !q.ninflight)
			return;

		/* the next thing to happen: a timer, or an arrival */
		qt_set_now(q.now, &d);
		next = d ? q.now + d : 0;
		for (n = 0; n < q.ninflight; n++)
			if (!next || q.inflight[n]->at < next)
				next = q.inflight[n]->at;
		if (!next)
			return;
		if (next <= q.now)
			next = q.now + 1;
		q.now = next;
	}
}

/* ------------------------------------------------------------ the check */

/*
 * What of a transcript is compared: all but what the tls library makes
 * afresh each run, the protected datagrams, the secrets and the data of
 * CRYPTO frames, which are blanked.  A CRYPTO frame keeps its type, offset
 * and length.
 */
/* the byte two hex digits at s say, or -1 */
static int
qt_hexbyte(const char *s)
{
	int n, v = 0, c;

	for (n = 0; n < 2; n++) {
		c = s[n];
		if (c >= '0' && c <= '9')
			c -= '0';
		else if (c >= 'a' && c <= 'f')
			c = c - 'a' + 10;
		else
			return -1;
		v = (v << 4) | c;
	}

	return v;
}

static char *
qt_mask(const char *in, size_t len, size_t *olen)
{
	static const char * const free_keys[] = {
		"\"dgram\": \"", "\"secret\": \""
	};
	const char *end = in + len;
	char *out = malloc(len + 1), *o = out;
	size_t n, k;

	if (!out)
		return NULL;

	while (in < end) {
		for (k = 0; k < LWS_ARRAY_SIZE(free_keys); k++) {
			n = strlen(free_keys[k]);
			if ((size_t)(end - in) >= n &&
			    !memcmp(in, free_keys[k], n)) {
				memcpy(o, in, n);
				o += n;
				in += n;
				while (in < end && *in != '"')
					in++;
				break;
			}
		}
		if (k != LWS_ARRAY_SIZE(free_keys))
			continue;

		n = strlen("\"frames\": [");
		if ((size_t)(end - in) >= n &&
		    !memcmp(in, "\"frames\": [", n)) {
			memcpy(o, in, n);
			o += n;
			in += n;
			while (in < end && *in != ']') {
				size_t keep = 0, h;
				const char *s;

				if (*in != '"') {
					*o++ = *in++;
					continue;
				}
				*o++ = *in++;
				s = in;
				while (in < end && *in != '"')
					in++;
				/* a CRYPTO frame: its type, offset, length */
				if (in - s >= 2 && s[0] == '0' && s[1] == '6') {
					keep = 2;
					for (h = 0; h < 2; h++) {
						int b = (size_t)(in - s) <
							keep + 2 ? -1 :
							qt_hexbyte(s + keep);

						if (b < 0) {
							keep = (size_t)(in - s);
							break;
						}
						keep += 2u << (b >> 6);
					}
					if (keep > (size_t)(in - s))
						keep = (size_t)(in - s);
				} else
					keep = (size_t)(in - s);
				memcpy(o, s, keep);
				o += keep;
				if (in < end) /* its closing quote */
					*o++ = *in++;
			}
			continue;
		}

		*o++ = *in++;
	}
	*o = '\0';
	*olen = (size_t)(o - out);

	return out;
}

static int
qt_line_len(const char *p, size_t max)
{
	size_t n = 0;

	while (n < max && n < 100 && p[n] != '\n')
		n++;

	return (int)n;
}

/* the tls library a transcript was recorded with, from its "tls" member */
static int
qt_recorded_tls(const char *js, size_t len, char *tls, size_t tls_len)
{
	static const char k[] = "\"tls\": \"";
	size_t n, e;

	for (n = 0; n + sizeof(k) - 1 <= len; n++) {
		if (memcmp(js + n, k, sizeof(k) - 1))
			continue;
		n += sizeof(k) - 1;
		for (e = n; e < len && js[e] != '"'; e++)
			;
		lws_strnncpy(tls, js + n, e - n, tls_len);

		return 0;
	}

	return 1;
}

/*
 * The end's transcript ends: written to record_dir, or compared with the
 * one in check_dir, its tls bytes free.  Returns nonzero on failure.
 */
static int
qtr_end(struct qt_end *e, const char *cs, const char *record_dir,
	const char *check_dir)
{
	char path[256], tls[32], *exp = NULL, *me = NULL, *mg = NULL;
	size_t elen = 0, esize = 0, n, line = 1, ls = 0, mel, mgl;
	ssize_t r;
	int fd, ret = 1;

	qtr_append(&e->tr, "\n ]\n}\n");
	if (e->tr.fails)
		return 1;
	if (!record_dir && !check_dir)
		return 0;

	lws_snprintf(path, sizeof(path), "%s/%s-%s.json",
		     record_dir ? record_dir : check_dir, cs, e->name);

	if (record_dir) {
		fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
		if (fd < 0 || write(fd, e->tr.js, e->tr.len) !=
							(ssize_t)e->tr.len) {
			lwsl_err("%s: unable to write\n", path);
			if (fd >= 0)
				close(fd);
			return 1;
		}
		close(fd);
		lwsl_user("transcript %s: recorded\n", path);

		return 0;
	}

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		lwsl_err("%s: missing\n", path);
		return 1;
	}
	do {
		if (elen + 4096 > esize) {
			char *p = realloc(exp, esize + 65536);

			if (!p)
				goto bail;
			exp = p;
			esize += 65536;
		}
		r = read(fd, exp + elen, esize - elen);
		if (r > 0)
			elen += (size_t)r;
	} while (r > 0);
	if (r < 0)
		goto bail;

	if (qt_recorded_tls(exp, elen, tls, sizeof(tls))) {
		lwsl_err("%s: says no tls library\n", path);
		goto bail;
	}
	if (strcmp(tls, QT_TLS)) {
		lwsl_user("transcript %s-%s: not checked, it was recorded "
			  "with %s, this is %s\n", cs, e->name, tls, QT_TLS);
		ret = 0;
		goto bail;
	}

	me = qt_mask(exp, elen, &mel);
	mg = qt_mask(e->tr.js, e->tr.len, &mgl);
	if (!me || !mg)
		goto bail;

	if (mel == mgl && !memcmp(me, mg, mel)) {
		lwsl_user("transcript %s-%s: matches, but for its tls "
			  "bytes\n", cs, e->name);
		ret = 0;
		goto bail;
	}

	/* say where it went different, by line, as it is compared */
	for (n = 0; n < mel && n < mgl && me[n] == mg[n]; n++)
		if (me[n] == '\n') {
			line++;
			ls = n + 1;
		}
	lwsl_err("transcript %s-%s: differs from %s at line %d, column %d, "
		 "its tls bytes left out:\n", cs, e->name, path, (int)line,
		 (int)(n - ls + 1));
	if (n - ls > 40)
		ls = n - 40;
	lwsl_err("  expected: ...%.*s\n", qt_line_len(me + ls, mel - ls),
		 me + ls);
	lwsl_err("  got:      ...%.*s\n", qt_line_len(mg + ls, mgl - ls),
		 mg + ls);

bail:
	close(fd);
	free(exp);
	free(me);
	free(mg);

	return ret;
}

/* ------------------------------------------------------------------ cases */

static void
qt_reset(void)
{
	int n;

	for (n = 0; n < q.ninflight; n++) {
		free(q.inflight[n]->packets);
		free(q.inflight[n]);
	}
	free(q.srv.tr.js);
	free(q.cli.tr.js);
	lws_explicit_bzero(&q, sizeof(q));
}

static int
qt_end_init(struct qt_end *e, const char *name, const char *ads, int port)
{
	e->name = name;
	e->live = 1;
	memset(&e->self, 0, sizeof(e->self));
	if (lws_sa46_parse_numeric_address(ads, &e->self))
		return 1;
	sa46_sockport(&e->self, htons((uint16_t)port));

	return 0;
}

/*
 * One case: a client GETs /x from the server over h3, and the connection
 * runs until both ends are done with it
 */
static int
qt_case(const struct qt_spec *spec, const char *record_dir,
	const char *check_dir)
{
	struct lws_context_creation_info info;
	struct lws_client_connect_info ci;
	const char *cs = spec->name;
	int e = 1, cfd;
	lws_fi_t fi;

	qt_reset();
	q.spec = spec;
	if (qt_end_init(&q.srv, "server", QT_SRV_ADS, QT_SRV_PORT) ||
	    qt_end_init(&q.cli, "client", QT_CLI_ADS, QT_CLI_PORT))
		return 1;

	memset(&info, 0, sizeof(info));
	info.port	= CONTEXT_PORT_NO_LISTEN;
	/*
	 * The vhosts offer no content codings, so a build with stream
	 * compression answers the same bytes as one without.
	 *
	 * The client takes the server's self-signed cert, so nothing needs the
	 * OS CAs: a context is made for every case, and on some systems
	 * loading their trust store takes seconds each time
	 */
	info.options	= LWS_SERVER_OPTION_EXPLICIT_VHOSTS |
			  LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT |
			  LWS_SERVER_OPTION_NO_HTTP_STREAM_COMPRESSION |
			  LWS_SERVER_OPTION_DISABLE_OS_CA_CERTS |
			  spec->cx_options;
	info.io_ops	= &qt_io_ops;
	info.timeout_secs = spec->timeout_secs;
	info.connect_timeout_secs = spec->timeout_secs;

	/*
	 * lws' random is seeded from the start, so what it draws at creation,
	 * the Retry token's and the stateless reset tokens' keys, is the same
	 * each run, as are the CIDs after
	 */
	memset(&fi, 0, sizeof(fi));
	fi.name = "random_prng";
	fi.type = LWSFI_ALWAYS;
	if (lws_fi_add(&info.fic, &fi))
		return 1;
	lws_xos_init(&info.fic.xos, QT_SEED);
	if (spec->split_hello) {
		fi.name = "wsi/quic_initial_split";
		if (lws_fi_add(&info.fic, &fi)) {
			lws_fi_destroy(&info.fic);
			return 1;
		}
	}

	q.cx = lws_create_context(&info);
	if (!q.cx) {
		lws_fi_destroy(&info.fic);
		lwsl_err("quic: context failed\n");
		return 1;
	}
	qt_set_now(QT_T0_US, NULL);
	lws_quic_set_taps(q.cx, &qt_taps);

	qtr_begin(&q.srv, cs, &q.cli);
	qtr_begin(&q.cli, cs, &q.srv);

	/* the server: a vhost taking h3 on a udp listener we make */
	info.port			= CONTEXT_PORT_NO_LISTEN_SERVER;
	info.vhost_name			= "sansio-quic";
	info.protocols			= qt_protocols_srv;
	info.ssl_cert_filepath		= SANSIO_QUIC_CERT_DIR
					  "/localhost-100y.cert";
	info.ssl_private_key_filepath	= SANSIO_QUIC_CERT_DIR
					  "/localhost-100y.key";
	info.alpn			= "h3";
	info.quic_max_idle_timeout_ms	= spec->idle_ms;
	info.keepalive_timeout		= (int)spec->keepalive_secs;
	info.options			|= spec->srv_options;
#if defined(QT_PRIORITY)
	info.ssl_cipher_list		= QT_PRIORITY;
	info.client_ssl_cipher_list	= QT_PRIORITY;
#endif
	q.vh_srv = lws_create_vhost(q.cx, &info);
	if (!q.vh_srv) {
		lwsl_err("quic: server vhost failed\n");
		goto bail;
	}

	/* the client's vhost */
	info.port			= CONTEXT_PORT_NO_LISTEN;
	info.vhost_name			= "sansio-quic-cli";
	info.protocols			= qt_protocols_cli;
	info.ssl_cert_filepath		= NULL;
	info.ssl_private_key_filepath	= NULL;
	info.alpn			= NULL;
	info.options			&= ~spec->srv_options;
	q.vh_cli = lws_create_vhost(q.cx, &info);
	if (!q.vh_cli) {
		lwsl_err("quic: client vhost failed\n");
		goto bail;
	}

	/*
	 * The listener's socket is only its place in the poll set: its
	 * datagrams are the transport's
	 */
	q.listener = lws_create_adopt_udp(q.vh_srv, "127.0.0.1", 0,
					  LWS_CAUDP_BIND, "quic", NULL, NULL,
					  NULL, NULL, "sansio-quic");
	if (!q.listener) {
		lwsl_err("quic: listener failed\n");
		goto bail;
	}
	q.srv.fd = (int)lws_get_socket_fd(q.listener);
	lws_set_transport(q.listener, &qt_tops, &q.srv);

	/* the client's fd is likewise only its place in the poll set */
	cfd = socket(AF_INET, SOCK_DGRAM, 0);
	if (cfd < 0) {
		lwsl_err("quic: no fd for the client\n");
		goto bail;
	}
	q.cli.fd = cfd;

	memset(&ci, 0, sizeof(ci));
	ci.context		= q.cx;
	ci.vhost		= q.vh_cli;
	ci.address		= QT_SRV_ADS;
	ci.port			= QT_SRV_PORT;
	ci.host			= "sansio";
	ci.origin		= "sansio";
	ci.path			= "/x";
	ci.method		= "GET";
	ci.alpn			= "h3";
	ci.protocol		= "client";
	ci.local_protocol_name	= "client";
	ci.ssl_connection	= LCCSCF_USE_SSL | LCCSCF_ALLOW_SELFSIGNED |
				  LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK;
	ci.disable_h3_fallback	= 1;
	ci.transport		= &qt_tops;
	ci.transport_opaque	= &q.cli;
	/* the fd is the connection's from here, and closed with it */
	ci.transport_fd		= cfd;
	/*
	 * Its connection is on the wsi it starts on, until quic moves it: we
	 * know it from here, since the taps tell nothing of a client never
	 * answered
	 */
	q.cli.conn = lws_client_connect_via_info(&ci);
	if (!q.cli.conn) {
		lwsl_err("quic: the client could not start\n");
		q.cli.live = 0;
		goto bail;
	}

	qt_run();

	if (q.errors) {
		lwsl_err("quic %s: %d errors\n", cs, q.errors);
		goto bail;
	}
	if (spec->lose_srv_close && spec->late_cli_ms && !q.cli_reset) {
		lwsl_err("quic %s: the client was not reset\n", cs);
		goto bail;
	}
	if (spec->lose_srv_close && !spec->late_cli_ms &&
	    (!q.cli.got_close || q.cli_reset)) {
		lwsl_err("quic %s: the client did not have the server's "
			 "CONNECTION_CLOSE again\n", cs);
		goto bail;
	}
	if (spec->lose_srv) {
		if (!q.conn_error || q.completed || q.body_len) {
			lwsl_err("quic %s: the client's connect did not fail "
				 "as it should (at %lldms, client %d, server "
				 "%d)\n", cs, (long long)
				 ((q.now - QT_T0_US) / LWS_US_PER_MS),
				 q.cli.live, q.srv.live);
			goto bail;
		}
	} else if (!q.completed || q.body_len != 10 ||
		   memcmp(q.body_buf, "sansio ok\n", 10)) {
		lwsl_err("quic %s: the client did not get its answer\n", cs);
		goto bail;
	}
	if (q.cli.live || q.srv.live) {
		lwsl_err("quic %s: the connection did not end (client %d, "
			 "server %d)\n", cs, q.cli.live, q.srv.live);
		goto bail;
	}
	lwsl_user("quic %s: the client %s, and the connection ended: PASS\n",
		  cs, spec->lose_srv ? "gave up" : "got its answer");

	e = qtr_end(&q.srv, cs, record_dir, check_dir) |
	    qtr_end(&q.cli, cs, record_dir, check_dir);

bail:
	lws_context_destroy(q.cx);
	q.cx = NULL;
	qt_reset();

	return e;
}

static const struct qt_spec qt_specs[] = {
	{ .name = "quic-h3-get" },
	{ .name = "quic-h3-retry",
	  .srv_options = LWS_SERVER_OPTION_QUIC_FORCE_RETRY },
	{ .name = "quic-h3-v2",
	  .cx_options = LWS_SERVER_OPTION_QUIC_LATEST_VERSION },
	{ .name = "quic-h3-key-update",	.key_update = 1 },
	{ .name = "quic-h3-idle",	.idle_ms = 2000 },
	{ .name = "quic-handshake-lost", .lose_srv = 1, .timeout_secs = 5 },
	{ .name = "quic-h3-close-lost", .keepalive_secs = 2,
	  .lose_srv_close = 1 },
	{ .name = "quic-h3-reset", .keepalive_secs = 2, .lose_srv_close = 1,
	  .late_cli_ms = 1000 },
	{ .name = "quic-h3-drain", .dup_cli_close = 1 },
	{ .name = "quic-h3-hello-split", .split_hello = 1 },
};

int
quic_half(const char *record_dir, const char *check_dir)
{
	int n;

	lws_io_ops_init(&qt_io_ops);
	qt_io_ops.close = qt_close;
	qt_io_ops.transfer = qt_transfer;

	for (n = 0; n < (int)LWS_ARRAY_SIZE(qt_specs); n++)
		if (qt_case(&qt_specs[n], record_dir, check_dir))
			return 1;

	return 0;
}

#else

int
quic_half(const char *record_dir, const char *check_dir)
{
	(void)record_dir;
	(void)check_dir;

	lwsl_user("quic transcripts: not made, they need quic, h3, a client "
		  "and fault injection, whose quic taps give their secrets\n");

	return 0;
}

#endif
