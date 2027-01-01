/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2026 Andy Green <andy@warmcat.com>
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

#if !defined(__LWS_TLS_BEARSSL_H__)
#define __LWS_TLS_BEARSSL_H__

#include <bearssl.h>

struct lws_tls_ctx {
	br_x509_trust_anchor *trust_anchors;
	size_t num_trust_anchors;

	/* Server specifics */
	br_x509_certificate *chain;
	size_t chain_len;
	br_rsa_private_key rsa_key;
	br_ec_private_key ec_key;
	int is_rsa;
	br_skey_decoder_context skc;
	/*
	 * the DER buffer the skey decoder consumed; rsa_key / ec_key point
	 * into it, so it must be kept until the ctx is destroyed
	 */
	uint8_t *key_buf;
	size_t key_buf_len;
	/*
	 * .ssl_options_clear / .ssl_client_options_clear as given in the
	 * creation info: the app's way to lower the protocol floor, see
	 * lws_bearssl_engine_set_floor()
	 */
	long options_clear;
#if defined(LWS_WITH_TLS_SESSIONS)
	br_ssl_session_cache_lru lru;
	uint8_t *lru_buffer;
	size_t lru_buffer_len;
#endif
};

struct lws_tls_conn {
	union {
		br_ssl_client_context client;
		br_ssl_server_context server;
		br_ssl_engine_context engine;
	} u;

	br_x509_minimal_context x509_ctx;

	/*
	 * BR_SSL_BUFSIZE_BIDI is the size of the *combined* bidirectional
	 * buffer, ie, INPUT + OUTPUT... using it for each direction doubles
	 * the ~33KB per TLS connection an unauthenticated peer can commit
	 * just by completing the TCP handshake
	 */
	unsigned char iobuf_in[BR_SSL_BUFSIZE_INPUT];
	unsigned char iobuf_out[BR_SSL_BUFSIZE_OUTPUT];

	/*
	 * A server reads the first record of the ClientHello itself, into
	 * iobuf_out, to find the SNI before the engine exists: how much of it
	 * it has so far
	 */
	size_t hello_len;

	int is_client;
	char initialized;
	/* br_ssl_engine_close() has queued our close_notify */
	char close_notify_queued;

	struct lws_x509_cert *peer_cert;
	br_x509_class x509_vtable;
	int capturing_peer_cert;
	char peer_cert_verified;

#if defined(LWS_WITH_TLS_JIT_TRUST)
	struct lws_x509_cert *temp_cert;
	struct lws *wsi;
#endif

	char *client_hostname;
	/*
	 * client_hostname as the 4 or 16 bytes of an address, when it is one
	 * and the server cert must have it: see wrap_start_chain()
	 */
	uint8_t peer_ads[16];
	uint8_t peer_ads_len;
	size_t pending_app_data_len;
	struct lws_tls_ctx *ctx;
	unsigned int tls_use_ssl;

	char **alpn_strings;
	size_t alpn_strings_count;
};

typedef struct lws_tls_conn lws_tls_conn;
typedef struct lws_tls_ctx lws_tls_ctx;
typedef void lws_tls_bio;

struct lws_x509_cert {
	uint8_t *der;
	size_t der_len;
	size_t der_max;	/* allocated size of der */
};
typedef struct lws_x509_cert lws_tls_x509;

int lws_bearssl_pump(struct lws *wsi);
/*
 * Free wsi's conn and everything hung off it, and NULL wsi->io->tls.ssl.  The
 * vhost ctx ref (wsi->io->tls.ctx_ref) is left to the caller.
 */
void lws_bearssl_conn_destroy(struct lws *wsi);
void lws_bearssl_x509_wrap_conn(lws_tls_conn *conn);
int lws_tls_session_new_bearssl(struct lws *wsi);
int lws_bearssl_set_alpn(struct lws_tls_conn *conn, const uint8_t *alpn, size_t alpn_len);
int lws_tls_bearssl_vh_wants_client_certs(struct lws_vhost *vh);
void lws_bearssl_engine_set_floor(br_ssl_engine_context *eng,
				  long options_clear);

/*
 * lws entropy as a BearSSL prng; an entropy failure latches .failed, which
 * every user must check after the BearSSL operation (see bearssl-x509.c)
 */

struct lws_br_prng_ctx {
	const br_prng_class *vtable;
	struct lws_context *context;
	char failed;
};

void
lws_br_prng_ctx_init(struct lws_br_prng_ctx *prng, struct lws_context *context);

#if defined(LWS_WITH_TLS_SESSIONS)
void
lws_bearssl_ctx_lru_destroy(struct lws_tls_ctx *ctx);
#endif

#endif
