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

/*! \defgroup generic AES
 * ## Generic AES related functions
 *
 * Lws provides generic AES functions that abstract the ones
 * provided by whatever tls library you are linking against.
 *
 * It lets you use the same code if you build against mbedtls or OpenSSL
 * for example.
 */
///@{

#if defined(LWS_WITH_MBEDTLS)
#if !defined(LWS_HAVE_MBEDTLS_V4)
#include <mbedtls/aes.h>
#include <mbedtls/gcm.h>
#else
#include <psa/crypto.h>
#endif
#endif
#if defined(LWS_WITH_OPENHITLS)
#include <crypt_eal_cipher.h>
#endif

enum enum_aes_modes {
	LWS_GAESM_CBC,
	LWS_GAESM_CFB128,
	LWS_GAESM_CFB8,
	LWS_GAESM_CTR,
	LWS_GAESM_ECB,
	LWS_GAESM_OFB,
	LWS_GAESM_XTS,		/* care... requires double-length key */
	LWS_GAESM_GCM,
	LWS_GAESM_KW,
};

enum enum_aes_operation {
	LWS_GAESO_ENC,
	LWS_GAESO_DEC
};

enum enum_aes_padding {
	LWS_GAESP_NO_PADDING,
	LWS_GAESP_WITH_PADDING
};

/* include/libwebsockets/lws-jwk.h must be included before this */

#define LWS_AES_BLOCKSIZE 128
#define LWS_AES_CBC_BLOCKLEN 16

struct lws_genaes_ctx {
#if defined(LWS_WITH_MBEDTLS)
#if !defined(LWS_HAVE_MBEDTLS_V4)
	union {
		mbedtls_aes_context ctx;
#if defined(MBEDTLS_CIPHER_MODE_XTS)
		mbedtls_aes_xts_context ctx_xts;
#endif
		mbedtls_gcm_context ctx_gcm;
	} u;
#else
	psa_key_id_t key_id;
	psa_algorithm_t alg;
	psa_cipher_operation_t cipher_ctx;
	psa_aead_operation_t aead_ctx;
#endif
#elif defined(LWS_WITH_SCHANNEL)
	struct {
		void *hAlg;
		void *hKey;
		void *pbMacContext;
		size_t cbMacContext;
		void *pbNonce;
		size_t cbNonce;
		void *pbTag;
		size_t cbTag;
		void *pbAuthData;
		size_t cbAuthData;
		unsigned char iv[LWS_AES_CBC_BLOCKLEN]; /* Internal IV buffer for chaining */
	} u;
#elif defined(LWS_WITH_GNUTLS)
	gnutls_cipher_hd_t ctx;
	int gnutls_gcm_initialized;
#elif defined(LWS_WITH_BEARSSL)
	union {
		br_aes_ct_cbcenc_keys cbcenc;
		br_aes_ct_cbcdec_keys cbcdec;
		br_aes_ct_ctr_keys ctr;		/* GCM's underlying CTR */
		br_aes_ct_ctrcbc_keys ctrcbc;	/* CTR mode */
	} u;
	br_gcm_context gcm;
#elif defined(LWS_WITH_OPENHITLS)
	CRYPT_EAL_CipherCtx *ctx;
#else
	EVP_CIPHER_CTX *ctx;
	const EVP_CIPHER *cipher;
	ENGINE *engine;
	char init;
#endif
	unsigned char tag[16];
	struct lws_gencrypto_keyelem *k;
	enum enum_aes_operation op;
	enum enum_aes_modes mode;
	enum enum_aes_padding padding;
	int taglen;
	char underway;
#if !defined(LWS_WITH_MBEDTLS) && !defined(LWS_WITH_OPENSSL)
	unsigned char buf[16]; /* partial block */
	int buf_len; /* length of partial block */
#endif
};

/** lws_genaes_create() - Create genaes AES context
 *
 * \param ctx: your struct lws_genaes_ctx
 * \param op: LWS_GAESO_ENC or LWS_GAESO_DEC
 * \param mode: one of LWS_GAESM_
 * \param el: struct prepared with key element data
 * \param padding: 0 = no padding, 1 = padding
 * \param engine: if openssl engine used, pass the pointer here
 *
 * Creates an AES context with a key associated with it, formed from
 * the key elements in \p el.
 *
 * Returns 0 for OK or nonzero for error: -2 if the tls library lws was built
 * with has no such mode, which is not the same for every build of it.
 *
 * This and related APIs operate identically with OpenSSL or mbedTLS backends.
 */
LWS_VISIBLE LWS_EXTERN int
lws_genaes_create(struct lws_genaes_ctx *ctx, enum enum_aes_operation op,
		  enum enum_aes_modes mode, struct lws_gencrypto_keyelem *el,
		  enum enum_aes_padding padding, void *engine);

/** lws_genaes_destroy() - Destroy genaes AES context
 *
 * \param ctx: your struct lws_genaes_ctx
 * \param tag: NULL, or, GCM-only: buffer to receive tag
 * \param tlen: 0, or, GCM-only: length of tag buffer
 *
 * Destroys any allocations related to \p ctx.
 *
 * For GCM only, up to tlen bytes of tag buffer will be set on exit.
 *
 * For a GCM decrypt, this is where it is authenticated: it returns nonzero
 * unless the tag the peer sent, given to the first lws_genaes_crypt(), is the
 * one for the aad and ciphertext.  That is so whether \p tag is given or NULL,
 * and \p tag is never taken as the tag to check.  Until this returned 0, the
 * plaintext must not be used.
 *
 * This and related APIs operate identically with OpenSSL or mbedTLS backends.
 */
LWS_VISIBLE LWS_EXTERN int
lws_genaes_destroy(struct lws_genaes_ctx *ctx, unsigned char *tag, size_t tlen);

/** lws_genaes_crypt() - Encrypt or decrypt
 *
 * \param ctx: your struct lws_genaes_ctx
 * \param in: input plaintext or ciphertext
 * \param len: length of input (which is always length of output)
 * \param out: output plaintext or ciphertext
 * \param iv_or_nonce_ctr_or_data_unit_16: NULL, iv, nonce_ctr16, or data_unit16
 * \param stream_block_16: NULL, or 16-byte stream block (CTR), or tag (GCM)
 * \param nc_or_iv_off: NULL or pointer to nc, or iv_off
 * \param taglen: length of tag, for GCM 4 to 16 bytes.  wolfSSL has its own
 *		  floor, 12 unless it was built with another
 *		  WOLFSSL_MIN_AUTH_TAG_SZ, and a shorter tag is refused there
 *
 * Encrypts or decrypts using the AES mode set when the ctx was created.
 * The last three arguments have different meanings depending on the mode:
 *
 * 			      KW   CBC  CFB128 CFB8 CTR    ECB  OFB    XTS
 * iv_or_nonce_ct.._unit_16 : iv   iv   iv     iv   nonce  NULL iv     dataunt
 * stream_block_16	    : NULL NULL NULL   NULL stream NULL NULL   NULL
 * nc_or_iv_off		    : NULL NULL iv_off NULL nc_off NULL iv_off NULL
 *
 * For CTR, stream_block_16 and nc_or_iv_off may each be NULL.  Then the call
 * starts on a fresh keystream block from the counter in
 * iv_or_nonce_ctr_or_data_unit_16, and the rest of its last keystream block
 * is dropped.  A nonzero *nc_or_iv_off is an offset into stream_block_16, and
 * is refused without it.  One crypt call per CTR ctx is the use that behaves
 * the same on every backend: some carry the keystream on in the ctx between
 * calls, others only through these arguments.
 *
 * For GCM:
 *
 * iv_or_nonce_ctr_or_data_unit_16 : iv
 * stream_block_16		   : decrypt: the tag the peer sent, required
 *				   :   on the first call (taglen bytes);
 *				   :   encrypt: unused, may be NULL, the tag
 *				   :   comes out of lws_genaes_destroy()
 * nc_or_iv_off			   : set pointed-to size_t to iv length
 * in				   : first call: additional data, subsequently
 *				   :   input data
 * len				   : first call: add data length, subsequently
 *				   :   input / output length
 * out				   : first call: NULL, subsequently output data
 *
 * The first GCM call is always the additional data pass, even if there is
 * no additional data (pass in NULL and len 0 then): the payload only goes
 * in from the second call on.  Pass out as NULL on the first call, some
 * backends use that to tell the AAD pass apart from a payload one.
 *
 * The length of the optional arg is always 16 if used, regardless of the mode.
 *
 * Returns 0 for OK or nonzero for error.
 *
 * This and related APIs operate identically with OpenSSL or mbedTLS backends.
 */
LWS_VISIBLE LWS_EXTERN int
lws_genaes_crypt(struct lws_genaes_ctx *ctx, const uint8_t *in, size_t len,
		 uint8_t *out,
		 uint8_t *iv_or_nonce_ctr_or_data_unit_16,
		 uint8_t *stream_block_16,
		 size_t *nc_or_iv_off, int taglen);

///@}
