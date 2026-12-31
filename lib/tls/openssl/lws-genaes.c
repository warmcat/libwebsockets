 /*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2019 Andy Green <andy@warmcat.com>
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
 *
 *  lws_genaes provides an AES abstraction api in lws that works the
 *  same whether you are using openssl or mbedtls hash functions underneath.
 */
#include "private-lib-core.h"
#include "private-lib-tls-openssl.h"
#if defined(LWS_WITH_JOSE)
#include "private-lib-jose.h"
#endif
#if defined(LWS_HAVE_wc_AesKeyWrap)
#include <wolfssl/wolfcrypt/aes.h>
#endif

/*
 * Care: many openssl apis return 1 for success.  These are translated to the
 * lws convention of 0 for success.
 */

#if defined(USE_WOLFSSL)
#define LWS_GENAES_NO_KW "AES key wrap needs wolfSSL --enable-aeskeywrap"
#else
#define LWS_GENAES_NO_KW "your OpenSSL lacks AES wrap apis, update it"
#endif

/*
 * The shortest GCM tag we take is 4 bytes, like the other backends (C-362).
 * wolfSSL has a floor of its own that it was built with, 12 bytes unless told
 * otherwise: it would make a shorter tag, but never check one.
 */
#if defined(USE_WOLFSSL) && defined(WOLFSSL_MIN_AUTH_TAG_SZ) && \
    WOLFSSL_MIN_AUTH_TAG_SZ > 4
#define LWS_GENAES_GCM_TAG_MIN WOLFSSL_MIN_AUTH_TAG_SZ
#else
#define LWS_GENAES_GCM_TAG_MIN 4
#endif

#if defined(LWS_HAVE_wc_AesKeyWrap)
/*
 * wolfSSL has no EVP cipher for RFC3394 key wrap, it has its own api that does
 * the whole wrap or unwrap in one step from the raw key.  So a key wrap ctx
 * has no EVP ctx behind it on wolfSSL: lws_genaes_create() only notes the key,
 * and this does the work.
 *
 * The lws api has no output length: wrapping writes len + 8 bytes at out and
 * unwrapping len - 8.  Unwrapping fails if the result does not authenticate.
 */
static int
lws_genaes_wolfssl_kw(struct lws_genaes_ctx *ctx, const uint8_t *in,
		      size_t len, uint8_t *out)
{
	int n;

	/* whole 64-bit blocks, at least two of key, and the iv if wrapped */

	if (!in || !out || (len & 7) || len > 0x10000 ||
	    len < (ctx->op == LWS_GAESO_ENC ? 16u : 24u)) {
		lwsl_err("%s: bad args, len %d\n", __func__, (int)len);

		return -1;
	}

	if (ctx->op == LWS_GAESO_ENC)
		n = wc_AesKeyWrap(ctx->k->buf, (word32)ctx->k->len, in,
				  (word32)len, out, (word32)len + 8, NULL);
	else
		n = wc_AesKeyUnWrap(ctx->k->buf, (word32)ctx->k->len, in,
				    (word32)len, out, (word32)len - 8, NULL);

	if (n < 0) {
		lwsl_notice("%s: %s failed: %d\n", __func__,
			    ctx->op == LWS_GAESO_ENC ? "wrap" : "unwrap", n);

		return -1;
	}

	return 0;
}
#endif

int
lws_genaes_create(struct lws_genaes_ctx *ctx, enum enum_aes_operation op,
		  enum enum_aes_modes mode, struct lws_gencrypto_keyelem *el,
		  enum enum_aes_padding padding, void *engine)
{
	/* -2 is what a mode this tls library doesn't have gets */
	int n = 0, ret = -1;

	ctx->ctx = NULL;
	ctx->mode = mode;
	if (lws_genaes_create_common(ctx, mode, padding))
		return -1;

#if defined(USE_WOLFSSL) && !defined(WOLFSSL_AESGCM_STREAM)
	/*
	 * Built without --enable-aesgcm-stream, wolfSSL's EVP GCM returns
	 * nothing from Update: it keeps all it is given and writes the lot at
	 * Final, however much that is.  We return each piece as it is given,
	 * and have no buffer for Final to fill (it would overrun the scratch
	 * one in lws_genaes_destroy()), so there is no GCM with this wolfSSL:
	 * -2 is what an unsupported mode gets.
	 */
	if (mode == LWS_GAESM_GCM) {
		lwsl_err("%s: GCM needs wolfSSL --enable-aesgcm-stream\n",
			 __func__);
		return -2;
	}
#endif

#if defined(LWS_HAVE_wc_AesKeyWrap)
	if (mode == LWS_GAESM_KW) {
		/* no EVP ctx for this: see lws_genaes_wolfssl_kw() */
		if (el->len != 16 && el->len != 24 && el->len != 32) {
			lwsl_err("%s: unsupported AES size %d bits\n", __func__,
				 (int)el->len * 8);

			return -1;
		}
		ctx->k = el;
		ctx->op = op;

		return 0;
	}
#endif

	ctx->ctx = EVP_CIPHER_CTX_new();
	if (!ctx->ctx)
		return -1;

	ctx->k = el;
	ctx->engine = engine;
	ctx->init = 0;
	ctx->op = op;
	/* the ctx is caller storage that may be uninitialized */
	ctx->cipher = NULL;

	switch (ctx->k->len) {
	case 128 / 8:
		switch (mode) {
		case LWS_GAESM_KW:
#if defined(LWS_HAVE_EVP_aes_128_wrap) && !defined(LWS_WITH_BORINGSSL)
			EVP_CIPHER_CTX_set_flags(ctx->ctx,
						EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
			ctx->cipher = EVP_aes_128_wrap();
			break;
#else
			lwsl_err("%s: " LWS_GENAES_NO_KW "\n", __func__);
			ret = -2;
			goto bail;
#endif
		case LWS_GAESM_CBC:
			ctx->cipher = EVP_aes_128_cbc();
			break;
#if defined(LWS_HAVE_EVP_aes_128_cfb128) && !defined(LWS_WITH_BORINGSSL)
		case LWS_GAESM_CFB128:
			ctx->cipher = EVP_aes_128_cfb128();
			break;
#endif
#if defined(LWS_HAVE_EVP_aes_128_cfb8) && !defined(LWS_WITH_BORINGSSL)
		case LWS_GAESM_CFB8:
			ctx->cipher = EVP_aes_128_cfb8();
			break;
#endif
#if defined(LWS_HAVE_EVP_aes_128_ctr)
		case LWS_GAESM_CTR:
			ctx->cipher = EVP_aes_128_ctr();
			break;
#endif
#if defined(LWS_HAVE_EVP_aes_128_ecb) || defined(OPENSSL_IS_AWSLC)
		case LWS_GAESM_ECB:
			ctx->cipher = EVP_aes_128_ecb();
			break;
#endif
#if defined(LWS_HAVE_EVP_aes_128_ofb)
		case LWS_GAESM_OFB:
			ctx->cipher = EVP_aes_128_ofb();
			break;
#endif
#if defined(LWS_HAVE_EVP_aes_128_xts) && !defined(LWS_WITH_BORINGSSL) && !defined(LWS_WITH_BORINGSSL)
		case LWS_GAESM_XTS:
			/* no cipher was selected, we must not continue */
			lwsl_err("%s: AES XTS requires double-length key\n",
				 __func__);
			goto bail;
#endif
		case LWS_GAESM_GCM:
			ctx->cipher = EVP_aes_128_gcm();
			break;
		default:
			goto bail;
		}
		break;

	case 192 / 8:
		switch (mode) {
		case LWS_GAESM_KW:
#if defined(LWS_HAVE_EVP_aes_128_wrap) && !defined(LWS_WITH_BORINGSSL)
			EVP_CIPHER_CTX_set_flags(ctx->ctx,
						EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
			ctx->cipher = EVP_aes_192_wrap();
			break;
#else
			lwsl_err("%s: " LWS_GENAES_NO_KW "\n", __func__);
			ret = -2;
			goto bail;
#endif
		case LWS_GAESM_CBC:
			ctx->cipher = EVP_aes_192_cbc();
			break;
#if defined(LWS_HAVE_EVP_aes_192_cfb128) && !defined(LWS_WITH_BORINGSSL)
		case LWS_GAESM_CFB128:
			ctx->cipher = EVP_aes_192_cfb128();
			break;
#endif
#if defined(LWS_HAVE_EVP_aes_192_cfb8) && !defined(LWS_WITH_BORINGSSL)
		case LWS_GAESM_CFB8:
			ctx->cipher = EVP_aes_192_cfb8();
			break;
#endif
#if defined(LWS_HAVE_EVP_aes_128_ctr)
		case LWS_GAESM_CTR:
			ctx->cipher = EVP_aes_192_ctr();
			break;
#endif
#if defined(LWS_HAVE_EVP_aes_128_ecb) || defined(OPENSSL_IS_AWSLC)
		case LWS_GAESM_ECB:
			ctx->cipher = EVP_aes_192_ecb();
			break;
#endif
#if defined(LWS_HAVE_EVP_aes_128_ofb)
		case LWS_GAESM_OFB:
			ctx->cipher = EVP_aes_192_ofb();
			break;
#endif
#if defined(LWS_HAVE_EVP_aes_128_xts) && !defined(LWS_WITH_BORINGSSL) && !defined(LWS_WITH_BORINGSSL)
		case LWS_GAESM_XTS:
			lwsl_err("%s: AES XTS 192 invalid\n", __func__);
			goto bail;
#endif
		case LWS_GAESM_GCM:
			ctx->cipher = EVP_aes_192_gcm();
			break;
		default:
			goto bail;
		}
		break;

	case 256 / 8:
		switch (mode) {
		case LWS_GAESM_KW:
#if defined(LWS_HAVE_EVP_aes_128_wrap) && !defined(LWS_WITH_BORINGSSL)
			EVP_CIPHER_CTX_set_flags(ctx->ctx,
						EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
			ctx->cipher = EVP_aes_256_wrap();
			break;
#else
			lwsl_err("%s: " LWS_GENAES_NO_KW "\n", __func__);
			ret = -2;
			goto bail;
#endif
		case LWS_GAESM_CBC:
			ctx->cipher = EVP_aes_256_cbc();
			break;
#if defined(LWS_HAVE_EVP_aes_256_cfb128) && !defined(LWS_WITH_BORINGSSL)
		case LWS_GAESM_CFB128:
			ctx->cipher = EVP_aes_256_cfb128();
			break;
#endif
#if defined(LWS_HAVE_EVP_aes_256_cfb8) && !defined(LWS_WITH_BORINGSSL)
		case LWS_GAESM_CFB8:
			ctx->cipher = EVP_aes_256_cfb8();
			break;
#endif
#if defined(LWS_HAVE_EVP_aes_128_ctr)
		case LWS_GAESM_CTR:
			ctx->cipher = EVP_aes_256_ctr();
			break;
#endif
#if defined(LWS_HAVE_EVP_aes_128_ecb) || defined(OPENSSL_IS_AWSLC)
		case LWS_GAESM_ECB:
			ctx->cipher = EVP_aes_256_ecb();
			break;
#endif
#if defined(LWS_HAVE_EVP_aes_128_ofb)
		case LWS_GAESM_OFB:
			ctx->cipher = EVP_aes_256_ofb();
			break;
#endif
#if defined(LWS_HAVE_EVP_aes_128_xts) && !defined(LWS_WITH_BORINGSSL) && !defined(LWS_WITH_BORINGSSL)
		case LWS_GAESM_XTS:
			ctx->cipher = EVP_aes_128_xts();
			break;
#endif
		case LWS_GAESM_GCM:
			ctx->cipher = EVP_aes_256_gcm();
			break;
		default:
			goto bail;
		}
		break;

	case 512 / 8:
		switch (mode) {
#if defined(LWS_HAVE_EVP_aes_128_xts) && !defined(LWS_WITH_BORINGSSL) && !defined(LWS_WITH_BORINGSSL)
		case LWS_GAESM_XTS:
			ctx->cipher = EVP_aes_256_xts();
#endif
			break;
		default:
			goto bail;
		}
	break;

	default:
		lwsl_err("%s: unsupported AES size %d bits\n", __func__,
			 ctx->k->len * 8);
		goto bail;
	}

	/*
	 * OpenSSL's own padding is never used: on decrypt it holds the last
	 * block back from Update, which our api has no way to return.  CBC
	 * padding is done by lws-genaes-common.c the same for every backend.
	 */

	switch (ctx->op) {
	case LWS_GAESO_ENC:
		n = EVP_EncryptInit_ex(ctx->ctx, ctx->cipher, ctx->engine,
				       NULL, NULL);
		break;
	case LWS_GAESO_DEC:
		n = EVP_DecryptInit_ex(ctx->ctx, ctx->cipher, ctx->engine,
				       NULL, NULL);
		break;
	}
	if (n)
		EVP_CIPHER_CTX_set_padding(ctx->ctx, 0);
	if (!n) {
		lwsl_err("%s: cipher init failed (cipher %p)\n", __func__,
			 ctx->cipher);
		lws_tls_err_describe_clear();
		goto bail;
	}

	return 0;
bail:
	EVP_CIPHER_CTX_free(ctx->ctx);
	ctx->ctx = NULL;

	return ret;
}

int
lws_genaes_destroy(struct lws_genaes_ctx *ctx, unsigned char *tag, size_t tlen)
{
	uint8_t buf[256];
	int outl = 0, n = 0;

	if (!ctx->ctx)
		return 0;

	/* this may still need the cipher, for a padded CBC encrypt's tail */
	n = lws_genaes_cbc_destroy(ctx, tag, tlen);

	if (ctx->init) {
		switch (ctx->op) {
		case LWS_GAESO_ENC:

			if (EVP_EncryptFinal_ex(ctx->ctx, buf, &outl) != 1) {
				lwsl_err("%s: enc final failed\n", __func__);
				n = -1;
			}

			/*
			 * `tag` is optional (cleanup on an error path passes
			 * NULL) and `tlen` is how much of it we may write...
			 * OpenSSL copies into `tag` unconditionally, so both
			 * have to be honoured here rather than assumed
			 */

			if (ctx->mode == LWS_GAESM_GCM && tag && tlen) {
				int tl = ctx->taglen;

				if (tl > 0 && tlen < (size_t)tl)
					tl = (int)tlen;

				if (EVP_CIPHER_CTX_ctrl(ctx->ctx,
						EVP_CTRL_GCM_GET_TAG,
						    tl, tag) != 1) {
					lwsl_err("get tag ctrl failed\n");
					//lws_tls_err_describe_clear();
					n = 1;
				}
			}

			break;

		case LWS_GAESO_DEC:
			if (EVP_DecryptFinal_ex(ctx->ctx, buf, &outl) != 1) {
				lwsl_err("%s: dec final failed\n", __func__);
				lws_tls_err_describe_clear();
				n = -1;
			}

			break;
		}
		/*
		 * Without OpenSSL padding nothing is left for Final to
		 * emit... if it did, it would be plaintext or ciphertext our
		 * caller never sees
		 */
		if (outl) {
			lwsl_err("%s: unexpected final len %d\n", __func__,
				 outl);
			n = -1;
		}
		lws_explicit_bzero(buf, sizeof(buf));
	}

	ctx->k = NULL;
	EVP_CIPHER_CTX_free(ctx->ctx);
	ctx->ctx = NULL;

	return n;
}

static int
lws_genaes_openssl_init(struct lws_genaes_ctx *ctx, const uint8_t *iv)
{
	int n = 0;

	switch (ctx->op) {
	case LWS_GAESO_ENC:
		n = EVP_EncryptInit_ex(ctx->ctx, NULL, NULL, ctx->k->buf, iv);
		break;
	case LWS_GAESO_DEC:
		n = EVP_DecryptInit_ex(ctx->ctx, NULL, NULL, ctx->k->buf, iv);
		/*
		 * The tag to check against goes in after the key and iv:
		 * wolfSSL puts the tag length back to 16 when it is given
		 * those, so a shorter tag set before them never matches.
		 */
		if (n && ctx->mode == LWS_GAESM_GCM)
			n = EVP_CIPHER_CTX_ctrl(ctx->ctx, EVP_CTRL_GCM_SET_TAG,
						ctx->taglen, ctx->tag) == 1;
		break;
	}

	if (!n) {
		lws_tls_err_describe_clear();
		lwsl_err("%s: init failed (cipher %p)\n",
			 __func__, ctx->cipher);

		return -1;
	}
	ctx->init = 1;

	return 0;
}

static int
lws_genaes_openssl_update(struct lws_genaes_ctx *ctx, const uint8_t *in,
			  size_t len, uint8_t *out)
{
	int n = 0, outl = 0;

	switch (ctx->op) {
	case LWS_GAESO_ENC:
		n = EVP_EncryptUpdate(ctx->ctx, out, &outl, in, (int)len);
		break;
	case LWS_GAESO_DEC:
		n = EVP_DecryptUpdate(ctx->ctx, out, &outl, in, (int)len);
		break;
	}

	if (!n) {
		lwsl_notice("%s: update failed\n", __func__);
		lws_tls_err_describe_clear();

		return -1;
	}

	/*
	 * Our api has no output length: out must be exactly len bytes.  Key
	 * wrap is the exception, it adds or removes 8 bytes by design.
	 * Anything else short means OpenSSL kept some back, and the end of
	 * out would be left unwritten.
	 */

	if (ctx->mode != LWS_GAESM_KW && (size_t)outl != len) {
		lwsl_err("%s: output %d for input %d\n", __func__, outl,
			 (int)len);

		return -1;
	}

	return 0;
}

int
lws_genaes_cbc_blocks(struct lws_genaes_ctx *ctx, const uint8_t *in,
		      size_t len, uint8_t *out)
{
	if (!ctx->init) {
		EVP_CIPHER_CTX_set_key_length(ctx->ctx,
					      SSL_UINT_CAST(ctx->k->len));
		if (lws_genaes_openssl_init(ctx, ctx->tag))
			return -1;
	}

	return lws_genaes_openssl_update(ctx, in, len, out);
}

int
lws_genaes_crypt(struct lws_genaes_ctx *ctx,
		 const uint8_t *in, size_t len, uint8_t *out,
		 uint8_t *iv_or_nonce_ctr_or_data_unit_16,
		 uint8_t *stream_block_16, size_t *nc_or_iv_off, int taglen)
{
	int n = 0, olen;

#if defined(LWS_HAVE_wc_AesKeyWrap)
	if (ctx->mode == LWS_GAESM_KW)
		return lws_genaes_wolfssl_kw(ctx, in, len, out);
#endif

	if (ctx->mode == LWS_GAESM_CBC)
		return lws_genaes_cbc_crypt(ctx, in, len, out,
					    iv_or_nonce_ctr_or_data_unit_16,
					    nc_or_iv_off);

	if (!ctx->init) {

		EVP_CIPHER_CTX_set_key_length(ctx->ctx, SSL_UINT_CAST(ctx->k->len));

		if (ctx->mode == LWS_GAESM_GCM) {
			if (!iv_or_nonce_ctr_or_data_unit_16 || !nc_or_iv_off) {
				lwsl_err("%s: GCM needs the iv and its length\n",
					 __func__);

				return -1;
			}
			n = EVP_CIPHER_CTX_ctrl(ctx->ctx, EVP_CTRL_GCM_SET_IVLEN,
					   (int)*nc_or_iv_off, NULL);
			if (n != 1) {
				lwsl_err("%s: SET_IVLEN failed\n", __func__);
				return -1;
			}
			/*
			 * ctx->tag is a fixed 16 bytes... the tag length is a
			 * per-call argument, so it has to be bounded against
			 * that here, otherwise a caller asking for a longer
			 * (or negative, ie ~4GB unsigned) tag overflows it.
			 * Same bound as the mbedtls backend (C-362).
			 */

			if (taglen < LWS_GENAES_GCM_TAG_MIN ||
			    (size_t)taglen > sizeof(ctx->tag)) {
				lwsl_err("%s: bad taglen %d\n", __func__,
					 taglen);

				return -1;
			}

			/*
			 * On decrypt, stream_block_16 is the tag the peer
			 * sent, that lws_genaes_destroy() verifies against.
			 * On encrypt, the tag comes out of lws_genaes_destroy()
			 * and it may be NULL (see lws-genaes.h)
			 */
			if (ctx->op == LWS_GAESO_DEC && !stream_block_16) {
				lwsl_err("%s: GCM decrypt needs the tag\n",
					 __func__);

				return -1;
			}

			if (stream_block_16)
				memcpy(ctx->tag, stream_block_16,
				       (unsigned int)taglen);
			ctx->taglen = taglen;
		}

		if (lws_genaes_openssl_init(ctx,
					    iv_or_nonce_ctr_or_data_unit_16))
			return -1;
	}

	if (ctx->mode == LWS_GAESM_GCM && !out) {
		/* AAD */

		if (!len)
			return 0;

		switch (ctx->op) {
		case LWS_GAESO_ENC:
			n = EVP_EncryptUpdate(ctx->ctx, NULL, &olen, in, (int)len);
			break;
		case LWS_GAESO_DEC:
			n = EVP_DecryptUpdate(ctx->ctx, NULL, &olen, in, (int)len);
			break;
		default:
			return -1;
		}
		if (n != 1) {
			lwsl_err("%s: set AAD failed\n",  __func__);
			lws_tls_err_describe_clear();
			lwsl_hexdump_err(in, len);
			return -1;
		}

		return 0;
	}

	return lws_genaes_openssl_update(ctx, in, len, out);
}
