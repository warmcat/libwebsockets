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
 *
 * lws_genmldsa binding to OpenSSL 3.5+'s own ML-DSA.
 *
 * The OpenSSL providers in use may not have ML-DSA even though the headers
 * do (eg, a FIPS provider that lacks it), so if OpenSSL won't make an ML-DSA
 * key we return 1, and lws_genmldsa uses its own implementation instead.
 *
 * OpenSSL's defaults are what lws_genmldsa promises: pure ML-DSA, with an
 * empty context string, and hedged signing.
 */

#include "private-lib-core.h"
#include "private-lib-tls-openssl.h"
#include "../private-genmldsa.h"

/* the probe for LWS_HAVE_OPENSSL_ML_DSA runs after the source list is made */
#if defined(LWS_HAVE_OPENSSL_ML_DSA)

#include <openssl/core_names.h>

int
lws_genmldsa_backend_set_key(struct lws_genmldsa_ctx *ctx, const uint8_t *seed,
			     const uint8_t *pk, uint8_t *pk_out)
{
	const struct lws_genmldsa_info *info = lws_genmldsa_info(ctx->alg);
	OSSL_PARAM params[2];
	EVP_PKEY *pkey = NULL;
	EVP_PKEY_CTX *pctx;
	int selection;
	size_t len;

	pctx = EVP_PKEY_CTX_new_from_name(NULL, info->name, NULL);
	if (!pctx) {
		lwsl_info("%s: OpenSSL has no %s, using lws's\n", __func__,
			  info->name);
		return 1;
	}

	/*
	 * The params point at our buffers, rather than making copies of the
	 * key material that we would have to wipe.  EVP_PKEY_fromdata() only
	 * reads them, but the OSSL_PARAM data member isn't const.
	 */

	if (seed) {
		params[0] = OSSL_PARAM_construct_octet_string(
				OSSL_PKEY_PARAM_ML_DSA_SEED, (void *)seed,
				LWS_GENMLDSA_SEED_LEN);
		selection = EVP_PKEY_KEYPAIR;
	} else {
		params[0] = OSSL_PARAM_construct_octet_string(
				OSSL_PKEY_PARAM_PUB_KEY, (void *)pk,
				info->pk_len);
		selection = EVP_PKEY_PUBLIC_KEY;
	}
	params[1] = OSSL_PARAM_construct_end();

	if (EVP_PKEY_fromdata_init(pctx) <= 0 ||
	    EVP_PKEY_fromdata(pctx, &pkey, selection, params) <= 0) {
		lwsl_err("%s: OpenSSL refused the %s key\n", __func__,
			 info->name);
		goto bail;
	}

	if (pk_out &&
	    (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
					    pk_out, info->pk_len, &len) <= 0 ||
	     len != info->pk_len))
		goto bail;

	EVP_PKEY_CTX_free(pctx);
	ctx->engine = pkey;

	return 0;

bail:
	EVP_PKEY_free(pkey);
	EVP_PKEY_CTX_free(pctx);

	return -1;
}

/* the signature alg and a ctx on the key, for signing or verifying */
static EVP_PKEY_CTX *
genmldsa_pctx(struct lws_genmldsa_ctx *ctx, EVP_SIGNATURE **sa)
{
	const struct lws_genmldsa_info *info = lws_genmldsa_info(ctx->alg);
	EVP_PKEY_CTX *pctx;

	*sa = EVP_SIGNATURE_fetch(NULL, info->name, NULL);
	if (!*sa)
		return NULL;

	pctx = EVP_PKEY_CTX_new_from_pkey(NULL, (EVP_PKEY *)ctx->engine, NULL);
	if (!pctx) {
		EVP_SIGNATURE_free(*sa);
		*sa = NULL;
	}

	return pctx;
}

/* OpenSSL wants a message pointer even for an empty message */
static const uint8_t *
genmldsa_msg(const uint8_t *msg)
{
	static const uint8_t empty;

	return msg ? msg : &empty;
}

int
lws_genmldsa_backend_sign(struct lws_genmldsa_ctx *ctx, const uint8_t *msg,
			  size_t msg_len, uint8_t *sig)
{
	const struct lws_genmldsa_info *info = lws_genmldsa_info(ctx->alg);
	size_t sig_len = info->sig_len;
	EVP_PKEY_CTX *pctx;
	EVP_SIGNATURE *sa;
	int n = -1;

	pctx = genmldsa_pctx(ctx, &sa);
	if (!pctx)
		return -1;

	if (EVP_PKEY_sign_message_init(pctx, sa, NULL) > 0 &&
	    EVP_PKEY_sign(pctx, sig, &sig_len, genmldsa_msg(msg),
			  msg_len) > 0 &&
	    sig_len == info->sig_len)
		n = 0;

	EVP_PKEY_CTX_free(pctx);
	EVP_SIGNATURE_free(sa);

	return n;
}

int
lws_genmldsa_backend_verify(struct lws_genmldsa_ctx *ctx, const uint8_t *msg,
			    size_t msg_len, const uint8_t *sig)
{
	const struct lws_genmldsa_info *info = lws_genmldsa_info(ctx->alg);
	EVP_PKEY_CTX *pctx;
	EVP_SIGNATURE *sa;
	int n = 1;

	pctx = genmldsa_pctx(ctx, &sa);
	if (!pctx)
		return -1;

	if (EVP_PKEY_verify_message_init(pctx, sa, NULL) > 0 &&
	    EVP_PKEY_verify(pctx, sig, info->sig_len, genmldsa_msg(msg),
			    msg_len) == 1)
		n = 0;

	EVP_PKEY_CTX_free(pctx);
	EVP_SIGNATURE_free(sa);

	return n;
}

void
lws_genmldsa_backend_destroy(struct lws_genmldsa_ctx *ctx)
{
	/* OpenSSL wipes the key material as it frees it */
	EVP_PKEY_free((EVP_PKEY *)ctx->engine);
	ctx->engine = NULL;
}

#endif
