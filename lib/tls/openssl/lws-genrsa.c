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
 *  lws_genrsa provides an RSA abstraction api in lws that works the
 *  same whether you are using openssl or mbedtls crypto functions underneath.
 */
#include "private-lib-core.h"
#include "private-lib-tls-openssl.h"
#if defined(LWS_HAVE_EVP_PKEY_GET_BN_PARAM)
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#endif

/*
 * Care: many openssl apis return 1 for success.  These are translated to the
 * lws convention of 0 for success.
 */

#if defined(USE_WOLFSSL) && defined(LWS_HAVE_wc_RsaPublicEncrypt_ex)
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/random.h>
#endif

static int mode_map_crypt[] = { RSA_PKCS1_PADDING, RSA_PKCS1_OAEP_PADDING },
	   mode_map_sig[]   = { RSA_PKCS1_PADDING, RSA_PKCS1_PSS_PADDING };

#if !defined(LWS_HAVE_EVP_PKEY_GET_BN_PARAM)
static int
rsa_pkey_wrap(struct lws_genrsa_ctx *ctx, RSA *rsa)
{
	EVP_PKEY *pkey;

	/* we have the RSA object filled up... wrap in a PKEY */

	pkey = EVP_PKEY_new();
	if (!pkey)
		return 1;

	/* bind the PKEY to the RSA key we just prepared */

	if (EVP_PKEY_assign_RSA(pkey, rsa) != 1) {
		lwsl_err("%s: EVP_PKEY_assign_RSA_KEY failed\n", __func__);
		goto bail;
	}

	/* pepare our PKEY_CTX with the PKEY */

	ctx->ctx = EVP_PKEY_CTX_new(pkey, NULL);
	EVP_PKEY_free(pkey);
	pkey = NULL;
	if (!ctx->ctx) {
		/*
		 * The PKEY owned the RSA, so freeing the PKEY freed it too:
		 * don't leave the caller a dangling ctx->rsa to free again
		 */
		ctx->rsa = NULL;
		goto bail;
	}

	return 0;

bail:
	if (pkey)
		EVP_PKEY_free(pkey);

	return 1;
}
#endif

#if defined(USE_WOLFSSL)
/*
 * A key imported without its private part has a zero d, and no factors.
 * wolfSSL does a private key operation with that all the same, and reports
 * success with a result that means nothing: so those ask this first.
 *
 * Returns 0 if the key has a private part.
 */
static int
rsa_wolfssl_no_private(struct lws_genrsa_ctx *ctx, const char *who)
{
	const BIGNUM *d = NULL;

	if (ctx->rsa) {
#if defined(LWS_HAVE_RSA_SET0_KEY)
		RSA_get0_key(ctx->rsa, NULL, NULL, &d);
#else
		d = ctx->rsa->d;
#endif
	}

	if (d && !BN_is_zero(d))
		return 0;

	lwsl_err("%s: the key has no private part\n", who);

	return 1;
}
#endif

/*
 * The EVP_PKEY the ctx was created around, to make per-call EVP_PKEY_CTX from
 * (wolfSSL has no EVP_PKEY_CTX_get0_pkey())
 */
static EVP_PKEY *
rsa_ctx_pkey(struct lws_genrsa_ctx *ctx)
{
#if defined(USE_WOLFSSL)
	return ctx->ctx->pkey;
#else
	return EVP_PKEY_CTX_get0_pkey(ctx->ctx);
#endif
}

int
lws_genrsa_create(struct lws_genrsa_ctx *ctx,
		  const struct lws_gencrypto_keyelem *el,
		  struct lws_context *context, enum enum_genrsa_mode mode,
		  enum lws_genhash_types oaep_hashid)
{
	int n;

	/* the caller must hand us a zeroed ctx; a still-live ctx is a misuse */
	if (ctx->created_mark == LWS_GENRSA_CTX_CREATED_MARK)
		return -1;

	memset(ctx, 0, sizeof(*ctx));
	ctx->context = context;
	ctx->mode = mode;

	/*
	 * OAEP needs a real hash for the OAEP and MGF1 digests... if the
	 * caller has no preference, use the RFC8017 default of SHA-1
	 */

	ctx->oaep_hashid = oaep_hashid;
	if (mode == LGRSAM_PKCS1_OAEP_PSS &&
	    oaep_hashid == LWS_GENHASH_TYPE_UNKNOWN)
		ctx->oaep_hashid = LWS_GENHASH_TYPE_SHA1;

	/* Step 1 + 2:
	 *
	 * convert the element MPIs to OpenSSL BIGNUMs and assemble the
	 * OpenSSL RSA key from them
	 */
#if defined(LWS_HAVE_EVP_PKEY_GET_BN_PARAM)
	{
		static const char *pnames[5] = {
			"e", "n", "d", "rsa-factor1", "rsa-factor2"
		};
		OSSL_PARAM_BLD *bld;
		OSSL_PARAM *params = NULL;
		EVP_PKEY_CTX *pctx;
		EVP_PKEY *pkey = NULL;
		BIGNUM *mpi[5] = { NULL, NULL, NULL, NULL, NULL };
		int m, ok = 0;

		/*
		 * BIGNUM OSSL_PARAMs have to be in the provider's native
		 * word layout, OSSL_PARAM_BLD_push_BN() takes care of that;
		 * the raw big-endian MPIs must not be given straight to
		 * OSSL_PARAM_construct_BN()
		 */

		for (m = 0; m < 5; m++)
			if (el[m].buf && el[m].len) {
				mpi[m] = BN_bin2bn(el[m].buf, (int)el[m].len,
						   NULL);
				if (!mpi[m]) {
					lwsl_notice("%s: mpi load failed\n",
						    __func__);
					goto bail_mpi;
				}
			}

		bld = OSSL_PARAM_BLD_new();
		if (!bld)
			goto bail_mpi;

		for (m = 0; m < 5; m++)
			if (mpi[m] &&
			    !OSSL_PARAM_BLD_push_BN(bld, pnames[m], mpi[m]))
				goto bail_bld;

		params = OSSL_PARAM_BLD_to_param(bld);
		if (!params)
			goto bail_bld;

		pctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
		if (!pctx)
			goto bail_params;
		if (EVP_PKEY_fromdata_init(pctx) <= 0 ||
		    EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_KEYPAIR,
				      params) <= 0) {
			EVP_PKEY_CTX_free(pctx);
			goto bail_params;
		}
		EVP_PKEY_CTX_free(pctx);

		ctx->ctx = EVP_PKEY_CTX_new(pkey, NULL);
		EVP_PKEY_free(pkey);
		if (!ctx->ctx)
			goto bail_params;

		ok = 1;

bail_params:
		OSSL_PARAM_free(params);
bail_bld:
		OSSL_PARAM_BLD_free(bld);
bail_mpi:
		for (m = 0; m < 5; m++)
			BN_clear_free(mpi[m]);

		if (ok) {
			ctx->created_mark = LWS_GENRSA_CTX_CREATED_MARK;
			return 0;
		}

		goto bail;
	}
#else
	for (n = 0; n < 5; n++) {
		ctx->bn[n] = BN_bin2bn(el[n].buf, SSL_SIZE_T_CAST(el[n].len), NULL);
		if (!ctx->bn[n]) {
			lwsl_notice("mpi load failed\n");
			goto bail;
		}
	}

	ctx->rsa = RSA_new();
	if (!ctx->rsa) {
		lwsl_notice("Failed to create RSA\n");
		goto bail;
	}

	/*
	 * Once the RSA owns a BIGNUM, it is freed with the RSA, so our
	 * ctx->bn[] copy of it is NULLed to stop bail: freeing it again.
	 *
	 * The key has to be given through the api where there is one: wolfSSL
	 * has the members to assign to, but a key made that way verifies
	 * nothing, it never learns that it was filled in.
	 */

#if defined(LWS_HAVE_RSA_SET0_KEY) || defined(OPENSSL_IS_BORINGSSL) || defined(OPENSSL_IS_AWSLC)
	if (RSA_set0_key(ctx->rsa, ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_N],
			 ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_E],
			 ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_D]) != 1) {
		lwsl_notice("RSA_set0_key failed\n");
		goto bail;
	}
	ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_N] = NULL;
	ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_E] = NULL;
	ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_D] = NULL;

	if (RSA_set0_factors(ctx->rsa, ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_P],
				       ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_Q]) != 1) {
		lwsl_notice("RSA_set0_factors failed\n");
		goto bail;
	}
#else
	ctx->rsa->e = ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_E];
	ctx->rsa->n = ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_N];
	ctx->rsa->d = ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_D];
	ctx->rsa->p = ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_P];
	ctx->rsa->q = ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_Q];
	ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_N] = NULL;
	ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_E] = NULL;
	ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_D] = NULL;
#endif
	ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_P] = NULL;
	ctx->bn[LWS_GENCRYPTO_RSA_KEYEL_Q] = NULL;

	if (!rsa_pkey_wrap(ctx, ctx->rsa)) {
		ctx->created_mark = LWS_GENRSA_CTX_CREATED_MARK;
		return 0;
	}
#endif

bail:
	for (n = 0; n < 5; n++)
		if (ctx->bn[n]) {
			BN_clear_free(ctx->bn[n]);
			ctx->bn[n] = NULL;
		}

#if !defined(LWS_HAVE_EVP_PKEY_GET_BN_PARAM)
	/* only the pre-OpenSSL 3 path makes one */
	if (ctx->rsa) {
		RSA_free(ctx->rsa);
		ctx->rsa = NULL;
	}
#endif

	return 1;
}

int
lws_genrsa_new_keypair(struct lws_context *context, struct lws_genrsa_ctx *ctx,
		       enum enum_genrsa_mode mode, struct lws_gencrypto_keyelem *el,
		       int bits)
{
#if !defined(LWS_HAVE_EVP_PKEY_GET_BN_PARAM)
	BIGNUM *bn;
#endif
	int n;

	/* the caller must hand us a zeroed ctx; a still-live ctx is a misuse */
	if (ctx->created_mark == LWS_GENRSA_CTX_CREATED_MARK)
		return -1;

	memset(ctx, 0, sizeof(*ctx));
	ctx->context = context;
	ctx->mode = mode;

#if defined(LWS_HAVE_EVP_PKEY_GET_BN_PARAM)
	{
		EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)bits);
		BIGNUM *mpi[5] = { NULL, NULL, NULL, NULL, NULL };

		if (!pkey) return -1;
		
		if (!EVP_PKEY_get_bn_param(pkey, "n", &mpi[LWS_GENCRYPTO_RSA_KEYEL_N]) ||
		    !EVP_PKEY_get_bn_param(pkey, "e", &mpi[LWS_GENCRYPTO_RSA_KEYEL_E]) ||
		    !EVP_PKEY_get_bn_param(pkey, "d", &mpi[LWS_GENCRYPTO_RSA_KEYEL_D]) ||
		    !EVP_PKEY_get_bn_param(pkey, "rsa-factor1", &mpi[LWS_GENCRYPTO_RSA_KEYEL_P]) ||
		    !EVP_PKEY_get_bn_param(pkey, "rsa-factor2", &mpi[LWS_GENCRYPTO_RSA_KEYEL_Q])) {
			goto cleanup_3;
		}

		for (n = 0; n < 5; n++) {
			if (BN_num_bytes(mpi[n])) {
				el[n].buf = lws_malloc(
					(unsigned int)BN_num_bytes(mpi[n]), "genrsakey");
				if (!el[n].buf)
					goto cleanup_3;
				el[n].len = (unsigned int)BN_num_bytes(mpi[n]);
				BN_bn2bin(mpi[n], el[n].buf);
			}
			BN_clear_free(mpi[n]);
			mpi[n] = NULL;
		}
		
		ctx->ctx = EVP_PKEY_CTX_new(pkey, NULL);
		EVP_PKEY_free(pkey);
		if (!ctx->ctx) goto cleanup;
		ctx->created_mark = LWS_GENRSA_CTX_CREATED_MARK;
		return 0;
cleanup_3:
		for (n = 0; n < 5; n++)
			if (mpi[n]) BN_clear_free(mpi[n]);
		EVP_PKEY_free(pkey);
		goto cleanup;
	}
#else
	ctx->rsa = RSA_new();
	if (!ctx->rsa) {
		lwsl_notice("Failed to create RSA\n");
		return -1;
	}

	bn = BN_new();
	if (!bn)
		goto cleanup_1;
	if (BN_set_word(bn, RSA_F4) != 1) {
		BN_free(bn);
		goto cleanup_1;
	}

	n = RSA_generate_key_ex(ctx->rsa, bits, bn, NULL);
	BN_clear_free(bn);
	if (n != 1)
		goto cleanup_1;

#if defined(LWS_HAVE_RSA_SET0_KEY) || defined(OPENSSL_IS_BORINGSSL) || defined(OPENSSL_IS_AWSLC)
	{
		const BIGNUM *mpi[5];

		RSA_get0_key(ctx->rsa, &mpi[LWS_GENCRYPTO_RSA_KEYEL_N],
			     &mpi[LWS_GENCRYPTO_RSA_KEYEL_E], &mpi[LWS_GENCRYPTO_RSA_KEYEL_D]);
		RSA_get0_factors(ctx->rsa, &mpi[LWS_GENCRYPTO_RSA_KEYEL_P],
				 &mpi[LWS_GENCRYPTO_RSA_KEYEL_Q]);
#else
	{
		BIGNUM *mpi[5] = { ctx->rsa->e, ctx->rsa->n, ctx->rsa->d,
				   ctx->rsa->p, ctx->rsa->q, };
#endif
		for (n = 0; n < 5; n++)
			if (BN_num_bytes(mpi[n])) {
				el[n].buf = lws_malloc(
					(unsigned int)BN_num_bytes(mpi[n]), "genrsakey");
				if (!el[n].buf)
					goto cleanup;
				el[n].len = (unsigned int)BN_num_bytes(mpi[n]);
				BN_bn2bin(mpi[n], el[n].buf);
			}
	}

	if (!rsa_pkey_wrap(ctx, ctx->rsa)) {
		ctx->created_mark = LWS_GENRSA_CTX_CREATED_MARK;
		return 0;
	}
#endif

cleanup:
	for (n = 0; n < LWS_GENCRYPTO_RSA_KEYEL_COUNT; n++)
		if (el[n].buf)
			lws_free_set_NULL(el[n].buf);
#if !defined(LWS_HAVE_EVP_PKEY_GET_BN_PARAM)
cleanup_1:
	RSA_free(ctx->rsa);
	ctx->rsa = NULL;
#endif

	return -1;
}

/*
 * in_len must be less than RSA_size(rsa) - 11 for the PKCS #1 v1.5
 * based padding modes
 */

/*
 * The legacy RSA_public_encrypt() / RSA_private_decrypt() with
 * RSA_PKCS1_OAEP_PADDING fix both the OAEP and the MGF1 digest to SHA-1, so
 * they can only serve PKCS#1 v1.5 and SHA-1 OAEP.  Any other OAEP hash, eg,
 * for JWE "RSA-OAEP-256", has to be selected on an EVP_PKEY_CTX, the only
 * path used on OpenSSL 3.  A backend that can't select it there must fail
 * the operation rather than quietly use SHA-1.
 *
 * wolfSSL is one that can't, although it has EVP_PKEY_CTX_set_rsa_oaep_md()
 * and it reports success: its EVP_PKEY_encrypt() and EVP_PKEY_decrypt() do
 * OAEP with SHA-1 whatever digest they were told to use.  wolfCrypt underneath
 * takes the OAEP hash, so the other hashes go straight to that.
 */

#if defined(LWS_HAVE_EVP_PKEY_GET_BN_PARAM) || \
    (defined(LWS_HAVE_EVP_PKEY_CTX_set_rsa_oaep_md) && !defined(USE_WOLFSSL))
#define LWS_GENRSA_EVP_CRYPT
#elif defined(USE_WOLFSSL) && defined(LWS_HAVE_wc_RsaPublicEncrypt_ex)
#define LWS_GENRSA_WOLFSSL_OAEP
#endif

#if !defined(LWS_HAVE_EVP_PKEY_GET_BN_PARAM)
static int
rsa_legacy_crypt_ok(struct lws_genrsa_ctx *ctx)
{
	if (ctx->mode != LGRSAM_PKCS1_OAEP_PSS ||
	    ctx->oaep_hashid == LWS_GENHASH_TYPE_SHA1)
		return 1;

#if !defined(LWS_GENRSA_EVP_CRYPT) && !defined(LWS_GENRSA_WOLFSSL_OAEP)
	lwsl_err("%s: this tls library can only do OAEP with SHA-1\n",
		 __func__);
#endif

	return 0;
}
#endif

#if defined(LWS_GENRSA_WOLFSSL_OAEP)
/*
 * OAEP with the ctx's hash, for both the OAEP and MGF1 digests, done by
 * wolfCrypt on the key inside the WOLFSSL_RSA: enc is nonzero to encrypt with
 * the public key, 0 to decrypt with the private one.
 *
 * Returns the number of bytes written to out, or -1.
 */
static int
rsa_wolfssl_oaep(struct lws_genrsa_ctx *ctx, int enc, const uint8_t *in,
		 size_t in_len, uint8_t *out, size_t out_max)
{
	enum wc_HashType ht;
	RsaKey *key;
	int mgf, n, lend = 0, have_rng = 0;
	WC_RNG rng;

	switch (ctx->oaep_hashid) {
	case LWS_GENHASH_TYPE_SHA256:
		ht = WC_HASH_TYPE_SHA256;
		mgf = WC_MGF1SHA256;
		break;
	case LWS_GENHASH_TYPE_SHA384:
		ht = WC_HASH_TYPE_SHA384;
		mgf = WC_MGF1SHA384;
		break;
	case LWS_GENHASH_TYPE_SHA512:
		ht = WC_HASH_TYPE_SHA512;
		mgf = WC_MGF1SHA512;
		break;
	default:
		lwsl_err("%s: unsupported OAEP hash\n", __func__);
		return -1;
	}

	/* the key the WOLFSSL_RSA was given has to have reached wolfCrypt */

	if (!ctx->rsa || !ctx->rsa->internal || !ctx->rsa->inSet) {
		lwsl_err("%s: no wolfCrypt key\n", __func__);
		return -1;
	}
	key = (RsaKey *)ctx->rsa->internal;

	if (in_len > 0x7fffffff || out_max > 0x7fffffff)
		return -1;

	/*
	 * Encryption needs an rng for the padding.  Decryption needs one for
	 * blinding, if wolfSSL was built to blind, which is its default: that
	 * one belongs to the wolfCrypt key, and newer wolfSSL only gives the
	 * key one when its own RSA apis first need it.  If it has none yet, it
	 * borrows ours for this operation.
	 */

#if defined(WC_RSA_BLINDING)
	lend = !enc && !key->rng;
#endif

	if (enc || lend) {
		if (wc_InitRng(&rng))
			return -1;
		have_rng = 1;
	}

	if (enc)
		n = wc_RsaPublicEncrypt_ex(in, (word32)in_len, out,
					   (word32)out_max, key, &rng,
					   WC_RSA_OAEP_PAD, ht, mgf, NULL, 0);
	else {
#if defined(WC_RSA_BLINDING)
		if (lend)
			key->rng = &rng;
#endif
		n = wc_RsaPrivateDecrypt_ex(in, (word32)in_len, out,
					    (word32)out_max, key,
					    WC_RSA_OAEP_PAD, ht, mgf, NULL, 0);
#if defined(WC_RSA_BLINDING)
		if (lend)
			key->rng = NULL;
#endif
	}

	if (have_rng)
		wc_FreeRng(&rng);

	if (n < 0) {
		lwsl_err("%s: %s failed: %d\n", __func__,
			 enc ? "encrypt" : "decrypt", n);
		return -1;
	}

	return n;
}
#endif

#if defined(LWS_GENRSA_EVP_CRYPT)
/*
 * For OAEP mode, the EVP_PKEY_CTX digest selection is reset by the per-call
 * operation init, so the OAEP and MGF1 digests must be (re)set on it each
 * time after the init and padding selection
 */
static int
rsa_oaep_set_md(EVP_PKEY_CTX *pctx, enum lws_genhash_types oaep_hashid)
{
	const EVP_MD *md = lws_gencrypto_openssl_hash_to_EVP_MD(oaep_hashid);

	if (!md)
		return -1;

	if (EVP_PKEY_CTX_set_rsa_oaep_md(pctx, md) != 1 ||
	    EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md) != 1)
		return -1;

	return 0;
}
#endif

int
lws_genrsa_public_encrypt(struct lws_genrsa_ctx *ctx, const uint8_t *in,
			  size_t in_len, uint8_t *out)
{
#if !defined(LWS_HAVE_EVP_PKEY_GET_BN_PARAM)
	if (rsa_legacy_crypt_ok(ctx)) {
		int n = RSA_public_encrypt(SSL_SIZE_T_CAST(in_len), in, out,
					   ctx->rsa, mode_map_crypt[ctx->mode]);
		if (n < 0) {
			lwsl_err("%s: RSA_public_encrypt failed\n", __func__);
			lws_tls_err_describe_clear();
			return -1;
		}

		return n;
	}
#endif
#if defined(LWS_GENRSA_WOLFSSL_OAEP)
	return rsa_wolfssl_oaep(ctx, 1, in, in_len, out,
				(size_t)RSA_size(ctx->rsa));
#elif defined(LWS_GENRSA_EVP_CRYPT)
	{
		size_t out_len = (size_t)EVP_PKEY_size(rsa_ctx_pkey(ctx));

		if (EVP_PKEY_encrypt_init(ctx->ctx) <= 0 ||
		    EVP_PKEY_CTX_set_rsa_padding(ctx->ctx,
					mode_map_crypt[ctx->mode]) <= 0 ||
		    (ctx->mode == LGRSAM_PKCS1_OAEP_PSS &&
		     rsa_oaep_set_md(ctx->ctx, ctx->oaep_hashid) < 0) ||
		    EVP_PKEY_encrypt(ctx->ctx, out, &out_len, in, in_len) <= 0) {
			lwsl_err("%s: EVP_PKEY_encrypt failed\n", __func__);
			lws_tls_err_describe_clear();
			return -1;
		}

		return (int)out_len;
	}
#else
	return -1;
#endif
}

int
lws_genrsa_private_encrypt(struct lws_genrsa_ctx *ctx, const uint8_t *in,
			   size_t in_len, uint8_t *out)
{
#if defined(LWS_HAVE_EVP_PKEY_GET_BN_PARAM)
	size_t out_len = (size_t)EVP_PKEY_size(EVP_PKEY_CTX_get0_pkey(ctx->ctx));
	if (EVP_PKEY_sign_init(ctx->ctx) <= 0 ||
	    EVP_PKEY_CTX_set_rsa_padding(ctx->ctx, mode_map_crypt[ctx->mode]) <= 0 ||
	    EVP_PKEY_sign(ctx->ctx, out, &out_len, in, in_len) <= 0) {
		lwsl_err("%s: EVP_PKEY_sign failed\n", __func__);
		lws_tls_err_describe_clear();
		return -1;
	}
	return (int)out_len;
#else
	int n;

#if defined(USE_WOLFSSL)
	if (rsa_wolfssl_no_private(ctx, __func__))
		return -1;
#endif

	n = RSA_private_encrypt(SSL_SIZE_T_CAST(in_len), in, out, ctx->rsa,
				mode_map_crypt[ctx->mode]);
	if (n < 0) {
		lwsl_err("%s: RSA_private_encrypt failed\n", __func__);
		lws_tls_err_describe_clear();
		return -1;
	}

	return n;
#endif
}

int
lws_genrsa_public_decrypt(struct lws_genrsa_ctx *ctx, const uint8_t *in,
			  size_t in_len, uint8_t *out, size_t out_max)
{
#if defined(LWS_HAVE_EVP_PKEY_GET_BN_PARAM)
	size_t out_len = out_max;

	/*
	 * For the v1.5 padding modes OpenSSL bounds the plaintext by the
	 * modulus size and not by the `outsize` it was given, so lws must
	 * enforce the caller's buffer size itself
	 */

	if (out_max < (size_t)EVP_PKEY_size(EVP_PKEY_CTX_get0_pkey(ctx->ctx))) {
		lwsl_err("%s: out_max %d too small for key\n", __func__,
			 (int)out_max);

		return -1;
	}

	if (EVP_PKEY_verify_recover_init(ctx->ctx) <= 0 ||
	    EVP_PKEY_CTX_set_rsa_padding(ctx->ctx, mode_map_crypt[ctx->mode]) <= 0 ||
	    EVP_PKEY_verify_recover(ctx->ctx, out, &out_len, in, in_len) <= 0) {
		lwsl_err("%s: EVP_PKEY_verify_recover failed\n", __func__);
		return -1;
	}
	return (int)out_len;
#else
	int n;

	/* RSA_public_decrypt() bounds `out` by the modulus size, not out_max */

	if (out_max < (size_t)RSA_size(ctx->rsa)) {
		lwsl_err("%s: out_max %d too small for key\n", __func__,
			 (int)out_max);

		return -1;
	}

	n = RSA_public_decrypt(SSL_SIZE_T_CAST(in_len), in, out, ctx->rsa,
			       mode_map_crypt[ctx->mode]);
	if (n < 0) {
		lwsl_err("%s: RSA_public_decrypt failed\n", __func__);
		return -1;
	}

	return n;
#endif
}

int
lws_genrsa_private_decrypt(struct lws_genrsa_ctx *ctx, const uint8_t *in,
			   size_t in_len, uint8_t *out, size_t out_max)
{
#if !defined(LWS_HAVE_EVP_PKEY_GET_BN_PARAM)
	if (rsa_legacy_crypt_ok(ctx)) {
		int n;

#if defined(USE_WOLFSSL)
		if (rsa_wolfssl_no_private(ctx, __func__))
			return -1;
#endif

		/*
		 * RSA_private_decrypt() bounds `out` by the modulus size, not
		 * out_max
		 */

		if (out_max < (size_t)RSA_size(ctx->rsa)) {
			lwsl_err("%s: out_max %d too small for key\n",
				 __func__, (int)out_max);

			return -1;
		}

		n = RSA_private_decrypt(SSL_SIZE_T_CAST(in_len), in, out,
					ctx->rsa, mode_map_crypt[ctx->mode]);
		if (n < 0) {
			lwsl_err("%s: RSA_private_decrypt failed\n", __func__);
			lws_tls_err_describe_clear();
			return -1;
		}

		return n;
	}
#endif
#if defined(LWS_GENRSA_WOLFSSL_OAEP)
	if (rsa_wolfssl_no_private(ctx, __func__))
		return -1;

	/* the same bound on out as the other ways to decrypt have */

	if (out_max < (size_t)RSA_size(ctx->rsa)) {
		lwsl_err("%s: out_max %d too small for key\n", __func__,
			 (int)out_max);

		return -1;
	}

	return rsa_wolfssl_oaep(ctx, 0, in, in_len, out, out_max);
#elif defined(LWS_GENRSA_EVP_CRYPT)
	{
		size_t out_len = out_max;

		/*
		 * For the v1.5 padding modes OpenSSL bounds the plaintext by
		 * the modulus size and not by the `outsize` it was given, so
		 * lws must enforce the caller's buffer size itself
		 */

		if (out_max < (size_t)EVP_PKEY_size(rsa_ctx_pkey(ctx))) {
			lwsl_err("%s: out_max %d too small for key\n",
				 __func__, (int)out_max);

			return -1;
		}

		if (EVP_PKEY_decrypt_init(ctx->ctx) <= 0 ||
		    EVP_PKEY_CTX_set_rsa_padding(ctx->ctx,
					mode_map_crypt[ctx->mode]) <= 0 ||
		    (ctx->mode == LGRSAM_PKCS1_OAEP_PSS &&
		     rsa_oaep_set_md(ctx->ctx, ctx->oaep_hashid) < 0) ||
		    EVP_PKEY_decrypt(ctx->ctx, out, &out_len, in, in_len) <= 0) {
			lwsl_err("%s: EVP_PKEY_decrypt failed\n", __func__);
			lws_tls_err_describe_clear();
			return -1;
		}

		return (int)out_len;
	}
#else
	return -1;
#endif
}

/*
 * Selects the PSS salt length both lws_genrsa_hash_sign() and
 * lws_genrsa_hash_sig_verify() use, -1 (= the digest's length).  A backend
 * that can't select it on an EVP_PKEY_CTX, wolfSSL before 5.8.2, has no PSS
 * there at all: the operation fails.
 *
 * Returns 1 if selected, else 0.
 */
static int
rsa_evp_pss_saltlen(EVP_PKEY_CTX *pctx)
{
#if defined(LWS_HAVE_EVP_PKEY_CTX_set_rsa_pss_saltlen)
	return EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, -1) > 0;
#else
	(void)pctx;
	lwsl_err("%s: this tls library has no RSA-PSS\n", __func__);

	return 0;
#endif
}

/*
 * Verify a signature over the digest `in` with a per-call EVP_PKEY_CTX, since
 * the padding mode, digest and PSS salt length can only be selected after the
 * verify operation has been initialized on it.
 *
 * This is also the only PSS verify path on the legacy (pre-OpenSSL 3)
 * backends: the RSA_* level RSA_verify_PKCS1_PSS[_mgf1]() only decode an EM
 * that was already recovered from the signature with the public key, they do
 * no RSA operation themselves.
 *
 * Salt length -1 (= digest length) matches what lws_genrsa_hash_sign() uses.
 *
 * Returns 1 if the signature is good, else 0.
 */
static int
rsa_evp_hash_sig_verify(struct lws_genrsa_ctx *ctx, const uint8_t *in,
			enum lws_genhash_types hash_type, const uint8_t *sig,
			size_t sig_len)
{
	const EVP_MD *md = lws_gencrypto_openssl_hash_to_EVP_MD(hash_type);
	EVP_PKEY *pkey = rsa_ctx_pkey(ctx);
	EVP_PKEY_CTX *pctx;
	int ok;

	/* RFC8017 8.1.2 / 8.2.2 step 1: the signature must be exactly k bytes */

	if (!md || !pkey || sig_len != (size_t)EVP_PKEY_size(pkey))
		return 0;

	pctx = EVP_PKEY_CTX_new(pkey, NULL);
	if (!pctx)
		return 0;

	/* Care: these apis return 1 for success */

	ok = EVP_PKEY_verify_init(pctx) > 0 &&
	     EVP_PKEY_CTX_set_rsa_padding(pctx, mode_map_sig[ctx->mode]) > 0 &&
	     EVP_PKEY_CTX_set_signature_md(pctx, md) > 0 &&
	     (ctx->mode != LGRSAM_PKCS1_OAEP_PSS ||
	      rsa_evp_pss_saltlen(pctx)) &&
	     EVP_PKEY_verify(pctx, sig, sig_len, in,
			     lws_genhash_size(hash_type)) == 1;

	EVP_PKEY_CTX_free(pctx);

	return ok;
}

int
lws_genrsa_hash_sig_verify(struct lws_genrsa_ctx *ctx, const uint8_t *in,
			 enum lws_genhash_types hash_type, const uint8_t *sig,
			 size_t sig_len)
{
	int n = lws_gencrypto_openssl_hash_to_NID(hash_type);

	if (n < 0)
		return -1;

	switch(ctx->mode) {
	case LGRSAM_PKCS1_1_5:
#if defined(LWS_HAVE_EVP_PKEY_GET_BN_PARAM)
		n = rsa_evp_hash_sig_verify(ctx, in, hash_type, sig, sig_len);
#else
		n = RSA_verify(n, in, (unsigned int)lws_genhash_size(hash_type),
			       (uint8_t *)sig, (unsigned int)sig_len, ctx->rsa);
#endif
		break;
	case LGRSAM_PKCS1_OAEP_PSS:
		n = rsa_evp_hash_sig_verify(ctx, in, hash_type, sig, sig_len);
		break;
	default:
		return -1;
	}

	if (n != 1) {
		lwsl_notice("%s: fail\n", __func__);
		lws_tls_err_describe_clear();

		return -1;
	}

	return 0;
}

int
lws_genrsa_hash_sign(struct lws_genrsa_ctx *ctx, const uint8_t *in,
		       enum lws_genhash_types hash_type, uint8_t *sig,
		       size_t sig_len)
{
	int n = lws_gencrypto_openssl_hash_to_NID(hash_type),
	    h = (int)lws_genhash_size(hash_type);
	unsigned int used = 0;
	const EVP_MD *md = NULL;

	if (n < 0)
		return -1;

#if defined(USE_WOLFSSL)
	if (rsa_wolfssl_no_private(ctx, __func__))
		return -1;
#endif

	switch(ctx->mode) {
	case LGRSAM_PKCS1_1_5:
#if defined(LWS_HAVE_EVP_PKEY_GET_BN_PARAM)
		{
			EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(EVP_PKEY_CTX_get0_pkey(ctx->ctx), NULL);
			size_t slen = sig_len;
			md = lws_gencrypto_openssl_hash_to_EVP_MD(hash_type);
			if (!pctx || !md) {
				if (pctx) EVP_PKEY_CTX_free(pctx);
				goto bail;
			}
			if (EVP_PKEY_sign_init(pctx) <= 0 ||
			    EVP_PKEY_CTX_set_rsa_padding(pctx, mode_map_sig[ctx->mode]) <= 0 ||
			    EVP_PKEY_CTX_set_signature_md(pctx, md) <= 0 ||
			    EVP_PKEY_sign(pctx, sig, &slen, in, (size_t)h) <= 0) {
				EVP_PKEY_CTX_free(pctx);
				goto bail;
			}
			used = (unsigned int)slen;
			EVP_PKEY_CTX_free(pctx);
		}
#else
		if (RSA_sign(n, in, (unsigned int)h, sig, &used, ctx->rsa) != 1) {
			lwsl_err("%s: RSA_sign failed\n", __func__);

			goto bail;
		}
#endif
		break;

	case LGRSAM_PKCS1_OAEP_PSS:
		{
			/*
			 * `in` is already the digest, so this is a sign-of-
			 * hash, not a digest-and-sign; and the PSS padding and
			 * salt length can only be selected after the sign
			 * operation has been initialized on the ctx, so it has
			 * to be a per-call one like the v1.5 arm above.
			 *
			 * Salt length -1 (= digest length) matches what
			 * lws_genrsa_hash_sig_verify() requires.
			 *
			 * Care: these apis return 1 for success.
			 */
			EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(
						rsa_ctx_pkey(ctx), NULL);
			size_t slen = sig_len;

			md = lws_gencrypto_openssl_hash_to_EVP_MD(hash_type);
			if (!pctx || !md) {
				if (pctx)
					EVP_PKEY_CTX_free(pctx);
				goto bail;
			}

			if (EVP_PKEY_sign_init(pctx) <= 0 ||
			    EVP_PKEY_CTX_set_rsa_padding(pctx,
					    mode_map_sig[ctx->mode]) <= 0 ||
			    EVP_PKEY_CTX_set_signature_md(pctx, md) <= 0 ||
			    !rsa_evp_pss_saltlen(pctx) ||
			    EVP_PKEY_sign(pctx, sig, &slen, in,
					  (size_t)h) <= 0) {
				lwsl_err("%s: PSS sign failed\n", __func__);
				lws_tls_err_describe_clear();
				EVP_PKEY_CTX_free(pctx);
				goto bail;
			}

			used = (unsigned int)slen;
			EVP_PKEY_CTX_free(pctx);
		}
		break;

	default:
		return -1;
	}

	return (int)used;

bail:
	return -1;
}

void
lws_genrsa_destroy(struct lws_genrsa_ctx *ctx)
{
	if (ctx->ctx) {
		EVP_PKEY_CTX_free(ctx->ctx);
		ctx->ctx = NULL;
	}

	ctx->rsa = NULL;
	ctx->created_mark = 0;
}
