/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2021 Andy Green <andy@warmcat.com>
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

#include "private-lib-core.h"
#include "private-lib-cose.h"

lws_cose_sig_alg_t *
lws_cose_sign_alg_create(struct lws_context *cx, const lws_cose_key_t *ck,
		    cose_param_t cose_alg, int op)
{
	lws_cose_sig_alg_t *alg = lws_zalloc(sizeof(*alg), __func__);
	const struct lws_gencrypto_keyelem *ke;
	enum lws_genhmac_types ghm;
	enum lws_genhash_types gh;
	const char *crv;

	if (!alg)
		return NULL;

	alg->cose_alg = cose_alg;
	alg->cose_key = ck;

	int type = 0;

	switch (cose_alg) {

	/* ECDSA algs */

	case LWSCOSE_WKAECDSA_ALG_ES256: /* ECDSA w/ SHA-256 */
		crv = "P-256";
		gh = LWS_GENHASH_TYPE_SHA256;
		alg->keybits = 256;
		type = 1;
		break;
	case LWSCOSE_WKAECDSA_ALG_ES384: /* ECDSA w/ SHA-384 */
		crv = "P-384";
		gh = LWS_GENHASH_TYPE_SHA384;
		alg->keybits = 384;
		type = 1;
		break;
	case LWSCOSE_WKAECDSA_ALG_ES512: /* ECDSA w/ SHA-512 */
		crv = "P-521";
		gh = LWS_GENHASH_TYPE_SHA512;
		alg->keybits = 521;
		type = 1;
		break;

	case LWSCOSE_WKAEDDSA_ALG_EDDSA:
		type = 2;
		break;

	case LWSCOSE_WKAMLDSA_ALG_ML_DSA_44:
	case LWSCOSE_WKAMLDSA_ALG_ML_DSA_65:
	case LWSCOSE_WKAMLDSA_ALG_ML_DSA_87:
		type = 5;
		break;


	/* HMAC algs */

	case LWSCOSE_WKAHMAC_256_64:
		ghm = LWS_GENHMAC_TYPE_SHA256;
		alg->keybits = 64;
		type = 3;
		break;
	case LWSCOSE_WKAHMAC_256_256:
		ghm = LWS_GENHMAC_TYPE_SHA256;
		alg->keybits = 256;
		type = 3;
		break;
	case LWSCOSE_WKAHMAC_384_384:
		ghm = LWS_GENHMAC_TYPE_SHA384;
		alg->keybits = 384;
		type = 3;
		break;
	case LWSCOSE_WKAHMAC_512_512:
		ghm = LWS_GENHMAC_TYPE_SHA512;
		alg->keybits = 512;
		type = 3;
		break;

	/* RSASSA algs */

	case LWSCOSE_WKARSA_ALG_RS256:
		gh = LWS_GENHASH_TYPE_SHA256;
		type = 4;
		break;

	case LWSCOSE_WKARSA_ALG_RS384:
		gh = LWS_GENHASH_TYPE_SHA384;
		type = 4;
		break;

	case LWSCOSE_WKARSA_ALG_RS512:
		gh = LWS_GENHASH_TYPE_SHA512;
		type = 4;
		break;

	default:
		lwsl_warn("%s: unsupported alg %lld\n", __func__,
				(long long)cose_alg);
		goto bail_hmac;
	}

	switch (type) {
	case 1: /* ECDSA */
		/* the key is good for this? */

		if (lws_cose_key_checks(ck, LWSCOSE_WKKTV_EC2, cose_alg,
					op, crv))
			goto bail_ecdsa;

		if (lws_genhash_init(&alg->hash_ctx, gh))
			goto bail_ecdsa;

		if (lws_genecdsa_create(&alg->u.ecdsactx, cx, lws_ec_curves)) {
			lwsl_notice("%s: lws_genrsa_public_decrypt_create\n",
				    __func__);
			goto bail_ecdsa1;
		}

		if (lws_genecdsa_set_key(&alg->u.ecdsactx, ck->e)) {
			lwsl_notice("%s: ec key import fail\n", __func__);
			goto bail_ecdsa2;
		}
		break;

	case 2: /* EDDSA */
		if (lws_cose_key_checks(ck, LWSCOSE_WKKTV_OKP, cose_alg, op, NULL))
			goto bail_ecdsa;

		if (lws_geneddsa_create(&alg->u.ecdsactx, cx, lws_ec_curves))
			goto bail_ecdsa1;

		if (lws_geneddsa_set_key(&alg->u.ecdsactx, ck->e))
			goto bail_ecdsa2;
		break;

	case 5: /* ML-DSA (RFC9964), over the whole Sig_structure */
	{
		struct lws_gencrypto_keyelem el[LWS_GENCRYPTO_MLDSA_KEYEL_COUNT];

		if (lws_cose_key_checks(ck, LWSCOSE_WKKTV_AKP, cose_alg, op,
					NULL))
			goto bail_hmac;

		el[LWS_GENCRYPTO_MLDSA_KEYEL_PK] =
				ck->e[LWS_GENCRYPTO_MLDSA_KEYEL_PK];
		/* signing needs the seed, the pk must be the one it makes */
		el[LWS_GENCRYPTO_MLDSA_KEYEL_SEED] =
				ck->e[LWS_GENCRYPTO_MLDSA_KEYEL_SEED];

		if (lws_genmldsa_create(&alg->u.mldsactx, cx,
			(enum lws_genmldsa_alg)lws_cose_alg_to_mldsa(cose_alg)))
			goto bail_hmac;
		if (lws_genmldsa_set_key(&alg->u.mldsactx, el)) {
			lwsl_notice("%s: ML-DSA key import fail\n", __func__);
			lws_genmldsa_destroy(&alg->u.mldsactx);
			goto bail_hmac;
		}
		break;
	}

	case 3: /* HMAC */
		/*
		 * RFC9052 7: an HMAC uses the MAC key ops, not the signature
		 * ones our caller asked about
		 */
		if (lws_cose_key_checks(ck, LWSCOSE_WKKTV_SYMMETRIC, cose_alg,
					op == LWSCOSE_WKKO_SIGN ?
						LWSCOSE_WKKO_MAC_CREATE :
						LWSCOSE_WKKO_MAC_VERIFY, NULL))
			goto bail_hmac;

		ke = &ck->e[LWS_GENCRYPTO_OCT_KEYEL_K];
		if (!ke->buf || !ke->len) {
			lwsl_notice("%s: symmetric key has no k\n", __func__);
			goto bail_hmac;
		}
		if (lws_genhmac_init(&alg->u.hmacctx, ghm, ke->buf, ke->len))
			goto bail_hmac;
		break;

	case 4: /* RSASSA */
		if (lws_cose_key_checks(ck, LWSCOSE_WKKTV_RSA, cose_alg,
					op, NULL))
			goto bail_hmac;

		/*
		 * We will be asked to produce a modulus-sized signature into
		 * alg->rhash, and the crypto layer only knows the modulus
		 * size... refuse a key whose signature would not fit
		 */

		if (!ck->e[LWS_GENCRYPTO_RSA_KEYEL_N].len ||
		    ck->e[LWS_GENCRYPTO_RSA_KEYEL_N].len > sizeof(alg->rhash)) {
			lwsl_warn("%s: bad RSA modulus size %u\n", __func__,
				  ck->e[LWS_GENCRYPTO_RSA_KEYEL_N].len);
			goto bail_hmac;
		}

		alg->keybits = (int)ck->e[LWS_GENCRYPTO_RSA_KEYEL_N].len * 8;

		if (lws_genhash_init(&alg->hash_ctx, gh))
			goto bail_hmac;

		if (lws_genrsa_create(&alg->u.rsactx, ck->e, cx,
				      LGRSAM_PKCS1_1_5, gh)) {
			lwsl_notice("%s: lws_genrsa_create fail\n", __func__);
			goto bail_ecdsa1; /* the hash ctx exists */
		}
		break;
	}

	return alg;

bail_ecdsa2:
	lws_genec_destroy(&alg->u.ecdsactx);
bail_ecdsa1:
	lws_genhash_destroy(&alg->hash_ctx, NULL);
bail_ecdsa:
	lws_free(alg);

	return NULL;

bail_hmac:
	lws_free(alg);

	return NULL;
}

int
lws_cose_sign_alg_hash(lws_cose_sig_alg_t *alg, const uint8_t *in, size_t in_len)
{
#if defined(VERBOSE)
	lwsl_hexdump_debug(in, in_len);
#endif

	switch (alg->cose_alg) {

	case LWSCOSE_WKAHMAC_256_64:
	case LWSCOSE_WKAHMAC_256_256:
	case LWSCOSE_WKAHMAC_384_384:
	case LWSCOSE_WKAHMAC_512_512:
		return lws_genhmac_update(&alg->u.hmacctx, in, in_len);

	case LWSCOSE_WKAEDDSA_ALG_EDDSA:
	case LWSCOSE_WKAMLDSA_ALG_ML_DSA_44:
	case LWSCOSE_WKAMLDSA_ALG_ML_DSA_65:
	case LWSCOSE_WKAMLDSA_ALG_ML_DSA_87:
	{
		uint8_t *n;
		n = lws_realloc(alg->eddsa_in, alg->eddsa_in_len + in_len, "eddsa sigin");
		if (!n)
			return -1;
		alg->eddsa_in = n;
		memcpy(alg->eddsa_in + alg->eddsa_in_len, in, in_len);
		alg->eddsa_in_len += in_len;
		return 0;
	}
	}

	/* EC, rsa are just making the hash before signing */

	return lws_genhash_update(&alg->hash_ctx, in, in_len);
}

/*
 * We fill up alg-> rhash and rhash_len with the results, and destroy the
 * crypto pieces cleanly.  Call lws_cose_sign_alg_destroy() afterwards to
 * clean up the alg itself.
 *
 * Every way the signature or MAC cannot be produced must set alg->failed,
 * which is the only thing the emitter checks: otherwise it emits whatever is
 * in rhash / rhash_len (nothing, or a zero tag) as a good one.
 */

void
lws_cose_sign_alg_complete(lws_cose_sig_alg_t *alg)
{
	uint8_t digest[LWS_GENHASH_LARGEST];
	unsigned int bytes;
	uint8_t htype;

	if (alg->completed)
		return;

	switch (alg->cose_alg) {
	case LWSCOSE_WKAECDSA_ALG_ES256: /* ECDSA w/ SHA-256 */
	case LWSCOSE_WKAECDSA_ALG_ES384: /* ECDSA w/ SHA-384 */
	case LWSCOSE_WKAECDSA_ALG_ES512: /* ECDSA w/ SHA-512 */
		bytes = (unsigned int)lws_gencrypto_bits_to_bytes(alg->keybits);
		if (lws_genhash_destroy(&alg->hash_ctx, digest))
			alg->failed = 1;
		alg->rhash_len = 0;
		lwsl_notice("alg keybits %d hs %d\n", (int)alg->keybits,
			    (int)lws_genhash_size(alg->hash_ctx.type));
		if (!alg->failed &&
		    lws_genecdsa_hash_sign_jws(&alg->u.ecdsactx, digest,
						alg->hash_ctx.type,
						(int)alg->keybits, alg->rhash,
						2u * bytes) >= 0)
			alg->rhash_len = (int)(2 * bytes);
		else
			alg->failed = 1;

		lws_genec_destroy(&alg->u.ecdsactx);
		break;

	case LWSCOSE_WKAEDDSA_ALG_EDDSA:
	{
		int len;
		if (!alg->failed) {
			len = lws_geneddsa_hash_sign_jws(&alg->u.ecdsactx, alg->eddsa_in,
						alg->eddsa_in_len, alg->rhash,
						sizeof(alg->rhash));
			if (len >= 0)
				alg->rhash_len = len;
			else
				alg->failed = 1;
		} else {
			alg->failed = 1;
		}

		lws_genec_destroy(&alg->u.ecdsactx);
		lws_free_set_NULL(alg->eddsa_in);
		break;
	}

	case LWSCOSE_WKAMLDSA_ALG_ML_DSA_44:
	case LWSCOSE_WKAMLDSA_ALG_ML_DSA_65:
	case LWSCOSE_WKAMLDSA_ALG_ML_DSA_87:
	{
		const struct lws_genmldsa_info *info = lws_genmldsa_info(
				alg->u.mldsactx.alg);

		/* an empty Sig_structure can't happen, but costs nothing */

		if (!alg->failed && info &&
		    !lws_genmldsa_sign(&alg->u.mldsactx, alg->eddsa_in,
				       alg->eddsa_in_len, alg->rhash,
				       sizeof(alg->rhash)))
			alg->rhash_len = info->sig_len;
		else
			alg->failed = 1;

		lws_genmldsa_destroy(&alg->u.mldsactx);
		lws_free_set_NULL(alg->eddsa_in);
		break;
	}

	case LWSCOSE_WKAHMAC_256_64:
	case LWSCOSE_WKAHMAC_256_256:
	case LWSCOSE_WKAHMAC_384_384:
	case LWSCOSE_WKAHMAC_512_512:
		alg->rhash_len = (int)lws_genhmac_size(alg->u.hmacctx.type);
		if (alg->cose_alg == LWSCOSE_WKAHMAC_256_64)
			alg->rhash_len = 8;

		if (lws_genhmac_destroy(&alg->u.hmacctx, alg->rhash)) {
			lwsl_err("%s: destroy failed\n", __func__);
			memset(alg->rhash, 0, sizeof(alg->rhash));
			alg->rhash_len = 0;
			alg->failed = 1;
		}
		break;

	case LWSCOSE_WKARSA_ALG_RS256:
	case LWSCOSE_WKARSA_ALG_RS384:
	case LWSCOSE_WKARSA_ALG_RS512:
		bytes = (unsigned int)lws_gencrypto_bits_to_bytes(alg->keybits);
		htype = alg->hash_ctx.type;

		if (!lws_genhash_destroy(&alg->hash_ctx, digest) &&
		    !alg->failed &&
		    lws_genrsa_hash_sign(&alg->u.rsactx, digest, htype,
					 alg->rhash, bytes) >= 0)
			alg->rhash_len = (int)bytes;
		else {
			lwsl_err("%s: lws_genrsa_hash_sign\n", __func__);
			alg->failed = 1;
		}

		lws_genrsa_destroy(&alg->u.rsactx);
		break;

	default:
		break;
	}

	alg->completed = 1;
}

void
lws_cose_sign_alg_destroy(lws_cose_sig_alg_t **_alg)
{
	lws_dll2_remove(&(*_alg)->list);
	lws_cose_sign_alg_complete(*_alg);
	if ((*_alg)->eddsa_in)
		lws_free_set_NULL((*_alg)->eddsa_in);
	lws_free_set_NULL(*_alg);
}
