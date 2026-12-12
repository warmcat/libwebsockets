/*
 * lws-api-test-cose: ML-DSA (RFC9964)
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 */

#include <libwebsockets.h>
#include <string.h>
#include <stdlib.h>

#include "mldsa-kat.h"

#define OUT_MAX 8192

static const struct {
	const char	*name;
	cose_param_t	alg;
} algs[] = {
	{ "ML-DSA-44",	LWSCOSE_WKAMLDSA_ALG_ML_DSA_44 },
	{ "ML-DSA-65",	LWSCOSE_WKAMLDSA_ALG_ML_DSA_65 },
	{ "ML-DSA-87",	LWSCOSE_WKAMLDSA_ALG_ML_DSA_87 },
};

static const uint8_t payload[] = "lws ML-DSA COSE round trip";

/* a single COSE_Key into a new set of its own */

static int
import1(lws_dll2_owner_t *set, const uint8_t *in, size_t len)
{
	lws_cose_key_t *ck = lws_cose_key_import(NULL, NULL, NULL, in, len);

	lws_dll2_owner_clear(set);
	if (!ck)
		return 1;
	lws_dll2_add_tail(&ck->list, set);

	return 0;
}

/* a COSE_Sign1 of payload by ck, from set, into out */

static int
sign1(struct lws_context *cx, lws_dll2_owner_t *set, const lws_cose_key_t *ck,
      cose_param_t alg, uint8_t *out, size_t *out_len)
{
	enum lws_lec_pctx_ret n;
	lws_cose_sign_create_info_t i;
	struct lws_cose_sign_context *csc;
	lws_lec_pctx_t lec;
	size_t tot = 0;

	memset(&i, 0, sizeof(i));
	i.cx			= cx;
	i.keyset		= set;
	i.lec			= &lec;
	i.sigtype		= SIGTYPE_SINGLE;
	i.inline_payload_len	= sizeof(payload) - 1;
	i.flags			= LCSC_FL_ADD_CBOR_TAG;

	lws_lec_init(&lec, out, OUT_MAX);

	csc = lws_cose_sign_create(&i);
	if (!csc)
		return 1;

	if (lws_cose_sign_add(csc, alg, ck))
		goto bail;

	do {
		n = lws_cose_sign_payload_chunk(csc, payload,
						 i.inline_payload_len);
		if (n == LWS_LECPCTX_RET_FAIL)
			goto bail;

		tot += lec.used;
		if (tot >= OUT_MAX && n == LWS_LECPCTX_RET_AGAIN)
			goto bail;

		lws_lec_setbuf(&lec, out + tot, OUT_MAX - tot);
	} while (n == LWS_LECPCTX_RET_AGAIN);

	lws_cose_sign_destroy(&csc);
	*out_len = tot;

	return 0;

bail:
	lws_cose_sign_destroy(&csc);

	return 1;
}

/* 0 if the COSE_Sign1 validates with the first key in set */

static int
validate(struct lws_context *cx, lws_dll2_owner_t *set, const uint8_t *in,
	 size_t in_len)
{
	lws_cose_validate_create_info_t info;
	struct lws_cose_validate_context *cps;
	lws_cose_validate_res_t *res;
	lws_dll2_owner_t *o;
	int n = 1;

	memset(&info, 0, sizeof(info));
	info.cx		= cx;
	info.keyset	= set;
	info.sigtype	= SIGTYPE_SINGLE;

	cps = lws_cose_validate_create(&info);
	if (!cps)
		return 1;

	if (lws_cose_validate_chunk(cps, in, in_len, NULL))
		goto bail;

	o = lws_cose_validate_results(cps);
	if (lws_dll2_count(o) != 1)
		goto bail;

	res = lws_container_of(lws_dll2_get_head(o), lws_cose_validate_res_t,
			       list);
	n = !!res->result;

bail:
	lws_cose_validate_destroy(&cps);

	return n;
}

/* the OpenSSL-made COSE_Sign1 must validate, and not once changed */

static int
known_answer(struct lws_context *cx)
{
	uint8_t t[sizeof(mldsa_sign1)];
	lws_dll2_owner_t set;
	int ret = 1;

	if (import1(&set, mldsa_cose_key, sizeof(mldsa_cose_key))) {
		lwsl_err("%s: AKP COSE_Key import failed\n", __func__);
		return 1;
	}

	if (validate(cx, &set, mldsa_sign1, sizeof(mldsa_sign1))) {
		lwsl_err("%s: OpenSSL's COSE_Sign1 does not validate\n",
			 __func__);
		goto bail;
	}

	/* a byte in the middle of the signature, which comes last */

	memcpy(t, mldsa_sign1, sizeof(t));
	t[sizeof(t) - 1000] ^= 1;
	if (!validate(cx, &set, t, sizeof(t))) {
		lwsl_err("%s: tampered COSE_Sign1 validated\n", __func__);
		goto bail;
	}

	/*
	 * The first payload byte: after the tag, the array, the protected
	 * bstr (5), the unprotected map and the payload's 2-byte bstr header
	 */

	memcpy(t, mldsa_sign1, sizeof(t));
	if (t[1 + 1 + 5 + 1] != 0x58) {
		lwsl_err("%s: known answer layout\n", __func__);
		goto bail;
	}
	t[1 + 1 + 5 + 1 + 2] ^= 1;
	if (!validate(cx, &set, t, sizeof(t))) {
		lwsl_err("%s: COSE_Sign1 with changed payload validated\n",
			 __func__);
		goto bail;
	}

	ret = 0;

bail:
	lws_cose_key_set_destroy(&set);

	return ret;
}

/*
 * RFC9964 3: an AKP key without its alg must not be used, even though the
 * object names one
 */

static int
no_alg_key(struct lws_context *cx)
{
	lws_dll2_owner_t set;
	uint8_t *k;
	int ret = 1;

	/* the known answer key with "3: -48" taken out, and one fewer pair */

	k = malloc(sizeof(mldsa_cose_key));
	if (!k)
		return 1;
	k[0] = 0xa2;
	memcpy(k + 1, mldsa_cose_key + 1, 2);
	memcpy(k + 3, mldsa_cose_key + 6, sizeof(mldsa_cose_key) - 6);

	if (import1(&set, k, sizeof(mldsa_cose_key) - 3)) {
		lwsl_err("%s: import failed\n", __func__);
		goto bail;
	}

	if (!validate(cx, &set, mldsa_sign1, sizeof(mldsa_sign1))) {
		lwsl_err("%s: AKP key with no alg was used\n", __func__);
		goto bail;
	}

	ret = 0;

bail:
	lws_cose_key_set_destroy(&set);
	free(k);

	return ret;
}

/*
 * For each alg: a generated key signs a COSE_Sign1 that validates, and,
 * once its public part is exported and imported again, with that too; a
 * changed one does not; and the public part alone can't sign
 */

static int
round_trip(struct lws_context *cx, const char *name, cose_param_t alg)
{
	lws_dll2_owner_t set, pset;
	uint8_t *out, *kb;
	lws_cose_key_t *ck;
	lws_lec_pctx_t lec;
	size_t ol, l;
	int ret = 1;

	lws_dll2_owner_clear(&set);
	lws_dll2_owner_clear(&pset);
	out = malloc(OUT_MAX);
	kb = malloc(OUT_MAX);
	if (!out || !kb)
		goto bail;

	ck = lws_cose_key_generate(cx, LWSCOSE_WKKTV_AKP,
				   (1 << LWSCOSE_WKKO_SIGN) |
				   (1 << LWSCOSE_WKKO_VERIFY), 0, name,
				   (const uint8_t *)"mldsa-kid", 9);
	if (!ck) {
		lwsl_err("%s: %s keygen failed\n", __func__, name);
		goto bail;
	}
	lws_dll2_add_tail(&ck->list, &set);

	if (sign1(cx, &set, ck, alg, out, &ol) || validate(cx, &set, out, ol)) {
		lwsl_err("%s: %s COSE_Sign1 sign / validate\n", __func__, name);
		goto bail;
	}

	/* the public part alone, through CBOR */

	lws_lec_init(&lec, kb, OUT_MAX);
	if (lws_cose_key_export(ck, &lec, 0) != LWS_LECPCTX_RET_FINISHED) {
		lwsl_err("%s: %s public export failed\n", __func__, name);
		goto bail;
	}
	l = lec.used;

	if (import1(&pset, kb, l)) {
		lwsl_err("%s: %s public import failed\n", __func__, name);
		goto bail;
	}

	if (validate(cx, &pset, out, ol)) {
		lwsl_err("%s: %s does not validate with the public key\n",
			 __func__, name);
		goto bail;
	}

	out[ol - 100] ^= 1;
	if (!validate(cx, &pset, out, ol)) {
		lwsl_err("%s: %s tampered COSE_Sign1 validated\n", __func__,
			 name);
		goto bail;
	}

	if (!sign1(cx, &pset, lws_container_of(lws_dll2_get_head(&pset),
					       lws_cose_key_t, list),
		   alg, out, &ol)) {
		lwsl_err("%s: %s signed with only the public key\n", __func__,
			 name);
		goto bail;
	}

	ret = 0;

bail:
	lws_cose_key_set_destroy(&set);
	lws_cose_key_set_destroy(&pset);
	free(out);
	free(kb);

	return ret;
}

int
test_cose_sign_mldsa(struct lws_context *context)
{
	size_t n;
	int ret = 0;

	for (n = 0; n < LWS_ARRAY_SIZE(algs); n++)
		if (lws_cose_name_to_alg(algs[n].name) != algs[n].alg) {
			lwsl_err("%s: %s alg name lookup\n", __func__,
				 algs[n].name);
			ret = 1;
		}

	ret = ret || known_answer(context) || no_alg_key(context);

	for (n = 0; !ret && n < LWS_ARRAY_SIZE(algs); n++)
		ret = round_trip(context, algs[n].name, algs[n].alg);

	lwsl_notice("%s: selftest %s\n", __func__, ret ? "FAIL" : "OK");

	return ret;
}
