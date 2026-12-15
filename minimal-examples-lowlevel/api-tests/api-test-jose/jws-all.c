/*
 * lws-api-test-jose - general JSON JWS signed by every key of a set
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * lws_jws_sig_confirm_json_all() must accept a JWS only if each of its keys
 * signed it once, by the key's own alg, with nothing else in the JWS.  Each
 * refused case below is otherwise well-signed, so it is the rule being
 * tested that refuses it, not a bad signature.
 */

#include <libwebsockets.h>

#define JWS_MAX 16384

static const char payload[] = "{\"variant\":\"test\",\"unixtime\":1}";

static struct lws_jwk keys[2];	/* "ec" ES512, "pq" ML-DSA-87 */
static char jws[JWS_MAX], made[JWS_MAX], pyld_b64[256];
static char prot[2][512], sig[2][LWS_GENMLDSA_MAX_SIG_LEN * 2];

static int
make_key(struct lws_context *context, struct lws_jwk *jwk,
	 enum lws_gencrypto_kty kty, const char *curve, const char *kid,
	 const char *alg)
{
	if (lws_jwk_generate(context, jwk, kty, 0, curve) ||
	    lws_jwk_strdup_meta(jwk, JWK_META_KID, kid, (int)strlen(kid)) ||
	    lws_jwk_strdup_meta(jwk, JWK_META_ALG, alg, (int)strlen(alg))) {
		lwsl_err("%s: making %s key failed\n", __func__, kid);
		return 1;
	}

	return 0;
}

/* one signature by key over hdr and the payload, whatever hdr says */

static int
sign_hdr(struct lws_context *context, struct lws_jwk *key, const char *alg,
	 const char *hdr, int idx)
{
	struct lws_jose jose;
	struct lws_jws j;
	int n, h;

	h = lws_jws_base64_enc(hdr, strlen(hdr), prot[idx], sizeof(prot[idx]));
	if (h < 0)
		return 1;

	lws_jws_init(&j, key, context);
	j.map_b64.buf[LJWS_JOSE] = prot[idx];
	j.map_b64.len[LJWS_JOSE] = (uint32_t)h;
	j.map_b64.buf[LJWS_PYLD] = pyld_b64;
	j.map_b64.len[LJWS_PYLD] = (uint32_t)strlen(pyld_b64);

	lws_jose_init(&jose);
	n = -1;
	if (!lws_gencrypto_jws_alg_to_definition(alg, &jose.alg))
		n = lws_jws_sign_from_b64(&jose, &j, sig[idx], sizeof(sig[idx]));
	lws_jws_destroy(&j);
	lws_jose_destroy(&jose);

	return n <= 0;
}

/* the usual two signatures, by "ec" then "pq" */

static int
sign_both(struct lws_context *context)
{
	return sign_hdr(context, &keys[0], "ES512",
			"{\"alg\":\"ES512\",\"kid\":\"ec\"}", 0) ||
	       sign_hdr(context, &keys[1], "ML-DSA-87",
			"{\"alg\":\"ML-DSA-87\",\"kid\":\"pq\"}", 1);
}

static const char *
compose2(const char *fmt_sig0_extra, const char *top_extra)
{
	lws_snprintf(made, sizeof(made),
		"{\"payload\":\"%s\",\"signatures\":["
		"{\"protected\":\"%s\",\"signature\":\"%s\"%s},"
		"{\"protected\":\"%s\",\"signature\":\"%s\"}]%s}",
		pyld_b64, prot[0], sig[0], fmt_sig0_extra,
		prot[1], sig[1], top_extra);

	return made;
}

static int
confirm(struct lws_context *context, struct lws_jwk *k, int kc,
	const char *in)
{
	char out[256];
	size_t ol = sizeof(out);

	if (lws_jws_sig_confirm_json_all(context, k, kc, in, strlen(in),
					 out, &ol))
		return 1;

	if (ol != strlen(payload) || memcmp(out, payload, ol)) {
		lwsl_err("%s: payload came back wrong\n", __func__);
		return 1;
	}

	return 0;
}

#define MUST_PASS(_what, _k, _kc, _in) \
	lwsl_notice("%s: %s must pass\n", __func__, _what); \
	if (confirm(context, _k, _kc, _in)) { \
		lwsl_err("%s: FAIL: refused %s\n", __func__, _what); \
		goto bail; \
	}

#define MUST_FAIL(_what, _k, _kc, _in) \
	lwsl_notice("%s: %s must fail\n", __func__, _what); \
	if (!confirm(context, _k, _kc, _in)) { \
		lwsl_err("%s: FAIL: accepted %s\n", __func__, _what); \
		goto bail; \
	}

int
test_jws_all(struct lws_context *context);

int
test_jws_all(struct lws_context *context)
{
	struct lws_jwk rev[2], nokid;
	size_t l;
	int ret = 1;

	memset(keys, 0, sizeof(keys));
	memset(&nokid, 0, sizeof(nokid));

	if (make_key(context, &keys[0], LWS_GENCRYPTO_KTY_EC, "P-521", "ec",
		     "ES512") ||
	    make_key(context, &keys[1], LWS_GENCRYPTO_KTY_AKP, "ML-DSA-87",
		     "pq", "ML-DSA-87"))
		goto bail;

	if (lws_jws_base64_enc(payload, strlen(payload), pyld_b64,
			       sizeof(pyld_b64)) < 0)
		goto bail;

	/* what lws_jws_sign_json_all() makes is accepted, either key order */

	l = sizeof(jws);
	if (lws_jws_sign_json_all(context, keys, 2, payload, strlen(payload),
				  jws, &l) || l != strlen(jws)) {
		lwsl_err("%s: signing failed\n", __func__);
		goto bail;
	}
	MUST_PASS("a good JWS", keys, 2, jws);

	rev[0] = keys[1];
	rev[1] = keys[0];
	MUST_PASS("a good JWS with the keys the other way", rev, 2, jws);

	/* ... and by the public keys, as a JWK Set, as lws_ota has them */

	{
		struct lws_jwk set[3];
		char *p = made, *end = made + sizeof(made);
		int n, k, len;

		p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "{\"keys\":[");
		for (k = 0; k < 2; k++) {
			if (k)
				*p++ = ',';
			len = lws_ptr_diff(end, p) - 4;
			n = lws_jwk_export(&keys[k], LWSJWKF_EXPORT_NOCRLF, p,
					   &len);
			if (n < 0)
				goto bail;
			p += n;
		}
		p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "]}");

		n = lws_jwk_import_set(set, LWS_ARRAY_SIZE(set), made,
				       lws_ptr_diff_size_t(p, made));
		if (n != 2 || set[0].private_key || set[1].private_key) {
			lwsl_err("%s: FAIL: JWK Set import gave %d\n",
				 __func__, n);
			while (n > 0)
				lws_jwk_destroy(&set[--n]);
			goto bail;
		}
		k = confirm(context, set, 2, jws);
		lws_jwk_destroy(&set[0]);
		lws_jwk_destroy(&set[1]);
		if (k) {
			lwsl_err("%s: FAIL: refused by the public JWK Set\n",
				 __func__);
			goto bail;
		}

		/* a set with more keys than there is room for is refused */

		if (lws_jwk_import_set(set, 1, made,
				       lws_ptr_diff_size_t(p, made)) != -1) {
			lwsl_err("%s: FAIL: JWK Set overflow accepted\n",
				 __func__);
			lws_jwk_destroy(&set[0]);
			goto bail;
		}
	}

	/* whitespace may follow it, nothing else may */

	l = strlen(jws);
	memcpy(made, jws, l);
	memcpy(made + l, " \r\n", 4);
	MUST_PASS("trailing whitespace", keys, 2, made);
	memcpy(made + l, " x", 3);
	MUST_FAIL("trailing garbage", keys, 2, made);

	/* a JWS changed anywhere doesn't verify */

	memcpy(made, jws, strlen(jws) + 1);
	made[13] = made[13] == 'A' ? 'B' : 'A'; /* in the payload */
	MUST_FAIL("a changed payload", keys, 2, made);

	/* the signature count has to match the keys, both ways */

	MUST_FAIL("two signatures for one key", keys, 1, jws);
	l = sizeof(made);
	if (lws_jws_sign_json_all(context, keys, 1, payload, strlen(payload),
				  made, &l))
		goto bail;
	MUST_FAIL("one signature for two keys", keys, 2, made);

	/* hand-made, both signed properly: accepted, so the rest are fair */

	if (sign_both(context))
		goto bail;
	MUST_PASS("a hand-made good JWS", keys, 2, compose2("", ""));

	/* nothing more in the document, at the top or in a signature */

	MUST_FAIL("an extra top level member", keys, 2,
		  compose2("", ",\"x\":\"y\""));
	MUST_FAIL("an unprotected header", keys, 2,
		  compose2(",\"header\":{\"kid\":\"ec\"}", ""));
	MUST_FAIL("a second payload", keys, 2,
		  compose2("", ",\"payload\":\"e30\""));
	MUST_FAIL("a second signature in one", keys, 2,
		  compose2(",\"signature\":\"AAAA\"", ""));

	/* a key name can't stand in for the document's shape */

	lws_snprintf(made, sizeof(made),
		"{\"payload\":\"%s\",\"signatures\":[],"
		"\"signatures[].protected\":\"%s\","
		"\"signatures[].signature\":\"%s\"}",
		pyld_b64, prot[0], sig[0]);
	MUST_FAIL("member names spelling a path", keys, 1, made);

	/* the members must be strings */

	lws_snprintf(made, sizeof(made),
		"{\"payload\":1,\"signatures\":["
		"{\"protected\":\"%s\",\"signature\":\"%s\"}]}",
		prot[0], sig[0]);
	MUST_FAIL("a number payload", keys, 1, made);

	/*
	 * The header is exactly alg and kid: an extra member, even one that is
	 * signed over, is refused
	 */

	if (sign_hdr(context, &keys[0], "ES512",
		     "{\"alg\":\"ES512\",\"kid\":\"ec\",\"jwk\":{}}", 0))
		goto bail;
	MUST_FAIL("a header with a jwk", keys, 2, compose2("", ""));

	if (sign_hdr(context, &keys[0], "ES512", "{\"alg\":\"ES512\"}", 0))
		goto bail;
	MUST_FAIL("a header without kid", keys, 2, compose2("", ""));

	/* the alg is the key's own: the header can't choose another */

	if (sign_hdr(context, &keys[0], "ES512",
		     "{\"alg\":\"ES512\",\"kid\":\"pq\"}", 0))
		goto bail;
	MUST_FAIL("ES512 under the ML-DSA key's kid", keys, 2,
		  compose2("", ""));

	if (sign_hdr(context, &keys[0], "ES512",
		     "{\"alg\":\"none\",\"kid\":\"ec\"}", 0))
		goto bail;
	MUST_FAIL("alg none", keys, 2, compose2("", ""));

	/* one key can't sign twice in place of another */

	if (sign_hdr(context, &keys[0], "ES512",
		     "{\"alg\":\"ES512\",\"kid\":\"ec\"}", 0) ||
	    sign_hdr(context, &keys[0], "ES512",
		     "{\"alg\":\"ES512\",\"kid\":\"ec\"}", 1))
		goto bail;
	MUST_FAIL("the same key twice", keys, 2, compose2("", ""));

	/* nor can a key we don't have */

	if (make_key(context, &rev[0], LWS_GENCRYPTO_KTY_EC, "P-521", "other",
		     "ES512"))
		goto bail;
	if (sign_hdr(context, &rev[0], "ES512",
		     "{\"alg\":\"ES512\",\"kid\":\"other\"}", 0) ||
	    sign_hdr(context, &keys[1], "ML-DSA-87",
		     "{\"alg\":\"ML-DSA-87\",\"kid\":\"pq\"}", 1)) {
		lws_jwk_destroy(&rev[0]);
		goto bail;
	}
	MUST_FAIL("a signature by another key", keys, 2, compose2("", ""));

	/* ... nor another key with our kid */

	if (sign_hdr(context, &rev[0], "ES512",
		     "{\"alg\":\"ES512\",\"kid\":\"ec\"}", 0)) {
		lws_jwk_destroy(&rev[0]);
		goto bail;
	}
	lws_jwk_destroy(&rev[0]);
	MUST_FAIL("another key using our kid", keys, 2, compose2("", ""));

	/* keys have to say their kid and alg */

	if (lws_jwk_generate(context, &nokid, LWS_GENCRYPTO_KTY_EC, 0,
			     "P-521"))
		goto bail;
	l = sizeof(made);
	if (!lws_jws_sign_json_all(context, &nokid, 1, payload,
				   strlen(payload), made, &l)) {
		lwsl_err("%s: FAIL: signed with a key without kid\n", __func__);
		goto bail;
	}

	lwsl_user("%s: pass\n", __func__);
	ret = 0;

bail:
	lws_jwk_destroy(&nokid);
	lws_jwk_destroy(&keys[0]);
	lws_jwk_destroy(&keys[1]);

	return ret;
}
