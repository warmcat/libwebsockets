/*
 * lws-api-test-jose: ML-DSA (RFC9964)
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 */

#include <libwebsockets.h>
#include <string.h>
#include <stdio.h>

#include "mldsa-kat.h"

static const char * const algs[] = { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };

/* the public AKP JWK of the known answer key, with the given alg */

static int
kat_jwk(struct lws_jwk *jwk, const char *alg)
{
	char json[2048];
	int n;

	n = lws_snprintf(json, sizeof(json),
			 "{\"kty\":\"AKP\",\"alg\":\"%s\",\"pub\":\"%s\"}",
			 alg, mldsa_jwk_pub_b64);

	return lws_jwk_import(jwk, NULL, NULL, json, (size_t)n);
}

/* 0 if the compact JWS in verifies with jwk */

static int
confirm(struct lws_context *context, struct lws_jwk *jwk, const char *in,
	size_t len)
{
	char temp[8192];
	struct lws_jws_map map;
	int tl = sizeof(temp);

	return lws_jws_sig_confirm_compact_b64(in, len, &map, jwk, context,
					       temp, &tl) < 0;
}

/* JWKs RFC9964 says are not AKP keys we can use must not import */

static int
bad_imports(void)
{
	/* what goes either side of the known answer pub */
	static const struct {
		const char *pre;
		const char *post;
	} bad[] = {
		/* alg is required */
		{ "{\"kty\":\"AKP\",\"pub\":\"", "\"}" },
		/* a pub that is not the alg's size */
		{ "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"", "\"}" },
		/* an alg that is not ML-DSA */
		{ "{\"kty\":\"AKP\",\"alg\":\"ES256\",\"pub\":\"", "\"}" },
		/* priv must be the 32-byte seed */
		{ "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"",
		  "\",\"priv\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg\"}" },
		/* a member of another kty */
		{ "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"",
		  "\",\"crv\":\"P-256\"}" },
	};
	struct lws_jwk jwk;
	char json[2048];
	size_t n;
	int l;

	for (n = 0; n < LWS_ARRAY_SIZE(bad); n++) {
		l = lws_snprintf(json, sizeof(json), "%s%s%s", bad[n].pre,
				 mldsa_jwk_pub_b64, bad[n].post);
		if (!lws_jwk_import(&jwk, NULL, NULL, json, (size_t)l)) {
			lws_jwk_destroy(&jwk);
			lwsl_err("%s: bad AKP JWK %d imported\n", __func__,
				 (int)n);

			return 1;
		}
	}

	return 0;
}

/* the OpenSSL-made JWS and thumbprint */

static int
known_answer(struct lws_context *context)
{
	char tampered[sizeof(mldsa_jws)], thumb[32], hex[65];
	size_t len = strlen(mldsa_jws);
	struct lws_jwk jwk;
	int ret = 1;

	if (kat_jwk(&jwk, "ML-DSA-44")) {
		lwsl_err("%s: AKP JWK import failed\n", __func__);
		return 1;
	}

	if (jwk.kty != LWS_GENCRYPTO_KTY_AKP || jwk.private_key) {
		lwsl_err("%s: not a public AKP key\n", __func__);
		goto bail;
	}

	if (lws_jwk_rfc7638_fingerprint(&jwk, thumb)) {
		lwsl_err("%s: thumbprint failed\n", __func__);
		goto bail;
	}
	lws_hex_from_byte_array((uint8_t *)thumb, sizeof(thumb), hex,
				sizeof(hex));
	if (strcmp(hex, mldsa_jwk_thumb_hex)) {
		lwsl_err("%s: thumbprint %s wrong\n", __func__, hex);
		goto bail;
	}

	if (confirm(context, &jwk, mldsa_jws, len)) {
		lwsl_err("%s: OpenSSL's JWS does not verify\n", __func__);
		goto bail;
	}

	/* a changed signature must not verify */

	memcpy(tampered, mldsa_jws, len + 1);
	tampered[len - 10] = tampered[len - 10] == 'A' ? 'B' : 'A';
	if (!confirm(context, &jwk, tampered, len)) {
		lwsl_err("%s: tampered JWS verified\n", __func__);
		goto bail;
	}

	/* nor a changed payload, the start of which is after the first '.' */

	memcpy(tampered, mldsa_jws, len + 1);
	*(strchr(tampered, '.') + 1) ^= 1;
	if (!confirm(context, &jwk, tampered, len)) {
		lwsl_err("%s: JWS with changed payload verified\n", __func__);
		goto bail;
	}

	lws_jwk_destroy(&jwk);

	/* the right pub labelled for another alg must not be used */

	if (!kat_jwk(&jwk, "ML-DSA-65")) {
		lwsl_err("%s: ML-DSA-44 pub imported as ML-DSA-65\n", __func__);
		goto bail;
	}

	ret = 0;

bail:
	lws_jwk_destroy(&jwk);

	return ret;
}

/*
 * For each alg: a generated key signs a JWT, which verifies with its public
 * part only, exported and imported again; and the private key survives an
 * export and import too
 */

static int
round_trip(struct lws_context *context, const char *alg)
{
	struct lws_jwk jwk, pub, priv;
	char *out, *temp, *json;
	int ret = 1, jl, n;
	size_t out_len;

	out = malloc(8192);
	temp = malloc(16384);
	json = malloc(8192);
	memset(&pub, 0, sizeof(pub));
	memset(&priv, 0, sizeof(priv));
	if (!out || !temp || !json)
		goto bail0;

	if (lws_jwk_generate(context, &jwk, LWS_GENCRYPTO_KTY_AKP, 0, alg)) {
		lwsl_err("%s: %s keygen failed\n", __func__, alg);
		goto bail0;
	}

	/* the public part, then the whole key, through JSON */

	jl = 8192;
	n = lws_jwk_export(&jwk, 0, json, &jl);
	if (n < 0 || strstr(json, "\"priv\"") ||
	    lws_jwk_import(&pub, NULL, NULL, json, (size_t)n) ||
	    pub.private_key) {
		lwsl_err("%s: %s public export / import\n", __func__, alg);
		goto bail;
	}

	jl = 8192;
	n = lws_jwk_export(&jwk, LWSJWKF_EXPORT_PRIVATE, json, &jl);
	if (n < 0 || lws_jwk_import(&priv, NULL, NULL, json, (size_t)n) ||
	    !priv.private_key) {
		lwsl_err("%s: %s private export / import\n", __func__, alg);
		goto bail;
	}

	out_len = 8192;
	if (lws_jwt_sign_compact(context, &priv, alg, out, &out_len, temp,
				 16384, "{\"iss\":\"lws\",\"alg\":\"%s\"}",
				 alg)) {
		lwsl_err("%s: %s JWT sign failed\n", __func__, alg);
		goto bail;
	}

	if (confirm(context, &pub, out, out_len)) {
		lwsl_err("%s: %s JWT does not verify\n", __func__, alg);
		goto bail;
	}

	/*
	 * A char of the signature changed... not the last one, whose low bits
	 * may be base64 padding the decode drops
	 */

	out[out_len - 10] = out[out_len - 10] == 'A' ? 'B' : 'A';
	if (!confirm(context, &pub, out, out_len)) {
		lwsl_err("%s: %s tampered JWT verified\n", __func__, alg);
		goto bail;
	}

	ret = 0;

bail:
	lws_jwk_destroy(&pub);
	lws_jwk_destroy(&priv);
	lws_jwk_destroy(&jwk);
bail0:
	free(out);
	free(temp);
	free(json);

	return ret;
}

int
test_jws_mldsa(struct lws_context *context)
{
	size_t n;
	int ret;

	ret = known_answer(context) || bad_imports();

	for (n = 0; !ret && n < LWS_ARRAY_SIZE(algs); n++)
		ret = round_trip(context, algs[n]);

	lwsl_notice("%s: selftest %s\n", __func__, ret ? "FAIL" : "OK");

	return ret;
}
