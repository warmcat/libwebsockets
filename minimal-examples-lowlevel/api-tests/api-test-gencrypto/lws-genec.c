/*
 * lws-api-test-gencrypto - lws-genec
 *
 * Written in 2010-2018 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 */

#include <libwebsockets.h>

static const uint8_t
	*jwk_ec1 = (uint8_t *)
		"{\"kty\":\"EC\","
		  "\"crv\":\"P-256\","
		  "\"x\":\"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4\","
		  "\"y\":\"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM\","
		  "\"d\":\"870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE\","
		  "\"use\":\"enc\","
		  "\"kid\":\"rfc7517-A.2-example private key\"}"
;

static int
test_genec1(struct lws_context *context)
{
	struct lws_genec_ctx ctx;
	struct lws_jwk jwk;
	struct lws_gencrypto_keyelem el[LWS_GENCRYPTO_EC_KEYEL_COUNT];
	//uint8_t res[32], res1[32];
	int n;

	memset(el, 0, sizeof(el));
	memset(&ctx, 0, sizeof(ctx));

	if (lws_genecdh_create(&ctx, context, NULL))
		return 1;

	/* let's create a new key */

	if (lws_genecdh_new_keypair(&ctx, LDHS_OURS, "P-256", el)) {
		lwsl_err("%s: lws_genec_new_keypair failed\n", __func__);
		return 1;
	}

	lws_genec_dump(el);
	lws_genec_destroy_elements(el);

	lws_genec_destroy(&ctx);

	if (lws_jwk_import(&jwk, NULL, NULL, (char *)jwk_ec1,
			   strlen((char *)jwk_ec1)) < 0) {
		lwsl_notice("Failed to decode JWK test key\n");
		return 1;
	}

	lws_jwk_dump(&jwk);

	if (jwk.kty != LWS_GENCRYPTO_KTY_EC) {
		lws_jwk_destroy(&jwk);
		lwsl_err("%s: jwk is not an EC key\n", __func__);
		return 1;
	}

	if (lws_genecdh_create(&ctx, context, NULL))
		return 1;

	n = lws_genecdh_set_key(&ctx, jwk.e, LDHS_OURS);
	if (n) {
		lws_jwk_destroy(&jwk);
		lwsl_err("%s: lws_genec_create failed: %d\n", __func__, n);
		return 1;
	}
#if 0
	if (lws_genec_crypt(&ctx, cbc256, 16, res, (uint8_t *)cbc256_iv,
			     NULL, NULL)) {
		lwsl_err("%s: lws_genec_crypt failed\n", __func__);
		goto bail;
	}

	if (lws_timingsafe_bcmp(cbc256_enc, res, 16)) {
		lwsl_err("%s: lws_genec_crypt encoding mismatch\n", __func__);
		lwsl_hexdump_notice(res, 16);
		goto bail;
	}

	lws_genec_destroy(&ctx);

	if (lws_genec_create(&ctx, LWS_GAESO_DEC, LWS_GAESM_CBC, &e, NULL)) {
		lwsl_err("%s: lws_genec_create dec failed\n", __func__);
		return -1;
	}

	if (lws_genec_crypt(&ctx, res, 16, res1, (uint8_t *)cbc256_iv,
			     NULL, NULL)) {
		lwsl_err("%s: lws_genec_crypt dec failed\n", __func__);
		goto bail;
	}

	if (lws_timingsafe_bcmp(cbc256, res1, 16)) {
		lwsl_err("%s: lws_genec_crypt decoding mismatch\n", __func__);
		lwsl_hexdump_notice(res, 16);
		goto bail;
	}
#endif
	lws_genec_destroy(&ctx);

	lws_jwk_destroy(&jwk);

	return 0;

//bail:
//	lws_genec_destroy(&ctx);

//	return -1;
}

/*
 * F-036 regression: setting both sides of an ECDH ctx, then re-setting
 * either side, must free the displaced key (no leak) and leave the ctx
 * with last-set-wins state that derives the same secret as a fresh ctx
 * built with the same keys
 */
static int
test_genec2(struct lws_context *context)
{
	struct lws_genec_ctx ctx, fresh, ecdsa, kp[3];
	struct lws_gencrypto_keyelem el[3][LWS_GENCRYPTO_EC_KEYEL_COUNT];
	struct lws_gencrypto_keyelem pub[LWS_GENCRYPTO_EC_KEYEL_COUNT];
	uint8_t hash[32], sig[64];
	uint8_t s_ab[32], s_ac[32], s_ac_fresh[32], s_cc[32], s_cc_fresh[32];
	int ss_len, n;

	memset(el, 0, sizeof(el));
	memset(&ctx, 0, sizeof(ctx));
	memset(&fresh, 0, sizeof(fresh));
	memset(&ecdsa, 0, sizeof(ecdsa));
	memset(kp, 0, sizeof(kp));

	/* three independent P-256 keypairs, exported to elements */

	for (n = 0; n < 3; n++) {
		if (lws_genecdh_create(&kp[n], context, NULL) ||
		    lws_genecdh_new_keypair(&kp[n], LDHS_OURS, "P-256", el[n]))
			goto bail;

		/* the element buffers are copies, the keygen ctx is done */
		lws_genec_destroy(&kp[n]);
	}

	/* a peer-side element set has only the public parts */

	memset(pub, 0, sizeof(pub));
	pub[LWS_GENCRYPTO_EC_KEYEL_CRV] = el[1][LWS_GENCRYPTO_EC_KEYEL_CRV];
	pub[LWS_GENCRYPTO_EC_KEYEL_X]   = el[1][LWS_GENCRYPTO_EC_KEYEL_X];
	pub[LWS_GENCRYPTO_EC_KEYEL_Y]   = el[1][LWS_GENCRYPTO_EC_KEYEL_Y];

	if (lws_genecdh_create(&ctx, context, NULL) ||
	    lws_genecdh_set_key(&ctx, el[0], LDHS_OURS) ||
	    lws_genecdh_set_key(&ctx, pub, LDHS_THEIRS))
		goto bail;

	ss_len = (int)sizeof(s_ab);
	if (lws_genecdh_compute_shared_secret(&ctx, s_ab, &ss_len) ||
	    ss_len != (int)sizeof(s_ab)) {
		lwsl_err("%s: derive 0x1 failed\n", __func__);
		goto bail;
	}

	/* re-set the peer side to keypair 2's public */

	pub[LWS_GENCRYPTO_EC_KEYEL_CRV] = el[2][LWS_GENCRYPTO_EC_KEYEL_CRV];
	pub[LWS_GENCRYPTO_EC_KEYEL_X]   = el[2][LWS_GENCRYPTO_EC_KEYEL_X];
	pub[LWS_GENCRYPTO_EC_KEYEL_Y]   = el[2][LWS_GENCRYPTO_EC_KEYEL_Y];

	if (lws_genecdh_set_key(&ctx, pub, LDHS_THEIRS))
		goto bail;

	ss_len = (int)sizeof(s_ac);
	if (lws_genecdh_compute_shared_secret(&ctx, s_ac, &ss_len) ||
	    ss_len != (int)sizeof(s_ac)) {
		lwsl_err("%s: derive 0x2 failed\n", __func__);
		goto bail;
	}

	/* a different peer must yield a different shared secret */

	if (!memcmp(s_ab, s_ac, sizeof(s_ab))) {
		lwsl_err("%s: peer re-set had no effect\n", __func__);
		goto bail;
	}

	/* ...and the re-set ctx must derive what a fresh ctx derives */

	if (lws_genecdh_create(&fresh, context, NULL) ||
	    lws_genecdh_set_key(&fresh, el[0], LDHS_OURS) ||
	    lws_genecdh_set_key(&fresh, pub, LDHS_THEIRS))
		goto bail;

	ss_len = (int)sizeof(s_ac_fresh);
	if (lws_genecdh_compute_shared_secret(&fresh, s_ac_fresh, &ss_len))
		goto bail;

	if (lws_timingsafe_bcmp(s_ac, s_ac_fresh, sizeof(s_ac))) {
		lwsl_err("%s: re-set peer state != fresh state\n", __func__);
		goto bail;
	}

	lws_genec_destroy(&fresh);

	/* re-set our side to keypair 2 as well (self-agreement) */

	if (lws_genecdh_set_key(&ctx, el[2], LDHS_OURS))
		goto bail;

	ss_len = (int)sizeof(s_cc);
	if (lws_genecdh_compute_shared_secret(&ctx, s_cc, &ss_len) ||
	    ss_len != (int)sizeof(s_cc)) {
		lwsl_err("%s: derive 0x2x0x2 failed\n", __func__);
		goto bail;
	}

	if (!memcmp(s_cc, s_ac, sizeof(s_cc))) {
		lwsl_err("%s: our-side re-set had no effect\n", __func__);
		goto bail;
	}

	if (lws_genecdh_create(&fresh, context, NULL) ||
	    lws_genecdh_set_key(&fresh, el[2], LDHS_OURS) ||
	    lws_genecdh_set_key(&fresh, pub, LDHS_THEIRS))
		goto bail;

	ss_len = (int)sizeof(s_cc_fresh);
	if (lws_genecdh_compute_shared_secret(&fresh, s_cc_fresh, &ss_len))
		goto bail;

	if (lws_timingsafe_bcmp(s_cc, s_cc_fresh, sizeof(s_cc))) {
		lwsl_err("%s: re-set our-side state != fresh state\n", __func__);
		goto bail;
	}

	lws_genec_destroy(&fresh);
	lws_genec_destroy(&ctx);

	/* ECDSA re-set: last-set-wins keeps the ctx usable for signing */

	for (n = 0; n < (int)sizeof(hash); n++)
		hash[n] = (uint8_t)(n * 7);

	if (lws_genecdsa_create(&ecdsa, context, NULL) ||
	    lws_genecdsa_set_key(&ecdsa, el[0]) ||
	    lws_genecdsa_set_key(&ecdsa, el[1]))
		goto bail;

	/* sign returns the sig length, or zero, depending on backend */

	n = lws_genecdsa_hash_sign_jws(&ecdsa, hash,
				       LWS_GENHASH_TYPE_SHA256, 256,
				       sig, sizeof(sig));
	if (n < 0) {
		lwsl_err("%s: sign after ECDSA re-set failed\n", __func__);
		goto bail;
	}

	lws_genec_destroy(&ecdsa);

	for (n = 0; n < 3; n++)
		lws_genec_destroy_elements(el[n]);

	return 0;

bail:
	for (n = 0; n < 3; n++) {
		lws_genec_destroy(&kp[n]);
		lws_genec_destroy_elements(el[n]);
	}
	lws_genec_destroy(&ctx);
	lws_genec_destroy(&fresh);
	lws_genec_destroy(&ecdsa);

	return 1;
}

/*
 * F-040 regression: the v4/PSA import built the peer EC point using X's
 * length for both the X and the Y memcpy, so a full-length X with a short Y
 * read past the end of the Y element's heap allocation.  Elements whose
 * lengths disagree with the curve (or with each other) must be rejected
 * cleanly on every backend.
 */
static int
test_genec3(struct lws_context *context)
{
	static const struct {
		/* element lengths in bytes; 0 for a missing d */
		uint32_t xl, yl, dl;
		const char *crv;
		enum enum_lws_dh_side side;
	} cases[] = {
		/* the finding's worst case: P-521 X with a 1-byte Y */
		{ 66, 1,  0, "P-521", LDHS_THEIRS },
		/* X shorter than the curve length */
		{ 1,  32, 0, "P-256", LDHS_THEIRS },
		/* d present but not at the curve length */
		{ 32, 32, 1, "P-256", LDHS_OURS   },
	};
	struct lws_genec_ctx ctx;
	struct lws_gencrypto_keyelem el[LWS_GENCRYPTO_EC_KEYEL_COUNT];
	char crv[8];
	size_t n;

	for (n = 0; n < LWS_ARRAY_SIZE(cases); n++) {

		memset(el, 0, sizeof(el));
		memset(&ctx, 0, sizeof(ctx));
		memset(crv, 0, sizeof(crv));
		lws_strncpy(crv, cases[n].crv, sizeof(crv));

		el[LWS_GENCRYPTO_EC_KEYEL_CRV].buf = (uint8_t *)crv;
		el[LWS_GENCRYPTO_EC_KEYEL_CRV].len = (uint32_t)strlen(crv) + 1;

		/*
		 * Exact-size heap allocations, so an overlong copy of any
		 * element shows up as an OOB read under ASAN.  The elements
		 * stay owned by the test; the import must only read them.
		 */

		el[LWS_GENCRYPTO_EC_KEYEL_X].buf = malloc(cases[n].xl);
		el[LWS_GENCRYPTO_EC_KEYEL_Y].buf = malloc(cases[n].yl);
		if (cases[n].dl)
			el[LWS_GENCRYPTO_EC_KEYEL_D].buf = malloc(cases[n].dl);
		if (!el[LWS_GENCRYPTO_EC_KEYEL_X].buf ||
		    !el[LWS_GENCRYPTO_EC_KEYEL_Y].buf ||
		    (cases[n].dl && !el[LWS_GENCRYPTO_EC_KEYEL_D].buf))
			goto bail;

		memset(el[LWS_GENCRYPTO_EC_KEYEL_X].buf, 0x5a, cases[n].xl);
		memset(el[LWS_GENCRYPTO_EC_KEYEL_Y].buf, 0xa5, cases[n].yl);
		if (cases[n].dl)
			memset(el[LWS_GENCRYPTO_EC_KEYEL_D].buf, 0x33,
			       cases[n].dl);

		el[LWS_GENCRYPTO_EC_KEYEL_X].len = cases[n].xl;
		el[LWS_GENCRYPTO_EC_KEYEL_Y].len = cases[n].yl;
		el[LWS_GENCRYPTO_EC_KEYEL_D].len = cases[n].dl;

		if (lws_genecdh_create(&ctx, context, NULL))
			goto bail;

		/*
		 * failure is nonzero: backends variously signal it with -9
		 * (openssl-style) or +1 (gnutls-style), so only 0 is acceptance
		 */

		if (!lws_genecdh_set_key(&ctx, el, cases[n].side)) {
			lws_genec_destroy(&ctx);
			lwsl_err("%s: case %u lengths accepted\n", __func__,
				 (unsigned int)n);
			goto bail;
		}

		/* the failed ctx must still be destroyable */

		lws_genec_destroy(&ctx);

		free(el[LWS_GENCRYPTO_EC_KEYEL_X].buf);
		free(el[LWS_GENCRYPTO_EC_KEYEL_Y].buf);
		if (cases[n].dl)
			free(el[LWS_GENCRYPTO_EC_KEYEL_D].buf);
	}

	return 0;

bail:
	lws_genec_destroy(&ctx);
	free(el[LWS_GENCRYPTO_EC_KEYEL_X].buf);
	free(el[LWS_GENCRYPTO_EC_KEYEL_Y].buf);
	if (cases[n].dl)
		free(el[LWS_GENCRYPTO_EC_KEYEL_D].buf);

	return 1;
}

/*
 * F-041 regression: ctx liveness rules.  create() over a ctx that is still
 * live must fail cleanly instead of leaking or displacing it; after
 * destroy(), the same ctx can be recreated and behaves like a fresh one.
 * new_keypair() into a live ctx still displaces the key it holds.
 */
static int
test_genec4(struct lws_context *context)
{
	struct lws_genec_ctx ctx, fresh, kpc;
	struct lws_gencrypto_keyelem el[2][LWS_GENCRYPTO_EC_KEYEL_COUNT];
	struct lws_gencrypto_keyelem pub[LWS_GENCRYPTO_EC_KEYEL_COUNT];
	struct lws_gencrypto_keyelem gen[LWS_GENCRYPTO_EC_KEYEL_COUNT];
	uint8_t hash[32], sig[64];
	uint8_t s_live[32], s_fresh[32];
	int ss_len, n;

	memset(el, 0, sizeof(el));
	memset(gen, 0, sizeof(gen));
	memset(&ctx, 0, sizeof(ctx));
	memset(&fresh, 0, sizeof(fresh));
	memset(&kpc, 0, sizeof(kpc));

	/* two independent P-256 keypairs, exported to elements */

	for (n = 0; n < 2; n++) {
		if (lws_genecdh_create(&kpc, context, NULL) ||
		    lws_genecdh_new_keypair(&kpc, LDHS_OURS, "P-256", el[n]))
			goto bail;

		lws_genec_destroy(&kpc);
	}

	/* a peer-side element set has only the public parts */

	memset(pub, 0, sizeof(pub));
	pub[LWS_GENCRYPTO_EC_KEYEL_CRV] = el[1][LWS_GENCRYPTO_EC_KEYEL_CRV];
	pub[LWS_GENCRYPTO_EC_KEYEL_X]   = el[1][LWS_GENCRYPTO_EC_KEYEL_X];
	pub[LWS_GENCRYPTO_EC_KEYEL_Y]   = el[1][LWS_GENCRYPTO_EC_KEYEL_Y];

	/* ECDH: two-sided live ctx; create() over it must fail */

	if (lws_genecdh_create(&ctx, context, NULL) ||
	    lws_genecdh_set_key(&ctx, el[0], LDHS_OURS) ||
	    lws_genecdh_set_key(&ctx, pub, LDHS_THEIRS))
		goto bail;

	if (!lws_genecdh_create(&ctx, context, NULL)) {
		lwsl_err("%s: create over live ctx accepted\n", __func__);
		goto bail;
	}

	/* after destroy(), the same ctx must come back like a fresh one */

	lws_genec_destroy(&ctx);

	if (lws_genecdh_create(&ctx, context, NULL) ||
	    lws_genecdh_set_key(&ctx, el[0], LDHS_OURS) ||
	    lws_genecdh_set_key(&ctx, pub, LDHS_THEIRS))
		goto bail;

	/*
	 * the recreated ctx must be usable from scratch and derive the same
	 * secret as a fresh ctx built with the same keys
	 */

	ss_len = (int)sizeof(s_live);
	if (lws_genecdh_compute_shared_secret(&ctx, s_live, &ss_len))
		goto bail;

	if (lws_genecdh_create(&fresh, context, NULL) ||
	    lws_genecdh_set_key(&fresh, el[0], LDHS_OURS) ||
	    lws_genecdh_set_key(&fresh, pub, LDHS_THEIRS))
		goto bail;

	ss_len = (int)sizeof(s_fresh);
	if (lws_genecdh_compute_shared_secret(&fresh, s_fresh, &ss_len))
		goto bail;

	if (lws_timingsafe_bcmp(s_live, s_fresh, sizeof(s_live))) {
		lwsl_err("%s: recreated ctx state != fresh state\n", __func__);
		goto bail;
	}

	lws_genec_destroy(&fresh);
	lws_genec_destroy(&ctx);

	/* ECDSA: create over live ctx fails; recreated ctx signs with new key */

	for (n = 0; n < (int)sizeof(hash); n++)
		hash[n] = (uint8_t)(n * 5);

	if (lws_genecdsa_create(&ctx, context, NULL) ||
	    lws_genecdsa_set_key(&ctx, el[0]))
		goto bail;

	if (!lws_genecdsa_create(&ctx, context, NULL)) {
		lwsl_err("%s: ecdsa create over live ctx accepted\n", __func__);
		goto bail;
	}

	lws_genec_destroy(&ctx);

	if (lws_genecdsa_create(&ctx, context, NULL) ||
	    lws_genecdsa_set_key(&ctx, el[1]))
		goto bail;

	/* sign returns the sig length, or zero, depending on backend */

	n = lws_genecdsa_hash_sign_jws(&ctx, hash, LWS_GENHASH_TYPE_SHA256,
				       256, sig, sizeof(sig));
	if (n < 0) {
		lwsl_err("%s: sign after recreate failed\n", __func__);
		goto bail;
	}

	lws_genec_destroy(&ctx);

	/* new_keypair() into a live, keyed ctx displaces the old key */

	if (lws_genecdh_create(&ctx, context, NULL) ||
	    lws_genecdh_set_key(&ctx, el[0], LDHS_OURS))
		goto bail;

	if (lws_genecdh_new_keypair(&ctx, LDHS_OURS, "P-256", gen))
		goto bail;

	lws_genec_destroy(&ctx);

	for (n = 0; n < 2; n++)
		lws_genec_destroy_elements(el[n]);
	lws_genec_destroy_elements(gen);

	return 0;

bail:
	lws_genec_destroy(&kpc);
	lws_genec_destroy(&fresh);
	lws_genec_destroy(&ctx);
	for (n = 0; n < 2; n++)
		lws_genec_destroy_elements(el[n]);
	lws_genec_destroy_elements(gen);

	return 1;
}

/*
 * ECDSA must round-trip for each JWS curve / hash pairing (RFC7518 3.4): a
 * signature made with the private key verifies with a ctx holding only the
 * public part, and is refused for a different hash or a truncated signature.
 *
 * The mbedtls 4 / PSA backend once named PSA_ALG_ANY_HASH as the operation
 * algorithm, which PSA only accepts in a key policy, so every sign and verify
 * failed; checking only that sign "did not fail" elsewhere could not see it.
 * Its P-521 keygen also asked PSA for 528 bits and exported the public key
 * into a buffer too small for it, which only a P-521 case shows.
 */
static int
test_genec5(struct lws_context *context)
{
	static const struct {
		const char			*crv;
		enum lws_genhash_types		hash_type;
		int				keybits;
	} cases[] = {
		{ "P-256", LWS_GENHASH_TYPE_SHA256, 256 },
		{ "P-384", LWS_GENHASH_TYPE_SHA384, 384 },
		{ "P-521", LWS_GENHASH_TYPE_SHA512, 521 },
	};
	struct lws_gencrypto_keyelem el[LWS_GENCRYPTO_EC_KEYEL_COUNT];
	struct lws_gencrypto_keyelem pub[LWS_GENCRYPTO_EC_KEYEL_COUNT];
	struct lws_genec_ctx signer, verifier;
	uint8_t hash[64], sig[132];
	size_t c, n, hlen, slen;

	for (c = 0; c < LWS_ARRAY_SIZE(cases); c++) {
		memset(el, 0, sizeof(el));
		memset(hash, 0, sizeof(hash));
		memset(&signer, 0, sizeof(signer));
		memset(&verifier, 0, sizeof(verifier));

		hlen = lws_genhash_size(cases[c].hash_type);
		slen = (size_t)lws_gencrypto_bits_to_bytes(cases[c].keybits) * 2;
		if (!hlen || hlen > sizeof(hash) || slen > sizeof(sig)) {
			lwsl_err("%s: %s: hash or sig too big\n", __func__,
				 cases[c].crv);
			goto bail;
		}

		for (n = 0; n < hlen; n++)
			hash[n] = (uint8_t)(n * 3 + c);

		if (lws_genecdsa_create(&signer, context, NULL) ||
		    lws_genecdsa_new_keypair(&signer, cases[c].crv, el)) {
			lwsl_err("%s: %s: keygen failed\n", __func__,
				 cases[c].crv);
			goto bail;
		}

		/* sign returns the sig length, or zero, depending on backend */

		if (lws_genecdsa_hash_sign_jws(&signer, hash,
					       cases[c].hash_type,
					       cases[c].keybits,
					       sig, slen) < 0) {
			lwsl_err("%s: %s: sign failed\n", __func__,
				 cases[c].crv);
			goto bail;
		}

		memset(pub, 0, sizeof(pub));
		pub[LWS_GENCRYPTO_EC_KEYEL_CRV] = el[LWS_GENCRYPTO_EC_KEYEL_CRV];
		pub[LWS_GENCRYPTO_EC_KEYEL_X]   = el[LWS_GENCRYPTO_EC_KEYEL_X];
		pub[LWS_GENCRYPTO_EC_KEYEL_Y]   = el[LWS_GENCRYPTO_EC_KEYEL_Y];

		if (lws_genecdsa_create(&verifier, context, NULL) ||
		    lws_genecdsa_set_key(&verifier, pub)) {
			lwsl_err("%s: %s: public key import failed\n", __func__,
				 cases[c].crv);
			goto bail;
		}

		if (lws_genecdsa_hash_sig_verify_jws(&verifier, hash,
						     cases[c].hash_type,
						     cases[c].keybits,
						     sig, slen)) {
			lwsl_err("%s: %s: good sig did not verify\n", __func__,
				 cases[c].crv);
			goto bail;
		}

		/* a different hash must not verify against it */

		hash[0] ^= 1;
		if (!lws_genecdsa_hash_sig_verify_jws(&verifier, hash,
						      cases[c].hash_type,
						      cases[c].keybits,
						      sig, slen)) {
			lwsl_err("%s: %s: sig verified for another hash\n",
				 __func__, cases[c].crv);
			goto bail;
		}
		hash[0] ^= 1;

		/* nor may a truncated signature */

		if (!lws_genecdsa_hash_sig_verify_jws(&verifier, hash,
						      cases[c].hash_type,
						      cases[c].keybits,
						      sig, slen - 1)) {
			lwsl_err("%s: %s: truncated sig verified\n", __func__,
				 cases[c].crv);
			goto bail;
		}

		lws_genec_destroy(&verifier);
		lws_genec_destroy(&signer);
		lws_genec_destroy_elements(el);
	}

	return 0;

bail:
	lws_genec_destroy(&verifier);
	lws_genec_destroy(&signer);
	lws_genec_destroy_elements(el);

	return 1;
}

/*
 * ECDH with keys the ctx generated itself: each side keeps its new_keypair()
 * ctx, takes the other's public part and both derive the same secret.  This
 * is how an ephemeral key is used (ECDH-ES); bearssl once refused a
 * generated key as having no private part, for ECDH and ECDSA signing.
 */
static int
test_genec6(struct lws_context *context)
{
	struct lws_gencrypto_keyelem el[2][LWS_GENCRYPTO_EC_KEYEL_COUNT];
	struct lws_gencrypto_keyelem pub[LWS_GENCRYPTO_EC_KEYEL_COUNT];
	struct lws_genec_ctx side[2];
	uint8_t ss[2][32];
	int n, ss_len[2];

	memset(el, 0, sizeof(el));
	memset(side, 0, sizeof(side));

	for (n = 0; n < 2; n++)
		if (lws_genecdh_create(&side[n], context, NULL) ||
		    lws_genecdh_new_keypair(&side[n], LDHS_OURS, "P-256",
					    el[n])) {
			lwsl_err("%s: keygen %d failed\n", __func__, n);
			goto bail;
		}

	for (n = 0; n < 2; n++) {
		memset(pub, 0, sizeof(pub));
		pub[LWS_GENCRYPTO_EC_KEYEL_CRV] = el[!n][LWS_GENCRYPTO_EC_KEYEL_CRV];
		pub[LWS_GENCRYPTO_EC_KEYEL_X]   = el[!n][LWS_GENCRYPTO_EC_KEYEL_X];
		pub[LWS_GENCRYPTO_EC_KEYEL_Y]   = el[!n][LWS_GENCRYPTO_EC_KEYEL_Y];

		ss_len[n] = (int)sizeof(ss[n]);
		if (lws_genecdh_set_key(&side[n], pub, LDHS_THEIRS) ||
		    lws_genecdh_compute_shared_secret(&side[n], ss[n],
						      &ss_len[n]) ||
		    ss_len[n] != (int)sizeof(ss[n])) {
			lwsl_err("%s: side %d derive failed\n", __func__, n);
			goto bail;
		}
	}

	if (lws_timingsafe_bcmp(ss[0], ss[1], sizeof(ss[0]))) {
		lwsl_err("%s: the sides derived different secrets\n", __func__);
		goto bail;
	}

	for (n = 0; n < 2; n++) {
		lws_genec_destroy(&side[n]);
		lws_genec_destroy_elements(el[n]);
	}

	return 0;

bail:
	for (n = 0; n < 2; n++) {
		lws_genec_destroy(&side[n]);
		lws_genec_destroy_elements(el[n]);
	}

	return 1;
}

/*
 * EdDSA known answers, on the backends that have EdDSA: RFC 8032 7.1 TEST 2
 * for Ed25519 and the 7.4 one-octet vector for Ed448.  EdDSA signatures are
 * deterministic, so signing with the private key has to give the RFC's
 * signature, byte for byte.  Not every backend with Ed25519 has Ed448.
 */

static const struct {
	const char	*crv;
	const char	*d;
	const char	*x;
	const char	*msg;
	const char	*sig;
} eddsa_kats[] = {
	{
		"Ed25519",
		"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
		"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
		"72",
		"92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
		"085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
	}, {
		"Ed448",
		"c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463a"
		"fbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
		"43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c086"
		"6aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
		"03",
		"26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f435"
		"2541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cb"
		"cee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0f"
		"f3348ab21aa4adafd1d234441cf807c03a00"
	}
};

static int
test_geneddsa_kat(struct lws_context *context, unsigned int i)
{
	/* an OKP key's elements are the first of an EC key's */
	struct lws_gencrypto_keyelem el[LWS_GENCRYPTO_EC_KEYEL_COUNT],
				     gen[LWS_GENCRYPTO_EC_KEYEL_COUNT];
	uint8_t d[57], x[57], msg[4], sig[114], out[114 + 8];
	int d_len, x_len, msg_len, sig_len, n, ret = 1;
	struct lws_genec_ctx ctx;

	memset(&ctx, 0, sizeof(ctx));
	memset(gen, 0, sizeof(gen));

	d_len = lws_hex_to_byte_array(eddsa_kats[i].d, d, sizeof(d));
	x_len = lws_hex_to_byte_array(eddsa_kats[i].x, x, sizeof(x));
	msg_len = lws_hex_to_byte_array(eddsa_kats[i].msg, msg, sizeof(msg));
	sig_len = lws_hex_to_byte_array(eddsa_kats[i].sig, sig, sizeof(sig));
	if (d_len <= 0 || x_len != d_len || msg_len <= 0 || sig_len <= 0)
		return 1;

	/* with only the private key: it has to make the RFC's signature */

	memset(el, 0, sizeof(el));
	el[LWS_GENCRYPTO_OKP_KEYEL_CRV].buf = (uint8_t *)eddsa_kats[i].crv;
	el[LWS_GENCRYPTO_OKP_KEYEL_CRV].len =
				(uint32_t)strlen(eddsa_kats[i].crv);
	el[LWS_GENCRYPTO_OKP_KEYEL_D].buf = d;
	el[LWS_GENCRYPTO_OKP_KEYEL_D].len = (uint32_t)d_len;

	if (lws_geneddsa_create(&ctx, context, NULL))
		return 1;

	if (lws_geneddsa_set_key(&ctx, el)) {
		lws_genec_destroy(&ctx);
		if (i) {
			lwsl_notice("%s: no %s on this backend, skipping\n",
				    __func__, eddsa_kats[i].crv);
			return 0;
		}
		lwsl_err("%s: %s: private key refused\n", __func__,
			 eddsa_kats[i].crv);
		return 1;
	}

	/* a buffer too small for the signature can't be signed into */

	if (lws_geneddsa_hash_sign_jws(&ctx, msg, (size_t)msg_len, out,
				       (size_t)sig_len - 1) >= 0) {
		lwsl_err("%s: %s: signed into a short buffer\n", __func__,
			 eddsa_kats[i].crv);
		goto bail;
	}

	n = lws_geneddsa_hash_sign_jws(&ctx, msg, (size_t)msg_len, out,
				       sizeof(out));
	if (n != sig_len || memcmp(out, sig, (size_t)sig_len)) {
		lwsl_err("%s: %s: wrong signature, len %d\n", __func__,
			 eddsa_kats[i].crv, n);
		goto bail;
	}

	lws_genec_destroy(&ctx);

	/* with only the public key: it verifies exactly that, and can't sign */

	el[LWS_GENCRYPTO_OKP_KEYEL_D].buf = NULL;
	el[LWS_GENCRYPTO_OKP_KEYEL_D].len = 0;
	el[LWS_GENCRYPTO_OKP_KEYEL_X].buf = x;
	el[LWS_GENCRYPTO_OKP_KEYEL_X].len = (uint32_t)x_len;

	if (lws_geneddsa_create(&ctx, context, NULL))
		return 1;

	if (lws_geneddsa_set_key(&ctx, el)) {
		lwsl_err("%s: %s: public key refused\n", __func__,
			 eddsa_kats[i].crv);
		goto bail;
	}

	if (lws_geneddsa_hash_sig_verify_jws(&ctx, msg, (size_t)msg_len, sig,
					     (size_t)sig_len)) {
		lwsl_err("%s: %s: the RFC signature doesn't verify\n",
			 __func__, eddsa_kats[i].crv);
		goto bail;
	}

	if (lws_geneddsa_hash_sign_jws(&ctx, msg, (size_t)msg_len, out,
				       sizeof(out)) >= 0) {
		lwsl_err("%s: %s: signed with a public key\n", __func__,
			 eddsa_kats[i].crv);
		goto bail;
	}

	if (!lws_geneddsa_hash_sig_verify_jws(&ctx, msg, (size_t)msg_len, sig,
					      (size_t)sig_len - 1)) {
		lwsl_err("%s: %s: a truncated signature verifies\n", __func__,
			 eddsa_kats[i].crv);
		goto bail;
	}

	sig[3] ^= 0x10;
	n = lws_geneddsa_hash_sig_verify_jws(&ctx, msg, (size_t)msg_len, sig,
					     (size_t)sig_len);
	sig[3] ^= 0x10;
	if (!n) {
		lwsl_err("%s: %s: a changed signature verifies\n", __func__,
			 eddsa_kats[i].crv);
		goto bail;
	}

	msg[0] ^= 1;
	n = lws_geneddsa_hash_sig_verify_jws(&ctx, msg, (size_t)msg_len, sig,
					     (size_t)sig_len);
	msg[0] ^= 1;
	if (!n) {
		lwsl_err("%s: %s: a changed message verifies\n", __func__,
			 eddsa_kats[i].crv);
		goto bail;
	}

	/* a key of the wrong size for the curve is no key */

	el[LWS_GENCRYPTO_OKP_KEYEL_X].len--;
	n = lws_geneddsa_set_key(&ctx, el);
	el[LWS_GENCRYPTO_OKP_KEYEL_X].len++;
	if (!n) {
		lwsl_err("%s: %s: a short public key was taken\n", __func__,
			 eddsa_kats[i].crv);
		goto bail;
	}

	lws_genec_destroy(&ctx);

	/* a generated key signs, and its public part alone verifies that */

	if (lws_geneddsa_create(&ctx, context, NULL))
		return 1;

	if (lws_geneddsa_new_keypair(&ctx, eddsa_kats[i].crv, gen) ||
	    gen[LWS_GENCRYPTO_OKP_KEYEL_X].len != (uint32_t)x_len ||
	    gen[LWS_GENCRYPTO_OKP_KEYEL_D].len != (uint32_t)d_len) {
		lwsl_err("%s: %s: keygen failed\n", __func__,
			 eddsa_kats[i].crv);
		goto bail;
	}

	n = lws_geneddsa_hash_sign_jws(&ctx, msg, (size_t)msg_len, out,
				       sizeof(out));
	lws_genec_destroy(&ctx);
	if (n != sig_len) {
		lwsl_err("%s: %s: generated key didn't sign\n", __func__,
			 eddsa_kats[i].crv);
		goto bail;
	}

	el[LWS_GENCRYPTO_OKP_KEYEL_X] = gen[LWS_GENCRYPTO_OKP_KEYEL_X];

	if (lws_geneddsa_create(&ctx, context, NULL) ||
	    lws_geneddsa_set_key(&ctx, el) ||
	    lws_geneddsa_hash_sig_verify_jws(&ctx, msg, (size_t)msg_len, out,
					     (size_t)sig_len)) {
		lwsl_err("%s: %s: generated key's signature doesn't verify\n",
			 __func__, eddsa_kats[i].crv);
		goto bail;
	}

	/* ...and the RFC key's signature is not the generated key's */

	if (!lws_geneddsa_hash_sig_verify_jws(&ctx, msg, (size_t)msg_len, sig,
					      (size_t)sig_len)) {
		lwsl_err("%s: %s: another key's signature verifies\n",
			 __func__, eddsa_kats[i].crv);
		goto bail;
	}

	ret = 0;

bail:
	lws_genec_destroy(&ctx);
	lws_genec_destroy_elements(gen);

	return ret;
}

static int
test_geneddsa(struct lws_context *context)
{
	struct lws_genec_ctx probe;
	unsigned int i;

	/* some backends have no EdDSA at all: they say so at create */

	memset(&probe, 0, sizeof(probe));
	if (lws_geneddsa_create(&probe, context, NULL)) {
		lwsl_notice("%s: no EdDSA on this backend, skipping\n",
			    __func__);
		return 0;
	}
	lws_genec_destroy(&probe);

	for (i = 0; i < LWS_ARRAY_SIZE(eddsa_kats); i++)
		if (test_geneddsa_kat(context, i))
			return 1;

	return 0;
}

int
test_genec(struct lws_context *context)
{
	if (test_genec1(context))
		goto bail;

	if (test_genec2(context))
		goto bail;

	if (test_genec3(context))
		goto bail;

	if (test_genec4(context))
		goto bail;

	if (test_genec5(context))
		goto bail;

	if (test_genec6(context))
		goto bail;

	if (test_geneddsa(context))
		goto bail;

	/* end */

	lwsl_notice("%s: selftest OK\n", __func__);

	return 0;

bail:
	lwsl_err("%s: selftest failed ++++++++++++++++++++\n", __func__);

	return 1;
}
