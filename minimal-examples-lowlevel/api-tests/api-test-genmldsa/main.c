/*
 * lws-api-test-genmldsa
 *
 * Written in 2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * Selftests for the generic ML-DSA (FIPS 204) apis, which work the same
 * whatever the TLS backend, using its ML-DSA if it has one, or lws's own.
 *
 * For each of ML-DSA-44, -65 and -87 we check:
 *
 *  - known answers made by a different implementation (OpenSSL 3.5's): the
 *    public key from a fixed seed, and verifying its signature of a fixed
 *    message
 *  - that a signature changed anywhere, of another message, under another
 *    key, of the wrong length, or with its hints not in their one canonical
 *    encoding, does not verify
 *  - signing and verifying with a keypair, a seed restored, and with only
 *    the public key, and that two signatures of one message differ
 *  - round trips with random keypairs, and an empty message
 *  - that bad keys, lengths and api misuse are refused
 */

#include <libwebsockets.h>
#include "kat-vectors.h"

enum {
	LWS_SW_D,
	LWS_SW_HELP,
};

static const struct lws_switches switches[] = {
	[LWS_SW_D]	= { "-d",		"Debug logs (e.g. -d 15)" },
	[LWS_SW_HELP]	= { "--help",		"Show this help information" },
};

struct kat {
	enum lws_genmldsa_alg	alg;
	const char		*pk_sha256;
	const char		*sig;
	uint8_t			k;	/* FIPS 204 parameters for the hints */
	uint8_t			omega;
};

static const struct kat kats[] = {
	{ LWS_GENMLDSA_ML_DSA_44, kat44_pk_sha256, kat44_sig, 4, 80 },
	{ LWS_GENMLDSA_ML_DSA_65, kat65_pk_sha256, kat65_sig, 6, 55 },
	{ LWS_GENMLDSA_ML_DSA_87, kat87_pk_sha256, kat87_sig, 8, 75 },
};

static const uint8_t kat_msg[] = "lws genmldsa known answer";
#define KAT_MSG_LEN (sizeof(kat_msg) - 1)

static uint8_t seed[LWS_GENMLDSA_SEED_LEN], msg[512],
	       sig[LWS_GENMLDSA_MAX_SIG_LEN], sig2[LWS_GENMLDSA_MAX_SIG_LEN],
	       bad[LWS_GENMLDSA_MAX_SIG_LEN];

#define CHECK(_c) if (!(_c)) { \
		lwsl_err("%s: %s: line %d: failed: %s\n", __func__, \
			 info->name, __LINE__, #_c); goto bail; }

static int
sha256_matches(const char *hex, const uint8_t *buf, size_t len)
{
	struct lws_genhash_ctx h;
	uint8_t dig[32], want[32];

	if (lws_genhash_init(&h, LWS_GENHASH_TYPE_SHA256) ||
	    lws_genhash_update(&h, buf, len) ||
	    lws_genhash_destroy(&h, dig))
		return 0;

	if (lws_hex_to_byte_array(hex, want, sizeof(want)) != sizeof(want))
		return 0;

	return !memcmp(want, dig, sizeof(dig));
}

/* the KAT signature, and ways it is wrong, verified with a ready ctx */
static int
check_kat_verify(struct lws_genmldsa_ctx *ctx, const struct kat *k,
		 const struct lws_genmldsa_info *info)
{
	size_t hp = (size_t)info->sig_len - k->omega - k->k;
	size_t at[] = { 0, info->sig_len / 2u, info->sig_len - 1u };
	unsigned int n;

	CHECK(lws_hex_to_byte_array(k->sig, sig, sizeof(sig)) ==
							(int)info->sig_len);

	CHECK(!lws_genmldsa_verify(ctx, kat_msg, KAT_MSG_LEN, sig,
				   info->sig_len));

	/* changed anywhere: c~, z, the hints */

	for (n = 0; n < LWS_ARRAY_SIZE(at); n++) {
		memcpy(bad, sig, info->sig_len);
		bad[at[n]] ^= 1;
		CHECK(lws_genmldsa_verify(ctx, kat_msg, KAT_MSG_LEN, bad,
					  info->sig_len));
	}

	/* another message, or one cut short */

	CHECK(lws_genmldsa_verify(ctx, kat_msg, KAT_MSG_LEN + 1, sig,
				  info->sig_len));
	CHECK(lws_genmldsa_verify(ctx, kat_msg, KAT_MSG_LEN - 1, sig,
				  info->sig_len));

	/* the wrong length */

	CHECK(lws_genmldsa_verify(ctx, kat_msg, KAT_MSG_LEN, sig,
				  info->sig_len - 1u));
	CHECK(lws_genmldsa_verify(ctx, kat_msg, KAT_MSG_LEN, sig,
				  info->sig_len + 1u));

	/*
	 * FIPS 204 HintBitUnpack's checks: a row's count beyond omega, and
	 * an unused index slot that is not zero.  This KAT signature has
	 * fewer than omega hints, so it has an unused slot
	 */

	CHECK(sig[info->sig_len - 1] < k->omega);

	memcpy(bad, sig, info->sig_len);
	bad[hp + k->omega] = (uint8_t)(k->omega + 1);
	CHECK(lws_genmldsa_verify(ctx, kat_msg, KAT_MSG_LEN, bad,
				  info->sig_len));

	memcpy(bad, sig, info->sig_len);
	bad[hp + k->omega - 1] = 1;
	CHECK(lws_genmldsa_verify(ctx, kat_msg, KAT_MSG_LEN, bad,
				  info->sig_len));

	return 0;

bail:
	return 1;
}

static int
test_kat(struct lws_context *context, const struct kat *k)
{
	const struct lws_genmldsa_info *info = lws_genmldsa_info(k->alg);
	struct lws_gencrypto_keyelem el[LWS_GENCRYPTO_MLDSA_KEYEL_COUNT],
				     el2[LWS_GENCRYPTO_MLDSA_KEYEL_COUNT];
	struct lws_genmldsa_ctx ctx, ctx2;
	unsigned int n;

	memset(&ctx, 0, sizeof(ctx));
	memset(&ctx2, 0, sizeof(ctx2));
	memset(el, 0, sizeof(el));
	memset(el2, 0, sizeof(el2));

	for (n = 0; n < sizeof(seed); n++)
		seed[n] = (uint8_t)n;

	/* the keypair from the KAT seed */

	CHECK(!lws_genmldsa_create(&ctx, context, k->alg));
	CHECK(!lws_genmldsa_new_keypair(&ctx, seed, el));
	lwsl_user("%s: %s using %s ML-DSA\n", __func__, info->name,
		  ctx.engine ? "the TLS library's" : "lws's");

	CHECK(el[LWS_GENCRYPTO_MLDSA_KEYEL_PK].len == info->pk_len);
	CHECK(el[LWS_GENCRYPTO_MLDSA_KEYEL_SEED].len == sizeof(seed));
	CHECK(!memcmp(el[LWS_GENCRYPTO_MLDSA_KEYEL_SEED].buf, seed,
		      sizeof(seed)));
	CHECK(sha256_matches(k->pk_sha256, el[LWS_GENCRYPTO_MLDSA_KEYEL_PK].buf,
			     info->pk_len));

	CHECK(!check_kat_verify(&ctx, k, info));

	/* only the public key can verify, but not sign */

	CHECK(!lws_genmldsa_create(&ctx2, context, k->alg));
	el2[LWS_GENCRYPTO_MLDSA_KEYEL_PK] = el[LWS_GENCRYPTO_MLDSA_KEYEL_PK];
	CHECK(!lws_genmldsa_set_key(&ctx2, el2));
	CHECK(!check_kat_verify(&ctx2, k, info));
	CHECK(lws_genmldsa_sign(&ctx2, kat_msg, KAT_MSG_LEN, sig2,
				sizeof(sig2)));

	/*
	 * our signature verifies with only the public key, and signing is
	 * hedged, so a second signature of the message differs
	 */

	CHECK(lws_genmldsa_sign(&ctx, kat_msg, KAT_MSG_LEN, sig,
				info->sig_len - 1u));
	CHECK(!lws_genmldsa_sign(&ctx, kat_msg, KAT_MSG_LEN, sig,
				 sizeof(sig)));
	CHECK(!lws_genmldsa_verify(&ctx2, kat_msg, KAT_MSG_LEN, sig,
				   info->sig_len));
	CHECK(lws_genmldsa_verify(&ctx2, kat_msg, KAT_MSG_LEN - 1, sig,
				  info->sig_len));
	CHECK(!lws_genmldsa_sign(&ctx, kat_msg, KAT_MSG_LEN, sig2,
				 sizeof(sig2)));
	CHECK(memcmp(sig, sig2, info->sig_len));
	CHECK(!lws_genmldsa_verify(&ctx2, kat_msg, KAT_MSG_LEN, sig2,
				   info->sig_len));

	/* restored from the seed, and the seed with its own public key */

	memset(el2, 0, sizeof(el2));
	el2[LWS_GENCRYPTO_MLDSA_KEYEL_SEED] =
					el[LWS_GENCRYPTO_MLDSA_KEYEL_SEED];
	CHECK(!lws_genmldsa_set_key(&ctx2, el2));
	CHECK(!check_kat_verify(&ctx2, k, info));
	CHECK(!lws_genmldsa_sign(&ctx2, kat_msg, KAT_MSG_LEN, sig2,
				 sizeof(sig2)));
	CHECK(!lws_genmldsa_verify(&ctx, kat_msg, KAT_MSG_LEN, sig2,
				   info->sig_len));

	el2[LWS_GENCRYPTO_MLDSA_KEYEL_PK] = el[LWS_GENCRYPTO_MLDSA_KEYEL_PK];
	CHECK(!lws_genmldsa_set_key(&ctx2, el2));
	CHECK(!check_kat_verify(&ctx2, k, info));

	/* a seed given with a public key that is not its own */

	memcpy(bad, el[LWS_GENCRYPTO_MLDSA_KEYEL_PK].buf, info->pk_len);
	bad[info->pk_len - 1] ^= 1;
	el2[LWS_GENCRYPTO_MLDSA_KEYEL_PK].buf = bad;
	CHECK(lws_genmldsa_set_key(&ctx2, el2));

	/* someone else's public key: the KAT signature isn't theirs */

	memset(el2, 0, sizeof(el2));
	bad[info->pk_len - 1] ^= 1;
	bad[7] ^= 1;
	el2[LWS_GENCRYPTO_MLDSA_KEYEL_PK].buf = bad;
	el2[LWS_GENCRYPTO_MLDSA_KEYEL_PK].len = info->pk_len;
	CHECK(!lws_genmldsa_set_key(&ctx2, el2));
	CHECK(lws_hex_to_byte_array(k->sig, sig, sizeof(sig)) ==
							(int)info->sig_len);
	CHECK(lws_genmldsa_verify(&ctx2, kat_msg, KAT_MSG_LEN, sig,
				  info->sig_len));

	/* a public key or seed of the wrong length, and no key at all */

	el2[LWS_GENCRYPTO_MLDSA_KEYEL_PK].len--;
	CHECK(lws_genmldsa_set_key(&ctx2, el2));
	memset(el2, 0, sizeof(el2));
	el2[LWS_GENCRYPTO_MLDSA_KEYEL_SEED].buf = seed;
	el2[LWS_GENCRYPTO_MLDSA_KEYEL_SEED].len = sizeof(seed) - 1;
	CHECK(lws_genmldsa_set_key(&ctx2, el2));
	memset(el2, 0, sizeof(el2));
	CHECK(lws_genmldsa_set_key(&ctx2, el2));

	/* creating over a live ctx is refused, a destroyed one is fine */

	CHECK(lws_genmldsa_create(&ctx2, context, k->alg));
	lws_genmldsa_destroy(&ctx2);
	CHECK(!lws_genmldsa_create(&ctx2, context, k->alg));

	/* a ctx without a key can do nothing */

	CHECK(lws_genmldsa_sign(&ctx2, kat_msg, KAT_MSG_LEN, sig2,
				sizeof(sig2)));
	CHECK(lws_genmldsa_verify(&ctx2, kat_msg, KAT_MSG_LEN, sig,
				  info->sig_len));

	lws_genmldsa_destroy(&ctx2);
	lws_genmldsa_destroy(&ctx);
	lws_genmldsa_destroy_elements(el);

	return 0;

bail:
	lws_genmldsa_destroy(&ctx2);
	lws_genmldsa_destroy(&ctx);
	lws_genmldsa_destroy_elements(el);

	return 1;
}

static int
test_random(struct lws_context *context, enum lws_genmldsa_alg alg)
{
	const struct lws_genmldsa_info *info = lws_genmldsa_info(alg);
	struct lws_gencrypto_keyelem el[LWS_GENCRYPTO_MLDSA_KEYEL_COUNT],
				     el_peer[LWS_GENCRYPTO_MLDSA_KEYEL_COUNT];
	struct lws_genmldsa_ctx ctx, peer;
	size_t len;
	int n;

	memset(&ctx, 0, sizeof(ctx));
	memset(&peer, 0, sizeof(peer));
	memset(el, 0, sizeof(el));
	memset(el_peer, 0, sizeof(el_peer));

	for (n = 0; n < 4; n++) {
		CHECK(!lws_genmldsa_create(&ctx, context, alg));
		CHECK(!lws_genmldsa_new_keypair(&ctx, NULL, el));

		/* not the last keypair again */

		CHECK(!n || memcmp(el[LWS_GENCRYPTO_MLDSA_KEYEL_SEED].buf, seed,
				   sizeof(seed)));
		memcpy(seed, el[LWS_GENCRYPTO_MLDSA_KEYEL_SEED].buf,
		       sizeof(seed));

		/* the peer only gets our public key */

		CHECK(!lws_genmldsa_create(&peer, context, alg));
		el_peer[LWS_GENCRYPTO_MLDSA_KEYEL_PK] =
					el[LWS_GENCRYPTO_MLDSA_KEYEL_PK];
		CHECK(!lws_genmldsa_set_key(&peer, el_peer));

		len = (size_t)(n * 150);
		CHECK(lws_get_random(context, msg, len) == len);
		CHECK(!lws_genmldsa_sign(&ctx, msg, len, sig, sizeof(sig)));
		CHECK(!lws_genmldsa_verify(&peer, msg, len, sig,
					   info->sig_len));
		if (len) {
			msg[len - 1] ^= 1;
			CHECK(lws_genmldsa_verify(&peer, msg, len, sig,
						  info->sig_len));
		}

		lws_genmldsa_destroy(&peer);
		lws_genmldsa_destroy(&ctx);
		lws_genmldsa_destroy_elements(el);
	}

	/* a keypair without taking a copy of the elements, an empty message */

	CHECK(!lws_genmldsa_create(&ctx, context, alg));
	CHECK(!lws_genmldsa_new_keypair(&ctx, NULL, NULL));
	CHECK(!lws_genmldsa_sign(&ctx, NULL, 0, sig, sizeof(sig)));
	CHECK(!lws_genmldsa_verify(&ctx, NULL, 0, sig, info->sig_len));
	CHECK(lws_genmldsa_verify(&ctx, msg, 1, sig, info->sig_len));
	lws_genmldsa_destroy(&ctx);

	return 0;

bail:
	lws_genmldsa_destroy(&peer);
	lws_genmldsa_destroy(&ctx);
	lws_genmldsa_destroy_elements(el);

	return 1;
}

int main(int argc, const char **argv)
{
	int result = 0, logs = LLL_USER | LLL_ERR | LLL_WARN | LLL_NOTICE;
	struct lws_context_creation_info info;
	struct lws_context *context;
	const char *p;
	unsigned int n;

	if (lws_cmdline_option(argc, argv, switches[LWS_SW_HELP].sw)) {
		lws_switches_print_help(argv[0], switches,
					LWS_ARRAY_SIZE(switches));
		return 0;
	}

	if ((p = lws_cmdline_option(argc, argv, switches[LWS_SW_D].sw)))
		logs = atoi(p);

	lws_set_log_level(logs, NULL);
	lwsl_user("LWS genmldsa apis tests\n");

	memset(&info, 0, sizeof info);
#if defined(LWS_WITH_NETWORK)
	info.port = CONTEXT_PORT_NO_LISTEN;
#endif
	info.options = LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;

	context = lws_create_context(&info);
	if (!context) {
		lwsl_err("lws init failed\n");
		return 1;
	}

	if (lws_genmldsa_info(LWS_GENMLDSA_COUNT)) {
		lwsl_err("info for an unknown alg\n");
		result = 1;
	}

	for (n = 0; n < LWS_ARRAY_SIZE(kats); n++) {
		result |= test_kat(context, &kats[n]);
		result |= test_random(context, kats[n].alg);
	}

	lwsl_user("Completed: %s\n", result ? "FAIL" : "PASS");

	lws_context_destroy(context);

	return result;
}
