/*
 * lws-api-test-gencrypto - lws-genaes
 *
 * Written in 2010-2025 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 */

#include <libwebsockets.h>


#if defined(LWS_WITH_SCHANNEL) || \
    (defined(LWS_WITH_MBEDTLS) && (!defined(MBEDTLS_CONFIG_H) || defined(MBEDTLS_CIPHER_MODE_CBC))) || \
    (!defined(LWS_WITH_MBEDTLS) && defined(LWS_HAVE_EVP_aes_128_cbc))

static const uint8_t
	/*
	 * produced with (plaintext.txt contains "test plaintext\0\0")
	 *
	 * openssl enc -aes256 \
	 *   -K "0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210" \
	 *   -iv "0123456789abcdeffedcba9876543210"
	 *   -in plaintext.txt -out out.enc
	 *
	 */
	*cbc256	= (uint8_t *)"test plaintext\0\0",
	cbc256_enc[] = {
		0x2b, 0x5d, 0xb2, 0xa8, 0x5a, 0x5a, 0xf4, 0x2e,
		0xf7, 0xf9, 0xc5, 0x3c, 0x73, 0xef, 0x40, 0x88,
	}, cbc256_iv[] = {
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
	}, cbc256_key[] = {
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
	}
;

static int
test_genaes_cbc(void)
{
	struct lws_genaes_ctx ctx;
	struct lws_gencrypto_keyelem e;
	uint8_t res[32], res1[32];

	/*
	 * As part of a jwk, these are allocated.  But here we just use one as
	 * a wrapper on a static binary key.
	 */
	e.buf = (uint8_t *)cbc256_key;
	e.len = sizeof(cbc256_key);

	if (lws_genaes_create(&ctx, LWS_GAESO_ENC, LWS_GAESM_CBC, &e, 0, NULL)) {
		lwsl_err("%s: lws_genaes_create failed\n", __func__);
		return 1;
	}

	if (lws_genaes_crypt(&ctx, cbc256, 16, res, (uint8_t *)cbc256_iv,
			     NULL, NULL, 0)) {
		lwsl_err("%s: lws_genaes_crypt failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: lws_genaes_destroy enc failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(cbc256_enc, res, 16)) {
		lwsl_err("%s: lws_genaes_crypt encoding mismatch\n", __func__);
		lwsl_hexdump_notice(res, 16);
		return -1;
	}


	if (lws_genaes_create(&ctx, LWS_GAESO_DEC, LWS_GAESM_CBC, &e, 0, NULL)) {
		lwsl_err("%s: lws_genaes_create dec failed\n", __func__);
		return -1;
	}

	if (lws_genaes_crypt(&ctx, res, 16, res1, (uint8_t *)cbc256_iv,
			     NULL, NULL, 0)) {
		lwsl_err("%s: lws_genaes_crypt dec failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: lws_genaes_destroy dec failed\n", __func__);
		lwsl_hexdump_notice(res1, 16);
		return -1;
	}

	if (lws_timingsafe_bcmp(cbc256, res1, 16)) {
		lwsl_err("%s: lws_genaes_crypt decoding mismatch\n", __func__);
		lwsl_hexdump_notice(res, 16);
		return -1;
	}

	return 0;

bail:
	lws_genaes_destroy(&ctx, NULL, 0);

	return -1;
}
#endif

#if (defined(LWS_WITH_MBEDTLS) && (!defined(MBEDTLS_CONFIG_H) || defined(MBEDTLS_CIPHER_MODE_CFB))) || \
    (!defined(LWS_WITH_MBEDTLS) && defined(LWS_HAVE_EVP_aes_128_cfb128))
static const uint8_t
/*
 * produced with (plaintext.txt contains "test plaintext\0\0")
 *
 * openssl enc -aes-128-cfb \
 *   -K "0123456789abcdeffedcba9876543210" \
 *   -iv "0123456789abcdeffedcba9876543210"
 *   -in plaintext.txt -out out.enc
 *
 */
*cfb128	= (uint8_t *)"test plaintext\0\0",
cfb128_enc[] = {
	0xd2, 0x11, 0x86, 0xd7, 0xa9, 0x55, 0x59, 0x04,
	0x4f, 0x63, 0x7c, 0xb9, 0xc6, 0xa1, 0xc9, 0x71
}, cfb128_iv[] = {
	0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
	0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
}, cfb128_key[] = {
	0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
	0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
};

static int
test_genaes_cfb128(void)
{
	struct lws_genaes_ctx ctx;
	struct lws_gencrypto_keyelem e;
	uint8_t res[32], res1[32];
	size_t iv_off = 0;

	e.buf = (uint8_t *)cfb128_key;
	e.len = sizeof(cfb128_key);

	int n = lws_genaes_create(&ctx, LWS_GAESO_ENC, LWS_GAESM_CFB128, &e, 0, NULL);
	if (n) {
		if (n == -2) {
			lwsl_notice("%s: lws_genaes_create unsupported\n", __func__);
			return 0;
		}
		lwsl_err("%s: lws_genaes_create failed\n", __func__);
		return 1;
	}

	if (lws_genaes_crypt(&ctx, cfb128, 16, res, (uint8_t *)cfb128_iv,
			     NULL, &iv_off, 0)) {
		lwsl_err("%s: lws_genaes_crypt failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: lws_genaes_destroy failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(cfb128_enc, res, 16)) {
		lwsl_err("%s: lws_genaes_crypt encoding mismatch\n", __func__);
		lwsl_hexdump_notice(res, 16);
		return -1;
	}

	iv_off = 0;

	if (lws_genaes_create(&ctx, LWS_GAESO_DEC, LWS_GAESM_CFB128, &e, 0, NULL)) {
		lwsl_err("%s: lws_genaes_create dec failed\n", __func__);
		return -1;
	}

	if (lws_genaes_crypt(&ctx, res, 16, res1, (uint8_t *)cfb128_iv,
			     NULL, &iv_off, 0)) {
		lwsl_err("%s: lws_genaes_crypt dec failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: lws_genaes_destroy failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(cfb128, res1, 16)) {
		lwsl_err("%s: lws_genaes_crypt decoding mismatch\n", __func__);
		lwsl_hexdump_notice(res1, 16);
		return -1;
	}

	return 0;

bail:
	lws_genaes_destroy(&ctx, NULL, 0);

	return -1;
}
#endif

#if defined(LWS_WITH_SCHANNEL) || \
    (defined(LWS_WITH_MBEDTLS) && (!defined(MBEDTLS_CONFIG_H) || defined(MBEDTLS_CIPHER_MODE_CFB))) || \
    (!defined(LWS_WITH_MBEDTLS) && defined(LWS_HAVE_EVP_aes_128_cfb8))

#if !defined(LWS_HAVE_MBEDTLS_V4)
static const uint8_t
/*
 * produced with (plaintext.txt contains "test plaintext\0\0")
 *
 * openssl enc -aes-128-cfb8 \
 *   -K "0123456789abcdeffedcba9876543210" \
 *   -iv "0123456789abcdeffedcba9876543210"
 *   -in plaintext.txt -out out.enc
 *
 */
*cfb8	= (uint8_t *)"test plaintext\0\0",
cfb8_enc[] = {
	0xd2, 0x91, 0x06, 0x2d, 0x1b, 0x1e, 0x9b, 0x39,
	0xa6, 0x65, 0x8e, 0xbe, 0x68, 0x32, 0x3d, 0xab
}, cfb8_iv[] = {
	0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
	0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
}, cfb8_key[] = {
	0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
	0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
};
#endif

#if !defined(LWS_HAVE_MBEDTLS_V4)
static int
test_genaes_cfb8(void)
{
	struct lws_genaes_ctx ctx;
	struct lws_gencrypto_keyelem e;
	uint8_t res[32], res1[32];

	e.buf = (uint8_t *)cfb8_key;
	e.len = sizeof(cfb8_key);

	if (lws_genaes_create(&ctx, LWS_GAESO_ENC, LWS_GAESM_CFB8, &e, 0, NULL)) {
		lwsl_err("%s: lws_genaes_create failed\n", __func__);
		return 1;
	}

	if (lws_genaes_crypt(&ctx, cfb8, 16, res, (uint8_t *)cfb8_iv,
			     NULL, NULL, 0)) {
		lwsl_err("%s: lws_genaes_crypt failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: lws_genaes_destroy failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(cfb8_enc, res, 16)) {
		lwsl_err("%s: lws_genaes_crypt encoding mismatch\n", __func__);
		lwsl_hexdump_notice(res, 16);
		return -1;
	}

	if (lws_genaes_create(&ctx, LWS_GAESO_DEC, LWS_GAESM_CFB8, &e, 0, NULL)) {
		lwsl_err("%s: lws_genaes_create dec failed\n", __func__);
		return -1;
	}

	if (lws_genaes_crypt(&ctx, res, 16, res1, (uint8_t *)cfb8_iv,
			     NULL, NULL, 0)) {
		lwsl_err("%s: lws_genaes_crypt dec failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: lws_genaes_destroy failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(cfb8, res1, 16)) {
		lwsl_err("%s: lws_genaes_crypt decoding mismatch\n", __func__);
		lwsl_hexdump_notice(res1, 16);
		return -1;
	}

	return 0;

bail:
	lws_genaes_destroy(&ctx, NULL, 0);

	return -1;
}
#endif
#endif

#if (defined(LWS_WITH_MBEDTLS) && (!defined(MBEDTLS_CONFIG_H) || defined(MBEDTLS_CIPHER_MODE_CTR))) || \
    (!defined(LWS_WITH_MBEDTLS) && defined(LWS_HAVE_EVP_aes_128_ctr))
static const uint8_t
/*
 * produced with (plaintext.txt contains "test plaintext\0\0")
 *
 * openssl enc -aes-128-ctr \
 *   -K "0123456789abcdeffedcba9876543210" \
 *   -iv "0123456789abcdeffedcba9876543210"
 *   -in plaintext.txt -out out.enc
 *
 */
*ctr	= (uint8_t *)"test plaintext\0\0",
ctr_enc[] = {
	0xd2, 0x11, 0x86, 0xd7, 0xa9, 0x55, 0x59, 0x04,
	0x4f, 0x63, 0x7c, 0xb9, 0xc6, 0xa1, 0xc9, 0x71
}, ctr_iv[] = {
	0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
	0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
}, ctr_key[] = {
	0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
	0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
};

static int
test_genaes_ctr(void)
{
	uint8_t nonce_counter[16], sb[16];
	struct lws_genaes_ctx ctx;
	struct lws_gencrypto_keyelem e;
	uint8_t res[32], res1[32];
	size_t nc_off = 0;

	int n;

	e.buf = (uint8_t *)ctr_key;
	e.len = sizeof(ctr_key);

	memset(sb, 0, sizeof(nonce_counter));
	memcpy(nonce_counter, ctr_iv, sizeof(ctr_iv));

	n = lws_genaes_create(&ctx, LWS_GAESO_ENC, LWS_GAESM_CTR, &e, 0, NULL);
	if (n) {
		if (n == -2) {
			lwsl_notice("%s: lws_genaes_create unsupported\n", __func__);
			return 0;
		}
		lwsl_err("%s: lws_genaes_create failed\n", __func__);
		return 1;
	}

	if (lws_genaes_crypt(&ctx, ctr, 16, res, nonce_counter, sb, &nc_off, 0)) {
		lwsl_err("%s: lws_genaes_crypt failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: lws_genaes_destroy failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(ctr_enc, res, 16)) {
		lwsl_err("%s: lws_genaes_crypt encoding mismatch\n", __func__);
		lwsl_hexdump_notice(res, 16);
		return -1;
	}

	nc_off = 0;
	memset(sb , 0, sizeof(nonce_counter));
	memcpy(nonce_counter, ctr_iv, sizeof(ctr_iv));

	if (lws_genaes_create(&ctx, LWS_GAESO_DEC, LWS_GAESM_CTR, &e, 0, NULL)) {
		lwsl_err("%s: lws_genaes_create dec failed\n", __func__);
		return -1;
	}

	if (lws_genaes_crypt(&ctx, res, 16, res1, nonce_counter, sb, &nc_off, 0)) {
		lwsl_err("%s: lws_genaes_crypt dec failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: lws_genaes_destroy failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(ctr, res1, 16)) {
		lwsl_err("%s: lws_genaes_crypt decoding mismatch\n", __func__);
		lwsl_hexdump_notice(res1, 16);
		return -1;
	}

	lws_explicit_bzero(sb, sizeof(sb));

	return 0;

bail:
	lws_genaes_destroy(&ctx, NULL, 0);

	return -1;
}
#endif

#if defined(LWS_WITH_SCHANNEL) || \
    (defined(LWS_WITH_MBEDTLS)) || \
    (!defined(LWS_WITH_MBEDTLS) && defined(LWS_HAVE_EVP_aes_128_ecb))
static const uint8_t
/*
 * produced with (plaintext.txt contains "test plaintext\0\0")
 *
 * openssl enc -aes-128-ecb \
 *   -K "0123456789abcdeffedcba9876543210" \
 *   -in plaintext.txt -out out.enc
 *
 */
*ecb	= (uint8_t *)"test plaintext\0\0",
ecb_enc[] = {
	0xf3, 0xe5, 0x6c, 0x80, 0x3a, 0xf1, 0xc4, 0xa0,
	0x7e, 0xdf, 0x86, 0x0f, 0x6d, 0xca, 0x5d, 0x36,
	0x17, 0x22, 0x37, 0x42, 0x47, 0x41, 0x67, 0x7d,
	0x99, 0x25, 0x02, 0x6b, 0x6b, 0x8f, 0x9c, 0x7f
}, ecb_key[] = {
	0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
	0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
};

static int
test_genaes_ecb(void)
{
	struct lws_genaes_ctx ctx;
	struct lws_gencrypto_keyelem e;
	uint8_t res[32], res1[32];

	/*
	 * As part of a jwk, these are allocated.  But here we just use one as
	 * a wrapper on a static binary key.
	 */
	int n;

	e.buf = (uint8_t *)ecb_key;
	e.len = sizeof(ecb_key);

	n = lws_genaes_create(&ctx, LWS_GAESO_ENC, LWS_GAESM_ECB, &e, 0, NULL);
	if (n) {
		if (n == -2) {
			lwsl_notice("%s: lws_genaes_create unsupported\n", __func__);
			return 0;
		}
		lwsl_err("%s: lws_genaes_create failed\n", __func__);
		return 1;
	}

	if (lws_genaes_crypt(&ctx, ecb, 16, res, NULL, NULL, NULL, 0)) {
		lwsl_err("%s: lws_genaes_crypt failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: lws_genaes_destroy failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(ecb_enc, res, 16)) {
		lwsl_err("%s: lws_genaes_crypt encoding mismatch\n", __func__);
		lwsl_hexdump_notice(res, 16);
		return -1;
	}

	if (lws_genaes_create(&ctx, LWS_GAESO_DEC, LWS_GAESM_ECB, &e, 0, NULL)) {
		lwsl_err("%s: lws_genaes_create dec failed\n", __func__);
		return -1;
	}

	if (lws_genaes_crypt(&ctx, res, 16, res1, NULL, NULL, NULL, 0)) {
		lwsl_err("%s: lws_genaes_crypt dec failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: lws_genaes_destroy failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(ecb, res1, 16)) {
		lwsl_err("%s: lws_genaes_crypt decoding mismatch\n", __func__);
		lwsl_hexdump_notice(res, 16);
		return -1;
	}

	return 0;

bail:
	lws_genaes_destroy(&ctx, NULL, 0);

	return -1;
}
#endif

#if (defined(LWS_WITH_MBEDTLS) && (!defined(MBEDTLS_CONFIG_H) || defined(MBEDTLS_CIPHER_MODE_OFB))) || \
    (!defined(LWS_WITH_MBEDTLS) && defined(LWS_HAVE_EVP_aes_128_ofb))
static const uint8_t
	/*
	 * produced with (plaintext.txt contains "test plaintext\0\0")
	 *
	 * openssl enc -aes-128-ofb \
	 *   -K "0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210" \
	 *   -iv "0123456789abcdeffedcba9876543210"
	 *   -in plaintext.txt -out out.enc
	 *
	 */
	*ofb	= (uint8_t *)"test plaintext\0\0",
	ofb_enc[] = {
		/* !!! ugh... openssl app produces this... */
		// 0xd2, 0x11, 0x86, 0xd7, 0xa9, 0x55, 0x59, 0x04,
		// 0x4f, 0x63, 0x7c, 0xb9, 0xc6, 0xa1, 0xc9, 0x71,
		/* but both OpenSSL and mbedTLS produce this */
		0x11, 0x33, 0x6D, 0xFC, 0x88, 0x4C, 0x28, 0xBA,
		0xD0, 0xF2, 0x6C, 0xBC, 0xDE, 0x4A, 0x56, 0x20
	}, ofb_iv[] = {
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
	}, ofb_key[] = {
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
	}
;
static int
test_genaes_ofb(void)
{
	struct lws_genaes_ctx ctx;
	struct lws_gencrypto_keyelem e;
	uint8_t res[32], res1[32];
	size_t iv_off = 0;

	int n;

	e.buf = (uint8_t *)ofb_key;
	e.len = sizeof(ofb_key);

	n = lws_genaes_create(&ctx, LWS_GAESO_ENC, LWS_GAESM_OFB, &e, 0, NULL);
	if (n) {
		if (n == -2) {
			lwsl_notice("%s: lws_genaes_create unsupported\n", __func__);
			return 0;
		}
		lwsl_err("%s: lws_genaes_create failed\n", __func__);
		return 1;
	}

	if (lws_genaes_crypt(&ctx, ofb, 16, res, (uint8_t *)ofb_iv, NULL,
			     &iv_off, 0)) {
		lwsl_err("%s: lws_genaes_crypt failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: lws_genaes_destroy failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(ofb_enc, res, 16)) {
		lwsl_err("%s: lws_genaes_crypt encoding mismatch\n", __func__);
		lwsl_hexdump_notice(res, 16);
		return -1;
	}

	iv_off = 0;

	if (lws_genaes_create(&ctx, LWS_GAESO_DEC, LWS_GAESM_OFB, &e, 0, NULL)) {
		lwsl_err("%s: lws_genaes_create dec failed\n", __func__);
		return -1;
	}

	if (lws_genaes_crypt(&ctx, res, 16, res1, (uint8_t *)ofb_iv, NULL,
			     &iv_off, 0)) {
		lwsl_err("%s: lws_genaes_crypt dec failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: lws_genaes_destroy failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(ofb, res1, 16)) {
		lwsl_err("%s: lws_genaes_crypt decoding mismatch\n", __func__);
		lwsl_hexdump_notice(res, 16);
		return -1;
	}

	return 0;

bail:
	lws_genaes_destroy(&ctx, NULL, 0);

	return -1;
}

#endif

#if (defined(LWS_WITH_MBEDTLS) && (!defined(MBEDTLS_CONFIG_H) || defined(MBEDTLS_CIPHER_MODE_XTS))) || \
    (!defined(LWS_WITH_MBEDTLS) && defined(LWS_HAVE_EVP_aes_128_xts))

#if !defined(LWS_HAVE_MBEDTLS_V4)
static const uint8_t
	/*
	 * Fedora openssl tool doesn't support xts... this data produced
	 * by testing on mbedtls + OpenSSL and getting the same result
	 *
	 * NOTICE that xts requires a double-length key... OpenSSL now checks
	 * the key for duplication so we use a random key
	 */
	*xts	= (uint8_t *)"test plaintext\0\0",
	xts_enc[] = {
		0x87, 0x83, 0x20, 0x8B, 0x15, 0x89, 0xA1, 0x13,
		0xDC, 0xEA, 0x82, 0xB6, 0xFF, 0x8D, 0x76, 0x3A
	}, xts_key[] = {
		0xa4, 0xd6, 0xa2, 0x1a, 0x3b, 0x34, 0x34, 0x43,
		0x9a, 0xe2, 0x6a, 0x01, 0x1c, 0x73, 0x80, 0x3b,
		0xdd, 0xf6, 0xd4, 0x37, 0x5e, 0x0e, 0x1c, 0x72,
		0x8e, 0xe5, 0x18, 0x69, 0xfd, 0x08, 0x40, 0x2b,
		0x98, 0xf9, 0x75, 0xa8, 0x36, 0xd5, 0x0f, 0xa2,
		0x20, 0x04, 0x43, 0xa7, 0x3a, 0xa6, 0x4a, 0xdc,
		0xe9, 0x54, 0x50, 0xfa, 0x38, 0xad, 0x6d, 0x96,
		0x5f, 0x31, 0x9e, 0xcd, 0x33, 0x08, 0xa0, 0x44
	}
;
#endif
#if !defined(LWS_HAVE_MBEDTLS_V4)
static int
test_genaes_xts(void)
{

	struct lws_genaes_ctx ctx;
	struct lws_gencrypto_keyelem e;
	uint8_t res[32], res1[32], data_unit[16];

	memset(data_unit, 0, sizeof(data_unit));

	int n;

	e.buf = (uint8_t *)xts_key;
	e.len = sizeof(xts_key);

	n = lws_genaes_create(&ctx, LWS_GAESO_ENC, LWS_GAESM_XTS, &e, 0, NULL);
	if (n) {
		if (n == -2) {
			lwsl_notice("%s: lws_genaes_create unsupported\n", __func__);
			return 0;
		}
		lwsl_err("%s: lws_genaes_create failed\n", __func__);
		return 1;
	}

	if (lws_genaes_crypt(&ctx, xts, 16, res, data_unit, NULL, NULL, 0)) {
		lwsl_err("%s: lws_genaes_crypt failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: lws_genaes_destroy failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(xts_enc, res, 16)) {
		lwsl_err("%s: lws_genaes_crypt encoding mismatch\n", __func__);
		lwsl_hexdump_notice(res, 16);
		return -1;
	}

	if (lws_genaes_create(&ctx, LWS_GAESO_DEC, LWS_GAESM_XTS, &e, 0, NULL)) {
		lwsl_err("%s: lws_genaes_create dec failed\n", __func__);
		return -1;
	}

	if (lws_genaes_crypt(&ctx, res, 16, res1, data_unit, NULL, NULL, 0)) {
		lwsl_err("%s: lws_genaes_crypt dec failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: lws_genaes_destroy failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(xts, res1, 16)) {
		lwsl_err("%s: lws_genaes_crypt decoding mismatch\n", __func__);
		lwsl_hexdump_notice(res, 16);
		return -1;
	}

	return 0;

bail:
	lws_genaes_destroy(&ctx, NULL, 0);

	return -1;
}
#endif
#endif

//#if !defined(LWS_WITH_SCHANNEL)
static const uint8_t
	/*
	 * https://csrc.nist.gov/CSRC/media/Projects/
	 * Cryptographic-Algorithm-Validation-Program/
	 * documents/mac/gcmtestvectors.zip
	 */

	gcm_ct[] = {
		0xf7, 0x26, 0x44, 0x13, 0xa8, 0x4c, 0x0e, 0x7c,
		0xd5, 0x36, 0x86, 0x7e, 0xb9, 0xf2, 0x17, 0x36
	}, gcm_iv[] = {
		0x99, 0xaa, 0x3e, 0x68, 0xed, 0x81, 0x73, 0xa0,
		0xee, 0xd0, 0x66, 0x84
	}, gcm_key[] = {
		0xee, 0xbc, 0x1f, 0x57, 0x48, 0x7f, 0x51, 0x92,
		0x1c, 0x04, 0x65, 0x66, 0x5f, 0x8a, 0xe6, 0xd1,
		0x65, 0x8b, 0xb2, 0x6d, 0xe6, 0xf8, 0xa0, 0x69,
		0xa3, 0x52, 0x02, 0x93, 0xa5, 0x72, 0x07, 0x8f
	}, gcm_pt[] = {
		0xf5, 0x6e, 0x87, 0x05, 0x5b, 0xc3, 0x2d, 0x0e,
		0xeb, 0x31, 0xb2, 0xea, 0xcc, 0x2b, 0xf2, 0xa5
	}, gcm_aad[] = {
		0x4d, 0x23, 0xc3, 0xce, 0xc3, 0x34, 0xb4, 0x9b,
		0xdb, 0x37, 0x0c, 0x43, 0x7f, 0xec, 0x78, 0xde
	}, gcm_tag[] = {
		0x67, 0xba, 0x05, 0x10, 0x26, 0x2a, 0xe4, 0x87,
		0xd7, 0x37, 0xee, 0x62, 0x98, 0xf7, 0x7e, 0x0c
	};

static int
test_genaes_gcm(void)
{
	uint8_t res[sizeof(gcm_ct)], tag[sizeof(gcm_tag)];
	struct lws_genaes_ctx ctx;
	struct lws_gencrypto_keyelem e;
	size_t iv_off = 0;

	int n;

	e.buf = (uint8_t *)gcm_key;
	e.len = sizeof(gcm_key);

	/* Encrypt */

	n = lws_genaes_create(&ctx, LWS_GAESO_ENC, LWS_GAESM_GCM, &e, 0, NULL);
	if (n) {
		if (n == -2) {
			lwsl_notice("%s: lws_genaes_create unsupported\n", __func__);
			return 0;
		}
		lwsl_err("%s: lws_genaes_create failed\n", __func__);
		return 1;
	}

	/* first we set the iv and aad */

	iv_off = sizeof(gcm_iv);
	if (lws_genaes_crypt(&ctx, gcm_aad, sizeof(gcm_aad), NULL,
			     (uint8_t *)gcm_iv, (uint8_t *)gcm_tag,
			     &iv_off, sizeof(gcm_tag))) {
		lwsl_err("%s: lws_genaes_crypt 1a failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_crypt(&ctx, gcm_pt, sizeof(gcm_pt), res,
			     NULL, NULL, NULL, 0)) {
		lwsl_err("%s: lws_genaes_crypt 2a failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, tag, sizeof(tag))) {
		lwsl_err("%s: lws_genaes_destroy enc failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(gcm_ct, res, sizeof(gcm_ct))) {
		lwsl_err("%s: lws_genaes_crypt encoding mismatch\n", __func__);
		lwsl_hexdump_notice(res, sizeof(gcm_ct));
		return -1;
	}


	/* Decrypt */

	if (lws_genaes_create(&ctx, LWS_GAESO_DEC, LWS_GAESM_GCM, &e, 0, NULL)) {
		lwsl_err("%s: lws_genaes_create failed\n", __func__);
		return 1;
	}

	iv_off = sizeof(gcm_iv); /* initial call sets iv + aad + tag */
	if (lws_genaes_crypt(&ctx, gcm_aad, sizeof(gcm_aad), NULL,
			     (uint8_t *)gcm_iv, (uint8_t *)gcm_tag,
			     &iv_off, sizeof(gcm_tag))) {
		lwsl_err("%s: lws_genaes_crypt 1b failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_crypt(&ctx, gcm_ct, sizeof(gcm_ct), res,
			     NULL, NULL, NULL, 0)) {
		lwsl_err("%s: lws_genaes_crypt 2b failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, tag, sizeof(tag))) {
		lwsl_err("%s: lws_genaes_destroy dec failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(gcm_pt, res, sizeof(gcm_pt))) {
		lwsl_err("%s: lws_genaes_crypt decoding mismatch\n", __func__);
		lwsl_hexdump_notice(res, sizeof(gcm_ct));
		return -1;
	}

	return 0;

bail:
	lws_genaes_destroy(&ctx, NULL, 0);

	return -1;
}
//#endif

/*
 * The optional arguments, as lws-genaes.h documents them: CTR without a
 * stream block or nc (what lws-srtp.c passes), and GCM encrypt without a tag
 * on the first call, must work on every backend; GCM decrypt without the tag
 * to verify against must be refused at once.
 */

#if defined(LWS_WITH_GNUTLS) || defined(LWS_WITH_BEARSSL) || \
    defined(LWS_WITH_OPENHITLS) || \
    (defined(LWS_WITH_MBEDTLS) && (!defined(MBEDTLS_CONFIG_H) || defined(MBEDTLS_CIPHER_MODE_CTR))) || \
    (!defined(LWS_WITH_MBEDTLS) && defined(LWS_HAVE_EVP_aes_128_ctr))
#define LWS_TEST_GENAES_CTR_OPTIONAL_ARGS
static const uint8_t
	/* NIST SP 800-38A F.5.1 CTR-AES128.Encrypt, blocks 1 and 2 */
	ctro_key[] = {
		0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
		0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
	}, ctro_ctr[] = {
		0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
		0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
	}, ctro_pt[] = {
		0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
		0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
		0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
		0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51
	}, ctro_ct[] = {
		0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26,
		0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d, 0xb6, 0xce,
		0x98, 0x06, 0xf6, 0x6b, 0x79, 0x70, 0xfd, 0xff,
		0x86, 0x17, 0x18, 0x7b, 0xb9, 0xff, 0xfd, 0xff
	};

/* one CTR call on a fresh ctx, with no stream block, and nc or not */

static int
ctr_no_stream_block(enum enum_aes_operation op, const uint8_t *in,
		    const uint8_t *expect, size_t len, int with_nc)
{
	struct lws_genaes_ctx ctx;
	struct lws_gencrypto_keyelem e;
	uint8_t ctr[16], res[sizeof(ctro_pt)];
	size_t nc = 0;

	e.buf = (uint8_t *)ctro_key;
	e.len = sizeof(ctro_key);
	memcpy(ctr, ctro_ctr, sizeof(ctr));

	if (lws_genaes_create(&ctx, op, LWS_GAESM_CTR, &e, LWS_GAESP_NO_PADDING,
			      NULL)) {
		lwsl_err("%s: create failed\n", __func__);
		return -1;
	}

	if (lws_genaes_crypt(&ctx, in, len, res, ctr, NULL,
			     with_nc ? &nc : NULL, 0)) {
		lwsl_err("%s: op %d, len %d, nc %d: crypt failed\n", __func__,
			 (int)op, (int)len, with_nc);
		lws_genaes_destroy(&ctx, NULL, 0);
		return -1;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: destroy failed\n", __func__);
		return -1;
	}

	if (lws_timingsafe_bcmp(expect, res, (unsigned int)len)) {
		lwsl_err("%s: op %d, len %d, nc %d: mismatch\n", __func__,
			 (int)op, (int)len, with_nc);
		lwsl_hexdump_notice(res, len);
		return -1;
	}

	return 0;
}
#endif

static int
test_genaes_optional_args(void)
{
	uint8_t res[sizeof(gcm_ct)], tag[sizeof(gcm_tag)];
	struct lws_genaes_ctx ctx;
	struct lws_gencrypto_keyelem e;
	size_t iv_off;
	int n;

#if defined(LWS_TEST_GENAES_CTR_OPTIONAL_ARGS)
	/* whole blocks, the way lws-srtp.c calls it (nc, no stream block) */
	if (ctr_no_stream_block(LWS_GAESO_ENC, ctro_pt, ctro_ct,
				sizeof(ctro_pt), 1) ||
	    ctr_no_stream_block(LWS_GAESO_DEC, ctro_ct, ctro_pt,
				sizeof(ctro_ct), 1) ||
	    /* ending partway through a block, with neither */
	    ctr_no_stream_block(LWS_GAESO_ENC, ctro_pt, ctro_ct, 20, 0) ||
	    ctr_no_stream_block(LWS_GAESO_DEC, ctro_ct, ctro_pt, 20, 0))
		return -1;
#endif

	e.buf = (uint8_t *)gcm_key;
	e.len = sizeof(gcm_key);

	/* GCM encrypt: no tag on the first call, it comes from destroy */

	n = lws_genaes_create(&ctx, LWS_GAESO_ENC, LWS_GAESM_GCM, &e, 0, NULL);
	if (n) {
		if (n == -2) {
			lwsl_notice("%s: GCM unsupported\n", __func__);
			return 0;
		}
		lwsl_err("%s: GCM enc create failed\n", __func__);
		return -1;
	}

	iv_off = sizeof(gcm_iv);
	if (lws_genaes_crypt(&ctx, gcm_aad, sizeof(gcm_aad), NULL,
			     (uint8_t *)gcm_iv, NULL, &iv_off,
			     sizeof(gcm_tag)) ||
	    lws_genaes_crypt(&ctx, gcm_pt, sizeof(gcm_pt), res,
			     NULL, NULL, NULL, 0)) {
		lwsl_err("%s: GCM enc without tag failed\n", __func__);
		lws_genaes_destroy(&ctx, NULL, 0);
		return -1;
	}

	if (lws_genaes_destroy(&ctx, tag, sizeof(tag)) ||
	    lws_timingsafe_bcmp(gcm_ct, res, sizeof(gcm_ct)) ||
	    lws_timingsafe_bcmp(gcm_tag, tag, sizeof(gcm_tag))) {
		lwsl_err("%s: GCM enc without tag: wrong result\n", __func__);
		return -1;
	}

	/* GCM decrypt: no tag to verify against is refused at once */

	if (lws_genaes_create(&ctx, LWS_GAESO_DEC, LWS_GAESM_GCM, &e, 0, NULL)) {
		lwsl_err("%s: GCM dec create failed\n", __func__);
		return -1;
	}

	iv_off = sizeof(gcm_iv);
	n = lws_genaes_crypt(&ctx, gcm_aad, sizeof(gcm_aad), NULL,
			     (uint8_t *)gcm_iv, NULL, &iv_off, sizeof(gcm_tag));
	lws_genaes_destroy(&ctx, NULL, 0);
	if (!n) {
		lwsl_err("%s: GCM dec without the tag was accepted\n",
			 __func__);
		return -1;
	}

	return 0;
}

struct lws_genaes_hex_case {
	const char *name;
	enum enum_aes_modes mode;
	enum enum_aes_padding padding;
	const char *key_hex;
	const char *iv_hex;
	const char *in_hex;
	const char *out_hex;
};

struct lws_genaes_gcm_hex_case {
	const char *name;
	const char *key_hex;
	const char *iv_hex;
	const char *aad_hex;
	const char *pt_hex;
	const char *ct_hex;
	const char *tag_hex;
};

struct lws_genaes_padding_hex_case {
	const char *name;
	enum enum_aes_modes mode;
	const char *key_hex;
	const char *iv_hex;
	const char *pt_hex;
	const char *ct_hex;
};

static size_t
lws_genaes_hex_to_buf(const char *hex, uint8_t *buf, size_t len)
{
	int n;

	if (!hex || !*hex)
		return 0;

	n = lws_hex_to_byte_array(hex, buf, (int)len);
	if (n < 0)
		return 0;

	return (size_t)n;
}

static void
lws_genaes_reset_state(enum enum_aes_modes mode, const uint8_t *iv_src,
		       size_t iv_len, uint8_t *iv, uint8_t **ivp, uint8_t *sb,
		       uint8_t **sbp, size_t *off, size_t **offp)
{
	*ivp = NULL;
	*sbp = NULL;
	*offp = NULL;
	*off = 0;

	if (iv_src && iv_len)
		memcpy(iv, iv_src, iv_len);

	switch (mode) {
	case LWS_GAESM_ECB:
		break;
	case LWS_GAESM_CTR:
		*ivp = iv;
		memset(sb, 0, 16);
		*sbp = sb;
		*offp = off;
		break;
	case LWS_GAESM_CFB128:
	case LWS_GAESM_OFB:
		*ivp = iv;
		*offp = off;
		break;
	default:
		if (iv_src && iv_len)
			*ivp = iv;
		break;
	}
}

static int
lws_genaes_run_hex_case(const struct lws_genaes_hex_case *tc)
{
	struct lws_genaes_ctx ctx;
	struct lws_gencrypto_keyelem e;
	uint8_t key[64], iv_src[32], iv[32], in[2048], out[2048], res[2048],
		res1[2048], sb[16];
	uint8_t *ivp, *sbp;
	size_t key_len, iv_len, in_len, out_len, off;
	size_t *offp;
	int n;

	key_len = lws_genaes_hex_to_buf(tc->key_hex, key, sizeof(key));
	iv_len = lws_genaes_hex_to_buf(tc->iv_hex, iv_src, sizeof(iv_src));
	in_len = lws_genaes_hex_to_buf(tc->in_hex, in, sizeof(in));
	out_len = lws_genaes_hex_to_buf(tc->out_hex, out, sizeof(out));
	if (!key_len || in_len != out_len) {
		lwsl_err("%s: bad vector '%s'\n", __func__, tc->name);
		return -1;
	}

	e.buf = key;
	e.len = (uint32_t)key_len;

	lws_genaes_reset_state(tc->mode, iv_src, iv_len, iv, &ivp, sb, &sbp,
			       &off, &offp);
	n = lws_genaes_create(&ctx, LWS_GAESO_ENC, tc->mode, &e,
			      tc->padding, NULL);
	if (n) {
		if (n == -2) {
			lwsl_notice("%s: %s unsupported on this backend\n",
				    __func__, tc->name);
			return 0;
		}
		lwsl_err("%s: %s enc create failed\n", __func__, tc->name);
		return -1;
	}
	if (lws_genaes_crypt(&ctx, in, in_len, res, ivp, sbp, offp, 0)) {
		lwsl_err("%s: %s enc failed\n", __func__, tc->name);
		goto bail_enc;
	}
	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: %s enc destroy failed\n", __func__, tc->name);
		return -1;
	}
	if (lws_timingsafe_bcmp(out, res, (unsigned int)out_len)) {
		lwsl_err("%s: %s enc mismatch\n", __func__, tc->name);
		lwsl_hexdump_notice(res, out_len);
		return -1;
	}

	lws_genaes_reset_state(tc->mode, iv_src, iv_len, iv, &ivp, sb, &sbp,
			       &off, &offp);
	n = lws_genaes_create(&ctx, LWS_GAESO_DEC, tc->mode, &e,
			      tc->padding, NULL);
	if (n) {
		if (n == -2) {
			lwsl_notice("%s: %s unsupported on this backend\n",
				    __func__, tc->name);
			return 0;
		}
		lwsl_err("%s: %s dec create failed\n", __func__, tc->name);
		return -1;
	}
	if (lws_genaes_crypt(&ctx, out, out_len, res1, ivp, sbp, offp, 0)) {
		lwsl_err("%s: %s dec failed\n", __func__, tc->name);
		goto bail_dec;
	}
	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: %s dec destroy failed\n", __func__, tc->name);
		return -1;
	}
	if (lws_timingsafe_bcmp(in, res1, (unsigned int)in_len)) {
		lwsl_err("%s: %s dec mismatch\n", __func__, tc->name);
		lwsl_hexdump_notice(res1, in_len);
		return -1;
	}

	return 0;

bail_dec:
	lws_genaes_destroy(&ctx, NULL, 0);

	return -1;

bail_enc:
	lws_genaes_destroy(&ctx, NULL, 0);

	return -1;
}

static int
lws_genaes_run_padding_hex_case(const struct lws_genaes_padding_hex_case *tc)
{
	struct lws_genaes_ctx ctx;
	struct lws_gencrypto_keyelem e;
	uint8_t key[64], iv_src[32], iv[32], pt[2048], ct[2048], res[2048],
		res1[2048], sb[16];
	uint8_t *ivp, *sbp;
	size_t key_len, iv_len, pt_len, ct_len, off, whole;
	size_t *offp;

	key_len = lws_genaes_hex_to_buf(tc->key_hex, key, sizeof(key));
	iv_len = lws_genaes_hex_to_buf(tc->iv_hex, iv_src, sizeof(iv_src));
	pt_len = lws_genaes_hex_to_buf(tc->pt_hex, pt, sizeof(pt));
	ct_len = lws_genaes_hex_to_buf(tc->ct_hex, ct, sizeof(ct));
	if (!key_len || !pt_len || !ct_len) {
		lwsl_err("%s: bad padding vector '%s'\n", __func__, tc->name);
		return -1;
	}
	if (tc->mode != LWS_GAESM_CBC) {
		lwsl_err("%s: unsupported padding mode %d in '%s'\n",
			 __func__, tc->mode, tc->name);
		return -1;
	}

	e.buf = key;
	e.len = (uint32_t)key_len;

	lws_genaes_reset_state(tc->mode, iv_src, iv_len, iv, &ivp, sb, &sbp,
			       &off, &offp);
	if (lws_genaes_create(&ctx, LWS_GAESO_ENC, tc->mode, &e,
			      LWS_GAESP_WITH_PADDING, NULL)) {
		lwsl_err("%s: %s enc create failed\n", __func__, tc->name);
		return -1;
	}
	if (lws_genaes_crypt(&ctx, pt, pt_len, res, ivp, sbp, offp, 0)) {
		lwsl_err("%s: %s enc failed\n", __func__, tc->name);
		goto bail_enc;
	}
	if (ct_len != lws_gencrypto_padded_length(16, pt_len)) {
		lwsl_err("%s: %s bad CBC padding lengths\n",
			 __func__, tc->name);
		goto bail_enc;
	}

	/*
	 * This is the older way to use padding, without lws_genaes_final():
	 * the crypt writes the whole blocks, and destroy() the final padded
	 * one into its tag
	 */

	whole = pt_len & ~(size_t)15;
	if (lws_genaes_destroy(&ctx, res + whole, 16)) {
		lwsl_err("%s: %s enc destroy failed\n", __func__,
			 tc->name);
		return -1;
	}

	if (lws_timingsafe_bcmp(ct, res, (unsigned int)ct_len)) {
		lwsl_err("%s: %s enc mismatch\n", __func__, tc->name);
		lwsl_hexdump_notice(res, ct_len);
		return -1;
	}

	lws_genaes_reset_state(tc->mode, iv_src, iv_len, iv, &ivp, sb, &sbp,
			       &off, &offp);
	if (lws_genaes_create(&ctx, LWS_GAESO_DEC, tc->mode, &e,
			      LWS_GAESP_WITH_PADDING, NULL)) {
		lwsl_err("%s: %s dec create failed\n", __func__, tc->name);
		return -1;
	}
	/* so a part of the plaintext that never arrived can't match */
	memset(res1, 0xee, sizeof(res1));
	if (lws_genaes_crypt(&ctx, ct, ct_len, res1, ivp, sbp, offp, 0)) {
		lwsl_err("%s: %s dec failed\n", __func__, tc->name);
		goto bail_dec;
	}
	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: %s dec destroy failed\n", __func__, tc->name);
		return -1;
	}
	if (lws_timingsafe_bcmp(pt, res1, (unsigned int)pt_len)) {
		lwsl_err("%s: %s dec mismatch\n", __func__, tc->name);
		lwsl_hexdump_notice(res1, pt_len);
		return -1;
	}

	return 0;

bail_dec:
	lws_genaes_destroy(&ctx, NULL, 0);

	return -1;

bail_enc:
	lws_genaes_destroy(&ctx, NULL, 0);

	return -1;
}

static int
lws_genaes_run_gcm_hex_case(const struct lws_genaes_gcm_hex_case *tc)
{
	struct lws_genaes_ctx ctx;
	struct lws_gencrypto_keyelem e;
	uint8_t key[64], iv[2048], aad[2048], pt[2048], ct[2048], tag[64],
		res[2048], out_tag[64];
	size_t key_len, iv_len, aad_len, pt_len, ct_len, tag_len, iv_off;
	int n;

	key_len = lws_genaes_hex_to_buf(tc->key_hex, key, sizeof(key));
	iv_len = lws_genaes_hex_to_buf(tc->iv_hex, iv, sizeof(iv));
	aad_len = lws_genaes_hex_to_buf(tc->aad_hex, aad, sizeof(aad));
	pt_len = lws_genaes_hex_to_buf(tc->pt_hex, pt, sizeof(pt));
	ct_len = lws_genaes_hex_to_buf(tc->ct_hex, ct, sizeof(ct));
	tag_len = lws_genaes_hex_to_buf(tc->tag_hex, tag, sizeof(tag));
	if (!key_len || pt_len != ct_len || !tag_len) {
		lwsl_err("%s: bad GCM vector '%s'\n", __func__, tc->name);
		return -1;
	}

	e.buf = key;
	e.len = (uint32_t)key_len;

	n = lws_genaes_create(&ctx, LWS_GAESO_ENC, LWS_GAESM_GCM, &e, 0, NULL);
	if (n == -2) {
		lwsl_notice("%s: GCM unsupported\n", __func__);
		return 0;
	}
	if (n) {
		lwsl_err("%s: %s enc create failed\n", __func__, tc->name);
		return -1;
	}

	iv_off = iv_len;
	if (lws_genaes_crypt(&ctx, aad, aad_len, NULL, iv, tag, &iv_off,
			     (int)tag_len)) {
		lwsl_err("%s: %s enc aad failed\n", __func__, tc->name);
		goto bail_enc;
	}
	if (pt_len &&
	    lws_genaes_crypt(&ctx, pt, pt_len, res, NULL, NULL, NULL, 0)) {
		lwsl_err("%s: %s enc data failed\n", __func__, tc->name);
		goto bail_enc;
	}
	if (lws_genaes_destroy(&ctx, out_tag, tag_len)) {
		lwsl_err("%s: %s enc destroy failed\n", __func__, tc->name);
		return -1;
	}
	if ((pt_len && lws_timingsafe_bcmp(ct, res, (unsigned int)ct_len)) ||
	    lws_timingsafe_bcmp(tag, out_tag, (unsigned int)tag_len)) {
		lwsl_err("%s: %s enc mismatch\n", __func__, tc->name);
		return -1;
	}

	if (lws_genaes_create(&ctx, LWS_GAESO_DEC, LWS_GAESM_GCM, &e, 0, NULL)) {
		lwsl_err("%s: %s dec create failed\n", __func__, tc->name);
		return -1;
	}

	iv_off = iv_len;
	if (lws_genaes_crypt(&ctx, aad, aad_len, NULL, iv, tag, &iv_off,
			     (int)tag_len)) {
		lwsl_err("%s: %s dec aad failed\n", __func__, tc->name);
		goto bail_dec;
	}
	if (ct_len &&
	    lws_genaes_crypt(&ctx, ct, ct_len, res, NULL, NULL, NULL, 0)) {
		lwsl_err("%s: %s dec data failed\n", __func__, tc->name);
		goto bail_dec;
	}
	if (lws_genaes_destroy(&ctx, out_tag, tag_len)) {
		lwsl_err("%s: %s dec destroy failed\n", __func__, tc->name);
		return -1;
	}
	if (pt_len && lws_timingsafe_bcmp(pt, res, (unsigned int)pt_len)) {
		lwsl_err("%s: %s dec mismatch\n", __func__, tc->name);
		return -1;
	}

	/*
	 * The same, with the tag the peer sent forged: it must be refused,
	 * by the data call or by destroy, whether there is data or only the
	 * aad (GMAC), and whether destroy is given somewhere for a tag or not.
	 */

	tag[0] ^= 1;
	for (n = 0; n < 2; n++) {
		int r;

		if (lws_genaes_create(&ctx, LWS_GAESO_DEC, LWS_GAESM_GCM, &e,
				      0, NULL)) {
			lwsl_err("%s: %s forged create failed\n", __func__,
				 tc->name);
			return -1;
		}

		iv_off = iv_len;
		r = lws_genaes_crypt(&ctx, aad, aad_len, NULL, iv, tag, &iv_off,
				     (int)tag_len);
		if (!r && ct_len)
			r = lws_genaes_crypt(&ctx, ct, ct_len, res, NULL, NULL,
					     NULL, 0);
		if (lws_genaes_destroy(&ctx, n ? NULL : out_tag,
				       n ? 0 : tag_len))
			r = 1;
		if (!r) {
			lwsl_err("%s: %s forged tag accepted (destroy given "
				 "%s)\n", __func__, tc->name,
				 n ? "no tag buffer" : "a tag buffer");
			return -1;
		}
	}

	return 0;

bail_dec:
	lws_genaes_destroy(&ctx, NULL, 0);

	return -1;

bail_enc:
	lws_genaes_destroy(&ctx, NULL, 0);

	return -1;
}

static int
test_genaes_branch_matrix(void)
{
	static const struct lws_genaes_hex_case basic_cases[] = {
		{ "cbc128-kat", LWS_GAESM_CBC, LWS_GAESP_NO_PADDING,
		  "00000000000000000000000000000000",
		  "00000000000000000000000000000000",
		  "f34481ec3cc627bacd5dc3fb08f273e6",
		  "0336763e966d92595a567cc9ce537f5e" },
		{ "cbc192-kat", LWS_GAESM_CBC, LWS_GAESP_NO_PADDING,
		  "000000000000000000000000000000000000000000000000",
		  "00000000000000000000000000000000",
		  "1b077a6af4b7f98229de786d7516b639",
		  "275cfc0413d8ccb70513c3859b1d0f72" },
		{ "ecb192-kat", LWS_GAESM_ECB, LWS_GAESP_NO_PADDING,
		  "61396c530cc1749a5bab6fbcf906fe672d0c4ab201af4554",
		  "",
		  "60bcdb9416bac08d7fd0d780353740a5",
		  "24f40c4eecd9c49825000fcb4972647a" },
		{ "ecb256-kat", LWS_GAESM_ECB, LWS_GAESP_NO_PADDING,
		  "cc22da787f375711c76302bef0979d8eddf842829c2b99ef3dd04e23e54cc24b",
		  "",
		  "ccc62c6b0a09a671d64456818db29a4d",
		  "df8634ca02b13a125b786e1dce90658b" },
		{ "ctr192-kat", LWS_GAESM_CTR, LWS_GAESP_NO_PADDING,
		  "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
		  "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
		  "6bc1bee22e409f96e93d7e117393172a",
		  "1abc932417521ca24f2b0459fe7e6e0b" },
		{ "ctr256-kat", LWS_GAESM_CTR, LWS_GAESP_NO_PADDING,
		  "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
		  "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
		  "6bc1bee22e409f96e93d7e117393172a",
		  "601ec313775789a5b7a7f504bbf3d228" },
		{ "xts128-kat", LWS_GAESM_XTS, LWS_GAESP_NO_PADDING,
		  "a1b90cba3f06ac353b2c343876081762090923026e91771815f29dab01932f2f",
		  "4faef7117cda59c66e4b92013e768ad5",
		  "ebabce95b14d3c8d6fb350390790311c",
		  "778ae8b43cb98d5a825081d5be471c63" },
	};
	static const struct lws_genaes_gcm_hex_case gcm_cases[] = {
		{ "gcm128-kat",
		  "af2904e234458af8ce0d616866c981fc",
		  "ef6381fdeb7877845f46edcd",
		  "41946f4a8304875ab3db0dec08d6c990",
		  "13836338abcfc03b89dd93f1dd691b01",
		  "b13b49e06b9e615a86d4c17ac10da212",
		  "ac8af4dc584da9a6" },
		/* the same with 12 bytes of its tag */
		{ "gcm128-kat-12",
		  "af2904e234458af8ce0d616866c981fc",
		  "ef6381fdeb7877845f46edcd",
		  "41946f4a8304875ab3db0dec08d6c990",
		  "13836338abcfc03b89dd93f1dd691b01",
		  "b13b49e06b9e615a86d4c17ac10da212",
		  "ac8af4dc584da9a6db922850" },
		{ "gcm192-empty",
		  "aa740abfadcda779220d3b406c5d7ec09a77fe9d94104539",
		  "ab2265b4c168955561f04315",
		  "",
		  "",
		  "",
		  "f149e2b5f0adaa9842ca5f45b768a8fc" },
	};
	static const struct lws_genaes_padding_hex_case padding_cases[] = {
		{ "cbc128-pkcs7",
		  LWS_GAESM_CBC,
		  "000102030405060708090a0b0c0d0e0f",
		  "000102030405060708090a0b0c0d0e0f",
		  "000102030405060708090a0b0c0d0e0f",
		  "c6a13b37878f5b826f4f8162a1c8d879b1a29273be2c4207a5ace393398cb6fb" },
		/*
		 * not a whole number of blocks: the final block is part
		 * plaintext, and a decrypt must not lose it (G-422)
		 */
		{ "cbc128-pkcs7-20",
		  LWS_GAESM_CBC,
		  "000102030405060708090a0b0c0d0e0f",
		  "000102030405060708090a0b0c0d0e0f",
		  "000102030405060708090a0b0c0d0e0f10111213",
		  "c6a13b37878f5b826f4f8162a1c8d879cb35046a8d97f0d5bc48b110e91d415e" },
	};
	unsigned int n;

	for (n = 0; n < LWS_ARRAY_SIZE(basic_cases); n++) {
#if defined(LWS_WITH_GNUTLS)
		if (basic_cases[n].mode == LWS_GAESM_CTR ||
		    basic_cases[n].mode == LWS_GAESM_XTS)
			continue;
#endif
#if defined(LWS_WITH_MBEDTLS) && defined(MBEDTLS_VERSION_NUMBER) && MBEDTLS_VERSION_NUMBER >= 0x04000000
		if (basic_cases[n].mode == LWS_GAESM_XTS)
			continue;
#endif
#if defined(USE_WOLFSSL)
		/* wolfSSL only has the modes it was built with */
#if !defined(LWS_HAVE_EVP_aes_128_xts)
		if (basic_cases[n].mode == LWS_GAESM_XTS)
			continue;
#endif
#if !defined(LWS_HAVE_EVP_aes_128_ecb)
		if (basic_cases[n].mode == LWS_GAESM_ECB)
			continue;
#endif
#if !defined(LWS_HAVE_EVP_aes_128_ctr)
		if (basic_cases[n].mode == LWS_GAESM_CTR)
			continue;
#endif
#endif
		if (lws_genaes_run_hex_case(&basic_cases[n])) {
			lwsl_err("%s: basic_cases[%d] failed\n", __func__, n);
			return -1;
		}
	}

	for (n = 0; n < LWS_ARRAY_SIZE(gcm_cases); n++) {
#if defined(USE_WOLFSSL) && defined(WOLFSSL_MIN_AUTH_TAG_SZ)
		/*
		 * wolfSSL has its own floor for the tag, 12 bytes unless it
		 * was built otherwise
		 */
		if (strlen(gcm_cases[n].tag_hex) < 2 * WOLFSSL_MIN_AUTH_TAG_SZ)
			continue;
#endif
		if (lws_genaes_run_gcm_hex_case(&gcm_cases[n])) {
			lwsl_err("%s: gcm_cases[%d] failed\n", __func__, n);
			return -1;
		}
	}

	for (n = 0; n < LWS_ARRAY_SIZE(padding_cases); n++)
		if (lws_genaes_run_padding_hex_case(&padding_cases[n])) {
			lwsl_err("%s: padding_cases[%d] failed\n", __func__, n);
			return -1;
		}

	return 0;
}

/*
 * CBC with PKCS#7 padding, split over several crypt calls, using
 * lws_genaes_final() for the last block and the lengths.  The ciphertexts
 * are from openssl enc -aes-128-cbc, key 00..0f, iv 0f..00, plaintext the
 * bytes 00, 01, ... of each length.
 */

static const struct {
	size_t		len;
	const char	*ct_hex;
} cbc_pad_kat[] = {
	{  0, "efddc425a6fa0c5f25e444092eb0f503" },
	{  1, "45b518a0ba5b3efa44c94abe8f25b27d" },
	{ 15, "0101737de6457404cc17a34e45d0285f" },
	{ 16, "03a9c8fe778fb8a8668359542ad4d584"
	      "c5339ea23d5300ebcbee6cd0b87dded2" },
	{ 17, "03a9c8fe778fb8a8668359542ad4d584"
	      "f6052b4994a0e8fcf974e236638a3dfa" },
	{ 31, "03a9c8fe778fb8a8668359542ad4d584"
	      "ff15530b09004acc3575a4f6948c5651" },
	{ 32, "03a9c8fe778fb8a8668359542ad4d584"
	      "bce873fe4bc2ba36d6d8742b27cdd457"
	      "bd05b750ac0a93782a58a1f0038107f1" },
	{ 33, "03a9c8fe778fb8a8668359542ad4d584"
	      "bce873fe4bc2ba36d6d8742b27cdd457"
	      "e62b3e11c4fcc5fe5d0a6ef9de67b80e" },
};

static const uint8_t cbc_pad_key[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
}, cbc_pad_iv[] = {
	0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08,
	0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00,
};

/*
 * Run one CBC operation over in, split into chunks at the offsets in cuts
 * (the last chunk runs to the end), checking each call's output length, then
 * lws_genaes_final().  Returns the total length reported, or -1.
 */

static int
cbc_run(enum enum_aes_operation op, enum enum_aes_padding pad,
	const uint8_t *iv, const uint8_t *in, size_t len, const size_t *cuts,
	int ncuts, uint8_t *out, size_t out_max)
{
	struct lws_gencrypto_keyelem e;
	struct lws_genaes_ctx ctx;
	size_t pos = 0, w = 0, olen, total, end;
	uint8_t ivc[16];
	int n;

	e.buf = (uint8_t *)cbc_pad_key;
	e.len = sizeof(cbc_pad_key);
	memcpy(ivc, iv, sizeof(ivc));

	if (lws_genaes_create(&ctx, op, LWS_GAESM_CBC, &e, pad, NULL)) {
		lwsl_err("%s: create failed\n", __func__);
		return -1;
	}

	for (n = 0; n <= ncuts; n++) {
		end = n < ncuts ? cuts[n] : len;
		if (end < pos || end > len)
			continue;

		olen = 12345;
		if (lws_genaes_crypt(&ctx, in + pos, end - pos, out + w, ivc,
				     NULL, &olen, 0)) {
			lwsl_err("%s: crypt failed at %d\n", __func__,
				 (int)pos);
			goto bail;
		}

		/*
		 * whole blocks only; and everything in comes out, except
		 * the partial block an encrypt with padding holds back
		 */
		if ((olen & 15) || (w + olen) > end ||
		    ((op == LWS_GAESO_DEC || pad == LWS_GAESP_NO_PADDING) &&
		     olen != end - pos) ||
		    (op == LWS_GAESO_ENC && pad == LWS_GAESP_WITH_PADDING &&
		     w + olen != (end & ~(size_t)15))) {
			lwsl_err("%s: bad olen %d at %d (w %d)\n", __func__,
				 (int)olen, (int)pos, (int)w);
			goto bail;
		}
		w += olen;
		pos = end;
	}

	if (lws_genaes_final(&ctx, out + w, out_max - w, &total)) {
		lwsl_info("%s: final failed\n", __func__);
		goto bail;
	}

	if (lws_genaes_destroy(&ctx, NULL, 0)) {
		lwsl_err("%s: destroy failed\n", __func__);
		return -1;
	}

	return (int)total;

bail:
	lws_genaes_destroy(&ctx, NULL, 0);

	return -1;
}

static int
test_genaes_cbc_padding(void)
{
	uint8_t pt[64], ct[80], kat[80], res[80], iv[16];
	struct lws_gencrypto_keyelem e;
	struct lws_genaes_ctx ctx;
	size_t cuts[2], i, kat_len, plen;
	int n, t;

	for (i = 0; i < sizeof(pt); i++)
		pt[i] = (uint8_t)i;

	for (t = 0; t < (int)LWS_ARRAY_SIZE(cbc_pad_kat); t++) {
		size_t len = cbc_pad_kat[t].len;

		plen = lws_gencrypto_padded_length(16, len);
		kat_len = lws_genaes_hex_to_buf(cbc_pad_kat[t].ct_hex, kat,
						sizeof(kat));
		if (kat_len != plen) {
			lwsl_err("%s: bad kat %d\n", __func__, t);
			return -1;
		}

		/* encrypt in three uneven pieces */

		cuts[0] = len / 3;
		cuts[1] = (len * 2) / 3 + 1;
		memset(ct, 0xee, sizeof(ct));
		n = cbc_run(LWS_GAESO_ENC, LWS_GAESP_WITH_PADDING, cbc_pad_iv,
			    pt, len, cuts, 2, ct, sizeof(ct));
		if (n != (int)plen || memcmp(ct, kat, plen)) {
			lwsl_err("%s: len %d: enc total %d, expected %d\n",
				 __func__, (int)len, n, (int)plen);
			lwsl_hexdump_notice(ct, plen);
			return -1;
		}

		/*
		 * decrypt in two pieces split on a block boundary, then check
		 * we got back exactly the plaintext and its length
		 */

		cuts[0] = (plen / 32) * 16;
		memset(res, 0xee, sizeof(res));
		n = cbc_run(LWS_GAESO_DEC, LWS_GAESP_WITH_PADDING, cbc_pad_iv,
			    ct, plen, cuts, 1, res, sizeof(res));
		if (n != (int)len || memcmp(res, pt, len)) {
			lwsl_err("%s: len %d: dec total %d\n", __func__,
				 (int)len, n);
			lwsl_hexdump_notice(res, plen);
			return -1;
		}

		/*
		 * a bad pad must fail: flipping the top bit of the last pad
		 * byte (via the block before, or the iv for a single block)
		 * makes it >= 0x80
		 */

		memcpy(iv, cbc_pad_iv, sizeof(iv));
		if (plen > 16)
			ct[plen - 17] ^= 0x80;
		else
			iv[15] ^= 0x80;
		if (cbc_run(LWS_GAESO_DEC, LWS_GAESP_WITH_PADDING, iv,
			    ct, plen, cuts, 1, res, sizeof(res)) >= 0) {
			lwsl_err("%s: len %d: bad pad accepted\n", __func__,
				 (int)len);
			return -1;
		}

		/*
		 * without padding, the kat's whole-block prefix round-trips
		 * unchanged, also split up, and nothing is added or removed
		 */

		if (len < 16)
			continue;

		i = len & ~(size_t)15;
		cuts[0] = 16;
		n = cbc_run(LWS_GAESO_ENC, LWS_GAESP_NO_PADDING, cbc_pad_iv,
			    pt, i, cuts, 1, ct, sizeof(ct));
		if (n != (int)i || memcmp(ct, kat, i)) {
			lwsl_err("%s: len %d: no pad enc %d\n", __func__,
				 (int)i, n);
			return -1;
		}
		n = cbc_run(LWS_GAESO_DEC, LWS_GAESP_NO_PADDING, cbc_pad_iv,
			    ct, i, cuts, 1, res, sizeof(res));
		if (n != (int)i || memcmp(res, pt, i)) {
			lwsl_err("%s: len %d: no pad dec %d\n", __func__,
				 (int)i, n);
			return -1;
		}
	}

	/* without padding, a partial block is an error */

	cuts[0] = 16;
	if (cbc_run(LWS_GAESO_ENC, LWS_GAESP_NO_PADDING, cbc_pad_iv, pt, 20,
		    cuts, 1, ct, sizeof(ct)) >= 0) {
		lwsl_err("%s: no pad partial block accepted\n", __func__);
		return -1;
	}

	/* a padded decrypt of no ciphertext at all has no padding to check */

	if (cbc_run(LWS_GAESO_DEC, LWS_GAESP_WITH_PADDING, cbc_pad_iv, ct, 0,
		    cuts, 0, res, sizeof(res)) >= 0) {
		lwsl_err("%s: empty padded decrypt accepted\n", __func__);
		return -1;
	}

	/* padding means nothing to ECB, it is refused */

	e.buf = (uint8_t *)cbc_pad_key;
	e.len = sizeof(cbc_pad_key);
	if (!lws_genaes_create(&ctx, LWS_GAESO_ENC, LWS_GAESM_ECB, &e,
			       LWS_GAESP_WITH_PADDING, NULL)) {
		lws_genaes_destroy(&ctx, NULL, 0);
		lwsl_err("%s: ECB with padding accepted\n", __func__);
		return -1;
	}

	return 0;
}

/*
 * RFC3394 key wrap, on the backends that have it: the RFC's own 4.1 and 4.6
 * test vectors.  Wrapping is deterministic, so what we make has to match the
 * vector, the vector has to unwrap to the key, and a vector with one bit
 * changed must not unwrap at all.
 */
#if defined(LWS_WITH_GNUTLS) || defined(LWS_HAVE_wc_AesKeyWrap) || \
    (defined(LWS_WITH_MBEDTLS) && !defined(LWS_HAVE_MBEDTLS_V4) && \
     defined(LWS_HAVE_mbedtls_internal_aes_encrypt)) || \
    (!defined(LWS_WITH_MBEDTLS) && !defined(LWS_WITH_BORINGSSL) && \
     defined(LWS_HAVE_EVP_aes_128_wrap))
#define LWS_TEST_GENAES_KW

static const uint8_t kw_kek[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
	0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
}, kw_key[] = {
	0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
	0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
}, kw_128_128[] = {
	0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47,
	0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a, 0x7b, 0x82,
	0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5
}, kw_256_256[] = {
	0x28, 0xc9, 0xf4, 0x04, 0xc4, 0xb8, 0x10, 0xf4,
	0xcb, 0xcc, 0xb3, 0x5c, 0xfb, 0x87, 0xf8, 0x26,
	0x3f, 0x57, 0x86, 0xe2, 0xd8, 0x0e, 0xd3, 0x26,
	0xcb, 0xc7, 0xf0, 0xe7, 0x1a, 0x99, 0xf4, 0x3b,
	0xfb, 0x98, 0x8b, 0x9b, 0x7a, 0x02, 0xdd, 0x21
};

/* returns 0 if the wrap / unwrap of len bytes of in worked, leaving it in out */

static int
test_genaes_kw_one(enum enum_aes_operation op, size_t kek_len,
		   const uint8_t *in, size_t len, uint8_t *out)
{
	struct lws_gencrypto_keyelem e;
	struct lws_genaes_ctx ctx;
	int n;

	e.buf = (uint8_t *)kw_kek;
	e.len = (uint32_t)kek_len;

	if (lws_genaes_create(&ctx, op, LWS_GAESM_KW, &e, 0, NULL)) {
		lwsl_err("%s: lws_genaes_create failed\n", __func__);

		return -1;
	}

	n = lws_genaes_crypt(&ctx, in, len, out, NULL, NULL, NULL, 0);

	return lws_genaes_destroy(&ctx, NULL, 0) || n;
}

static int
test_genaes_kw(void)
{
	static const struct {
		const uint8_t	*wrapped;
		size_t		len;	/* of the key and of the kek */
	} v[] = {
		{ kw_128_128, 16 },
		{ kw_256_256, 32 },
	};
	uint8_t res[sizeof(kw_256_256)], bad[sizeof(kw_256_256)];
	unsigned int n;

	for (n = 0; n < LWS_ARRAY_SIZE(v); n++) {
		size_t wl = v[n].len + 8;

		if (test_genaes_kw_one(LWS_GAESO_ENC, v[n].len, kw_key,
				       v[n].len, res) ||
		    lws_timingsafe_bcmp(res, v[n].wrapped, (uint32_t)wl)) {
			lwsl_err("%s: %d: wrap failed\n", __func__, (int)n);

			return -1;
		}

		memset(res, 0, sizeof(res));
		if (test_genaes_kw_one(LWS_GAESO_DEC, v[n].len, v[n].wrapped,
				       wl, res) ||
		    lws_timingsafe_bcmp(res, kw_key, (uint32_t)v[n].len)) {
			lwsl_err("%s: %d: unwrap failed\n", __func__, (int)n);

			return -1;
		}

		memcpy(bad, v[n].wrapped, wl);
		bad[wl - 1] ^= 1;
		if (!test_genaes_kw_one(LWS_GAESO_DEC, v[n].len, bad, wl,
					res)) {
			lwsl_err("%s: %d: altered key unwrapped\n", __func__,
				 (int)n);

			return -1;
		}
	}

	/* nothing but whole 64-bit blocks can be wrapped */

	if (!test_genaes_kw_one(LWS_GAESO_ENC, 16, kw_key, 20, res)) {
		lwsl_err("%s: wrapped a ragged key\n", __func__);

		return -1;
	}

	return 0;
}
#endif

int
test_genaes(struct lws_context *context)
{
#if defined(LWS_WITH_SCHANNEL) || \
    (defined(LWS_WITH_MBEDTLS) && (!defined(MBEDTLS_CONFIG_H) || defined(MBEDTLS_CIPHER_MODE_CBC))) || \
    (!defined(LWS_WITH_MBEDTLS) && defined(LWS_HAVE_EVP_aes_128_cbc))
	if (test_genaes_cbc())
		goto bail;
#endif
#if (defined(LWS_WITH_MBEDTLS) && (!defined(MBEDTLS_CONFIG_H) || defined(MBEDTLS_CIPHER_MODE_CFB))) || \
    (!defined(LWS_WITH_MBEDTLS) && defined(LWS_HAVE_EVP_aes_128_cfb128))
	if (test_genaes_cfb128())
		goto bail;
#endif
#if defined(LWS_WITH_SCHANNEL) || \
    (defined(LWS_WITH_MBEDTLS) && (!defined(MBEDTLS_CONFIG_H) || defined(MBEDTLS_CIPHER_MODE_CFB))) || \
    (!defined(LWS_WITH_MBEDTLS) && defined(LWS_HAVE_EVP_aes_128_cfb8))
#if !defined(LWS_HAVE_MBEDTLS_V4)
	if (test_genaes_cfb8())
		goto bail;
#endif
#endif
#if (defined(LWS_WITH_MBEDTLS) && (!defined(MBEDTLS_CONFIG_H) || defined(MBEDTLS_CIPHER_MODE_CTR))) || \
    (!defined(LWS_WITH_MBEDTLS) && defined(LWS_HAVE_EVP_aes_128_ctr))
	if (test_genaes_ctr())
		goto bail;
#endif
#if defined(LWS_WITH_SCHANNEL) || \
    (defined(LWS_WITH_MBEDTLS)) || \
    (!defined(LWS_WITH_MBEDTLS) && defined(LWS_HAVE_EVP_aes_128_ecb))
	if (test_genaes_ecb())
		goto bail;
#endif
#if (defined(LWS_WITH_MBEDTLS) && (!defined(MBEDTLS_CONFIG_H) || defined(MBEDTLS_CIPHER_MODE_OFB))) || \
    (!defined(LWS_WITH_MBEDTLS) && defined(LWS_HAVE_EVP_aes_128_ofb))
	if (test_genaes_ofb())
		goto bail;
#endif
#if (defined(LWS_WITH_MBEDTLS) && (!defined(MBEDTLS_CONFIG_H) || defined(MBEDTLS_CIPHER_MODE_XTS))) || \
    (!defined(LWS_WITH_MBEDTLS) && defined(LWS_HAVE_EVP_aes_128_xts))
#if !defined(LWS_HAVE_MBEDTLS_V4)
	if (test_genaes_xts())
		goto bail;
#endif
#endif

//#if !defined(LWS_WITH_SCHANNEL)
	if (test_genaes_gcm())
		goto bail;
	if (test_genaes_optional_args())
		goto bail;
	if (test_genaes_branch_matrix())
		goto bail;
	if (test_genaes_cbc_padding())
		goto bail;
#if defined(LWS_TEST_GENAES_KW)
	if (test_genaes_kw())
		goto bail;
#endif

	/* end */

	lwsl_notice("%s: selftest OK\n", __func__);

	return 0;

bail:
	lwsl_err("%s: selftest failed ++++++++++++++++++++\n", __func__);

	return 1;
}
