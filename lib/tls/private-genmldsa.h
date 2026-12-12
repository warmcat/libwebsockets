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
 * Private apis for lws_genmldsa: the lws ML-DSA implementation and the
 * optional TLS backend binding.
 */

#if !defined(__LWS_PRIVATE_GENMLDSA_H__)
#define __LWS_PRIVATE_GENMLDSA_H__

#include "private-keccak.h"

/*
 * The lws ML-DSA (FIPS 204) implementation
 *
 * The keys and signature are the FIPS 204 byte strings, of the sizes in
 * lws_genmldsa_info(alg), and for the private key lws_mldsa_sk_len(alg).
 * Signing and verifying are ML-DSA.Sign and ML-DSA.Verify with an empty
 * context string, the signing taking its 32 bytes of randomness as rnd.
 */

/* the FIPS 204 encoded private key's length, or 0 for an unknown alg */
size_t
lws_mldsa_sk_len(enum lws_genmldsa_alg alg);

int
lws_mldsa_keypair_derand(enum lws_genmldsa_alg alg,
			 const uint8_t seed[LWS_GENMLDSA_SEED_LEN],
			 uint8_t *pk, uint8_t *sk);

int
lws_mldsa_sign_derand(enum lws_genmldsa_alg alg, const uint8_t *sk,
		      const uint8_t *msg, size_t msg_len,
		      const uint8_t rnd[32], uint8_t *sig);

/* 0 if sig is pk's signature of msg */
int
lws_mldsa_verify(enum lws_genmldsa_alg alg, const uint8_t *pk,
		 const uint8_t *msg, size_t msg_len, const uint8_t *sig);

/*
 * Optional binding to the TLS backend's own ML-DSA.  The common code checks
 * the lengths of everything coming in before it reaches these.
 *
 * lws_genmldsa_backend_set_key() returns 0 if OK, -1 for an error, or 1 if
 * the backend can't do it after all (eg, an OpenSSL whose providers lack
 * ML-DSA at runtime), when the caller uses the lws implementation instead.
 */

#if defined(LWS_HAVE_OPENSSL_ML_DSA)
#define LWS_GENMLDSA_HAVE_BACKEND
#endif

#if defined(LWS_GENMLDSA_HAVE_BACKEND)

/* exactly one of seed or pk is non-NULL; pk_out is optional */
int
lws_genmldsa_backend_set_key(struct lws_genmldsa_ctx *ctx, const uint8_t *seed,
			     const uint8_t *pk, uint8_t *pk_out);

int
lws_genmldsa_backend_sign(struct lws_genmldsa_ctx *ctx, const uint8_t *msg,
			  size_t msg_len, uint8_t *sig);

int
lws_genmldsa_backend_verify(struct lws_genmldsa_ctx *ctx, const uint8_t *msg,
			    size_t msg_len, const uint8_t *sig);

void
lws_genmldsa_backend_destroy(struct lws_genmldsa_ctx *ctx);

#endif

#endif
