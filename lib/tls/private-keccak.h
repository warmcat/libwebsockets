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
 * The FIPS 202 Keccak sponge lws's own ML-KEM and ML-DSA are built on.
 */

#if !defined(__LWS_PRIVATE_KECCAK_H__)
#define __LWS_PRIVATE_KECCAK_H__

/*
 * SHA3-256 / SHA3-512 / SHAKE128 / SHAKE256
 */

#define LWS_KECCAK_RATE_SHAKE128	168
#define LWS_KECCAK_RATE_SHAKE256	136
#define LWS_KECCAK_RATE_SHA3_256	136
#define LWS_KECCAK_RATE_SHA3_512	72

#define LWS_KECCAK_DSEP_SHA3		0x06
#define LWS_KECCAK_DSEP_SHAKE		0x1f

struct lws_keccak {
	uint64_t	s[25];
	unsigned int	pos;	/* byte offset into the current rate block */
	unsigned int	rate;	/* bytes */
	uint8_t		dsep;	/* domain separation / padding byte */
};

void
lws_keccak_init(struct lws_keccak *k, unsigned int rate, uint8_t dsep);

void
lws_keccak_absorb(struct lws_keccak *k, const uint8_t *in, size_t len);

/* pads and moves to squeezing; call once, after the last absorb */
void
lws_keccak_finalize(struct lws_keccak *k);

void
lws_keccak_squeeze(struct lws_keccak *k, uint8_t *out, size_t len);

void
lws_sha3_256(uint8_t out[32], const uint8_t *in, size_t len);

void
lws_sha3_512(uint8_t out[64], const uint8_t *in, size_t len);

void
lws_shake256(uint8_t *out, size_t out_len, const uint8_t *in, size_t len);

#endif
