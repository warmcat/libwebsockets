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
 * ML-DSA, as specified by FIPS 204 (August 2024)
 *
 * Polynomial arithmetic follows the usual approach for ML-DSA: int32_t
 * coefficients, Montgomery multiplication (R = 2^32) and a cheap reduction
 * to a small representative, with the NTT twiddle factors kept in the
 * Montgomery domain.
 *
 * Constant time: the arithmetic on secret data neither branches nor indexes
 * memory by it.  As FIPS 204 allows, the rejection sampling of the secret
 * vectors, and the signing loop that throws away candidate signatures, take
 * a variable time that says nothing about the key, and the hints are made
 * as the signature will publish them.
 *
 * Memory: the matrix A is sampled again an entry at a time where it is
 * used, rather than kept, and the polynomials live in one heap workspace,
 * so the stack use stays small for the sake of embedded targets.  Signing,
 * the largest, takes l + k + 3 polynomials of 1KB: 11KB for ML-DSA-44, 18KB
 * for ML-DSA-87.  The workspace is wiped before it is freed.
 */

#include "private-lib-core.h"
#include "private-genmldsa.h"

#define MLDSA_N			256
#define MLDSA_Q			8380417
#define MLDSA_D			13
#define MLDSA_SEED_BYTES	32	/* rho, K, rnd */
#define MLDSA_CRH_BYTES		64	/* rho', tr, mu, rho'' */
#define MLDSA_T1_BYTES		320	/* 256 x 10 bits */
#define MLDSA_T0_BYTES		416	/* 256 x 13 bits */
#define MLDSA_BUF_BYTES		640	/* the largest mask, 256 x 20 bits */

/*
 * FIPS 204 Appendix C: a signing loop this long is vanishingly unlikely
 * (each try succeeds with a probability of about 1 / 4), so give up rather
 * than loop for ever
 */
#define MLDSA_MAX_TRIES		1000

struct mldsa_params {
	uint8_t		k;
	uint8_t		l;
	uint8_t		eta;
	uint8_t		tau;
	uint8_t		omega;
	uint8_t		ctilde;		/* bytes of c~, lambda / 4 */
	uint8_t		gamma1_bits;	/* gamma1 = 2^gamma1_bits */
	uint8_t		w1_bits;	/* bits per coefficient of w1 */
	int32_t		beta;		/* tau * eta */
	int32_t		gamma2;
};

/* indexed by enum lws_genmldsa_alg */
static const struct mldsa_params mldsa_params[] = {
	{ 4, 4, 2, 39, 80, 32, 17, 6,  78, (MLDSA_Q - 1) / 88 }, /* ML-DSA-44 */
	{ 6, 5, 4, 49, 55, 48, 19, 4, 196, (MLDSA_Q - 1) / 32 }, /* ML-DSA-65 */
	{ 8, 7, 2, 60, 75, 64, 19, 4, 120, (MLDSA_Q - 1) / 32 }, /* ML-DSA-87 */
};

typedef struct {
	int32_t		c[MLDSA_N];
} mldsa_poly;

/* followed in the same allocation by the operation's polynomials */
struct mldsa_ws {
	struct lws_keccak	h;
	uint8_t			buf[MLDSA_BUF_BYTES]; /* a mask, or packed w1 */
};

/*
 * The NTT twiddle factors: zeta^bitrev8(i) * 2^32 mod q, with zeta = 1753,
 * centered on 0.  Computed by
 *
 * [((1 << 32) * pow(1753, int('{:08b}'.format(i)[::-1], 2), 8380417)) %
 *	8380417 for i in range(256)], subtracting 8380417 from any above
 *	4190208, and with the unused zetas[0] set to 0
 */
static const int32_t zetas[MLDSA_N] = {
	        0,    25847, -2608894,  -518909,   237124,  -777960,
	  -876248,   466468,  1826347,  2353451,  -359251, -2091905,
	  3119733, -2884855,  3111497,  2680103,  2725464,  1024112,
	 -1079900,  3585928,  -549488, -1119584,  2619752, -2108549,
	 -2118186, -3859737, -1399561, -3277672,  1757237,   -19422,
	  4010497,   280005,  2706023,    95776,  3077325,  3530437,
	 -1661693, -3592148, -2537516,  3915439, -3861115, -3043716,
	  3574422, -2867647,  3539968,  -300467,  2348700,  -539299,
	 -1699267, -1643818,  3505694, -3821735,  3507263, -2140649,
	 -1600420,  3699596,   811944,   531354,   954230,  3881043,
	  3900724, -2556880,  2071892, -2797779, -3930395, -1528703,
	 -3677745, -3041255, -1452451,  3475950,  2176455, -1585221,
	 -1257611,  1939314, -4083598, -1000202, -3190144, -3157330,
	 -3632928,   126922,  3412210,  -983419,  2147896,  2715295,
	 -2967645, -3693493,  -411027, -2477047,  -671102, -1228525,
	   -22981, -1308169,  -381987,  1349076,  1852771, -1430430,
	 -3343383,   264944,   508951,  3097992,    44288, -1100098,
	   904516,  3958618, -3724342,    -8578,  1653064, -3249728,
	  2389356,  -210977,   759969, -1316856,   189548, -3553272,
	  3159746, -1851402, -2409325,  -177440,  1315589,  1341330,
	  1285669, -1584928,  -812732, -1439742, -3019102, -3881060,
	 -3628969,  3839961,  2091667,  3407706,  2316500,  3817976,
	 -3342478,  2244091, -2446433, -3562462,   266997,  2434439,
	 -1235728,  3513181, -3520352, -3759364, -1197226, -3193378,
	   900702,  1859098,   909542,   819034,   495491, -1613174,
	   -43260,  -522500,  -655327, -3122442,  2031748,  3207046,
	 -3556995,  -525098,  -768622, -3595838,   342297,   286988,
	 -2437823,  4108315,  3437287, -3342277,  1735879,   203044,
	  2842341,  2691481, -2590150,  1265009,  4055324,  1247620,
	  2486353,  1595974, -3767016,  1250494,  2635921, -3548272,
	 -2994039,  1869119,  1903435, -1050970, -1333058,  1237275,
	 -3318210, -1430225,  -451100,  1312455,  3306115, -1962642,
	 -1279661,  1917081, -2546312, -1374803,  1500165,   777191,
	  2235880,  3406031,  -542412, -2831860, -1671176, -1846953,
	 -2584293, -3724270,   594136, -3776993, -2013608,  2432395,
	  2454455,  -164721,  1957272,  3369112,   185531, -1207385,
	 -3183426,   162844,  1616392,  3014001,   810149,  1652634,
	 -3694233, -1799107, -3038916,  3523897,  3866901,   269760,
	  2213111,  -975884,  1717735,   472078,  -426683,  1723600,
	 -1803090,  1910376, -1667432, -1104333,  -260646, -3833893,
	 -2939036, -2235985,  -420899, -2286327,   183443,  -976891,
	  1612842, -3545687,  -554416,  3919660,   -48306, -1362209,
	  3937738,  1400424,  -846154,  1976782
};

/*
 * Sizes, FIPS 204 Table 2
 */

static unsigned int
eta_bits(const struct mldsa_params *p)
{
	return p->eta == 2 ? 3 : 4;
}

static size_t
eta_bytes(const struct mldsa_params *p)
{
	return (size_t)32 * eta_bits(p);
}

static size_t
z_bytes(const struct mldsa_params *p)
{
	return (size_t)32 * (p->gamma1_bits + 1u);
}

static size_t
pk_len(const struct mldsa_params *p)
{
	return MLDSA_SEED_BYTES + (size_t)MLDSA_T1_BYTES * p->k;
}

static size_t
sk_len(const struct mldsa_params *p)
{
	return 2 * MLDSA_SEED_BYTES + MLDSA_CRH_BYTES +
	       eta_bytes(p) * (size_t)(p->k + p->l) +
	       (size_t)MLDSA_T0_BYTES * p->k;
}

static const struct mldsa_params *
mldsa_get_params(enum lws_genmldsa_alg alg)
{
	if ((unsigned int)alg >= LWS_ARRAY_SIZE(mldsa_params))
		return NULL;

	return &mldsa_params[alg];
}

/*
 * Arithmetic mod q
 *
 * These avoid implementation-defined behaviour (narrowing an out of range
 * value to a signed type, or right-shifting a negative one) by working in
 * unsigned arithmetic, or on values made non-negative first.
 */

/* q^-1 mod 2^32 */
#define MLDSA_QINV	58728449u

/* returns a * 2^-32 mod q, in (-q, q) for |a| < q * 2^31 */
static int32_t
mont_reduce(int64_t a)
{
	uint32_t u = (uint32_t)((uint64_t)a * MLDSA_QINV);
	/* sign-extend the 32-bit u */
	int64_t t = (int64_t)u - (int64_t)((uint64_t)(u & 0x80000000u) << 1);

	/* a - t * q is an exact multiple of 2^32 */
	return (int32_t)((a - t * MLDSA_Q) / ((int64_t)1 << 32));
}

/*
 * For a <= 2^31 - 2^22 - 1, returns r == a mod q with |r| <= 6283008.  The
 * 2^31 offset keeps the shifted sum non-negative, and is taken off after
 */
static int32_t
reduce32(int32_t a)
{
	int32_t t = (int32_t)((((int64_t)a + (1 << 22) +
				((int64_t)1 << 31)) >> 23) - 256);

	return a - t * MLDSA_Q;
}

/* maps a in (-q, q) to [0, q) without branching */
static int32_t
caddq(int32_t a)
{
	return a + (int32_t)((0u - ((uint32_t)a >> 31)) & MLDSA_Q);
}

/*
 * FIPS 204 Algorithm 36 Decompose, for a in [0, q): returns r1 and sets
 * r0, with a == r1 * 2 * gamma2 + r0 mod q.  The division by 2 * gamma2 is
 * a multiply and shift, exact for every a in [0, q)
 */
static int32_t
decompose(int32_t *a0, int32_t a, int32_t gamma2)
{
	int32_t a1 = (a + 127) >> 7;

	if (gamma2 == (MLDSA_Q - 1) / 32) {
		a1 = (a1 * 1025 + (1 << 21)) >> 22;
		a1 &= 15;
	} else {
		a1 = (a1 * 11275 + (1 << 23)) >> 24;
		/* a1 == 44 is the top end of the range wrapping round to 0 */
		a1 = (int32_t)((uint32_t)a1 &
			       (((uint32_t)(43 - a1) >> 31) - 1u));
	}

	*a0 = a - a1 * 2 * gamma2;
	/* r0 > (q - 1) / 2 is r0 - q */
	*a0 -= (int32_t)((0u - ((uint32_t)((MLDSA_Q - 1) / 2 - *a0) >> 31)) &
			 MLDSA_Q);

	return a1;
}

/*
 * FIPS 204 Algorithm 39 MakeHint, in the form taking r0 = LowBits(w - cs2)
 * + ct0 and r1 = HighBits(w): whether adding -ct0 changes the high bits
 */
static unsigned int
make_hint(int32_t a0, int32_t a1, int32_t gamma2)
{
	return (unsigned int)((a0 > gamma2) | (a0 < -gamma2) |
			      ((a0 == -gamma2) & (a1 != 0)));
}

/* FIPS 204 Algorithm 40 UseHint, for a in [0, q); on public data only */
static int32_t
use_hint(int32_t a, unsigned int hint, int32_t gamma2)
{
	int32_t a0, a1 = decompose(&a0, a, gamma2);

	if (!hint)
		return a1;

	if (gamma2 == (MLDSA_Q - 1) / 32)
		return a0 > 0 ? (a1 + 1) & 15 : (a1 + 15) & 15;

	/* gamma2 == (q - 1) / 88, so r1 is mod 44 */
	if (a0 > 0)
		return a1 == 43 ? 0 : a1 + 1;

	return a1 ? a1 - 1 : 43;
}

/*
 * Polynomials
 */

static void
poly_zero(mldsa_poly *r)
{
	memset(r, 0, sizeof(*r));
}

static void
poly_reduce(mldsa_poly *r)
{
	unsigned int i;

	for (i = 0; i < MLDSA_N; i++)
		r->c[i] = reduce32(r->c[i]);
}

static void
poly_caddq(mldsa_poly *r)
{
	unsigned int i;

	for (i = 0; i < MLDSA_N; i++)
		r->c[i] = caddq(r->c[i]);
}

static void
poly_add(mldsa_poly *r, const mldsa_poly *a)
{
	unsigned int i;

	for (i = 0; i < MLDSA_N; i++)
		r->c[i] += a->c[i];
}

static void
poly_sub(mldsa_poly *r, const mldsa_poly *a)
{
	unsigned int i;

	for (i = 0; i < MLDSA_N; i++)
		r->c[i] -= a->c[i];
}

/* r = a o b in the NTT domain, with an extra factor of 2^-32 */
static void
poly_pointwise(mldsa_poly *r, const mldsa_poly *a, const mldsa_poly *b)
{
	unsigned int i;

	for (i = 0; i < MLDSA_N; i++)
		r->c[i] = mont_reduce((int64_t)a->c[i] * b->c[i]);
}

/* r += a o b in the NTT domain, with an extra factor of 2^-32 */
static void
poly_pointwise_acc(mldsa_poly *r, const mldsa_poly *a, const mldsa_poly *b)
{
	unsigned int i;

	for (i = 0; i < MLDSA_N; i++)
		r->c[i] += mont_reduce((int64_t)a->c[i] * b->c[i]);
}

/*
 * Nonzero if any coefficient is bound or more in magnitude, FIPS 204's
 * ||r||inf >= bound.  The coefficients must have come from reduce32(), and
 * bound be at most (q - 1) / 8, for the representative's magnitude to
 * stand in for the centered one's
 */
static uint32_t
poly_chknorm(const mldsa_poly *a, int32_t bound)
{
	uint32_t r = 0, neg;
	unsigned int i;
	int32_t t;

	for (i = 0; i < MLDSA_N; i++) {
		neg = 0u - ((uint32_t)a->c[i] >> 31);
		t = (int32_t)(((uint32_t)a->c[i] ^ neg) - neg);
		r |= (uint32_t)(bound - 1 - t) >> 31;
	}

	return r;
}

/*
 * Forward NTT, FIPS 204 Algorithm 41.  Coefficients grow by less than 8q
 */
static void
poly_ntt(mldsa_poly *r)
{
	unsigned int len, start, j, k = 0;
	int32_t t, zeta;

	for (len = 128; len >= 1; len >>= 1)
		for (start = 0; start + 2 * len <= MLDSA_N;
		     start += 2 * len) {
			zeta = zetas[++k];
			for (j = start; j < start + len; j++) {
				t = mont_reduce((int64_t)zeta * r->c[j + len]);
				r->c[j + len] = r->c[j] - t;
				r->c[j] = r->c[j] + t;
			}
		}
}

/*
 * Inverse NTT, FIPS 204 Algorithm 42, also multiplying by 2^32 to take off
 * the 2^-32 left by poly_pointwise().  Input |c| < q, output |c| < q
 */
static void
poly_invntt_tomont(mldsa_poly *r)
{
	unsigned int len, start, j, k = MLDSA_N;
	int32_t t, zeta;

	for (len = 1; len < MLDSA_N; len <<= 1)
		for (start = 0; start + 2 * len <= MLDSA_N;
		     start += 2 * len) {
			zeta = -zetas[--k];
			for (j = start; j < start + len; j++) {
				t = r->c[j];
				r->c[j] = t + r->c[j + len];
				r->c[j + len] = t - r->c[j + len];
				r->c[j + len] = mont_reduce((int64_t)zeta *
							    r->c[j + len]);
			}
		}

	/* 41978 = 2^64 / 256 mod q */
	for (j = 0; j < MLDSA_N; j++)
		r->c[j] = mont_reduce((int64_t)41978 * r->c[j]);
}

/* FIPS 204 Algorithm 35 Power2Round, for a in [0, q): a becomes r1 */
static void
poly_power2round(mldsa_poly *a, mldsa_poly *a0)
{
	unsigned int i;
	int32_t hi;

	for (i = 0; i < MLDSA_N; i++) {
		hi = (a->c[i] + (1 << (MLDSA_D - 1)) - 1) >> MLDSA_D;
		a0->c[i] = a->c[i] - (hi << MLDSA_D);
		a->c[i] = hi;
	}
}

/*
 * Byte encoding, FIPS 204 Algorithms 16 - 19: SimpleBitPack when top is 0,
 * else BitPack, which packs top - c.  Up to 20 bits per value
 */

static void
poly_pack(uint8_t *out, const mldsa_poly *a, unsigned int bits, int32_t top)
{
	uint32_t acc = 0, mask = (1u << bits) - 1u, v;
	unsigned int i, n = 0;

	for (i = 0; i < MLDSA_N; i++) {
		v = (uint32_t)(top ? top - a->c[i] : a->c[i]);
		acc |= (v & mask) << n;
		n += bits;
		while (n >= 8) {
			*out++ = (uint8_t)acc;
			acc >>= 8;
			n -= 8;
		}
	}
}

static void
poly_unpack(mldsa_poly *r, const uint8_t *in, unsigned int bits, int32_t top)
{
	uint32_t acc = 0, mask = (1u << bits) - 1u;
	unsigned int i, n = 0;
	int32_t v;

	for (i = 0; i < MLDSA_N; i++) {
		while (n < bits) {
			acc |= (uint32_t)*in++ << n;
			n += 8;
		}
		v = (int32_t)(acc & mask);
		acc >>= bits;
		n -= bits;
		r->c[i] = top ? top - v : v;
	}
}

/*
 * Sampling
 */

/*
 * FIPS 204 Algorithm 30 RejNTTPoly(rho || s || r), the entry A^[r][s] of
 * the matrix.  The matrix is public, so this may be variable time
 */
static void
poly_uniform(mldsa_poly *a, const uint8_t rho[MLDSA_SEED_BYTES],
	     uint8_t s, uint8_t r)
{
	uint8_t buf[LWS_KECCAK_RATE_SHAKE128], sr[2] = { s, r };
	unsigned int ctr = 0, pos;
	struct lws_keccak k;
	uint32_t t;

	lws_keccak_init(&k, LWS_KECCAK_RATE_SHAKE128, LWS_KECCAK_DSEP_SHAKE);
	lws_keccak_absorb(&k, rho, MLDSA_SEED_BYTES);
	lws_keccak_absorb(&k, sr, sizeof(sr));
	lws_keccak_finalize(&k);

	while (ctr < MLDSA_N) {
		lws_keccak_squeeze(&k, buf, sizeof(buf));

		for (pos = 0; pos + 3 <= sizeof(buf) && ctr < MLDSA_N;
		     pos += 3) {
			t = (uint32_t)buf[pos] |
			    ((uint32_t)buf[pos + 1] << 8) |
			    ((uint32_t)(buf[pos + 2] & 0x7f) << 16);
			if (t < MLDSA_Q)
				a->c[ctr++] = (int32_t)t;
		}
	}
}

/* FIPS 204 Algorithm 15 CoeffFromHalfByte: 1 and sets c if t is accepted */
static int
eta_from_half_byte(unsigned int eta, uint32_t t, int32_t *c)
{
	if (eta == 2) {
		if (t >= 15)
			return 0;
		/* 2 - t mod 5, for t < 15 */
		*c = 2 - (int32_t)(t - ((205 * t) >> 10) * 5);

		return 1;
	}

	if (t >= 9)
		return 0;
	*c = 4 - (int32_t)t;

	return 1;
}

/* FIPS 204 Algorithm 31 RejBoundedPoly(rho' || nonce) */
static void
poly_uniform_eta(mldsa_poly *a, const uint8_t rhop[MLDSA_CRH_BYTES],
		 uint16_t nonce, unsigned int eta)
{
	uint8_t buf[LWS_KECCAK_RATE_SHAKE256],
		n2[2] = { (uint8_t)nonce, (uint8_t)(nonce >> 8) };
	unsigned int ctr = 0, pos;
	struct lws_keccak k;

	lws_keccak_init(&k, LWS_KECCAK_RATE_SHAKE256, LWS_KECCAK_DSEP_SHAKE);
	lws_keccak_absorb(&k, rhop, MLDSA_CRH_BYTES);
	lws_keccak_absorb(&k, n2, sizeof(n2));
	lws_keccak_finalize(&k);

	while (ctr < MLDSA_N) {
		lws_keccak_squeeze(&k, buf, sizeof(buf));

		for (pos = 0; pos < sizeof(buf) && ctr < MLDSA_N; pos++) {
			if (eta_from_half_byte(eta, buf[pos] & 0xfu,
					       &a->c[ctr]))
				ctr++;
			if (ctr < MLDSA_N &&
			    eta_from_half_byte(eta, (uint32_t)buf[pos] >> 4,
					       &a->c[ctr]))
				ctr++;
		}
	}

	lws_explicit_bzero(buf, sizeof(buf));
	lws_explicit_bzero(&k, sizeof(k));
}

/* FIPS 204 Algorithm 34 ExpandMask, the one polynomial y[nonce - kappa] */
static void
poly_mask(struct mldsa_ws *ws, mldsa_poly *y, const struct mldsa_params *p,
	  const uint8_t rhopp[MLDSA_CRH_BYTES], uint16_t nonce)
{
	uint8_t n2[2] = { (uint8_t)nonce, (uint8_t)(nonce >> 8) };

	lws_keccak_init(&ws->h, LWS_KECCAK_RATE_SHAKE256,
			LWS_KECCAK_DSEP_SHAKE);
	lws_keccak_absorb(&ws->h, rhopp, MLDSA_CRH_BYTES);
	lws_keccak_absorb(&ws->h, n2, sizeof(n2));
	lws_keccak_finalize(&ws->h);
	lws_keccak_squeeze(&ws->h, ws->buf, z_bytes(p));

	poly_unpack(y, ws->buf, p->gamma1_bits + 1u,
		    (int32_t)1 << p->gamma1_bits);
}

/*
 * FIPS 204 Algorithm 29 SampleInBall(c~): tau coefficients of +-1.  c is
 * published in the signature as c~
 */
static void
poly_challenge(mldsa_poly *c, const struct mldsa_params *p,
	       const uint8_t *ctilde)
{
	struct lws_keccak k;
	uint64_t signs = 0;
	unsigned int i;
	uint8_t b[8];

	lws_keccak_init(&k, LWS_KECCAK_RATE_SHAKE256, LWS_KECCAK_DSEP_SHAKE);
	lws_keccak_absorb(&k, ctilde, p->ctilde);
	lws_keccak_finalize(&k);

	lws_keccak_squeeze(&k, b, sizeof(b));
	for (i = 0; i < 8; i++)
		signs |= (uint64_t)b[i] << (8 * i);

	poly_zero(c);

	for (i = MLDSA_N - p->tau; i < MLDSA_N; i++) {
		do {
			lws_keccak_squeeze(&k, b, 1);
		} while (b[0] > i);

		c->c[i] = c->c[b[0]];
		c->c[b[0]] = 1 - 2 * (int32_t)(signs & 1);
		signs >>= 1;
	}
}

/*
 * Row "row" of w1, FIPS 204 Algorithm 28 w1Encode'd, into the hash: w1 is
 * HighBits(w) when signing, or UseHint(h, w) when verifying with the
 * signature's checked hints h, the next of which is at *hi
 */
static void
absorb_w1(struct mldsa_ws *ws, const struct mldsa_params *p,
	  const mldsa_poly *w, mldsa_poly *tmp, const uint8_t *h,
	  unsigned int row, unsigned int *hi)
{
	unsigned int i, end = h ? h[p->omega + row] : 0, hint;
	int32_t a0;

	for (i = 0; i < MLDSA_N; i++)
		if (h) {
			hint = *hi < end && h[*hi] == i;
			*hi += hint;
			tmp->c[i] = use_hint(w->c[i], hint, p->gamma2);
		} else
			tmp->c[i] = decompose(&a0, w->c[i], p->gamma2);

	poly_pack(ws->buf, tmp, p->w1_bits, 0);
	lws_keccak_absorb(&ws->h, ws->buf, (size_t)32 * p->w1_bits);
}

/* FIPS 204 Algorithm 21 HintBitUnpack's checks: 0 if the hints are canonical */
static int
hints_check(const struct mldsa_params *p, const uint8_t *h)
{
	unsigned int i, n = 0, first, end;

	for (i = 0; i < p->k; i++) {
		end = h[p->omega + i];
		if (end < n || end > p->omega)
			return 1;

		/* each row's indexes go strictly up */
		for (first = n; n < end; n++)
			if (n > first && h[n - 1] >= h[n])
				return 1;
	}

	/* the unused index slots are all zero */
	for (; n < p->omega; n++)
		if (h[n])
			return 1;

	return 0;
}

static struct mldsa_ws *
ws_create(unsigned int polys, mldsa_poly **pp)
{
	struct mldsa_ws *ws = (struct mldsa_ws *)lws_malloc(sizeof(*ws) +
					polys * sizeof(mldsa_poly), "mldsa");

	if (ws)
		*pp = (mldsa_poly *)&ws[1];

	return ws;
}

static void
ws_destroy(struct mldsa_ws *ws, unsigned int polys)
{
	lws_explicit_bzero(ws, sizeof(*ws) + polys * sizeof(mldsa_poly));
	lws_free(ws);
}

/*
 * ML-DSA, FIPS 204 Algorithms 2, 3 and 6 - 8
 */

size_t
lws_mldsa_sk_len(enum lws_genmldsa_alg alg)
{
	const struct mldsa_params *p = mldsa_get_params(alg);

	return p ? sk_len(p) : 0;
}

/* FIPS 204 Algorithm 6 ML-DSA.KeyGen_internal */
int
lws_mldsa_keypair_derand(enum lws_genmldsa_alg alg,
			 const uint8_t seed[LWS_GENMLDSA_SEED_LEN],
			 uint8_t *pk, uint8_t *sk)
{
	const struct mldsa_params *p = mldsa_get_params(alg);
	uint8_t in[LWS_GENMLDSA_SEED_LEN + 2], hs[128], *s1p, *s2p, *t0p;
	const uint8_t *rho = hs, *rhop = hs + 32, *key = hs + 96;
	mldsa_poly *s1hat, *acc, *a, *t;
	struct mldsa_ws *ws;
	unsigned int i, j, polys;

	if (!p)
		return -1;

	polys = p->l + 3u;
	ws = ws_create(polys, &s1hat);
	if (!ws)
		return -1;
	acc = s1hat + p->l;
	a = acc + 1;
	t = acc + 2;

	/* (rho, rho', K) = H(xi || k || l, 128) */

	memcpy(in, seed, LWS_GENMLDSA_SEED_LEN);
	in[LWS_GENMLDSA_SEED_LEN] = p->k;
	in[LWS_GENMLDSA_SEED_LEN + 1] = p->l;
	lws_shake256(hs, sizeof(hs), in, sizeof(in));

	/* sk = rho || K || tr || s1 || s2 || t0, pk = rho || t1 */

	memcpy(pk, rho, MLDSA_SEED_BYTES);
	memcpy(sk, rho, MLDSA_SEED_BYTES);
	memcpy(sk + MLDSA_SEED_BYTES, key, MLDSA_SEED_BYTES);
	s1p = sk + 2 * MLDSA_SEED_BYTES + MLDSA_CRH_BYTES;
	s2p = s1p + eta_bytes(p) * p->l;
	t0p = s2p + eta_bytes(p) * p->k;

	for (j = 0; j < p->l; j++) {
		poly_uniform_eta(&s1hat[j], rhop, (uint16_t)j, p->eta);
		poly_pack(s1p + eta_bytes(p) * j, &s1hat[j], eta_bits(p),
			  p->eta);
		poly_ntt(&s1hat[j]);
	}

	/* t = NTT^-1(A^ o NTT(s1)) + s2, (t1, t0) = Power2Round(t) */

	for (i = 0; i < p->k; i++) {
		poly_zero(acc);
		for (j = 0; j < p->l; j++) {
			poly_uniform(a, rho, (uint8_t)j, (uint8_t)i);
			poly_pointwise_acc(acc, a, &s1hat[j]);
		}
		poly_reduce(acc);
		poly_invntt_tomont(acc);

		poly_uniform_eta(t, rhop, (uint16_t)(p->l + i), p->eta);
		poly_pack(s2p + eta_bytes(p) * i, t, eta_bits(p), p->eta);
		poly_add(acc, t);
		poly_caddq(acc);

		poly_power2round(acc, t);
		poly_pack(pk + MLDSA_SEED_BYTES + MLDSA_T1_BYTES * i, acc, 10, 0);
		poly_pack(t0p + MLDSA_T0_BYTES * i, t, MLDSA_D,
			  1 << (MLDSA_D - 1));
	}

	/* tr = H(pk, 64) */

	lws_shake256(sk + 2 * MLDSA_SEED_BYTES, MLDSA_CRH_BYTES, pk, pk_len(p));

	ws_destroy(ws, polys);
	lws_explicit_bzero(in, sizeof(in));
	lws_explicit_bzero(hs, sizeof(hs));

	return 0;
}

/*
 * mu = H(tr || M', 64), where FIPS 204 Algorithm 2 ML-DSA.Sign and
 * Algorithm 3 ML-DSA.Verify make M' = 0 || |ctx| || ctx || M, for us with
 * the context empty
 */
static void
mldsa_mu(struct mldsa_ws *ws, const uint8_t tr[MLDSA_CRH_BYTES],
	 const uint8_t *msg, size_t msg_len, uint8_t mu[MLDSA_CRH_BYTES])
{
	static const uint8_t no_ctx[2] = { 0, 0 };

	lws_keccak_init(&ws->h, LWS_KECCAK_RATE_SHAKE256,
			LWS_KECCAK_DSEP_SHAKE);
	lws_keccak_absorb(&ws->h, tr, MLDSA_CRH_BYTES);
	lws_keccak_absorb(&ws->h, no_ctx, sizeof(no_ctx));
	lws_keccak_absorb(&ws->h, msg, msg_len);
	lws_keccak_finalize(&ws->h);
	lws_keccak_squeeze(&ws->h, mu, MLDSA_CRH_BYTES);
}

/*
 * One try of FIPS 204 Algorithm 7 ML-DSA.Sign_internal's loop, for the
 * mask y from rho'' at kappa: 0 and sig is complete, or 1 to try again
 */
static int
sign_try(struct mldsa_ws *ws, mldsa_poly *y, const struct mldsa_params *p,
	 const uint8_t *sk, const uint8_t mu[MLDSA_CRH_BYTES],
	 const uint8_t rhopp[MLDSA_CRH_BYTES], uint16_t kappa, uint8_t *sig)
{
	const uint8_t *s1p = sk + 2 * MLDSA_SEED_BYTES + MLDSA_CRH_BYTES,
		      *s2p = s1p + eta_bytes(p) * p->l,
		      *t0p = s2p + eta_bytes(p) * p->k;
	uint8_t *zp = sig + p->ctilde, *hp = zp + z_bytes(p) * p->l;
	mldsa_poly *w = y + p->l, *cp = w + p->k, *t = cp + 1, *t2 = cp + 2;
	int32_t a0, gamma1 = (int32_t)1 << p->gamma1_bits;
	unsigned int i, j, n, hint;
	uint32_t reject;

	/* w = NTT^-1(A^ o NTT(y)) */

	for (j = 0; j < p->l; j++) {
		poly_mask(ws, &y[j], p, rhopp, (uint16_t)(kappa + j));
		poly_ntt(&y[j]);
	}

	for (i = 0; i < p->k; i++) {
		poly_zero(&w[i]);
		for (j = 0; j < p->l; j++) {
			poly_uniform(t, sk, (uint8_t)j, (uint8_t)i);
			poly_pointwise_acc(&w[i], t, &y[j]);
		}
		poly_reduce(&w[i]);
		poly_invntt_tomont(&w[i]);
		poly_caddq(&w[i]);
	}

	/* c~ = H(mu || w1Encode(HighBits(w)), lambda / 4), c = SampleInBall */

	lws_keccak_init(&ws->h, LWS_KECCAK_RATE_SHAKE256,
			LWS_KECCAK_DSEP_SHAKE);
	lws_keccak_absorb(&ws->h, mu, MLDSA_CRH_BYTES);
	for (i = 0; i < p->k; i++)
		absorb_w1(ws, p, &w[i], t, NULL, i, NULL);
	lws_keccak_finalize(&ws->h);
	lws_keccak_squeeze(&ws->h, sig, p->ctilde);

	poly_challenge(cp, p, sig);
	poly_ntt(cp);

	/* z = y + cs1, the mask taken again in place of NTT(y) */

	reject = 0;
	for (j = 0; j < p->l; j++) {
		poly_unpack(t, s1p + eta_bytes(p) * j, eta_bits(p), p->eta);
		poly_ntt(t);
		poly_pointwise(t, cp, t);
		poly_invntt_tomont(t);

		poly_mask(ws, &y[j], p, rhopp, (uint16_t)(kappa + j));
		poly_add(&y[j], t);
		poly_reduce(&y[j]);
		reject |= poly_chknorm(&y[j], gamma1 - p->beta);

		poly_pack(zp + z_bytes(p) * j, &y[j], p->gamma1_bits + 1u,
			  gamma1);
	}
	if (reject)
		return 1;

	/* r0 = LowBits(w - cs2), ct0 and the hints */

	memset(hp, 0, (size_t)p->omega + p->k);
	n = 0;

	for (i = 0; i < p->k; i++) {
		poly_unpack(t, s2p + eta_bytes(p) * i, eta_bits(p), p->eta);
		poly_ntt(t);
		poly_pointwise(t, cp, t);
		poly_invntt_tomont(t);

		for (j = 0; j < MLDSA_N; j++) {
			decompose(&a0, w[i].c[j], p->gamma2);
			t->c[j] = reduce32(a0 - t->c[j]);
		}
		reject |= poly_chknorm(t, p->gamma2 - p->beta);

		poly_unpack(t2, t0p + MLDSA_T0_BYTES * i, MLDSA_D,
			    1 << (MLDSA_D - 1));
		poly_ntt(t2);
		poly_pointwise(t2, cp, t2);
		poly_invntt_tomont(t2);
		poly_reduce(t2);
		reject |= poly_chknorm(t2, p->gamma2);

		if (reject)
			return 1;

		/* the hints, FIPS 204 Algorithm 20 HintBitPack */

		for (j = 0; j < MLDSA_N; j++) {
			hint = make_hint(t->c[j] + t2->c[j],
					 decompose(&a0, w[i].c[j], p->gamma2),
					 p->gamma2);
			if (!hint)
				continue;
			if (n == p->omega)
				return 1;
			hp[n++] = (uint8_t)j;
		}
		hp[p->omega + i] = (uint8_t)n;
	}

	return 0;
}

/* FIPS 204 Algorithm 7 ML-DSA.Sign_internal */
int
lws_mldsa_sign_derand(enum lws_genmldsa_alg alg, const uint8_t *sk,
		      const uint8_t *msg, size_t msg_len,
		      const uint8_t rnd[32], uint8_t *sig)
{
	const struct mldsa_params *p = mldsa_get_params(alg);
	uint8_t mu[MLDSA_CRH_BYTES], rhopp[MLDSA_CRH_BYTES];
	unsigned int tries, polys;
	struct mldsa_ws *ws;
	mldsa_poly *y;
	int n = -1;

	if (!p)
		return -1;

	polys = p->l + p->k + 3u;
	ws = ws_create(polys, &y);
	if (!ws)
		return -1;

	mldsa_mu(ws, sk + 2 * MLDSA_SEED_BYTES, msg, msg_len, mu);

	/* rho'' = H(K || rnd || mu, 64) */

	lws_keccak_init(&ws->h, LWS_KECCAK_RATE_SHAKE256,
			LWS_KECCAK_DSEP_SHAKE);
	lws_keccak_absorb(&ws->h, sk + MLDSA_SEED_BYTES, MLDSA_SEED_BYTES);
	lws_keccak_absorb(&ws->h, rnd, 32);
	lws_keccak_absorb(&ws->h, mu, sizeof(mu));
	lws_keccak_finalize(&ws->h);
	lws_keccak_squeeze(&ws->h, rhopp, sizeof(rhopp));

	for (tries = 0; tries < MLDSA_MAX_TRIES; tries++)
		if (!sign_try(ws, y, p, sk, mu, rhopp,
			      (uint16_t)(tries * p->l), sig)) {
			n = 0;
			break;
		}

	ws_destroy(ws, polys);
	lws_explicit_bzero(mu, sizeof(mu));
	lws_explicit_bzero(rhopp, sizeof(rhopp));

	return n;
}

/* FIPS 204 Algorithm 8 ML-DSA.Verify_internal */
int
lws_mldsa_verify(enum lws_genmldsa_alg alg, const uint8_t *pk,
		 const uint8_t *msg, size_t msg_len, const uint8_t *sig)
{
	const struct mldsa_params *p = mldsa_get_params(alg);
	uint8_t tr[MLDSA_CRH_BYTES], mu[MLDSA_CRH_BYTES], c2[64];
	const uint8_t *zp, *hp;
	mldsa_poly *z, *cp, *acc, *t;
	unsigned int i, j, hi, polys;
	struct mldsa_ws *ws;
	int32_t gamma1;
	int n = 1;

	if (!p)
		return -1;

	zp = sig + p->ctilde;
	hp = zp + z_bytes(p) * p->l;
	gamma1 = (int32_t)1 << p->gamma1_bits;

	if (hints_check(p, hp))
		return 1;

	polys = p->l + 3u;
	ws = ws_create(polys, &z);
	if (!ws)
		return -1;
	cp = z + p->l;
	acc = cp + 1;
	t = cp + 2;

	/* z from the signature, ||z||inf < gamma1 - beta */

	for (j = 0; j < p->l; j++) {
		poly_unpack(&z[j], zp + z_bytes(p) * j, p->gamma1_bits + 1u,
			    gamma1);
		if (poly_chknorm(&z[j], gamma1 - p->beta))
			goto bail;
		poly_ntt(&z[j]);
	}

	/* tr = H(pk, 64), mu, c = SampleInBall(c~) */

	lws_shake256(tr, sizeof(tr), pk, pk_len(p));
	mldsa_mu(ws, tr, msg, msg_len, mu);

	poly_challenge(cp, p, sig);
	poly_ntt(cp);

	/*
	 * w'Approx = NTT^-1(A^ o NTT(z) - NTT(c) o NTT(t1 * 2^d)), and
	 * c~' = H(mu || w1Encode(UseHint(h, w'Approx)), lambda / 4)
	 */

	lws_keccak_init(&ws->h, LWS_KECCAK_RATE_SHAKE256,
			LWS_KECCAK_DSEP_SHAKE);
	lws_keccak_absorb(&ws->h, mu, sizeof(mu));

	for (i = 0, hi = 0; i < p->k; i++) {
		poly_zero(acc);
		for (j = 0; j < p->l; j++) {
			poly_uniform(t, pk, (uint8_t)j, (uint8_t)i);
			poly_pointwise_acc(acc, t, &z[j]);
		}

		poly_unpack(t, pk + MLDSA_SEED_BYTES + MLDSA_T1_BYTES * i, 10,
			    0);
		for (j = 0; j < MLDSA_N; j++)
			t->c[j] <<= MLDSA_D;
		poly_ntt(t);
		poly_pointwise(t, cp, t);

		poly_sub(acc, t);
		poly_reduce(acc);
		poly_invntt_tomont(acc);
		poly_caddq(acc);

		absorb_w1(ws, p, acc, t, hp, i, &hi);
	}

	lws_keccak_finalize(&ws->h);
	lws_keccak_squeeze(&ws->h, c2, p->ctilde);

	/* everything here is public, so it may be compared any way */
	n = !!memcmp(c2, sig, p->ctilde);

bail:
	ws_destroy(ws, polys);

	return n;
}
