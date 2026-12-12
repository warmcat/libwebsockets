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
 * lws_genmldsa: the backend-independent part.
 *
 * Everything coming in is checked here, the same way whatever the backend,
 * before it reaches the backend's ML-DSA or the lws one.  The ctx then uses
 * the backend's ML-DSA if there is one that works, or else keeps its own
 * copies of the keys for the lws implementation.
 */

#include "private-lib-core.h"
#include "private-genmldsa.h"

static const struct lws_genmldsa_info genmldsa_info[] = {
	{ "ML-DSA-44", 1312, 2420 },
	{ "ML-DSA-65", 1952, 3309 },
	{ "ML-DSA-87", 2592, 4627 },
};

int
lws_genmldsa_alg_from_name(const char *name, size_t len)
{
	unsigned int n;

	for (n = 0; n < LWS_ARRAY_SIZE(genmldsa_info); n++)
		if (len == strlen(genmldsa_info[n].name) &&
		    !strncmp(name, genmldsa_info[n].name, len))
			return (int)n;

	return -1;
}

const struct lws_genmldsa_info *
lws_genmldsa_info(enum lws_genmldsa_alg alg)
{
	if ((unsigned int)alg >= LWS_ARRAY_SIZE(genmldsa_info))
		return NULL;

	return &genmldsa_info[alg];
}

int
lws_genmldsa_create(struct lws_genmldsa_ctx *ctx, struct lws_context *context,
		    enum lws_genmldsa_alg alg)
{
	/* the caller must hand us a zeroed ctx; a still-live ctx is a misuse */
	if (ctx->created_mark == LWS_GENMLDSA_CTX_CREATED_MARK)
		return -1;

	if (!lws_genmldsa_info(alg))
		return -1;

	memset(ctx, 0, sizeof(*ctx));
	ctx->context = context;
	ctx->alg = alg;
	ctx->created_mark = LWS_GENMLDSA_CTX_CREATED_MARK;

	return 0;
}

/* drop any key the ctx has, so a new one can be applied */
static void
genmldsa_drop_key(struct lws_genmldsa_ctx *ctx)
{
	const struct lws_genmldsa_info *info = lws_genmldsa_info(ctx->alg);

#if defined(LWS_GENMLDSA_HAVE_BACKEND)
	if (ctx->engine)
		lws_genmldsa_backend_destroy(ctx);
#endif
	ctx->engine = NULL;

	if (ctx->pk) {
		lws_explicit_bzero(ctx->pk, info->pk_len);
		lws_free_set_NULL(ctx->pk);
	}
	if (ctx->sk) {
		lws_explicit_bzero(ctx->sk, lws_mldsa_sk_len(ctx->alg));
		lws_free_set_NULL(ctx->sk);
	}
}

/*
 * Applies a key that has passed its checks: exactly one of seed or pk.  If
 * pk_out is given, it is filled with the public key.
 */
static int
genmldsa_apply(struct lws_genmldsa_ctx *ctx, const uint8_t *seed,
	       const uint8_t *pk, uint8_t *pk_out)
{
	const struct lws_genmldsa_info *info = lws_genmldsa_info(ctx->alg);

	genmldsa_drop_key(ctx);

#if defined(LWS_GENMLDSA_HAVE_BACKEND)
	{
		int n = lws_genmldsa_backend_set_key(ctx, seed, pk, pk_out);

		/* 1 means the backend can't do it, so we do it ourselves */
		if (n <= 0)
			return n;
	}
#endif

	ctx->pk = lws_malloc(info->pk_len, "genmldsa");
	if (!ctx->pk)
		goto bail;

	if (seed) {
		/* the private key is kept expanded, ready to sign with */
		ctx->sk = lws_malloc(lws_mldsa_sk_len(ctx->alg), "genmldsa");
		if (!ctx->sk ||
		    lws_mldsa_keypair_derand(ctx->alg, seed, ctx->pk, ctx->sk))
			goto bail;
	} else
		memcpy(ctx->pk, pk, info->pk_len);

	if (pk_out)
		memcpy(pk_out, ctx->pk, info->pk_len);

	return 0;

bail:
	genmldsa_drop_key(ctx);

	return -1;
}

int
lws_genmldsa_new_keypair(struct lws_genmldsa_ctx *ctx, const uint8_t *seed,
			 struct lws_gencrypto_keyelem *el)
{
	const struct lws_genmldsa_info *info;
	uint8_t s[LWS_GENMLDSA_SEED_LEN];
	int n = -1;

	if (ctx->created_mark != LWS_GENMLDSA_CTX_CREATED_MARK)
		return -1;
	info = lws_genmldsa_info(ctx->alg);

	if (seed)
		memcpy(s, seed, sizeof(s));
	else
		if (lws_get_random(ctx->context, s, sizeof(s)) != sizeof(s))
			goto bail;

	if (!el) {
		n = genmldsa_apply(ctx, s, NULL, NULL);
		goto bail;
	}

	el[LWS_GENCRYPTO_MLDSA_KEYEL_PK].buf =
				lws_malloc(info->pk_len, "genmldsa");
	el[LWS_GENCRYPTO_MLDSA_KEYEL_SEED].buf =
				lws_malloc(sizeof(s), "genmldsa");
	if (!el[LWS_GENCRYPTO_MLDSA_KEYEL_PK].buf ||
	    !el[LWS_GENCRYPTO_MLDSA_KEYEL_SEED].buf)
		goto bail_el;

	el[LWS_GENCRYPTO_MLDSA_KEYEL_PK].len = info->pk_len;
	el[LWS_GENCRYPTO_MLDSA_KEYEL_SEED].len = sizeof(s);
	memcpy(el[LWS_GENCRYPTO_MLDSA_KEYEL_SEED].buf, s, sizeof(s));

	n = genmldsa_apply(ctx, s, NULL, el[LWS_GENCRYPTO_MLDSA_KEYEL_PK].buf);
	if (!n)
		goto bail;

bail_el:
	lws_genmldsa_destroy_elements(el);
	n = -1;

bail:
	lws_explicit_bzero(s, sizeof(s));

	return n;
}

int
lws_genmldsa_set_key(struct lws_genmldsa_ctx *ctx,
		     const struct lws_gencrypto_keyelem *el)
{
	const struct lws_gencrypto_keyelem *e, *pk;
	const struct lws_genmldsa_info *info;
	uint8_t *mine;
	int n;

	if (ctx->created_mark != LWS_GENMLDSA_CTX_CREATED_MARK || !el)
		return -1;
	info = lws_genmldsa_info(ctx->alg);

	pk = &el[LWS_GENCRYPTO_MLDSA_KEYEL_PK];
	if (pk->buf && pk->len && pk->len != info->pk_len)
		return -1;

	e = &el[LWS_GENCRYPTO_MLDSA_KEYEL_SEED];
	if (e->buf && e->len) {
		if (e->len != LWS_GENMLDSA_SEED_LEN)
			return -1;

		if (!pk->buf || !pk->len)
			return genmldsa_apply(ctx, e->buf, NULL, NULL);

		/* a public key given alongside must be the seed's own */

		mine = lws_malloc(info->pk_len, "genmldsa");
		if (!mine)
			return -1;

		n = genmldsa_apply(ctx, e->buf, NULL, mine);
		if (!n && memcmp(mine, pk->buf, info->pk_len)) {
			genmldsa_drop_key(ctx);
			n = -1;
		}
		lws_free(mine);

		return n;
	}

	if (pk->buf && pk->len)
		return genmldsa_apply(ctx, NULL, pk->buf, NULL);

	return -1;
}

int
lws_genmldsa_sign(struct lws_genmldsa_ctx *ctx, const uint8_t *msg,
		  size_t msg_len, uint8_t *sig, size_t sig_max)
{
	const struct lws_genmldsa_info *info;
	uint8_t rnd[32];
	int n;

	if (ctx->created_mark != LWS_GENMLDSA_CTX_CREATED_MARK ||
	    (!msg && msg_len) || !sig)
		return -1;
	info = lws_genmldsa_info(ctx->alg);

	if (sig_max < info->sig_len)
		return -1;

#if defined(LWS_GENMLDSA_HAVE_BACKEND)
	if (ctx->engine)
		return lws_genmldsa_backend_sign(ctx, msg, msg_len, sig);
#endif

	if (!ctx->sk)
		return -1;

	/* FIPS 204's hedged signing: fresh randomness each time */

	if (lws_get_random(ctx->context, rnd, sizeof(rnd)) != sizeof(rnd))
		return -1;

	n = lws_mldsa_sign_derand(ctx->alg, ctx->sk, msg, msg_len, rnd, sig);
	lws_explicit_bzero(rnd, sizeof(rnd));

	return n;
}

int
lws_genmldsa_verify(struct lws_genmldsa_ctx *ctx, const uint8_t *msg,
		    size_t msg_len, const uint8_t *sig, size_t sig_len)
{
	const struct lws_genmldsa_info *info;

	if (ctx->created_mark != LWS_GENMLDSA_CTX_CREATED_MARK ||
	    (!msg && msg_len) || !sig)
		return -1;
	info = lws_genmldsa_info(ctx->alg);

	if (sig_len != info->sig_len)
		return -1;

#if defined(LWS_GENMLDSA_HAVE_BACKEND)
	if (ctx->engine)
		return lws_genmldsa_backend_verify(ctx, msg, msg_len, sig);
#endif

	if (!ctx->pk)
		return -1;

	return lws_mldsa_verify(ctx->alg, ctx->pk, msg, msg_len, sig);
}

void
lws_genmldsa_destroy(struct lws_genmldsa_ctx *ctx)
{
	if (ctx->created_mark != LWS_GENMLDSA_CTX_CREATED_MARK)
		return;

	genmldsa_drop_key(ctx);
	memset(ctx, 0, sizeof(*ctx));
}

void
lws_genmldsa_destroy_elements(struct lws_gencrypto_keyelem *el)
{
	int n;

	for (n = 0; n < LWS_GENCRYPTO_MLDSA_KEYEL_COUNT; n++) {
		if (el[n].buf) {
			lws_explicit_bzero(el[n].buf, el[n].len);
			lws_free_set_NULL(el[n].buf);
		}
		el[n].len = 0;
	}
}
