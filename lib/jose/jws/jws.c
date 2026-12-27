/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2019 Andy Green <andy@warmcat.com>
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
 */

#include "private-lib-core.h"
#include "private-lib-jose-jws.h"

/*
 * Currently only support flattened or compact (implicitly single signature)
 */

static const char * const jws_json[] = {
	"protected", /* base64u */
	"header", /* JSON */
	"payload", /* base64u payload */
	"signature", /* base64u signature */

	//"signatures[].protected",
	//"signatures[].header",
	//"signatures[].signature"
};

enum lws_jws_json_tok {
	LJWSJT_PROTECTED,
	LJWSJT_HEADER,
	LJWSJT_PAYLOAD,
	LJWSJT_SIGNATURE,

	// LJWSJT_SIGNATURES_PROTECTED,
	// LJWSJT_SIGNATURES_HEADER,
	// LJWSJT_SIGNATURES_SIGNATURE,
};

/* parse a JWS complete or flattened JSON object */

struct jws_cb_args {
	struct lws_jws *jws;

	char *temp;
	int *temp_len;
};

static signed char
lws_jws_json_cb(struct lejp_ctx *ctx, char reason)
{
	struct jws_cb_args *args = (struct jws_cb_args *)ctx->user;
	int n, m;

	/*
	 * LEJPCB_VAL_STR_START is not flagged as a value callback but we need
	 * it, to know when a new string value begins for one of our elements
	 */
	if ((!(reason & LEJP_FLAG_CB_IS_VALUE) &&
	     reason != LEJPCB_VAL_STR_START) || !ctx->path_match)
		return 0;

	switch (ctx->path_match - 1) {

	/* strings */

	case LJWSJT_PROTECTED:  /* base64u: JOSE: must contain 'alg' */
		m = LJWS_JOSE;
		goto append_string;
	case LJWSJT_PAYLOAD:	/* base64u */
		m = LJWS_PYLD;
		goto append_string;
	case LJWSJT_SIGNATURE:  /* base64u */
		m = LJWS_SIG;
		goto append_string;

	case LJWSJT_HEADER:	/* unprotected freeform JSON */
		break;

	default:
		return -1;
	}

	return 0;

append_string:

	if (*args->temp_len < ctx->npos) {
		lwsl_err("%s: out of parsing space\n", __func__);
		return -1;
	}

	/*
	 * We keep both b64u and decoded in temp mapped using map / map_b64,
	 * the jws signature is actually over the b64 content not the plaintext,
	 * and we can't do it until we see the protected alg.
	 */

	if (reason == LEJPCB_VAL_STR_START) {
		/*
		 * A second value for the same element would have its b64 run
		 * together with the first one's, which is not contiguous in
		 * temp any more (the first decode sits in between): refuse
		 * duplicate elements rather than sign-check a mixture
		 */
		if (args->jws->map_b64.buf[m]) {
			lwsl_err("%s: duplicate element %d\n", __func__, m);
			return -1;
		}
		args->jws->map_b64.buf[m] = args->temp;
		args->jws->map_b64.len[m] = 0;

		return 0;
	}

	if (!args->jws->map_b64.buf[m]) {
		args->jws->map_b64.buf[m] = args->temp;
		args->jws->map_b64.len[m] = 0;
	}

	memcpy(args->temp, ctx->buf, ctx->npos);
	args->temp += ctx->npos;
	*args->temp_len -= ctx->npos;
	args->jws->map_b64.len[m] += ctx->npos;

	if (reason == LEJPCB_VAL_STR_END) {
		n = lws_b64_decode_string_len_url_strict(
			(const char *)args->jws->map_b64.buf[m],
			(int)args->jws->map_b64.len[m],
			(char *)args->temp, *args->temp_len);
		if (n < 0) {
			lwsl_err("%s: b64 decode failed: in len %d, m %d\n", __func__, (int)args->jws->map_b64.len[m], m);
			return -1;
		}

		/*
		 * Only point the decoded map at temp once the decode has
		 * succeeded, so a failed decode can't leave an element with a
		 * pointer near the end of temp and a stale length from an
		 * earlier value, which lws_jws_destroy() would then scrub
		 * past the end of the caller's buffer
		 */
		args->jws->map.buf[m] = args->temp;
		args->jws->map.len[m] = (unsigned int)n;
		args->temp += n;
		*args->temp_len -= n;
	}

	return 0;
}

static int
lws_jws_json_parse(struct lws_jws *jws, const uint8_t *buf, int len,
		   char *temp, int *temp_len)
{
	struct jws_cb_args args;
	struct lejp_ctx jctx;
	int m = 0;

	args.jws = jws;
	args.temp = temp;
	args.temp_len = temp_len;

	lejp_construct(&jctx, lws_jws_json_cb, &args, jws_json,
		       LWS_ARRAY_SIZE(jws_json));

	m = lejp_parse(&jctx, (uint8_t *)buf, len);
	lejp_destruct(&jctx);
	if (m < 0) {
		lwsl_notice("%s: parse returned %d\n", __func__, m);
		return -1;
	}

	return 0;
}

void
lws_jws_init(struct lws_jws *jws, struct lws_jwk *jwk,
	     struct lws_context *context)
{
	memset(jws, 0, sizeof(*jws));
	jws->context = context;
	jws->jwk = jwk;
}

static void
lws_jws_map_bzero(struct lws_jws_map *map)
{
	int n;

	/* no need to scrub first jose header element (it can be canned then) */

	for (n = 1; n < LWS_JWS_MAX_COMPACT_BLOCKS; n++)
		if (map->buf[n])
			lws_explicit_bzero((void *)map->buf[n], map->len[n]);
}

void
lws_jws_destroy(struct lws_jws *jws)
{
	lws_jws_map_bzero(&jws->map);
	jws->jwk = NULL;
}

/*
 * An element takes actual_alloc bytes of temp (len if 0), and its content,
 * len bytes, must fit in that.  *temp_len is the caller's int: a negative
 * one has no room at all, rather than a huge amount once it's a size_t
 */

static int
lws_jws_element_room(const int *temp_len, size_t len, size_t *actual_alloc)
{
	if (!*actual_alloc)
		*actual_alloc = len;

	if (*temp_len < 0 || *actual_alloc < len ||
	    *actual_alloc > (size_t)*temp_len)
		return -1;

	return 0;
}

int
lws_jws_dup_element(struct lws_jws_map *map, int idx, char *temp, int *temp_len,
		    const void *in, size_t in_len, size_t actual_alloc)
{
	if (lws_jws_element_room(temp_len, in_len, &actual_alloc))
		return -1;

	memcpy(temp, in, in_len);

	map->len[idx] = (uint32_t)in_len;
	map->buf[idx] = temp;

	*temp_len -= (int)actual_alloc;

	return 0;
}

int
lws_jws_encode_b64_element(struct lws_jws_map *map, int idx,
			   char *temp, int *temp_len, const void *in,
			   size_t in_len)
{
	int n;

	if (*temp_len < lws_base64_size((int)in_len))
		return -1;

	n = lws_jws_base64_enc(in, in_len, temp, (size_t)*temp_len);
	if (n < 0)
		return -1;

	map->len[idx] = (unsigned int)n;
	map->buf[idx] = temp;

	*temp_len -= n;

	return 0;
}

int
lws_jws_randomize_element(struct lws_context *context, struct lws_jws_map *map,
			  int idx, char *temp, int *temp_len, size_t random_len,
			  size_t actual_alloc)
{
	if (lws_jws_element_room(temp_len, random_len, &actual_alloc))
		return -1;

	map->len[idx] = (uint32_t)random_len;
	map->buf[idx] = temp;

	if (lws_get_random(context, temp, random_len) != random_len) {
		lwsl_err("Problem getting random\n");
		return -1;
	}

	*temp_len -= (int)actual_alloc;

	return 0;
}

int
lws_jws_alloc_element(struct lws_jws_map *map, int idx, char *temp,
		      int *temp_len, size_t len, size_t actual_alloc)
{
	if (lws_jws_element_room(temp_len, len, &actual_alloc))
		return -1;

	map->len[idx] = (uint32_t)len;
	map->buf[idx] = temp;
	*temp_len -= (int)actual_alloc;

	return 0;
}

int
lws_jws_base64_enc(const char *in, size_t in_len, char *out, size_t out_max)
{
	int n;

	n = lws_b64_encode_string_url(in, (int)in_len, out, (int)out_max - 1);
	if (n < 0) {
		lwsl_notice("%s: in len %d too large for %d out buf\n",
				__func__, (int)in_len, (int)out_max);
		return n; /* too large for output buffer */
	}

	/* trim the terminal = */
	while (n && out[n - 1] == '=')
		n--;

	out[n] = '\0';

	return n;
}

int
lws_jws_b64_compact_map(const char *in, int len, struct lws_jws_map *map)
{
	int me = 0;

	memset(map, 0, sizeof(*map));

	map->buf[me] = (char *)in;
	map->len[me] = 0;

	while (len--) {
		if (*in++ == '.') {
			if (++me == LWS_JWS_MAX_COMPACT_BLOCKS)
				return -1;
			map->buf[me] = (char *)in;
			map->len[me] = 0;
			continue;
		}
		map->len[me]++;
	}

	return me + 1;
}

/* b64 in, map contains decoded elements, if non-NULL,
 * map_b64 set to b64 elements
 */

int
lws_jws_compact_decode(const char *in, int len, struct lws_jws_map *map,
		       struct lws_jws_map *map_b64, char *out,
		       int *out_len)
{
	int blocks, n, m = 0;

	if (!map_b64)
		map_b64 = map;

	memset(map_b64, 0, sizeof(*map_b64));
	memset(map, 0, sizeof(*map));

	blocks = lws_jws_b64_compact_map(in, len, map_b64);

	if (blocks > LWS_JWS_MAX_COMPACT_BLOCKS)
		return -1;

	while (m < blocks) {
		if ((int)map_b64->len[m]) {
			/*
			 * RFC7515 2: each part is base64url without padding,
			 * whitespace or anything else.  The general decoder
			 * takes all of those and ignores unused trailing bits,
			 * so one signed token had many spellings, eg, three
			 * other last characters for an HS256 signature: a
			 * token revoked by its text came back as another.
			 */
			n = lws_b64_decode_string_len_url_strict(
					map_b64->buf[m], (int)map_b64->len[m],
					out, *out_len);
			if (n < 0) {
				lwsl_err("%s: b64 decode failed len %d\n",
							__func__, (int)map_b64->len[m]);
				return -1;
			}
			/* replace the map entry with the decoded content */
			if (n)
				map->buf[m] = out;
			else
				map->buf[m] = NULL;
			map->len[m++] = (unsigned int)n;
			out += n;
			*out_len -= n;
		} else
			m++;

		if (*out_len < 1)
			return -1;
	}

	return blocks;
}

static int
lws_jws_compact_decode_map(struct lws_jws_map *map_b64, struct lws_jws_map *map,
			   char *out, int *out_len)
{
	int blocks = 0, n, dec;

	memset(map, 0, sizeof(*map));

	for (n = 0; n < LWS_JWS_MAX_COMPACT_BLOCKS; n++) {
		if ((int)map_b64->len[n]) {
			dec = lws_b64_decode_string_len_url_strict(
							map_b64->buf[n],
							(int)map_b64->len[n],
							out, *out_len);
			if (dec < 0) {
				lwsl_err("%s: b64 decode failed len %d\n",
						__func__, (int)map_b64->len[n]);

				return -1;
			}
			/* replace the map entry with the decoded content */
			if (dec)
				map->buf[n] = out;
			else
				map->buf[n] = NULL;
			map->len[n] = (unsigned int)dec;
			out += dec;
			*out_len -= dec;
			blocks = n + 1;
		}

		if (*out_len < 1)
			return -1;
	}

	return blocks;
}

int
lws_jws_encode_section(const char *in, size_t in_len, int first, char **p,
		       char *end)
{
	int n, len = lws_ptr_diff(end, (*p)) - 1;
	char *p_entry = *p;

	if (len < 3)
		return -1;

	if (!first)
		*(*p)++ = '.';

	n = lws_jws_base64_enc(in, in_len, *p, (unsigned int)len - 1);
	if (n < 0)
		return -1;

	*p += n;

	return lws_ptr_diff((*p), p_entry);
}

int
lws_jws_compact_encode(struct lws_jws_map *map_b64, /* b64-encoded */
		       const struct lws_jws_map *map,	/* non-b64 */
		       char *buf, int *len)
{
	int n, m;

	/*
	 * Slots with no plaintext block stay NULL / 0... the caller (eg,
	 * lws_jws_sig_confirm_compact()) hands us an automatic map_b64, so
	 * every slot must be written here or it verifies against stack junk
	 */

	memset(map_b64, 0, sizeof(*map_b64));

	for (n = 0; n < LWS_JWS_MAX_COMPACT_BLOCKS; n++) {
		if (!map->buf[n])
			continue;

		if (*len < 1)
			return -1;

		m = lws_jws_base64_enc(map->buf[n], map->len[n], buf,
				       (size_t)*len);
		if (m < 0)
			return -1;

		map_b64->buf[n] = buf;
		map_b64->len[n] = (uint32_t)m;

		buf += m;
		*len -= m;
		if (*len < 1)
			return -1;
	}

	return 0;
}

/*
 * This takes both a base64 -encoded map and a plaintext map.
 *
 * JWS demands base-64 encoded elements for hash computation and at least for
 * the JOSE header and signature, decoded versions too.
 */

/*
 * RFC9964 ML-DSA over the JWS Signing Input, b64(hdr) "." b64(payload).
 *
 * The key must be kty AKP with the JWS's own alg.  With sig_out, signs into
 * it (which must hold the alg's sig_len) and returns the length; otherwise
 * verifies sig_in, returning 0 if it is good.  -1 for any problem.
 */
static int
lws_jws_mldsa(struct lws_context *context, const struct lws_jose_jwe_alg *alg,
	      struct lws_jwk *jwk, const struct lws_jws_map *map_b64,
	      const uint8_t *sig_in, size_t sig_in_len, uint8_t *sig_out)
{
	struct lws_gencrypto_keyelem el[LWS_GENCRYPTO_MLDSA_KEYEL_COUNT];
	const struct lws_genmldsa_info *info;
	struct lws_genmldsa_ctx ctx;
	size_t in_len;
	uint8_t *in;
	int a, n = -1;

	a = lws_genmldsa_alg_from_name(alg->alg, strlen(alg->alg));
	if (a < 0 || jwk->kty != LWS_GENCRYPTO_KTY_AKP ||
	    !jwk->meta[JWK_META_ALG].buf ||
	    lws_genmldsa_alg_from_name(
			(const char *)jwk->meta[JWK_META_ALG].buf,
			jwk->meta[JWK_META_ALG].len) != a) {
		lwsl_notice("%s: key is not AKP for %s\n", __func__, alg->alg);

		return -1;
	}
	info = lws_genmldsa_info((enum lws_genmldsa_alg)a);

	/* verifying needs only the public key, so skip deriving it again */

	el[LWS_GENCRYPTO_MLDSA_KEYEL_PK] = jwk->e[LWS_GENCRYPTO_MLDSA_KEYEL_PK];
	el[LWS_GENCRYPTO_MLDSA_KEYEL_SEED].buf = NULL;
	el[LWS_GENCRYPTO_MLDSA_KEYEL_SEED].len = 0;
	if (sig_out)
		el[LWS_GENCRYPTO_MLDSA_KEYEL_SEED] =
				jwk->e[LWS_GENCRYPTO_MLDSA_KEYEL_SEED];

	in_len = map_b64->len[LJWS_JOSE] + 1 + map_b64->len[LJWS_PYLD];
	in = lws_malloc(in_len, "jws mldsa in");
	if (!in)
		return -1;

	memcpy(in, map_b64->buf[LJWS_JOSE], map_b64->len[LJWS_JOSE]);
	in[map_b64->len[LJWS_JOSE]] = '.';
	memcpy(in + map_b64->len[LJWS_JOSE] + 1, map_b64->buf[LJWS_PYLD],
	       map_b64->len[LJWS_PYLD]);

	memset(&ctx, 0, sizeof(ctx));
	if (lws_genmldsa_create(&ctx, context, (enum lws_genmldsa_alg)a))
		goto bail;

	if (lws_genmldsa_set_key(&ctx, el)) {
		lwsl_notice("%s: key import fail\n", __func__);
		goto bail1;
	}

	if (sig_out) {
		if (!lws_genmldsa_sign(&ctx, in, in_len, sig_out,
				       info->sig_len))
			n = info->sig_len;
	} else
		if (!lws_genmldsa_verify(&ctx, in, in_len, sig_in, sig_in_len))
			n = 0;

bail1:
	lws_genmldsa_destroy(&ctx);
bail:
	lws_free(in);

	return n;
}

int
lws_jws_sig_confirm(struct lws_jws_map *map_b64, struct lws_jws_map *map,
		    struct lws_jwk *jwk, struct lws_context *context)
{
	enum enum_genrsa_mode padding = LGRSAM_PKCS1_1_5;
	int n, h_len, b = 3, temp_len, ret = -1;
	uint8_t digest[LWS_GENHASH_LARGEST];
	struct lws_genhash_ctx hash_ctx;
	struct lws_genec_ctx ecdsactx;
	struct lws_genrsa_ctx rsactx;
	struct lws_genhmac_ctx ctx;
	struct lws_jose *jose;
	char *temp;

	/*
	 * The parsed JOSE header members are stored in temp, none of them can
	 * be longer than the header JSON they came from.  Together with the
	 * struct lws_jose, it's too much for the stack of small targets, so
	 * they are allocated together on the heap, sized for this header.
	 */

	if (map->len[LJWS_JOSE] >= INT_MAX)
		return -1;

	temp_len = (int)map->len[LJWS_JOSE] + 1;
	jose = lws_malloc(sizeof(*jose) + (size_t)temp_len, __func__);
	if (!jose)
		return -1;
	temp = (char *)&jose[1];

	memset(&ecdsactx, 0, sizeof(ecdsactx));
	memset(&rsactx, 0, sizeof(rsactx));
	lws_jose_init(jose);

	/*
	 * only valid if no signature or key... an empty b64 signature block
	 * still has a non-NULL buf (it points just after the '.'), so the
	 * length has to be considered too
	 */
	if ((!map_b64->buf[LJWS_SIG] || !map_b64->len[LJWS_SIG]) &&
	    !map->buf[LJWS_UHDR])
		b = 2;

	if (lws_jws_parse_jose(jose, map->buf[LJWS_JOSE], (int)map->len[LJWS_JOSE],
			       temp, &temp_len) < 0 || !jose->alg) {
		lwsl_notice("%s: parse failed\n", __func__);
		goto bail;
	}

	if (!strcmp(jose->alg->alg, "none")) {
		/*
		 * For security reasons, we do not allow "none" in sig_confirm.
		 * If an application explicitly wants to accept unsigned tokens,
		 * it should not be calling a signature confirmation API.
		 */
		goto bail;
	}

	/* all other have 3 blocks: jose.payload.sig */
	if (b != 3 || !jwk) {
		lwsl_notice("%s: %d blocks\n", __func__, b);
		goto bail;
	}

	/*
	 * A compact JWS whose signature block is empty (eg, a trailing '.')
	 * decodes to a NULL map entry with len 0... every alg below hands the
	 * signature element to a comparison or a backend verify, so refuse it
	 * here rather than have each of them dereference NULL
	 */

	if (!map->buf[LJWS_SIG] || !map->len[LJWS_SIG]) {
		lwsl_notice("%s: no signature\n", __func__);
		goto bail;
	}

	switch (jose->alg->algtype_signing) {
	case LWS_JOSE_ENCTYPE_RSASSA_PKCS1_PSS:
	case LWS_JOSE_ENCTYPE_RSASSA_PKCS1_OAEP:
		padding = LGRSAM_PKCS1_OAEP_PSS;
		/* fallthru */
	case LWS_JOSE_ENCTYPE_RSASSA_PKCS1_1_5:

		/* RSASSA-PKCS1-v1_5 or OAEP using SHA-256/384/512 */

		if (jwk->kty != LWS_GENCRYPTO_KTY_RSA)
			goto bail;

		/* 6(RSA): compute the hash of the payload into "digest" */

		if (lws_genhash_init(&hash_ctx, jose->alg->hash_type))
			goto bail;

		/*
		 * JWS Signing Input value:
		 *
		 * BASE64URL(UTF8(JWS Protected Header)) || '.' ||
		 * 	BASE64URL(JWS Payload)
		 */

		if (lws_genhash_update(&hash_ctx, map_b64->buf[LJWS_JOSE],
						  map_b64->len[LJWS_JOSE]) ||
		    lws_genhash_update(&hash_ctx, ".", 1) ||
		    lws_genhash_update(&hash_ctx, map_b64->buf[LJWS_PYLD],
						  map_b64->len[LJWS_PYLD]) ||
		    lws_genhash_destroy(&hash_ctx, digest)) {
			lws_genhash_destroy(&hash_ctx, NULL);

			goto bail;
		}
		// h_len = lws_genhash_size(jose->alg->hash_type);

		if (lws_genrsa_create(&rsactx, jwk->e, context, padding,
				LWS_GENHASH_TYPE_UNKNOWN)) {
			lwsl_notice("%s: lws_genrsa_public_decrypt_create\n",
				    __func__);
			goto bail;
		}

		n = lws_genrsa_hash_sig_verify(&rsactx, digest,
					       jose->alg->hash_type,
					       (uint8_t *)map->buf[LJWS_SIG],
					       map->len[LJWS_SIG]);

		lws_genrsa_destroy(&rsactx);
		if (n < 0) {
			lwsl_notice("%s: decrypt fail\n", __func__);
			goto bail;
		}

		break;

	case LWS_JOSE_ENCTYPE_NONE: /* HSxxx */

		/* SHA256/384/512 HMAC */

		if (jwk->kty != LWS_GENCRYPTO_KTY_OCT)
			goto bail;

		h_len = (int)lws_genhmac_size(jose->alg->hmac_type);

		/*
		 * The HMAC comparison below is over h_len bytes of the
		 * signature element... require it to actually be that long,
		 * or a short signature would be read past its end
		 */

		if ((int)map->len[LJWS_SIG] != h_len) {
			lwsl_notice("%s: sig len %u, expected %d\n", __func__,
				    (unsigned int)map->len[LJWS_SIG], h_len);
			goto bail;
		}

		/* 6) compute HMAC over payload */

		if (lws_genhmac_init(&ctx, jose->alg->hmac_type,
				     jwk->e[LWS_GENCRYPTO_OCT_KEYEL_K].buf,
				     jwk->e[LWS_GENCRYPTO_OCT_KEYEL_K].len))
			goto bail;

		/*
		 * JWS Signing Input value:
		 *
		 * BASE64URL(UTF8(JWS Protected Header)) || '.' ||
		 *   BASE64URL(JWS Payload)
		 */

		if (lws_genhmac_update(&ctx, map_b64->buf[LJWS_JOSE],
					     map_b64->len[LJWS_JOSE]) ||
		    lws_genhmac_update(&ctx, ".", 1) ||
		    lws_genhmac_update(&ctx, map_b64->buf[LJWS_PYLD],
					     map_b64->len[LJWS_PYLD]) ||
		    lws_genhmac_destroy(&ctx, digest)) {
			lws_genhmac_destroy(&ctx, NULL);

			goto bail;
		}

		/* 7) Compare the computed and decoded hashes */

		if (lws_timingsafe_bcmp(digest, map->buf[LJWS_SIG],
					(uint32_t)h_len)) {
			lwsl_notice("digest mismatch\n");

			goto bail;
		}

		break;

	case LWS_JOSE_ENCTYPE_MLDSA:
		if (lws_jws_mldsa(context, jose->alg, jwk, map_b64,
				  (const uint8_t *)map->buf[LJWS_SIG],
				  map->len[LJWS_SIG], NULL)) {
			lwsl_notice("%s: verify fail\n", __func__);
			goto bail;
		}
		break;

	case LWS_JOSE_ENCTYPE_EDDSA:
	{
		uint8_t *in;
		size_t in_len;

		if (jwk->kty != LWS_GENCRYPTO_KTY_OKP)
			goto bail;

		if (!jwk->e[LWS_GENCRYPTO_OKP_KEYEL_CRV].buf)
			goto bail;

		if (lws_geneddsa_create(&ecdsactx, context, NULL)) {
			lwsl_notice("%s: lws_geneddsa_create\n", __func__);
			goto bail;
		}

		if (lws_geneddsa_set_key(&ecdsactx, jwk->e)) {
			lws_genec_destroy(&ecdsactx);
			lwsl_notice("%s: eddsa key import fail\n", __func__);
			goto bail;
		}

		in_len = map_b64->len[LJWS_JOSE] + 1 + map_b64->len[LJWS_PYLD];
		in = lws_malloc(in_len, "jws eddsa in");
		if (!in) {
			lws_genec_destroy(&ecdsactx);
			goto bail;
		}

		memcpy(in, map_b64->buf[LJWS_JOSE], map_b64->len[LJWS_JOSE]);
		in[map_b64->len[LJWS_JOSE]] = '.';
		memcpy(in + map_b64->len[LJWS_JOSE] + 1, map_b64->buf[LJWS_PYLD], map_b64->len[LJWS_PYLD]);

		n = lws_geneddsa_hash_sig_verify_jws(&ecdsactx, in, in_len,
						  (uint8_t *)map->buf[LJWS_SIG],
						     map->len[LJWS_SIG]);
		lws_genec_destroy(&ecdsactx);
		lws_free(in);

		if (n < 0) {
			lwsl_notice("%s: verify fail\n", __func__);
			goto bail;
		}

		break;
	}

	case LWS_JOSE_ENCTYPE_ECDSA:

		/* ECDSA using SHA-256/384/512 */

		/* Confirm the key coming in with this makes sense */

		/* has to be an EC key :-) */
		if (jwk->kty != LWS_GENCRYPTO_KTY_EC)
			goto bail;

		/* key must state its curve */
		if (!jwk->e[LWS_GENCRYPTO_EC_KEYEL_CRV].buf)
			goto bail;

		/* key must match the selected alg curve */
		if (strcmp((const char *)jwk->e[LWS_GENCRYPTO_EC_KEYEL_CRV].buf,
				jose->alg->curve_name))
			goto bail;

		/*
		 * JWS Signing Input value:
		 *
		 * BASE64URL(UTF8(JWS Protected Header)) || '.' ||
		 * 	BASE64URL(JWS Payload)
		 *
		 * Validating the JWS Signature is a bit different from the
		 * previous examples.  We need to split the 64 member octet
		 * sequence of the JWS Signature (which is base64url decoded
		 * from the value encoded in the JWS representation) into two
		 * 32 octet sequences, the first representing R and the second
		 * S.  We then pass the public key (x, y), the signature (R, S),
		 * and the JWS Signing Input (which is the initial substring of
		 * the JWS Compact Serialization representation up until but not
		 * including the second period character) to an ECDSA signature
		 * verifier that has been configured to use the P-256 curve with
		 * the SHA-256 hash function.
		 */

		if (lws_genhash_init(&hash_ctx, jose->alg->hash_type) ||
		    lws_genhash_update(&hash_ctx, map_b64->buf[LJWS_JOSE],
						  map_b64->len[LJWS_JOSE]) ||
		    lws_genhash_update(&hash_ctx, ".", 1) ||
		    lws_genhash_update(&hash_ctx, map_b64->buf[LJWS_PYLD],
						  map_b64->len[LJWS_PYLD]) ||
		    lws_genhash_destroy(&hash_ctx, digest)) {
			lws_genhash_destroy(&hash_ctx, NULL);

			goto bail;
		}

		h_len = (int)lws_genhash_size(jose->alg->hash_type);

		if (lws_genecdsa_create(&ecdsactx, context, NULL)) {
			lwsl_notice("%s: lws_genrsa_public_decrypt_create\n",
				    __func__);
			goto bail;
		}

		if (lws_genecdsa_set_key(&ecdsactx, jwk->e)) {
			lws_genec_destroy(&ecdsactx);
			lwsl_notice("%s: ec key import fail\n", __func__);
			goto bail;
		}

		n = lws_genecdsa_hash_sig_verify_jws(&ecdsactx, digest,
						     jose->alg->hash_type,
						     jose->alg->keybits_fixed,
						  (uint8_t *)map->buf[LJWS_SIG],
						     map->len[LJWS_SIG]);
		lws_genec_destroy(&ecdsactx);
		if (n < 0) {
			lwsl_notice("%s: verify fail\n", __func__);
			goto bail;
		}

		break;

	default:
		lwsl_err("%s: unknown alg from jose\n", __func__);
		goto bail;
	}

	ret = 0;

bail:
	lws_jose_destroy(jose);
	lws_free(jose);

	return ret;
}

/* it's already a b64 map, we will make a temp plain version */

int
lws_jws_sig_confirm_compact_b64_map(struct lws_jws_map *map_b64,
				    struct lws_jwk *jwk,
			            struct lws_context *context,
			            char *temp, int *temp_len)
{
	struct lws_jws_map map;
	int n;

	n = lws_jws_compact_decode_map(map_b64, &map, temp, temp_len);
	if (n > 3 || n < 0)
		return -1;

	return lws_jws_sig_confirm(map_b64, &map, jwk, context);
}

/*
 * it's already a compact / concatenated b64 string, we will make a temp
 * plain version
 */

int
lws_jws_sig_confirm_compact_b64(const char *in, size_t len,
				struct lws_jws_map *map, struct lws_jwk *jwk,
				struct lws_context *context,
				char *temp, int *temp_len)
{
	struct lws_jws_map map_b64;
	int n;

	if (lws_jws_b64_compact_map(in, (int)len, &map_b64) < 0)
		return -1;

	n = lws_jws_compact_decode(in, (int)len, map, &map_b64, temp, temp_len);
	if (n > 3 || n < 0)
		return -1;

	return lws_jws_sig_confirm(&map_b64, map, jwk, context);
}

/* it's already plain, we will make a temp b64 version */

int
lws_jws_sig_confirm_compact(struct lws_jws_map *map, struct lws_jwk *jwk,
			    struct lws_context *context, char *temp,
			    int *temp_len)
{
	struct lws_jws_map map_b64;

	if (lws_jws_compact_encode(&map_b64, map, temp, temp_len) < 0)
		return -1;

	return lws_jws_sig_confirm(&map_b64, map, jwk, context);
}

int
lws_jws_sig_confirm_json(const char *in, size_t len,
			 struct lws_jws *jws, struct lws_jwk *jwk,
			 struct lws_context *context,
			 char *temp, int *temp_len)
{
	if (lws_jws_json_parse(jws, (const uint8_t *)in,
			       (int)len, temp, temp_len)) {
		lwsl_err("%s: lws_jws_json_parse failed\n", __func__);

		return -1;
	}
	return lws_jws_sig_confirm(&jws->map_b64, &jws->map, jwk, context);
}

/*
 * RFC7515 7.2.1 general JWS JSON serialization, where every key of a set must
 * have signed the payload, each with its own signature over the payload alone.
 *
 * Unlike the parsers above, this one accepts only what it needs, so there is
 * nothing in the JWS that it ignores, and nothing that two parsers could read
 * differently: the document is exactly
 *
 *   {"payload":"<b64u>","signatures":[{"protected":"<b64u>",
 *					"signature":"<b64u>"}, ...]}
 *
 * in any member order, and each protected header is exactly
 *
 *   {"alg":"<alg>","kid":"<kid>"}
 *
 * The key is never taken from the JWS, and neither is its alg: kid picks one
 * of the caller's keys, and the header's alg must be the one that key states.
 */

#define LWS_JWS_ALL_ALG_MAX	24
#define LWS_JWS_ALL_KID_MAX	128

struct lws_jws_all_sig {
	struct lws_jws_map		map_b64; /* LJWS_JOSE, LJWS_SIG */
	struct lws_jws_map		map;	 /* the same, decoded */
};

struct lws_jws_all_parse {
	struct lws_jws_all_sig		sig[LWS_JWS_MAX_SIGS];
	struct lws_jws_map		pyld_b64, pyld; /* LJWS_PYLD only */

	/* where the string being parsed goes */
	const char			**b64;
	uint32_t			*b64_len;
	const char			**dec;
	uint32_t			*dec_len;

	char				*temp;
	size_t				temp_left;

	int				max_sigs;
	int				nsigs;
	uint8_t				seen_top;
	uint8_t				seen_sigs;
	uint8_t				complete;
};

static int
lws_jws_all_path_is(struct lejp_ctx *ctx, const char *path)
{
	return !strcmp(ctx->path, path);
}

static signed char
lws_jws_all_cb(struct lejp_ctx *ctx, char reason)
{
	struct lws_jws_all_parse *a = (struct lws_jws_all_parse *)ctx->user;
	struct lws_jws_all_sig *s;
	int n;

	switch (reason) {
	case LEJPCB_CONSTRUCTED:
	case LEJPCB_DESTRUCTED:
	case LEJPCB_START:
	case LEJPCB_FAILED:
	case LEJPCB_ARRAY_END:
	case LEJPCB_OBJECT_END:
		return 0;

	case LEJPCB_COMPLETE:
		a->complete = 1;
		return 0;

	case LEJPCB_OBJECT_START:
		if (lws_jws_all_path_is(ctx, "") && !a->seen_top) {
			a->seen_top = 1;
			return 0;
		}
		if (lws_jws_all_path_is(ctx, "signatures[]")) {
			if (a->nsigs == a->max_sigs) {
				lwsl_notice("%s: more than %d signatures\n",
					    __func__, a->max_sigs);
				return -1;
			}
			a->nsigs++;
			return 0;
		}
		break;

	case LEJPCB_ARRAY_START:
		/* lejp has already added the [] when it tells us */
		if (lws_jws_all_path_is(ctx, "signatures[]") && !a->seen_sigs) {
			a->seen_sigs = 1;
			return 0;
		}
		break;

	case LEJPCB_PAIR_NAME:
		if (lws_jws_all_path_is(ctx, "payload") ||
		    lws_jws_all_path_is(ctx, "signatures") ||
		    lws_jws_all_path_is(ctx, "signatures[].protected") ||
		    lws_jws_all_path_is(ctx, "signatures[].signature"))
			return 0;
		break;

	case LEJPCB_VAL_STR_START:
		s = a->nsigs ? &a->sig[a->nsigs - 1] : NULL;

		if (lws_jws_all_path_is(ctx, "payload")) {
			a->b64		= &a->pyld_b64.buf[LJWS_PYLD];
			a->b64_len	= &a->pyld_b64.len[LJWS_PYLD];
			a->dec		= &a->pyld.buf[LJWS_PYLD];
			a->dec_len	= &a->pyld.len[LJWS_PYLD];
		} else if (s &&
			   lws_jws_all_path_is(ctx, "signatures[].protected")) {
			a->b64		= &s->map_b64.buf[LJWS_JOSE];
			a->b64_len	= &s->map_b64.len[LJWS_JOSE];
			a->dec		= &s->map.buf[LJWS_JOSE];
			a->dec_len	= &s->map.len[LJWS_JOSE];
		} else if (s &&
			   lws_jws_all_path_is(ctx, "signatures[].signature")) {
			a->b64		= &s->map_b64.buf[LJWS_SIG];
			a->b64_len	= &s->map_b64.len[LJWS_SIG];
			a->dec		= &s->map.buf[LJWS_SIG];
			a->dec_len	= &s->map.len[LJWS_SIG];
		} else
			break;

		if (*a->b64) {
			lwsl_notice("%s: duplicate %s\n", __func__, ctx->path);
			return -1;
		}

		*a->b64		= a->temp;
		*a->b64_len	= 0;

		return 0;

	case LEJPCB_VAL_STR_CHUNK:
	case LEJPCB_VAL_STR_END:
		if (!a->b64 || ctx->npos > a->temp_left)
			break;

		memcpy(a->temp, ctx->buf, ctx->npos);
		a->temp		+= ctx->npos;
		a->temp_left	-= ctx->npos;
		*a->b64_len	+= ctx->npos;

		if (reason == LEJPCB_VAL_STR_CHUNK)
			return 0;

		if (a->temp_left > INT_MAX)
			break;

		n = lws_b64_decode_string_len_url_strict(*a->b64,
							 (int)*a->b64_len,
							 a->temp,
							 (int)a->temp_left);
		if (n <= 0) {
			lwsl_notice("%s: bad base64 in %s\n", __func__,
				    ctx->path);
			return -1;
		}

		*a->dec		= a->temp;
		*a->dec_len	= (uint32_t)n;
		a->temp		+= n;
		a->temp_left	-= (size_t)n;
		a->b64		= NULL;

		return 0;

	default:
		/* numbers, true, false and null have no place in it */
		break;
	}

	lwsl_notice("%s: unexpected %d at '%s'\n", __func__, reason, ctx->path);

	return -1;
}

/* whatever lejp_parse() didn't consume may only be whitespace */

static int
lws_jws_all_parsed(int m, const char *in, size_t len, int complete)
{
	if (m < 0 || !complete || (size_t)m > len)
		return 1;

	in += len - (size_t)m;
	while (m--) {
		if (*in != ' ' && *in != '\t' && *in != '\r' && *in != '\n')
			return 1;
		in++;
	}

	return 0;
}

struct lws_jws_all_hdr {
	char				alg[LWS_JWS_ALL_ALG_MAX];
	char				kid[LWS_JWS_ALL_KID_MAX];
	size_t				alg_len, kid_len;
	char				*cur;
	size_t				*cur_len, cur_max;
	uint8_t				seen_top, seen_alg, seen_kid, complete;
};

static signed char
lws_jws_all_hdr_cb(struct lejp_ctx *ctx, char reason)
{
	struct lws_jws_all_hdr *h = (struct lws_jws_all_hdr *)ctx->user;

	switch (reason) {
	case LEJPCB_CONSTRUCTED:
	case LEJPCB_DESTRUCTED:
	case LEJPCB_START:
	case LEJPCB_FAILED:
	case LEJPCB_OBJECT_END:
		return 0;

	case LEJPCB_COMPLETE:
		h->complete = 1;
		return 0;

	case LEJPCB_OBJECT_START:
		if (lws_jws_all_path_is(ctx, "") && !h->seen_top) {
			h->seen_top = 1;
			return 0;
		}
		break;

	case LEJPCB_PAIR_NAME:
		if (lws_jws_all_path_is(ctx, "alg") ||
		    lws_jws_all_path_is(ctx, "kid"))
			return 0;
		break;

	case LEJPCB_VAL_STR_START:
		if (lws_jws_all_path_is(ctx, "alg") && !h->seen_alg) {
			h->seen_alg	= 1;
			h->cur		= h->alg;
			h->cur_len	= &h->alg_len;
			h->cur_max	= sizeof(h->alg);
			return 0;
		}
		if (lws_jws_all_path_is(ctx, "kid") && !h->seen_kid) {
			h->seen_kid	= 1;
			h->cur		= h->kid;
			h->cur_len	= &h->kid_len;
			h->cur_max	= sizeof(h->kid);
			return 0;
		}
		break;

	case LEJPCB_VAL_STR_CHUNK:
	case LEJPCB_VAL_STR_END:
		if (!h->cur || *h->cur_len + ctx->npos >= h->cur_max)
			break;
		memcpy(h->cur + *h->cur_len, ctx->buf, ctx->npos);
		*h->cur_len += ctx->npos;
		if (reason == LEJPCB_VAL_STR_END)
			h->cur = NULL;
		return 0;

	default:
		break;
	}

	lwsl_notice("%s: unexpected %d at '%s'\n", __func__, reason, ctx->path);

	return -1;
}

/*
 * The keys must each say which alg they are for, and be told apart by their
 * kid, which goes into the header we write as it is
 */

static int
lws_jws_all_keys_check(struct lws_jwk *keys, int key_count)
{
	const struct lws_jose_jwe_alg *alg;
	const struct lws_gencrypto_keyelem *k, *a;
	int n, m;
	size_t i;

	if (!keys || key_count < 1 || key_count > LWS_JWS_MAX_SIGS)
		return 1;

	for (n = 0; n < key_count; n++) {
		k = &keys[n].meta[JWK_META_KID];
		a = &keys[n].meta[JWK_META_ALG];

		if (!k->buf || !k->len || k->len >= LWS_JWS_ALL_KID_MAX ||
		    !a->buf || !a->len || a->len >= LWS_JWS_ALL_ALG_MAX ||
		    strlen((const char *)a->buf) != a->len) {
			lwsl_notice("%s: key %d needs a kid and an alg\n",
				    __func__, n);
			return 1;
		}

		if (lws_gencrypto_jws_alg_to_definition((const char *)a->buf,
							&alg) ||
		    !strcmp(alg->alg, "none")) {
			lwsl_notice("%s: key %d has unusable alg %s\n",
				    __func__, n, (const char *)a->buf);
			return 1;
		}

		for (i = 0; i < k->len; i++)
			if (k->buf[i] < 0x20 || k->buf[i] == '\"' ||
			    k->buf[i] == '\\' || k->buf[i] == 0x7f) {
				lwsl_notice("%s: key %d kid has 0x%02x\n",
					    __func__, n, k->buf[i]);
				return 1;
			}

		for (m = 0; m < n; m++)
			if (keys[m].meta[JWK_META_KID].len == k->len &&
			    !memcmp(keys[m].meta[JWK_META_KID].buf, k->buf,
				    k->len)) {
				lwsl_notice("%s: keys %d and %d share a kid\n",
					    __func__, m, n);
				return 1;
			}
	}

	return 0;
}

int
lws_jws_sig_confirm_json_all(struct lws_context *context,
			     struct lws_jwk *keys, int key_count,
			     const char *in, size_t len,
			     char *out, size_t *out_len)
{
	struct lws_jws_all_parse *a;
	struct lws_jws_all_hdr hdr;
	struct lws_jws_map mb64, m;
	uint8_t used[LWS_JWS_MAX_SIGS];
	struct lejp_ctx jctx;
	int n, k, r = -1;
	size_t tl;
	char *temp;

	if (lws_jws_all_keys_check(keys, key_count) || !in || !len ||
	    len > INT_MAX / 2 || !out || !out_len)
		return -1;

	/*
	 * The b64 of each element is copied out of lejp's chunks, then decoded
	 * after it, so together they need less than twice the input, plus
	 * the decoder's slack at the end of each
	 */

	tl = (2 * len) + (4 * (1 + (2 * LWS_JWS_MAX_SIGS)));
	a = lws_zalloc(sizeof(*a) + tl, __func__);
	if (!a)
		return -1;

	temp		= (char *)&a[1];
	a->temp		= temp;
	a->temp_left	= tl;
	a->max_sigs	= key_count;

	lejp_construct(&jctx, lws_jws_all_cb, a, NULL, 0);
	jctx.flags |= LEJP_FLAG_FEAT_STRICT_KEY_CHARS;
	n = lejp_parse(&jctx, (const uint8_t *)in, (int)len);
	lejp_destruct(&jctx);

	if (lws_jws_all_parsed(n, in, len, a->complete)) {
		lwsl_notice("%s: not a general JSON JWS (%d)\n", __func__, n);
		goto bail;
	}

	if (!a->pyld.buf[LJWS_PYLD] || a->nsigs != key_count) {
		lwsl_notice("%s: %d signatures for %d keys, or no payload\n",
			    __func__, a->nsigs, key_count);
		goto bail;
	}

	memset(used, 0, sizeof(used));

	for (n = 0; n < a->nsigs; n++) {
		struct lws_jws_all_sig *s = &a->sig[n];

		if (!s->map.buf[LJWS_JOSE] || !s->map.buf[LJWS_SIG]) {
			lwsl_notice("%s: signature %d incomplete\n",
				    __func__, n);
			goto bail;
		}

		memset(&hdr, 0, sizeof(hdr));
		lejp_construct(&jctx, lws_jws_all_hdr_cb, &hdr, NULL, 0);
		jctx.flags |= LEJP_FLAG_FEAT_STRICT_KEY_CHARS;
		k = lejp_parse(&jctx, (const uint8_t *)s->map.buf[LJWS_JOSE],
			       (int)s->map.len[LJWS_JOSE]);
		lejp_destruct(&jctx);

		if (lws_jws_all_parsed(k, s->map.buf[LJWS_JOSE],
				       s->map.len[LJWS_JOSE], hdr.complete) ||
		    !hdr.seen_alg || !hdr.seen_kid) {
			lwsl_notice("%s: signature %d: header must be exactly "
				    "alg and kid\n", __func__, n);
			goto bail;
		}

		for (k = 0; k < key_count; k++)
			if (keys[k].meta[JWK_META_KID].len == hdr.kid_len &&
			    !memcmp(keys[k].meta[JWK_META_KID].buf, hdr.kid,
				    hdr.kid_len))
				break;

		if (k == key_count || used[k]) {
			lwsl_notice("%s: signature %d: kid %.*s is not one of "
				    "ours, or signed twice\n", __func__, n,
				    (int)hdr.kid_len, hdr.kid);
			goto bail;
		}
		used[k] = 1;

		if (keys[k].meta[JWK_META_ALG].len != hdr.alg_len ||
		    memcmp(keys[k].meta[JWK_META_ALG].buf, hdr.alg,
			   hdr.alg_len)) {
			lwsl_notice("%s: signature %d: alg %.*s, but key %.*s "
				    "is for %s\n", __func__, n,
				    (int)hdr.alg_len, hdr.alg,
				    (int)hdr.kid_len, hdr.kid,
				    (const char *)keys[k].meta[JWK_META_ALG].buf);
			goto bail;
		}

		memset(&mb64, 0, sizeof(mb64));
		memset(&m, 0, sizeof(m));
		mb64.buf[LJWS_JOSE]	= s->map_b64.buf[LJWS_JOSE];
		mb64.len[LJWS_JOSE]	= s->map_b64.len[LJWS_JOSE];
		mb64.buf[LJWS_PYLD]	= a->pyld_b64.buf[LJWS_PYLD];
		mb64.len[LJWS_PYLD]	= a->pyld_b64.len[LJWS_PYLD];
		mb64.buf[LJWS_SIG]	= s->map_b64.buf[LJWS_SIG];
		mb64.len[LJWS_SIG]	= s->map_b64.len[LJWS_SIG];
		m.buf[LJWS_JOSE]	= s->map.buf[LJWS_JOSE];
		m.len[LJWS_JOSE]	= s->map.len[LJWS_JOSE];
		m.buf[LJWS_PYLD]	= a->pyld.buf[LJWS_PYLD];
		m.len[LJWS_PYLD]	= a->pyld.len[LJWS_PYLD];
		m.buf[LJWS_SIG]		= s->map.buf[LJWS_SIG];
		m.len[LJWS_SIG]		= s->map.len[LJWS_SIG];

		if (lws_jws_sig_confirm(&mb64, &m, &keys[k], context)) {
			lwsl_notice("%s: signature %d (%s) is bad\n", __func__,
				    n, (const char *)keys[k].meta[JWK_META_ALG].buf);
			goto bail;
		}
	}

	if (a->pyld.len[LJWS_PYLD] > *out_len) {
		lwsl_notice("%s: payload too big for out\n", __func__);
		goto bail;
	}

	memcpy(out, a->pyld.buf[LJWS_PYLD], a->pyld.len[LJWS_PYLD]);
	*out_len = a->pyld.len[LJWS_PYLD];
	r = 0;

bail:
	lws_free(a);

	return r;
}

static int LWS_FORMAT(3)
lws_jws_all_printf(char **p, char *end, const char *format, ...)
{
	va_list ap;
	int n;

	va_start(ap, format);
	n = vsnprintf(*p, lws_ptr_diff_size_t(end, *p), format, ap);
	va_end(ap);

	if (n < 0 || (size_t)n >= lws_ptr_diff_size_t(end, *p))
		return 1;

	*p += n;

	return 0;
}

int
lws_jws_sign_json_all(struct lws_context *context,
		      struct lws_jwk *keys, int key_count,
		      const char *payload, size_t payload_len,
		      char *out, size_t *out_len)
{
	char hdr[24 + LWS_JWS_ALL_ALG_MAX + LWS_JWS_ALL_KID_MAX], *p, *end,
	     *pyld_b64 = NULL, *hdr_b64 = NULL, *sig_b64 = NULL;
	size_t pyld_b64_size, hdr_b64_size, sig_b64_size;
	struct lws_jose jose;
	struct lws_jws jws;
	int n, h, pl, r = -1;

	if (lws_jws_all_keys_check(keys, key_count) || !payload ||
	    !payload_len || payload_len > INT_MAX / 2 || !out || !out_len ||
	    *out_len < 2)
		return -1;

	pyld_b64_size	= (size_t)lws_base64_size((int)payload_len);
	sig_b64_size	= (size_t)lws_base64_size(LWS_GENMLDSA_MAX_SIG_LEN >
						  LWS_JWE_LIMIT_KEY_ELEMENT_BYTES ?
						  LWS_GENMLDSA_MAX_SIG_LEN :
						  LWS_JWE_LIMIT_KEY_ELEMENT_BYTES);

	hdr_b64_size	= (size_t)lws_base64_size((int)sizeof(hdr));

	pyld_b64	= lws_malloc(pyld_b64_size, __func__);
	hdr_b64		= lws_malloc(hdr_b64_size, __func__);
	sig_b64		= lws_malloc(sig_b64_size, __func__);
	if (!pyld_b64 || !hdr_b64 || !sig_b64)
		goto bail;

	pl = lws_jws_base64_enc(payload, payload_len, pyld_b64, pyld_b64_size);
	if (pl < 0)
		goto bail;

	p	= out;
	end	= out + *out_len - 1;

	if (lws_jws_all_printf(&p, end, "{\"payload\":\"%.*s\",\"signatures\":[",
			       pl, pyld_b64))
		goto bail_size;

	for (n = 0; n < key_count; n++) {
		h = lws_snprintf(hdr, sizeof(hdr), "{\"alg\":\"%s\",\"kid\":\"%s\"}",
				 (const char *)keys[n].meta[JWK_META_ALG].buf,
				 (const char *)keys[n].meta[JWK_META_KID].buf);
		h = lws_jws_base64_enc(hdr, (size_t)h, hdr_b64, hdr_b64_size);
		if (h < 0)
			goto bail;

		/* the maps point into our own buffers, nothing to free */
		lws_jws_init(&jws, &keys[n], context);
		jws.map_b64.buf[LJWS_JOSE]	= hdr_b64;
		jws.map_b64.len[LJWS_JOSE]	= (uint32_t)h;
		jws.map_b64.buf[LJWS_PYLD]	= pyld_b64;
		jws.map_b64.len[LJWS_PYLD]	= (uint32_t)pl;

		lws_jose_init(&jose);
		h = -1;
		if (!lws_gencrypto_jws_alg_to_definition(
				(const char *)keys[n].meta[JWK_META_ALG].buf,
				&jose.alg))
			h = lws_jws_sign_from_b64(&jose, &jws, sig_b64,
						  sig_b64_size);
		lws_jws_destroy(&jws);
		lws_jose_destroy(&jose);

		if (h <= 0) {
			lwsl_notice("%s: signing with key %d failed\n",
				    __func__, n);
			goto bail;
		}

		if (lws_jws_all_printf(&p, end,
				"%s{\"protected\":\"%s\",\"signature\":\"%.*s\"}",
				n ? "," : "", hdr_b64, h, sig_b64))
			goto bail_size;
	}

	if (lws_jws_all_printf(&p, end, "]}"))
		goto bail_size;

	*out_len = lws_ptr_diff_size_t(p, out);
	r = 0;
	goto bail;

bail_size:
	lwsl_notice("%s: out too small\n", __func__);

bail:
	lws_free(pyld_b64);
	lws_free(hdr_b64);
	lws_free(sig_b64);

	return r;
}


int
lws_jws_sign_from_b64(struct lws_jose *jose, struct lws_jws *jws,
		      char *b64_sig, size_t sig_len)
{
	enum enum_genrsa_mode pad = LGRSAM_PKCS1_1_5;
	uint8_t digest[LWS_GENHASH_LARGEST];
	struct lws_genhash_ctx hash_ctx;
	struct lws_genhmac_ctx hmac_ctx;
	struct lws_genec_ctx ecdsactx;
	struct lws_genrsa_ctx rsactx;

	memset(&ecdsactx, 0, sizeof(ecdsactx));
	memset(&rsactx, 0, sizeof(rsactx));
	uint8_t *buf;
	int n, m;

	if (jose->alg->hash_type == LWS_GENHASH_TYPE_UNKNOWN &&
	    jose->alg->hmac_type == LWS_GENHMAC_TYPE_UNKNOWN &&
	    !strcmp(jose->alg->alg, "none"))
		return 0;

	if (jose->alg->algtype_signing == LWS_JOSE_ENCTYPE_NONE) {
		if (jws->jwk->kty != LWS_GENCRYPTO_KTY_OCT) {
			lwsl_err("%s: kty not OCT for HMAC\n", __func__);
			return -1;
		}

		if (lws_genhmac_init(&hmac_ctx, jose->alg->hmac_type,
				     jws->jwk->e[LWS_GENCRYPTO_OCT_KEYEL_K].buf,
				     jws->jwk->e[LWS_GENCRYPTO_OCT_KEYEL_K].len) ||
		    lws_genhmac_update(&hmac_ctx, jws->map_b64.buf[LJWS_JOSE],
				       jws->map_b64.len[LJWS_JOSE]) ||
		    lws_genhmac_update(&hmac_ctx, ".", 1) ||
		    lws_genhmac_update(&hmac_ctx, jws->map_b64.buf[LJWS_PYLD],
				       jws->map_b64.len[LJWS_PYLD]) ||
		    lws_genhmac_destroy(&hmac_ctx, digest)) {
			lws_genhmac_destroy(&hmac_ctx, NULL);
			lwsl_err("%s: hmac fail\n", __func__);
			return -1;
		}

		return lws_jws_base64_enc((char *)digest,
					  lws_genhmac_size(jose->alg->hmac_type),
					  b64_sig, sig_len);
	}

	/* EdDSA and ML-DSA sign the input itself, not a hash of it */

	if (jose->alg->algtype_signing != LWS_JOSE_ENCTYPE_EDDSA &&
	    jose->alg->algtype_signing != LWS_JOSE_ENCTYPE_MLDSA &&
	    (lws_genhash_init(&hash_ctx, jose->alg->hash_type) ||
	     lws_genhash_update(&hash_ctx, jws->map_b64.buf[LJWS_JOSE],
					  jws->map_b64.len[LJWS_JOSE]) ||
	     lws_genhash_update(&hash_ctx, ".", 1) ||
	     lws_genhash_update(&hash_ctx, jws->map_b64.buf[LJWS_PYLD],
					  jws->map_b64.len[LJWS_PYLD]) ||
	     lws_genhash_destroy(&hash_ctx, digest))) {
		lws_genhash_destroy(&hash_ctx, NULL);

		return -1;
	}

	switch (jose->alg->algtype_signing) {
	case LWS_JOSE_ENCTYPE_RSASSA_PKCS1_PSS:
	case LWS_JOSE_ENCTYPE_RSASSA_PKCS1_OAEP:
		pad = LGRSAM_PKCS1_OAEP_PSS;
		/* fallthru */
	case LWS_JOSE_ENCTYPE_RSASSA_PKCS1_1_5:

		if (jws->jwk->kty != LWS_GENCRYPTO_KTY_RSA)
			return -1;

		if (lws_genrsa_create(&rsactx, jws->jwk->e, jws->context,
				      pad, LWS_GENHASH_TYPE_UNKNOWN)) {
			lwsl_notice("%s: lws_genrsa_public_decrypt_create\n",
				    __func__);
			return -1;
		}

		n = (int)jws->jwk->e[LWS_GENCRYPTO_RSA_KEYEL_N].len;
		buf = lws_malloc((unsigned int)lws_base64_size(n), "jws sign");
		if (!buf)
			return -1;

		n = lws_genrsa_hash_sign(&rsactx, digest, jose->alg->hash_type,
					 buf, (unsigned int)n);
		lws_genrsa_destroy(&rsactx);
		if (n < 0) {
			lwsl_err("%s: lws_genrsa_hash_sign failed\n", __func__);
			lws_free(buf);

			return -1;
		}

		n = lws_jws_base64_enc((char *)buf, (unsigned int)n, b64_sig, sig_len);
		lws_free(buf);
		if (n < 0) {
			lwsl_err("%s: lws_jws_base64_enc failed\n", __func__);
		}

		return n;

	case LWS_JOSE_ENCTYPE_MLDSA:
		buf = lws_malloc(LWS_GENMLDSA_MAX_SIG_LEN, "jws mldsa sign");
		if (!buf)
			return -1;

		n = lws_jws_mldsa(jws->context, jose->alg, jws->jwk,
				  &jws->map_b64, NULL, 0, buf);
		if (n < 0) {
			lws_free(buf);
			lwsl_notice("%s: ML-DSA sign fail\n", __func__);
			return -1;
		}

		n = lws_jws_base64_enc((char *)buf, (unsigned int)n, b64_sig,
				       sig_len);
		lws_free(buf);

		return n;

	case LWS_JOSE_ENCTYPE_EDDSA:
	{
		uint8_t *in;
		size_t in_len;

		if (jws->jwk->kty != LWS_GENCRYPTO_KTY_OKP)
			return -1;

		if (!jws->jwk->e[LWS_GENCRYPTO_OKP_KEYEL_CRV].buf)
			return -1;

		if (!jws->jwk->e[LWS_GENCRYPTO_OKP_KEYEL_X].buf ||
		    !jws->jwk->e[LWS_GENCRYPTO_OKP_KEYEL_D].buf)
			return -1;

		if (lws_geneddsa_create(&ecdsactx, jws->context, NULL)) {
			lwsl_notice("%s: lws_geneddsa_create\n", __func__);
			return -1;
		}

		if (lws_geneddsa_set_key(&ecdsactx, jws->jwk->e)) {
			lws_genec_destroy(&ecdsactx);
			lwsl_notice("%s: eddsa key import fail\n", __func__);
			return -1;
		}

		in_len = jws->map_b64.len[LJWS_JOSE] + 1 + jws->map_b64.len[LJWS_PYLD];
		in = lws_malloc(in_len, "jws eddsa in");
		if (!in) {
			lws_genec_destroy(&ecdsactx);
			return -1;
		}

		memcpy(in, jws->map_b64.buf[LJWS_JOSE], jws->map_b64.len[LJWS_JOSE]);
		in[jws->map_b64.len[LJWS_JOSE]] = '.';
		memcpy(in + jws->map_b64.len[LJWS_JOSE] + 1, jws->map_b64.buf[LJWS_PYLD], jws->map_b64.len[LJWS_PYLD]);

		/* exact size doesn't matter as long as it handles max (114 for ed448, 64 for ed25519) */
		m = 128;
		buf = lws_malloc((unsigned int)m, "jws eddsa sign");
		if (!buf) {
			lws_genec_destroy(&ecdsactx);
			lws_free(in);
			return -1;
		}

		n = lws_geneddsa_hash_sign_jws(&ecdsactx, in, (size_t)in_len, buf, (size_t)m);
		lws_genec_destroy(&ecdsactx);
		lws_free(in);

		if (n < 0) {
			lws_free(buf);
			lwsl_notice("%s: lws_geneddsa_hash_sign_jws fail\n", __func__);
			return -1;
		}

		n = lws_jws_base64_enc((char *)buf, (unsigned int)n, b64_sig, sig_len);
		lws_free(buf);

		return n;
	}

	case LWS_JOSE_ENCTYPE_ECDSA:
		/* ECDSA using SHA-256/384/512 */

		/* the key coming in with this makes sense, right? */

		/* has to be an EC key :-) */
		if (jws->jwk->kty != LWS_GENCRYPTO_KTY_EC)
			return -1;

		/* key must state its curve */
		if (!jws->jwk->e[LWS_GENCRYPTO_EC_KEYEL_CRV].buf)
			return -1;

		/* must have all his pieces for a private key */
		if (!jws->jwk->e[LWS_GENCRYPTO_EC_KEYEL_X].buf ||
		    !jws->jwk->e[LWS_GENCRYPTO_EC_KEYEL_Y].buf ||
		    !jws->jwk->e[LWS_GENCRYPTO_EC_KEYEL_D].buf)
			return -1;

		/* key must match the selected alg curve */
		if (strcmp((const char *)
				jws->jwk->e[LWS_GENCRYPTO_EC_KEYEL_CRV].buf,
			    jose->alg->curve_name))
			return -1;

		if (lws_genecdsa_create(&ecdsactx, jws->context, NULL)) {
			lwsl_notice("%s: lws_genrsa_public_decrypt_create\n",
				    __func__);
			return -1;
		}

		if (lws_genecdsa_set_key(&ecdsactx, jws->jwk->e)) {
			lws_genec_destroy(&ecdsactx);
			lwsl_notice("%s: ec key import fail\n", __func__);
			return -1;
		}
		m = lws_gencrypto_bits_to_bytes(jose->alg->keybits_fixed) * 2;
		buf = lws_malloc((unsigned int)m, "jws sign");
		if (!buf)
			return -1;

		n = lws_genecdsa_hash_sign_jws(&ecdsactx, digest,
					       jose->alg->hash_type,
					       jose->alg->keybits_fixed,
					       (uint8_t *)buf, (unsigned int)m);
		lws_genec_destroy(&ecdsactx);
		if (n < 0) {
			lws_free(buf);
			lwsl_notice("%s: lws_genecdsa_hash_sign_jws fail\n",
					__func__);
			return -1;
		}

		n = lws_jws_base64_enc((char *)buf, (unsigned int)m, b64_sig, sig_len);
		lws_free(buf);

		return n;

	default:
		break;
	}

	/* unknown key type */

	return -1;
}

/*
 * Flattened JWS JSON:
 *
 *  {
 *    "payload":   "<payload contents>",
 *    "protected": "<integrity-protected header contents>",
 *    "header":    <non-integrity-protected header contents>,
 *    "signature": "<signature contents>"
 *   }
 */

int
lws_jws_write_flattened_json(struct lws_jws *jws, char *flattened, size_t len)
{
	size_t n = 0;

	if (len < 1)
		return 1;

	/*
	 * Every step below has to leave n < len... lws_snprintf() returns the
	 * buffer size on truncation, so without the checks n can reach len
	 * exactly, and then "len - n" is 0, lws_strnncpy() writes nothing at
	 * all (not even the NUL), strlen(flattened + n) reads off the end of
	 * the caller's buffer and the next "len - n" wraps to near SIZE_MAX.
	 */

	n += (unsigned int)lws_snprintf(flattened + n, len - n , "{\"payload\": \"");
	if (n >= len - 1)
		return 1;
	lws_strnncpy(flattened + n, jws->map_b64.buf[LJWS_PYLD],
			jws->map_b64.len[LJWS_PYLD], len - n);
	n = n + strlen(flattened + n);
	if (n >= len - 1)
		return 1;

	n += (unsigned int)lws_snprintf(flattened + n, len - n , "\",\n \"protected\": \"");
	if (n >= len - 1)
		return 1;
	lws_strnncpy(flattened + n, jws->map_b64.buf[LJWS_JOSE],
			jws->map_b64.len[LJWS_JOSE], len - n);
	n = n + strlen(flattened + n);
	if (n >= len - 1)
		return 1;

	if (jws->map_b64.buf[LJWS_UHDR]) {
		n += (unsigned int)lws_snprintf(flattened + n, len - n , "\",\n \"header\": ");
		if (n >= len - 1)
			return 1;
		lws_strnncpy(flattened + n, jws->map_b64.buf[LJWS_UHDR],
				jws->map_b64.len[LJWS_UHDR], len - n);
		n = n + strlen(flattened + n);
		if (n >= len - 1)
			return 1;
	}

	n += (unsigned int)lws_snprintf(flattened + n, len - n , "\",\n \"signature\": \"");
	if (n >= len - 1)
		return 1;
	lws_strnncpy(flattened + n, jws->map_b64.buf[LJWS_SIG],
			jws->map_b64.len[LJWS_SIG], len - n);
	n = n + strlen(flattened + n);
	if (n >= len - 1)
		return 1;

	n += (unsigned int)lws_snprintf(flattened + n, len - n , "\"}\n");

	return (n >= len - 1);
}

int
lws_jws_write_compact(struct lws_jws *jws, char *compact, size_t len)
{
	size_t n = 0;

	if (len < 1)
		return 1;

	lws_strnncpy(compact + n, jws->map_b64.buf[LJWS_JOSE],
		     jws->map_b64.len[LJWS_JOSE], len - n);
	n += strlen(compact + n);
	if (n >= len - 1)
		return 1;
	compact[n++] = '.';
	lws_strnncpy(compact + n, jws->map_b64.buf[LJWS_PYLD],
		     jws->map_b64.len[LJWS_PYLD], len - n);
	n += strlen(compact + n);
	if (n >= len - 1)
		return 1;
	compact[n++] = '.';
	lws_strnncpy(compact + n, jws->map_b64.buf[LJWS_SIG],
		     jws->map_b64.len[LJWS_SIG], len - n);
	n += strlen(compact + n);

	return n >= len - 1;
}

int
lws_jwt_signed_validate(struct lws_context *ctx, struct lws_jwk *jwk,
			const char *alg_list, const char *com, size_t len,
			char *temp, int tl, char *out, size_t *out_len)
{
	struct lws_tokenize ts;
	struct lws_jose *jose;
	int otl = tl, r = 1;
	struct lws_jws jws;
	size_t n;

	/* struct lws_jose is a few KB, too big for small targets' stacks */
	jose = lws_malloc(sizeof(*jose), __func__);
	if (!jose)
		return 1;

	memset(&jws, 0, sizeof(jws));
	lws_jose_init(jose);

	/*
	 * Decode the b64.b64[.b64] compact serialization
	 * blocks
	 */

	n = (size_t)lws_jws_compact_decode(com, (int)len, &jws.map, &jws.map_b64,
				   temp, &tl);
	if (n != 3) {
		lwsl_err("%s: concat_map failed: %d\n", __func__, (int)n);
		goto bail;
	}

	temp += otl - tl;
	otl = tl;

	/*
	 * Parse the JOSE header
	 */

	if (lws_jws_parse_jose(jose, jws.map.buf[LJWS_JOSE],
			       (int)jws.map.len[LJWS_JOSE], temp, &tl) < 0 ||
	    !jose->alg) {
		lwsl_err("%s: JOSE parse failed\n", __func__);
		goto bail;
	}

	/*
	 * Insist to see an alg in there that we list as acceptable
	 */

	lws_tokenize_init(&ts, alg_list, LWS_TOKENIZE_F_COMMA_SEP_LIST |
					 LWS_TOKENIZE_F_RFC7230_DELIMS);
	n = strlen(jose->alg->alg);

	do {
		ts.e = (int8_t)lws_tokenize(&ts);
		if (ts.e == LWS_TOKZE_TOKEN && ts.token_len == n &&
		    !strncmp(jose->alg->alg, ts.token, ts.token_len))
			break;
	} while (ts.e != LWS_TOKZE_ENDED);

	if (ts.e != LWS_TOKZE_TOKEN) {
		lwsl_err("%s: JOSE using alg %s (accepted: %s)\n", __func__,
			 jose->alg->alg, alg_list);
		goto bail;
	}

	/* we liked the alg... now how about the crypto? */

	if (lws_jws_sig_confirm(&jws.map_b64, &jws.map, jwk, ctx) < 0) {
		lwsl_notice("%s: confirm JWT sig failed\n",
			    __func__);
		goto bail;
	}

	/* yeah, it's validated... see about copying it out */

	if (*out_len < jws.map.len[LJWS_PYLD] + 1) {
		/* we don't have enough room */
		r = 2;
		goto bail;
	}

	memcpy(out, jws.map.buf[LJWS_PYLD], jws.map.len[LJWS_PYLD]);
	*out_len = jws.map.len[LJWS_PYLD];
	out[jws.map.len[LJWS_PYLD]] = '\0';

	r = 0;

bail:
	lws_jws_destroy(&jws);
	lws_jose_destroy(jose);
	lws_free(jose);

	return r;
}

static int lws_jwt_vsign_via_info(struct lws_context *ctx, struct lws_jwk *jwk,
    const struct lws_jwt_sign_info *info, const char *format, va_list ap)
{
	size_t actual_hdr_len;
	struct lws_jose jose;
	struct lws_jws jws;
	va_list ap_cpy;
	int n, r = 1;
	int otl, tlr;
	char *p, *q;

	lws_jws_init(&jws, jwk, ctx);
	lws_jose_init(&jose);

	otl = tlr = info->tl;
	p = info->temp;

	/*
	 * We either just use the provided info->jose_hdr, or build a
	 * minimal header from info->alg
	 */
	actual_hdr_len = info->jose_hdr ? info->jose_hdr_len :
					  10 + strlen(info->alg);

	if (actual_hdr_len > INT_MAX) {
	  goto bail;
	}

	if (lws_jws_alloc_element(&jws.map, LJWS_JOSE, info->temp, &tlr,
				  actual_hdr_len, 0)) {
		lwsl_err("%s: temp space too small\n", __func__);
		r = __LINE__; goto bail;
	}

	if (!info->jose_hdr) {

		/* get algorithm from 'alg' string and write minimal JOSE header */
		if (lws_gencrypto_jws_alg_to_definition(info->alg, &jose.alg)) {
			lwsl_err("%s: unknown alg %s\n", __func__, info->alg);
			r = __LINE__; goto bail;
		}
		jws.map.len[LJWS_JOSE] = (uint32_t)lws_snprintf(
				(char *)jws.map.buf[LJWS_JOSE], (size_t)otl,
						"{\"alg\":\"%s\"}", info->alg);
	} else {

		/*
		 * Get algorithm by parsing the given JOSE header and copy it,
		 * if it's ok
		 */
		if (lws_jws_parse_jose(&jose, info->jose_hdr,
				       (int)actual_hdr_len, info->temp, &tlr) ||
		    !jose.alg) {
			lwsl_err("%s: invalid jose header\n", __func__);
			r = __LINE__; goto bail;
		}
		tlr = otl;
		memcpy((char *)jws.map.buf[LJWS_JOSE], info->jose_hdr,
								actual_hdr_len);
		jws.map.len[LJWS_JOSE] = (uint32_t)actual_hdr_len;
		tlr -= (int)actual_hdr_len;
	}

	p += otl - tlr;
	otl = tlr;

	va_copy(ap_cpy, ap);
	n = vsnprintf(NULL, 0, format, ap_cpy);
	va_end(ap_cpy);
	if (n + 2 >= tlr) {
		r = __LINE__; goto bail;
	}

	q = lws_malloc((unsigned int)n + 2, __func__);
	if (!q) {
		r = __LINE__; goto bail;
	}

	vsnprintf(q, (unsigned int)n + 2, format, ap);

	/* add the plaintext from stdin to the map and a b64 version */

	jws.map.buf[LJWS_PYLD] = q;
	jws.map.len[LJWS_PYLD] = (uint32_t)n;

	if (lws_jws_encode_b64_element(&jws.map_b64, LJWS_PYLD, p, &tlr,
				       jws.map.buf[LJWS_PYLD],
				       jws.map.len[LJWS_PYLD])) {
		r = __LINE__; goto bail1;
	}

	p += otl - tlr;
	otl = tlr;

	/* add the b64 JOSE header to the b64 map */

	if (lws_jws_encode_b64_element(&jws.map_b64, LJWS_JOSE, p, &tlr,
				       jws.map.buf[LJWS_JOSE],
				       jws.map.len[LJWS_JOSE])) {
		r = __LINE__; goto bail1;
	}

	p += otl - tlr;
	otl = tlr;

	/* prepare the space for the b64 signature in the map */

	if (lws_jws_alloc_element(&jws.map_b64, LJWS_SIG, p, &tlr,
				  (size_t)lws_base64_size(
					jwk->kty == LWS_GENCRYPTO_KTY_AKP ?
					  LWS_GENMLDSA_MAX_SIG_LEN :
					  LWS_JWE_LIMIT_KEY_ELEMENT_BYTES),
				  0)) {
		r = __LINE__; goto bail1;
	}

	/* sign the plaintext */

	n = lws_jws_sign_from_b64(&jose, &jws,
				  (char *)jws.map_b64.buf[LJWS_SIG],
				  jws.map_b64.len[LJWS_SIG]);
	if (n < 0) {
		r = __LINE__; goto bail1;
	}

	/* set the actual b64 signature size */
	jws.map_b64.len[LJWS_SIG] = (uint32_t)n;

	/* create the compact JWS representation */
	if (lws_jws_write_compact(&jws, info->out, *info->out_len)) {
		r = __LINE__; goto bail1;
	}

	*info->out_len = strlen(info->out);

	r = 0;

bail1:
	lws_free(q);

bail:
	jws.map.buf[LJWS_PYLD] = NULL;
	jws.map.len[LJWS_PYLD] = 0;
	lws_jws_destroy(&jws);
	lws_jose_destroy(&jose);

	return r;
}

int
lws_jwt_sign_via_info(struct lws_context *ctx, struct lws_jwk *jwk,
		     const struct lws_jwt_sign_info *info, const char *format,
		     ...)
{
	int ret;
	va_list ap;

	va_start(ap, format);
	ret = lws_jwt_vsign_via_info(ctx, jwk, info, format, ap);
	va_end(ap);

	return ret;
}

int
lws_jwt_sign_compact(struct lws_context *ctx, struct lws_jwk *jwk,
		     const char *alg, char *out, size_t *out_len, char *temp,
		     int tl, const char *format, ...)
{
	struct lws_jwt_sign_info info = {
		.alg		= alg,
		.jose_hdr	= NULL,
		.out		= out,
		.out_len	= out_len,
		.temp		= temp,
		.tl		= tl
	};
	int r = 1;
	va_list ap;

	va_start(ap, format);

	r = lws_jwt_vsign_via_info(ctx, jwk, &info, format, ap);

	va_end(ap);
	return r;
}

/*
 * A nonnegative JSON number, as lejp collected it into ctx->buf, as a uint64.
 * Anything with a sign, an exponent or a leading zero, or that doesn't fit, is
 * refused: atol() and friends turn "-1" into the largest unsigned value there
 * is, stop quietly at the 'e' of "1e30", and are undefined on overflow.  A
 * fraction is dropped, or with \p up set, rounded up to the next whole number.
 */

int
lws_jwt_json_u64(const char *num, int up, uint64_t *u)
{
	uint64_t v = 0;
	int frac = 0;

	if (*num < '0' || *num > '9' ||
	    (*num == '0' && num[1] >= '0' && num[1] <= '9'))
		return 1;

	while (*num >= '0' && *num <= '9') {
		unsigned int d = (unsigned int)(*num++ - '0');

		if (v > (UINT64_MAX - d) / 10)
			return 1;
		v = (v * 10) + d;
	}

	if (*num == '.') {
		num++;
		if (*num < '0' || *num > '9')
			return 1;
		while (*num >= '0' && *num <= '9')
			if (*num++ != '0')
				frac = 1;
	}

	if (*num)
		return 1;

	if (up && frac) {
		if (v == UINT64_MAX)
			return 1;
		v++;
	}

	*u = v;

	return 0;
}

/*
 * The claims lws_jwt_token_sanity() judges.  These are matched against the
 * names of the members of the claims object itself only, so the order must
 * follow the enum.
 */

static const char * const jwt_sanity_paths[] = {
	"iss",
	"aud",
	"nbf",
	"exp",
	"sub",
	"csrf",
};

enum {
	LJTS_NONE,	/* path_match is 1 + the index in jwt_sanity_paths */
	LJTS_ISS,
	LJTS_AUD,
	LJTS_NBF,
	LJTS_EXP,
	LJTS_SUB,
	LJTS_CSRF,

	LJTS_COUNT
};

struct jwt_sanity {
	const char	*want[LJTS_COUNT]; /* what a string claim must be */
	char		*sub;
	size_t		sub_len;
	size_t		pos;	/* length so far of the string being read */
	uint64_t	nbf;
	uint64_t	exp;
	uint8_t		cur;	/* LJTS_ of the member being read, or 0 */
	uint8_t		seen;	/* b(LJTS_): the claim appeared */
	uint8_t		ok;	/* b(LJTS_): the claim is acceptable */
	uint8_t		in_aud_array;
	uint8_t		differs; /* the string being read isn't what we want */
};

static signed char
jwt_sanity_cb(struct lejp_ctx *ctx, char reason)
{
	struct jwt_sanity *js = (struct jwt_sanity *)ctx->user;
	size_t wl;

	if (reason == LEJPCB_PAIR_NAME) {
		/*
		 * Only the members of the claims object itself are claims:
		 * ctx->sp is 0 only for those.  A same-named member of some
		 * nested object or array is somebody else's business, and
		 * must not be able to stand in for the claim.
		 */
		if (ctx->sp)
			return 0;

		js->cur = LJTS_NONE;

		/* claims the caller didn't ask about are not judged */

		if (!ctx->path_match ||
		    (ctx->path_match == LJTS_SUB && !js->sub) ||
		    (ctx->path_match == LJTS_CSRF && !js->want[LJTS_CSRF]))
			return 0;

		/*
		 * RFC7519 4: claim names must be unique.  Taking either the
		 * first or the last lets member order decide what we judge,
		 * and another party reading the same token may take the other.
		 */
		if (js->seen & (1 << ctx->path_match))
			return -1;

		js->seen = (uint8_t)(js->seen | (1 << ctx->path_match));
		js->cur = ctx->path_match;

		return 0;
	}

	if (js->cur == LJTS_NONE)
		/* part of a member we don't judge, at whatever depth */
		return 0;

	/*
	 * This is the value of a claim we judge.  Each has exactly one JSON
	 * type that is acceptable (aud, two): any other refuses the token, so
	 * nothing below ever sees inside a nested object.
	 */

	switch (reason) {
	case LEJPCB_VAL_STR_START:
		if (js->cur == LJTS_NBF || js->cur == LJTS_EXP)
			return -1;
		js->pos = 0;
		js->differs = 0;
		break;

	case LEJPCB_VAL_STR_CHUNK:
	case LEJPCB_VAL_STR_END:
		/*
		 * lejp hands us a long string in pieces, with any JSON escapes
		 * already decoded (and refuses \u0000, so there are no
		 * embedded NULs to end a comparison early)
		 */
		if (js->cur == LJTS_SUB) {
			/*
			 * A subject that doesn't fit is refused, not
			 * truncated: two different subjects must not be able
			 * to become the same one
			 */
			if (js->pos + ctx->npos >= js->sub_len)
				return -1;
			memcpy(js->sub + js->pos, ctx->buf, ctx->npos);
			js->pos += ctx->npos;
			js->sub[js->pos] = '\0';
			if (reason == LEJPCB_VAL_STR_END && js->pos)
				js->ok = (uint8_t)(js->ok | (1 << LJTS_SUB));
			break;
		}

		wl = strlen(js->want[js->cur]);
		if (js->pos + ctx->npos > wl ||
		    lws_timingsafe_bcmp(js->want[js->cur] + js->pos, ctx->buf,
					ctx->npos))
			js->differs = 1;
		js->pos += ctx->npos;

		/* for an aud array, any one of the elements may be us */

		if (reason == LEJPCB_VAL_STR_END && !js->differs &&
		    js->pos == wl)
			js->ok = (uint8_t)(js->ok | (1 << js->cur));
		break;

	case LEJPCB_VAL_NUM_INT:
	case LEJPCB_VAL_NUM_FLOAT:
		/*
		 * RFC7519 2: a NumericDate is a JSON number, and may have a
		 * fraction.  Rounding nbf up and exp down means part of a
		 * second can only ever shorten the token's life.
		 */
		if (js->cur == LJTS_NBF) {
			if (lws_jwt_json_u64(ctx->buf, 1, &js->nbf))
				return -1;
		} else {
			if (js->cur != LJTS_EXP ||
			    lws_jwt_json_u64(ctx->buf, 0, &js->exp))
				return -1;
		}
		js->ok = (uint8_t)(js->ok | (1 << js->cur));
		break;

	case LEJPCB_ARRAY_START:
		/* RFC7519 4.1.3: aud may be an array of strings */
		if (js->cur != LJTS_AUD || js->in_aud_array)
			return -1;
		js->in_aud_array = 1;
		break;

	case LEJPCB_ARRAY_END:
		js->in_aud_array = 0;
		break;

	case LEJPCB_VAL_TRUE:
	case LEJPCB_VAL_FALSE:
	case LEJPCB_VAL_NULL:
	case LEJPCB_OBJECT_START:
		return -1;

	default:
		break;
	}

	return 0;
}

int
lws_jwt_token_sanity(const char *in, size_t in_len,
		     const char *iss, const char *aud,
		     const char *csrf_in,
		     char *sub, size_t sub_len, unsigned long *expiry_unix_time)
{
	uint64_t now = (uint64_t)lws_now_secs();
	struct jwt_sanity js;
	struct lejp_ctx *ctx;
	unsigned long exp;
	int m;

	if (sub && sub_len)
		sub[0] = '\0';

	if (!in || !iss || !aud || in_len > INT_MAX || (sub && !sub_len))
		return 1;

	memset(&js, 0, sizeof(js));
	js.want[LJTS_ISS]	= iss;
	js.want[LJTS_AUD]	= aud;
	js.want[LJTS_CSRF]	= csrf_in;
	js.sub			= sub;
	js.sub_len		= sub_len;

	/*
	 * The claims are read with a real JSON parser.  Looking for the text
	 * "name": instead finds it at any depth and takes the first one, so
	 * anything that puts a nested object ahead of the real claim, eg, an
	 * issuer copying user-controlled data into the token, got to choose
	 * what we judged.
	 *
	 * The lejp_ctx is too big for small targets' stacks.
	 */

	ctx = lws_malloc(sizeof(*ctx), __func__);
	if (!ctx)
		return 1;

	lejp_construct(ctx, jwt_sanity_cb, &js, jwt_sanity_paths,
		       LWS_ARRAY_SIZE(jwt_sanity_paths));
	m = lejp_parse(ctx, (const unsigned char *)in, (int)in_len);
	lejp_destruct(ctx);
	lws_free(ctx);

	/*
	 * The payload must be one whole JSON object, and nothing else... lejp
	 * tells us how much of in was left over once the object closed.
	 */

	if (m < 0) {
		lwsl_notice("%s: unusable claims: %s\n", __func__,
			    m == LEJP_CONTINUE ? "incomplete" :
			    m == LEJP_REJECT_CALLBACK ? "refused" :
						lejp_error_to_string(m));
		goto bail;
	}

	while (m) {
		char c = in[in_len - (size_t)m];

		if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
			lwsl_notice("%s: junk after claims\n", __func__);
			goto bail;
		}
		m--;
	}

	/*
	 * It has our issuer?
	 */

	if (!(js.ok & (1 << LJTS_ISS))) {
		lwsl_notice("%s: iss mismatch\n", __func__);
		goto bail;
	}

	/*
	 * ... it is indended for us to consume? (this is set
	 * to the public base url for this sai instance)
	 */

	if (!(js.ok & (1 << LJTS_AUD))) {
		lwsl_notice("%s: aud mismatch\n", __func__);
		goto bail;
	}

	/*
	 * ...it's not too early for it?
	 */

	if (!(js.ok & (1 << LJTS_NBF)) || js.nbf > now) {
		lwsl_notice("%s: nbf fail\n", __func__);
		goto bail;
	}

	/*
	 * ... and not too late for it?  RFC7519 4.1.4: it must not be accepted
	 * "on or after" its exp.
	 */

	if (!(js.ok & (1 << LJTS_EXP)) || js.exp <= now) {
		lwsl_notice("%s: exp fail %llu vs %llu\n", __func__,
			    (unsigned long long)js.exp,
			    (unsigned long long)now);
		goto bail;
	}

	/*
	 * Caller cares about subject?  Then we must have it, and it can't be
	 * empty.
	 */

	if (sub && !(js.ok & (1 << LJTS_SUB))) {
		lwsl_notice("%s: missing subject\n", __func__);
		goto bail;
	}

	/*
	 * If caller has been told a Cross Site Request Forgery (CSRF) nonce,
	 * require this JWT to express the same CSRF... this makes generated
	 * links for dangerous privileged auth'd actions expire with the JWT
	 * that was accessing the site when the links were generated.  And it
	 * leaves an attacker not knowing what links to synthesize unless he
	 * can read the token or pages generated with it.
	 *
	 * Using this is very good for security, but it implies you must refresh
	 * generated pages still when the auth token is expiring (and the user
	 * must log in again).
	 */

	if (csrf_in && !(js.ok & (1 << LJTS_CSRF))) {
		lwsl_notice("%s: csrf mismatch\n", __func__);
		goto bail;
	}

	if (expiry_unix_time) {
		/* where unsigned long is 32-bit, a later exp saturates */
		exp = (unsigned long)js.exp;
		if ((uint64_t)exp != js.exp)
			exp = ~0ul;
		*expiry_unix_time = exp;
	}

	return 0;

bail:
	/* a refused token leaves no subject behind */
	if (sub && sub_len)
		sub[0] = '\0';

	return 1;
}
