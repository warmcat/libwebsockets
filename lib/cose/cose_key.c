/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2021 Andy Green <andy@warmcat.com>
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
 * cose_key code
 */

#include "private-lib-core.h"
//#include "private-lib-jose.h"

#define lwsl_cose lwsl_notice
#define lwsl_hexdump_cose lwsl_hexdump_notice

// #define VERBOSE 1

struct lws_cose_key_parse_state {
	struct lws_cose_key		*ck;
	/**< single key created here if pkey_set is NULL */
	char				buf[LWS_GENMLDSA_MAX_PK_LEN + 1];
	/**< enough for an 8Kb RSA key, or an ML-DSA-87 public key, only needed
	 * during parse */
	lws_cose_key_import_callback	per_key_cb;
	lws_dll2_owner_t		*pkey_set;
	/**< if non-NULL, expects a [ key set ], else single key */
	lws_dll2_owner_t		import_set;
	/**< this import's keys, only moved to *pkey_set if it succeeds */
	void				*user;
	size_t				pos;
	int				cose_state;
	cose_param_t			seen[16];
	int				seen_count;
	int				gencrypto_eidx;
	int				meta_idx;
	int				key_count;
	unsigned short			possible;
	unsigned char			blob_ok;
	/**< VAL_BLOB_START accepted the blob in flight and its destination */
};

/*
 * Each element of a COSE_KeySet array costs us a ~350-byte lws_cose_key_t that
 * lives until the caller destroys the set, and the cheapest element that does
 * not fail the parse is one byte (eg, `null`).  Cap how many we will make.
 */
#define LWS_COSE_MAX_KEYSET_KEYS	64

/*
 * A COSE key representation is a CBOR map with a specified structure.  The
 * keys are
 *
 * 	LWSCOSE_WKK_KTY			MUST	  int / tstr
 *	LWSCOSE_WKK_KID			OPT       bstr
 *	LWSCOSE_WKK_ALG			OPT	  int / tstr
 *	LWSCOSE_WKK_KEY_OPS		OPT	  [ + (int / tstr) ]
 *	LWSCOSE_WKK_BASE_IV		OPT	  bstr
 */

#if defined(_DEBUG)

static const char *meta_names[] = {
	"kty", "kid", "use", "key_ops", "base_iv", "alg"
};

static const char *oct_names[] = {
	"k"
};

static const char *rsa_names[] = {
	"e", "n", "d", "p", "q", "dp", "dq", "qi", "other", "ri", "di", "ti"
};

static const char *ec_names[] = {
	"crv", "x", "d", "y",
};

static const char *akp_names[] = {
	"pub", "priv",
};

void
lws_cose_key_dump(const struct lws_cose_key *ck)
{
	const char **enames;
	char hex[2048];
	int elems;
	int n;

	(void)enames;
	(void)meta_names;

	switch (ck->gencrypto_kty) {

	case LWS_GENCRYPTO_KTY_OCT:
		elems = LWS_GENCRYPTO_OCT_KEYEL_COUNT;
		enames = oct_names;
		break;
	case LWS_GENCRYPTO_KTY_RSA:
		elems = LWS_GENCRYPTO_RSA_KEYEL_COUNT;
		enames = rsa_names;
		break;
	case LWS_GENCRYPTO_KTY_EC:
		elems = LWS_GENCRYPTO_EC_KEYEL_COUNT;
		enames = ec_names;
		break;
	case LWS_GENCRYPTO_KTY_OKP:
		elems = LWS_GENCRYPTO_OKP_KEYEL_COUNT;
		enames = ec_names; /* okp uses same names as ec basically, crv, x, d */
		break;
	case LWS_GENCRYPTO_KTY_AKP:
		elems = LWS_GENCRYPTO_MLDSA_KEYEL_COUNT;
		enames = akp_names;
		break;

	default:
		lwsl_err("%s: jwk %p: unknown type\n", __func__, ck);

		return;
	}

	lwsl_cose("%s: cose_key %p, kty: %lld (gc %d)\n", __func__, ck,
			(long long)ck->kty, ck->gencrypto_kty);

	for (n = 0; n < LWS_COUNT_COSE_KEY_ELEMENTS; n++) {
		if (ck->meta[n].buf) {
			lws_hex_from_byte_array(ck->meta[n].buf, ck->meta[n].len,
						hex, sizeof(hex));
			lwsl_cose("  meta: %s: %s\n", meta_names[n], hex);
		}
	}

	for (n = 0; n < elems; n++) {
		if (ck->e[n].buf) {
			lws_hex_from_byte_array(ck->e[n].buf, ck->e[n].len,
						hex, sizeof(hex));
			lwsl_cose("  e: %s: %s\n", enames[n], hex);
		}
	}
}
#endif

static const char * const kty_strings[] = { NULL,
	"OKP", "EC2", "RSA", "SYMMETRIC", "HSS_LMS", "WALNUTDSA", "AKP"
};

int
lws_cose_alg_to_mldsa(cose_param_t cose_alg)
{
	switch (cose_alg) {
	case LWSCOSE_WKAMLDSA_ALG_ML_DSA_44:
		return LWS_GENMLDSA_ML_DSA_44;
	case LWSCOSE_WKAMLDSA_ALG_ML_DSA_65:
		return LWS_GENMLDSA_ML_DSA_65;
	case LWSCOSE_WKAMLDSA_ALG_ML_DSA_87:
		return LWS_GENMLDSA_ML_DSA_87;
	}

	return -1;
}

int
lws_cose_key_checks(const lws_cose_key_t *key, int64_t kty, cose_param_t alg,
		    int key_op, const char *crv)
{
	const struct lws_gencrypto_keyelem *ke;

	/*
	 * we ourselves have to have a very clear idea what we need, even if
	 * matches are optional in the key itself
	 */
	assert(key);
	assert(kty);
	assert(alg);
	assert(key_op);
	/*
	 * The expected curve is only imposed from outside for EC2, where the
	 * alg pins it.  OKP keys bring their own curve (Ed25519 / Ed448) since
	 * EdDSA does not pin one, so crv is NULL for them.
	 */
	assert(kty != LWSCOSE_WKKTV_EC2 || crv);

	/* RFC8152 8.1:
	 *
	 * The 'kty' field MUST be present, and it MUST be '...'.
	 *
	 * But kty can come as an int or a string, but we convert well-known
	 * kty ints to the corresponding string representation at key import
	 */
	if (!kty || kty >= (int)LWS_ARRAY_SIZE(kty_strings)) {
		/* we don't understand it */
		lwsl_notice("%s: unknown kty %d\n", __func__, (int)kty);
		goto bail;
	}

	/*
	 * meta[KTY] is the optional *string* form and only exists for imported
	 * keys.  key->kty is set for imported and generated keys alike, and is
	 * what decides the meaning of the e[] elements, so that is what has to
	 * be checked... testing only the string let a generated EC2 / RSA key
	 * pass the SYMMETRIC arm, where e[0] (which for those is the public
	 * curve name / public exponent) would have been used as the HMAC
	 * secret, ie, MAC forgery with entirely public material.
	 */

	if (key->kty != kty) {
		lwsl_notice("%s: key kty %d, wanted %d\n", __func__,
			    (int)key->kty, (int)kty);
		goto bail;
	}

	ke = &key->meta[COSEKEY_META_KTY];
	if (ke->buf && (strlen(kty_strings[kty]) != ke->len ||
			memcmp(kty_strings[kty], ke->buf, ke->len))) {
		lwsl_notice("%s: key is of wrong kty\n", __func__);
		lwsl_hexdump_notice(ke->buf, ke->len);
		goto bail;
	}

	/* ...
	 * If the 'alg' field is present, it MUST match the ... signature
	 * algorithm being used.
	 *
	 * We attempt to convert key alg text representations to a well-known
	 * index, if we can't, then we don't know the alg anyway and should fail
	 * it
	 */

	if (!key->cose_alg && key->meta[COSEKEY_META_ALG].buf) {
		lwsl_notice("%s: alg fail 1\n", __func__);
		goto bail;
	}

	if (key->cose_alg && /* accept it being absent altogether */
	    key->cose_alg != alg) {
		lwsl_notice("%s: alg fail 2\n", __func__);

		goto bail;
	}

	/*
	 * RFC9964 3: but an AKP key must have its alg, which says what its pub
	 * and priv are.  For ML-DSA, priv is the 32-byte seed.
	 */

	if (kty == LWSCOSE_WKKTV_AKP) {
		int a = lws_cose_alg_to_mldsa(alg);
		const struct lws_genmldsa_info *info = a < 0 ? NULL :
				lws_genmldsa_info((enum lws_genmldsa_alg)a);

		if (!info || key->cose_alg != alg ||
		    key->e[LWS_GENCRYPTO_MLDSA_KEYEL_PK].len != info->pk_len ||
		    (key_op == LWSCOSE_WKKO_SIGN &&
		     key->e[LWS_GENCRYPTO_MLDSA_KEYEL_SEED].len !=
						LWS_GENMLDSA_SEED_LEN)) {
			lwsl_notice("%s: AKP key not usable for alg %d\n",
				    __func__, (int)alg);
			goto bail;
		}
	}

	/* ...
	 * If the 'key_ops' field is present, it MUST include 'sign' / 'verify'
	 * when creating /verifying an ... signature.
	 */

	ke = &key->meta[COSEKEY_META_KEY_OPS];
	if (ke->buf && ke->len) {
		/*
		 * RFC9052 7 gives MACs their own ops, but callers of
		 * lws_cose_key_generate() naturally ask for sign / verify, so
		 * accept the signature op as a synonym for the corresponding
		 * MAC op.  The sign vs verify separation, which is the point
		 * of the check, is kept either way.
		 */
		int alt = key_op;
		uint32_t n;

		if (key_op == LWSCOSE_WKKO_MAC_CREATE)
			alt = LWSCOSE_WKKO_SIGN;
		if (key_op == LWSCOSE_WKKO_MAC_VERIFY)
			alt = LWSCOSE_WKKO_VERIFY;

		for (n = 0; n < ke->len; n++)
			if (ke->buf[n] == key_op || ke->buf[n] == alt)
				break;

		if (n == ke->len) {
			lwsl_notice("%s: key_ops does not allow op %d\n",
				    __func__, key_op);
			goto bail;
		}
	}

	/*
	 * If it's related to EC, check there is a curve associated with the
	 * key, and check it is what we expect
	 */

	if (kty == LWSCOSE_WKKTV_OKP) {
		/*
		 * EdDSA works with either Ed25519 or Ed448, so the curve
		 * comes from the key rather than the alg.  The crypto layer
		 * accepts the same names, with or without a counted NUL.
		 * Compare by length + memcmp since key elements are not
		 * guaranteed NUL-terminated.
		 */
		static const struct okp_curve {
			const char	*name;
			size_t		len;
		} okp_curves[] = {
			{ "Ed25519",	7 },
			{ "Ed448",	5 },
		};
		size_t n;

		ke = &key->e[LWS_GENCRYPTO_OKP_KEYEL_CRV];

		if (!ke->buf)
			goto bail;

		for (n = 0; n < LWS_ARRAY_SIZE(okp_curves); n++)
			if (ke->len >= okp_curves[n].len &&
			    ke->len <= okp_curves[n].len + 1 &&
			    !memcmp(ke->buf, okp_curves[n].name,
				    okp_curves[n].len))
				break;

		if (n == LWS_ARRAY_SIZE(okp_curves)) {
			lwsl_notice("%s: OKP curve not usable with EdDSA\n",
					__func__);
			goto bail;
		}
	} else if (kty == LWSCOSE_WKKTV_EC2) {
		ke = &key->e[LWS_GENCRYPTO_EC_KEYEL_CRV];

		if (!ke->buf)
			goto bail;
		if (ke->len != strlen(crv))
			goto bail;
		if (memcmp(ke->buf, crv, ke->len))
			goto bail;
	}

	/* We're willing to use this key for this operation */

	return 0;

bail:
	lwsl_notice("%s: key rejected\n", __func__);

	return 1;
}


static int
lws_ck_set_el(struct lws_gencrypto_keyelem *e, char *in, size_t len)
{
	/*
	 * The CBOR can drive us here more than once for the same element (eg,
	 * an array where a single value was expected)... wipe and free what is
	 * already there, or it becomes an unreachable heap leak of key
	 * material that the attacker chooses the size of
	 */

	if (e->buf) {
		lws_explicit_bzero(e->buf, e->len);
		lws_free_set_NULL(e->buf);
		e->len = 0;
	}

	e->buf = lws_malloc(len + 1, "ck");
	if (!e->buf)
		return -1;

	memcpy(e->buf, in, len);
	e->buf[len] = '\0';
	e->len = (uint32_t)len;

	return 0;
}

static struct {
	const char *curve;
	cose_param_t cose_id;
} cose_curves[] = {
	{ "P-256",	LWSCOSE_WKEC_P256 },
	{ "P-384",	LWSCOSE_WKEC_P384 },
	{ "P-521",	LWSCOSE_WKEC_P521 },
	{ "X25519",	LWSCOSE_WKEC_X25519 },
	{ "X448",	LWSCOSE_WKEC_X448 },
	/*
	 * The OKP curve names are case-sensitive and must match the crypto
	 * backend's expectations (and RFC8037's spellings) exactly
	 */
	{ "Ed25519",	LWSCOSE_WKEC_ED25519 },
	{ "Ed448",	LWSCOSE_WKEC_ED448 },
	{ "SECP256K1",	LWSCOSE_WKEC_SECP256K1 },
};

/* 0 means failed */

static cose_param_t
lws_cose_curve_name_to_id(const char *curve)
{
	int n;

	for (n = 0; n < (int)LWS_ARRAY_SIZE(cose_curves); n++)
		if (!strcmp(cose_curves[n].curve, curve))
			return cose_curves[n].cose_id;

	return 0;
}

static const char *
lws_cose_curve_id_to_name(cose_param_t id)
{
	int n;

	for (n = 0; n < (int)LWS_ARRAY_SIZE(cose_curves); n++)
		if (cose_curves[n].cose_id == id)
			return cose_curves[n].curve;

	return 0;
}

static const char * const wk_algs[] = {
	"ES256", "ES384", "ES512", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"
};
static signed char wk_alg_indexes[] = {
	LWSCOSE_WKAECDSA_ALG_ES256,
	LWSCOSE_WKAECDSA_ALG_ES384,
	LWSCOSE_WKAECDSA_ALG_ES512,
	LWSCOSE_WKAMLDSA_ALG_ML_DSA_44,
	LWSCOSE_WKAMLDSA_ALG_ML_DSA_65,
	LWSCOSE_WKAMLDSA_ALG_ML_DSA_87,
};

/*
 * Is there another key in the set with the same kid as ck?
 */

static int
lws_cose_key_kid_in_set(lws_dll2_owner_t *set, lws_cose_key_t *ck)
{
	struct lws_gencrypto_keyelem *k1 = &ck->meta[COSEKEY_META_KID];

	if (!k1->buf)
		return 0;

	lws_start_foreach_dll(struct lws_dll2 *, d, lws_dll2_get_head(set)) {
		lws_cose_key_t *o = lws_container_of(d, lws_cose_key_t, list);
		struct lws_gencrypto_keyelem *k2 = &o->meta[COSEKEY_META_KID];

		if (o != ck && k2->buf && k1->len == k2->len &&
		    !memcmp(k1->buf, k2->buf, k1->len))
			return 1;
	} lws_end_foreach_dll(d);

	return 0;
}

static signed char
cb_cose_key(struct lecp_ctx *ctx, char reason)
{
	struct lws_cose_key_parse_state *cps =
			(struct lws_cose_key_parse_state *)ctx->user;
	struct lws_gencrypto_keyelem *ke = NULL;
	const char *p;
	int n;

#if defined(VERBOSE)
	lwsl_notice("%s: reason %d, path %s, ord %u, ppos %d\n", __func__,
			reason & 0x3f,
			ctx->path, ctx->st[ctx->sp - 1].ordinal,
			ctx->pst[ctx->pst_sp].ppos);
#endif

	/*
	 * The value arms below take "we are inside a container" (ctx->sp) to
	 * mean "we are inside a key map".  It isn't: a top-level
	 * indefinite-length string also pushes a level, and the scalars and
	 * blobs inside it then arrive here with no key allocated, so a label
	 * followed by a bstr reaches lws_ck_set_el() through a NULL cps->ck.
	 * Nothing that carries a value is meaningful before the key map
	 * (or key set array item) that creates the key has started.
	 */
	if (!cps->ck &&
	    ((reason & LECP_FLAG_CB_IS_VALUE) ||
	     reason == LECPCB_VAL_STR_START ||
	     reason == LECPCB_VAL_BLOB_START ||
	     reason == LECPCB_PAIR_NAME ||
	     reason == LECPCB_LITERAL_CBOR)) {
		lwsl_warn("%s: value before any key\n", __func__);
		goto bail;
	}

	switch (reason) {
	case LECPCB_OBJECT_START:
		if (cps->ck)
			break;
		cps->ck = lws_zalloc(sizeof(*cps->ck), __func__);
		if (!cps->ck)
			goto bail;
		cps->cose_state = 0;
		cps->meta_idx = -1;
		cps->gencrypto_eidx = -1;
		cps->seen_count = 0;

		if (cps->pkey_set)
			lws_dll2_add_tail(&cps->ck->list, &cps->import_set);
		break;
	case LECPCB_ARRAY_ITEM_START:
		if (cps->pkey_set && ctx->pst[ctx->pst_sp].ppos == 2) {
			if (++cps->key_count > LWS_COSE_MAX_KEYSET_KEYS) {
				lwsl_warn("%s: too many keys in set\n",
						__func__);
				goto bail;
			}
			cps->ck = lws_zalloc(sizeof(*cps->ck), __func__);
			if (!cps->ck)
				goto bail;
			cps->cose_state = 0;
			cps->meta_idx = -1;
			cps->gencrypto_eidx = -1;
			cps->seen_count = 0;

			if (cps->pkey_set)
				lws_dll2_add_tail(&cps->ck->list, &cps->import_set);
		}
		break;
	case LECPCB_ARRAY_ITEM_END:
		if (cps->pkey_set && ctx->pst[ctx->pst_sp].ppos == 2) {

			/*
			 * Every member of the set has to be a key we can
			 * actually use... only the last one used to be checked
			 * (in lws_cose_key_import()), so an element that is
			 * not a map at all, or a map carrying just a kid,
			 * stayed in the set: it can then shadow a real key,
			 * since lws_cose_key_from_set() returns the first kid
			 * match (or the head, for a kid-less lookup).  It was
			 * also handed to the application's per_key_cb.
			 */

			if (!cps->ck || cps->ck->gencrypto_kty ==
						LWS_GENCRYPTO_KTY_UNKNOWN) {
				lwsl_warn("%s: key set member has no kty\n",
						__func__);
				goto bail;
			}

			/*
			 * ...and its kid must be unique in the set: lookups
			 * take the first match, so a later member with a
			 * colliding kid (a usable key of the attacker's own)
			 * would shadow nothing, but an earlier one shadows
			 * the genuine key for every signature naming it.  The
			 * set it joins is the keys the caller already had and
			 * the ones this import made so far.
			 */

			if (lws_cose_key_kid_in_set(cps->pkey_set, cps->ck) ||
			    lws_cose_key_kid_in_set(&cps->import_set,
						    cps->ck)) {
				lwsl_warn("%s: duplicate kid in key set\n",
					  __func__);
				goto bail;
			}

			/*
			 * The application may refuse the key by returning
			 * nonzero, which halts the import like the JWK one
			 * does: it used to be ignored, so a key an admission
			 * filter rejected stayed in the set
			 */

			if (cps->per_key_cb &&
			    cps->per_key_cb(cps->ck, cps->user)) {
				lwsl_notice("%s: user cb halts import\n",
					    __func__);
				goto bail;
			}
		}
		break;
	case LECPCB_TAG_START:
		if (ctx->item.u.u64 != LWSCOAP_CONTENTFORMAT_COSE_KEY) {
			lwsl_warn("%s: unexpected tag\n", __func__);
			goto bail;
		}
		break;

	case LECPCB_VAL_NUM_INT:
	case LECPCB_VAL_NUM_UINT:
		if (!ctx->sp) {
			lwsl_warn("%s: unexpected uint %d, ppos %d\n",
				  __func__, ctx->sp, ctx->pst[ctx->sp].ppos);
			goto bail;
		}

		if (!lecp_parse_map_is_key(ctx)) {
			const char *kty_str;

			/* value part of map */

			switch (cps->cose_state) {
			case LWSCOSE_WKK_KTY:
				assert(cps->ck);
				cps->ck->kty = (int)ctx->item.u.u64;

				/* convert the cose key type to gencrypto one */
				switch (ctx->item.u.u64) {
				case LWSCOSE_WKKTV_OKP:
					cps->ck->gencrypto_kty =
							LWS_GENCRYPTO_KTY_OKP;
					kty_str = "OKP";
					break;
				case LWSCOSE_WKKTV_EC2:
					kty_str = "EC2";
					cps->ck->gencrypto_kty =
							LWS_GENCRYPTO_KTY_EC;
					break;
				case LWSCOSE_WKKTV_RSA:
					kty_str = "RSA";
					cps->ck->gencrypto_kty =
							LWS_GENCRYPTO_KTY_RSA;
					break;
				case LWSCOSE_WKKTV_SYMMETRIC:
					kty_str = "SYMMETRIC";
					cps->ck->gencrypto_kty =
							LWS_GENCRYPTO_KTY_OCT;
					break;
				case LWSCOSE_WKKTV_AKP:
					kty_str = "AKP";
					cps->ck->gencrypto_kty =
							LWS_GENCRYPTO_KTY_AKP;
					break;
				// case LWSCOSE_WKKTV_HSS_LMS:
				// case LWSCOSE_WKKTV_WALNUTDSA:
				default:
					lwsl_warn("%s: unknown kty\n", __func__);
					goto bail;
				}

				/*
				 * store the string version of the key type...
				 * via the setter, since a bstr kty earlier in
				 * the map may already have put a buffer here
				 * that would otherwise be dropped on the floor
				 */

				if (lws_ck_set_el(&cps->ck->meta[COSEKEY_META_KTY],
						  (char *)kty_str,
						  strlen(kty_str)))
					goto bail;
				break;
			case LWSCOSE_WKK_ALG:
				/*
				 * He can tie the key to a cose alg code
				 */
				cps->ck->cose_alg = (int)ctx->item.u.u64;
				break;
			case LWSCOSE_WKK_KEY_OPS:
				if (!cps->pkey_set &&
				    (ctx->pst[ctx->pst_sp].ppos != 3 ||
				     strcmp(ctx->path, ".[]"))) {
					lwsl_warn("%s: unexpected kops\n",
								__func__);
					goto bail;
				}
				if (cps->pkey_set &&
				    (ctx->pst[ctx->pst_sp].ppos != 5 ||
				     strcmp(ctx->path, "[].[]"))) {
					lwsl_warn("%s: unexpected kops\n",
								__func__);
					goto bail;
				}

				/*
				 * Actually record the op... it used to be
				 * validated and dropped, which meant the
				 * key_ops enforcement in lws_cose_key_checks()
				 * could never fire for an imported key, ie, a
				 * key its producer restricted to eg [verify]
				 * was silently usable to sign.  meta[KEY_OPS]
				 * is a plain byte array, the same as what
				 * lws_cose_key_generate() makes and what the
				 * export side emits.
				 */

				if (ctx->item.u.i64 < 1 ||
				    ctx->item.u.i64 > LWSCOSE_WKKO_MAC_VERIFY) {
					lwsl_warn("%s: bad key_op %d\n",
						  __func__,
						  (int)ctx->item.u.i64);
					goto bail;
				}

				ke = &cps->ck->meta[COSEKEY_META_KEY_OPS];

				/* the export side only emits 10 of them */
				if (ke->len >= 10) {
					lwsl_warn("%s: too many key_ops\n",
								__func__);
					goto bail;
				}

				{
					uint8_t *nb = lws_realloc(ke->buf,
							ke->len + 1, __func__);

					if (!nb)
						goto bail;

					ke->buf = nb;
					ke->buf[ke->len++] =
						(uint8_t)ctx->item.u.u64;
				}
				break;
			case LWSCOSE_WKOKP_CRV:
				cps->ck->cose_curve = (int)ctx->item.u.u64;
				p = lws_cose_curve_id_to_name(cps->ck->cose_curve);
				/* same: replace, don't leak, any earlier crv bstr */
				if (p && lws_ck_set_el(
						&cps->ck->e[LWS_GENCRYPTO_EC_KEYEL_CRV],
						(char *)p, strlen(p)))
					goto bail;
				break;
			default:
				lwsl_warn("%s: uint not allowed in state %d\n",
						__func__, cps->cose_state);
				/* int not allowed in this state */
				goto bail;
			}

			/*
			 * Keep the key_ops state for any further items in
			 * its array
			 */
			if (cps->cose_state != LWSCOSE_WKK_KEY_OPS)
				cps->cose_state = 0;
			break;
		}

		/* key part of map pair */

		/*
		 * Disallow any of these coming more than once
		 */
		cps->cose_state = (int)ctx->item.u.u64;
		for (n = 0 ; n < cps->seen_count; n++)
			if (cps->seen[n] == cps->cose_state) {
				/* dupe */
				lwsl_warn("%s: duplicate map name %d\n",
						__func__, cps->cose_state);
				goto bail;
			}

		if (cps->seen_count >= (int)LWS_ARRAY_SIZE(cps->seen))
			goto bail;
		cps->seen[cps->seen_count++] = cps->cose_state;

		/*
		 * Both of these have to be cleared for *every* label, not just
		 * for the key-element ones... a stale gencrypto_eidx left by a
		 * previous element (whose value was not a bstr, so it was never
		 * consumed) otherwise wins over meta_idx at BLOB_END, and eg a
		 * kid gets installed as a key element instead
		 */
		cps->meta_idx = -1;
		cps->gencrypto_eidx = -1;

		switch ((int)ctx->item.u.u64) {
		case LWSCOSE_WKK_KTY:
			cps->meta_idx = COSEKEY_META_KTY;
			break;
		case LWSCOSE_WKK_KID:
			cps->meta_idx = COSEKEY_META_KID;
			break;
		case LWSCOSE_WKK_ALG:
			cps->meta_idx = COSEKEY_META_ALG;
			break;
		case LWSCOSE_WKK_KEY_OPS:
			cps->meta_idx = COSEKEY_META_KEY_OPS;
			break;
		case LWSCOSE_WKK_BASE_IV:
			cps->meta_idx = COSEKEY_META_BASE_IV;
			break;

		default:
			switch (cps->ck->kty) {
			case LWSCOSE_WKKTV_OKP:
				switch ((int)ctx->item.u.u64) {
				case LWSCOSE_WKOKP_CRV:
					cps->cose_state = LWSCOSE_WKOKP_CRV;
					break;
				case LWSCOSE_WKOKP_X:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_OKP_KEYEL_X;
					break;
				case LWSCOSE_WKOKP_D:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_OKP_KEYEL_D;
					break;
				default:
					goto bail;
				}
				break;
			case LWSCOSE_WKKTV_EC2:
				switch ((int)ctx->item.u.u64) {
				case LWSCOSE_WKECKP_CRV:
					cps->cose_state = LWSCOSE_WKOKP_CRV;
					break;
				case LWSCOSE_WKECKP_X:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_EC_KEYEL_X;
					break;
				case LWSCOSE_WKECKP_Y:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_EC_KEYEL_Y;
					break;
				case LWSCOSE_WKECKP_D:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_EC_KEYEL_D;
					break;
				default:
					goto bail;
				}
				break;
			case LWSCOSE_WKKTV_RSA:
				switch ((int)ctx->item.u.u64) {
				case LWSCOSE_WKKPRSA_N:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_RSA_KEYEL_N;
					break;
				case LWSCOSE_WKKPRSA_E:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_RSA_KEYEL_E;
					break;
				case LWSCOSE_WKKPRSA_D:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_RSA_KEYEL_D;
					break;
				case LWSCOSE_WKKPRSA_P:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_RSA_KEYEL_P;
					break;
				case LWSCOSE_WKKPRSA_Q:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_RSA_KEYEL_Q;
					break;
				case LWSCOSE_WKKPRSA_DP:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_RSA_KEYEL_DP;
					break;
				case LWSCOSE_WKKPRSA_DQ:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_RSA_KEYEL_DQ;
					break;
				case LWSCOSE_WKKPRSA_QINV:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_RSA_KEYEL_QI;
					break;
				case LWSCOSE_WKKPRSA_OTHER:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_RSA_KEYEL_OTHER;
					break;
				case LWSCOSE_WKKPRSA_RI:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_RSA_KEYEL_RI;
					break;
				case LWSCOSE_WKKPRSA_DI:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_RSA_KEYEL_DI;
					break;
				case LWSCOSE_WKKPRSA_TI:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_RSA_KEYEL_TI;
					break;
				default:
					goto bail;
				}
				break;
			case LWSCOSE_WKKTV_SYMMETRIC:
				if (ctx->item.u.i64 != -1 &&
				    ctx->item.u.u64 != LWSCOSE_WKSYMKP_KEY_VALUE)
					goto bail;

				cps->gencrypto_eidx = LWS_GENCRYPTO_OCT_KEYEL_K;
				break;
			case LWSCOSE_WKKTV_AKP:
				switch ((int)ctx->item.u.i64) {
				case LWSCOSE_WKAKP_PUB:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_MLDSA_KEYEL_PK;
					break;
				case LWSCOSE_WKAKP_PRIV:
					cps->gencrypto_eidx =
						LWS_GENCRYPTO_MLDSA_KEYEL_SEED;
					break;
				default:
					goto bail;
				}
				break;
			default:
				lwsl_warn("%s: unknown kty\n", __func__);
				goto bail;
			}
			break;
		}
		break;

	case LECPCB_VAL_BLOB_START:
		if (!ctx->sp || !(ctx->st[ctx->sp - 1].ordinal & 1)) {
			lwsl_warn("%s: unexpected blob\n", __func__);
			goto bail;
		}

		/*
		 * Validate the association of the blob now, collect it into
		 * the temp buf in cps and then alloc and copy it into the
		 * related key element when it's at the end and the size known
		 *
		 * The reset has to happen for every blob including the kid,
		 * since the gencrypto_eidx arm at BLOB_END does not do it
		 */

		cps->pos = 0;
		cps->blob_ok = 0;

		/*
		 * cose_state holds a COSE map *label*, so it has to be
		 * compared against LWSCOSE_WKK_..., not against a
		 * COSEKEY_META_... index into meta[] (COSEKEY_META_KID just
		 * happens to equal LWSCOSE_WKK_KTY, so this used to fire for a
		 * bstr kty and not for the kid it was meant for)
		 */

		if (cps->cose_state == LWSCOSE_WKK_KID) {
			cps->blob_ok = 1;
			break;
		}

		if (cps->gencrypto_eidx >= 0) {
			if (cps->ck->e[cps->gencrypto_eidx].buf) {
				lwsl_warn("%s: e[%d] set twice %d\n", __func__,
						cps->gencrypto_eidx,
						cps->ck->e[cps->gencrypto_eidx].len);
				/* key elements must only come at most once */
				goto bail;
			}
			cps->blob_ok = 1;
			break;
		}
		if (cps->meta_idx >= 0) {

			/*
			 * RFC9052 7.1: key_ops is an array of int / tstr, a
			 * bstr is not a legal key op.  At BLOB_END it would
			 * become meta[KEY_OPS] wholesale, ie, up to 1KB of
			 * unchecked bytes replacing the ops array the integer
			 * arm validated one op at a time, which is exactly
			 * what lws_cose_key_checks() then walks.  Drop it
			 * rather than treat arbitrary bytes as ops: a key with
			 * no ops is no weaker than one whose ops the same
			 * attacker could have removed.
			 */

			if (cps->meta_idx == COSEKEY_META_KEY_OPS) {
				lwsl_warn("%s: ignoring bstr key_ops\n",
						__func__);
				cps->meta_idx = -1;
				cps->cose_state = 0;
				/* accepted, to go nowhere */
				cps->blob_ok = 1;
				break;
			}

			/*
			 * Same for alg (int / tstr): the export side chooses
			 * bstr or tstr by which meta it is, so bytes accepted
			 * here come back out inside a CBOR text string
			 */

			if (cps->meta_idx == COSEKEY_META_ALG) {
				lwsl_warn("%s: bstr alg\n", __func__);
				goto bail;
			}

			cps->blob_ok = 1;
			break;
		}

		goto bail;

	case LECPCB_VAL_BLOB_CHUNK:
	case LECPCB_VAL_BLOB_END:
		/*
		 * Only install what VAL_BLOB_START checked: the refusals
		 * above (bstr alg, bstr key_ops, an element set twice) are
		 * only there, so a blob whose START we did not see, or whose
		 * START we refused, must not reach the key here
		 */
		if (!cps->blob_ok) {
			lwsl_warn("%s: blob without accepted start\n",
				  __func__);
			goto bail;
		}

		if (cps->pos + ctx->npos > sizeof(cps->buf)) {
			lwsl_warn("%s: oversize blob\n", __func__);
			goto bail;
		}
		memcpy(cps->buf + cps->pos, ctx->buf, ctx->npos);
		cps->pos += ctx->npos;

		if (reason == LECPCB_VAL_BLOB_CHUNK)
			break;

		cps->blob_ok = 0;

		/* we have the key element data, let's make the ck element */
		if (cps->gencrypto_eidx >= 0) {

			if (cps->ck->e[cps->gencrypto_eidx].buf)
				break;

			if (lws_ck_set_el(&cps->ck->e[cps->gencrypto_eidx],
					  (char *)cps->buf, cps->pos))
				goto bail;
			cps->gencrypto_eidx = -1;
			break;
		}


		if (cps->meta_idx >= 0) {
			if (lws_ck_set_el(&cps->ck->meta[cps->meta_idx],
					  (char *)cps->buf, cps->pos))
				goto bail;
			cps->meta_idx = -1;
		}
		cps->pos = 0;
		break;
	case LECPCB_VAL_STR_END:
		/* match the integer arm: a top-level string has no map */
		if (!ctx->sp)
			goto bail;

		/*
		 * The crv arm used to lack this guard the alg arm has, so
		 * after `-1:"P-256"` the *next text map label* in the same map
		 * also landed in e[CRV], replacing the real curve with an
		 * attacker-chosen string
		 */

		if (lecp_parse_map_is_key(ctx))
			break;

		if (cps->cose_state == LWSCOSE_WKOKP_CRV) {
			cps->ck->cose_curve = lws_cose_curve_name_to_id(ctx->buf);
			if (cps->ck->kty == LWSCOSE_WKKTV_OKP)
				ke = &cps->ck->e[LWS_GENCRYPTO_OKP_KEYEL_CRV];
			else
				ke = &cps->ck->e[LWS_GENCRYPTO_EC_KEYEL_CRV];
			/*
			 * The curve element is later consumed as a C string,
			 * eg, by the strcmp() table walk at key export, so it
			 * has to be stored NUL-terminated like every other
			 * string element
			 */
			if (lws_ck_set_el(ke, ctx->buf, ctx->npos))
				goto bail;

			/*
			 * Consume the state, like the integer arm does, so a
			 * following array element or value can't come back
			 * round and replace what we just stored
			 */
			cps->cose_state = 0;
			break;
		}

		if (cps->cose_state == LWSCOSE_WKK_ALG) {
			size_t n;

			for (n = 0; n < LWS_ARRAY_SIZE(wk_algs); n++)
				if (ctx->npos == strlen(wk_algs[n]) &&
				    !memcmp(ctx->buf, wk_algs[n], ctx->npos)) {
					cps->ck->cose_alg = wk_alg_indexes[n];
					break;
				}

			if (n == LWS_ARRAY_SIZE(wk_algs))
				/* key is for an alg we don't understand */
				lwsl_warn("%s: key for unknown alg %.*s\n",
					  __func__, (int)ctx->npos, ctx->buf);

			ke = &cps->ck->meta[COSEKEY_META_ALG];
			if (lws_ck_set_el(ke, ctx->buf, ctx->npos))
				goto bail;

			cps->cose_state = 0;
		}

		break;
	}

	return 0;

bail:
	lwsl_warn("%s: bail\n", __func__);
	lws_cose_key_destroy(&cps->ck);
	/* only what this import made, never the caller's existing keys */
	lws_cose_key_set_destroy(&cps->import_set);

	return -1;
}

void
lws_cose_key_destroy_elements(struct lws_gencrypto_keyelem *el, int m)
{
	int n;

	if (!el)
		return;

	for (n = 0; n < m; n++)
		if (el[n].buf) {
			/* wipe all key material when it goes out of scope */
			lws_explicit_bzero(el[n].buf, el[n].len);
			lws_free_set_NULL(el[n].buf);
			el[n].len = 0;
		}
}

void
lws_cose_key_destroy(struct lws_cose_key **pck)
{
	struct lws_cose_key *ck = *pck;

	if (!ck)
		return;

	lws_dll2_remove(&ck->list);

	lws_cose_key_destroy_elements(ck->e, LWS_ARRAY_SIZE(ck->e));
	lws_cose_key_destroy_elements(ck->meta, LWS_ARRAY_SIZE(ck->meta));

	lws_free_set_NULL(*pck);
}

static int
lws_cose_key_set_memb_remove(struct lws_dll2 *d, void *user)
{
	lws_cose_key_t *ck = lws_container_of(d, lws_cose_key_t, list);

	lws_dll2_remove(d);
	lws_cose_key_destroy(&ck);

	return 0;
}

/*
 * The per-member checks at LECPCB_ARRAY_ITEM_END, applied once more to
 * everything the import made before it is handed over, so they do not rest
 * only on lecp pairing each member's ITEM_START with an ITEM_END
 */

static int
lws_cose_key_import_memb_check(struct lws_dll2 *d, void *user)
{
	struct lws_cose_key_parse_state *cps =
			(struct lws_cose_key_parse_state *)user;
	lws_cose_key_t *ck = lws_container_of(d, lws_cose_key_t, list);

	return ck->gencrypto_kty == LWS_GENCRYPTO_KTY_UNKNOWN ||
	       lws_cose_key_kid_in_set(cps->pkey_set, ck) ||
	       lws_cose_key_kid_in_set(&cps->import_set, ck);
}

static int
lws_cose_key_set_memb_move(struct lws_dll2 *d, void *user)
{
	lws_dll2_remove(d);
	lws_dll2_add_tail(d, (lws_dll2_owner_t *)user);

	return 0;
}

void
lws_cose_key_set_destroy(lws_dll2_owner_t *o)
{
	lws_dll2_foreach_safe(o, NULL, lws_cose_key_set_memb_remove);
}

lws_cose_key_t *
lws_cose_key_from_set(lws_dll2_owner_t *set, const uint8_t *kid, size_t kl)
{
	lws_start_foreach_dll(struct lws_dll2 *, p, lws_dll2_get_head(set)) {
		lws_cose_key_t *ck = lws_container_of(p, lws_cose_key_t, list);
		struct lws_gencrypto_keyelem *ke = &ck->meta[COSEKEY_META_KID];

		if (!kid) /* always the first then */
			return ck;

		if (ke->buf && ke->len == (uint32_t)kl &&
		    !memcmp(ke->buf, kid, ke->len))
			return ck;

	} lws_end_foreach_dll(p);

	return NULL;
}

lws_cose_key_t *
lws_cose_key_generate(struct lws_context *context, cose_param_t cose_kty,
		      int use_mask, int bits, const char *curve,
		      const uint8_t *kid, size_t kl)
{
	struct lws_gencrypto_keyelem *ke;
	lws_cose_key_t *ck;
	size_t sn;
	int n;

	ck = lws_zalloc(sizeof(*ck), __func__);
	if (!ck)
		return NULL;

	ck->kty = cose_kty;
	ck->private_key = 1;

	if (use_mask & 0xfffe) {
		int count = 0;

		for (n = 1; n < 15; n++)
			if (use_mask & (1 << n))
				count++;
		ke = &ck->meta[COSEKEY_META_KEY_OPS];
		ke->buf = lws_malloc((size_t)count, __func__);
		if (!ke->buf)
			goto fail;
		ke->len = (uint32_t)count;
		count = 0;
		for (n = 1; n < 15; n++)
			if (use_mask & (1 << n))
				ke->buf[count++] = (uint8_t)n;
	}

	if (kid) {
		ke = &ck->meta[COSEKEY_META_KID];
		ke->buf = lws_malloc(kl, __func__);
		if (!ke->buf)
			goto fail;
		ke->len = (uint32_t)kl;
		memcpy(ke->buf, kid, ke->len);
	}

	switch (cose_kty) {
	case LWSCOSE_WKKTV_RSA:
		{
			struct lws_genrsa_ctx ctx;

			memset(&ctx, 0, sizeof(ctx));
			ck->gencrypto_kty = LWS_GENCRYPTO_KTY_RSA;

			lwsl_notice("%s: generating %d bit RSA key\n",
					__func__, bits);
			n = lws_genrsa_new_keypair(context, &ctx,
						   LGRSAM_PKCS1_1_5,
						   ck->e, bits);
			lws_genrsa_destroy(&ctx);
			if (n) {
				lwsl_err("%s: problem generating RSA key\n",
						__func__);
				goto fail;
			}
		}
		break;
	case LWSCOSE_WKKTV_SYMMETRIC:

		ck->gencrypto_kty = LWS_GENCRYPTO_KTY_OCT;
		sn = (unsigned int)lws_gencrypto_bits_to_bytes(bits);
		ke = &ck->e[LWS_GENCRYPTO_OCT_KEYEL_K];
		ke->buf = lws_malloc(sn, "oct");
		if (!ke->buf)
			goto fail;
		ke->len = (uint32_t)sn;
		if (lws_get_random(context, ke->buf, sn) != sn) {
			lwsl_err("%s: problem getting random\n", __func__);
			goto fail;
		}
		break;

	case LWSCOSE_WKKTV_OKP:
	case LWSCOSE_WKKTV_EC2:
	{
		struct lws_genec_ctx ctx;

		memset(&ctx, 0, sizeof(ctx));

		if (cose_kty == LWSCOSE_WKKTV_OKP)
			ck->gencrypto_kty = LWS_GENCRYPTO_KTY_OKP;
		else
			ck->gencrypto_kty = LWS_GENCRYPTO_KTY_EC;

		if (!curve) {
			lwsl_err("%s: must have a named curve\n", __func__);

			goto fail;
		}

		if (cose_kty == LWSCOSE_WKKTV_OKP) {
			if (lws_geneddsa_create(&ctx, context, NULL))
				goto fail;
			lwsl_notice("%s: generating EdDSA key on curve %s\n", __func__,
					curve);
			n = lws_geneddsa_new_keypair(&ctx, curve, ck->e);
			lws_genec_destroy(&ctx);
			if (n) {
				lwsl_err("%s: problem generating EdDSA key\n", __func__);
				goto fail;
			}
			ck->e[LWS_GENCRYPTO_OKP_KEYEL_CRV].len = (uint32_t)strlen(curve);
		} else {
			if (lws_genecdsa_create(&ctx, context, NULL))
				goto fail;
			ctx.genec_alg = LEGENEC_ECDSA;
			lwsl_notice("%s: generating ECDSA key on curve %s\n", __func__,
					curve);
			n = lws_genecdsa_new_keypair(&ctx, curve, ck->e);
			lws_genec_destroy(&ctx);
			if (n) {
				lwsl_err("%s: problem generating ECDSA key\n", __func__);
				goto fail;
			}
			ck->e[LWS_GENCRYPTO_EC_KEYEL_CRV].len = (uint32_t)strlen(curve);
		}
	}
		break;

	case LWSCOSE_WKKTV_AKP:
	{
		struct lws_genmldsa_ctx ctx;
		int a = curve ? lws_genmldsa_alg_from_name(curve,
							   strlen(curve)) : -1;

		/* RFC9964: the key is for one alg, named by curve here */

		if (a < 0) {
			lwsl_err("%s: AKP needs an ML-DSA alg\n", __func__);
			goto fail;
		}

		ck->gencrypto_kty = LWS_GENCRYPTO_KTY_AKP;
		ck->cose_alg = LWSCOSE_WKAMLDSA_ALG_ML_DSA_44 - a;

		memset(&ctx, 0, sizeof(ctx));
		if (lws_genmldsa_create(&ctx, context,
					(enum lws_genmldsa_alg)a))
			goto fail;

		lwsl_notice("%s: generating %s key\n", __func__, curve);

		n = lws_genmldsa_new_keypair(&ctx, NULL, ck->e);
		lws_genmldsa_destroy(&ctx);
		if (n) {
			lwsl_err("%s: problem generating ML-DSA key\n",
				 __func__);
			goto fail;
		}
	}
		break;

	default:
		lwsl_err("%s: unknown kty\n", __func__);
		goto fail;
	}

	return ck;

fail:
	/*
	 * By the time we can get here, key_ops / kid and (for the RSA / EC /
	 * OKP arms) the generated key elements have already been allocated...
	 * free the container alone and they are leaked, with the private
	 * elements left unwiped in the heap
	 */

	lws_cose_key_destroy(&ck);

	return NULL;
}

struct lws_cose_key *
lws_cose_key_import(lws_dll2_owner_t *pkey_set, lws_cose_key_import_callback cb,
		    void *user, const uint8_t *in, size_t len)
{
	struct lws_cose_key_parse_state *cps;
	struct lws_cose_key *ck = NULL;
	struct lecp_ctx ctx;
	int m;

	/* it collects key blobs up to an ML-DSA-87 public key: not on stack */
	cps = lws_zalloc(sizeof(*cps), __func__);
	if (!cps)
		return NULL;

	cps->per_key_cb		= cb;
	cps->user		= user;
	cps->pkey_set		= pkey_set;
	cps->gencrypto_eidx	= -1;

	lecp_construct(&ctx, cb_cose_key, cps, NULL, 0);
	m = lecp_parse(&ctx, in, len);
	lecp_destruct(&ctx);

	if (m < 0) {
		lwsl_notice("%s: parse got %d\n", __func__, m);
		/*
		 * The callback's own bail path already destroyed and NULLed
		 * these; for parser-level failures (malformed or truncated
		 * CBOR) it was never called, so we must clean up any
		 * partially-created key here
		 */
		goto bail;
	}

	/*
	 * The parse completed, but the input never opened a key map, eg,
	 * `[]`, `null` or empty input.  Without a key there is nothing to
	 * return.
	 */

	if (!cps->ck) {
		lwsl_notice("%s: no key map in input\n", __func__);
		goto bail;
	}

	switch (cps->ck->gencrypto_kty) {
	case LWS_GENCRYPTO_KTY_UNKNOWN:
		lwsl_notice("%s: missing or unknown ktys\n", __func__);
		goto bail;
	default:
		break;
	}

	/*
	 * The import is good: only now do its keys join the caller's set,
	 * after any keys it already had.  A failed import frees just what
	 * it made, so keys the caller holds pointers to stay valid.
	 */

	if (cps->pkey_set) {
		if (lws_dll2_foreach_safe(&cps->import_set, cps,
					  lws_cose_key_import_memb_check)) {
			lwsl_notice("%s: key set member fails checks\n",
				    __func__);
			goto bail;
		}

		lws_dll2_foreach_safe(&cps->import_set, cps->pkey_set,
				      lws_cose_key_set_memb_move);
	}

	ck = cps->ck;
	goto out;

bail:
	lws_cose_key_destroy(&cps->ck);
	lws_cose_key_set_destroy(&cps->import_set);
out:
	lws_explicit_bzero(cps, sizeof(*cps));
	lws_free(cps);

	return ck;
}

/* gencrypto element orering -> cose key parameters */

static const signed char ckp[5][12] = {
	{ /* LWS_GENCRYPTO_KTY_OCT (1) */
		/* LWS_GENCRYPTO_OCT_KEYEL_K */ LWSCOSE_WKSYMKP_KEY_VALUE,
	},
	{ /* LWS_GENCRYPTO_KTY_RSA (2) */
		/* LWS_GENCRYPTO_RSA_KEYEL_E */       LWSCOSE_WKKPRSA_E,
		/* LWS_GENCRYPTO_RSA_KEYEL_N */       LWSCOSE_WKKPRSA_N,
		/* LWS_GENCRYPTO_RSA_KEYEL_D */       LWSCOSE_WKKPRSA_D,
		/* LWS_GENCRYPTO_RSA_KEYEL_P */       LWSCOSE_WKKPRSA_P,
		/* LWS_GENCRYPTO_RSA_KEYEL_Q */       LWSCOSE_WKKPRSA_Q,
		/* LWS_GENCRYPTO_RSA_KEYEL_DP */      LWSCOSE_WKKPRSA_DP,
		/* LWS_GENCRYPTO_RSA_KEYEL_DQ */      LWSCOSE_WKKPRSA_DQ,
		/* LWS_GENCRYPTO_RSA_KEYEL_QT */      LWSCOSE_WKKPRSA_QINV,
		/* LWS_GENCRYPTO_RSA_KEYEL_OTHER */   LWSCOSE_WKKPRSA_OTHER,
		/* LWS_GENCRYPTO_RSA_KEYEL_RI */      LWSCOSE_WKKPRSA_RI,
		/* LWS_GENCRYPTO_RSA_KEYEL_DI */      LWSCOSE_WKKPRSA_DI,
		/* LWS_GENCRYPTO_RSA_KEYEL_TI */      LWSCOSE_WKKPRSA_TI,
	},
	{ /* LWS_GENCRYPTO_KTY_EC (3) */
		/* LWS_GENCRYPTO_EC_KEYEL_CRV */ LWSCOSE_WKECKP_CRV,
		/* LWS_GENCRYPTO_EC_KEYEL_X */   LWSCOSE_WKECKP_X,
		/* LWS_GENCRYPTO_EC_KEYEL_D */   LWSCOSE_WKECKP_D,
		/* LWS_GENCRYPTO_EC_KEYEL_Y */   LWSCOSE_WKECKP_Y,
	},
	{ /* LWS_GENCRYPTO_KTY_OKP (4) */
		/* LWS_GENCRYPTO_OKP_KEYEL_CRV */ LWSCOSE_WKOKP_CRV,
		/* LWS_GENCRYPTO_OKP_KEYEL_X */   LWSCOSE_WKOKP_X,
		/* LWS_GENCRYPTO_OKP_KEYEL_D */   LWSCOSE_WKOKP_D,
	},
	{ /* LWS_GENCRYPTO_KTY_AKP (5) */
		/* LWS_GENCRYPTO_MLDSA_KEYEL_PK */   LWSCOSE_WKAKP_PUB,
		/* LWS_GENCRYPTO_MLDSA_KEYEL_SEED */ LWSCOSE_WKAKP_PRIV,
	}
};

enum lws_lec_pctx_ret
lws_cose_key_export(lws_cose_key_t *ck, lws_lec_pctx_t *ctx, int flags)
{
	cose_param_t pa = 0;
	int n;

	if (!ctx->opaque[0]) {

		ctx->opaque[0] = 1; /* map pair count */
		ctx->opaque[1] = 1; /* element index */
		ctx->opaque[2] = 0; /* public mask */
		ctx->opaque[3] = 0; /* doing AGAIN */

		switch (ck->gencrypto_kty) {
		case LWS_GENCRYPTO_KTY_OCT:
			/*
			 * The only element of a symmetric key IS the secret,
			 * so there is no public half of it to export... this
			 * used to select the secret regardless of the flags,
			 * ie, an app publishing "the public part" of its key
			 * set emitted every symmetric key verbatim
			 */
			if (!(flags & LWSJWKF_EXPORT_PRIVATE)) {
				lwsl_err("%s: symmetric key has no public "
					 "part to export\n", __func__);
				goto fail;
			}
			ctx->opaque[2] = 1 << LWS_GENCRYPTO_OCT_KEYEL_K;
			break;
		case LWS_GENCRYPTO_KTY_RSA:
			/* n is public and a public key is useless without it */
			ctx->opaque[2] = (1 << LWS_GENCRYPTO_RSA_KEYEL_E) |
					 (1 << LWS_GENCRYPTO_RSA_KEYEL_N);
			break;
		case LWS_GENCRYPTO_KTY_EC:
			ctx->opaque[2] = (1 << LWS_GENCRYPTO_EC_KEYEL_X) |
					 (1 << LWS_GENCRYPTO_EC_KEYEL_Y);
			break;
		case LWS_GENCRYPTO_KTY_OKP:
			ctx->opaque[2] = (1 << LWS_GENCRYPTO_OKP_KEYEL_X);
			break;
		case LWS_GENCRYPTO_KTY_AKP:
			ctx->opaque[2] = (1 << LWS_GENCRYPTO_MLDSA_KEYEL_PK);
			break;
		default:
			goto fail;
		}

		if (flags & LWSJWKF_EXPORT_PRIVATE)
			ctx->opaque[2] = 0xffff;

		/*
		 * We first need to find out how many CBOR map pairs we are
		 * planning to create, so we can set a fixed length map of the
		 * right size.
		 */

		/*
		 * The count predicate has to be identical to the emit
		 * predicate below... a zero-length element (which import
		 * happily produces from eg `-2: h''`) is counted but not
		 * emitted otherwise, and the map header then declares more
		 * pairs than follow it.  Inside a key set that eats the next
		 * key's first pair.
		 */

		for (n = 0; n < (int)LWS_ARRAY_SIZE(ck->e); n++)
			if ((ctx->opaque[2] & (1 << n)) && ck->e[n].buf &&
			    ck->e[n].len &&
			    /* the curve pair is counted below, whatever its len */
			    (n || (ck->gencrypto_kty != LWS_GENCRYPTO_KTY_EC &&
				   ck->gencrypto_kty != LWS_GENCRYPTO_KTY_OKP)))
				ctx->opaque[0]++;

		/*
		 * We emit the curve pair unconditionally for EC / OKP below,
		 * so it must be in the pair count whether or not it is in
		 * the element mask (CRV is element index 0 for both, which
		 * the public masks do not include) and whatever its length
		 * (an imported empty curve tstr is emitted as such)...
		 * otherwise the export declares map(3) and then writes 4 pairs
		 */

		if (ck->gencrypto_kty == LWS_GENCRYPTO_KTY_EC ||
		    ck->gencrypto_kty == LWS_GENCRYPTO_KTY_OKP)
			ctx->opaque[0]++;

		/*
		 * We always issue kty, others may be
		 *
		 * KID / ALG / KEY_OPS / BASE_IV
		 */

		if (ck->meta[COSEKEY_META_KID].buf &&
		    ck->meta[COSEKEY_META_KID].len)
			ctx->opaque[0]++;
		if ((ck->meta[COSEKEY_META_ALG].buf &&
		     ck->meta[COSEKEY_META_ALG].len) || ck->cose_alg)
			ctx->opaque[0]++;
		/* key_ops is emitted as an array, even an empty one */
		if (ck->meta[COSEKEY_META_KEY_OPS].buf)
			ctx->opaque[0]++;
		if (ck->meta[COSEKEY_META_BASE_IV].buf &&
		    ck->meta[COSEKEY_META_BASE_IV].len)
			ctx->opaque[0]++;

		lws_lec_int(ctx, LWS_CBOR_MAJTYP_MAP, 0, (uint64_t)ctx->opaque[0]);
		lws_lec_signed(ctx, LWSCOSE_WKK_KTY);
		lws_lec_signed(ctx, (int64_t)ck->kty);

		if (ck->gencrypto_kty == LWS_GENCRYPTO_KTY_EC || ck->gencrypto_kty == LWS_GENCRYPTO_KTY_OKP) {
			struct lws_gencrypto_keyelem *ke;

			if (ck->gencrypto_kty == LWS_GENCRYPTO_KTY_OKP)
				ke = &ck->e[LWS_GENCRYPTO_OKP_KEYEL_CRV];
			else
				ke = &ck->e[LWS_GENCRYPTO_EC_KEYEL_CRV];

			if (!ke->buf || ke->len > 10) {
				lwsl_err("%s: no curve type\n", __func__);
				goto fail;
			}

			/*
			 * A curve we know goes out as its COSE int now.  A
			 * curve name we don't know goes out as a tstr from the
			 * COSEKEY_META_KTY step of the loop below, which can
			 * resume it in the next output buffer... done here,
			 * lws_lec_printf() returning AGAIN was lost, and so
			 * was the rest of the curve and the kid after it.
			 */

			pa = lws_cose_curve_name_to_id((const char *)ke->buf);
			if (pa) {
				lws_lec_signed(ctx, LWSCOSE_WKECKP_CRV);
				lws_lec_signed(ctx, pa);
			}
		}

		ctx->opaque[1] = COSEKEY_META_KTY;
	}

	/*
	 * Start from the second key meta, then do any elements that are set
	 */

	while (ctx->buf != ctx->end) {
		struct lws_gencrypto_keyelem *ke = NULL;
		int cose_key_param = 0;

		if (lws_lec_scratch(ctx))
			break;

		if (ctx->opaque[1] == LWS_ARRAY_SIZE(ck->e) +
				      LWS_COUNT_COSE_KEY_ELEMENTS)
			break;

		if (ctx->opaque[1] >= LWS_COUNT_COSE_KEY_ELEMENTS) {
			n = ctx->opaque[1] - LWS_COUNT_COSE_KEY_ELEMENTS;

			if ((ck->gencrypto_kty != LWS_GENCRYPTO_KTY_EC &&
			     ck->gencrypto_kty != LWS_GENCRYPTO_KTY_OKP) ||
			    n != LWS_GENCRYPTO_EC_KEYEL_CRV) { /* CRV has 0 index for both */
				/* we didn't already encode his curve */

				if ((ctx->opaque[2] & (1 << n)) &&
				     ck->e[n].buf && ck->e[n].len) {
					ke = &ck->e[n];
					cose_key_param = ckp[ck->gencrypto_kty - 1][n];
				}
			}
		} else

			switch (ctx->opaque[1]) {

			case COSEKEY_META_KTY: /* kty went out above */
				if (ck->gencrypto_kty != LWS_GENCRYPTO_KTY_EC &&
				    ck->gencrypto_kty != LWS_GENCRYPTO_KTY_OKP)
					break;
				/* CRV has 0 index for both */
				ke = &ck->e[LWS_GENCRYPTO_EC_KEYEL_CRV];
				if (lws_cose_curve_name_to_id(
						(const char *)ke->buf)) {
					ke = NULL; /* went out as an int above */
					break;
				}
				cose_key_param = LWSCOSE_WKECKP_CRV;
				break;

			case COSEKEY_META_KID: /* bstr */
				if (ck->meta[COSEKEY_META_KID].buf) {
					ke = &ck->meta[COSEKEY_META_KID];
					cose_key_param = LWSCOSE_WKK_KID;
					// lwsl_hexdump_notice(ke->buf, ke->len);
				}
				break;

			case COSEKEY_META_ALG: /* int, tstr */
				if (ck->meta[COSEKEY_META_ALG].buf) {
					ke = &ck->meta[COSEKEY_META_ALG];
					cose_key_param = LWSCOSE_WKK_ALG;
					break;
				}
				/*
				 * an integer alg was recorded in cose_alg by
				 * the import and not in the meta: a re-export
				 * that dropped it made the key usable with
				 * every alg the original had restricted
				 */
				if (ck->cose_alg) {
					lws_lec_signed(ctx, LWSCOSE_WKK_ALG);
					lws_lec_signed(ctx, (int64_t)ck->cose_alg);
				}
				break;

			case COSEKEY_META_KEY_OPS: /* [ int ] */
				if (!ck->meta[COSEKEY_META_KEY_OPS].buf)
					break;
				ke = &ck->meta[COSEKEY_META_KEY_OPS];

				n = (int)ke->len;
				if (n > 10)
					n = 10;

				/*
				 * We copy this array into scratch by hand now we
				 * made sure it will fit, we will never need AGAIN
				 */

				lws_lec_signed(ctx, LWSCOSE_WKK_KEY_OPS);
				lws_lec_int(ctx, LWS_CBOR_MAJTYP_ARRAY, 0, (uint64_t)n);
				memcpy(&ctx->scratch[ctx->scratch_len], ke->buf,
						(size_t)n);
				ctx->scratch_len = (uint8_t)(ctx->scratch_len + (uint8_t)n);
				ke = NULL;
				break;

			case COSEKEY_META_BASE_IV: /* bstr */
				if (ck->meta[COSEKEY_META_BASE_IV].buf) {
					ke = &ck->meta[COSEKEY_META_BASE_IV];
					cose_key_param = LWSCOSE_WKK_BASE_IV;
				}
				break;

			default:
				break;
			}

		if (ke && ke->buf &&
		    /* the curve pair is counted even if its tstr is empty */
		    (ke->len || ctx->opaque[1] == COSEKEY_META_KTY)) {

			if (!ctx->opaque[3])
				lws_lec_signed(ctx, cose_key_param);

			/* binary string or text string? */
			if (ctx->opaque[1] == COSEKEY_META_KID ||
			    ctx->opaque[1] == COSEKEY_META_BASE_IV ||
			    ctx->opaque[1] >= LWS_COUNT_COSE_KEY_ELEMENTS)
				n = (int)lws_lec_printf(ctx, "%.*b",
							(int)ke->len, ke->buf);
			else
				n = (int)lws_lec_printf(ctx, "%.*s",
							(int)ke->len, ke->buf);

			switch (n) {
			case LWS_LECPCTX_RET_AGAIN:
				ctx->opaque[3] = 1;
				/* dump what we have and come back */
				continue;
			case LWS_LECPCTX_RET_FAIL:
				goto fail;
			case LWS_LECPCTX_RET_FINISHED:
				break;
			}
		}

		/* move on if we finished that guy */
		ctx->opaque[1]++;
		ctx->opaque[3] = 0;
	}

	ctx->used = lws_ptr_diff_size_t(ctx->buf, ctx->start);

	if (ctx->buf == ctx->end || ctx->scratch_len)
		return LWS_LECPCTX_RET_AGAIN;

	ctx->opaque[0] = 0;

	return LWS_LECPCTX_RET_FINISHED;

fail:
	lwsl_notice("%s: failed\n", __func__);

	ctx->opaque[0] = 0;

	return LWS_LECPCTX_RET_FAIL;
}
