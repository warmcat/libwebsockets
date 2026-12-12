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
 */

/*! \defgroup genmldsa Generic ML-DSA signatures
 * ## Generic ML-DSA (FIPS 204) related functions
 *
 * Lws provides generic ML-DSA signature apis that work the same whatever the
 * TLS backend, at the three FIPS 204 parameter sets.  ML-DSA is a signature
 * a quantum computer is not known to forge.
 *
 * Where the TLS backend has ML-DSA (eg, OpenSSL 3.5+) it is used, otherwise
 * lws uses its own implementation.  Public keys and signatures are the
 * FIPS 204 byte strings either way, so they interoperate freely.
 *
 * A private key is kept as its 32-byte seed, FIPS 204's xi: the whole key is
 * made from it again when it is applied.  It is the form the IETF's
 * certificate profile for ML-DSA prefers.
 *
 * Signatures are ML-DSA's "pure" form, over the whole message, with the
 * FIPS 204 context string empty: if you sign more than one kind of thing
 * with a key, say which in the message you sign.  Signing is FIPS 204's
 * hedged variant, which mixes in random numbers, so two signatures of the
 * same message differ, and both verify.
 */
///@{

#if !defined(__LWS_GENMLDSA_H__)
#define __LWS_GENMLDSA_H__

enum lws_genmldsa_alg {
	LWS_GENMLDSA_ML_DSA_44,		/* NIST security category 2 */
	LWS_GENMLDSA_ML_DSA_65,		/* category 3 */
	LWS_GENMLDSA_ML_DSA_87,		/* category 5, what CNSA 2.0 asks for */

	LWS_GENMLDSA_COUNT
};

#define LWS_GENMLDSA_SEED_LEN		32 /* xi, all algs */

/* the largest of each kind of thing across all the algs */
#define LWS_GENMLDSA_MAX_PK_LEN		2592
#define LWS_GENMLDSA_MAX_SIG_LEN	4627

struct lws_genmldsa_info {
	const char	*name;		/* eg, "ML-DSA-65" */
	uint16_t	pk_len;
	uint16_t	sig_len;
};

#define LWS_GENMLDSA_CTX_CREATED_MARK 0x4c574744u /* "LWGD" */

struct lws_genmldsa_ctx {
	struct lws_context	*context;
	void			*engine;  /* backend key object, if any */
	uint8_t			*pk;	  /* lws implementation's pk, if any */
	uint8_t			*sk;	  /* lws implementation's sk, if any */
	enum lws_genmldsa_alg	alg;
	uint32_t		created_mark;
};

/** lws_genmldsa_info() - get the sizes for an ML-DSA alg
 *
 * \param alg: the ML-DSA alg, eg LWS_GENMLDSA_ML_DSA_65
 *
 * Returns a const struct describing the alg's name and the sizes of its
 * public key and signature, or NULL if \p alg is unknown.
 */
LWS_VISIBLE LWS_EXTERN const struct lws_genmldsa_info *
lws_genmldsa_info(enum lws_genmldsa_alg alg);

/** lws_genmldsa_alg_from_name() - get the ML-DSA alg from its name
 *
 * \param name: the alg name, eg "ML-DSA-65", as used by JOSE (RFC9964)
 * \param len: the length of \p name
 *
 * Returns the alg, eg LWS_GENMLDSA_ML_DSA_65, or -1 if \p name is not an
 * ML-DSA alg.
 */
LWS_VISIBLE LWS_EXTERN int
lws_genmldsa_alg_from_name(const char *name, size_t len);

/** lws_genmldsa_create() - Create a genmldsa
 *
 * \param ctx: your genmldsa context
 * \param context: your lws_context (for RNG access)
 * \param alg: the ML-DSA alg, eg LWS_GENMLDSA_ML_DSA_65
 *
 * Initializes a genmldsa.  \p ctx must be zeroed (eg, using memset) before it
 * is passed here the first time; if the ctx is still live from an earlier
 * create, the call fails and returns nonzero.  After lws_genmldsa_destroy()
 * the same ctx can be created again.
 *
 * The ctx has no key until lws_genmldsa_new_keypair() or
 * lws_genmldsa_set_key().
 */
LWS_VISIBLE LWS_EXTERN int
lws_genmldsa_create(struct lws_genmldsa_ctx *ctx, struct lws_context *context,
		    enum lws_genmldsa_alg alg);

/** lws_genmldsa_new_keypair() - Give the genmldsa a new keypair
 *
 * \param ctx: your genmldsa context
 * \param seed: NULL for a random keypair, or LWS_GENMLDSA_SEED_LEN bytes of xi
 * \param el: NULL, or array of LWS_GENCRYPTO_MLDSA_KEYEL_COUNT zeroed key
 *	      elements to take the new key
 *
 * Makes a keypair and applies it to the ctx, so it can then sign and verify.
 *
 * If \p el is not NULL, the public key and the seed are also allocated into
 * it, for you to send or store; free them with
 * lws_genmldsa_destroy_elements().  The seed is the private key: keep it
 * secret.  Passing \p seed gives the same keypair every time.
 *
 * Returns 0 if OK.
 */
LWS_VISIBLE LWS_EXTERN int
lws_genmldsa_new_keypair(struct lws_genmldsa_ctx *ctx, const uint8_t *seed,
			 struct lws_gencrypto_keyelem *el);

/** lws_genmldsa_set_key() - Apply a key to a genmldsa
 *
 * \param ctx: your genmldsa context
 * \param el: array of LWS_GENCRYPTO_MLDSA_KEYEL_COUNT key elements
 *
 * Applies the key to the ctx.  If el[LWS_GENCRYPTO_MLDSA_KEYEL_SEED] has a
 * seed, the keypair is made from that, and the ctx can sign and verify; a
 * public key given alongside it must be the seed's own.  Otherwise
 * el[LWS_GENCRYPTO_MLDSA_KEYEL_PK] is used, and the ctx can only verify.
 *
 * Returns 0 if OK, or nonzero if the key is the wrong length or a public key
 * given with a seed is not its own.
 */
LWS_VISIBLE LWS_EXTERN int
lws_genmldsa_set_key(struct lws_genmldsa_ctx *ctx,
		     const struct lws_gencrypto_keyelem *el);

/** lws_genmldsa_sign() - Sign a message
 *
 * \param ctx: your genmldsa context, with a keypair applied
 * \param msg: the message
 * \param msg_len: length of \p msg
 * \param sig: buffer for the signature
 * \param sig_max: size of \p sig, at least lws_genmldsa_info(alg)->sig_len
 *
 * Signs the whole message with the ctx's private key.
 *
 * Returns 0 if OK.  The signature is always lws_genmldsa_info(alg)->sig_len.
 */
LWS_VISIBLE LWS_EXTERN int
lws_genmldsa_sign(struct lws_genmldsa_ctx *ctx, const uint8_t *msg,
		  size_t msg_len, uint8_t *sig, size_t sig_max);

/** lws_genmldsa_verify() - Check a signature of a message
 *
 * \param ctx: your genmldsa context, with a public key (or keypair) applied
 * \param msg: the message
 * \param msg_len: length of \p msg
 * \param sig: the signature
 * \param sig_len: length of \p sig
 *
 * Returns 0 if \p sig is the ctx's key's signature of the message, or
 * nonzero if it is not, if \p sig_len is wrong for the alg, or if there is
 * no key.
 */
LWS_VISIBLE LWS_EXTERN int
lws_genmldsa_verify(struct lws_genmldsa_ctx *ctx, const uint8_t *msg,
		    size_t msg_len, const uint8_t *sig, size_t sig_len);

/** lws_genmldsa_destroy() - Destroy a genmldsa
 *
 * \param ctx: your genmldsa context
 *
 * Wipes and frees any key material held by the ctx.  The ctx can then be
 * created again.
 */
LWS_VISIBLE LWS_EXTERN void
lws_genmldsa_destroy(struct lws_genmldsa_ctx *ctx);

/** lws_genmldsa_destroy_elements() - Wipe and free ML-DSA key elements
 *
 * \param el: array of LWS_GENCRYPTO_MLDSA_KEYEL_COUNT key elements
 *
 * Frees the element buffers allocated by lws_genmldsa_new_keypair(), wiping
 * them first.
 */
LWS_VISIBLE LWS_EXTERN void
lws_genmldsa_destroy_elements(struct lws_gencrypto_keyelem *el);

#endif
///@}
