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
 */

/*
 * Uncomment this by hand if you are debugging the COSE parse.
 *
 * It must not be enabled in normal builds: _LWS_LINIT enables NOTICE and WARN,
 * so it hexdumps every byte that is hashed (on the signing side, that is the
 * application's plaintext) and emits a line per parser callback, ie, it turns
 * any COSE operation into an unbounded, attacker-paced log flood.
 */
// #define VERBOSE

#define MAX_BLOBBED_PARAMS		96 /* largest bstr-encoded params */

/*
 * For everything except cose_sign1 we have to stash the whole payload in heap
 * before we can hash it (the algs only become known after the payload).  The
 * length comes from the untrusted bstr header, so cap what we are willing to
 * allocate on the strength of it.
 */
#define MAX_STASHED_PAYLOAD		(1024 * 1024)

/*
 * Every cose_signature / recipient in the object costs us a complete hash of
 * the stashed payload and a public key verify, and the cheapest one an
 * attacker can write is a handful of bytes... so the object's cost is
 * quadratic in its size unless we bound how many of them we are willing to
 * process.  RFC9052 has no use for more than a few.
 */
#define MAX_COSE_SIGNATURES		16

enum {
	ST_UNKNOWN,

	ST_OUTER_PROTECTED,
	ST_OUTER_UNPROTECTED,
	ST_OUTER_PAYLOAD,
	ST_OUTER_SIGN1_SIGNATURE,

	ST_OUTER_SIGN_SIGARRAY,

	ST_OUTER_MACTAG,

	ST_INNER_PROTECTED,
	ST_INNER_UNPROTECTED,
	ST_INNER_SIGNATURE,

	ST_INNER_EXCESS,
};

/*
 * The largest signature we make or check: an ML-DSA-87 one.  It also bounds
 * the RSA modulus we accept, since a signature is the size of that.
 */
#define LWS_COSE_MAX_SIG_LEN		LWS_GENMLDSA_MAX_SIG_LEN

typedef struct lws_cose_sig_alg {
	lws_dll2_t			list;
	uint8_t				rhash[LWS_COSE_MAX_SIG_LEN];
	const lws_cose_key_t		*cose_key;
	struct lws_genhash_ctx		hash_ctx;
	union {
		struct lws_genec_ctx	ecdsactx;
		struct lws_genrsa_ctx	rsactx;
		struct lws_genhmac_ctx	hmacctx;
		struct lws_genmldsa_ctx	mldsactx;
	} u;
	uint8_t				*eddsa_in;
	/**< EdDSA and ML-DSA sign the whole Sig_structure, buffered here */
	size_t				eddsa_in_len;
	size_t				eddsa_in_alloc;
	cose_param_t			cose_alg;
	int				keybits;
	int				rhash_len;

	char				failed;
	char				completed;
} lws_cose_sig_alg_t;

typedef struct lws_cose_validate_param_stack {
	uint8_t				ph[2][MAX_BLOBBED_PARAMS];
	int				ph_pos[2];
	/**< raw captures of the body ([0]) and signer / recipient ([1])
	 * protected buckets, which go into the Sig_structure as serialized */
	struct lws_gencrypto_keyelem	kid;
	cose_param_t			alg;
	char				alg_prot;
	/**< set if .alg came from a protected bucket, so the unprotected
	 * one (which is not covered by the signature) cannot replace it */
} lws_cose_validate_param_stack_t;

struct lws_cose_validate_context {
	lws_cose_validate_create_info_t	info;
	uint8_t				mac[LWS_GENHASH_LARGEST];
	uint8_t				sig_agg[LWS_COSE_MAX_SIG_LEN];
	lws_cose_validate_param_stack_t	st[3];
	lws_dll2_owner_t		algs;
	lws_dll2_owner_t		results;
	uint8_t				*payload_stash;
	struct lwsac			*ac;
	struct lecp_ctx			ctx;
	void				*user;

	size_t				payload_pos;
	size_t				payload_stash_size;

	int				seen;
	int				depth;

	int				outer;
	size_t				mac_pos;
	size_t				sig_agg_pos;

	cose_param_t			map_key; /* parsing temp before val */

	int				tli; /* toplevel item */
	int				sp;
	int				sigs; /* signatures / recipients seen */

	uint8_t				sub;
};

struct lws_cose_sign_context {
	lws_cose_sign_create_info_t	info;

	lws_dll2_owner_t		algs;
	lws_cose_sig_alg_t		*alg;

	size_t				rem_pay;
	enum lws_cose_sig_types 	type; /* computed */
	int				flags;

	size_t				along;

	int				tli;

	char				subsequent;
};

extern const uint8_t *sig_mctx[];
extern uint8_t sig_mctx_len[];
extern const char *cose_sections[];

lws_cose_sig_alg_t *
lws_cose_val_alg_create(struct lws_context *cx, lws_cose_key_t *ck,
		    cose_param_t cose_alg, int op);

int
lws_cose_val_alg_hash(lws_cose_sig_alg_t *alg, const uint8_t *in, size_t in_len);

void
lws_cose_val_alg_destroy(struct lws_cose_validate_context *cps,
		     lws_cose_sig_alg_t **_alg, const uint8_t *against,
		     size_t against_len);

lws_cose_sig_alg_t *
lws_cose_sign_alg_create(struct lws_context *cx, const lws_cose_key_t *ck,
		    cose_param_t cose_alg, int op);

int
lws_cose_sign_alg_hash(lws_cose_sig_alg_t *alg, const uint8_t *in, size_t in_len);

void
lws_cose_sign_alg_complete(lws_cose_sig_alg_t *alg);

void
lws_cose_sign_alg_destroy(lws_cose_sig_alg_t **_alg);

/* the ML-DSA alg for a COSE alg, or -1 if it is not one */
int
lws_cose_alg_to_mldsa(cose_param_t cose_alg);

