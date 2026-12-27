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

/*! \defgroup jws JSON Web Signature
 * ## JSON Web Signature API
 *
 * Lws provides an API to check and create RFC7515 JSON Web Signatures
 *
 * SHA256/384/512 HMAC, and RSA 256/384/512 are supported.
 *
 * The API uses your TLS library crypto, but works exactly the same no matter
 * what your TLS backend is.
 */
///@{

/*
 * The maps are built to work with both JWS (LJWS_) and JWE (LJWE_), and are
 * sized to the slightly larger JWE case.
 */

enum enum_jws_sig_elements {

	/* JWS block namespace */
	LJWS_JOSE,
	LJWS_PYLD,
	LJWS_SIG,
	LJWS_UHDR,

	/* JWE block namespace */
	LJWE_JOSE = 0,
	LJWE_EKEY,
	LJWE_IV,
	LJWE_CTXT,
	LJWE_ATAG,
	LJWE_AAD,

	LWS_JWS_MAX_COMPACT_BLOCKS
};

struct lws_jws_map {
	const char *buf[LWS_JWS_MAX_COMPACT_BLOCKS];
	uint32_t len[LWS_JWS_MAX_COMPACT_BLOCKS];
};

#define LWS_JWS_MAX_SIGS 3

struct lws_jws {
	struct lws_jwk *jwk; /* the struct lws_jwk containing the signing key */
	struct lws_context *context; /* the lws context (used to get random) */
	struct lws_jws_map map, map_b64;
};

/* jws EC signatures do not have ASN.1 in them, meaning they're incompatible
 * with generic signatures.
 */

/**
 * lws_jws_init() - initialize a jws for use
 *
 * \param jws: pointer to the jws to initialize
 * \param jwk: the jwk to use with this jws
 * \param context: the lws_context to use
 */
LWS_VISIBLE LWS_EXTERN void
lws_jws_init(struct lws_jws *jws, struct lws_jwk *jwk,
	     struct lws_context *context);

/**
 * lws_jws_destroy() - scrub a jws
 *
 * \param jws: pointer to the jws to destroy
 *
 * Call before the jws goes out of scope.
 *
 * Elements defined in the jws are zeroed.
 */
LWS_VISIBLE LWS_EXTERN void
lws_jws_destroy(struct lws_jws *jws);

/**
 * lws_jws_sig_confirm_compact() - check signature
 *
 * \param map: pointers and lengths for each of the unencoded JWS elements
 * \param jwk: public key
 * \param context: lws_context
 * \param temp: scratchpad
 * \param temp_len: length of scratchpad
 *
 * Confirms the signature on a JWS.  Use if you have non-b64 plain JWS elements
 * in a map... it'll make a temp b64 version needed for comparison.  See below
 * for other variants.
 *
 * Returns 0 on match, else nonzero.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_sig_confirm_compact(struct lws_jws_map *map, struct lws_jwk *jwk,
			    struct lws_context *context,
			    char *temp, int *temp_len);

/**
 * lws_jws_sig_confirm_compact_b64_map() - check signature on mapped b64 JWS
 *
 * \param map_b64: b64 JWS element map, eg, from lws_jws_b64_compact_map()
 * \param jwk: public key
 * \param context: lws_context
 * \param temp: scratchpad
 * \param temp_len: size of scratchpad
 *
 * Confirms the signature on a JWS.  Use if you have the b64 elements already
 * mapped (pointers and lengths into your compact serialization string)... it'll
 * make a temp plain version needed for comparison.
 *
 * Returns 0 on match, else nonzero.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_sig_confirm_compact_b64_map(struct lws_jws_map *map_b64,
				    struct lws_jwk *jwk,
			            struct lws_context *context,
			            char *temp, int *temp_len);

/**
 * lws_jws_sig_confirm_compact_b64() - check signature on b64 compact JWS
 *
 * \param in: pointer to b64 jose.payload[.hdr].sig
 * \param len: bytes available at \p in
 * \param map: map to take decoded non-b64 content
 * \param jwk: public key
 * \param context: lws_context
 * \param temp: scratchpad
 * \param temp_len: size of scratchpad
 *
 * Confirms the signature on a JWS.  Use if you have you have b64 compact layout
 * (jose.payload.hdr.sig) as an aggregated string... it'll make a temp plain
 * version needed for comparison.
 *
 * Returns 0 on match, else nonzero.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_sig_confirm_compact_b64(const char *in, size_t len,
				struct lws_jws_map *map,
				struct lws_jwk *jwk,
				struct lws_context *context,
				char *temp, int *temp_len);

/**
 * lws_jws_sig_confirm() - check signature on plain + b64 JWS elements
 *
 * \param map_b64: pointers and lengths for each of the b64-encoded JWS elements
 * \param map: pointers and lengths for each of the unencoded JWS elements
 * \param jwk: public key
 * \param context: lws_context
 *
 * Confirms the signature on a JWS.  Use if you have you already have both b64
 * compact layout (jose.payload.hdr.sig) and decoded JWS elements in maps.
 *
 * If you had the b64 string and called lws_jws_compact_decode() on it, you
 * will end up with both maps, and can use this api version, saving needlessly
 * regenerating any temp map.
 *
 * Returns 0 on match, else nonzero.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_sig_confirm(struct lws_jws_map *map_b64, /* b64-encoded */
		    struct lws_jws_map *map,	/* non-b64 */
		    struct lws_jwk *jwk, struct lws_context *context);

/**
 * lws_jws_sign_from_b64() - add b64 sig to b64 hdr + payload
 *
 * \param jose: jose header information
 * \param jws: information to include in the signature
 * \param b64_sig: output buffer for b64 signature
 * \param sig_len: size of \p b64_sig output buffer
 *
 * This adds a b64-coded JWS signature of the b64-encoded protected header
 * and b64-encoded payload, at \p b64_sig.  The signature will be as large
 * as the N element of the RSA key when the RSA key is used, eg, 512 bytes for
 * a 4096-bit key, and then b64-encoding on top.
 *
 * In some special cases, there is only payload to sign and no header, in that
 * case \p b64_hdr may be NULL, and only the payload will be hashed before
 * signing.
 *
 * If successful, returns the length of the encoded signature written to
 * \p b64_sig.  If the jose signing type is unknown, 0 is returned.  Otherwise
 * -1 indicates failure.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_sign_from_b64(struct lws_jose *jose, struct lws_jws *jws, char *b64_sig,
			size_t sig_len);

/**
 * lws_jws_compact_decode() - converts and maps compact serialization b64 sections
 *
 * \param in: the incoming compact serialized b64
 * \param len: the length of the incoming compact serialized b64
 * \param map: pointer to the results structure
 * \param map_b64: NULL, or pointer to a second results structure taking block
 *		   information about the undecoded b64
 * \param out: buffer to hold decoded results
 * \param out_len: size of out in bytes
 *
 * Returns number of sections (2 if "none", else 3), or -1 if illegal.
 *
 * map is set to point to the start and hold the length of each decoded block.
 * If map_b64 is non-NULL, then it's set with information about the input b64
 * blocks.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_compact_decode(const char *in, int len, struct lws_jws_map *map,
		struct lws_jws_map *map_b64, char *out, int *out_len);

LWS_VISIBLE LWS_EXTERN int
lws_jws_compact_encode(struct lws_jws_map *map_b64, /* b64-encoded */
		       const struct lws_jws_map *map,	/* non-b64 */
		       char *buf, int *out_len);

LWS_VISIBLE LWS_EXTERN int
lws_jws_sig_confirm_json(const char *in, size_t len,
			 struct lws_jws *jws, struct lws_jwk *jwk,
			 struct lws_context *context,
			 char *temp, int *temp_len);

/**
 * lws_jws_sig_confirm_json_all() - check every key of a set signed a JWS
 *
 * \param context: lws_context
 * \param keys: the keys that must all have signed it
 * \param key_count: how many keys at \p keys, 1 .. LWS_JWS_MAX_SIGS
 * \param in: the JWS, in RFC7515 7.2.1 general JSON serialization
 * \param len: length of \p in
 * \param out: buffer to take the payload, once it is trusted
 * \param out_len: entry: size of \p out, exit: length of the payload
 *
 * For a JWS that several independent signatures must all vouch for, eg, a
 * classical and a post-quantum one over the same payload, so it can only be
 * forged by breaking every one of their algs.  The signatures are separate:
 * each is over its own protected header and the payload, never over another
 * signature.
 *
 * Each key must have a "kid", distinct from the others', and an "alg"
 * saying the one JWS alg it is for, which may not be "none".
 *
 * The JWS must be exactly
 *
 *   {"payload":"<b64u>","signatures":[{"protected":"<b64u>",
 *					"signature":"<b64u>"}, ...]}
 *
 * in any member order, with one signature for each key and no other members
 * anywhere, so no unprotected "header".  Each protected header must be
 * exactly {"alg":"<alg>","kid":"<kid>"}.  The kid picks the key, which may
 * sign only once, and the alg must be the key's own: the key and its alg are
 * never taken from the JWS, so it can't choose them.  Every signature must
 * verify.
 *
 * Returns 0 and the payload in \p out if all is well, else nonzero, with
 * nothing in \p out to be trusted.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_sig_confirm_json_all(struct lws_context *context,
			     struct lws_jwk *keys, int key_count,
			     const char *in, size_t len,
			     char *out, size_t *out_len);

/**
 * lws_jws_sign_json_all() - sign a payload with every key of a set
 *
 * \param context: lws_context
 * \param keys: the private keys to sign with, in order
 * \param key_count: how many keys at \p keys, 1 .. LWS_JWS_MAX_SIGS
 * \param payload: the payload to sign
 * \param payload_len: length of \p payload
 * \param out: buffer to take the JWS
 * \param out_len: entry: size of \p out, exit: length of the JWS
 *
 * Writes the RFC7515 7.2.1 general JSON serialization JWS that
 * lws_jws_sig_confirm_json_all() checks: one signature per key, by the
 * key's own "alg", with a protected header of exactly that alg and the
 * key's "kid".  The keys must meet the same rules as for checking.
 *
 * The JWS is NUL-terminated in \p out.  Returns 0 if OK, else nonzero.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_sign_json_all(struct lws_context *context,
		      struct lws_jwk *keys, int key_count,
		      const char *payload, size_t payload_len,
		      char *out, size_t *out_len);

/**
 * lws_jws_write_flattened_json() - create flattened JSON sig
 *
 * \param jws: information to include in the signature
 * \param flattened: output buffer for JSON
 * \param len: size of \p flattened output buffer
 *
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_write_flattened_json(struct lws_jws *jws, char *flattened, size_t len);

/**
 * lws_jws_write_compact() - create flattened JSON sig
 *
 * \param jws: information to include in the signature
 * \param compact: output buffer for compact format
 * \param len: size of \p flattened output buffer
 *
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_write_compact(struct lws_jws *jws, char *compact, size_t len);



/*
 * below apis are not normally needed if dealing with whole JWS... they're
 * useful for creating from scratch
 */


/**
 * lws_jws_dup_element() - allocate space for an element and copy data into it
 *
 * \param map: map to create the element in
 * \param idx: index of element in the map to create
 * \param temp: space to allocate in
 * \param temp_len: available space at temp
 * \param in: data to duplicate into element
 * \param in_len: length of data to duplicate
 * \param actual_alloc: 0 for same as in_len, else actual allocation size
 *
 * Copies in_len from in to temp, if temp_len is sufficient.
 *
 * Returns 0 or -1 if not enough space in temp / temp_len, or if a nonzero
 * actual_alloc is smaller than in_len.
 *
 * Over-allocation can be acheived by setting actual_alloc to the real
 * allocation desired... in_len will be copied into it.
 *
 * *temp_len is reduced by actual_alloc if successful.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_dup_element(struct lws_jws_map *map, int idx,
		    char *temp, int *temp_len, const void *in, size_t in_len,
		    size_t actual_alloc);

/**
 * lws_jws_randomize_element() - create an element and fill with random
 *
 * \param context: lws_context used for random
 * \param map: map to create the element in
 * \param idx: index of element in the map to create
 * \param temp: space to allocate in
 * \param temp_len: available space at temp
 * \param random_len: length of data to fill with random
 * \param actual_alloc: 0 for same as random_len, else actual allocation size
 *
 * Randomize random_len bytes at temp, if temp_len is sufficient.
 *
 * Returns 0 or -1 if not enough space in temp / temp_len, or if a nonzero
 * actual_alloc is smaller than random_len.
 *
 * Over-allocation can be acheived by setting actual_alloc to the real
 * allocation desired... the first random_len will be filled with random.
 *
 * *temp_len is reduced by actual_alloc if successful.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_randomize_element(struct lws_context *context,
			  struct lws_jws_map *map,
			  int idx, char *temp, int *temp_len, size_t random_len,
			  size_t actual_alloc);

/**
 * lws_jws_alloc_element() - create an element and reserve space for content
 *
 * \param map: map to create the element in
 * \param idx: index of element in the map to create
 * \param temp: space to allocate in
 * \param temp_len: available space at temp
 * \param len: logical length of element
 * \param actual_alloc: 0 for same as len, else actual allocation size
 *
 * Allocate len bytes at temp, if temp_len is sufficient.
 *
 * Returns 0 or -1 if not enough space in temp / temp_len, or if a nonzero
 * actual_alloc is smaller than len.
 *
 * Over-allocation can be acheived by setting actual_alloc to the real
 * allocation desired... the element logical length will be set to len.
 *
 * *temp_len is reduced by actual_alloc if successful.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_alloc_element(struct lws_jws_map *map, int idx, char *temp,
		      int *temp_len, size_t len, size_t actual_alloc);

/**
 * lws_jws_encode_b64_element() - create an b64-encoded element
 *
 * \param map: map to create the element in
 * \param idx: index of element in the map to create
 * \param temp: space to allocate in
 * \param temp_len: available space at temp
 * \param in: pointer to unencoded input
 * \param in_len: length of unencoded input
 *
 * Allocate len bytes at temp, if temp_len is sufficient.
 *
 * Returns 0 or -1 if not enough space in temp / temp_len.
 *
 * Over-allocation can be acheived by setting actual_alloc to the real
 * allocation desired... the element logical length will be set to len.
 *
 * *temp_len is reduced by actual_alloc if successful.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_encode_b64_element(struct lws_jws_map *map, int idx,
			   char *temp, int *temp_len, const void *in,
			   size_t in_len);


/**
 * lws_jws_b64_compact_map() - find block starts and lengths in compact b64
 *
 * \param in: pointer to b64 jose.payload[.hdr].sig
 * \param len: bytes available at \p in
 * \param map: output struct with pointers and lengths for each JWS element
 *
 * Scans a jose.payload[.hdr].sig b64 string and notes where the blocks start
 * and their length into \p map.
 *
 * Returns number of blocks if OK.  May return <0 if malformed.
 * May not fill all map entries.
 */

LWS_VISIBLE LWS_EXTERN int
lws_jws_b64_compact_map(const char *in, int len, struct lws_jws_map *map);


/**
 * lws_jws_base64_enc() - encode input data into b64url data
 *
 * \param in: the incoming plaintext
 * \param in_len: the length of the incoming plaintext in bytes
 * \param out: the buffer to store the b64url encoded data to
 * \param out_max: the length of \p out in bytes
 *
 * Returns either -1 if problems, or the number of bytes written to \p out.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_base64_enc(const char *in, size_t in_len, char *out, size_t out_max);

/**
 * lws_jws_encode_section() - encode input data into b64url data,
 *				prepending . if not first
 *
 * \param in: the incoming plaintext
 * \param in_len: the length of the incoming plaintext in bytes
 * \param first: nonzero if the first section
 * \param p: the buffer to store the b64url encoded data to
 * \param end: just past the end of p
 *
 * Returns either -1 if problems, or the number of bytes written to \p out.
 * If the section is not the first one, '.' is prepended.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jws_encode_section(const char *in, size_t in_len, int first, char **p,
		       char *end);

/**
 * lws_jwt_signed_validate() - check a compact JWT against a key and alg
 *
 * \param ctx: the lws_context
 * \param jwk: the key for checking the signature
 * \param alg_list: the expected alg name, like "ES512"
 * \param com: the compact JWT
 * \param len: the length of com
 * \param temp: a temp scratchpad
 * \param tl: available length of temp scratchpad
 * \param out: the output buffer to hold the validated plaintext
 * \param out_len: on entry, max length of out; on exit, used length of out
 *
 * Returns nonzero if the JWT cannot be validated or the plaintext can't fit the
 * provided output buffer, or 0 if it is validated as being signed by the
 * provided jwk.
 *
 * If validated, the plaintext in the JWT is copied into out and out_len set to
 * the used length.
 *
 * temp can be discarded or reused after the call returned, it's used to hold
 * transformations of the B64 JWS in the JWT.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jwt_signed_validate(struct lws_context *ctx, struct lws_jwk *jwk,
			const char *alg_list, const char *com, size_t len,
			char *temp, int tl, char *out, size_t *out_len);

/**
 * lws_jwt_sign_compact() - generate a compact JWT using a key and alg
 *
 * \param ctx: the lws_context
 * \param jwk: the signing key
 * \param alg: the signing alg name, like "ES512"
 * \param out: the output buffer to hold the signed JWT in compact form
 * \param out_len: on entry, the length of out; on exit, the used amount of out
 * \param temp: a temp scratchpad
 * \param tl: available length of temp scratchpad
 * \param format: a printf style format specification
 * \param ...: zero or more args for the format specification
 *
 * Creates a JWT in a single step, from the format string and args through to
 * outputting a well-formed compact JWT representation in out.
 *
 * Returns 0 if all is well and *out_len is the amount of data in out, else
 * nonzero if failed.  Temp must be large enough to hold various intermediate
 * representations.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jwt_sign_compact(struct lws_context *ctx, struct lws_jwk *jwk,
		     const char *alg, char *out, size_t *out_len, char *temp,
		     int tl, const char *format, ...) LWS_FORMAT(8);

struct lws_jwt_sign_info {
	const char *alg;
	/**< entry: signing alg name, like "RS256" */
	const char *jose_hdr;
	/**< entry: optional JOSE hdr; if present, alg field is ignored; instead the
	 *          whole claim object has to be provided in this parameter */
	size_t jose_hdr_len;
	/**< entry: if jose_hdr is not NULL, JOSE header length without terminating '\0' */
	char *out;
	/**< exit: signed JWT in compact form*/
	size_t *out_len;
	/**< entry,exit: buffer size of out; actual size of JWT on exit */
	char *temp;
	/**< exit undefined content, used by the function as a temporary scratchpad; MUST
	 * be large enogh to store various intermediate representations */
	int tl;
	/**< entry: size of temp buffer */
};

/**
 * lws_jwt_sign_via_info() - generate a compact JWT using a key and JOSE header
 *
 * \param ctx: the lws_context
 * \param jwk: the signing key
 * \param info: info describing the JWT's content and output/temp buffers
 * \param format: a printf style format specification of the claims object
 * \param ...: zero or more args for the format specification
 *
 * Creates a JWT in a single step, from the format string and args through to
 * outputting a well-formed compact JWT representation in out. The provided
 * JOSE header's syntax is checked before it is added to the JWT.
 *
 * Returns 0 if all is well and *out_len is the amount of data in out, else
 * nonzero if failed.  Temp must be large enough to hold various intermediate
 * representations.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jwt_sign_via_info(struct lws_context *ctx, struct lws_jwk *jwk,
         const struct lws_jwt_sign_info *info, const char *format, ...) LWS_FORMAT(4);

/**
 * lws_jwt_token_sanity() - check a validated jwt payload for sanity
 *
 * \param in: the JWT payload
 * \param in_len: the length of the JWT payload
 * \param iss: the expected issuer of the token
 * \param aud: the expected audience of the token
 * \param csrf_in: NULL, or the csrf token that came in on a URL
 * \param sub: a buffer to hold the subject name in the JWT (eg, account name)
 * \param sub_len: the max length of the sub buffer
 * \param expiry_unix_time: set to the token expiry as a unix time, if valid
 *
 * This performs some generic sanity tests on validated JWT payload...
 *
 *  - the issuer is as expected
 *  - the audience is us, or one of them is if "aud" is an array
 *  - current time is OK for nbf ("not before") in the token
 *  - current time is OK for exp ("expiry") in the token
 *  - if csrf_in is not NULL, that the JWK has a csrf and it matches it
 *  - if sub is not NULL, that the JWK provides a subject (and copies it to sub)
 *
 * \p in must be exactly one JSON object, it does not need a terminating NUL.
 * Only the members of that object itself are taken as claims, the same name
 * inside a nested object or array is ignored.  A token is refused if one of
 * the claims being checked appears more than once, is not the JSON type
 * RFC7519 gives it (strings for iss, sub and csrf, a string or an array of
 * strings for aud, a nonnegative number without an exponent for nbf and exp),
 * or is missing: nbf and exp are both required.
 *
 * The subject is copied to \p sub with any JSON escapes decoded, so it is the
 * string the issuer was given.  One that doesn't fit in \p sub_len including
 * its NUL refuses the token, rather than being truncated into a different
 * subject.  \p sub is left as an empty string if the token is refused.
 *
 * If the tests pass, *expiry_unix_time is set to the token's expiry
 * time as an absolute unix time.
 *
 * Returns 0 if no inconsistency, else nonzero.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jwt_token_sanity(const char *in, size_t in_len,
		     const char *iss, const char *aud, const char *csrf_in,
		     char *sub, size_t sub_len, unsigned long *expiry_unix_time);

#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3)

struct lws_jwt_sign_set_cookie {
	struct lws_jwk			*jwk;
	/**< entry: required signing key */
	const char			*alg;
	/**< entry: required signing alg, eg, "ES512" */
	const char 			*iss;
	/**< entry: issuer name to use */
	const char			*aud;
	/**< entry: audience */
	const char			*cookie_name;
	/**< entry: the name of the cookie */
	char				sub[65];
	/**< sign-entry, validate-exit: subject.  It's JSON-escaped into the
	 * JWT, so may come from a user; a subject with bytes that need escaping
	 * comes back from validation in its escaped form */
	const char			*extra_json;
	/**< sign-entry, validate-exit:
	 * optional "ext" JSON object contents for the JWT.  On signing it goes
	 * in as it is: it must be JSON the application composed, with any
	 * strings from elsewhere in it escaped, eg with lws_json_purify() */
	size_t				extra_json_len;
	/**< validate-exit:
	 * length of optional "ext" JSON object contents for the JWT */
	const char			*csrf_in;
	/**< validate-entry:
	 * NULL, or an external CSRF token to check against what is in the JWT */
	unsigned long			expiry_unix_time;
	/**< sign-entry: seconds the JWT and cookie may live,
	 * validate-exit: expiry unix time */
	const char			*purpose;
	/**< sign-entry, validate-entry: NULL, or a short name for what the
	 * token is for, eg "pass" or "visit", signed in as a "pur" claim.
	 * Validation requires the token's "pur" to match it exactly, and when
	 * it is NULL, requires the token to have no "pur" at all.  Give each
	 * kind of token signed with one jwk / iss / aud its own purpose, so
	 * one kind can't be presented as another under a different cookie
	 * name: the client chooses the name, the signature only covers the
	 * claims.  It must not contain '"', '\\' or control characters, and
	 * signing refuses an iss, aud or extra_json containing "pur": of its
	 * own, since validation takes the first "pur" it finds. */
};

/**
 * lws_jwt_sign_token_set_http_cookie() - creates sets a JWT in a wsi cookie
 *
 * \param wsi: the wsi to create the cookie header on
 * \param i: structure describing what should be in the JWT
 * \param p: wsi headers area
 * \param end: end of wsi headers area
 *
 * Creates a JWT specified \p i, and attaches it to the outgoing headers on
 * wsi.  Returns 0 if successful.
 *
 * Best-practice security restrictions are applied to the cookie set action,
 * including forcing httponly, and __Host- prefix.  As required by __Host-, the
 * cookie Path is set to /.  __Host- is applied by the function, the cookie_name
 * should just be "xyz" for "__Host-xyz".
 *
 * \p extra_json should just be the bare JSON, a { } is provided around it by
 * the function if it's non-NULL.  For example, "\"authorization\": 1".
 *
 * It's recommended the secs parameter is kept as small as consistent with one
 * user session on the site if possible, eg, 10 minutes or 20 minutes.  At the
 * server, it can determine how much time is left in the auth and inform the
 * client; if the JWT validity expires, the page should reload so the UI always
 * reflects what's possible to do with the authorization state correctly.  If
 * the JWT expires, the user can log back in using credentials usually stored in
 * the browser and auto-filled-in, so this is not very inconvenient.
 *
 * This is a helper on top of the other JOSE and JWT apis that somewhat crosses
 * over between JWT and HTTP, since it knows about cookies.  So it is only built
 * if both LWS_WITH_JOSE and one of the http-related roles enabled.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jwt_sign_token_set_http_cookie(struct lws *wsi,
				   const struct lws_jwt_sign_set_cookie *i,
				   uint8_t **p, uint8_t *end);

/**
 * lws_jwt_sign_token_set_cookie_ascii() - create a set-cookie header line for
 *					   a JWT, as plain ascii
 *
 * \param wsi: the wsi the cookie is being created for
 * \param i: structure describing what should be in the JWT
 * \param buf: buffer to receive the ascii header line
 * \param len: size of \p buf
 *
 * Like lws_jwt_sign_token_set_http_cookie(), but instead of adding the header
 * through the wsi header apis (which produce hpack on h2 and h1-style headers
 * on h1), it writes a self-contained "set-cookie: ...\r\n" ascii line into
 * \p buf.  This is what you want when the header is going to be passed to,
 * eg, lws_serve_http_file() as other_headers, since that expects ascii lines
 * regardless of the wsi's protocol role.  \p buf should be at least
 * #LWS_JWT_COOKIE_ASCII_LEN bytes.  Returns 0 if successful, or nonzero if
 * the header line does not fit in \p len (buffers smaller than the header
 * name, CRLF and NUL, never mind the JWT, are rejected immediately).
 */
#define LWS_JWT_COOKIE_ASCII_LEN (1280)
LWS_VISIBLE LWS_EXTERN int
lws_jwt_sign_token_set_cookie_ascii(struct lws *wsi,
				    const struct lws_jwt_sign_set_cookie *i,
				    char *buf, size_t len);
/**
 * lws_jwt_get_http_cookie_validate_jwt() - get and validate a JWT cookie
 *
 * \param wsi: the wsi whose request headers hold the cookie
 * \param i: structure describing the cookie and what the JWT must contain
 * \param out: buffer for the encoded JWT, then the decoded JWT payload
 * \param out_len: entry: size of \p out, exit: length of the payload
 *
 * Reads the cookie lws_jwt_sign_token_set_http_cookie() mints, that is, the
 * one named "__Host-" plus \p i->cookie_name, and only that one: a cookie
 * named \p i->cookie_name without the prefix is ignored, since unlike the
 * __Host- one, a sibling host under the registrable domain can set it.  The
 * JWT is validated against \p i->jwk and \p i->alg, and its iss, aud,
 * purpose (see \p i->purpose), expiry and, if \p i->csrf_in is given, csrf
 * are checked.  On success the
 * subject is copied into \p i->sub, \p i->expiry_unix_time is set, and
 * \p i->extra_json points to any "ext" object inside \p out.
 *
 * Returns 0 if the cookie is present and valid, else nonzero.
 */
LWS_VISIBLE LWS_EXTERN int
lws_jwt_get_http_cookie_validate_jwt(struct lws *wsi,
				     struct lws_jwt_sign_set_cookie *i,
				     char *out, size_t *out_len);
#endif

///@}
