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

#include "libwebsockets.h"
#include "lws-ssh.h"

#include <string.h>

/*
 * ssh-keygen -t ed25519
 * head -n-1 srv-key-25519 | tail -n +2 | base64 -d | hexdump -C
 */

static void
lws_sized_blob(uint8_t **p, void *blob, uint32_t len)
{
	lws_p32((*p), len);
	*p += 4;
	memcpy(*p, blob, len);
	*p += len;
}

static const char key_leadin[] = "openssh-key-v1\x00\x00\x00\x00\x04none"
				 "\x00\x00\x00\x04none\x00"
				 "\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x33"
				 "\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20",
		  key_sep[] = 	 "\x00\x00\x00\x90\xb1\x4f\xa7\x28"
				 "\xb1\x4f\xa7\x28\x00\x00\x00\x0bssh-ed25519"
				 "\x00\x00\x00\x20",
		  key_privl[] =	 "\x00\x00\x00\x40",
		  key_trail[] =  "\x00\x00\x00\x0cself-gen@cbl\x01";

static size_t
lws_gen_server_key_ed25519(struct lws_context *context, uint8_t *buf256,
			   size_t max_len)
{
	uint8_t *p = buf256 + sizeof(key_leadin) - 1;

	if (max_len < sizeof(key_leadin) - 1 + 32 + sizeof(key_sep) - 1 + 32 +
		      sizeof(key_privl) - 1 + 64 + sizeof(key_trail) - 1)
		return 0;

	memcpy(buf256, key_leadin, sizeof(key_leadin) - 1);
	crypto_sign_ed25519_keypair(context, p, p + 32 + sizeof(key_sep) - 1 +
				    32 + sizeof(key_privl) - 1);
	memcpy(p + 32 + sizeof(key_sep) - 1, p, 32);
	p += 32;
	memcpy(p, key_sep, sizeof(key_sep) - 1);
	p += sizeof(key_sep) - 1 + 32;
	memcpy(p, key_privl, sizeof(key_privl) - 1);
	p += sizeof(key_privl) - 1 + 64;
	memcpy(p, key_trail, sizeof(key_trail) - 1);
	p += sizeof(key_trail) - 1;

	lwsl_notice("%s: Generated key len %ld\n", __func__, (long)(p - buf256));

	return (size_t)(p - buf256);
}

static int
lws_mpint_rfc4251(uint8_t *dest, const uint8_t *src, int bytes, int uns)
{
	uint8_t *odest = dest;

	while (!*src && bytes > 1) {
		src++;
		bytes--;
	}

	if (!*src) {
		*dest++ = 0;
		*dest++ = 0;
		*dest++ = 0;
		*dest++ = 0;

		return 4;
	}

	if (uns && (*src) & 0x80)
		bytes++;

	*dest++ = (uint8_t)(bytes >> 24);
	*dest++ = (uint8_t)(bytes >> 16);
	*dest++ = (uint8_t)(bytes >> 8);
	*dest++ = (uint8_t)(bytes);

	if (uns && (*src) & 0x80) {
		*dest++ = 0;
		bytes--;
	}

	while (bytes--)
		*dest++ = *src++;

	return lws_ptr_diff(dest, odest);
}

/*
 * Fetch one RFC4251 u32 length out of the key blob and confirm that a body of
 * that many bytes also fits before the end.
 *
 * The host key file is not peer-supplied in a normal deployment, but it may be
 * truncated or corrupt, and without this the parse walked off the end of the
 * 256-byte stack buffer it was read into, and memcpy()d from there into the
 * key material we then sign with.
 */
static int
ed25519_len_get(uint8_t **p, const uint8_t *end, uint32_t *l)
{
	if ((size_t)(end - *p) < 4)
		return 1;

	*l = lws_g32(p);

	return *l > (uint32_t)(end - *p);
}

int
ed25519_key_parse(uint8_t *p, size_t len, char *type, size_t type_len,
		  uint8_t *pub, uint8_t *pri)
{
	const uint8_t *end = p + len;
	uint32_t l, publ, m;
	uint8_t *op = p;

	if (len < 180)
		return 1;

	if (memcmp(p, "openssh-key-v1", 14))
		return 2;

	p += 15;

	if (ed25519_len_get(&p, end, &l)) /* ciphername */
		return 3;
	if (l != 4 || memcmp(p, "none", 4))
		return 3;
	p += l;

	if (ed25519_len_get(&p, end, &l)) /* kdfname */
		return 4;
	if (l != 4 || memcmp(p, "none", 4))
		return 4;
	p += l;

	if (ed25519_len_get(&p, end, &l)) /* kdfoptions */
		return 5;
	if (l)
		return 5;

	if (ed25519_len_get(&p, end, &l)) /* number of keys */
		return 6;
	if (l != 1)
		return 6;

	if (ed25519_len_get(&p, end, &publ)) /* length of pubkey block */
		return 7;
	if ((size_t)((uint32_t)(p - op) + publ) >= len)
		return 7;

	if (ed25519_len_get(&p, end, &l)) /* key type length */
		return 8;
	if (l > 31)
		return 8;
	m = l;
	if (m >= type_len)
		m = (uint32_t)type_len -1 ;
	lws_strncpy(type, (const char *)p, m + 1);

	p += l;
	if (ed25519_len_get(&p, end, &l)) /* pub key length */
		return 10;
	if (l != 32)
		return 10;

	p += l;

	if (ed25519_len_get(&p, end, &publ)) /* length of private key block */
		return 11;
	if ((size_t)((uint32_t)(p - op) + publ) != len)
		return 11;

	if ((size_t)(end - p) < 8)
		return 12;
	l = lws_g32(&p); /* checkint 1 */
	if (lws_g32(&p) != l) /* must match checkint 2 */
		return 12;

	if (ed25519_len_get(&p, end, &l)) /* key type length */
		return 13;

	p += l;
	if (ed25519_len_get(&p, end, &l)) /* public key part length */
		return 15;
	if (l != LWS_SIZE_EC25519_PUBKEY)
		return 15;

	if (pub)
		memcpy(pub, p, LWS_SIZE_EC25519_PUBKEY);
	p += l;
	if (ed25519_len_get(&p, end, &l)) /* private key part length */
		return 16;
	if (l != LWS_SIZE_EC25519_PRIKEY)
		return 16;

	if (pri)
		memcpy(pri, p, LWS_SIZE_EC25519_PRIKEY);

	return 0;
}

static const char * const kex_names[] = {
	[LWS_SSH_KEX_MLKEM768X25519]	= "mlkem768x25519-sha256",
	[LWS_SSH_KEX_C25519]		= "curve25519-sha256",
	[LWS_SSH_KEX_C25519_LIBSSH]	= "curve25519-sha256@libssh.org",
};

/* LWS_SSH_KEX_NONE if it's not a kex we support */

int
lws_ssh_kex_alg_from_name(const char *name)
{
	int n;

	for (n = LWS_SSH_KEX_NONE + 1; n < (int)LWS_ARRAY_SIZE(kex_names); n++)
		if (!strcmp(name, kex_names[n]))
			return n;

	return LWS_SSH_KEX_NONE;
}

/* the size of the client's exchange value in its KEX_ECDH_INIT */

size_t
lws_ssh_kex_q_c_len(int kex_alg)
{
	return kex_alg == LWS_SSH_KEX_MLKEM768X25519 ? LWS_SIZE_HYBRID_C_INIT :
						       LWS_SIZE_EC25519;
}

/*
 * mlkem768x25519-sha256 (draft-ietf-sshm-mlkem-hybrid-kex): encapsulate to
 * the client's ML-KEM-768 key at the start of its C_INIT, into kex->ct.
 *
 * Its K is SHA-256(K_PQ || K_CL), where K_CL is the X25519 shared secret.
 */
static int
kex_hybrid_k(struct per_session_data__sshd *pss, const uint8_t *k_cl,
	     uint8_t *K)
{
	struct lws_gencrypto_keyelem el[LWS_GENCRYPTO_KEM_KEYEL_COUNT];
	struct lws_kex *kex = pss->kex;
	uint8_t k_pq[LWS_GENKEM_SS_LEN];
	struct lws_genhash_ctx hctx;
	struct lws_genkem_ctx kctx;
	int r = 1;

	/* lws_genkem_create() wants a zeroed ctx: it refuses a live one */
	memset(&kctx, 0, sizeof(kctx));
	if (lws_genkem_create(&kctx, pss->vhd->context, LWS_GENKEM_ML_KEM_768))
		return 1;

	memset(el, 0, sizeof(el));
	el[LWS_GENCRYPTO_KEM_KEYEL_EK].buf = kex->Q_C;
	el[LWS_GENCRYPTO_KEM_KEYEL_EK].len = LWS_SIZE_MLKEM768_EK;

	/* this checks the client's ek is well-formed (FIPS 203 7.2) */

	if (lws_genkem_set_key(&kctx, el) ||
	    lws_genkem_encapsulate(&kctx, kex->ct, sizeof(kex->ct), k_pq)) {
		lwsl_notice("%s: client ML-KEM key rejected\n", __func__);
		goto bail;
	}

	if (lws_genhash_init(&hctx, LWS_GENHASH_TYPE_SHA256))
		goto bail;
	if (lws_genhash_update(&hctx, k_pq, sizeof(k_pq)) ||
	    lws_genhash_update(&hctx, k_cl, LWS_SIZE_EC25519)) {
		lws_genhash_destroy(&hctx, NULL);
		goto bail;
	}
	r = !!lws_genhash_destroy(&hctx, K);

bail:
	lws_genkem_destroy(&kctx);
	lws_explicit_bzero(k_pq, sizeof(k_pq));

	return r;
}

static int
_genhash_update_len(struct lws_genhash_ctx *ctx, const void *input, size_t ilen)
{
	uint32_t be;

	lws_p32((uint8_t *)&be, (uint32_t)ilen);

	if (lws_genhash_update(ctx, (uint8_t *)&be, 4))
		return 1;
	if (lws_genhash_update(ctx, input, ilen))
		return 1;

	return 0;
}

static int
kex_ecdh_dv(uint8_t *dest, int dest_len, const uint8_t *kbi, int kbi_len,
	    const uint8_t *H, char c, const uint8_t *session_id)
{
	uint8_t pool[LWS_SIZE_SHA256];
	struct lws_genhash_ctx ctx;
	int n = 0, m;

	/*
	 * Key data MUST be taken from the beginning of the hash output.
	 * As many bytes as needed are taken from the beginning of the hash
	 * value.
	 *
	 * If the key length needed is longer than the output of the HASH,
	 * the key is extended by computing HASH of the concatenation of K
	 * and H and the entire key so far, and appending the resulting
	 * bytes (as many as HASH generates) to the key.  This process is
	 * repeated until enough key material is available; the key is taken
	 * from the beginning of this value.  In other words:
	 *
	 * K1 = HASH(K || H || X || session_id)   (X is e.g., "A")
	 * K2 = HASH(K || H || K1)
	 * K3 = HASH(K || H || K1 || K2)
	 *      ...
	 * key = K1 || K2 || K3 || ...
	 */

	while (n < dest_len) {

		if (lws_genhash_init(&ctx, LWS_GENHASH_TYPE_SHA256))
			return 1;

		if (lws_genhash_update(&ctx, kbi, (unsigned int)kbi_len))
			goto hash_failed;
		if (lws_genhash_update(&ctx, H, LWS_SIZE_SHA256))
			goto hash_failed;

		if (!n) {
			if (lws_genhash_update(&ctx, (void *)&c, 1))
				goto hash_failed;
			if (lws_genhash_update(&ctx, session_id,
					      LWS_SIZE_EC25519))
				goto hash_failed;
		} else
			if (lws_genhash_update(&ctx, pool, LWS_SIZE_EC25519))
				goto hash_failed;

		lws_genhash_destroy(&ctx, pool);

		m = LWS_SIZE_EC25519;
		if (m > (dest_len - n))
			m = dest_len - n;

		memcpy(dest, pool, (unsigned int)m);
		n += m;
		dest += m;
	}

	lws_explicit_bzero(pool, sizeof(pool));

	return 0;

hash_failed:
	lws_genhash_destroy(&ctx, NULL);
	lws_explicit_bzero(pool, sizeof(pool));

	return 1;
}

size_t
get_gen_server_key_25519(struct per_session_data__sshd *pss, uint8_t *b,
			 size_t len)
{
	size_t s, mylen;

	mylen = pss->vhd->ops->get_server_key(pss->wsi, b, len);
	if (mylen)
		return mylen;

	/* create one then */
	lwsl_notice("Generating server hostkey\n");
	s = lws_gen_server_key_ed25519(pss->vhd->context, b, len);
	lwsl_notice("  gen key len %ld\n", (long)s);
	if (!s)
		return 0;
	/* set the key */
	if (!pss->vhd->ops->set_server_key(pss->wsi, b, s))
		return 0;

	/* new key stored OK */

	return s;
}

/*
 * The type name of our host key, eg, "ssh-ed25519".  The key file holds the
 * private key too, so it is read into a scratch buffer that is scrubbed
 * before we return.
 */
int
lws_ssh_server_key_type(struct per_session_data__sshd *pss, char *type,
			size_t type_len)
{
	uint8_t keybuf[256];
	size_t len;
	int r = 1;

	len = get_gen_server_key_25519(pss, keybuf, sizeof(keybuf));
	if (len)
		r = ed25519_key_parse(keybuf, len, type, type_len, NULL, NULL);

	lws_explicit_bzero(keybuf, sizeof(keybuf));

	return r;
}

int
kex_ecdh(struct per_session_data__sshd *pss, uint8_t *reply, uint32_t *plen)
{
	uint8_t pri_key[64], temp[64], payload_sig[64 + 32], *lp, kbi[64],
		K[LWS_SIZE_EC25519], /* the shared secret */
		k_cl[LWS_SIZE_EC25519]; /* hybrid: the X25519 part of it */
	struct lws_kex *kex = pss->kex;
	int hybrid = kex->kex_alg == LWS_SSH_KEX_MLKEM768X25519;
	/* the client's X25519 public key ends its exchange value */
	const uint8_t *q_c_x25519 = kex->Q_C +
			lws_ssh_kex_q_c_len(kex->kex_alg) - LWS_SIZE_EC25519;
	uint32_t s_len = hybrid ? LWS_SIZE_HYBRID_S_REPLY : LWS_SIZE_EC25519;
	struct lws_genhash_ctx ctx;
        unsigned long long smlen;
	uint8_t *p = reply + 5;
	uint32_t be, kbi_len;
	uint8_t servkey[256];
	int r, c, ret = 1;
	char keyt[33];

	/*
	 * servkey and pri_key hold our long-lived host private key, and K,
	 * kbi and temp (H) the secrets of this exchange: every way out of here
	 * goes via "out", which scrubs them
	 */

	r = (int)get_gen_server_key_25519(pss, servkey, (int)sizeof(servkey));
	if (!r) {
		lwsl_err("%s: Failed to get or gen server key\n", __func__);

		goto out;
	}

	r = ed25519_key_parse(servkey, (unsigned int)r, keyt, sizeof(keyt),
			      pss->K_S /* public key */, pri_key);
	lws_explicit_bzero(servkey, sizeof(servkey));
	if (r) {
		lwsl_notice("%s: server key parse failed: %d\n", __func__, r);

		goto out;
	}
	keyt[32] = '\0';

	lwsl_info("Server key type: %s\n", keyt);

	/*
	 * 1) Generate a fresh ephemeral X25519 key pair [ eph_pri_key | Q_S ]
	 * 2) Compute the shared secret from it and the client's Q_C.
	 * 3) Generate and sign the exchange hash.
	 */
	if (lws_x25519_new_keypair(pss->vhd->context, kex->eph_pri_key,
				   kex->Q_S)) {
		lwsl_notice("%s: ephemeral key generation failed\n", __func__);
		ret = SSH_DISCONNECT_KEY_EXCHANGE_FAILED;
		goto out;
	}

	/*
	 * The shared secret, k, is defined in SSH specifications to be a big
	 * integer.  This number is calculated using the following procedure:
	 *
	 * X is the 32 bytes point obtained by the scalar multiplication of
	 * the other side's public key and the local private key scalar.
	 *
	 * An all-zero X means the client sent a low-order point, and we must
	 * abort (RFC 8731 3).
	 */
	r = lws_x25519(hybrid ? k_cl : K, kex->eph_pri_key, q_c_x25519);
	/* the ephemeral private key has done its job */
	lws_explicit_bzero(kex->eph_pri_key, sizeof(kex->eph_pri_key));
	if (r) {
		lwsl_notice("all zero shared secret K\n");
		ret = SSH_DISCONNECT_KEY_EXCHANGE_FAILED;
		goto out;
	}

	if (hybrid) {
		if (kex_hybrid_k(pss, k_cl, K)) {
			ret = SSH_DISCONNECT_KEY_EXCHANGE_FAILED;
			goto out;
		}

		/*
		 * The hybrid's K is a hash, and it is encoded as a string, not
		 * an mpint, in the exchange hash and key derivation
		 */
		lws_p32(kbi, LWS_SIZE_SHA256);
		memcpy(kbi + 4, K, LWS_SIZE_SHA256);
		kbi_len = 4 + LWS_SIZE_SHA256;
	} else
		/*
		 * The whole 32 bytes of the number X are then converted into a
		 * big integer k.  This conversion follows the network byte
		 * order. This step differs from RFC5656.
		 */
		kbi_len = (uint32_t)lws_mpint_rfc4251(kbi, K,
						      LWS_SIZE_EC25519, 1);

	/*
	 * The exchange hash H is computed as the hash of the concatenation of
	 * the following:
	 *
	 *      string    V_C, the client's identification string (CR and LF
         *		       excluded)
	 *      string    V_S, the server's identification string (CR and LF
         *		       excluded)
	 *      string    I_C, the payload of the client's SSH_MSG_KEXINIT
	 *      string    I_S, the payload of the server's SSH_MSG_KEXINIT
	 *      string    K_S, the host key
	 *      string    Q_C, exchange value sent by the client
	 *      string    Q_S, exchange value sent by the server
	 *      mpint     K, the shared secret
	 *
	 * For the hybrid, the exchange values are the C_INIT and S_REPLY
	 * strings, and K is a string.
	 *
	 * However there are a lot of unwritten details in the hash
	 * definition...
	 */

	if (lws_genhash_init(&ctx, LWS_GENHASH_TYPE_SHA256)) {
		lwsl_notice("genhash init failed\n");
		goto out;
	}

	if (_genhash_update_len(&ctx, pss->V_C, strlen(pss->V_C)))
		goto hash_probs;
	if (_genhash_update_len(&ctx, pss->vhd->ops->server_string, /* aka V_S */
			       strlen(pss->vhd->ops->server_string)))
		goto hash_probs;
	if (_genhash_update_len(&ctx, kex->I_C, kex->I_C_payload_len))
		goto hash_probs;
	if (_genhash_update_len(&ctx, kex->I_S, kex->I_S_payload_len))
		goto hash_probs;
	/*
	 * K_S (host public key)
	 *
	 * sum of name + key lengths and headers
	 * name length: name
	 * key length: key
	 * ---> */
	lws_p32((uint8_t *)&be, (uint32_t)(8 + (int)strlen(keyt) + LWS_SIZE_EC25519));
	if (lws_genhash_update(&ctx, (void *)&be, 4))
		goto hash_probs;

	if (_genhash_update_len(&ctx, keyt, strlen(keyt)))
		goto hash_probs;
	if (_genhash_update_len(&ctx, pss->K_S, LWS_SIZE_EC25519))
		goto hash_probs;
	/* <---- */

	if (_genhash_update_len(&ctx, kex->Q_C,
				lws_ssh_kex_q_c_len(kex->kex_alg)))
		goto hash_probs;

	/* the hybrid's S_REPLY is our ML-KEM ciphertext, then our Q_S */

	lws_p32((uint8_t *)&be, s_len);
	if (lws_genhash_update(&ctx, (void *)&be, 4))
		goto hash_probs;
	if (hybrid && lws_genhash_update(&ctx, kex->ct, sizeof(kex->ct)))
		goto hash_probs;
	if (lws_genhash_update(&ctx, kex->Q_S, LWS_SIZE_EC25519))
		goto hash_probs;

	if (lws_genhash_update(&ctx, kbi, kbi_len))
		goto hash_probs;

	if (lws_genhash_destroy(&ctx, temp))
		goto hash_probs;

	/*
	 * Sign the 32-byte SHA256 "exchange hash" in temp
	 * The signature is itself 64 bytes
	 */
        smlen = LWS_SIZE_EC25519 + 64;
        r = crypto_sign_ed25519(payload_sig, &smlen, temp, LWS_SIZE_EC25519,
				pri_key);
	lws_explicit_bzero(pri_key, sizeof(pri_key));
	if (r)
		goto out;

#if 0
        l = LWS_SIZE_EC25519;
        n = crypto_sign_ed25519_open(temp, &l, payload_sig, smlen, pss->K_S);

        lwsl_notice("own sig sanity check says %d\n", n);
#endif

	/* sig [64] and payload [32] concatenated in payload_sig
	 *
	 * The server then responds with the following
	 *
	 *	uint32    packet length (exl self + mac)
	 *	byte      padding len
	 *      byte      SSH_MSG_KEX_ECDH_REPLY
	 *      string    server public host key and certificates (K_S)
	 *      string    Q_S (exchange value sent by the server)
	 *      string    signature of H
	 *      padding
	 */
	*p++ = SSH_MSG_KEX_ECDH_REPLY;

	/* server public host key and certificates (K_S) */

	lp = p;
	p +=4;
	lws_sized_blob(&p, keyt, (uint32_t)strlen(keyt));
	lws_sized_blob(&p, pss->K_S, LWS_SIZE_EC25519);
	lws_p32(lp, (uint32_t)(lws_ptr_diff(p, lp) - 4));

	/* Q_S (exchange value sent by the server), or the hybrid's S_REPLY */

	lws_p32(p, s_len);
	p += 4;
	if (hybrid) {
		memcpy(p, kex->ct, sizeof(kex->ct));
		p += sizeof(kex->ct);
	}
	memcpy(p, kex->Q_S, LWS_SIZE_EC25519);
	p += LWS_SIZE_EC25519;

	/* signature of H */

	lp = p;
	p +=4;
	lws_sized_blob(&p, keyt, (uint32_t)strlen(keyt));
	lws_sized_blob(&p, payload_sig, 64);
	lws_p32(lp, (uint32_t)(lws_ptr_diff(p, lp) - 4));

	/* end of message */

	lws_pad_set_length(pss, reply, &p, &pss->active_keys_stc);
	*plen = (uint32_t)lws_ptr_diff(p, reply);

	if (!pss->active_keys_stc.valid)
		memcpy(pss->session_id, temp, LWS_SIZE_EC25519);

	/* RFC4253 7.2:
	 *
	 * The key exchange produces two values: a shared secret K,
	 * and an exchange hash H.  Encryption and authentication
	 * keys are derived from these.  The exchange hash H from the
	 * first key exchange is additionally used as the session
	 * identifier, which is a unique identifier for this connection.
	 * It is used by authentication methods as a part of the data
	 * that is signed as a proof of possession of a private key.
	 * Once computed, the session identifier is not changed,
	 * even if keys are later re-exchanged.
	 *
	 * The hash alg used in the KEX must be used for key derivation.
	 *
	 * 1) Initial IV client to server:
	 *
	 *     HASH(K || H || "A" || session_id)
	 *
	 * (Here K is encoded as mpint and "A" as byte and session_id
	 * as raw data.  "A" means the single character A, ASCII 65).
	 *
	 * kbi is K as encoded in the exchange hash: an mpint, or for the
	 * hybrid, a string.
	 *
	 *
	 */
	for (c = 0; c < 3; c++)
		if (kex_ecdh_dv(kex->keys_next_cts.key[c],
				LWS_SIZE_CHACHA256_KEY, kbi, (int)kbi_len,
				temp, (char)('A' + (c * 2)), pss->session_id) ||
		    kex_ecdh_dv(kex->keys_next_stc.key[c],
				LWS_SIZE_CHACHA256_KEY, kbi, (int)kbi_len,
				temp, (char)('B' + (c * 2)), pss->session_id))
			goto out;

	ret = 0;
	goto out;

hash_probs:
	lws_genhash_destroy(&ctx, NULL);

out:
	lws_explicit_bzero(servkey, sizeof(servkey));
	lws_explicit_bzero(pri_key, sizeof(pri_key));
	lws_explicit_bzero(K, sizeof(K));
	lws_explicit_bzero(k_cl, sizeof(k_cl));
	lws_explicit_bzero(kbi, sizeof(kbi));
	lws_explicit_bzero(temp, sizeof(temp));
	lws_explicit_bzero(payload_sig, sizeof(payload_sig));

	return ret;
}
