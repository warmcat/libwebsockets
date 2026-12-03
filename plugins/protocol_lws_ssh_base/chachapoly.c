/*
 * libwebsockets - lws-plugin-ssh-base - chacha20-poly1305@openssh.com
 *
 * Copyright (C) 2017 - 2026 Andy Green <andy@warmcat.com>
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
 * The OpenSSH chacha20-poly1305 packet cipher (PROTOCOL.chacha20poly1305),
 * on lws gencrypto: ChaCha20 from lws_genchacha_stream(), which uses the tls
 * library's ChaCha20 where it has one, and Poly1305 from lws_poly1305_auth().
 *
 * It is not the RFC 8439 AEAD: the 64-byte key is two ChaCha20 keys, K_2
 * (the first 32 bytes) for the payload and the Poly1305 key, K_1 for the
 * packet length alone, and the nonce is the 64-bit packet sequence number.
 */

#include <libwebsockets.h>
#include "lws-ssh.h"
#include <string.h>
#include <stdlib.h>

struct lws_cipher_chachapoly {
	/* the genchacha ctx refer to the key bytes, they must live as long */
	uint8_t				key[LWS_SIZE_CHACHA256_KEY];
	struct lws_gencrypto_keyelem	el[2];
	struct lws_genchacha_ctx	cc[2];
};

#define K_1(_keys) (&((struct lws_cipher_chachapoly *)(_keys)->cipher)->cc[1])
#define K_2(_keys) (&((struct lws_cipher_chachapoly *)(_keys)->cipher)->cc[0])

/*
 * genchacha's 16-byte nonce is the ChaCha20 state words 12 - 15: a 32-bit
 * little-endian block counter then 96 bits of nonce.  The original ChaCha20
 * OpenSSH uses has a 64-bit counter and the 64-bit nonce in the same words,
 * so its counter's high half, always 0 here, leads the 96 bits.
 */

static int
ssh_chacha(struct lws_genchacha_ctx *cc, uint32_t seq, uint8_t ctr,
	   const uint8_t *in, uint8_t *out, size_t len)
{
	uint8_t iv[16];
	int r;

	memset(iv, 0, sizeof(iv));
	iv[0] = ctr;
	POKE_U64(&iv[8], seq);

	r = lws_genchacha_stream(cc, in, len, out, iv, sizeof(iv));
	lws_explicit_bzero(iv, sizeof(iv));

	return r;
}

static void
cipher_free(struct lws_ssh_keys *keys)
{
	struct lws_cipher_chachapoly *c =
			(struct lws_cipher_chachapoly *)keys->cipher;

	if (!c)
		return;

	lws_genchacha_destroy(&c->cc[0]);
	lws_genchacha_destroy(&c->cc[1]);
	lws_explicit_bzero(c, sizeof(*c));
	free(c);
	keys->cipher = NULL;
}

int
lws_chacha_activate(struct lws_ssh_keys *keys)
{
	struct lws_cipher_chachapoly *c;
	int n;

	cipher_free(keys);

	c = malloc(sizeof(*c));
	if (!c)
		goto bail;
	memset(c, 0, sizeof(*c));
	keys->cipher = c;

	memcpy(c->key, keys->key[SSH_KEYIDX_ENC], sizeof(c->key));

	/* cc[0] is K_2, the first 32 bytes, cc[1] K_1, the second */
	for (n = 0; n < 2; n++) {
		c->el[n].buf = &c->key[n * 32];
		c->el[n].len = 32;
		if (lws_genchacha_create(&c->cc[n], LWS_GAESO_ENC, &c->el[n],
					 NULL))
			goto bail;
	}

	/* the copy in keys->cipher is all we use from here on */
	lws_explicit_bzero(keys->key, sizeof(keys->key));

	keys->valid = 1;
	keys->full_length = 1;
	keys->padding_alignment = 8; /* the ChaCha20 block is no constraint */
	keys->MAC_length = POLY1305_TAGLEN;

	return 0;

bail:
	cipher_free(keys);
	lws_explicit_bzero(keys->key, sizeof(keys->key));

	return 1;
}

void
lws_chacha_destroy(struct lws_ssh_keys *keys)
{
	cipher_free(keys);
	lws_explicit_bzero(keys->key, sizeof(keys->key));
}

uint32_t
lws_chachapoly_get_length(struct lws_ssh_keys *keys, uint32_t seq,
			  const uint8_t *in4)
{
	uint8_t buf[4];
	uint32_t len;

	/*
	 * The length is decrypted first, alone, with K_1 and block counter 0.
	 * If it can't be, report a length bigger than any packet may be, so
	 * the caller drops the connection.
	 */

	if (ssh_chacha(K_1(keys), seq, 0, in4, buf, sizeof(buf)))
		return 0xffffffff;

	len = PEEK_U32(buf);
	lws_explicit_bzero(buf, sizeof(buf));

	return len;
}

/*
 * The 4-byte length at src is en/decrypted with K_1, the len bytes after it
 * with K_2 from block counter 1.  The Poly1305 key is the K_2 keystream of
 * block 0, and the tag after the payload covers the encrypted length and
 * payload.  On decryption, it is checked before anything is decrypted.
 */

static int
chachapoly_crypt(struct lws_ssh_keys *keys, uint32_t seq, uint8_t *dest,
		 const uint8_t *src, uint32_t len, int do_encrypt)
{
	uint8_t expected_tag[POLY1305_TAGLEN], poly_key[POLY1305_KEYLEN];
	int r = 1;

	memset(poly_key, 0, sizeof(poly_key));
	if (ssh_chacha(K_2(keys), seq, 0, poly_key, poly_key, sizeof(poly_key)))
		goto out;

	if (!do_encrypt) {
		lws_poly1305_auth(expected_tag, src, 4 + len, poly_key);
		if (lws_timingsafe_bcmp(expected_tag, src + 4 + len,
					POLY1305_TAGLEN)) {
			r = 2;
			goto out;
		}
	}

	if (ssh_chacha(K_1(keys), seq, 0, src, dest, 4) ||
	    ssh_chacha(K_2(keys), seq, 1, src + 4, dest + 4, len))
		goto out;

	if (do_encrypt)
		lws_poly1305_auth(dest + 4 + len, dest, 4 + len, poly_key);

	r = 0;

out:
	lws_explicit_bzero(expected_tag, sizeof(expected_tag));
	lws_explicit_bzero(poly_key, sizeof(poly_key));

	return r;
}

int
lws_chacha_decrypt(struct lws_ssh_keys *keys, uint32_t seq,
		   const uint8_t *ct, uint32_t len, uint8_t *pt)
{
	if (len < 4 + POLY1305_TAGLEN)
		return 1;

	return chachapoly_crypt(keys, seq, pt, ct, len - POLY1305_TAGLEN - 4, 0);
}

int
lws_chacha_encrypt(struct lws_ssh_keys *keys, uint32_t seq,
		   const uint8_t *ct, uint32_t len, uint8_t *pt)
{
	if (len < 4)
		return 1;

	return chachapoly_crypt(keys, seq, pt, ct, len - 4, 1);
}
