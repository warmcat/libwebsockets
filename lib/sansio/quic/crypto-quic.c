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

#include "private-lib-core.h"
#include "sansio/quic/private-lib-roles-quic.h"

extern const struct lws_role_ops role_ops_h3;

/*
 * What each QUIC version protects its packets with: the salt its Initial
 * secrets are extracted with, the labels its packet protection keys are
 * expanded from their secrets with, for every level and key update, and the
 * key and nonce of its Retry integrity tag.  v1 is RFC 9001 5.2, 5.1, 6.1
 * and 5.8, v2 is RFC 9369 3.3.
 */
typedef struct lws_quic_vparams {
	uint32_t	version;
	uint8_t		initial_salt[20];
	const char	*l_key, *l_iv, *l_hp, *l_ku;
	uint8_t		retry_key[16];
	uint8_t		retry_nonce[12];
} lws_quic_vparams_t;

static const lws_quic_vparams_t vparams[] = {
	{
		LWS_QUIC_VERSION_1,
		{ 0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
		  0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a },
		"quic key", "quic iv", "quic hp", "quic ku",
		{ 0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
		  0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e },
		{ 0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2,
		  0x23, 0x98, 0x25, 0xbb }
	}, {
		LWS_QUIC_VERSION_2,
		{ 0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
		  0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9 },
		"quicv2 key", "quicv2 iv", "quicv2 hp", "quicv2 ku",
		{ 0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2,
		  0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92 },
		{ 0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99,
		  0x90, 0xef, 0xb0, 0x4a }
	},
};

static const lws_quic_vparams_t *
lws_quic_vparams(uint32_t version)
{
	size_t n;

	for (n = 0; n < LWS_ARRAY_SIZE(vparams); n++)
		if (vparams[n].version == version)
			return &vparams[n];

	return NULL;
}

int
lws_quic_version_known(uint32_t version)
{
	return !!lws_quic_vparams(version);
}

/*
 * RFC 9001 5.3 / 5.4: the QUIC packet-protection AEAD and the header-protection
 * cipher are both fixed by the negotiated TLS 1.3 cipher suite:
 *
 *   TLS_AES_128_GCM_SHA256       -> AEAD AES-128-GCM,       HP AES-128-ECB
 *   TLS_AES_256_GCM_SHA384       -> AEAD AES-256-GCM,       HP AES-256-ECB
 *   TLS_CHACHA20_POLY1305_SHA256 -> AEAD ChaCha20-Poly1305, HP ChaCha20
 *
 * They must NOT be inferred from the traffic-secret length: AES-128-GCM and
 * ChaCha20-Poly1305 both use SHA-256, so both yield a 32-byte secret.  The TLS
 * backend reports the negotiated AEAD in the session (lws_tls_quic_aead_type()); only when it did
 * not (LWS_TLS_QUIC_AEAD_UNKNOWN, e.g. a backend that doesn't plumb it through)
 * do we fall back to the length heuristic, which can still tell AES-256-GCM
 * (48-byte / SHA-384) from AES-128-GCM but is blind to ChaCha20.
 *
 * Maps to the internal cipher_type used throughout this file:
 *   0 = AES-128-GCM, 1 = ChaCha20-Poly1305, 2 = AES-256-GCM.
 */
static uint8_t
lws_quic_cipher_type(struct lws *wsi, size_t secret_len)
{
	switch (lws_tls_quic_aead_type(wsi)) {
	case LWS_TLS_QUIC_AEAD_AES_128_GCM:
		return 0;
	case LWS_TLS_QUIC_AEAD_CHACHA20_POLY1305:
		return 1;
	case LWS_TLS_QUIC_AEAD_AES_256_GCM:
		return 2;
	default:
		return (secret_len == 48) ? 2 : 0;
	}
}

static int
lws_quic_derive_key_iv_hp(uint32_t version, uint8_t *secret, size_t secret_len,
			  uint8_t cipher_type, uint8_t *iv, size_t iv_len,
			  struct lws_gencrypto_keyelem *el_aead, uint8_t *key_aead,
			  struct lws_gencrypto_keyelem *el_hp, uint8_t *key_hp)
{
	const lws_quic_vparams_t *vp = lws_quic_vparams(version);
	int ret = -1;
	size_t key_len = (cipher_type == 1 || cipher_type == 2) ? 32 : 16;
	enum lws_genhmac_types hash_type = (secret_len == 48) ? LWS_GENHMAC_TYPE_SHA384 : LWS_GENHMAC_TYPE_SHA256;

	if (!vp)
		goto bail;

	/* 1. Derive the AEAD key, "quic key" in v1 */
	if (lws_genhkdf_expand_label(hash_type, secret, secret_len,
				     vp->l_key, NULL, 0, key_aead, key_len))
		goto bail;

	/* 2. Derive the iv (12 bytes), "quic iv" in v1 */
	if (lws_genhkdf_expand_label(hash_type, secret, secret_len,
				     vp->l_iv, NULL, 0, iv, iv_len))
		goto bail;

	/* 3. Derive the header protection key, "quic hp" in v1 */
	if (lws_genhkdf_expand_label(hash_type, secret, secret_len,
				     vp->l_hp, NULL, 0, key_hp, key_len))
		goto bail;

	el_aead->buf = key_aead;
	el_aead->len = (uint32_t)key_len;

	el_hp->buf = key_hp;
	el_hp->len = (uint32_t)key_len;

	ret = 0;
bail:
	return ret;
}

/*
 * Initial keys of a version, made from dcid (RFC 9001 5.2, RFC 9369 3.3):
 * read the peer's side, write our own
 */
static struct lws_quic_keys *
lws_quic_initial_keys_make(struct lws_quic_netconn *qn,
			   const struct lws_quic_cid *dcid, uint32_t version)
{
	const lws_quic_vparams_t *vp = lws_quic_vparams(version);
	uint8_t initial_secret[32], client_secret[32], server_secret[32];
	uint8_t *rx_secret, *tx_secret;
	struct lws_quic_keys *k;
	int ret = -1;

	if (!vp)
		return NULL;

	k = lws_zalloc(sizeof(*k), "quic_keys_initial");
	if (!k)
		return NULL;
	k->version = version;

	/* 1. Extract Initial Secret from DCID and the version's salt */
	if (lws_genhkdf_extract(LWS_GENHMAC_TYPE_SHA256, vp->initial_salt,
				sizeof(vp->initial_salt), dcid->id, dcid->len,
				initial_secret))
		goto bail;

	/* 2. Expand into Client and Server Secrets */
	if (lws_genhkdf_expand_label(LWS_GENHMAC_TYPE_SHA256, initial_secret,
				     sizeof(initial_secret), "client in", NULL, 0,
				     client_secret, sizeof(client_secret)))
		goto bail;

	if (lws_genhkdf_expand_label(LWS_GENHMAC_TYPE_SHA256, initial_secret,
				     sizeof(initial_secret), "server in", NULL, 0,
				     server_secret, sizeof(server_secret)))
		goto bail;

	/* 3. Derive Key, IV, and HP context for both directions */
	rx_secret = qn->is_server ? client_secret : server_secret;
	tx_secret = qn->is_server ? server_secret : client_secret;

	if (lws_quic_derive_key_iv_hp(version, rx_secret, 32, 0, k->iv_rx,
				      sizeof(k->iv_rx), &k->el_aead_rx,
				      k->key_aead_rx, &k->el_hp_rx,
				      k->key_hp_rx) ||
	    lws_quic_derive_key_iv_hp(version, tx_secret, 32, 0, k->iv_tx,
				      sizeof(k->iv_tx), &k->el_aead_tx,
				      k->key_aead_tx, &k->el_hp_tx,
				      k->key_hp_tx))
		goto bail;

	k->valid = 1;
	ret = 0;

bail:
	lws_explicit_bzero(initial_secret, sizeof(initial_secret));
	lws_explicit_bzero(client_secret, sizeof(client_secret));
	lws_explicit_bzero(server_secret, sizeof(server_secret));

	if (ret) {
		lws_quic_keys_destroy(k);
		return NULL;
	}

	return k;
}

int
lws_quic_derive_initial_keys(struct lws *wsi, const struct lws_quic_cid *dcid)
{
	struct lws_quic_netconn *qn = wsi->quic.qn;
	struct lws_quic_keys *k;

	if (!qn)
		return -1;

	k = lws_quic_initial_keys_make(qn, dcid, qn->version);
	if (!k)
		return -1;

	/*
	 * A second derivation replaces the first: a client wsi bound as quic
	 * for the user's h3 alpn is bound again by the connect path when it
	 * finds a learned alt-svc, and starts over with new connection ids,
	 * and a client taking a Retry goes on with keys from the CID in it.
	 * Any of the other version's were from the old DCID.
	 */
	if (qn->keys[LWS_QUIC_LEVEL_INITIAL])
		lws_quic_keys_destroy(qn->keys[LWS_QUIC_LEVEL_INITIAL]);
	qn->keys[LWS_QUIC_LEVEL_INITIAL] = k;
	lws_quic_keys_destroy(qn->keys_initial_other);
	qn->keys_initial_other = NULL;
	qn->initial_dcid = *dcid;

	return 0;
}

/*
 * The Initial keys a received Initial of this version opens with: ours, or
 * the other version's, made from the same DCID the first time one comes.
 * After a compatible version negotiation (RFC 9368), the server still gets
 * the client's Initials of the version it started in until the client hears
 * of the new one, and the client gets the server's Initials in the new one
 * before it knows it is moving (RFC 9369 4.1).  The caller decides which
 * versions it takes at all.  NULL once the Initial keys are discarded, or
 * for a version we have no keys for.
 */
struct lws_quic_keys *
lws_quic_initial_rx_keys(struct lws *nwsi, uint32_t version)
{
	struct lws_quic_netconn *qn = nwsi->quic.qn;
	struct lws_quic_keys *k;

	if (!qn || !qn->keys[LWS_QUIC_LEVEL_INITIAL])
		return NULL;

	k = qn->keys[LWS_QUIC_LEVEL_INITIAL];
	if (k->version == version)
		return k;

	if (qn->keys_initial_other &&
	    qn->keys_initial_other->version == version)
		return qn->keys_initial_other;

	k = lws_quic_initial_keys_make(qn, &qn->initial_dcid, version);
	if (!k)
		return NULL;

	lws_quic_keys_destroy(qn->keys_initial_other);
	qn->keys_initial_other = k;

	return k;
}

/*
 * The connection moves to a compatible version (RFC 9368 2.3): what we send
 * from now on is in it, our Initials too, under its keys.  The Initial
 * packet number space goes on as it was.  The other version's Initial keys
 * are kept for reading, until the Initial keys are discarded.
 */
int
lws_quic_set_version(struct lws *nwsi, uint32_t version)
{
	struct lws_quic_netconn *qn = nwsi->quic.qn;
	struct lws_quic_keys *k, *nk;

	if (!qn || !lws_quic_version_known(version))
		return -1;

	if (qn->version == version)
		return 0;

	k = qn->keys[LWS_QUIC_LEVEL_INITIAL];
	if (k && k->version != version) {
		nk = lws_quic_initial_rx_keys(nwsi, version);
		if (!nk)
			return -1;

		nk->pn_tx = k->pn_tx;
		qn->keys[LWS_QUIC_LEVEL_INITIAL] = nk;
		qn->keys_initial_other = k;
	}

	qn->version = version;

	return 0;
}

int
lws_quic_initiate_key_update(struct lws *wsi)
{
	struct lws *nwsi = lws_get_quic_network_wsi(wsi);
	struct lws_quic_netconn *qn;

	if (!nwsi || !nwsi->quic.qn)
		return -1;
	
	qn = nwsi->quic.qn;
	
	/* We only update keys if the handshake is done and we have APP keys */
	if (!qn->handshake_done || !qn->keys[LWS_QUIC_LEVEL_APP]) {
		lwsl_wsi_notice(wsi, "QUIC Key Update failed: handshake_done=%d, app_keys=%p",
			qn->handshake_done, qn->keys[LWS_QUIC_LEVEL_APP]);
		return -1;
	}
		
	/* If an update is already pending, wait for it to be echoed/completed */
	if (qn->key_update_pending) {
		lwsl_wsi_notice(wsi, "QUIC Key Update ignored: pending");
		return -1;
	}

	/* Derive the new TX keys */
	if (lws_quic_update_keys(qn->keys[LWS_QUIC_LEVEL_APP], 0)) {
		lwsl_wsi_err(wsi, "QUIC Key Update failed: lws_quic_update_keys error");
		return -1;
	}
		
	/* Flip the TX key phase bit */
	qn->tx_key_phase ^= 1;
	
	/* Mark that we initiated it, so we expect the peer to echo it back in RX */
	qn->key_update_pending = 1;
	
	/* Reset the packet counter for AEAD limits */
	qn->tx_packets_since_update = 0;

	lwsl_wsi_notice(wsi, "QUIC TX: Key Update Initiated! tx_key_phase is now %d", qn->tx_key_phase);

	return 0;
}

/*
 * Compile-time diagnostic for the key installation path, enabled by the
 * LWS_WITH_QUIC_DEBUG_SET_KEYS CMake option (off by default).
 *
 * When on, every set_keys call on both endpoints prints:
 *   - role (srv/cli), protection level, secret type, direction (rx/tx)
 *   - secret_len and the resolved cipher_type (0=AES128 1=ChaCha 2=AES256)
 *   - first 8 bytes of the incoming secret vs. the currently-installed one
 *
 * One QIR run with this on answers two questions at once:
 *   1. Is the "ignored" post-handshake secret actually different from what is
 *	installed?  (incoming != installed -> a refresh-on-change patch would
 *	help; identical -> it would be a no-op)
 *   2. Do client and server resolve a different cipher_type for the matching
 *	direction?  (mismatch -> AEAD + HP both diverge, explaining a clean-link
 *	"every 1-RTT fails AEAD" symptom with identical keylog secrets)
 */
#if defined(LWS_WITH_QUIC_DEBUG_SET_KEYS)
static void
lws_quic_dbg_set_keys(struct lws *wsi, enum lws_tls_quic_secret_type type,
		      const uint8_t *secret, size_t secret_len,
		      struct lws_quic_keys *k, int is_rx, int dropping)
{
	static const char *const tname[] = {
		"CLIENT_EARLY", "CLIENT_HS", "SERVER_HS",
		"CLIENT_APP", "SERVER_APP",
	};
	const uint8_t *prev = is_rx ? k->secret_rx : k->secret_tx;
	char inb[17], pvb[17];
	static const char hex[] = "0123456789abcdef";
	size_t i, n = secret_len < 8 ? secret_len : 8;
	int level;

	switch (type) {
	case LWS_TLS_QUIC_SECRET_CLIENT_EARLY:
		level = LWS_QUIC_LEVEL_EARLY;
		break;
	case LWS_TLS_QUIC_SECRET_CLIENT_HANDSHAKE:
	case LWS_TLS_QUIC_SECRET_SERVER_HANDSHAKE:
		level = LWS_QUIC_LEVEL_HANDSHAKE;
		break;
	case LWS_TLS_QUIC_SECRET_CLIENT_APPLICATION:
	case LWS_TLS_QUIC_SECRET_SERVER_APPLICATION:
		level = LWS_QUIC_LEVEL_APP;
		break;
	default:
		level = -1;
		break;
	}

	for (i = 0; i < n; i++) {
		inb[i * 2]     = hex[(secret[i] >> 4) & 0xf];
		inb[i * 2 + 1] = hex[secret[i] & 0xf];
	}
	inb[n * 2] = 0;
	for (i = 0; i < n; i++) {
		pvb[i * 2]     = hex[(prev[i] >> 4) & 0xf];
		pvb[i * 2 + 1] = hex[prev[i] & 0xf];
	}
	pvb[n * 2] = 0;

	/* dropping=1 -> we are about to IGNORE this call as a dupe; 0 -> applying it */
	lwsl_notice("%s: level=%d %s %s %s: len=%zu cipher_type=%u quic_aead=%u: %s "
		    "incoming=%s installed=%s\n",
		    __func__,
		    level,
		    (wsi->quic.qn && wsi->quic.qn->is_server) ? "srv" : "cli",
		    tname[type], is_rx ? "rx" : "tx",
		    secret_len,
		    (unsigned)lws_quic_cipher_type(wsi, secret_len),
		    (unsigned)lws_tls_quic_aead_type(wsi),
		    dropping ? "DROP(dupe)" : "APPLY",
		    inb, (is_rx ? k->app_rx_installed : k->app_tx_installed) ? pvb : "(none)");
}
#endif

int
lws_quic_set_keys(struct lws *wsi, enum lws_tls_quic_secret_type type, const uint8_t *secret, size_t secret_len)
{
	struct lws_quic_netconn *qn = wsi->quic.qn;
	struct lws_quic_keys *k;
	int level = LWS_QUIC_LEVEL_APP;
	int is_rx = 0;

	if (!qn)
		return -1;





	/* Determine level and direction */
	switch (type) {
	case LWS_TLS_QUIC_SECRET_CLIENT_EARLY:
		level = LWS_QUIC_LEVEL_EARLY;
		is_rx = qn->is_server ? 1 : 0;
		// lwsl_notice("lws_quic_set_keys: CLIENT_EARLY (is_rx=%d, len=%d)\n", is_rx, (int)secret_len);
		break;
	case LWS_TLS_QUIC_SECRET_CLIENT_HANDSHAKE:
		level = LWS_QUIC_LEVEL_HANDSHAKE;
		is_rx = qn->is_server ? 1 : 0;
		// lwsl_notice("lws_quic_set_keys: CLIENT_HANDSHAKE (is_rx=%d, len=%d)\n", is_rx, (int)secret_len);
		break;
	case LWS_TLS_QUIC_SECRET_SERVER_HANDSHAKE:
		level = LWS_QUIC_LEVEL_HANDSHAKE;
		is_rx = qn->is_server ? 0 : 1;
		// lwsl_notice("lws_quic_set_keys: SERVER_HANDSHAKE (is_rx=%d, len=%d)\n", is_rx, (int)secret_len);
		break;
	case LWS_TLS_QUIC_SECRET_CLIENT_APPLICATION:
		level = LWS_QUIC_LEVEL_APP;
		is_rx = qn->is_server ? 1 : 0;
		// lwsl_notice("lws_quic_set_keys: CLIENT_APP (is_rx=%d, len=%d)\n", is_rx, (int)secret_len);
		break;
	case LWS_TLS_QUIC_SECRET_SERVER_APPLICATION:
		level = LWS_QUIC_LEVEL_APP;
		is_rx = qn->is_server ? 0 : 1;
		// lwsl_notice("lws_quic_set_keys: SERVER_APP (is_rx=%d, len=%d)\n", is_rx, (int)secret_len);
		break;
	default:
		return -1;
	}

	/*
	 * Q-6: We must not publish k into qn->keys[level] until the secret has
	 * been successfully derived into it.  A derive failure on a published k
	 * would leave a half-initialised keys object (with the secret and
	 * partial key material) reachable through qn->keys[level] and never
	 * freed or zeroised.  Track whether we allocated k so the failure path
	 * can tear it down completely.
	 */
	int allocd = 0;
	if (!qn->keys[level]) {
		k = lws_zalloc(sizeof(*k), "quic_keys");
		if (!k)
			return -1;
		allocd = 1;

		/*
		 * The version we are in: a server has chosen it before TLS
		 * saw the ClientHello, and a client has moved to it before
		 * TLS saw the ServerHello.  0-RTT is the client's before it
		 * can hear of another version, so it is in the one it
		 * started in (RFC 9369 4.1).
		 */
		k->version = level == LWS_QUIC_LEVEL_EARLY ?
					qn->original_version : qn->version;

		/* Inherit packet number spaces between 0-RTT and 1-RTT */
		if (level == LWS_QUIC_LEVEL_APP && qn->keys[LWS_QUIC_LEVEL_EARLY]) {
			k->pn_tx = qn->keys[LWS_QUIC_LEVEL_EARLY]->pn_tx;
		}
	} else {
		k = qn->keys[level];
	}

        if (is_rx) {
                if (level == LWS_QUIC_LEVEL_APP && k->app_rx_installed) {
#if defined(LWS_WITH_QUIC_DEBUG_SET_KEYS)
                        lws_quic_dbg_set_keys(wsi, type, secret, secret_len, k, 1, 1);
#endif
                        lwsl_notice("%s: ignoring post-handshake TLS secret_rx update for APP level\n", __func__);
                        return 0;
                }
                k->secret_len = secret_len > 48 ? 48 : secret_len;
                memcpy(k->secret_rx, secret, k->secret_len);
                k->cipher_type = lws_quic_cipher_type(wsi, k->secret_len);
#if defined(LWS_WITH_QUIC_DEBUG_SET_KEYS)
                lws_quic_dbg_set_keys(wsi, type, secret, secret_len, k, 1, 0);
#endif
                if (lws_quic_derive_key_iv_hp(k->version, k->secret_rx, k->secret_len, k->cipher_type, k->iv_rx, sizeof(k->iv_rx),
                                              &k->el_aead_rx, k->key_aead_rx, &k->el_hp_rx, k->key_hp_rx)) {
			if (allocd) {
				qn->keys[level] = NULL;
				lws_quic_keys_destroy(k);
			}
                        return -1;
		}
                if (level == LWS_QUIC_LEVEL_APP)
                        k->app_rx_installed = 1;
        } else {
                if (level == LWS_QUIC_LEVEL_APP && k->app_tx_installed) {
#if defined(LWS_WITH_QUIC_DEBUG_SET_KEYS)
                        lws_quic_dbg_set_keys(wsi, type, secret, secret_len, k, 0, 1);
#endif
                        lwsl_info("%s: ignoring post-handshake TLS secret_tx update for APP level\n", __func__);
                        return 0;
                }
                k->secret_len = secret_len > 48 ? 48 : secret_len;
                memcpy(k->secret_tx, secret, k->secret_len);
                k->cipher_type = lws_quic_cipher_type(wsi, k->secret_len);
#if defined(LWS_WITH_QUIC_DEBUG_SET_KEYS)
                lws_quic_dbg_set_keys(wsi, type, secret, secret_len, k, 0, 0);
#endif
                if (lws_quic_derive_key_iv_hp(k->version, k->secret_tx, k->secret_len, k->cipher_type, k->iv_tx, sizeof(k->iv_tx),
                                              &k->el_aead_tx, k->key_aead_tx, &k->el_hp_tx, k->key_hp_tx)) {
			if (allocd) {
				qn->keys[level] = NULL;
				lws_quic_keys_destroy(k);
			}
                        return -1;
		}
                if (level == LWS_QUIC_LEVEL_APP)
                        k->app_tx_installed = 1;
        }

	/* Only publish once derivation succeeded, so callers always see a usable key. */
	if (allocd)
		qn->keys[level] = k;

	/* We mark it valid once BOTH directions are derived (or if we only need one direction for early data) */
	/* For simplicity, we just mark valid and rely on tx/rx logic */
	k->valid = 1;

#if defined(LWS_WITH_FUZZERS)
	if (wsi->a.context->quic_fuzz_taps &&
	    wsi->a.context->quic_fuzz_taps->secret) {
		static const enum lws_tls_quic_aead aeads[] = {
			LWS_TLS_QUIC_AEAD_AES_128_GCM,
			LWS_TLS_QUIC_AEAD_CHACHA20_POLY1305,
			LWS_TLS_QUIC_AEAD_AES_256_GCM,
		};

		wsi->a.context->quic_fuzz_taps->secret(wsi, qn->peer_iscid.id,
				qn->peer_iscid.len, type,
				aeads[k->cipher_type % LWS_ARRAY_SIZE(aeads)],
				secret, k->secret_len);
	}
#endif

#if defined(LWS_WITH_CLIENT)
	/* If this is the client deriving the early secret, check if the stream opts in */
	if (type == LWS_TLS_QUIC_SECRET_CLIENT_EARLY && !qn->is_server) {
		qn->early_data_status = LWS_0RTT_STATUS_ATTEMPTED;

		/* Trigger ALPN migration immediately to create nwsi and transition wsi to h3 */
		lws_role_call_alpn_negotiated(wsi, "h3");

		struct lws *nwsi = lws_get_network_wsi(wsi);
		if (nwsi) {
			struct lws_dll2 *d;

			lws_wsi_mux_apply_queue(nwsi);
			/*
			 * The CLIENT_ESTABLISHED_EARLY callback is user code and
			 * may synchronously close and free any *other* child on
			 * this list (eg, via lws_wsi_close(.., LWS_TO_KILL_SYNC)).
			 * Keep the iteration state in the list itself: do not cache
			 * a next pointer before the callback.  The current child
			 * cannot close itself from its own callback, so it is
			 * still alive afterwards and ->next is readable from it,
			 * reflecting any list changes the callback made.
			 */
			for (d = lws_dll2_get_head(&nwsi->mux.child_list_owner); d; d = lws_dll2_get_next(d)) {
				struct lws *w = lws_container_of(d, struct lws,
								 mux.sibling_list);

				/*
				 * our own unidirectional control streams are on
				 * this list too: they carry no request, and
				 * re-adopting one as a request stream would
				 * rewrite it
				 */
				if (w->quic.qs && w->quic.qs->is_unidirectional)
					continue;

				if (w->a.protocol && w->a.protocol->callback) {
					int ret = w->a.protocol->callback(w,
							LWS_CALLBACK_CLIENT_ESTABLISHED_EARLY,
							w->user_space, NULL, 0);
					if (ret == 1) {
						lwsl_wsi_notice(w, "Stream %s opted into 0-RTT", lws_wsi_tag(w));

						if (!w->quic.qs) {
							w->quic.qs = lws_zalloc(sizeof(*w->quic.qs), "quic stream");
							if (w->quic.qs) {
								w->quic.qs->wsi = w;
								w->quic.qs->stream_id = (w == wsi) ? 0 : w->mux.my_sid;
								lws_quic_stream_flow_init(w, nwsi);
							}
						}

						lws_wsi_event_role(w, LWS_WSIEV_MUX_STREAM_ADOPTED, &role_ops_h3);

						if (w->quic.qs)
							w->quic.qs->opted_into_early_data = 1;

						lws_callback_on_writable(w);
					} else {
						lwsl_wsi_notice(w, "Stream %s ignored 0-RTT", lws_wsi_tag(w));
					}
				}
			}
		}
	} else
#endif
	if (type == LWS_TLS_QUIC_SECRET_CLIENT_EARLY && qn->is_server) {
		qn->early_data_status = LWS_0RTT_STATUS_ACCEPTED;
		
		/* On server, migrate connection to H3 immediately to support 0-RTT stream adoption */
		if (!lws_tls_quic_alpn(wsi, wsi->alpn, sizeof(wsi->alpn)))
			lws_strncpy(wsi->alpn, "h3", sizeof(wsi->alpn));
		lwsl_wsi_notice(wsi, "QUIC Server 0-RTT ALPN: %s", wsi->alpn);
		lws_role_call_alpn_negotiated(wsi, wsi->alpn);
	}

	return 0;
}

void
lws_quic_keys_destroy(struct lws_quic_keys *keys)
{
        if (!keys) return;

#if defined(LWS_WITH_GNUTLS)
        if (keys->aead_rx)
                gnutls_aead_cipher_deinit((gnutls_aead_cipher_hd_t)keys->aead_rx);
        if (keys->aead_tx)
                gnutls_aead_cipher_deinit((gnutls_aead_cipher_hd_t)keys->aead_tx);
#endif

        lws_explicit_bzero(keys, sizeof(*keys));
        lws_free(keys);
}

void lws_quic_keys_release_aead_rx(struct lws_quic_keys *keys) {
#if defined(LWS_WITH_GNUTLS)
        if (keys->aead_rx) {
                gnutls_aead_cipher_deinit((gnutls_aead_cipher_hd_t)keys->aead_rx);
                keys->aead_rx = NULL;
        }
#endif
}

void lws_quic_keys_release_aead_tx(struct lws_quic_keys *keys) {
#if defined(LWS_WITH_GNUTLS)
        if (keys->aead_tx) {
                gnutls_aead_cipher_deinit((gnutls_aead_cipher_hd_t)keys->aead_tx);
                keys->aead_tx = NULL;
        }
#endif
}

int
lws_quic_update_keys(struct lws_quic_keys *k, int is_rx)
{
	/*
	 * Q-7: Previously each error return ran *before* the explicit_bzero of
	 * new_secret, leaving the freshly-derived key-update secret on the
	 * stack, and the early ones ran after the new secret had already been
	 * copied into k->secret_rx/tx, leaving the key state half-rotated.
	 *
	 * Now derive the new secret and its key/iv into locals first; only
	 * commit them into k once everything succeeded, and funnel every exit
	 * through bail: so new_secret is always wiped.
	 */
	const lws_quic_vparams_t *vp = lws_quic_vparams(k->version);
	uint8_t new_secret[48];
	uint8_t new_key[32];
	uint8_t new_iv[12];
	uint8_t *cur_secret;
	int ret = -1;

	if (!vp)
		return -1;

	size_t key_len = (k->cipher_type == 0) ? 16 : 32;

	if (is_rx) {
                enum lws_genhmac_types hash_type = (k->secret_len == 48) ? LWS_GENHMAC_TYPE_SHA384 : LWS_GENHMAC_TYPE_SHA256;
		cur_secret = k->secret_rx;
                if (lws_genhkdf_expand_label(hash_type, cur_secret, k->secret_len, vp->l_ku, NULL, 0, new_secret, k->secret_len))
			goto bail;

                if (lws_genhkdf_expand_label(hash_type, new_secret, k->secret_len, vp->l_key, NULL, 0, new_key, key_len))
			goto bail;
                if (lws_genhkdf_expand_label(hash_type, new_secret, k->secret_len, vp->l_iv, NULL, 0, new_iv, 12))
			goto bail;

		memcpy(k->secret_rx, new_secret, k->secret_len);
		memcpy(k->key_aead_rx, new_key, key_len);
		memcpy(k->iv_rx, new_iv, 12);
                k->el_aead_rx.buf = k->key_aead_rx;
                k->el_aead_rx.len = (uint32_t)key_len;
#if defined(LWS_WITH_GNUTLS)
                if (k->aead_rx) {
                        gnutls_aead_cipher_deinit((gnutls_aead_cipher_hd_t)k->aead_rx);
                        k->aead_rx = NULL;
                }
#endif
        } else {
                enum lws_genhmac_types hash_type = (k->secret_len == 48) ? LWS_GENHMAC_TYPE_SHA384 : LWS_GENHMAC_TYPE_SHA256;
		cur_secret = k->secret_tx;
                if (lws_genhkdf_expand_label(hash_type, cur_secret, k->secret_len, vp->l_ku, NULL, 0, new_secret, k->secret_len))
			goto bail;

                if (lws_genhkdf_expand_label(hash_type, new_secret, k->secret_len, vp->l_key, NULL, 0, new_key, key_len))
			goto bail;
                if (lws_genhkdf_expand_label(hash_type, new_secret, k->secret_len, vp->l_iv, NULL, 0, new_iv, 12))
			goto bail;

		memcpy(k->secret_tx, new_secret, k->secret_len);
		memcpy(k->key_aead_tx, new_key, key_len);
		memcpy(k->iv_tx, new_iv, 12);
                k->el_aead_tx.buf = k->key_aead_tx;
                k->el_aead_tx.len = (uint32_t)key_len;
#if defined(LWS_WITH_GNUTLS)
                if (k->aead_tx) {
                        gnutls_aead_cipher_deinit((gnutls_aead_cipher_hd_t)k->aead_tx);
                        k->aead_tx = NULL;
                }
#endif
        }

	ret = 0;

bail:
	lws_explicit_bzero(new_secret, sizeof(new_secret));
	lws_explicit_bzero(new_key, sizeof(new_key));
	lws_explicit_bzero(new_iv, sizeof(new_iv));

	return ret;
}

/*
 * The 1-RTT read keys of the next key phase (RFC 9001 6.3), derived once per
 * phase from the current ones and kept until the phase changes, so a packet
 * whose key-phase bit differs from ours is tried against them with no
 * derivation of its own.  Whether it authenticates or not changes nothing
 * here: packets that fail authentication are not from the peer, so they must
 * neither cost us a derivation each (or reveal by timing that one happened,
 * RFC 9001 9.5) nor be able to stop us following the peer's key updates.
 *
 * The keys are a copy of the APP level ones with only the read side moved
 * on; the header protection key does not change across key updates.
 * Returns NULL if there are no APP keys yet or the derivation failed.
 */

struct lws_quic_keys *
lws_quic_rx_next_keys(struct lws_quic_netconn *qn)
{
	struct lws_quic_keys *k = qn->keys[LWS_QUIC_LEVEL_APP], *nk;

	if (qn->rx_next)
		return qn->rx_next;

	if (!k)
		return NULL;

	nk = lws_malloc(sizeof(*nk), __func__);
	if (!nk)
		return NULL;

	*nk = *k;

	/* backend handles belong to k, and the copy never writes */
	nk->aead_rx	= NULL;
	nk->aead_tx	= NULL;
	nk->hp_rx	= NULL;
	nk->hp_tx	= NULL;
	lws_explicit_bzero(nk->secret_tx, sizeof(nk->secret_tx));
	lws_explicit_bzero(nk->key_aead_tx, sizeof(nk->key_aead_tx));
	lws_explicit_bzero(nk->key_hp_tx, sizeof(nk->key_hp_tx));
	lws_explicit_bzero(nk->iv_tx, sizeof(nk->iv_tx));
	nk->el_aead_tx.len = 0;
	nk->el_hp_tx.len = 0;

	/* the elems point into the struct they were derived in: re-anchor */
	nk->el_aead_rx.buf	= nk->key_aead_rx;
	nk->el_aead_tx.buf	= nk->key_aead_tx;
	nk->el_hp_rx.buf	= nk->key_hp_rx;
	nk->el_hp_tx.buf	= nk->key_hp_tx;

	if (lws_quic_update_keys(nk, 1)) {
		lws_quic_keys_destroy(nk);
		return NULL;
	}

	qn->rx_next = nk;

	return nk;
}

/*
 * A packet authenticated under the next phase's read keys: they become the
 * APP level's read keys, along with the backend handle already made for them
 */

void
lws_quic_rx_next_commit(struct lws_quic_netconn *qn)
{
	struct lws_quic_keys *k = qn->keys[LWS_QUIC_LEVEL_APP],
			     *nk = qn->rx_next;

	if (!k || !nk)
		return;

	lws_quic_keys_release_aead_rx(k);

	memcpy(k->secret_rx, nk->secret_rx, sizeof(k->secret_rx));
	memcpy(k->key_aead_rx, nk->key_aead_rx, sizeof(k->key_aead_rx));
	memcpy(k->iv_rx, nk->iv_rx, sizeof(k->iv_rx));
	k->el_aead_rx.buf	= k->key_aead_rx;
	k->el_aead_rx.len	= nk->el_aead_rx.len;
	k->aead_rx		= nk->aead_rx;
	nk->aead_rx		= NULL;

	lws_quic_rx_next_discard(qn);
}

void
lws_quic_rx_next_discard(struct lws_quic_netconn *qn)
{
	lws_quic_keys_destroy(qn->rx_next);
	qn->rx_next = NULL;
}

int
lws_quic_unmask_header(struct lws_quic_keys *keys, uint8_t *packet, size_t packet_len, size_t pn_offset)
{
	uint8_t sample[16], mask[16];
	size_t sample_offset = pn_offset + 4;
	uint8_t pn_len;

	if (sample_offset + 16 > packet_len)
		{ lwsl_notice("unmask: Truncated\n"); return -1; }

	memcpy(sample, &packet[sample_offset], 16);

	if (keys->cipher_type == 0 || keys->cipher_type == 2) {
		/* AES-GCM uses AES-ECB for Header Protection */
		struct lws_genaes_ctx hp;
		if (lws_genaes_create(&hp, LWS_GAESO_ENC, LWS_GAESM_ECB, &keys->el_hp_rx, LWS_GAESP_NO_PADDING, NULL)) {
                        lwsl_notice("unmask: genaes_create failed, el_hp_rx.len=%d, cipher_type=%d, valid=%d, el_aead_rx.len=%d\n", (int)keys->el_hp_rx.len, (int)keys->cipher_type, (int)keys->valid, (int)keys->el_aead_rx.len);
                        return -1;
                }
		if (lws_genaes_crypt(&hp, sample, 16, mask, NULL, NULL, NULL, 0)) {
                        lwsl_notice("unmask: genaes_crypt failed\n");
			lws_genaes_destroy(&hp, NULL, 0);
			return -1;
		}
		lws_genaes_destroy(&hp, NULL, 0);
	} else {
		/* ChaCha20-Poly1305 uses ChaCha20 for Header Protection */
		struct lws_genchacha_ctx hp;
		if (lws_genchacha_create(&hp, LWS_GAESO_ENC, &keys->el_hp_rx, NULL))
			return -1;
		uint8_t zeroes[5] = {0};
		if (lws_genchacha_stream(&hp, zeroes, 5, mask, sample, 16)) {
			lws_genchacha_destroy(&hp);
			return -1;
		}
		lws_genchacha_destroy(&hp);
	}

	/* Apply the mask to the first byte */
	if (packet[0] & 0x80)
		packet[0] ^= (mask[0] & 0x0f); /* Long header */
	else
		packet[0] ^= (mask[0] & 0x1f); /* Short header */

	/* Extract the unmasked PN length (bottom 2 bits + 1) */
	pn_len = (packet[0] & 0x03) + 1;

	/* Apply the mask to the packet number bytes */
	if (pn_len >= 1) packet[pn_offset]     ^= mask[1];
	if (pn_len >= 2) packet[pn_offset + 1] ^= mask[2];
	if (pn_len >= 3) packet[pn_offset + 2] ^= mask[3];
	if (pn_len >= 4) packet[pn_offset + 3] ^= mask[4];

	return pn_len;
}

int
lws_quic_decrypt_payload(struct lws_quic_keys *keys, uint8_t *packet, size_t packet_len,
			 size_t pn_offset, uint8_t pn_len, uint64_t full_pn)
{
	uint8_t nonce[12];
	uint8_t tag[16];
	size_t payload_offset = pn_offset + pn_len;
	size_t payload_len = packet_len - payload_offset;
	int i;

	if (payload_len < 16)
		return -1; /* Too short to contain AEAD authentication tag */

	/* 1. Construct the AEAD Nonce: IV ^ full_pn */
	memcpy(nonce, keys->iv_rx, 12);
	for (i = 0; i < 8; i++)
		nonce[11 - i] ^= (uint8_t)(full_pn >> (i * 8));

	/* 2. The tag is the last 16 bytes of the payload */
	payload_len -= 16;
	memcpy(tag, &packet[payload_offset + payload_len], 16);

	/* 3. Decrypt the payload and authenticate the header (AAD) */
#if !defined(LWS_WITH_GNUTLS)
	size_t iv_len = 12;
#endif
	if (keys->cipher_type == 0 || keys->cipher_type == 2) {
#if defined(LWS_WITH_GNUTLS)
                gnutls_aead_cipher_hd_t hd;
                gnutls_datum_t key;
                key.data = keys->el_aead_rx.buf;
                key.size = keys->el_aead_rx.len;
                gnutls_cipher_algorithm_t alg = (keys->cipher_type == 2) ? GNUTLS_CIPHER_AES_256_GCM : GNUTLS_CIPHER_AES_128_GCM;

                if (!keys->aead_rx) {
                        if (gnutls_aead_cipher_init((gnutls_aead_cipher_hd_t *)&keys->aead_rx, alg, &key) < 0)
                                return -1;
                }
                hd = (gnutls_aead_cipher_hd_t)keys->aead_rx;

                size_t ct_len = payload_len + 16;
                size_t pt_len = payload_len;
                uint8_t tmp[4096];
                if (ct_len > sizeof(tmp))
                        return -1;
                memcpy(tmp, &packet[payload_offset], ct_len);
                if (gnutls_aead_cipher_decrypt(hd, nonce, 12, packet, payload_offset,
                                               16, tmp, ct_len,
                                               &packet[payload_offset], &pt_len) < 0) {
                        lwsl_err("DECRYPT GCM tag check failed via gnutls_aead_cipher_decrypt\n");
                        lws_explicit_bzero(&packet[payload_offset], payload_len);
                        return -1;
                }
#else
		struct lws_genaes_ctx aead;
		if (lws_genaes_create(&aead, LWS_GAESO_DEC, LWS_GAESM_GCM, &keys->el_aead_rx, LWS_GAESP_NO_PADDING, NULL))
			return -1;

		/* Feed AAD (the unmasked header up to the payload) */
		if (lws_genaes_crypt(&aead, packet, payload_offset, NULL, nonce, tag, &iv_len, 16)) {
			lws_genaes_destroy(&aead, NULL, 0);
			return -1;
		}
		/* Decrypt Payload */
		if (lws_genaes_crypt(&aead, &packet[payload_offset], payload_len,
				     &packet[payload_offset], nonce, tag, &iv_len, 16)) {
			lws_genaes_destroy(&aead, NULL, 0);
			lws_explicit_bzero(&packet[payload_offset], payload_len);
			return -1;
		}

		if (lws_genaes_destroy(&aead, tag, 16)) { /* Checks tag */
			lwsl_err("DECRYPT GCM tag check failed\n");
			lws_explicit_bzero(&packet[payload_offset], payload_len);
			return -1;
		}
#endif
	} else {
		struct lws_genchacha_ctx aead;
		if (lws_genchacha_create(&aead, LWS_GAESO_DEC, &keys->el_aead_rx, NULL))
			return -1;

		lwsl_info("DECRYPT CHACHA: payload_offset=%d, payload_len=%d, full_pn=%llu", (int)payload_offset, (int)payload_len, (unsigned long long)full_pn);

		/* Decrypt Payload and verify tag */
		if (lws_genchacha_crypt(&aead, &packet[payload_offset], payload_len,
				     &packet[payload_offset], nonce, packet, payload_offset, tag, 16)) {
			lws_genchacha_destroy(&aead);
			lws_explicit_bzero(&packet[payload_offset], payload_len);
			return -1;
		}

		if (lws_genchacha_destroy(&aead)) {
			lws_explicit_bzero(&packet[payload_offset], payload_len);
			return -1;
		}
	}

	return (int)payload_len; /* Return the decrypted payload length */
}

int
lws_quic_encrypt_payload(struct lws_quic_keys *keys, uint8_t *packet, size_t packet_len,
			 size_t pn_offset, uint8_t pn_len, uint64_t full_pn)
{
	uint8_t nonce[12];
	uint8_t tag[16];
	size_t payload_offset = pn_offset + pn_len;
	size_t payload_len = packet_len - payload_offset;
	int i;

       /* Set the PN length bits (pn_len is 1 to 4) BEFORE any AAD or encryption */
       packet[0] |= (pn_len - 1);

	/* 1. Construct the AEAD Nonce: IV ^ full_pn */
	memcpy(nonce, keys->iv_tx, 12);
	for (i = 0; i < 8; i++)
		nonce[11 - i] ^= (uint8_t)(full_pn >> (i * 8));

	/* 2. Encrypt the payload and authenticate the header (AAD) */
#if !defined(LWS_WITH_GNUTLS)
	size_t iv_len = 12;
#endif
	if (keys->cipher_type == 0 || keys->cipher_type == 2) {
#if defined(LWS_WITH_GNUTLS)
                gnutls_aead_cipher_hd_t hd;
                gnutls_datum_t key;
                key.data = keys->el_aead_tx.buf;
                key.size = keys->el_aead_tx.len;
                gnutls_cipher_algorithm_t alg = (keys->cipher_type == 2) ? GNUTLS_CIPHER_AES_256_GCM : GNUTLS_CIPHER_AES_128_GCM;

                if (!keys->aead_tx) {
                        if (gnutls_aead_cipher_init((gnutls_aead_cipher_hd_t *)&keys->aead_tx, alg, &key) < 0)
                                return -1;
                }
                hd = (gnutls_aead_cipher_hd_t)keys->aead_tx;

                size_t ct_len = payload_len + 16;
                uint8_t tmp[4096];
                if (payload_len > sizeof(tmp))
                        return -1;
                memcpy(tmp, &packet[payload_offset], payload_len);
                /* key material (IV, nonce) is never logged */
                if (gnutls_aead_cipher_encrypt(hd, nonce, 12, packet, payload_offset,
                                               16, tmp, payload_len,
                                               &packet[payload_offset], &ct_len) < 0) {
                        lwsl_err("ENCRYPT GCM failed via gnutls_aead_cipher_encrypt\n");
                        return -1;
                }

                /* GnuTLS appends the tag to the end of the ciphertext */
#else
		struct lws_genaes_ctx aead;
		if (lws_genaes_create(&aead, LWS_GAESO_ENC, LWS_GAESM_GCM, &keys->el_aead_tx, LWS_GAESP_NO_PADDING, NULL)) {
			lwsl_err("lws_genaes_create GCM failed\n");
			return -1;
		}

		/* Feed AAD (the unmasked header up to the payload) */
		if (lws_genaes_crypt(&aead, packet, payload_offset, NULL, nonce, tag, &iv_len, 16)) {
			lwsl_err("lws_genaes_crypt GCM AAD failed\n");
			lws_genaes_destroy(&aead, NULL, 0);
			return -1;
		}
		/* Encrypt Payload */
		if (lws_genaes_crypt(&aead, &packet[payload_offset], payload_len,
				     &packet[payload_offset], nonce, tag, &iv_len, 16)) {
			lwsl_err("lws_genaes_crypt GCM payload failed\n");
			lws_genaes_destroy(&aead, NULL, 0);
			return -1;
		}
		if (lws_genaes_destroy(&aead, tag, 16)) {
			lwsl_err("lws_genaes_destroy GCM failed\n");
			return -1;
		}

		/* 3. Append the 16-byte authentication tag */
		memcpy(&packet[payload_offset + payload_len], tag, 16);
#endif
	} else {
		struct lws_genchacha_ctx aead;
		if (lws_genchacha_create(&aead, LWS_GAESO_ENC, &keys->el_aead_tx, NULL)) {
			lwsl_err("lws_genchacha_create failed\n");
			return -1;
		}

		if (lws_genchacha_crypt(&aead, &packet[payload_offset], payload_len,
				     &packet[payload_offset], nonce, packet, payload_offset, tag, 16)) {
			lwsl_err("lws_genchacha_crypt failed\n");
			lws_genchacha_destroy(&aead);
			return -1;
		}
		if (lws_genchacha_destroy(&aead)) {
			lwsl_err("lws_genchacha_destroy failed\n");
			return -1;
		}

		/* 3. Append the 16-byte authentication tag */
		memcpy(&packet[payload_offset + payload_len], tag, 16);
	}

	/* Tag appending is handled in the respective cipher blocks above */

	/* 4. Mask the Header (Header Protection) */
	uint8_t sample[16], mask[16];
	size_t sample_offset = pn_offset + 4;

	/* The sample for masking is taken from the ENCRYPTED payload (including tag) */
	memcpy(sample, &packet[sample_offset], 16);

	if (keys->cipher_type == 0 || keys->cipher_type == 2) {
		struct lws_genaes_ctx hp;
		if (lws_genaes_create(&hp, LWS_GAESO_ENC, LWS_GAESM_ECB, &keys->el_hp_tx, LWS_GAESP_NO_PADDING, NULL)) {
			lwsl_err("lws_genaes_create ECB failed\n");
			return -1;
		}
		if (lws_genaes_crypt(&hp, sample, 16, mask, NULL, NULL, NULL, 0)) {
			lwsl_err("lws_genaes_crypt ECB failed\n");
			lws_genaes_destroy(&hp, NULL, 0);
			return -1;
		}
		lws_genaes_destroy(&hp, NULL, 0);
	} else {
		struct lws_genchacha_ctx hp;
		if (lws_genchacha_create(&hp, LWS_GAESO_ENC, &keys->el_hp_tx, NULL))
			return -1;
		uint8_t zeroes[5] = {0};
		if (lws_genchacha_stream(&hp, zeroes, 5, mask, sample, 16)) {
			lws_genchacha_destroy(&hp);
			return -1;
		}
		lws_genchacha_destroy(&hp);
	}

	/* Apply the mask to the first byte */
	if (packet[0] & 0x80)
		packet[0] ^= (mask[0] & 0x0f); /* Long header */
	else
		packet[0] ^= (mask[0] & 0x1f); /* Short header */

	/* Apply the mask to the packet number bytes */
	if (pn_len >= 1) packet[pn_offset]     ^= mask[1];
	if (pn_len >= 2) packet[pn_offset + 1] ^= mask[2];
	if (pn_len >= 3) packet[pn_offset + 2] ^= mask[3];
	if (pn_len >= 4) packet[pn_offset + 3] ^= mask[4];

	return (int)(payload_len + 16); /* Return the length of the encrypted payload + tag */
}

int
lws_tls_quic_rx_crypto(struct lws *wsi, int level, const uint8_t *buf, size_t len)
{
	struct lws *orig_wsi = wsi;
	int n;

	if (len > 0 && wsi->quic.qn) {
		struct lws_quic_netconn *qn = wsi->quic.qn;
		size_t have = qn->crypto_rx_buf_len[level];

		if (have + len > LWS_QUIC_CRYPTO_RX_MAX) {
			lwsl_wsi_err(wsi, "QUIC: CRYPTO reassembly buffer size limit exceeded on level %d", level);
			return -1;
		}
		if (have) {
			/*
			 * Append to the partial message we hold, growing the
			 * buffer geometrically: a message drip-fed in tiny
			 * frames then costs copying linear in its size, not
			 * quadratic
			 */
			if (have + len > qn->crypto_rx_buf_alloc[level]) {
				size_t na = qn->crypto_rx_buf_alloc[level] * 2;
				uint8_t *nb;

				if (na < have + len)
					na = have + len;
				if (na > LWS_QUIC_CRYPTO_RX_MAX)
					na = LWS_QUIC_CRYPTO_RX_MAX;
				nb = lws_realloc(qn->crypto_rx_buf[level], na,
						 "crypto rx buf");
				if (!nb)
					return -1;
				qn->crypto_rx_buf[level] = nb;
				qn->crypto_rx_buf_alloc[level] = na;
			}
			memcpy(qn->crypto_rx_buf[level] + have, buf, len);
			qn->crypto_rx_buf_len[level] = have + len;

			buf = qn->crypto_rx_buf[level];
			len = qn->crypto_rx_buf_len[level];
		}

		size_t scan = 0;
		size_t complete_len = 0;
		while (scan < len) {
			if (len - scan < 4) {
				break;
			}

			uint8_t type = buf[scan];
			if (type == 24 || type == 5) {
				lwsl_wsi_notice(wsi, "QUIC RX CRYPTO: Illegal TLS Handshake type %d", type);
				lws_quic_enter_closing_state(wsi, 0x0100 + 10 /* unexpected_message */, 0, 0);
				return -1;
			}

			uint32_t msg_len = ((uint32_t)buf[scan+1] << 16) | ((uint32_t)buf[scan+2] << 8) | buf[scan+3];
			if (4 + (size_t)msg_len > LWS_QUIC_CRYPTO_RX_MAX) {
				/* it could never all be held: fail it now */
				lwsl_wsi_notice(wsi, "QUIC RX CRYPTO: handshake message of %u too large",
						(unsigned int)msg_len);
				lws_quic_enter_closing_state(wsi,
					LWS_QUIC_ERR_CRYPTO_BUFFER_EXCEEDED, 0, 0);
				return -1;
			}
			if (scan + 4 + msg_len > len) {
				break;
			}
			
			scan += 4 + msg_len;
			complete_len = scan;
		}

		if (complete_len == 0) {
			if (!have) {
				/* hold it until the rest of the message comes */
				size_t na = len < 1024 ? 1024 : len;
				uint8_t *new_buf = lws_malloc(na, "crypto rx buf");

				if (!new_buf) {
					return -1;
				}
				memcpy(new_buf, buf, len);
				qn->crypto_rx_buf[level] = new_buf;
				qn->crypto_rx_buf_len[level] = len;
				qn->crypto_rx_buf_alloc[level] = na;
			}
			return 0;
		}

		/*
		 * A server's transport parameters name the version it chose,
		 * and its handshake keys are made with that version's labels
		 * (RFC 9369 3.3.2), as soon as TLS has the ClientHello.  So
		 * the server chooses from the ClientHello now, before TLS sees
		 * it, and only then gives TLS its transport parameters.
		 */
#if defined(LWS_WITH_SERVER)
		if (qn->is_server && !qn->tp_set) {
			if (level == LWS_QUIC_LEVEL_INITIAL &&
			    lws_check_opt(wsi->a.context->options,
				LWS_SERVER_OPTION_QUIC_LATEST_VERSION) &&
			    qn->version == LWS_QUIC_VERSION_1 &&
			    lws_quic_client_hello_offers(buf, complete_len,
						LWS_QUIC_VERSION_2)) {
				if (lws_quic_set_version(wsi, LWS_QUIC_VERSION_2))
					return -1;
				lwsl_wsi_info(wsi, "QUIC: client offers v2, "
						   "moving to it (RFC 9368)");
			}
			if (lws_quic_server_set_tp(wsi))
				return -1;
			qn->tp_set = 1;
		}
#endif

		n = lws_io_tls_quic_handshake(wsi, level, buf, complete_len, NULL, NULL);

		{
			struct lws *nwsi = lws_get_quic_network_wsi(wsi);
			if (nwsi) wsi = nwsi;
		}

		if (n < 0) {
			goto error_handling;
		}

		qn = wsi->quic.qn;
		size_t remainder = len - complete_len;
		if (remainder > 0) {
			if (!qn->crypto_rx_buf_len[level]) {
				/* hold the start of the next message */
				uint8_t *new_buf = lws_malloc(remainder, "crypto rx buf");

				if (!new_buf)
					return -1;
				memcpy(new_buf, buf + complete_len, remainder);
				qn->crypto_rx_buf[level] = new_buf;
				qn->crypto_rx_buf_alloc[level] = remainder;
			} else {
				memmove(qn->crypto_rx_buf[level], buf + complete_len, remainder);
			}
			qn->crypto_rx_buf_len[level] = remainder;
		} else {
			if (qn->crypto_rx_buf_len[level] > 0) {
				lws_free(qn->crypto_rx_buf[level]);
				qn->crypto_rx_buf[level] = NULL;
				qn->crypto_rx_buf_len[level] = 0;
				qn->crypto_rx_buf_alloc[level] = 0;
			}
		}
	} else {
		n = lws_io_tls_quic_handshake(wsi, level, buf, len, NULL, NULL);
		{
			struct lws *nwsi = lws_get_quic_network_wsi(wsi);
			if (nwsi) wsi = nwsi;
		}
	}

error_handling:
	if (n < 0) {
#if defined(LWS_WITH_GNUTLS)
		int alert_level = 0;
		int alert = gnutls_error_to_alert(n, &alert_level);
		if (alert >= 0) {
			lwsl_wsi_notice(wsi, "GnuTLS error %d mapped to alert %d (level %d)", n, alert, alert_level);
			lws_quic_enter_closing_state(wsi, 0x0100 + (uint64_t)alert, 0, 0);
		} else {
			int alert_got = lws_tls_quic_alert(wsi);
			if (alert_got > 0) {
				lwsl_wsi_notice(wsi, "GnuTLS generated alert %d", alert_got);
				lws_quic_enter_closing_state(wsi, 0x0100 + (uint64_t)alert_got, 0, 0);
			} else {
				lws_quic_enter_closing_state(wsi, 0x0100 + 10 /* unexpected_message fallback */, 0, 0);
			}
		}
#else
		if (lws_tls_quic_alert(wsi) > 0) {
			lwsl_wsi_notice(wsi, "OpenSSL/BoringSSL generated alert %d", lws_tls_quic_alert(wsi));
			lws_quic_enter_closing_state(wsi, 0x0100 + (uint64_t)lws_tls_quic_alert(wsi), 0, 0);
		} else {
			lws_quic_enter_closing_state(wsi, 0x0100 + 10 /* unexpected_message fallback */, 0, 0);
		}
#endif
		return -1;
	}


	lwsl_wsi_debug(wsi, "lws_tls_quic_advance_handshake returned %d, tp_parsed=%d", n, wsi->quic.qn ? wsi->quic.qn->tp_parsed : -1);

	if (wsi->quic.qn && !wsi->quic.qn->tp_parsed) {
		const uint8_t *peer_tp = NULL;
		size_t peer_tp_len = 0;
		if (lws_io_tls_quic_get_tp(wsi, &peer_tp, &peer_tp_len) == 0 && peer_tp) {
			lwsl_wsi_debug(wsi, "Got peer_tp, len %zu, parsing...", peer_tp_len);
			wsi->quic.qn->tp_parsed = 1;
			int tpr = lws_quic_parse_transport_parameters(wsi,
							peer_tp, peer_tp_len);

			if (tpr < 0) {
				lwsl_wsi_err(wsi, "QUIC transport parameters validation failed");
				lws_quic_enter_closing_state(wsi,
					tpr == LWS_QUIC_TP_ERR_VERSION ?
					LWS_QUIC_ERR_VERSION_NEGOTIATION :
					LWS_QUIC_ERR_TRANSPORT_PARAMETER_ERROR,
					0, 0);
				return -1;
			}
		} else {
			lwsl_wsi_debug(wsi, "lws_tls_quic_get_transport_parameters returned non-zero or NULL");
		}
		if (wsi->quic.qn->is_server && wsi->quic.qn->crypto_tx_offset[LWS_QUIC_LEVEL_INITIAL] > 0 && !wsi->quic.qn->tp_parsed) {
			lwsl_wsi_err(wsi, "QUIC Peer provided no transport parameters in ClientHello!");
			lws_quic_enter_closing_state(wsi, 0x0100 + 109 /* missing_extension */, 0, 0);
			return -1;
		}
	}

	if (n == 0 && wsi->quic.qn && !wsi->quic.qn->handshake_done) {
		lwsl_wsi_info(wsi, "QUIC TLS Handshake Complete!");

		if (!wsi->quic.qn->tp_parsed) {
			lwsl_wsi_err(wsi, "QUIC Peer provided no transport parameters!");
			lws_quic_enter_closing_state(wsi, 0x0100 + 109 /* missing_extension */, 0, 0);
			return -1;
		}

#if defined(LWS_WITH_TLS)
		/*
		 * Nothing on the QUIC path passes through what TLS over TCP
		 * does once its handshake completes: on a client,
		 * lws_ssl_client_connect2() confirming the server's
		 * certificate under the connection's LCCSCF_ flags, on a
		 * server, the backend's accept judging the client's
		 * certificate and lws_tls_server_accept_completed() applying
		 * the client-certificate policy of the vhost the SNI chose.
		 * So either role has it done here, before the handshake is
		 * treated as done and anything is served, otherwise a client
		 * accepts any server certificate at all (C-344), and an mTLS
		 * vhost serves any client certificate, or none (C-656)
		 */

		{
			struct lws *twsi = lws_tls_session_ptr(orig_wsi) ? orig_wsi : wsi;
			char ebuf[128];

			ebuf[0] = '\0';
			if (lws_tls_quic_confirm_peer(twsi, ebuf, sizeof(ebuf))) {
				lwsl_wsi_err(twsi, "QUIC peer cert rejected: %s",
					     ebuf);
				lws_quic_enter_closing_state(wsi, 0x0100 +
					42 /* bad_certificate */, 0, 0);

				return -1;
			}
		}
#endif

#if defined(LWS_WITH_SERVER)
		/*
		 * A completed server connection takes its place among the
		 * thread's and its peer's, or is refused (C-771)
		 */
		if (wsi->quic.qn->is_server && wsi->quic.qn->nwsi &&
		    lws_quic_server_admit_established(wsi->quic.qn->nwsi)) {
			lws_quic_enter_closing_state(wsi,
					LWS_QUIC_ERR_CONNECTION_REFUSED, 0, 0);

			return -1;
		}
#endif

		/* the validated path is bound to the keys the peer proved */
		if (lws_quic_peer_proven(wsi, NULL, LWS_PEER_CRED_CRYPTO)) {
			lws_quic_enter_closing_state(wsi,
					LWS_QUIC_ERR_CONNECTION_REFUSED, 0, 0);

			return -1;
		}

		wsi->quic.qn->handshake_done = 1;
		lws_quic_trace(wsi->quic.qn, LQTE_HS_DONE, 0, 0, 0);
		/* from now on the transport idle timeout bounds it */
		lws_quic_idle_start(wsi->quic.qn);

		/* 0-RTT is over, any of it not sent yet goes in 1-RTT */
		if (!wsi->quic.qn->is_server)
			lws_quic_early_tx_to_app(wsi->quic.qn);

		/*
		 * Diagnostic boundary marker: on a client that attempted 0-RTT
		 * this is the moment frames queued at LWS_QUIC_LEVEL_APP start
		 * being counted by the QUIC-Interop-Runner "zerortt" check as
		 * "1-RTT data".  Summarize what was queued at APP *before* this
		 * flip (those go out in the first 1-RTT packet burst).
		 */
		if (!wsi->quic.qn->is_server &&
		    wsi->quic.qn->early_data_status == LWS_0RTT_STATUS_ATTEMPTED)
			lwsl_wsi_notice(wsi, "0RTTDBG handshake_done flip: "
				"app-queue held %llu frames / %llu bytes pre-hs "
				"(earlier 0-RTT STREAM frames do NOT count against "
				"the 1-RTT budget)",
				(unsigned long long)wsi->quic.qn->dbg_1rtt_pre_hs_frames,
				(unsigned long long)wsi->quic.qn->dbg_1rtt_pre_hs_bytes);

		if (wsi->quic.qn->is_server) {
			/* closing, we send only the CONNECTION_CLOSE */
			struct lws_quic_tx_frame *f_hd = wsi->quic.qn->is_closing ?
				NULL : lws_zalloc(sizeof(*f_hd), "HANDSHAKE_DONE");
			if (f_hd) {
				f_hd->type = LWS_QUIC_FT_HANDSHAKE_DONE;
				f_hd->len = 0; /* No payload */
				lws_dll2_add_tail(&f_hd->list, &wsi->quic.qn->pending_tx[LWS_QUIC_LEVEL_APP]);
				lws_callback_on_writable(wsi);
			}

			/* replaces the handshake deadline with idle reaping */
			lws_quic_server_idle_check(wsi->quic.qn->nwsi);

			wsi->quic.qn->handshake_confirmed = 1;
			/* see what the path takes, beyond 1200-byte datagrams */
			lws_quic_pmtud_kick(wsi->quic.qn);
			/* give the client more CIDs of ours */
			if (lws_quic_loc_cid_issue(wsi))
				return -1;
		}

		lws_wsi_event(wsi, LWS_WSIEV_TRANSPORT_UP);

#if defined(LWS_WITH_TLS)
		{
			if (lws_tls_quic_alpn(wsi, wsi->alpn, sizeof(wsi->alpn))) {
				// lwsl_wsi_notice(wsi, "QUIC ALPN negotiated: %s", wsi->alpn);
				lws_role_call_alpn_negotiated(wsi, wsi->alpn);
                       } else if (wsi->alpn[0]) {
                                lwsl_wsi_notice(wsi, "QUIC ALPN already negotiated: %s", wsi->alpn);
                                lws_role_call_alpn_negotiated(wsi, wsi->alpn);
			} else {
				lwsl_wsi_warn(wsi, "QUIC requires ALPN, but none was negotiated!");
				lws_quic_enter_closing_state(wsi, 0x0100 + 120 /* no_application_protocol */, 0, 0);
				return -1;
			}

			/*
			 * A successful migration to the negotiated role marks
			 * the wsi as a mux substream of a new network wsi.  If
			 * that did not happen, no role could use the negotiated
			 * ALPN on the QUIC transport (eg, "h2" from a TCP ALPN
			 * list that was offered by mistake): the connection can
			 * never make progress, so fail it and let eg the TCP
			 * fallback machinery take over
			 *
			 * The one exception is when the migration already
			 * happened earlier: a client that attempts 0-RTT
			 * migrates to the h3 role as soon as the CLIENT_EARLY
			 * keys are derived, long before handshake_done.  This
			 * callback then runs on the *migrated* nwsi (which is
			 * never itself a mux substream), so accept the
			 * connection when alpn_migrated is already set.
			 */
			if (!wsi->mux_substream &&
			    !(wsi->quic.qn && wsi->quic.qn->alpn_migrated)) {
				lwsl_wsi_warn(wsi, "negotiated ALPN '%s' not usable on QUIC",
						  wsi->alpn);
				lws_quic_enter_closing_state(wsi,
						0x0100 + 120 /* no_application_protocol */, 0, 0);
				return -1;
			}
		}
#endif

#if defined(LWS_WITH_CLIENT)
		/*
		 * A client's streams waited on the connection under its connect
		 * timeout, which bounds a peer that never answers.  It is up
		 * now, and the transport's idle timeout bounds it from here:
		 * left on a stream, eg, a raw QUIC one that sets no deadline
		 * of its own, the connect timeout closed it however much was
		 * still coming on it.  An h3 request that went out in 0-RTT
		 * already waits on its response instead, and keeps that.
		 */
		{
			/* orig_wsi is stream 0 now, or the nwsi it went to */
			struct lws *nwsi = lws_get_quic_network_wsi(orig_wsi);

			if (nwsi && nwsi->quic.qn &&
			    !nwsi->quic.qn->is_server)
				lws_start_foreach_dll(struct lws_dll2 *, d,
					lws_dll2_get_head(&nwsi->mux.child_list_owner)) {
					struct lws *w = lws_container_of(d,
							struct lws, mux.sibling_list);

					if (w->pending_timeout ==
					    PENDING_TIMEOUT_AWAITING_CONNECT_RESPONSE)
						lws_set_timeout(w, NO_PENDING_TIMEOUT, 0);
				} lws_end_foreach_dll(d);
		}
#endif

		if (orig_wsi->role_ops) {
			enum lws_callback_reasons cb = (enum lws_callback_reasons)orig_wsi->role_ops->adoption_cb[lwsi_role_server(orig_wsi)];
			if (cb && orig_wsi->a.protocol && orig_wsi->a.protocol->callback)
				orig_wsi->a.protocol->callback(orig_wsi, cb, orig_wsi->user_space, NULL, 0);
		}

		lws_callback_on_writable(orig_wsi);
	}

	return 0;
}

LWS_VISIBLE LWS_EXTERN enum lws_0rtt_status
lws_tls_0rtt_status(struct lws *wsi)
{
	struct lws_quic_netconn *qn;

	if (!wsi)
		return LWS_0RTT_STATUS_NONE;

	qn = wsi->quic.qn;
	if (!qn) {
		/* Maybe it's a stream, let's get the network connection */
		struct lws *nwsi = lws_get_quic_network_wsi(wsi);
		if (nwsi)
			qn = nwsi->quic.qn;
	}

	if (!qn)
		return LWS_0RTT_STATUS_NONE;

	return (enum lws_0rtt_status)qn->early_data_status;
}

LWS_VISIBLE LWS_EXTERN int
lws_rx_is_early_data(struct lws *wsi)
{
	struct lws_quic_stream *qs = NULL;

	if (!wsi)
		return 0;

	qs = wsi->quic.qs;
	if (!qs)
		return 0;

	/* In LWS, the transport layer determines if the currently processed RX
	 * frame arrived in a 0-RTT packet. For QUIC streams, we can track if
	 * the stream's current RX packet was at the LWS_QUIC_LEVEL_EARLY level.
	 * Wait, we just need to know if the connection is still in the early data
	 * phase (handshake not done yet) and we are the server, OR if the specific
	 * packet was decrypted using the early secret.
	 */
	struct lws *nwsi = lws_get_quic_network_wsi(wsi);
	if (!nwsi || !nwsi->quic.qn)
		return 0;

	/* If we are the server, and the handshake is not yet complete, any
	 * application data we process MUST be 0-RTT early data.
	 */
	if (nwsi->quic.qn->is_server && !nwsi->quic.qn->handshake_done)
		return 1;

	return 0;
}

/*
 * RFC 9000 10.3.2: the Stateless Reset token for one of our connection IDs,
 * a keyed hash of it, so we can work it out again for a CID of a connection
 * we no longer have, and nobody without the secret can.
 *
 * vh is the vhost of the listener the connection came in on: it issued the
 * CID, and only its listeners, and the vhosts sharing them, receive packets
 * for it.  Each vhost has its own secret, so another vhost's listener, asked
 * about a CID it never issued, resets with a token that ends nothing.  With
 * one secret for all, it would be an oracle for the tokens of every vhost's
 * connections (RFC 9000 10.3.2).
 */
int
lws_quic_stateless_reset_token(struct lws_vhost *vh, const uint8_t *cid,
			       size_t cid_len, uint8_t *token)
{
	uint8_t md[LWS_GENHASH_LARGEST];
	struct lws_genhmac_ctx ctx;

	if (lws_genhmac_init(&ctx, LWS_GENHMAC_TYPE_SHA256, vh->quic_sr_secret,
			     sizeof(vh->quic_sr_secret)))
		return 1;

	if (lws_genhmac_update(&ctx, cid, cid_len)) {
		lws_genhmac_destroy(&ctx, NULL);
		return 1;
	}

	if (lws_genhmac_destroy(&ctx, md))
		return 1;

	memcpy(token, md, LWS_QUIC_SR_TOKEN_LEN);
	lws_explicit_bzero(md, sizeof(md));

	return 0;
}

/* the Retry's integrity tag, with the key and nonce of its version */
int
lws_quic_validate_retry_tag(uint32_t version,
			    const uint8_t *orig_dcid, size_t orig_dcid_len,
			    const uint8_t *pkt, size_t len, const uint8_t *tag)
{
	const lws_quic_vparams_t *vp = lws_quic_vparams(version);
        struct lws_genaes_ctx aead;
        uint8_t computed_tag[16];
        uint8_t pseudo_pkt[2048];
        size_t pseudo_len;

        if (!vp || !orig_dcid_len ||
	    len + 1 + orig_dcid_len > sizeof(pseudo_pkt))
                return -1;

        pseudo_pkt[0] = (uint8_t)orig_dcid_len;
        memcpy(pseudo_pkt + 1, orig_dcid, orig_dcid_len);
        memcpy(pseudo_pkt + 1 + orig_dcid_len, pkt, len);
        pseudo_len = 1 + orig_dcid_len + len;

        struct lws_gencrypto_keyelem keys[1];
        keys[0].buf = (uint8_t *)vp->retry_key;
        keys[0].len = sizeof(vp->retry_key);

        if (lws_genaes_create(&aead, LWS_GAESO_ENC, LWS_GAESM_GCM, keys, LWS_GAESP_NO_PADDING, NULL))
                return -1;

        size_t iv_len = 12;
        if (lws_genaes_crypt(&aead, pseudo_pkt, pseudo_len,
                             NULL, (uint8_t *)vp->retry_nonce, computed_tag, &iv_len, 16)) {
                lws_genaes_destroy(&aead, NULL, 0);
                return -1;
        }

        if (lws_genaes_destroy(&aead, computed_tag, 16))
                return -1;

        if (lws_timingsafe_bcmp(tag, computed_tag, 16))
                return -1;

        return 0;
}

int
lws_quic_create_retry_token(struct lws *wsi,
                            const uint8_t *client_dcid, size_t dcid_len,
                            const uint8_t *retry_scid, size_t rscid_len,
                            const uint8_t *client_ip, size_t ip_len,
                            uint8_t *out_token, size_t *out_token_len)
{
        struct lws_genaes_ctx aead;
        uint8_t pt[256];
        size_t pt_len = 0;
        uint8_t nonce[12];
        uint64_t now = (uint64_t)lws_wsi_now(wsi);

        /* the AEAD nonce must never be reused or predictable */
        if (lws_get_random(wsi->a.context, nonce, 12) != 12)
                return -1;

        pt[pt_len++] = (uint8_t)dcid_len;
        memcpy(&pt[pt_len], client_dcid, dcid_len);
        pt_len += dcid_len;

        pt[pt_len++] = (uint8_t)rscid_len;
        memcpy(&pt[pt_len], retry_scid, rscid_len);
        pt_len += rscid_len;

        pt[pt_len++] = (uint8_t)ip_len;
        memcpy(&pt[pt_len], client_ip, ip_len);
        pt_len += ip_len;

        if (pt_len + 8 > sizeof(pt))
                return -1;
        pt[pt_len++] = (uint8_t)(now >> 56);
        pt[pt_len++] = (uint8_t)(now >> 48);
        pt[pt_len++] = (uint8_t)(now >> 40);
        pt[pt_len++] = (uint8_t)(now >> 32);
        pt[pt_len++] = (uint8_t)(now >> 24);
        pt[pt_len++] = (uint8_t)(now >> 16);
        pt[pt_len++] = (uint8_t)(now >> 8);
        pt[pt_len++] = (uint8_t)now;

        struct lws_gencrypto_keyelem keys[1];
        keys[0].buf = wsi->a.context->quic_retry_secret;
        keys[0].len = 16;

        if (lws_genaes_create(&aead, LWS_GAESO_ENC, LWS_GAESM_GCM, keys, LWS_GAESP_NO_PADDING, NULL))
                return -1;

        memcpy(out_token, nonce, 12);
        size_t iv_len = 12;

        /*
         * The first GCM lws_genaes_crypt() is always the additional data
         * pass, whatever "out" is: the mbedtls and schannel backends do not
         * look at "out" to tell AAD from payload the way openssl does.  So
         * the token's (empty) AAD gets its own pass, and the payload only
         * goes in on the second call, where every backend encrypts it.
         */
        if (lws_genaes_crypt(&aead, NULL, 0, NULL, nonce, out_token + 12 + pt_len, &iv_len, 16) ||
            lws_genaes_crypt(&aead, pt, pt_len, out_token + 12, nonce, out_token + 12 + pt_len, &iv_len, 16)) {
                lws_genaes_destroy(&aead, NULL, 0);
                return -1;
        }
        if (lws_genaes_destroy(&aead, out_token + 12 + pt_len, 16))
                return -1;

        *out_token_len = 12 + pt_len + 16;
        return 0;
}

int
lws_quic_validate_retry_token(struct lws *wsi, const uint8_t *token, size_t token_len,
                              const uint8_t *client_ip, size_t ip_len,
                              struct lws_quic_cid *orig_dcid,
                              struct lws_quic_cid *retry_scid)
{
        struct lws_genaes_ctx aead;
        uint8_t pt[256];
        size_t ct_len;
        uint8_t tag[16];

        if (token_len < 12 + 16 + 1)
                return -1;
        ct_len = token_len - 12 - 16;
        if (ct_len > sizeof(pt))
                return -1;

        struct lws_gencrypto_keyelem keys[1];
        keys[0].buf = wsi->a.context->quic_retry_secret;
        keys[0].len = 16;

        if (lws_genaes_create(&aead, LWS_GAESO_DEC, LWS_GAESM_GCM, keys, LWS_GAESP_NO_PADDING, NULL))
                return -1;

        size_t iv_len = 12;
        memcpy(tag, token + 12 + ct_len, 16);
        /* empty AAD pass first, as in lws_quic_create_retry_token() */
        if (lws_genaes_crypt(&aead, NULL, 0, NULL, (uint8_t *)token, tag, &iv_len, 16) ||
            lws_genaes_crypt(&aead, token + 12, ct_len, pt, (uint8_t *)token, tag, &iv_len, 16)) {
                lws_genaes_destroy(&aead, NULL, 0);
                return -1;
        }
        if (lws_genaes_destroy(&aead, tag, 16))
                return -1;

        size_t p = 0;
        orig_dcid->len = pt[p++];
        /* ct_len <= sizeof(pt) was established above, so bounding against
         * ct_len also bounds against pt[] */
        if (p + orig_dcid->len > ct_len) return -1;
        if (orig_dcid->len > sizeof(orig_dcid->id)) return -1;
        if (orig_dcid->len)
                memcpy(orig_dcid->id, pt + p, orig_dcid->len);
        p += orig_dcid->len;

        if (p >= ct_len) return -1;
        retry_scid->len = pt[p++];
        if (p + retry_scid->len > ct_len) return -1;
        if (retry_scid->len > sizeof(retry_scid->id)) return -1;
        if (retry_scid->len)
                memcpy(retry_scid->id, pt + p, retry_scid->len);
        p += retry_scid->len;

        if (p >= ct_len) return -1;
        if (pt[p++] != ip_len) return -1;
        if (p + ip_len > ct_len) return -1;
        if (ip_len && memcmp(pt + p, client_ip, ip_len)) return -1;
        p += ip_len;

        if (p + 8 > ct_len) return -1;
        uint64_t token_time = ((uint64_t)pt[p] << 56) |
                              ((uint64_t)pt[p+1] << 48) |
                              ((uint64_t)pt[p+2] << 40) |
                              ((uint64_t)pt[p+3] << 32) |
                              ((uint64_t)pt[p+4] << 24) |
                              ((uint64_t)pt[p+5] << 16) |
                              ((uint64_t)pt[p+6] << 8) |
                              pt[p+7];

        uint64_t now = (uint64_t)lws_wsi_now(wsi);
        if (now < token_time || now - token_time > 60ULL * 1000000ULL) {
                lwsl_wsi_notice(wsi, "QUIC: Retry token expired. age = %lld us", (long long)(now - token_time));
                return -1;
        }

        return 0;
}

int
lws_quic_create_retry_tag(uint32_t version,
			  const uint8_t *client_dcid, size_t dcid_len,
                          const uint8_t *pkt, size_t len, uint8_t *tag_out)
{
	const lws_quic_vparams_t *vp = lws_quic_vparams(version);
        struct lws_genaes_ctx aead;
        uint8_t pseudo_pkt[2048];
        size_t pseudo_len;

        if (!vp || !dcid_len || len + 1 + dcid_len > sizeof(pseudo_pkt))
                return -1;

        pseudo_pkt[0] = (uint8_t)dcid_len;
        memcpy(pseudo_pkt + 1, client_dcid, dcid_len);
        memcpy(pseudo_pkt + 1 + dcid_len, pkt, len);
        pseudo_len = 1 + dcid_len + len;

        struct lws_gencrypto_keyelem keys[1];
        keys[0].buf = (uint8_t *)vp->retry_key;
        keys[0].len = sizeof(vp->retry_key);

        if (lws_genaes_create(&aead, LWS_GAESO_ENC, LWS_GAESM_GCM, keys, LWS_GAESP_NO_PADDING, NULL))
                return -1;

        size_t iv_len = 12;
        if (lws_genaes_crypt(&aead, pseudo_pkt, pseudo_len,
                             NULL, (uint8_t *)vp->retry_nonce, tag_out, &iv_len, 16)) {
                lws_genaes_destroy(&aead, NULL, 0);
                return -1;
        }
        if (lws_genaes_destroy(&aead, tag_out, 16))
                return -1;

        return 0;
}

/*
 * A client's Initial, looked at without any connection, eg, to read the SNI
 * name of its ClientHello before deciding where the connection should go.
 * Initial packets are protected with keys anyone can derive from their DCID
 * (RFC 9001 5.2), so this needs nothing but the datagram.
 *
 * Only the first packet in the datagram is looked at, and only a client
 * Initial of a version we know (v1 or v2).  cb is called with each CRYPTO frame's offset and bytes, in
 * the order the frames come in the packet; the walk stops at the first frame
 * that is not PADDING, PING or CRYPTO, since a client's first Initials carry
 * nothing else.
 *
 * Returns 0 if the packet authenticated, else -1.
 */
int
lws_quic_initial_crypto_peek(const uint8_t *dgram, size_t len,
			     lws_quic_crypto_peek_cb_t cb, void *user)
{
	uint8_t initial_secret[32], client_secret[32], *pkt = NULL;
	const lws_quic_vparams_t *vp;
	size_t pos, pn_offset, packet_len, c;
	struct lws_quic_cid dcid;
	struct lws_quic_keys k;
	uint64_t v, plen, pn = 0;
	int ret = -1, pn_len, n, u;

	memset(&k, 0, sizeof(k));

	/* a long header Initial, of a version we know */
	if (len < 7 || (dgram[0] & 0xc0) != 0xc0)
		return -1;
	vp = lws_quic_vparams(lws_ser_ru32be(dgram + 1));
	if (!vp || lws_quic_lh_type(dgram) != LWS_QUIC_PT_INITIAL)
		return -1;

	pos = 5;
	dcid.len = dgram[pos++];
	if (dcid.len > LWS_QUIC_MAX_CID_LEN || len - pos < (size_t)dcid.len + 1)
		return -1;
	memcpy(dcid.id, dgram + pos, dcid.len);
	pos += dcid.len;
	if (dgram[pos] > LWS_QUIC_MAX_CID_LEN ||
	    len - pos < (size_t)dgram[pos] + 1)
		return -1;
	pos += 1 + (size_t)dgram[pos];			/* SCID */

	c = lws_quic_parse_varint(dgram + pos, len - pos, &v);	/* token */
	if (!c || v > len - pos - c)
		return -1;
	pos += c + (size_t)v;

	c = lws_quic_parse_varint(dgram + pos, len - pos, &plen); /* Length */
	if (!c || plen > len - pos - c)
		return -1;
	pn_offset = pos + c;
	packet_len = pn_offset + (size_t)plen;

	pkt = lws_malloc(packet_len, __func__);
	if (!pkt)
		return -1;
	memcpy(pkt, dgram, packet_len);

	if (lws_genhkdf_extract(LWS_GENHMAC_TYPE_SHA256, vp->initial_salt,
				sizeof(vp->initial_salt), dcid.id, dcid.len,
				initial_secret) ||
	    lws_genhkdf_expand_label(LWS_GENHMAC_TYPE_SHA256, initial_secret,
				     sizeof(initial_secret), "client in", NULL,
				     0, client_secret, sizeof(client_secret)) ||
	    lws_quic_derive_key_iv_hp(vp->version, client_secret, 32, 0, k.iv_rx,
				      sizeof(k.iv_rx), &k.el_aead_rx,
				      k.key_aead_rx, &k.el_hp_rx, k.key_hp_rx))
		goto bail;
	k.valid = 1;

	pn_len = lws_quic_unmask_header(&k, pkt, packet_len, pn_offset);
	if (pn_len < 1)
		goto bail;
	for (u = 0; u < pn_len; u++)
		pn = (pn << 8) | pkt[pn_offset + (size_t)u];

	/* a client's first Initials have small packet numbers, as sent */
	n = lws_quic_decrypt_payload(&k, pkt, packet_len, pn_offset,
				     (uint8_t)pn_len, pn);
	if (n < 0)
		goto bail;

	pos = pn_offset + (size_t)pn_len;
	packet_len = pos + (size_t)n;
	while (pos < packet_len) {
		uint64_t off, flen;

		switch (pkt[pos]) {
		case LWS_QUIC_FT_PADDING:
		case LWS_QUIC_FT_PING:
			pos++;
			continue;
		case LWS_QUIC_FT_CRYPTO:
			pos++;
			c = lws_quic_parse_varint(pkt + pos, packet_len - pos,
						  &off);
			if (!c)
				goto done;
			pos += c;
			c = lws_quic_parse_varint(pkt + pos, packet_len - pos,
						  &flen);
			if (!c || flen > packet_len - pos - c)
				goto done;
			pos += c;
			cb(user, off, pkt + pos, (size_t)flen);
			pos += (size_t)flen;
			continue;
		default:
			goto done;
		}
	}

done:
	ret = 0;

bail:
	lws_quic_keys_release_aead_rx(&k);
	lws_explicit_bzero(&k, sizeof(k));
	lws_explicit_bzero(initial_secret, sizeof(initial_secret));
	lws_explicit_bzero(client_secret, sizeof(client_secret));
	if (pkt) {
		lws_explicit_bzero(pkt, packet_len);
		lws_free(pkt);
	}

	return ret;
}

#if defined(LWS_WITH_FUZZERS)
void
lws_quic_fuzz_set_taps(struct lws_context *cx, const lws_quic_fuzz_taps_t *taps)
{
	cx->quic_fuzz_taps = taps;
}
#endif

static int
lws_quic_seal_packet_version(uint32_t version, uint8_t *pkt, size_t len,
			     size_t pn_offset, uint8_t pn_len, uint64_t pn,
			     enum lws_tls_quic_aead aead,
			     const uint8_t *secret, size_t secret_len,
			     unsigned int key_updates)
{
	enum lws_genhmac_types ht = secret_len == 48 ? LWS_GENHMAC_TYPE_SHA384 :
						       LWS_GENHMAC_TYPE_SHA256;
	const lws_quic_vparams_t *vp = lws_quic_vparams(version);
	uint8_t s[48], ns[48], ct;
	struct lws_quic_keys k, uk;
	int n = -1;

	if (!vp)
		return -1;

	switch (aead) {
	case LWS_TLS_QUIC_AEAD_AES_128_GCM:
		ct = 0;
		break;
	case LWS_TLS_QUIC_AEAD_CHACHA20_POLY1305:
		ct = 1;
		break;
	case LWS_TLS_QUIC_AEAD_AES_256_GCM:
		ct = 2;
		break;
	default:
		return -1;
	}

	/*
	 * The fixed bit, the pn length bits 0, and the 16 bytes header
	 * protection samples from pn_offset + 4 inside the protected packet
	 */
	if (!secret || secret_len != (ct == 2 ? 48u : 32u) ||
	    len < 2 || !(pkt[0] & 0x40) || (pkt[0] & 3) ||
	    (!(pkt[0] & 0x80) && !!(pkt[0] & 4) != (key_updates & 1)) ||
	    pn_len < 1 || pn_len > 4 || pn_offset < 1 ||
	    pn_offset > len - pn_len || pn_offset + 4 > len)
		return -1;

	memset(&k, 0, sizeof(k));
	memcpy(s, secret, secret_len);
	k.cipher_type = ct;

	if (lws_quic_derive_key_iv_hp(version, s, secret_len, ct, k.iv_tx,
				      sizeof(k.iv_tx), &k.el_aead_tx,
				      k.key_aead_tx, &k.el_hp_tx, k.key_hp_tx))
		goto bail;

	if (key_updates) {
		/* only the AEAD's key and iv move on (RFC 9001 6.1) */
		while (key_updates--) {
			if (lws_genhkdf_expand_label(ht, s, secret_len,
						     vp->l_ku, NULL, 0, ns,
						     secret_len))
				goto bail;
			memcpy(s, ns, secret_len);
		}
		memset(&uk, 0, sizeof(uk));
		n = lws_quic_derive_key_iv_hp(version, s, secret_len, ct, uk.iv_tx,
					      sizeof(uk.iv_tx), &uk.el_aead_tx,
					      uk.key_aead_tx, &uk.el_hp_tx,
					      uk.key_hp_tx);
		memcpy(k.key_aead_tx, uk.key_aead_tx, sizeof(k.key_aead_tx));
		memcpy(k.iv_tx, uk.iv_tx, sizeof(k.iv_tx));
		lws_explicit_bzero(&uk, sizeof(uk));
		if (n) {
			n = -1;
			goto bail;
		}
	}
	k.valid = 1;

	n = lws_quic_encrypt_payload(&k, pkt, len, pn_offset, pn_len, pn);
	if (n >= 0)
		n += (int)(pn_offset + pn_len);

bail:
	lws_quic_keys_release_aead_tx(&k);
	lws_explicit_bzero(&k, sizeof(k));
	lws_explicit_bzero(s, sizeof(s));
	lws_explicit_bzero(ns, sizeof(ns));

	return n < 0 ? -1 : n;
}

int
lws_quic_seal_packet(uint8_t *pkt, size_t len, size_t pn_offset,
		     uint8_t pn_len, uint64_t pn, enum lws_tls_quic_aead aead,
		     const uint8_t *secret, size_t secret_len,
		     unsigned int key_updates)
{
	return lws_quic_seal_packet_version(LWS_QUIC_VERSION_1, pkt, len,
					    pn_offset, pn_len, pn, aead,
					    secret, secret_len, key_updates);
}

int
lws_quic_seal_client_initial(uint8_t *pkt, size_t len, size_t pn_offset,
			     uint8_t pn_len, uint64_t pn, const uint8_t *odcid,
			     size_t odcid_len)
{
	uint8_t initial_secret[32], client_secret[32];
	const lws_quic_vparams_t *vp;
	struct lws_quic_cid dcid;
	int n = -1;

	/*
	 * an unprotected long header Initial of a version we know, with its
	 * pn length bits 0
	 */
	if (len < 7 || pn_offset < 7 || (pkt[0] & 0xc3) != 0xc0)
		return -1;
	vp = lws_quic_vparams(lws_ser_ru32be(pkt + 1));
	if (!vp || lws_quic_lh_type(pkt) != LWS_QUIC_PT_INITIAL)
		return -1;

	dcid.len = pkt[5];
	if (dcid.len > LWS_QUIC_MAX_CID_LEN || (size_t)6 + dcid.len > pn_offset)
		return -1;
	memcpy(dcid.id, pkt + 6, dcid.len);

	/* the keys are the first Initial's DCID's, whatever this one's is */
	if (odcid) {
		if (odcid_len > LWS_QUIC_MAX_CID_LEN)
			return -1;
		dcid.len = (uint8_t)odcid_len;
		memcpy(dcid.id, odcid, odcid_len);
	}

	if (!lws_genhkdf_extract(LWS_GENHMAC_TYPE_SHA256, vp->initial_salt,
				 sizeof(vp->initial_salt), dcid.id, dcid.len,
				 initial_secret) &&
	    !lws_genhkdf_expand_label(LWS_GENHMAC_TYPE_SHA256, initial_secret,
				      sizeof(initial_secret), "client in", NULL,
				      0, client_secret, sizeof(client_secret)))
		n = lws_quic_seal_packet_version(vp->version, pkt, len,
					 pn_offset, pn_len, pn,
					 LWS_TLS_QUIC_AEAD_AES_128_GCM,
					 client_secret, sizeof(client_secret),
					 0);

	lws_explicit_bzero(initial_secret, sizeof(initial_secret));
	lws_explicit_bzero(client_secret, sizeof(client_secret));

	return n;
}

/*
 * Where the first packet of a datagram says it is going: its DCID, and for a
 * long header its SCID and whether it is an Initial.  A short header carries
 * no DCID length, so it is taken to be the 8 bytes lws uses.  Returns 0, or
 * -1 if the header does not fit.
 */
int
lws_quic_dgram_cids(const uint8_t *dgram, size_t len, struct lws_quic_cid *dcid,
		    struct lws_quic_cid *scid, int *initial)
{
	memset(scid, 0, sizeof(*scid));
	*initial = 0;

	if (len < 1 + 8)
		return -1;

	if (!(dgram[0] & 0x80)) {
		dcid->len = 8;
		memcpy(dcid->id, dgram + 1, 8);

		return 0;
	}

	if (lws_quic_long_hdr_cids(dgram, len, dcid, scid))
		return -1;

	*initial = lws_quic_lh_type(dgram) == LWS_QUIC_PT_INITIAL;

	return 0;
}
