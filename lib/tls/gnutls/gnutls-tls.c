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
#include "private-lib-tls.h"

#if defined(LWS_WITH_TLS_KEYLOG) && \
    defined(LWS_WITH_TLS) && (defined(LWS_WITH_CLIENT) || defined(LWS_WITH_SERVER))

static int
lws_gnutls_keylog_cb(gnutls_session_t session, const char *label, const gnutls_datum_t *secret)
{
	struct lws *wsi = (struct lws *)gnutls_session_get_ptr(session);
	gnutls_datum_t crandom;
	int fd;
	char crand_hex[65];
	char secret_hex[129];
	unsigned int i;
	char buf[256];

	if (!wsi || !wsi->a.context->keylog_file[0])
		return 0;

	gnutls_session_get_random(session, &crandom, NULL);
	if (crandom.size != 32)
		return 0;

	for (i = 0; i < crandom.size; i++)
		lws_snprintf(&crand_hex[i * 2], sizeof(crand_hex) - (i * 2), "%02x", crandom.data[i]);
	for (i = 0; i < secret->size; i++)
		lws_snprintf(&secret_hex[i * 2], sizeof(secret_hex) - (i * 2), "%02x", secret->data[i]);

	fd = open(wsi->a.context->keylog_file, O_WRONLY | O_CREAT | O_APPEND, 0600);
	if (fd < 0)
		return 0;

	snprintf(buf, sizeof(buf), "%s %s %s\n", label, crand_hex, secret_hex);
	if (write(fd, buf, strlen(buf))) {}
	close(fd);

	return 0;
}
#endif

int
lws_context_init_ssl_library(struct lws_context *context,
			     const struct lws_context_creation_info *info)
{
	gnutls_global_init();
	return 0;
}

void
lws_context_deinit_ssl_library(struct lws_context *context)
{
	gnutls_global_deinit();
}

#if defined(LWS_WITH_NETWORK)

void
lws_tls_vhost_backend_free_ctx(lws_tls_ctx *ctx)
{
	if (!ctx)
		return;

	gnutls_certificate_free_credentials(ctx->creds);
	gnutls_priority_deinit(ctx->priority);
#if GNUTLS_VERSION_NUMBER >= 0x030603
	if (ctx->ticket_key_valid) {
		/* it encrypts every session ticket the vhost issued */
		lws_gnutls_free_secret(&ctx->ticket_key);
		ctx->ticket_key_valid = 0;
	}
#endif
	lws_free(ctx);
}

/*
 * Parity with the openssl server / client ctxs (C-406): put the protocol
 * floor at TLS 1.2.  RFC 8996 deprecates TLS 1.0 and 1.1, which drag in the
 * SHA1 / CBC-with-implicit-IV record layer and are a downgrade target;
 * "NORMAL" on its own still offers them on many gnutls builds.
 *
 * OVERRIDE: gnutls has no SSL_CTX_set_options(), so the same public info
 * members the openssl backend uses are honoured here directly:
 * .ssl_options_clear (server) / .ssl_client_options_clear (client).
 *
 *  - SSL_OP_NO_TLSv1 in _clear   leaves TLS 1.0 and 1.1 offered
 *  - SSL_OP_NO_TLSv1_1 in _clear leaves TLS 1.1 offered
 *
 * There is no renegotiation half to this: gnutls never renegotiates by
 * itself, it reports GNUTLS_E_REHANDSHAKE to us and we fail the connection
 * (see lws_ssl_capable_read()), which is already what
 * SSL_OP_NO_RENEGOTIATION buys on openssl.
 */

/*
 * Post-quantum key exchange by default.  gnutls' "NORMAL" leaves out the
 * ML-KEM hybrids even on a build that has them (recent, with leancrypto),
 * so a server on it meets every client with a classical key exchange, whose
 * session keys a quantum computer could later recover from a recording.  The
 * certificate's signature is not part of that: it only has to hold at the
 * time of the handshake.
 *
 * A gnutls without ML-KEM refuses the whole priority string if it names a
 * hybrid group, so they are named only where gnutls knows them, and callers
 * fall back to prio as given if gnutls still refuses it.
 *
 * Only a priority string that says nothing about groups is changed: one that
 * names groups, or a Suite B profile, chose them, and keeps its choice.  The
 * groups prio leaves are kept as they are and follow the hybrids, rather than
 * using "+GROUP-ALL", which would put back groups a profile like SECURE192
 * left out.
 */

#if GNUTLS_VERSION_NUMBER >= 0x030809
static const char * const hybrids[] = {
	"X25519-MLKEM768",
	"SECP256R1-MLKEM768",
};
#endif

char *
lws_gnutls_prio_pq_first(const char *prio)
{
#if GNUTLS_VERSION_NUMBER >= 0x030809
	static const char add[] = ":+GROUP-";
	const unsigned int *groups;
	gnutls_priority_t pc;
	size_t len, m, i;
	const char *name;
	int n, g, known = 0;
	char *out;

	if (strstr(prio, "GROUP-") || strstr(prio, "SUITEB"))
		return NULL;

	len = strlen(prio) + sizeof(":-GROUP-ALL");
	for (i = 0; i < LWS_ARRAY_SIZE(hybrids); i++)
		if (gnutls_group_get_id(hybrids[i]) != GNUTLS_GROUP_INVALID) {
			len += sizeof(add) + strlen(hybrids[i]);
			known++;
		}
	if (!known)
		return NULL;

	if (gnutls_priority_init(&pc, prio, NULL) < 0)
		return NULL;
	n = gnutls_priority_group_list(pc, &groups);
	for (g = 0; g < n; g++) {
		name = gnutls_group_get_name((gnutls_group_t)groups[g]);
		if (name)
			len += sizeof(add) + strlen(name);
	}

	out = lws_malloc(len, __func__);
	if (!out) {
		gnutls_priority_deinit(pc);
		return NULL;
	}

	m = (size_t)lws_snprintf(out, len, "%s:-GROUP-ALL", prio);
	for (i = 0; i < LWS_ARRAY_SIZE(hybrids); i++)
		if (gnutls_group_get_id(hybrids[i]) != GNUTLS_GROUP_INVALID)
			m += (size_t)lws_snprintf(out + m, len - m, "%s%s",
						  add, hybrids[i]);
	for (g = 0; g < n; g++) {
		name = gnutls_group_get_name((gnutls_group_t)groups[g]);
		if (!name)
			continue;
		for (i = 0; i < LWS_ARRAY_SIZE(hybrids); i++)
			if (!strcmp(name, hybrids[i]))
				break;
		if (i == LWS_ARRAY_SIZE(hybrids))
			m += (size_t)lws_snprintf(out + m, len - m, "%s%s",
						  add, name);
	}
	gnutls_priority_deinit(pc);

	return out;
#else
	(void)prio;

	return NULL;
#endif
}

static int
lws_gnutls_priority_init(gnutls_priority_t *pr, const char *cipher_list,
			 long options_clear, const char *who)
{
	static const char floor[] = ":-VERS-SSL3.0:-VERS-TLS1.0:-VERS-TLS1.1";
	unsigned long long oc = (unsigned long long)options_clear;
	const char *err = NULL;
	char *prio, *pq;
	size_t len;
	int n;

	/*
	 * A priority string that pins groups and signature algorithms one by
	 * one is easily hundreds of bytes, so size it to what we were given
	 */
	if (!cipher_list)
		cipher_list = "NORMAL";
	len = strlen(cipher_list) + sizeof(floor);
	prio = lws_malloc(len, __func__);
	if (!prio)
		return 1;

	lws_snprintf(prio, len, "%s:-VERS-SSL3.0%s%s", cipher_list,
		     (oc & (unsigned long long)SSL_OP_NO_TLSv1) ? "" :
						":-VERS-TLS1.0",
		     (oc & (unsigned long long)(SSL_OP_NO_TLSv1 |
						SSL_OP_NO_TLSv1_1)) ? "" :
						":-VERS-TLS1.1");

	pq = lws_gnutls_prio_pq_first(prio);
	if (pq) {
		n = gnutls_priority_init(pr, pq, NULL);
		if (n < 0)
			lwsl_info("%s: '%s' refused, without PQ groups first\n",
				  who, pq);
		lws_free(pq);
		if (n >= 0) {
			lws_free(prio);
			return 0;
		}
	}

	n = gnutls_priority_init(pr, prio, &err);
	if (n < 0)
		lwsl_err("%s: gnutls_priority_init '%s' failed at '%s'\n", who,
			 prio, err ? err : "(start)");

	lws_free(prio);

	return n < 0;
}

#if defined(LWS_WITH_CLIENT) || defined(LWS_WITH_SERVER)
/*
 * Set a cert + key pair from memory images into gnutls credentials.
 *
 * Like the other backends, the images may each be PEM or DER... Secure
 * Streams policy certs and keys are DER, for example.  gnutls takes one
 * format for both, so if both are PEM we pass them as they are (which keeps
 * any intermediates following the leaf cert), otherwise we bring them both
 * to DER.
 */

static int
lws_gnutls_set_x509_key_mem(struct lws_context *cx,
			    gnutls_certificate_credentials_t creds,
			    const void *cert, size_t cert_len,
			    const void *key, size_t key_len)
{
	lws_filepos_t dc_len = 0, dk_len = 0;
	uint8_t *dc = NULL, *dk = NULL;
	gnutls_datum_t c, k;
	int n = -1;

	/*
	 * gnutls_datum_t data lacks const, so has to alias the caller's const
	 * buffers via a cast that doesn't drop it
	 */

	if (cert_len >= 5 && !strncmp((const char *)cert, "-----", 5) &&
	    key_len >= 5 && !strncmp((const char *)key, "-----", 5)) {
		c.data = (unsigned char *)(uintptr_t)cert;
		c.size = (unsigned int)cert_len;
		k.data = (unsigned char *)(uintptr_t)key;
		k.size = (unsigned int)key_len;

		return gnutls_certificate_set_x509_key_mem(creds, &c, &k,
							   GNUTLS_X509_FMT_PEM);
	}

	if (lws_tls_alloc_pem_to_der_file(cx, NULL, (const char *)cert,
					  (lws_filepos_t)cert_len,
					  &dc, &dc_len) ||
	    lws_tls_alloc_pem_to_der_file(cx, NULL, (const char *)key,
					  (lws_filepos_t)key_len,
					  &dk, &dk_len)) {
		lwsl_cx_err(cx, "unable to take cert / key to DER");
		goto bail;
	}

	c.data = dc;
	c.size = (unsigned int)dc_len;
	k.data = dk;
	k.size = (unsigned int)dk_len;

	n = gnutls_certificate_set_x509_key_mem(creds, &c, &k,
						GNUTLS_X509_FMT_DER);

bail:
	if (dk) {
		/* our DER copy of the private key is a secret too */
		lws_explicit_bzero(dk, (size_t)dk_len);
		lws_free(dk);
	}
	lws_free(dc);

	return n;
}
#endif

int
lws_tls_vhost_backend_create_ctx(struct lws_vhost *vhost)
{
	vhost->tls.ssl_ctx = lws_zalloc(sizeof(*vhost->tls.ssl_ctx), "gnutls_ctx");
	if (!vhost->tls.ssl_ctx)
		return 1;

	if (gnutls_certificate_allocate_credentials(&vhost->tls.ssl_ctx->creds) < 0) {
		lws_free(vhost->tls.ssl_ctx);
		vhost->tls.ssl_ctx = NULL;
		return 1;
	}

	/*
	 * As a server, the vhost CA file is the trust store used to verify
	 * client certificates presented to us, the same role
	 * SSL_CTX_load_verify_locations() plays in the openssl backend
	 */
	if (vhost->tls.cfg_ssl_ca_filepath &&
	    gnutls_certificate_set_x509_trust_file(vhost->tls.ssl_ctx->creds,
			vhost->tls.cfg_ssl_ca_filepath,
			GNUTLS_X509_FMT_PEM) < 0)
		lwsl_err("%s: unable to load trust file %s\n", __func__,
			 vhost->tls.cfg_ssl_ca_filepath);

	if (lws_gnutls_priority_init(&vhost->tls.ssl_ctx->priority,
				     vhost->tls.cfg_ssl_cipher_list,
				     vhost->tls.ssl_options_clear, __func__)) {
		gnutls_certificate_free_credentials(vhost->tls.ssl_ctx->creds);
		lws_free(vhost->tls.ssl_ctx);
		vhost->tls.ssl_ctx = NULL;
		return 1;
	}

#if GNUTLS_VERSION_NUMBER >= 0x030603
	if (gnutls_session_ticket_key_generate(&vhost->tls.ssl_ctx->ticket_key) == 0)
		vhost->tls.ssl_ctx->ticket_key_valid = 1;
#endif

	return 0;
}

#if defined(LWS_WITH_SERVER)

#if GNUTLS_VERSION_NUMBER >= 0x030605

/*
 * RFC8446 8.2: a 0-RTT ClientHello must be single-use for as long as the
 * ticket that carries it can be replayed.  gnutls tells us how long that is
 * in exp_time; entries may only be dropped once they are past it, or an
 * attacker just floods fresh handshakes to push a captured key out of the
 * window and then replays it
 */

#define LWS_GNUTLS_AR_MAX_ENTRIES 4096

/*
 * What we tell a tls over tcp peer it may send as 0-RTT before the handshake
 * completes, when the app didn't pick a size: how much we let an
 * unauthenticated peer make us buffer.
 *
 * QUIC is different: RFC 9001 4.6.1 has the server send exactly 0xffffffff,
 * and a client treat anything else as a PROTOCOL_VIOLATION.  Its 0-RTT is
 * bounded by the connection's flow control, and never passes through the tls
 * record layer, so there is nothing for gnutls to buffer.
 */

#define LWS_GNUTLS_MAX_EARLY_DATA_DEFAULT	16384
#define LWS_GNUTLS_MAX_EARLY_DATA_QUIC		0xffffffffu

struct lws_gnutls_ar_entry {
        lws_dll2_t list;
	time_t expires;
        size_t size;
        uint8_t key[128];
};

/*
 * db_ptr is the vhost: its list is shared by the handshakes of every service
 * thread, so it is only touched under the context lock
 */

static int
lws_gnutls_anti_replay_db_add(void *db_ptr, time_t exp_time,
                              const gnutls_datum_t *key,
                              const gnutls_datum_t *data)
{
	struct lws_vhost *vh = (struct lws_vhost *)db_ptr;
	lws_dll2_owner_t *owner = (lws_dll2_owner_t *)vh->tls.anti_replay_owner;
	struct lws_gnutls_ar_entry *e;
	time_t now = time(NULL);
	int ret = GNUTLS_E_DB_ENTRY_EXISTS;

	lws_context_lock(vh->context, __func__); /* ------------- cx { */

	/* drop anything that can no longer be replayed, and look for a hit */

	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(owner)) {
		e = lws_container_of(d, struct lws_gnutls_ar_entry, list);

		if (e->expires <= now) {
			lws_dll2_remove(&e->list);
			lws_free(e);
			continue;
		}

		if (e->size == key->size &&
		    !memcmp(e->key, key->data, key->size))
			goto bail;
	} lws_end_foreach_dll_safe(d, d1);

	/*
	 * All the remaining entries are still inside their replay window, so
	 * there is nothing we may safely evict... refuse the handshake rather
	 * than accept one we cannot promise is not a replay
	 */

	if (lws_dll2_count(owner) >= LWS_GNUTLS_AR_MAX_ENTRIES) {
		lwsl_warn("%s: anti-replay db full, rejecting 0-RTT\n",
			  __func__);
		goto bail;
	}

	e = lws_zalloc(sizeof(*e), "anti_replay");
	if (!e) {
		ret = GNUTLS_E_MEMORY_ERROR;
		goto bail;
	}
	e->expires = (time_t)exp_time;
	e->size = key->size < sizeof(e->key) ? key->size : sizeof(e->key);
	memcpy(e->key, key->data, e->size);
	lws_dll2_add_tail(&e->list, owner);
	ret = 0;

bail:
	lws_context_unlock(vh->context); /* } cx ------------- */

	return ret;
}
#endif

int
lws_tls_server_vhost_backend_init(const struct lws_context_creation_info *info,
				  struct lws_vhost *vhost, struct lws *wsi)
{
	int n;

	if (lws_tls_vhost_backend_create_ctx(vhost))
		return 1;

	if (!vhost->tls.use_ssl ||
	    (!info->ssl_cert_filepath && !info->server_ssl_cert_mem))
		return 0;

	n = (int)lws_tls_generic_cert_checks(vhost, info->ssl_cert_filepath,
					     info->ssl_private_key_filepath);

	/*
	 * Without the cert files, the vhost may start with no SSL_CTX... unless
	 * it was given the cert and key in memory, which are loaded instead
	 */
	if (n == LWS_TLS_EXTANT_NO &&
	    (!info->server_ssl_cert_mem || !info->server_ssl_private_key_mem) &&
	    (vhost->options & LWS_SERVER_OPTION_IGNORE_MISSING_CERT)) {
		lwsl_notice("No certs found, continuing without SSL_CTX\n");
		/*
		 * the ctx owns gnutls credentials, a priority object and a
		 * ticket key: lws_free() alone would leak all three
		 */
		lws_tls_vhost_backend_free_ctx(vhost->tls.ssl_ctx);
		vhost->tls.ssl_ctx = NULL;
		return 0;
	}

	n = lws_tls_server_certs_load(vhost, wsi, info->ssl_cert_filepath,
					 info->ssl_private_key_filepath,
					 info->server_ssl_cert_mem,
					 info->server_ssl_cert_mem_len,
					 info->server_ssl_private_key_mem,
					 info->server_ssl_private_key_mem_len);
	if (n) {
		lwsl_err("%s: failed to load certs\n", __func__);
		return 1;
	}

#if GNUTLS_VERSION_NUMBER >= 0x030605
        if (gnutls_anti_replay_init((gnutls_anti_replay_t *)&vhost->tls.anti_replay) < 0) {
                lwsl_err("%s: failed to init anti-replay\n", __func__);
                return 1;
        }
        
        lws_dll2_owner_t *ar_owner = lws_zalloc(sizeof(*ar_owner), "anti_replay_owner");
        if (ar_owner) {
                vhost->tls.anti_replay_owner = ar_owner;
                gnutls_anti_replay_set_ptr((gnutls_anti_replay_t)vhost->tls.anti_replay, vhost);
                gnutls_anti_replay_set_add_function((gnutls_anti_replay_t)vhost->tls.anti_replay,
                                                    lws_gnutls_anti_replay_db_add);
        }
#endif

	return 0;
}
#endif

#if defined(LWS_WITH_CLIENT)
int
lws_tls_client_create_vhost_context(struct lws_vhost *vh,
				    const struct lws_context_creation_info *info,
				    const char *cipher_list,
				    const char *ca_filepath,
				    const void *ca_mem,
				    unsigned int ca_mem_len,
				    const char *cert_filepath,
				    const void *cert_mem,
				    unsigned int cert_mem_len,
				    const char *private_key_filepath,
				    const void *key_mem,
				    unsigned int key_mem_len)
{
	vh->tls.ssl_client_ctx = lws_zalloc(sizeof(*vh->tls.ssl_client_ctx), "gnutls_client_ctx");
	if (!vh->tls.ssl_client_ctx)
		return 1;

	if (gnutls_certificate_allocate_credentials(&vh->tls.ssl_client_ctx->creds) < 0) {
		lws_free(vh->tls.ssl_client_ctx);
		vh->tls.ssl_client_ctx = NULL;
		return 1;
	}

	if (ca_filepath) {
		if (gnutls_certificate_set_x509_trust_file(
				vh->tls.ssl_client_ctx->creds,
				ca_filepath, GNUTLS_X509_FMT_PEM) < 0) {
			lwsl_err("%s: unable to load trust file %s\n",
				 __func__, ca_filepath);
			goto bail;
		}
	} else if (ca_mem && ca_mem_len) {
		if (lws_tls_client_vhost_ca_mem_parse(vh, ca_mem, ca_mem_len)) {
			lwsl_err("%s: Unable to load x.509 ca_mem\n", __func__);
			goto bail;
		}
	} else if (!lws_check_opt(vh->options,
				  LWS_SERVER_OPTION_DISABLE_OS_CA_CERTS)) {
#if defined(LWS_SSL_CLIENT_DEFER_OS_CA_CERTS)
		/*
		 * Parsing the OS trust store costs megabytes of heap (over
		 * 6MB for Debian's ~150 CAs), and every tls vhost gets a
		 * client ctx whether it will ever connect out or not.  So it
		 * is loaded into the creds by the first client session that
		 * is going to verify with them, which waits for it instead.
		 */
		vh->tls.ssl_client_ctx->system_trust_pending = 1;
#else
		gnutls_certificate_set_x509_system_trust(
					vh->tls.ssl_client_ctx->creds);
#endif
	} else
		lwsl_notice("%s: vh %s: OS CA certs disabled\n", __func__,
			    vh->name);

	/*
	 * The client cert pair for mTLS: the openssl backend loads these
	 * from the same info members, on gnutls they have to be set into
	 * the client credentials or we can never present one
	 */
	if (cert_filepath && private_key_filepath) {
		if (gnutls_certificate_set_x509_key_file(
				vh->tls.ssl_client_ctx->creds,
				cert_filepath, private_key_filepath,
				GNUTLS_X509_FMT_PEM) < 0) {
			lwsl_err("%s: unable to load client cert %s / key %s\n",
				 __func__, cert_filepath, private_key_filepath);
			goto bail;
		}
		vh->tls.ssl_client_ctx->has_client_cert = 1;
		lwsl_notice("%s: vh %s: loaded client cert %s\n", __func__,
			    vh->name, cert_filepath);
	} else if (cert_mem && cert_mem_len && key_mem && key_mem_len) {
		if (lws_gnutls_set_x509_key_mem(vh->context,
				vh->tls.ssl_client_ctx->creds,
				cert_mem, cert_mem_len,
				key_mem, key_mem_len) < 0) {
			lwsl_err("%s: unable to load client cert from mem\n",
				 __func__);
			goto bail;
		}
		vh->tls.ssl_client_ctx->has_client_cert = 1;
	}

	if (lws_gnutls_priority_init(&vh->tls.ssl_client_ctx->priority,
				     cipher_list, info ?
				     (long)info->ssl_client_options_clear : 0,
				     __func__))
		goto bail;

#if defined(LWS_WITH_TLS_SESSIONS)
	vh->tls_session_cache_max = (info && info->tls_session_cache_max) ?
				    info->tls_session_cache_max : 10;
	lws_tls_session_cache(vh, info ? info->tls_session_timeout : 0);
#endif

	return 0;

bail:
	gnutls_certificate_free_credentials(vh->tls.ssl_client_ctx->creds);
	lws_free(vh->tls.ssl_client_ctx);
	vh->tls.ssl_client_ctx = NULL;

	return 1;
}
#endif

#if defined(LWS_WITH_SERVER)
/*
 * Offer the vhost's alpn list on a server session, from the wire-format
 * alpn_ctx lws_context_init_alpn() made for it
 */
static void
lws_gnutls_server_alpn(gnutls_session_t session, struct lws_vhost *vh,
		       unsigned int flags)
{
	unsigned int i = 0, p = 0;
	gnutls_datum_t alpn[4];

	if (!vh->tls.alpn_ctx.len)
		return;

	while (p < vh->tls.alpn_ctx.len && i < LWS_ARRAY_SIZE(alpn)) {
		alpn[i].data = &vh->tls.alpn_ctx.data[p + 1];
		alpn[i].size = vh->tls.alpn_ctx.data[p];
		p += alpn[i].size + 1;
		i++;
	}

	gnutls_alpn_set_protocols(session, alpn, i, flags);
}

static int
lws_gnutls_server_name_cb(gnutls_session_t session)
{
	struct lws *wsi = (struct lws *)gnutls_session_get_ptr(session);
	struct lws_tls_ctx_ref *ref;
	struct lws_vhost *vhost;
	char servername[256];
	size_t len = sizeof(servername) - 1;
	unsigned int type;

	if (!wsi)
		return 0;

	if (gnutls_server_name_get(session, servername, &len, &type, 0) < 0) {
		lwsl_info("SNI: Unknown ServerName\n");
		return 0;
	}
	servername[len] = '\0';

	/*
	 * The selection, the ctx ref handover and the bind change state other
	 * threads can be changing: another service thread, or, when the
	 * accept was handed to an async worker, the service thread
	 */
	lws_context_lock(wsi->a.context, __func__); /* ------------- cx { */

	vhost = lws_select_vhost_sni(wsi->a.vhost, servername);
	if (!vhost) {
		lws_context_unlock(wsi->a.context); /* } cx ------------- */

		/*
		 * He named something that is not served on this listener, and
		 * no vhost there is the nominated sni-fallback.  Refuse him
		 * rather than let him pick an arbitrary vhost's certificate
		 * and client-certificate policy with an unknown name.
		 *
		 * gnutls does not send an alert of its own when this hook
		 * fails, it leaves that to the application... so send the
		 * fatal unrecognized_name here before aborting.
		 */

		lws_tls_server_sni_refused(wsi->a.vhost->listen_port, servername);

		gnutls_alert_send(session, GNUTLS_AL_FATAL,
				  GNUTLS_A_UNRECOGNIZED_NAME);

		return GNUTLS_E_UNRECOGNIZED_NAME;
	}

	lwsl_info("SNI: Found: %s:%d\n", servername, wsi->a.vhost->listen_port);

	if (!vhost->tls.ssl_ctx) {
		lwsl_info("SNI: %s has no tls ctx yet\n", servername);
		goto bail;
	}

	if (vhost->being_destroyed) {
		lwsl_info("SNI: %s is being destroyed\n", servername);
		goto bail;
	}

	/*
	 * gnutls_credentials_set() does not take a reference on the creds the
	 * way SSL_set_SSL_CTX() does on the SSL_CTX, so the session would
	 * outlive them if the SNI-selected vhost is destroyed under us.  Take
	 * the ctx reference over to the vhost we are adopting, and only swap
	 * the credential if we could get one
	 */

	ref = lws_tls_ctx_ref_get(vhost);
	if (!ref) {
		lwsl_info("SNI: %s has no ctx ref\n", servername);
		goto bail;
	}

	if (wsi->io->tls.ctx_ref)
		lws_tls_ctx_ref_unref(wsi->io->tls.ctx_ref);
	wsi->io->tls.ctx_ref = ref;

	/* select the credentials from the selected vhost for this session */
	gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, ref->ctx->creds);

	/*
	 * The "request a client certificate" state we applied at session
	 * creation time followed the LISTENING vhost's options: reapply it
	 * for the vhost the SNI name actually selected, or a cert-requiring
	 * vhost served through a shared listener never asks for one
	 */
	if (lws_check_opt(vhost->options,
			  LWS_SERVER_OPTION_REQUIRE_VALID_OPENSSL_CLIENT_CERT))
		gnutls_certificate_server_set_request(session,
			lws_check_opt(vhost->options,
				      LWS_SERVER_OPTION_PEER_CERT_NOT_REQUIRED) ?
				GNUTLS_CERT_REQUEST : GNUTLS_CERT_REQUIRE);

	/*
	 * ...and its alpn list, or a vhost that keeps, eg, h2 off itself by
	 * its alpn, gets it negotiated by anyone naming it on a listener whose
	 * vhost allows it.  quic sessions keep their h3-only list.
	 */
#if defined(LWS_ROLE_QUIC)
	if (wsi->role_ops != &role_ops_quic)
#endif
		lws_gnutls_server_alpn(session, vhost, 0);

	/* And update wsi's bound vhost! */
	lws_tls_sni_bind(vhost, wsi);

bail:
	lws_context_unlock(wsi->a.context); /* } cx ------------- */

	return 0;
}

// static void my_gnutls_log(int level, const char *msg) {
//     fprintf(stderr, "GNUTLS_LOG[%d]: %s", level, msg);
//     fflush(stderr);
// }

int
lws_tls_server_new_nonblocking(struct lws *wsi, lws_sockfd_type accept_fd)
{
	gnutls_session_t session;
	/* lws' sockets never block, nor may gnutls on them (C-664) */
	unsigned int flags = GNUTLS_SERVER | GNUTLS_NONBLOCK;
#if GNUTLS_VERSION_NUMBER >= 0x030605
	size_t max_early = wsi->a.context->quic_0rtt_max_size ?
				wsi->a.context->quic_0rtt_max_size :
				LWS_GNUTLS_MAX_EARLY_DATA_DEFAULT;
#endif

	if (!wsi->a.vhost) {
		lwsl_err("%s: NULL vhost\n", __func__);
		return 1;
	}

#if GNUTLS_VERSION_NUMBER >= 0x030605
	/*
	 * Early data is served before the handshake completes, ie, before
	 * anything about the client certificate is known: a vhost that asks
	 * for one does not take it (quic drops its 0-RTT packets there too)
	 */
        if ((wsi->a.vhost->options & LWS_SERVER_OPTION_ALLOW_EARLY_DATA) &&
	    !lws_check_opt(wsi->a.vhost->options,
			   LWS_SERVER_OPTION_REQUIRE_VALID_OPENSSL_CLIENT_CERT)) {
#if defined(LWS_ROLE_QUIC)
		if (wsi->role_ops == &role_ops_quic) {
			/*
			 * QUIC has no EndOfEarlyData, so gnutls must be told
			 * not to wait for it.  Before 3.8.4, a server that
			 * accepted early data under GNUTLS_NO_END_OF_EARLY_DATA
			 * then freed an uninitialized stack buffer in
			 * _gnutls13_recv_end_of_early_data() (gnutls f979aa3d):
			 * there we take no 0-RTT.  Our tickets then carry no
			 * early_data, and any 0-RTT a client sends anyway is
			 * refused, its request coming again in 1-RTT
			 */
#if GNUTLS_VERSION_NUMBER >= 0x030804
			flags |= GNUTLS_ENABLE_EARLY_DATA |
				 GNUTLS_NO_END_OF_EARLY_DATA;
			max_early = LWS_GNUTLS_MAX_EARLY_DATA_QUIC;
#endif
		} else
#endif
			flags |= GNUTLS_ENABLE_EARLY_DATA;

		if (flags & GNUTLS_ENABLE_EARLY_DATA)
			lwsl_notice("gnutls_init: enabling server 0-RTT/early data\n");
        }
#endif
	if (gnutls_init(&session, flags) < 0)
		return 1;
	// gnutls_global_set_log_level(99);
	// gnutls_global_set_log_function(my_gnutls_log);
	if (0)
		return 1;

#if GNUTLS_VERSION_NUMBER >= 0x030605
        if (flags & GNUTLS_ENABLE_EARLY_DATA) {
		/*
		 * On tcp, whatever we advertise here, the peer may send
		 * before the handshake completed and gnutls has to buffer...
		 * an unconfigured 0xFFFFFFFF is an invitation to make us hold
		 * 4GB for an unauthenticated connection.  On quic it must be
		 * exactly that (C-668), see LWS_GNUTLS_MAX_EARLY_DATA_QUIC.
		 */
                gnutls_record_set_max_early_data_size(session, max_early);
                if (wsi->a.vhost->tls.anti_replay)
                        gnutls_anti_replay_enable(session, (gnutls_anti_replay_t)wsi->a.vhost->tls.anti_replay);
        }
#endif

       // gnutls_global_set_log_level(99);
       // gnutls_global_set_log_function(my_gnutls_log);

	/*
	 * only adopt the session onto the wsi once we know we are keeping it:
	 * the caller closes the wsi on our failure return, and lws_ssl_close()
	 * would then deinit an already-deinited session
	 */

	wsi->io->tls.ctx_ref = lws_tls_ctx_ref_get(wsi->a.vhost);
	if (!wsi->io->tls.ctx_ref && (!wsi->a.vhost->tls.ssl_ctx)) {
		lwsl_err("%s: No server SSL context on vhost\n", __func__);
		gnutls_deinit(session);
		return 1;
	}

	wsi->io->tls.ssl = (lws_tls_conn *)session;
	gnutls_priority_set(session, wsi->io->tls.ctx_ref ? wsi->io->tls.ctx_ref->ctx->priority : wsi->a.vhost->tls.ssl_ctx->priority);
	gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, wsi->io->tls.ctx_ref ? wsi->io->tls.ctx_ref->ctx->creds : wsi->a.vhost->tls.ssl_ctx->creds);

	/*
	 * GnuTLS keeps the "request a client certificate" state on the
	 * session, not the credentials, so it must be applied here
	 * per-connection, mirroring what SSL_CTX_set_verify() does for the
	 * openssl backend.  Presented certs are verified by gnutls against
	 * the vhost credential trust store
	 */
	if (lws_check_opt(wsi->a.vhost->options,
			  LWS_SERVER_OPTION_REQUIRE_VALID_OPENSSL_CLIENT_CERT))
		gnutls_certificate_server_set_request(session,
			lws_check_opt(wsi->a.vhost->options,
				      LWS_SERVER_OPTION_PEER_CERT_NOT_REQUIRED) ?
				GNUTLS_CERT_REQUEST : GNUTLS_CERT_REQUIRE);

	gnutls_transport_set_int((gnutls_session_t)wsi->io->tls.ssl, (int)accept_fd);

	gnutls_session_set_ptr(session, wsi);

#if defined(LWS_WITH_TLS_KEYLOG) && \
    defined(LWS_WITH_TLS) && (defined(LWS_WITH_CLIENT) || defined(LWS_WITH_SERVER))
	gnutls_session_set_keylog_function(session, lws_gnutls_keylog_cb);
#endif

	gnutls_handshake_set_post_client_hello_function(session, lws_gnutls_server_name_cb);

	/*
	 * A quic session's list is set once, by lws_tls_quic_init(): gnutls
	 * appends to a session's list rather than replacing it
	 */
#if defined(LWS_ROLE_QUIC)
	if (wsi->role_ops != &role_ops_quic)
#endif
		lws_gnutls_server_alpn(session, wsi->a.vhost, 0);

	return 0;
}
#endif

#if defined(LWS_WITH_CLIENT)
int
lws_gnutls_client_hostname(struct lws *wsi, char *buf, size_t len)
{
	const char *from = lws_wsi_client_stash_item(wsi, CIS_HOST,
						     _WSI_TOKEN_CLIENT_HOST);

	if (!from)
		from = wsi->cli_hostname_copy;

	/* lws_client_create_tls() refused a name too long for us */
	if (!from || !*from || strlen(from) >= len)
		return 1;

	lws_strncpy(buf, from, len);

	/*
	 * remove any :port part on the hostname... necessary for network
	 * connection but typical certificates do not contain it
	 */
	lws_tls_client_strip_port(buf);

	return !buf[0];
}

#if defined(LWS_SSL_CLIENT_DEFER_OS_CA_CERTS)
/*
 * The creds get the OS trust store before the first client session verifies
 * with them: its connection loads it as it starts, before it connects, since
 * that can take over a second.
 */

void
lws_tls_client_vhost_os_trust(struct lws_vhost *vh)
{
	int n = 0;

	lws_context_lock(vh->context, __func__); /* ------------- cx { */

	if (vh->tls.ssl_client_ctx &&
	    vh->tls.ssl_client_ctx->system_trust_pending) {
		/* nothing can have verified with the creds before this */
		vh->tls.ssl_client_ctx->system_trust_pending = 0;
		n = gnutls_certificate_set_x509_system_trust(
					vh->tls.ssl_client_ctx->creds);
	}

	lws_context_unlock(vh->context); /* } cx ------------- */

	if (n < 0)
		lwsl_vhost_warn(vh, "unable to load OS trust store: %s",
				gnutls_strerror(n));
}
#endif

int
lws_ssl_client_bio_create(struct lws *wsi)
{
	char hostname[LWS_TLS_CLIENT_HOSTNAME_LEN], alpn_filtered[64];
	const char *alpn_comma;
	gnutls_session_t session;

	if (lws_gnutls_client_hostname(wsi, hostname, sizeof(hostname))) {
		lwsl_err("%s: Unable to get hostname\n", __func__);

		return -1;
	}

	/*
	 * lws' sockets never block, and gnutls must not either: without
	 * GNUTLS_NONBLOCK, eg, gnutls_session_get_data2() on a TLS 1.3
	 * session with no ticket yet sits in poll() on the socket for one, on
	 * the service thread (C-664)
	 */
	unsigned int flags = GNUTLS_CLIENT | GNUTLS_NONBLOCK;
#if GNUTLS_VERSION_NUMBER >= 0x030605
	if (wsi->flags & LCCSCF_ALLOW_EARLY_DATA) {
		flags |= GNUTLS_ENABLE_EARLY_DATA;
#if defined(LWS_ROLE_QUIC) && GNUTLS_VERSION_NUMBER >= 0x030702
		extern const struct lws_role_ops role_ops_quic;
		if (wsi->role_ops == &role_ops_quic) {
			flags |= GNUTLS_NO_END_OF_EARLY_DATA;
			lwsl_notice("gnutls_init: enabling client 0-RTT with GNUTLS_NO_END_OF_EARLY_DATA\n");
		} else
#endif
		lwsl_notice("gnutls_init: enabling client 0-RTT/early data\n");
	}
#endif
	if (gnutls_init(&session, flags) < 0)
		return 1;
	// gnutls_global_set_log_level(99);
	// gnutls_global_set_log_function(my_gnutls_log);
	if (0)
		return 1;

	if (!wsi->a.vhost->tls.ssl_client_ctx) {
		struct lws_vhost *vh = wsi->a.vhost;
		const char *ca_filepath, *cert_filepath, *key_filepath;

		/*
		 * The vhost was created without
		 * LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT (or with
		 * ADOPT_APPLY_LISTEN_ACCEPT_CONFIG), so lws_context_init_
		 * client_ssl() never made the client ctx.  Make it here from
		 * what the vhost actually stored, so a pinned CA, a client
		 * cert pair given by file or in memory and the configured
		 * cipher list are applied... creating it from nothing would
		 * silently downgrade the vhost's client TLS policy to "trust
		 * every public root"
		 *
		 * We follow the same precedence as
		 * lws_context_init_client_ssl(): the client_ssl_* members win
		 * over the generic ssl_* ones
		 */

		ca_filepath = vh->tls.cfg_client_ssl_ca_filepath ?
				vh->tls.cfg_client_ssl_ca_filepath :
				vh->tls.cfg_ssl_ca_filepath;
		cert_filepath = vh->tls.cfg_client_ssl_cert_filepath;
		key_filepath = vh->tls.cfg_client_ssl_private_key_filepath;

		if (vh->tls.ssl_ctx && !vh->tls.cfg_client_ssl_ca_filepath &&
		    !cert_filepath && !key_filepath)
			/*
			 * ...the same compat rule lws_context_init_client_ssl()
			 * applies: a vhost that also has a server ctx is not
			 * asking for its server CA to become the client trust
			 * store.  For the same reason, the server cert + key
			 * are never offered as the client identity
			 */
			ca_filepath = NULL;

		if (lws_tls_client_create_vhost_context(vh, NULL,
				vh->tls.cfg_tls_client_cipher_list ?
					vh->tls.cfg_tls_client_cipher_list :
					vh->tls.cfg_ssl_cipher_list,
				ca_filepath,
				vh->tls.cfg_client_ssl_ca_mem,
				vh->tls.cfg_client_ssl_ca_mem_len,
				cert_filepath,
				vh->tls.cfg_client_ssl_cert_mem,
				vh->tls.cfg_client_ssl_cert_mem_len,
				key_filepath,
				vh->tls.cfg_client_ssl_key_mem,
				vh->tls.cfg_client_ssl_key_mem_len) ||
		    !vh->tls.ssl_client_ctx) {
			lwsl_err("%s: No client SSL context on vhost %s\n",
				 __func__, vh->name);
			gnutls_deinit(session);
			return -1;
		}
	}

	wsi->io->tls.ssl = (lws_tls_conn *)session;

	/* usually loaded already, as the connection started */
	lws_tls_client_vhost_os_trust(wsi->a.vhost);

	gnutls_priority_set(session, wsi->a.vhost->tls.ssl_client_ctx->priority);
	gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, wsi->a.vhost->tls.ssl_client_ctx->creds);

	lwsl_notice("%s: vh %s: client session, ctx has cert %d\n", __func__,
		    wsi->a.vhost->name,
		    wsi->a.vhost->tls.ssl_client_ctx->has_client_cert);

	gnutls_transport_set_int(session, (int)wsi->io->desc.sockfd);

	/*
	 * RFC 6066 3: SNI carries only hostnames, "literal IPv4 and IPv6
	 * addresses are not permitted"... gnutls does not filter it for us
	 * and a gnutls server rejects the handshake if it sees one
	 */
	if (!lws_tls_client_host_is_literal(hostname))
		gnutls_server_name_set(session, GNUTLS_NAME_DNS, hostname,
				       strlen(hostname));
	gnutls_session_set_ptr(session, wsi);

#if defined(LWS_WITH_TLS_KEYLOG) && \
    defined(LWS_WITH_TLS) && (defined(LWS_WITH_CLIENT) || defined(LWS_WITH_SERVER))
	gnutls_session_set_keylog_function(session, lws_gnutls_keylog_cb);
#endif

#if defined(LWS_WITH_TLS_SESSIONS)
	lws_tls_reuse_session(wsi);
#endif

	alpn_comma = wsi->alpn[0] ? wsi->alpn : NULL;
	if (lws_tls_client_alpn_transport(wsi, &alpn_comma, alpn_filtered,
					  sizeof(alpn_filtered)))
		return -1;

	if (alpn_comma) {
		gnutls_datum_t alpn[4];
		unsigned int i = 0;
		char *p = alpn_filtered;
		char *end = p + strlen(p);

		while (p < end && i < 4) {
			char *comma = strchr(p, ',');
			alpn[i].data = (uint8_t *)p;
			if (comma) {
				alpn[i].size = (unsigned int)lws_ptr_diff_size_t(comma, p);
				p = comma + 1;
			} else {
				alpn[i].size = (unsigned int)lws_ptr_diff_size_t(end, p);
				p = end;
			}
			i++;
		}
		gnutls_alpn_set_protocols(session, alpn, i, 0);
	} else {
		/* the vhost's list, the part of it this transport carries */
#if defined(LWS_ROLE_QUIC)
		int quic = wsi->role_ops == &role_ops_quic;
		const uint8_t *d = quic ? wsi->a.vhost->tls.alpn_ctx.data_quic :
					  wsi->a.vhost->tls.alpn_ctx.data;
		unsigned int len = quic ? wsi->a.vhost->tls.alpn_ctx.len_quic :
					  wsi->a.vhost->tls.alpn_ctx.len;
#else
		const uint8_t *d = wsi->a.vhost->tls.alpn_ctx.data;
		unsigned int len = wsi->a.vhost->tls.alpn_ctx.len;
#endif
		gnutls_datum_t alpn[4];
		unsigned int i = 0, p = 0;

		while (p < len && i < 4) {
			alpn[i].data = (uint8_t *)&d[p + 1];
			alpn[i].size = d[p];
			p += alpn[i].size + 1;
			i++;
		}
		if (i)
			gnutls_alpn_set_protocols(session, alpn, i, 0);
	}

	return 0;
}
#endif

void
lws_ssl_SSL_CTX_destroy(struct lws_vhost *vhost)
{
#if defined(LWS_WITH_SERVER) && GNUTLS_VERSION_NUMBER >= 0x030605
        if (vhost->tls.anti_replay) {
                lws_dll2_owner_t *owner = (lws_dll2_owner_t *)vhost->tls.anti_replay_owner;
                if (owner) {
                        lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1, lws_dll2_get_head(owner)) {
                                lws_dll2_remove(d);
                                lws_free(lws_container_of(d, struct lws_gnutls_ar_entry, list));
                        } lws_end_foreach_dll_safe(d, d1);
                        lws_free(owner);
                }
                gnutls_anti_replay_deinit((gnutls_anti_replay_t)vhost->tls.anti_replay);
                vhost->tls.anti_replay = NULL;
                vhost->tls.anti_replay_owner = NULL;
        }
#endif
	if (vhost->tls.ssl_ctx) {
		lws_tls_vhost_backend_free_ctx(vhost->tls.ssl_ctx);
		vhost->tls.ssl_ctx = NULL;
	}
#if defined(LWS_WITH_CLIENT)
	if (vhost->tls.ssl_client_ctx) {
		gnutls_certificate_free_credentials(vhost->tls.ssl_client_ctx->creds);
		gnutls_priority_deinit(vhost->tls.ssl_client_ctx->priority);
		lws_free(vhost->tls.ssl_client_ctx);
		vhost->tls.ssl_client_ctx = NULL;
	}
#endif
}

lws_tls_ctx *
lws_tls_ctx_from_wsi(struct lws *wsi)
{
	if (!wsi)
		return NULL;

	/*
	 * The ctx this connection actually handshaked under, which after SNI
	 * or a cert rotation is not necessarily the currently bound vhost's
	 * active one... lws_tls_server_accept_completed() (C-409) uses this to
	 * find the owning vhost, so answering with wsi->a.vhost's ctx made
	 * that a tautology
	 */

	if (wsi->io->tls.ctx_ref)
		return wsi->io->tls.ctx_ref->ctx;

	if (!wsi->a.vhost)
		return NULL;

	return wsi->a.vhost->tls.ssl_ctx;
}

void
lws_ssl_context_destroy(struct lws_context *context)
{
	/* Global init already handled by global_deinit */
}



#if defined(LWS_WITH_CLIENT)
int
lws_tls_client_vhost_extra_cert_mem(struct lws_vhost *vh, const uint8_t *der, size_t len)
{
	gnutls_datum_t mem;

	if (!vh->tls.ssl_client_ctx || !vh->tls.ssl_client_ctx->creds)
		return -1;

	mem.data = (uint8_t *)der;
	mem.size = (unsigned int)len;

	if (gnutls_certificate_set_x509_trust_mem(vh->tls.ssl_client_ctx->creds,
						  &mem, GNUTLS_X509_FMT_DER) < 0) {
		lwsl_err("%s: Failed to load extra client cert\n", __func__);
		return -1;
	}

	return 0;
}
#endif

int
lws_tls_vhost_cert_info(struct lws_vhost *vhost, enum lws_tls_cert_info type,
		       union lws_tls_cert_info_results *buf, size_t len)
{
	gnutls_x509_crt_t *crt_list;
	unsigned int crt_list_size = 0, n;
	int ret = -1;
	time_t t;

	if (!vhost->tls.ssl_ctx || !vhost->tls.ssl_ctx->creds)
		return -1;

	/* zero len means the union's own 64-byte name field, as elsewhere */
	if (!len)
		len = sizeof(buf->ns.name);

	/*
	 * Get the certificates explicitly configured on this server.  Since
	 * GnuTLS 3.4 the list is a fresh array of copies that we own: each
	 * has to be deinitialized and the array freed, on every exit.
	 */
	if (gnutls_certificate_get_x509_crt(vhost->tls.ssl_ctx->creds, 0, &crt_list, &crt_list_size) < 0 || crt_list_size == 0)
		return -1;

	switch (type) {
	case LWS_TLS_CERT_INFO_VALIDITY_TO:
		t = gnutls_x509_crt_get_expiration_time(crt_list[0]);
		if (t == (time_t)-1)
			break;
		buf->time = t;
		ret = 0;
		break;

	case LWS_TLS_CERT_INFO_VALIDITY_FROM:
		t = gnutls_x509_crt_get_activation_time(crt_list[0]);
		if (t == (time_t)-1)
			break;
		buf->time = t;
		ret = 0;
		break;

	case LWS_TLS_CERT_INFO_ISSUER_NAME:
		if (gnutls_x509_crt_get_issuer_dn(crt_list[0], buf->ns.name, &len) < 0)
			break;
		buf->ns.len = (int)len;
		ret = 0;
		break;

	case LWS_TLS_CERT_INFO_COMMON_NAME:
		/*
		 * the CN component only, the same as the peer-side accessor
		 * below: the whole subject DN would give consumers
		 * "CN=foo.com" where they expect "foo.com"
		 */
		if (gnutls_x509_crt_get_dn_by_oid(crt_list[0],
						  GNUTLS_OID_X520_COMMON_NAME,
						  0, 0, buf->ns.name, &len) < 0)
			break;
		buf->ns.len = (int)len;
		ret = 0;
		break;

	case LWS_TLS_CERT_INFO_DER_RAW:
		/* We don't have direct access to DER raw via this accessor cleanly here. */
		break;

	case LWS_TLS_CERT_INFO_AUTHORITY_KEY_ID:
	case LWS_TLS_CERT_INFO_AUTHORITY_KEY_ID_ISSUER:
	case LWS_TLS_CERT_INFO_AUTHORITY_KEY_ID_SERIAL:
		/* Not fully mapped to generic lws_tls_cert_info type yet */
		break;

	default:
		break;
	}

	for (n = 0; n < crt_list_size; n++)
		gnutls_x509_crt_deinit(crt_list[n]);
	gnutls_free(crt_list);

	return ret;
}

#if defined(LWS_WITH_SERVER)
int
lws_tls_server_certs_load(struct lws_vhost *vhost, struct lws *wsi,
			  const char *cert, const char *private_key,
			  const char *mem_cert, size_t len_mem_cert,
			  const char *mem_privkey, size_t mem_privkey_len)
{
	int n;

	if (mem_cert && mem_privkey) {
		n = lws_gnutls_set_x509_key_mem(vhost->context,
						vhost->tls.ssl_ctx->creds,
						mem_cert, len_mem_cert,
						mem_privkey, mem_privkey_len);
	} else if (cert && private_key) {
		lwsl_notice("%s: loading cert %s, key %s\n", __func__, cert, private_key);
		n = gnutls_certificate_set_x509_key_file(vhost->tls.ssl_ctx->creds,
							cert, private_key,
							GNUTLS_X509_FMT_PEM);
	} else {
		return 1;
	}

	if (n < 0) {
		lwsl_err("Failed to load server certs: %s\n", gnutls_strerror(n));
		return 1;
	}

	return 0;
}

int
lws_tls_server_client_cert_verify_config(struct lws_vhost *vh)
{
	/*
	 * GnuTLS keeps the "request a client certificate" state on the
	 * session rather than the credential context, so it is applied per-
	 * connection in lws_tls_server_new_nonblocking() based on the vhost
	 * options; nothing to do at vhost ctx creation time
	 */
	return 0;
}
#endif

int
lws_tls_peer_cert_info(struct lws *wsi, enum lws_tls_cert_info type,
		       union lws_tls_cert_info_results *buf, size_t len)
{
	const gnutls_datum_t *cert_list;
	unsigned int cert_list_size = 0;
	gnutls_x509_crt_t crt;
	time_t t;
	int ret = -1;

	/* the tls session lives on the network wsi, as for the other backends */
	wsi = lws_get_network_wsi(wsi);

	if (!wsi->io->tls.ssl)
		return -1;

	/*
	 * Same contract as the other backends: a zero len means the caller is
	 * using the union's own 64-byte name field.  Handing gnutls a zero
	 * buffer size makes every DN query fail with SHORT_MEMORY_BUFFER
	 */
	if (!len)
		len = sizeof(buf->ns.name);

	cert_list = gnutls_certificate_get_peers((gnutls_session_t)wsi->io->tls.ssl, &cert_list_size);
	if (!cert_list || cert_list_size == 0)
		return -1;

	if (gnutls_x509_crt_init(&crt) < 0)
		return -1;

	if (gnutls_x509_crt_import(crt, &cert_list[0], GNUTLS_X509_FMT_DER) < 0)
		goto bail;

	switch (type) {
	case LWS_TLS_CERT_INFO_VERIFIED:
	{
		unsigned int status = 0;

		/*
		 * gnutls has no "the verify result from the handshake"
		 * accessor, the peer chain is verified on demand... a vhost
		 * with PEER_CERT_NOT_REQUIRED accepts a cert that did not
		 * verify, so the app has to be able to find that out
		 */

		buf->verified = !gnutls_certificate_verify_peers2(
					(gnutls_session_t)wsi->io->tls.ssl,
					&status) && !status;
		ret = 0;
		break;
	}

	case LWS_TLS_CERT_INFO_VALIDITY_TO:
		t = gnutls_x509_crt_get_expiration_time(crt);
		if (t == (time_t)-1)
			goto bail;
		buf->time = t;
		ret = 0;
		break;

	case LWS_TLS_CERT_INFO_VALIDITY_FROM:
		t = gnutls_x509_crt_get_activation_time(crt);
		if (t == (time_t)-1)
			goto bail;
		buf->time = t;
		ret = 0;
		break;

	case LWS_TLS_CERT_INFO_ISSUER_NAME:
		if (gnutls_x509_crt_get_issuer_dn(crt, buf->ns.name, &len) < 0)
			goto bail;
		buf->ns.len = (int)len;
		ret = 0;
		break;

	case LWS_TLS_CERT_INFO_COMMON_NAME:
		/*
		 * the CN component only: rendering the whole subject DN here
		 * would give consumers "CN=foo.com" when they expect "foo.com"
		 */
		if (gnutls_x509_crt_get_dn_by_oid(crt, GNUTLS_OID_X520_COMMON_NAME,
						  0, 0, buf->ns.name, &len) < 0)
			goto bail;
		buf->ns.len = (int)len;
		ret = 0;
		break;

	case LWS_TLS_CERT_INFO_DER_RAW:
		/* the peer's cert as it sent it, already DER */
		buf->ns.len = (int)cert_list[0].size;
		if (len < cert_list[0].size)
			goto bail;
		memcpy(buf->ns.name, cert_list[0].data, cert_list[0].size);
		ret = 0;
		break;

	case LWS_TLS_CERT_INFO_DER_SPKI:
	{
		gnutls_pubkey_t pubkey;
		gnutls_datum_t der;

		if (gnutls_pubkey_init(&pubkey) < 0)
			goto bail;
		if (gnutls_pubkey_import_x509(pubkey, crt, 0) < 0 ||
		    gnutls_pubkey_export2(pubkey, GNUTLS_X509_FMT_DER, &der) < 0) {
			gnutls_pubkey_deinit(pubkey);
			goto bail;
		}
		gnutls_pubkey_deinit(pubkey);

		buf->ns.len = (int)der.size;
		if (len >= der.size) {
			memcpy(buf->ns.name, der.data, der.size);
			ret = 0;
		}
		gnutls_free(der.data);
		break;
	}

	default:
		break;
	}

bail:
	gnutls_x509_crt_deinit(crt);
	return ret;
}

int
lws_tls_session_is_reused(struct lws *wsi)
{
	if (!wsi->io->tls.ssl)
		return 0;

	return (int)gnutls_session_is_resumed((gnutls_session_t)wsi->io->tls.ssl);
}

int
lws_tls_backend_conn_info(struct lws *wsi, lws_tls_conn_info_t *ci)
{
	gnutls_session_t s = (gnutls_session_t)wsi->io->tls.ssl;
	const char *p;

	p = gnutls_protocol_get_name(gnutls_protocol_get_version(s));
	if (p)
		lws_strncpy(ci->version, p, sizeof(ci->version));

#if GNUTLS_VERSION_NUMBER >= 0x030703
	/* the IANA name of the whole suite */
	p = gnutls_ciphersuite_get(s);
#else
	p = gnutls_cipher_get_name(gnutls_cipher_get(s));
#endif
	if (p)
		lws_strncpy(ci->cipher, p, sizeof(ci->cipher));

	p = gnutls_group_get_name(gnutls_group_get(s));
	if (p)
		lws_strncpy(ci->group, p, sizeof(ci->group));

	return 0;
}

#if !defined(LWS_WITH_TLS_SESSIONS)
int
lws_tls_session_dump_save(struct lws_vhost *vh, const char *host, uint16_t port,
			   lws_tls_sess_cb_t cb_save, void *opq)
{
	return -1;
}

int
lws_tls_session_dump_load(struct lws_vhost *vh, const char *host, uint16_t port,
			   lws_tls_sess_cb_t cb_load, void *opq)
{
	return -1;
}

int
lws_tls_session_dump_save_flags(struct lws_vhost *vh, const char *host,
				uint16_t port, unsigned int flags,
				lws_tls_sess_cb_t cb_save, void *opq)
{
	return -1;
}

int
lws_tls_session_dump_load_flags(struct lws_vhost *vh, const char *host,
				uint16_t port, unsigned int flags,
				lws_tls_sess_cb_t cb_load, void *opq)
{
	return -1;
}
#endif




#endif
