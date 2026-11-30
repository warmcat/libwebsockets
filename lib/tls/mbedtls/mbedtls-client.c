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

const char *mbedtls_client_preload_filepath;
#include "private-lib-tls-mbedtls.h"

extern int lws_plat_mbedtls_net_send(void *ctx, const unsigned char *buf, size_t len);
extern int lws_plat_mbedtls_net_recv(void *ctx, unsigned char *buf, size_t len);

#if defined(LWS_HAVE_mbedtls_ssl_set_verify)

#if defined(LWS_WITH_TLS_JIT_TRUST)
/*
 * Collect the SKID and AKID of a cert of the peer's chain into the wsi's
 * kid_chain; if the verification result turns out to be "not trusted", the
 * JIT trust code sorts them into a hierarchy and asks the system for the CA
 * whose SKID the top of the chain names.  None of these certs are trusted
 * by being seen here, even if a misconfigured server sends us its root.
 */

static void
lws_mbedtls_client_collect_kids(struct lws *wsi, mbedtls_x509_crt *x509)
{
	lws_tls_kid_chain_t *ch = &wsi->io->tls.kid_chain;
	union lws_tls_cert_info_results ci;

	if (ch->count == LWS_ARRAY_SIZE(ch->akid))
		return;

	/*
	 * the len is the usable size of ci.ns.name[]; the backend rejects a
	 * KID that does not fit in it
	 */

	if (!lws_tls_mbedtls_cert_info(x509, LWS_TLS_CERT_INFO_SUBJECT_KEY_ID,
				       &ci, sizeof(ci.ns.name)))
		lws_tls_kid_copy(&ci, &ch->skid[ch->count]);

	if (!lws_tls_mbedtls_cert_info(x509, LWS_TLS_CERT_INFO_AUTHORITY_KEY_ID,
				       &ci, sizeof(ci.ns.name)))
		lws_tls_kid_copy(&ci, &ch->akid[ch->count]);

	ch->count++;
}
#endif

/*
 * mbedtls calls this for each cert in the peer's chain as it verifies it, from
 * the top of the chain down to the server's own cert at depth 0, with what it
 * found wrong with that cert in *flags.
 *
 * The user code is given each one in
 * LWS_CALLBACK_OPENSSL_PERFORM_SERVER_CERT_VERIFICATION, with the flags it may
 * change: the authmode is optional, so it is the flags left here that
 * lws_tls_client_confirm_peer_cert() judges after the handshake.  If the user
 * code returns nonzero, the cert is refused whatever the flags and
 * LCCSCF_ALLOW_* say: mbedtls treats an error from the verify callback as fatal
 * to the handshake even with an optional authmode.
 *
 * QUIC client connections make their tls session through
 * lws_ssl_client_bio_create() too, so they get the same callback.
 */

static int
lws_mbedtls_client_verify_cb(void *opaque, mbedtls_x509_crt *x509, int depth,
			     uint32_t *flags)
{
	struct lws *wsi = (struct lws *)opaque;
	const struct lws_protocols *lp;

#if defined(LWS_WITH_TLS_JIT_TRUST)
	lws_mbedtls_client_collect_kids(wsi, x509);
#endif

	lp = wsi->a.protocol;
	if (!lp)
		lp = &(lws_get_context_protocol(wsi->a.context, 0));

	if (!lp->callback(wsi,
			  LWS_CALLBACK_OPENSSL_PERFORM_SERVER_CERT_VERIFICATION,
			  x509, flags, (size_t)depth))
		return 0;

	lwsl_wsi_notice(wsi, "server cert at depth %d refused by the user "
			"callback", depth);
	lws_strncpy(wsi->io->tls.err_helper, "server cert refused by callback",
		    sizeof(wsi->io->tls.err_helper));
	wsi->io->tls.peer_cert_refused = 1;
	*flags |= MBEDTLS_X509_BADCERT_OTHER;

	return MBEDTLS_ERR_X509_FATAL_ERROR;
}

/*
 * The verify callback's opaque is the wsi it reports for: set it at creation,
 * and again when the conn moves to another wsi (keep-warm hand-off)
 */
void
lws_mbedtls_client_set_verify(struct lws *wsi)
{
	mbedtls_ssl_set_verify(&wsi->io->tls.ssl->ssl,
			       lws_mbedtls_client_verify_cb, wsi);
}
#endif

int ERR_get_error(void)
{
	return 0;
}



int
lws_ssl_client_bio_create(struct lws *wsi)
{
	struct lws_tls_conn *conn;
	char hostname[LWS_TLS_CLIENT_HOSTNAME_LEN];
	char temp_alpn[128], alpn_filtered[128];
	const char *alpn_comma = NULL;

	if (wsi->stash)
		lws_strncpy(hostname, wsi->stash->cis[CIS_HOST], sizeof(hostname));
	else
		if (lws_hdr_copy(wsi, hostname, sizeof(hostname),
				_WSI_TOKEN_CLIENT_HOST) <= 0) {
			lwsl_err("%s: Unable to get hostname\n", __func__);
			return -1;
		}

	/* remove any :port part on the hostname */
	lws_tls_client_strip_port(hostname);

	conn = lws_zalloc(sizeof(*conn), "mbedtls client conn");
	if (!conn) {
		lwsl_info("%s: conn alloc failed\n", __func__);
		return -1;
	}

	wsi->io->tls.ssl = (lws_tls_conn *)conn;
	conn->wsi = wsi;
	conn->ctx = wsi->a.vhost->tls.ssl_client_ctx;
	if (!conn->ctx) {
		lwsl_err("%s: vhost has no client tls ctx\n", __func__);
		lws_free(conn);
		wsi->io->tls.ssl = NULL;

		return -1;
	}

	mbedtls_ssl_init(&conn->ssl);
#if defined(MBEDTLS_NET_C)
	mbedtls_net_init(&conn->net);
#else
	/* it's what mbedtls_net_init() does, which needs NET_C (bsd sockets) */
	conn->net.fd = -1;
#endif

	/*
	 * Offer only the ALPN the connection asked for: its client connect
	 * info's (as the openssl, openhitls and bearssl backends also do), or
	 * its ALPN header.  The vhost or context default list names every
	 * role in the build: offered by a raw or STARTTLS client (eg,
	 * lws_smtpc), which asks for none, it let the server pick "h2" and
	 * have lws set up h2 state on a connection that stays raw.
	 */

	if (wsi->role_ops && !strcmp(wsi->role_ops->name, "quic")) {
		/*
		 * QUIC only carries QUIC-mapped ALPNs (h3 family).  The
		 * stash / vhost lists are the TCP ALPNs (eg, "h2,http/1.1"):
		 * offering those on QUIC can get "h2" negotiated on top of
		 * the UDP transport, where the h2 role can never make
		 * progress.  For the alt-svc QUIC race, connect2 puts the
		 * h3-only list in wsi->alpn (the TCP fallback restores the
		 * original from there); native h3 streams also carry their
		 * ALPN in wsi->alpn.
		 */
		alpn_comma = wsi->alpn[0] ? wsi->alpn : "h3";
	} else
	if (wsi->stash) {
		alpn_comma = wsi->stash->cis[CIS_ALPN];
	} else {
		if (lws_hdr_copy(wsi, temp_alpn, sizeof(temp_alpn),
				_WSI_TOKEN_CLIENT_ALPN) > 0)
			alpn_comma = temp_alpn;
	}

	if (lws_tls_client_alpn_transport(wsi, &alpn_comma, alpn_filtered,
					  sizeof(alpn_filtered))) {
		mbedtls_ssl_free(&conn->ssl);
		lws_free(conn);
		wsi->io->tls.ssl = NULL;

		return -1;
	}

	if (alpn_comma) {
		lwsl_info("%s: %s: client conn sending ALPN list '%s'\n",
			  __func__, lws_wsi_tag(wsi), alpn_comma);
		/*
		 * this is per-connection, it must not be written into the
		 * vhost-shared client config
		 */
		lws_mbedtls_conn_set_alpn(conn, alpn_comma);
	}

	if (mbedtls_ssl_setup(&conn->ssl, conn->own_conf ? &conn->conf :
							  &conn->ctx->conf)) {
		lwsl_info("%s: mbedtls_ssl_setup failed\n", __func__);
		mbedtls_ssl_free(&conn->ssl);
		lws_free(conn);
		wsi->io->tls.ssl = NULL;
		return -1;
	}

	wsi->io->tls.err_helper[0] = '\0';

#if defined(LWS_HAVE_mbedtls_ssl_set_verify)
	/*
	 * Per-connection verify callback, so the user code can see the peer's
	 * chain, and JIT trust capture its key identifiers; the vhost-shared
	 * conf cannot carry a per-wsi opaque.  Start each connection with an
	 * empty chain.
	 */
#if defined(LWS_WITH_TLS_JIT_TRUST)
	memset(&wsi->io->tls.kid_chain, 0, sizeof(wsi->io->tls.kid_chain));
#endif
	lws_mbedtls_client_set_verify(wsi);
#endif

#if defined(LWS_WITH_TLS_SESSIONS)
	if (!(wsi->a.vhost->options & LWS_SERVER_OPTION_DISABLE_TLS_SESSION_CACHE))
		lws_tls_reuse_session(wsi);
#endif

	/*
	 * mbedtls_ssl_set_hostname() gives both the SNI and the name the
	 * server's cert is checked against.  The SNI tells the server which
	 * of its vhosts we want, so it is sent whether or not the name is
	 * checked, as the other backends do; when it isn't, the cert's name
	 * mismatch is excused afterwards (lws_mbedtls_verify_result()).
	 * RFC 6066 3 forbids a literal address in the SNI, so with nothing to
	 * check, a literal isn't given at all.
	 */

	if (!(wsi->use_ssl & LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK) ||
	    !lws_tls_client_host_is_literal(hostname)) {
		lwsl_info("%s: setting hostname %s\n", __func__, hostname);
		if (mbedtls_ssl_set_hostname(&conn->ssl, hostname))
			return -1;
	}

	conn->net.MBEDTLS_PRIVATE_V30_ONLY(fd) = (int)wsi->io->desc.sockfd;
	mbedtls_ssl_set_bio(&conn->ssl, &conn->net, lws_plat_mbedtls_net_send, lws_plat_mbedtls_net_recv, NULL);

	return 0;
}

#if defined(LWS_WITH_TCP_TLS)
enum lws_ssl_capable_status
lws_tls_client_connect(struct lws *wsi, char *errbuf, size_t elen)
{
	int n, en;

	n = mbedtls_ssl_handshake(&wsi->io->tls.ssl->ssl);

	if (n == 0) {
#if defined(LWS_WITH_TLS_SESSIONS)
		lws_tls_session_new_mbedtls(wsi);
#endif
		lwsl_info("%s: client connect OK\n", __func__);
		return LWS_SSL_CAPABLE_DONE;
	}

	en = (int)LWS_ERRNO;

	if (n == MBEDTLS_ERR_SSL_WANT_READ)
		return LWS_SSL_CAPABLE_MORE_SERVICE_READ;

#if defined(MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
	if (n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
		return LWS_SSL_CAPABLE_MORE_SERVICE_READ;
#endif

	if (n == MBEDTLS_ERR_SSL_WANT_WRITE)
		return LWS_SSL_CAPABLE_MORE_SERVICE_WRITE;

	if (wsi->io->tls.err_helper[0])
		/* we know better than mbedtls' error why it failed */
		lws_snprintf(errbuf, elen, "tls: %s", wsi->io->tls.err_helper);
	else
		lws_snprintf(errbuf, elen, "mbedtls connect err %d %d", n, en);

	return LWS_SSL_CAPABLE_ERROR;
}

int
lws_tls_client_confirm_peer_cert(struct lws *wsi, char *ebuf, size_t ebuf_len)
{
	uint32_t flags;

	if (!wsi->io->tls.ssl)
		return -1;

	flags = lws_mbedtls_verify_result(wsi);
	if (flags == 0)
		return 0;

	/*
	 * "self-signed is OK" is only about chain trust... it must not also
	 * excuse BADCERT_BAD_MD ("signed with a hash the profile rejects",
	 * eg MD5 / SHA-1), which is an independent property.  The openssl
	 * backend maps this flag only to the three self-signed / invalid-CA
	 * errors and never relaxes the signature algorithm check.
	 */

	if (wsi->use_ssl & LCCSCF_ALLOW_SELFSIGNED)
		flags &= ~(uint32_t)MBEDTLS_X509_BADCERT_NOT_TRUSTED;

	if (wsi->use_ssl & LCCSCF_ALLOW_EXPIRED)
		flags &= ~((uint32_t)MBEDTLS_X509_BADCERT_EXPIRED | (uint32_t)MBEDTLS_X509_BADCERT_FUTURE);
	if (wsi->use_ssl & LCCSCF_ALLOW_INSECURE)
		flags = 0;

	if (flags != 0) {
		mbedtls_x509_crt_verify_info(ebuf, ebuf_len, "  ! ", flags);
		lwsl_info("%s: cert problem: %s\n", __func__, ebuf);
#if defined(LWS_WITH_TLS_JIT_TRUST)
		/*
		 * We did not have the CA to validate the chain.  Hand the key
		 * identifiers collected during the handshake to JIT trust,
		 * which asks the system for the CA and, if it gets it, makes
		 * a vhost trusting it for the retry.
		 */
		if (flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED)
			lws_tls_jit_trust_sort_kids(wsi, &wsi->io->tls.kid_chain);
#endif
		return -1;
	}

	return 0;
}
#endif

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
					unsigned int key_mem_len
					)
{
	struct lws_tls_ctx *ctx;
	int n;

#if defined(LWS_WITH_TLS_SESSIONS)
	vh->tls_session_cache_max = info->tls_session_cache_max ?
				    info->tls_session_cache_max : 10;
	lws_tls_session_cache(vh, info->tls_session_timeout);
#endif

	ctx = lws_zalloc(sizeof(*ctx), "mbedtls client ctx");
	if (!ctx)
		return 1;

	vh->tls.ssl_client_ctx = ctx;

	mbedtls_ssl_config_init(&ctx->conf);

	if (mbedtls_ssl_config_defaults(&ctx->conf,
					MBEDTLS_SSL_IS_CLIENT,
					MBEDTLS_SSL_TRANSPORT_STREAM,
					MBEDTLS_SSL_PRESET_DEFAULT)) {
		lwsl_err("mbedtls_ssl_config_defaults failed\n");
		return 1;
	}

	/* TLS 1.2 floor + no peer-initiated renegotiation, see C-406.  The
	 * override is info.ssl_client_options_clear */
	lws_mbedtls_conf_floor(&ctx->conf, info ?
				(long)info->ssl_client_options_clear : 0);

	mbedtls_ssl_conf_authmode(&ctx->conf, MBEDTLS_SSL_VERIFY_OPTIONAL);

	/*
	 * Map the configured cipher list (OpenSSL, IANA or mbedtls spelling)
	 * to mbedtls ciphersuite ids and apply it... an entry that maps to
	 * nothing fails the vhost, rather than leaving the caller believing a
	 * restriction is in force when it is not
	 */

	if (lws_mbedtls_conf_ciphers(ctx, vh->name,
				     info ? info->client_tls_ciphers_iana : NULL,
				     cipher_list,
				     info ? info->client_tls_1_3_plus_cipher_list :
					    NULL))
		return 1;

#if !defined(LWS_HAVE_MBEDTLS_V4)
	mbedtls_ssl_conf_rng(&ctx->conf, lws_gencrypto_mbedtls_rngf, vh->context);
#endif

	if (ca_filepath || mbedtls_client_preload_filepath) {
#if !defined(LWS_PLAT_OPTEE) && defined(MBEDTLS_FS_IO)
		ctx->ca_chain = lws_zalloc(sizeof(*ctx->ca_chain), "ca_chain");
		if (!ctx->ca_chain)
			return 1;
		mbedtls_x509_crt_init(ctx->ca_chain);

		if (ca_filepath) {
			n = mbedtls_x509_crt_parse_file(ctx->ca_chain, ca_filepath);
			if (n != 0) {
				lwsl_err("problem interpreting client ca: %d\n", n);
				return 1;
			}
		}

		if (mbedtls_client_preload_filepath) {
			n = mbedtls_x509_crt_parse_file(ctx->ca_chain, mbedtls_client_preload_filepath);
			if (n != 0) {
				lwsl_err("problem interpreting preload client ca: %d\n", n);
			}
		}
#elif !defined(LWS_PLAT_OPTEE)
		lwsl_err("%s: mbedtls has no MBEDTLS_FS_IO, use the _mem apis\n", __func__);
		return 1;
#endif
		mbedtls_ssl_conf_ca_chain(&ctx->conf, ctx->ca_chain, NULL);
	} else if (ca_mem && ca_mem_len) {
		ctx->ca_chain = lws_zalloc(sizeof(*ctx->ca_chain), "ca_chain");
		if (!ctx->ca_chain)
			return 1;
		mbedtls_x509_crt_init(ctx->ca_chain);
		n = lws_mbedtls_x509_crt_parse_mem(ctx->ca_chain, ca_mem,
						   ca_mem_len);
		if (n != 0) {
			lwsl_err("client CA: x509 parse failed: %d\n", n);
			return 1;
		}
		mbedtls_ssl_conf_ca_chain(&ctx->conf, ctx->ca_chain, NULL);
		lwsl_info("%s: using mem client CA cert %d\n", __func__, ca_mem_len);
	}

	if (cert_filepath || (cert_mem && cert_mem_len)) {
		ctx->chain = lws_zalloc(sizeof(*ctx->chain), "chain");
		ctx->key = lws_zalloc(sizeof(*ctx->key), "key");
		if (!ctx->chain || !ctx->key)
			return 1;

		mbedtls_x509_crt_init(ctx->chain);
		mbedtls_pk_init(ctx->key);

		if (cert_filepath) {
#if !defined(LWS_PLAT_OPTEE) && defined(MBEDTLS_FS_IO)
			n = mbedtls_x509_crt_parse_file(ctx->chain, cert_filepath);
			if (n != 0) {
				lwsl_err("problem %d getting cert '%s'\n", n, cert_filepath);
				return 1;
			}
#elif !defined(LWS_PLAT_OPTEE)
			lwsl_err("%s: mbedtls has no MBEDTLS_FS_IO, use the _mem apis\n", __func__);
			return 1;
#endif
		} else {
			n = lws_mbedtls_x509_crt_parse_mem(ctx->chain, cert_mem,
							   cert_mem_len);
			if (n != 0) {
				lwsl_err("problem interpreting client cert: %d\n", n);
				return 1;
			}
		}

		if (private_key_filepath) {
#if !defined(LWS_PLAT_OPTEE) && defined(MBEDTLS_FS_IO)
#if defined(MBEDTLS_VERSION_NUMBER) && MBEDTLS_VERSION_NUMBER >= 0x03000000 && !defined(LWS_HAVE_MBEDTLS_V4)
			n = mbedtls_pk_parse_keyfile(ctx->key, private_key_filepath, NULL, lws_gencrypto_mbedtls_rngf, vh->context);
#else
			n = mbedtls_pk_parse_keyfile(ctx->key, private_key_filepath, NULL);
#endif
			if (n != 0) {
				lwsl_err("problem %d getting private key '%s'\n", n, private_key_filepath);
				return 1;
			}
#elif !defined(LWS_PLAT_OPTEE)
			lwsl_err("%s: mbedtls has no MBEDTLS_FS_IO, use the _mem apis\n", __func__);
			return 1;
#endif
		} else if (key_mem && key_mem_len) {
			n = lws_mbedtls_pk_parse_key_mem(vh->context, ctx->key,
							 key_mem, key_mem_len);
			if (n != 0) {
				lwsl_err("problem interpreting private key: %d\n", n);
				return 1;
			}
		}

		mbedtls_ssl_conf_own_cert(&ctx->conf, ctx->chain, ctx->key);
	}

	return 0;
}

int
lws_tls_client_vhost_extra_cert_mem(struct lws_vhost *vh,
                const uint8_t *der, size_t der_len)
{
	struct lws_tls_ctx *ctx = vh->tls.ssl_client_ctx;
	int n;

	if (!ctx)
		return 1;

	if (!ctx->ca_chain) {
		ctx->ca_chain = lws_zalloc(sizeof(*ctx->ca_chain), "ca_chain");
		if (!ctx->ca_chain)
			return 1;
		mbedtls_x509_crt_init(ctx->ca_chain);
		mbedtls_ssl_conf_ca_chain(&ctx->conf, ctx->ca_chain, NULL);
	}

	n = mbedtls_x509_crt_parse_der(ctx->ca_chain, der, der_len);
	if (n != 0) {
		lwsl_err("%s: failed: %d\n", __func__, n);
		return 1;
	}

	return 0;
}
