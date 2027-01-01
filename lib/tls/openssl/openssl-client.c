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

#include "lws_config.h"
#ifdef LWS_HAVE_X509_VERIFY_PARAM_set1_host
/* Before glibc 2.10, strnlen required _GNU_SOURCE */
#if !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#endif
#include <string.h>

#include "private-lib-core.h"
#include "private-lib-tls-openssl.h"

/*
 * Care: many openssl apis return 1 for success.  These are translated to the
 * lws convention of 0 for success.
 */

int lws_openssl_describe_cipher(struct lws *wsi);

extern int openssl_websocket_private_data_index,
    openssl_SSL_CTX_private_data_index;

#if !defined(USE_OLD_CYASSL)

#if 0
#if defined(LWS_WITH_TLS_JIT_TRUST)

/*
 * Completion of sync or async JIT trust lookup
 */

int
lws_tls_jit_trust_got_cert_cb(void *got_opaque, const uint8_t *der,
			      size_t der_len)
{
	X509 *x = d2i_X509(NULL, &der, (long)der_len);
	/** !!! this is not safe for async atm */
	struct lws *wsi = (struct lws *)got_opaque;
	X509_STORE *xs;
	int ret = 0;

	if (!x) {
		lwsl_err("%s: failed\n", __func__);
		return 1;
	}

	xs = SSL_CTX_get_cert_store(SSL_get_SSL_CTX(wsi->io->tls.ssl));
	if (xs) {
		if (X509_STORE_add_cert(xs, x) != 1) {
			lwsl_warn("%s: unable to set trusted CA\n", __func__);
			ret = 1;
		} else
			lwsl_notice("%s: added trusted CA to CTX for next time\n",
					__func__);
	} else
		lwsl_warn("%s: couldn't get cert store\n", __func__);

	X509_free(x);

	return ret;
}
#endif
#endif

/*
 * The problem the tls library found with the peer's chain is forgiven
 */

static void
lws_tls_client_verify_forgive(SSL *ssl, X509_STORE_CTX *x509_ctx)
{
	X509_STORE_CTX_set_error(x509_ctx, X509_V_OK);
#if defined(USE_WOLFSSL)
	/*
	 * wolfSSL made the problem its verify result before it asked us, and
	 * leaves it there when we override the problem.  It still records one
	 * it finds after this.
	 */
	SSL_set_verify_result(ssl, X509_V_OK);
#else
	(void)ssl;
#endif
}

#if defined(USE_WOLFSSL)

#if defined(WC_NO_ERR_TRACE)
#define LWS_WOLFSSL_ERR(_e)	WC_NO_ERR_TRACE(_e)
#else
#define LWS_WOLFSSL_ERR(_e)	(_e)
#endif

/*
 * The problem wolfSSL is asking the verify callback about, as OpenSSL would
 * have put it.
 *
 * wolfSSL hands over OpenSSL's X509_V_ERR_ only if it was built with
 * OPENSSL_COMPATIBLE_DEFAULTS, and its own error otherwise.  Either way, it
 * finds no issuer for a self-signed cert it doesn't trust, where OpenSSL says
 * it is self-signed: LCCSCF_ALLOW_SELFSIGNED must forgive that, and not every
 * cert from an issuer we don't know.
 */

static int
lws_tls_wolfssl_verify_error(X509_STORE_CTX *x509_ctx)
{
	int err = X509_STORE_CTX_get_error(x509_ctx);
	X509 *x;

	if (err == LWS_WOLFSSL_ERR(ASN_BEFORE_DATE_E))
		return X509_V_ERR_CERT_NOT_YET_VALID;
	if (err == LWS_WOLFSSL_ERR(ASN_AFTER_DATE_E))
		return X509_V_ERR_CERT_HAS_EXPIRED;
	if (err == LWS_WOLFSSL_ERR(ASN_SELF_SIGNED_E))
		return X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT;
	if (err == LWS_WOLFSSL_ERR(ASN_NO_SIGNER_E))
		err = X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;

	if (err != X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY)
		return err;

	x = X509_STORE_CTX_get_current_cert(x509_ctx);
	if (x && !X509_NAME_cmp(X509_get_subject_name(x),
				X509_get_issuer_name(x)))
		return X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT;

	return err;
}
#endif

static int
OpenSSL_client_verify_callback(int preverify_ok, X509_STORE_CTX *x509_ctx)
{
	SSL *ssl;
	int n, err = 0;
	struct lws *wsi;
	const struct lws_protocols *lp;

	/* keep old behaviour accepting self-signed server certs */
	if (!preverify_ok) {
#if defined(USE_WOLFSSL)
		err = lws_tls_wolfssl_verify_error(x509_ctx);
#else
		err = X509_STORE_CTX_get_error(x509_ctx);
#endif

		if (err != X509_V_OK) {
			ssl = X509_STORE_CTX_get_ex_data(x509_ctx,
					SSL_get_ex_data_X509_STORE_CTX_idx());
			wsi = SSL_get_ex_data(ssl,
					openssl_websocket_private_data_index);
			if (!wsi) {
				lwsl_err("%s: can't get wsi from ssl privdata\n",
					 __func__);

				return 0;
			}

			if ((err == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT ||
			     err == X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN) &&
			     wsi->use_ssl & LCCSCF_ALLOW_SELFSIGNED) {
				lwsl_notice("accepting self-signed "
					    "certificate (verify_callback)\n");
				lws_tls_client_verify_forgive(ssl, x509_ctx);
				return 1;	// ok
		} else if ((err == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY ||
			    err == X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE) &&
			    wsi->use_ssl & LCCSCF_ALLOW_INSECURE) {
				lwsl_notice("accepting non-trusted certificate\n");
				lws_tls_client_verify_forgive(ssl, x509_ctx);
				return 1;  /* ok */
			} else if ((err == X509_V_ERR_CERT_NOT_YET_VALID ||
				    err == X509_V_ERR_CERT_HAS_EXPIRED) &&
				    wsi->use_ssl & LCCSCF_ALLOW_EXPIRED) {
				if (err == X509_V_ERR_CERT_NOT_YET_VALID)
					lwsl_notice("accepting not yet valid "
						    "certificate (verify_"
						    "callback)\n");
				else if (err == X509_V_ERR_CERT_HAS_EXPIRED)
					lwsl_notice("accepting expired "
						    "certificate (verify_"
						    "callback)\n");
				lws_tls_client_verify_forgive(ssl, x509_ctx);
				return 1;	// ok
			}
		}
	}

	ssl = X509_STORE_CTX_get_ex_data(x509_ctx,
					 SSL_get_ex_data_X509_STORE_CTX_idx());
	wsi = SSL_get_ex_data(ssl, openssl_websocket_private_data_index);
	if (!wsi) {
		lwsl_err("%s: can't get wsi from ssl privdata\n",  __func__);

		return 0;
	}

#if defined(LWS_WITH_TLS_JIT_TRUST)
	if (err == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY) {
		union lws_tls_cert_info_results ci;
		STACK_OF(X509) *x509_stack;

		/*
		 * The wsi may be having another try at the connection, eg,
		 * after a redirect... only the chain we are looking at now
		 * counts, and not every cert has both KIDs to overwrite the
		 * last attempt's
		 */
		memset(&wsi->io->tls.kid_chain, 0,
		       sizeof(wsi->io->tls.kid_chain));

		x509_stack = X509_STORE_CTX_get1_chain(x509_ctx);
		if (x509_stack) {

			for (n = 0; n < OPENSSL_sk_num((const OPENSSL_STACK *)x509_stack) &&
				    wsi->io->tls.kid_chain.count !=
				     LWS_ARRAY_SIZE(wsi->io->tls.kid_chain.akid); n++) {
				X509 *x509 = OPENSSL_sk_value((const OPENSSL_STACK *)x509_stack, n);

				/* the len is the buffer size, 0 meant "never fits" */
				if (!lws_tls_openssl_cert_info(x509,
					    LWS_TLS_CERT_INFO_SUBJECT_KEY_ID,
					    &ci, sizeof(ci.ns.name)))
					lws_tls_kid_copy(&ci,
						&wsi->io->tls.kid_chain.skid[
						     wsi->io->tls.kid_chain.count]);

				if (!lws_tls_openssl_cert_info(x509,
					     LWS_TLS_CERT_INFO_AUTHORITY_KEY_ID,
					     &ci, sizeof(ci.ns.name)))
					lws_tls_kid_copy(&ci,
						 &wsi->io->tls.kid_chain.akid[
						     wsi->io->tls.kid_chain.count]);

				wsi->io->tls.kid_chain.count++;
			}

			sk_X509_pop_free(x509_stack, X509_free);
		}

		lws_tls_jit_trust_sort_kids(wsi, &wsi->io->tls.kid_chain);
	}
#endif
	lp = &(lws_get_context_protocol(wsi->a.context, 0));
	if (wsi->a.protocol)
		lp = wsi->a.protocol;

	n = lp->callback(wsi,
			LWS_CALLBACK_OPENSSL_PERFORM_SERVER_CERT_VERIFICATION,
			x509_ctx, ssl, (unsigned int)preverify_ok);

	/* keep old behaviour if something wrong with server certs */
	/* if ssl error is overruled in callback and cert is ok,
	 * X509_STORE_CTX_set_error(x509_ctx, X509_V_OK); must be set and
	 * return value is 0 from callback */
	if (!preverify_ok) {
		int err = X509_STORE_CTX_get_error(x509_ctx);

		if (err != X509_V_OK) {
			/* cert validation error was not handled in callback */
			int depth = X509_STORE_CTX_get_error_depth(x509_ctx);
			const char *msg = X509_verify_cert_error_string(err);

			lws_strncpy(wsi->io->tls.err_helper, msg,
				    sizeof(wsi->io->tls.err_helper));

			lwsl_err("SSL error: %s (preverify_ok=%d;err=%d;"
				 "depth=%d)\n", msg, preverify_ok, err, depth);

			if (err == X509_V_ERR_HOSTNAME_MISMATCH) {
				const char *expected = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
				char cert_cn[256] = "unknown";
				X509 *cert = X509_STORE_CTX_get_current_cert(x509_ctx);
				if (cert) {
					const X509_NAME *subject = X509_get_subject_name(cert);
					if (subject)
						X509_NAME_get_text_by_NID((X509_NAME *)subject, NID_commonName, cert_cn, sizeof(cert_cn));
				}
				lwsl_err("Hostname mismatch details: Expected='%s', Cert CN='%s'\n",
					expected ? expected : "unknown", cert_cn);
			}

#if defined(LWS_WITH_SYS_METRICS)
			{
				char buckname[64];

				lws_snprintf(buckname, sizeof(buckname),
					     "tls=\"%s\"", msg);
				lws_metrics_hist_bump_describe_wsi(wsi,
					lws_metrics_priv_to_pub(wsi->a.context->mth_conn_failures),
					buckname);
			}
#endif

			return preverify_ok;	// not ok
		}
	}

	if (!n && !preverify_ok)
		/* the user code cleared the problem there was */
		lws_tls_client_verify_forgive(ssl, x509_ctx);

	/*
	 * convert callback return code from 0 = OK to verify callback
	 * return value 1 = OK
	 */
	return !n;
}
#endif

/*
 * Loading the OS trust store into a client ctx is by far the most expensive
 * part of making one: OpenSSL's default verify paths parse the whole system
 * bundle, ~10ms on linux and ~600ms on windows, and on windows the platform
 * store is imported as well; wolfSSL 5.9 can take seconds.  Every tls vhost
 * gets a client ctx, but most never make a client connection, so the trust is
 * loaded by the first connection that will verify against it, not when the ctx
 * is made.  That connection loads it as it starts, before it connects.
 */

void
lws_tls_client_vhost_os_trust(struct lws_vhost *vh)
{
	struct lws_tls_client_reuse *tcr = vh->tls.tcr;

	if (!tcr)
		/* a ctx the user provided was set up by the user */
		return;

	lws_context_lock(vh->context, __func__); /* -------------- cx { */

	if (tcr->os_trust_pending) {
		tcr->os_trust_pending = 0;

		lws_plat_vhost_tls_client_ctx_init(vh);
#if defined(LWS_SSL_CLIENT_USE_OS_CA_CERTS)
		/* loads OS default CA certs */
		SSL_CTX_set_default_verify_paths(tcr->ssl_client_ctx);
#endif
		/*
		 * a missing default bundle or dir leaves errors queued, that
		 * must not be taken for this connection's own
		 */
		ERR_clear_error();
	}

	lws_context_unlock(vh->context); /* } cx -------------- */
}

#if defined(USE_WOLFSSL) && !defined(USE_OLD_CYASSL)
/*
 * Arm wolfSSL's check of the peer cert against the name or address we asked
 * for: nothing else compares the cert to it.  Returns nonzero if it won't.
 *
 * Newer wolfSSL (seen in 5.9.6) has wolfSSL_check_ip_address() for an
 * address, and its wolfSSL_check_domain_name() then only takes a
 * fully-qualified name or "localhost".  Older wolfSSL has the name api alone,
 * and it takes an address too.
 */

static int
lws_tls_wolfssl_check_name(SSL *ssl, const char *hostname)
{
#if defined(LWS_HAVE_wolfSSL_check_ip_address)
	if (lws_tls_client_host_is_literal(hostname))
		return wolfSSL_check_ip_address(ssl, hostname) != SSL_SUCCESS;
#endif

	return wolfSSL_check_domain_name(ssl, hostname) != SSL_SUCCESS;
}
#endif

int
lws_ssl_client_bio_create(struct lws *wsi)
{
	char hostname[LWS_TLS_CLIENT_HOSTNAME_LEN];
#if (defined(LWS_HAVE_SSL_set_alpn_protos) || defined(OPENSSL_IS_AWSLC)) && \
    (defined(LWS_HAVE_SSL_get0_alpn_selected) || defined(OPENSSL_IS_AWSLC))
	uint8_t openssl_alpn[40];
	const char *alpn_comma = wsi->a.context->tls.alpn_default;
	char alpn_filtered[40];
	int n;
#endif

	if (wsi->stash) {
		lws_strncpy(hostname, wsi->stash->cis[CIS_HOST], sizeof(hostname));
#if (defined(LWS_HAVE_SSL_set_alpn_protos) || defined(OPENSSL_IS_AWSLC)) && \
    (defined(LWS_HAVE_SSL_get0_alpn_selected) || defined(OPENSSL_IS_AWSLC))
		alpn_comma = wsi->stash->cis[CIS_ALPN];
#endif
	} else {
#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2)
		if (lws_hdr_copy(wsi, hostname, sizeof(hostname),
				 _WSI_TOKEN_CLIENT_HOST) <= 0)
#endif
		{
			lwsl_err("%s: Unable to get hostname\n", __func__);

			return -1;
		}
	}

	/*
	 * remove any :port part on the hostname... necessary for network
	 * connection but typical certificates do not contain it
	 */
	if (lws_tls_client_strip_port(hostname) &&
	    !(wsi->use_ssl & LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK)) {
		/*
		 * There is no name left to check the peer cert against, and we
		 * were not told to skip that check.  Fail closed: continuing
		 * would ask openssl to verify the chain and nothing else
		 */
		lwsl_err("%s: no usable hostname for peer cert check\n",
			 __func__);

		return -1;
	}

	/* usually loaded already, as the connection started */
	lws_tls_client_vhost_os_trust(wsi->a.vhost);

	wsi->io->tls.ssl = SSL_new(wsi->a.vhost->tls.ssl_client_ctx);
	if (!wsi->io->tls.ssl) {
		unsigned long err = ERR_get_error();
		const char *es = ERR_error_string(LWS_TLS_ERR_CAST(err), NULL);
		lwsl_err("SSL_new failed: %s (real error %lu)\n", es, err);
		lws_tls_err_describe_clear();
		return -1;
	}

#if defined(LWS_WITH_TLS_SESSIONS)
	if (!(wsi->a.vhost->options & LWS_SERVER_OPTION_DISABLE_TLS_SESSION_CACHE))
		lws_tls_reuse_session(wsi);
#endif

#if defined (LWS_HAVE_SSL_SET_INFO_CALLBACK)
	if (wsi->a.vhost->tls.ssl_info_event_mask)
		SSL_set_info_callback(wsi->io->tls.ssl, lws_ssl_info_callback);
#endif

#if defined(LWS_HAVE_X509_VERIFY_PARAM_set1_host)
	if (!(wsi->use_ssl & LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK)) {
#if !defined(USE_WOLFSSL)

		X509_VERIFY_PARAM *param = SSL_get0_param(wsi->io->tls.ssl);

		/* Enable automatic hostname checks */
		X509_VERIFY_PARAM_set_hostflags(param,
					X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
		/*
		 * Handle the case where the hostname is an IP address.
		 *
		 * This is the only peer name check there is... nothing
		 * downstream re-checks it, lws_tls_client_confirm_peer_cert()
		 * only reads SSL_get_verify_result().  So if setting the name
		 * we want checked did not work, we must not continue: with no
		 * name in the verify param, openssl validates the chain alone
		 * and reports X509_V_OK for a cert naming anything at all
		 */
		if (!X509_VERIFY_PARAM_set1_ip_asc(param, hostname) &&
		    !X509_VERIFY_PARAM_set1_host(param, hostname,
					strnlen(hostname, sizeof(hostname)))) {
			lwsl_err("%s: unable to bind peer cert check to '%s'\n",
				 __func__, hostname);

			return -1;
		}
#endif

	}
#else
	if (!(wsi->use_ssl & LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK)) {
		lwsl_err("%s: your tls lib is too old to have "
			 "X509_VERIFY_PARAM_set1_host, failing all client tls\n",
			 __func__);
		return -1;
	}
#endif

#ifndef USE_OLD_CYASSL
	/*
	 * OpenSSL_client_verify_callback will be called @ SSL_connect().
	 *
	 * We always say we verify the peer: what the tls library does when it
	 * isn't told is not ours to count on, eg, a wolfSSL built with
	 * OPENSSL_COMPATIBLE_DEFAULTS (--enable-all, among others) starts
	 * every ctx at verifying nothing.
	 */
	SSL_set_verify(wsi->io->tls.ssl, SSL_VERIFY_PEER,
		       OpenSSL_client_verify_callback);
#endif

#if !defined(USE_WOLFSSL)
	SSL_set_mode(wsi->io->tls.ssl,  SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
#endif
	/*
	 * use server name indication (SNI), if supported,
	 * when establishing connection... but RFC 6066 3 says literal IPv4
	 * and IPv6 addresses are not permitted in there
	 */
	if (!lws_tls_client_host_is_literal(hostname)) {
#ifdef USE_WOLFSSL
#ifdef USE_OLD_CYASSL
#ifdef CYASSL_SNI_HOST_NAME
	CyaSSL_UseSNI(wsi->io->tls.ssl, CYASSL_SNI_HOST_NAME, hostname,
		      strlen(hostname));
#endif
#else
#if defined(WOLFSSL_SNI_HOST_NAME) || defined(HAVE_SNI)
	wolfSSL_UseSNI(wsi->io->tls.ssl, WOLFSSL_SNI_HOST_NAME, hostname,
		       (unsigned short)strlen(hostname));
#endif
#endif
#else
#if defined(SSL_CTRL_SET_TLSEXT_HOSTNAME) || defined(LWS_HAVE_SSL_set_tlsext_host_name)
	SSL_set_tlsext_host_name(wsi->io->tls.ssl, hostname);
#endif
#endif
	}

#ifdef USE_WOLFSSL
	/*
	 * wolfSSL has no X509_VERIFY_PARAM_set1_host(): its equivalent is
	 * wolfSSL_check_domain_name(), which has to be armed before the
	 * handshake.  Without it nothing on this backend ever compared the
	 * peer certificate against the name we asked for, ie, any certificate
	 * from any trusted CA was accepted for any host... the same hazard
	 * C-337 fixed on gnutls and C-408 on openssl.
	 */
	if (!(wsi->use_ssl & LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK)) {
#ifdef USE_OLD_CYASSL
		if (CyaSSL_check_domain_name(wsi->io->tls.ssl, hostname) !=
								SSL_SUCCESS)
#else
		if (lws_tls_wolfssl_check_name(wsi->io->tls.ssl, hostname))
#endif
		{
			lwsl_err("%s: unable to bind peer cert check to '%s'\n",
				 __func__, hostname);

			return -1;
		}
	}

#ifdef USE_OLD_CYASSL
	/*
	 * CyaSSL does certificate verification differently from OpenSSL.
	 * If we should ignore the certificate, we need to set
	 * this before SSL_new and SSL_connect is called.
	 * Otherwise the connect will simply fail with error code -155
	 */
	if (wsi->use_ssl & LCCSCF_ALLOW_SELFSIGNED)
		CyaSSL_set_verify(wsi->io->tls.ssl, SSL_VERIFY_NONE, NULL);
#endif
#endif /* USE_WOLFSSL */

	wsi->io->tls.client_bio = BIO_new_socket((int)(lws_intptr_t)wsi->io->desc.sockfd,
					     BIO_NOCLOSE);
	SSL_set_bio(wsi->io->tls.ssl, wsi->io->tls.client_bio, wsi->io->tls.client_bio);

#ifdef USE_WOLFSSL
#ifdef USE_OLD_CYASSL
	CyaSSL_set_using_nonblock(wsi->io->tls.ssl, 1);
#else
	wolfSSL_set_using_nonblock(wsi->io->tls.ssl, 1);
#endif
#else
	BIO_set_nbio(wsi->io->tls.client_bio, 1); /* nonblocking */
#endif

#if (defined(LWS_HAVE_SSL_set_alpn_protos) || defined(OPENSSL_IS_AWSLC)) && \
    (defined(LWS_HAVE_SSL_get0_alpn_selected) || defined(OPENSSL_IS_AWSLC))
	if (wsi->a.vhost->tls.alpn)
		alpn_comma = wsi->a.vhost->tls.alpn;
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
#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2)
	} else {
		if (lws_hdr_copy(wsi, hostname, sizeof(hostname),
				 _WSI_TOKEN_CLIENT_ALPN) > 0)
			alpn_comma = hostname;
#endif
	}

	if (lws_tls_client_alpn_transport(wsi, &alpn_comma, alpn_filtered,
					  sizeof(alpn_filtered)))
		return -1;

	lwsl_info("%s client conn using alpn list '%s'\n", wsi->role_ops->name, alpn_comma);

	n = lws_alpn_comma_to_openssl(alpn_comma, openssl_alpn,
				      sizeof(openssl_alpn) - 1);

	SSL_set_alpn_protos(wsi->io->tls.ssl, openssl_alpn, (unsigned int)n);
#endif

	SSL_set_ex_data(wsi->io->tls.ssl, openssl_websocket_private_data_index,
			wsi);

	if (wsi->io->sys_tls_client_cert) {
		lws_system_blob_t *b = lws_system_get_blob(wsi->a.context,
					LWS_SYSBLOB_TYPE_CLIENT_CERT_DER,
					wsi->io->sys_tls_client_cert - 1);
		const uint8_t *data;
		size_t size;

		if (!b)
			goto no_client_cert;

		/*
		 * Set up the per-connection client cert
		 */

		size = lws_system_blob_get_size(b);
		if (!size)
			goto no_client_cert;

		if (lws_system_blob_get_single_ptr(b, &data))
			goto no_client_cert;

		if (SSL_use_certificate_ASN1(wsi->io->tls.ssl, SSL_DATA_CAST(data),
			SSL_SIZE_T_CAST(size)) != 1) {
			lwsl_err("%s: use_certificate failed\n", __func__);
			lws_tls_err_describe_clear();
			goto no_client_cert;
		}

		b = lws_system_get_blob(wsi->a.context,
					LWS_SYSBLOB_TYPE_CLIENT_KEY_DER,
					wsi->io->sys_tls_client_cert - 1);
		if (!b)
			goto no_client_cert;

		size = lws_system_blob_get_size(b);
		if (!size)
			goto no_client_cert;

		if (lws_system_blob_get_single_ptr(b, &data))
			goto no_client_cert;

		if (SSL_use_PrivateKey_ASN1(EVP_PKEY_RSA, wsi->io->tls.ssl, SSL_DATA_CAST(data),
			SSL_SIZE_T_CAST(size)) != 1 &&
		    SSL_use_PrivateKey_ASN1(EVP_PKEY_EC, wsi->io->tls.ssl, SSL_DATA_CAST(data),
			SSL_SIZE_T_CAST(size)) != 1) {

			lwsl_err("%s: use_privkey failed\n", __func__);
			lws_tls_err_describe_clear();
			goto no_client_cert;
		}

		if (SSL_check_private_key(wsi->io->tls.ssl) != 1) {
			lwsl_err("Private SSL key doesn't match cert\n");
			lws_tls_err_describe_clear();
			return 1;
		}

		lwsl_notice("%s: set system client cert %u\n", __func__,
				wsi->io->sys_tls_client_cert - 1);
	}

	return 0;

no_client_cert:
	lwsl_err("%s: unable to set up system client cert %d\n", __func__,
			wsi->io->sys_tls_client_cert - 1);

	return 1;
}

#if defined(LWS_WITH_TCP_TLS)
enum lws_ssl_capable_status
lws_tls_client_connect(struct lws *wsi, char *errbuf, size_t elen)
{
	int m, n, en;
	unsigned long l;
#if defined(LWS_WITH_TLS_SESSIONS) && defined(LWS_HAVE_SSL_SESSION_set_time)
	SSL_SESSION *sess;
#endif
	errno = 0;
	ERR_clear_error();
	wsi->io->tls.err_helper[0] = '\0';
	n = SSL_connect(wsi->io->tls.ssl);
	en = errno;

	m = lws_ssl_get_error(wsi, n);

	/*
	 * SSL_ERROR_SYSCALL means the transport failed under us, ie, the
	 * handshake did not complete.  On windows the socket error appears in
	 * WSAGetLastError() (which LWS_ERRNO reflects) and the CRT errno is
	 * typically 0, so gating the bail on errno used to let a truncated
	 * handshake fall through to the "connect OK" test below and be
	 * reported upstairs as an established, cert-verified connection
	 */

	if (m == SSL_ERROR_SYSCALL) {
		if (!en)
			en = LWS_ERRNO;
#if defined(WIN32) || (_LWS_ENABLED_LOGS & LLL_INFO)
		lwsl_info("%s: n %d, m %d, errno %d\n", __func__, n, m, en);
#endif
		lws_snprintf(errbuf, elen, "connect SYSCALL %d", en);
		return LWS_SSL_CAPABLE_ERROR;
	}

	if (m == SSL_ERROR_SSL) {
		l = ERR_get_error();
		n = lws_snprintf(errbuf, elen, "tls: %s", wsi->io->tls.err_helper);
		if (!wsi->io->tls.err_helper[0])
			ERR_error_string_n(LWS_TLS_ERR_CAST(l), errbuf + n, (elen - (unsigned int)n));
		return LWS_SSL_CAPABLE_ERROR;
	}

#if defined(LWS_WITH_TLS_SESSIONS)
	if (SSL_session_reused(wsi->io->tls.ssl)) {
#if defined(LWS_HAVE_SSL_SESSION_set_time)
		sess = SSL_get_session(wsi->io->tls.ssl);
		if (sess) /* should always be true */
#if defined(OPENSSL_IS_BORINGSSL) || defined(LWS_WITH_AWSLC)
			SSL_SESSION_set_time(sess, (uint64_t)time(NULL)); /* extend session lifetime */
#else
			SSL_SESSION_set_time(sess, (long)time(NULL)); /* extend session lifetime */
#endif
#endif
	}
#endif

	if (m == SSL_ERROR_WANT_READ || SSL_want_read(wsi->io->tls.ssl))
		return LWS_SSL_CAPABLE_MORE_SERVICE_READ;

	if (m == SSL_ERROR_WANT_WRITE || SSL_want_write(wsi->io->tls.ssl))
		return LWS_SSL_CAPABLE_MORE_SERVICE_WRITE;

	if (n == 1) {
#if defined(LWS_TLS_SYNTHESIZE_CB)
		lws_sul_schedule(wsi->a.context, wsi->tsi,
				 &wsi->io->tls.sul_cb_synth,
				 lws_sess_cache_synth_cb, 500 * LWS_US_PER_MS);
#endif

		lwsl_info("client connect OK\n");
		lws_openssl_describe_cipher(wsi);
		return LWS_SSL_CAPABLE_DONE;
	}

	if (!n) /* we don't know what he wants, but he says to retry */
		return LWS_SSL_CAPABLE_MORE_SERVICE_READ;

	lws_snprintf(errbuf, elen, "connect unk %d", m);

	return LWS_SSL_CAPABLE_ERROR;
}

int
lws_tls_client_confirm_peer_cert(struct lws *wsi, char *ebuf, size_t ebuf_len)
{
#if !defined(USE_WOLFSSL)
	char buf[256];
	const char *es, *type = "";
	unsigned int avoid = 0;
	long n;

	errno = 0;
	ERR_clear_error();
	n = SSL_get_verify_result(wsi->io->tls.ssl);

	switch (n) {
	case X509_V_OK:
		return 0;

	case X509_V_ERR_HOSTNAME_MISMATCH:
		type = "tls=hostname";
		avoid = LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK;
		break;

	case X509_V_ERR_INVALID_CA:
	case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
	case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
		type = "tls=invalidca";
		avoid = LCCSCF_ALLOW_SELFSIGNED;
		break;

	case X509_V_ERR_CERT_NOT_YET_VALID:
		type = "tls=notyetvalid";
		avoid = LCCSCF_ALLOW_EXPIRED;
		break;

	case X509_V_ERR_CERT_HAS_EXPIRED:
		type = "tls=expired";
		avoid = LCCSCF_ALLOW_EXPIRED;
		break;
	}

	lwsl_info("%s: cert problem: %s\n", __func__, type);

#if defined(LWS_WITH_SYS_METRICS)
	lws_metrics_hist_bump_describe_wsi(wsi,
			lws_metrics_priv_to_pub(wsi->a.context->mth_conn_failures), type);
#endif

	if (wsi->use_ssl & avoid) {
		lwsl_info("%s: allowing anyway\n", __func__);

		return 0;
	}

	es = ERR_error_string(LWS_TLS_ERR_CAST(n), buf);
	lws_snprintf(ebuf, ebuf_len,
		"server's cert didn't look good, %s X509_V_ERR = %ld: %s\n",
		 type, n, es);
	lwsl_info("%s\n", ebuf);
	lws_tls_err_describe_clear();

	return -1;

#else /* USE_WOLFSSL */

	/*
	 * This used to return 0 unconditionally, ie, a wolfSSL-built client
	 * accepted any server certificate at all: the chain result was never
	 * looked at on the one path that is supposed to look at it.
	 *
	 * wolfSSL's compat layer does not carry the whole X509_V_ERR_ set the
	 * openssl arm above maps onto individual LCCSCF_ relaxations, and the
	 * ones it does carry do not have stable values across versions, so we
	 * cannot say which relaxation would cover a particular failure here.
	 * What we can do is fail closed on anything that is not X509_V_OK, and
	 * honour the blanket relaxation.  LCCSCF_ALLOW_SELFSIGNED and
	 * LCCSCF_ALLOW_EXPIRED were applied during the handshake by
	 * OpenSSL_client_verify_callback(), which leaves the result X509_V_OK
	 * for what it forgave.
	 */

	long n = SSL_get_verify_result(wsi->io->tls.ssl);

	if (n == X509_V_OK)
		return 0;

	if (wsi->use_ssl & LCCSCF_ALLOW_INSECURE) {
		lwsl_info("%s: allowing anyway (LCCSCF_ALLOW_INSECURE)\n",
			  __func__);

		return 0;
	}

	lws_snprintf(ebuf, ebuf_len, "server's cert didn't look good, "
		     "X509_V_ERR = %ld", n);
	lwsl_info("%s\n", ebuf);

	return -1;
#endif
}
#endif

int
lws_tls_client_vhost_extra_cert_mem(struct lws_vhost *vh,
                const uint8_t *der, size_t der_len)
{
	X509_STORE *st;
	X509 *x;
	int n;

	if (!vh->tls.ssl_client_ctx) {
		lwsl_err("%s: vh %s has no client tls ctx\n", __func__,
			 vh->name);
		return 1;
	}

	/*
	 * The X509_STORE belongs to the SSL_CTX, which may be shared by every
	 * vhost created with the same client tls configuration.  CAs loaded
	 * while the ctx is created from that configuration are part of what
	 * the sharing was decided on.  But trust added afterwards is this
	 * vhost's own: it must not reach a vhost already sharing the ctx, and
	 * no vhost created later may join it (G-392).
	 */

	if (!vh->tls.client_ctx_creating && vh->tls.tcr) {
		if (vh->tls.tcr->refcount > 1) {
			lwsl_err("%s: vh %s shares its client tls ctx with %d "
				 "other vhost(s), refusing to add trust to "
				 "them all: create it with "
				 ".client_ssl_ctx_unshared\n", __func__,
				 vh->name, vh->tls.tcr->refcount - 1);
			return 1;
		}
		vh->tls.tcr->unshared = 1;
	}

#if defined(USE_WOLFSSL)
	x = d2i_X509(NULL, &der, (int)der_len);
#else
	x = d2i_X509(NULL, &der, (long)der_len);
#endif

	if (!x) {
		lwsl_err("%s: Failed to load DER\n", __func__);
		lws_tls_err_describe_clear();
		return 1;
	}

	st = SSL_CTX_get_cert_store(vh->tls.ssl_client_ctx);
	if (!st) {
		st = X509_STORE_new();
		if (!st) {
			lwsl_err("%s: failed to create cert store\n", __func__);
			X509_free(x);
			return 1;
		}
		SSL_CTX_set_cert_store(vh->tls.ssl_client_ctx, st);
	}

	n = X509_STORE_add_cert(st, x);
	if (n != 1)
		lwsl_err("%s: failed to add cert\n", __func__);

	X509_free(x);

	return n != 1;
}

/*
 * Each element of the client ctx fingerprint goes in tagged and with its
 * length, so two different configurations cannot digest the same: bare
 * concatenation made, eg, ca path "ab" + cert path "c" the same as ca path
 * "a" + cert path "bc", or a 1.2 cipher list the same as a 1.3 one
 */

enum {
	LWS_OSFP_OPTS_SET = 1,
	LWS_OSFP_OPTS_CLEAR,
	LWS_OSFP_CIPHERS_IANA,
	LWS_OSFP_CIPHERS,
	LWS_OSFP_CIPHERS_TLS13,
	LWS_OSFP_GROUPS,
	LWS_OSFP_OS_CAS,
	LWS_OSFP_PROTOCOL0,
	LWS_OSFP_CA_PATH,
	LWS_OSFP_CERT_PATH,
	LWS_OSFP_KEY_PATH,
	LWS_OSFP_CA_MEM,
	LWS_OSFP_CERT_MEM,
	LWS_OSFP_KEY_MEM,
	LWS_OSFP_KEY_PASSWORD,
	LWS_OSFP_QUIC_FLOOR,
};

static int
lws_tls_openssl_fp_add(EVP_MD_CTX *mdctx, uint8_t tag, const void *p,
		       size_t len)
{
	uint8_t hdr[5];

	hdr[0] = tag;
	lws_ser_wu32be(&hdr[1], (uint32_t)len);

	if (EVP_DigestUpdate(mdctx, hdr, sizeof(hdr)) != 1)
		return 1;

	return len && EVP_DigestUpdate(mdctx, p, len) != 1;
}

static int
lws_tls_openssl_fp_add_str(EVP_MD_CTX *mdctx, uint8_t tag, const char *s)
{
	if (!s)
		return 0;

	return lws_tls_openssl_fp_add(mdctx, tag, s, strlen(s));
}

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
#if defined(LWS_HAVE_SSL_CTX_set1_groups_list)
	/*
	 * the client-specific group list if given, else the generic
	 * .ecdh_curve one
	 */
	const char *group_list = vh->tls.cfg_client_ecdh_curve ?
				 vh->tls.cfg_client_ecdh_curve :
				 vh->tls.cfg_ecdh_curve;
#endif
	struct lws_tls_client_reuse *tcr;
	unsigned long error;
	SSL_METHOD *method;
	EVP_MD_CTX *mdctx;
	unsigned int len;
	uint8_t hash[32];
	int n;

	/* basic openssl init already happened in context init */

	/*
	 * OpenSSL client contexts are quite expensive, because they bring in
	 * the system certificate bundle for each one.  So if you have multiple
	 * vhosts, each with a client context, it can add up to several
	 * megabytes of heap.  In the case the client contexts are configured
	 * identically, they could perfectly well have shared just the one.
	 *
	 * For that reason, use a hash to fingerprint the context configuration
	 * and prefer to reuse an existing one with the same fingerprint if
	 * possible.
	 */

	mdctx = EVP_MD_CTX_create();
	if (!mdctx)
		return 1;

	if (EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL) != 1)
		goto bail_hash;

	if ((info->ssl_client_options_set &&
	     lws_tls_openssl_fp_add(mdctx, LWS_OSFP_OPTS_SET,
				    &info->ssl_client_options_set,
				    sizeof(info->ssl_client_options_set)))
#if (OPENSSL_VERSION_NUMBER >= 0x009080df) && !defined(USE_WOLFSSL)
	    || (info->ssl_client_options_clear &&
		lws_tls_openssl_fp_add(mdctx, LWS_OSFP_OPTS_CLEAR,
				       &info->ssl_client_options_clear,
				       sizeof(info->ssl_client_options_clear)))
#endif
	   )
		goto bail_hash;

	if (info->client_tls_ciphers_iana) {
		if (lws_tls_openssl_fp_add_str(mdctx, LWS_OSFP_CIPHERS_IANA,
					       info->client_tls_ciphers_iana))
			goto bail_hash;
	} else {
		if (lws_tls_openssl_fp_add_str(mdctx, LWS_OSFP_CIPHERS,
					       cipher_list))
			goto bail_hash;

#if defined(LWS_HAVE_SSL_CTX_set_ciphersuites)
		if (lws_tls_openssl_fp_add_str(mdctx, LWS_OSFP_CIPHERS_TLS13,
				info->client_tls_1_3_plus_cipher_list))
			goto bail_hash;
#endif
	}

#if defined(LWS_HAVE_SSL_CTX_set1_groups_list)
	/* the group list also affects the identity of the client context */
	if (lws_tls_openssl_fp_add_str(mdctx, LWS_OSFP_GROUPS, group_list))
		goto bail_hash;
#endif

	if (!lws_check_opt(vh->options, LWS_SERVER_OPTION_DISABLE_OS_CA_CERTS) &&
	    lws_tls_openssl_fp_add(mdctx, LWS_OSFP_OS_CAS, NULL, 0))
		goto bail_hash;

	/*
	 * protocols[0] is part of the context's identity, because it is what
	 * receives LWS_CALLBACK_OPENSSL_LOAD_EXTRA_CLIENT_VERIFY_CERTS, and
	 * whatever it adds there lands in the ctx's X509_STORE.  If two vhosts
	 * with different protocols[0] shared a ctx, a private CA one of them
	 * pins would silently become trusted by the other, which may have been
	 * given nothing but the OS trust store on purpose.  The digest cannot
	 * see inside the callback, but it can at least keep vhosts with
	 * different handlers apart.
	 */

	if (vh->protocols &&
	    lws_tls_openssl_fp_add(mdctx, LWS_OSFP_PROTOCOL0,
				   &vh->protocols[0].callback,
				   sizeof(vh->protocols[0].callback)))
		goto bail_hash;

	if (lws_tls_openssl_fp_add_str(mdctx, LWS_OSFP_CA_PATH, ca_filepath) ||
	    lws_tls_openssl_fp_add_str(mdctx, LWS_OSFP_CERT_PATH,
				       cert_filepath) ||
	    lws_tls_openssl_fp_add_str(mdctx, LWS_OSFP_KEY_PATH,
				       private_key_filepath))
		goto bail_hash;

	if (ca_mem && ca_mem_len &&
	    lws_tls_openssl_fp_add(mdctx, LWS_OSFP_CA_MEM, ca_mem, ca_mem_len))
		goto bail_hash;

	if (cert_mem && cert_mem_len &&
	    lws_tls_openssl_fp_add(mdctx, LWS_OSFP_CERT_MEM, cert_mem,
				   cert_mem_len))
		goto bail_hash;

	/*
	 * The in-memory client key is part of the identity the context will
	 * present: without it in the fingerprint, two vhosts with the same
	 * client cert but different keys share one SSL_CTX, and the second
	 * silently gets the first one's key
	 */

	if (key_mem && key_mem_len &&
	    lws_tls_openssl_fp_add(mdctx, LWS_OSFP_KEY_MEM, key_mem,
				   key_mem_len))
		goto bail_hash;

	if (lws_tls_openssl_fp_add_str(mdctx, LWS_OSFP_KEY_PASSWORD,
				       info->client_ssl_private_key_password))
		goto bail_hash;

#if defined(LWS_ROLE_QUIC) && defined(USE_WOLFSSL)
	/* a ctx with the TLS 1.3 floor quic needs is not one without it */
	if (lws_vhost_alpn_has_quic(vh) &&
	    lws_tls_openssl_fp_add(mdctx, LWS_OSFP_QUIC_FLOOR, NULL, 0))
		goto bail_hash;
#endif

	len = sizeof(hash);
	if (EVP_DigestFinal_ex(mdctx, hash, &len) != 1)
		goto bail_hash;
	EVP_MD_CTX_destroy(mdctx);

	/*
	 * Look for an existing client context with the same config... unless
	 * this vhost is going to have trust of its own.  A ctx whose trust is
	 * one vhost's own is never handed to another.
	 */

	if (!info->client_ssl_ctx_unshared)
		lws_start_foreach_dll_safe(struct lws_dll2 *, p, tp,
				lws_dll2_get_head(&vh->context->tls.cc_owner)) {
			tcr = lws_container_of(p, struct lws_tls_client_reuse,
					       cc_list);

			if (!tcr->unshared && !memcmp(hash, tcr->hash, len)) {

				/* it's a match */

				tcr->refcount++;
				vh->tls.ssl_client_ctx = tcr->ssl_client_ctx;
				vh->tls.tcr = tcr;

				lwsl_info("%s: vh %s: reusing client ctx %d: "
					  "use %d\n", __func__, vh->name,
					  tcr->index, tcr->refcount);

				return 0;
			}
		} lws_end_foreach_dll_safe(p, tp);

	/*
	 * no existing one the same... create new client SSL_CTX
	 *
	 * Choose the most recent spin of the api.  wolfSSL allocates the
	 * method, and it is the ctx that frees it: so get it only here, where
	 * nothing lies between it and the SSL_CTX_new() that takes it.
	 */
#if defined(LWS_HAVE_TLS_CLIENT_METHOD)
	method = (SSL_METHOD *)TLS_client_method();
#elif defined(LWS_HAVE_TLSV1_2_CLIENT_METHOD)
	method = (SSL_METHOD *)TLSv1_2_client_method();
#else
	method = (SSL_METHOD *)SSLv23_client_method();
#endif

	if (!method) {
		const char *es;
		char buf[256];

		error = ERR_peek_error();
		es = ERR_error_string(LWS_TLS_ERR_CAST(ERR_get_error()), buf);
		lwsl_err("problem creating ssl method %lu: %s\n",
			error, es);
		return 1;
	}

	errno = 0;
	ERR_clear_error();
	vh->tls.ssl_client_ctx = SSL_CTX_new(method);
	if (!vh->tls.ssl_client_ctx) {
		const char *es;
		char buf[256];

		error = ERR_peek_error();
		es = ERR_error_string(LWS_TLS_ERR_CAST(ERR_get_error()), buf);
		lwsl_err("problem creating ssl context %lu: %s\n",
			error, es);
		return 1;
	}

	SSL_CTX_set_ex_data(vh->tls.ssl_client_ctx,
				openssl_SSL_CTX_private_data_index,
				(char *)vh->context);

	tcr = lws_zalloc(sizeof(*tcr), "client ctx tcr");
	if (!tcr) {
		SSL_CTX_free(vh->tls.ssl_client_ctx);
		return 1;
	}

	tcr->ssl_client_ctx = vh->tls.ssl_client_ctx;
	tcr->refcount = 1;
	tcr->unshared = !!info->client_ssl_ctx_unshared;
	/* see lws_tls_client_vhost_os_trust() */
	tcr->os_trust_pending = !lws_check_opt(vh->options,
					LWS_SERVER_OPTION_DISABLE_OS_CA_CERTS);
	memcpy(tcr->hash, hash, len);
	tcr->index = vh->context->tls.count_client_contexts++;
	lws_dll2_add_head(&tcr->cc_list, &vh->context->tls.cc_owner);

	lwsl_info("%s: vh %s: created new client ctx %d\n", __func__,
			vh->name, tcr->index);

	/* bind the tcr to the client context */

	vh->tls.tcr = tcr;

#if defined(LWS_WITH_TLS_KEYLOG) && \
		defined(LWS_WITH_TLS) && defined(LWS_WITH_CLIENT)
	if (vh->context->keylog_file[0])
		SSL_CTX_set_keylog_callback(vh->tls.ssl_client_ctx, lws_klog_dump);
#endif

#if defined(LWS_WITH_TLS_SESSIONS)
	vh->tls_session_cache_max = info->tls_session_cache_max ?
				    info->tls_session_cache_max : 10;
	lws_tls_session_cache(vh, info->tls_session_timeout);
#endif

#ifdef SSL_OP_NO_COMPRESSION
	SSL_CTX_set_options(vh->tls.ssl_client_ctx, SSL_OP_NO_COMPRESSION);
#endif

	/*
	 * Same floor as the server ctx: SSLv2 / SSLv3 off and TLS 1.2 the
	 * minimum (RFC 8996).  Expressed as options so that the existing
	 * .ssl_client_options_clear info member, applied below, is still the
	 * way an app that must reach a legacy peer lowers it.
	 */
	SSL_CTX_set_options(vh->tls.ssl_client_ctx, SSL_OP_NO_SSLv2 |
						    SSL_OP_NO_SSLv3
#if defined(SSL_OP_NO_TLSv1)
						    | SSL_OP_NO_TLSv1
#endif
#if defined(SSL_OP_NO_TLSv1_1)
						    | SSL_OP_NO_TLSv1_1
#endif
			   );

	/*
	 * A server that can force renegotiation can present a different
	 * certificate after we have already latched the peer identity check,
	 * and it costs us a key exchange per HelloRequest.  Refuse it.
	 */
#if defined(SSL_OP_NO_RENEGOTIATION)
	SSL_CTX_set_options(vh->tls.ssl_client_ctx, SSL_OP_NO_RENEGOTIATION);
#endif

	SSL_CTX_set_options(vh->tls.ssl_client_ctx,
			    SSL_OP_CIPHER_SERVER_PREFERENCE);

	SSL_CTX_set_mode(vh->tls.ssl_client_ctx,
			 SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
			 SSL_MODE_RELEASE_BUFFERS);

	SSL_OPT_TYPE ssl_client_options_set_value = (SSL_OPT_TYPE) info->ssl_client_options_set;

	if (info->ssl_client_options_set)
		SSL_CTX_set_options(vh->tls.ssl_client_ctx, ssl_client_options_set_value);

#if (OPENSSL_VERSION_NUMBER >= 0x009080df) && !defined(USE_WOLFSSL)
	/* SSL_clear_options introduced in 0.9.8m */
	SSL_OPT_TYPE ssl_client_options_clear_value = (SSL_OPT_TYPE) info->ssl_client_options_clear;

	if (info->ssl_client_options_clear)
		SSL_CTX_clear_options(vh->tls.ssl_client_ctx, ssl_client_options_clear_value);
#else
	/*
	 * There is no SSL_CTX_clear_options() to apply here, so
	 * .ssl_client_options_clear is inoperative on this build... which also
	 * means the TLS 1.2 floor and the renegotiation refusal set above
	 * (C-406) cannot be lowered.  Say so rather than let an operator
	 * believe his override took effect.
	 */
	if (info->ssl_client_options_clear)
		lwsl_err("%s: vh %s: this TLS build has no "
			 "SSL_CTX_clear_options(), ssl_client_options_clear "
			 "0x%lX IGNORED\n", __func__, vh->name,
			 (unsigned long)info->ssl_client_options_clear);
#endif

#if defined(LWS_ROLE_QUIC) && defined(USE_WOLFSSL)
	if (lws_tls_wolfssl_quic_floor(vh, vh->tls.ssl_client_ctx))
		return 1;
#endif

	if (info->client_tls_ciphers_iana) {
		char *p = lws_strdup(info->client_tls_ciphers_iana);
		if (p) {
			char *q = p;
			while (*q) {
				if (*q == ',')
					*q = ':';
				q++;
			}
			SSL_CTX_set_cipher_list(vh->tls.ssl_client_ctx, p);
#if defined(LWS_HAVE_SSL_CTX_set_ciphersuites)
			SSL_CTX_set_ciphersuites(vh->tls.ssl_client_ctx, p);
#endif
			lws_free(p);
		}
	} else {
		if (cipher_list)
			SSL_CTX_set_cipher_list(vh->tls.ssl_client_ctx, cipher_list);

#if defined(LWS_HAVE_SSL_CTX_set_ciphersuites)
		if (info->client_tls_1_3_plus_cipher_list)
			SSL_CTX_set_ciphersuites(vh->tls.ssl_client_ctx,
						 info->client_tls_1_3_plus_cipher_list);
#endif
	}

#if defined(LWS_HAVE_SSL_CTX_set1_groups_list)
	/* restrict the groups offered to the peer, if asked to */
	if (group_list) {
		if (!SSL_CTX_set1_groups_list(vh->tls.ssl_client_ctx,
					      group_list)) {
			lwsl_err("%s: SSL_CTX_set1_groups_list '%s' failed\n",
				 __func__, group_list);
			lws_tls_err_describe_clear();

			return 1;
		}
		lwsl_notice("%s: vh %s: client groups list '%s'\n", __func__,
			    vh->name, group_list);
	}
#endif

	/* openssl init for cert verification (for client sockets) */
	if (!ca_filepath && (!ca_mem || !ca_mem_len)) {
#if defined(LWS_HAVE_SSL_CTX_load_verify_dir)
		if (!SSL_CTX_load_verify_dir(
			vh->tls.ssl_client_ctx, LWS_OPENSSL_CLIENT_CERTS))
#else
		if (!SSL_CTX_load_verify_locations(
			vh->tls.ssl_client_ctx, NULL, LWS_OPENSSL_CLIENT_CERTS))
#endif
			lwsl_err("Unable to load SSL Client certs from %s "
			    "(set by LWS_OPENSSL_CLIENT_CERTS) -- "
			    "client ssl isn't going to work\n",
			    LWS_OPENSSL_CLIENT_CERTS);
	} else if (ca_filepath) {
#if defined(LWS_HAVE_SSL_CTX_load_verify_file)
		if (!SSL_CTX_load_verify_file(
			vh->tls.ssl_client_ctx, ca_filepath)) {
#else
		if (!SSL_CTX_load_verify_locations(
			vh->tls.ssl_client_ctx, ca_filepath, NULL)) {
#endif
			lwsl_err(
				"Unable to load SSL Client certs "
				"file from %s -- client ssl isn't "
				"going to work\n", ca_filepath);
			lws_tls_err_describe_clear();
		}
		else
			lwsl_info("loaded ssl_ca_filepath\n");
	} else {

		if (lws_tls_client_vhost_ca_mem_parse(vh, ca_mem, ca_mem_len)) {
			lwsl_err("%s: Unable to load x.509 ca_mem\n", __func__);
			return 1;
		}
	}

	/*
	 * callback allowing user code to load extra verification certs
	 * helping the client to verify server identity
	 */

	/* support for client-side certificate authentication */

	if (cert_filepath) {
		if (lws_tls_use_any_upgrade_check_extant(cert_filepath) !=
				LWS_TLS_EXTANT_YES &&
		    (info->options & LWS_SERVER_OPTION_IGNORE_MISSING_CERT))
			return 0;

		lwsl_notice("%s: doing cert filepath %s\n", __func__,
				cert_filepath);
		n = SSL_CTX_use_certificate_chain_file(vh->tls.ssl_client_ctx,
						       cert_filepath);
		if (n < 1) {
			lwsl_err("problem %d getting cert '%s'\n", n,
				 cert_filepath);
			lws_tls_err_describe_clear();
			return 1;
		}
		lwsl_info("Loaded client cert %s\n", cert_filepath);

	} else if (cert_mem && cert_mem_len) {
		lws_filepos_t flen;
		uint8_t *p;

		if (lws_tls_alloc_pem_to_der_file(vh->context, NULL, cert_mem,
						  cert_mem_len, &p, &flen)) {
			lwsl_err("%s: couldn't read cert file\n", __func__);

			return 1;
		}

		n = SSL_CTX_use_certificate_ASN1(vh->tls.ssl_client_ctx, SSL_SIZE_T_CAST(flen), p);

		if (n < 1) {
			lwsl_err("%s: problem interpreting client cert\n",  __func__);
			lws_tls_err_describe_clear();
		}

		lws_free_set_NULL(p);

		if (n != 1)
			return 1;

	}
	if (private_key_filepath) {
		lwsl_info("%s: using private key filepath\n", __func__);
		lws_ssl_bind_passphrase(vh->tls.ssl_client_ctx, 1, info);
		/* set the private key from KeyFile */
		if (SSL_CTX_use_PrivateKey_file(vh->tls.ssl_client_ctx,
		    private_key_filepath, SSL_FILETYPE_PEM) != 1) {
			lwsl_err("use_PrivateKey_file '%s'\n",
				 private_key_filepath);
			lws_tls_err_describe_clear();
			return 1;
		}
		lwsl_info("Loaded client cert private key %s\n",
			    private_key_filepath);

		/* verify private key */
		if (!SSL_CTX_check_private_key(vh->tls.ssl_client_ctx)) {
			lwsl_err("Private SSL key doesn't match cert\n");
			return 1;
		}
	}
	else if (key_mem && key_mem_len) {

		lws_filepos_t flen;
		uint8_t *p;

		if (lws_tls_alloc_pem_to_der_file(vh->context, NULL, key_mem,
						  key_mem_len, &p, &flen)) {
			lwsl_err("%s: couldn't use mem cert\n", __func__);

			return 1;
		}

		n = SSL_CTX_use_PrivateKey_ASN1(EVP_PKEY_RSA, vh->tls.ssl_client_ctx, p,
#if defined(LWS_WITH_BORINGSSL) || defined(LWS_WITH_AWSLC)
				(size_t)
#else
				(long)(lws_intptr_t)
#endif
						flen);
		if (n != 1)
			n = SSL_CTX_use_PrivateKey_ASN1(EVP_PKEY_EC,
							vh->tls.ssl_client_ctx, p,
#if defined(LWS_WITH_BORINGSSL) || defined(LWS_WITH_AWSLC)
				(size_t)
#else
				(long)(lws_intptr_t)
#endif
						flen);

		/* our DER copy of the private key is a secret too */
		lws_explicit_bzero(p, (size_t)flen);
		lws_free_set_NULL(p);

		if (n != 1)  {
			lwsl_err("%s: unable to use key_mem\n", __func__);

			return 1;
		}
	}

#if defined(LWS_ROLE_QUIC) && !defined(LWS_WITH_MBEDTLS) && !defined(LWS_WITH_WOLFSSL) && !defined(LWS_WITH_SCHANNEL) && !defined(LWS_WITH_GNUTLS) && !defined(LWS_WITH_BEARSSL)
	lws_tls_quic_vhost_init(vh->tls.ssl_client_ctx);
#endif

	return 0;
bail_hash:
	EVP_MD_CTX_destroy(mdctx);

	return 1;
}


