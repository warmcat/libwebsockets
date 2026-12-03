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

#include "private-lib-core.h"

typedef struct lws_serialized_mbedtls_session {
	size_t len;
	uint8_t data[2048]; /* Sized to hold a typical serialized session */
} lws_ser_sess_t;

typedef struct lws_tls_session_cache_mbedtls {
	lws_dll2_t			list;

	lws_sorted_usec_list_t		sul_ttl;
	lws_ser_sess_t			*ser_data;

	/* name is overallocated here */
} lws_tls_scm_t;

#define lwsl_tlssess lwsl_info



/*
 * The serialized blob is the whole mbedtls_ssl_session: for TLS1.2 that
 * includes the master secret, and for TLS1.3 the resumption PSK and the
 * ticket.  It must not be left lying around in freed heap.
 */

static void
lws_tls_session_ser_free(lws_tls_scm_t *ts)
{
	if (!ts->ser_data)
		return;

	lws_explicit_bzero(ts->ser_data, sizeof(*ts->ser_data));
	lws_free(ts->ser_data);
	ts->ser_data = NULL;
}

static void
__lws_tls_session_destroy(lws_tls_scm_t *ts)
{
	struct lws_vhost *vh = lws_dll2_owner_container(&ts->list,
					struct lws_vhost, tls_sessions);
	unsigned int count = lws_dll2_count(lws_dll2_owner(&ts->list));

	(void)count; /* logs-off builds drop the only use */

	lwsl_tlssess("%s: %s (%u)\n", __func__, (const char *)&ts[1],
		     count ? count - 1 : 0);

	__lws_tls_session_ttl_cancel(vh, &ts->sul_ttl);
	lws_dll2_remove(&ts->list);		/* vh lock */
	lws_tls_session_ser_free(ts);

	lws_free(ts);
}

static lws_tls_scm_t *
__lws_tls_session_lookup_by_name(struct lws_vhost *vh, const char *name)
{
	lws_start_foreach_dll(struct lws_dll2 *, p,
			      lws_dll2_get_head(&vh->tls_sessions)) {
		lws_tls_scm_t *ts = lws_container_of(p, lws_tls_scm_t, list);
		const char *ts_name = (const char *)&ts[1];

		if (!strcmp(name, ts_name))
			return ts;

	} lws_end_foreach_dll(p);

	return NULL;
}

/*
 * If possible, reuse an existing, cached session
 */

int
lws_tls_reuse_session(struct lws *wsi)
{
	char buf[LWS_SESSION_TAG_LEN];
	mbedtls_ssl_context *msc;
	lws_tls_scm_t *ts;
	mbedtls_ssl_session session;

	if (!wsi->a.vhost ||
	    wsi->a.vhost->options & LWS_SERVER_OPTION_DISABLE_TLS_SESSION_CACHE)
		return 0;

	lws_tls_session_cache_lock(wsi->a.vhost); /* ------- cache { */

	if (lws_tls_session_tag_from_wsi(wsi, buf, sizeof(buf)))
		goto bail;

	ts = __lws_tls_session_lookup_by_name(wsi->a.vhost, buf);

	if (!ts) {
		lwsl_tlssess("%s: no existing session for %s\n", __func__, buf);
		goto bail;
	}

	if (!ts->ser_data) /* cache entry is invalid */
		goto bail;

	mbedtls_ssl_session_init(&session);

#if defined(LWS_HAVE_mbedtls_ssl_session_save)
	if (mbedtls_ssl_session_load(&session, ts->ser_data->data,
				     ts->ser_data->len)) {
		mbedtls_ssl_session_free(&session);
		goto bail;
	}
#else
	/* Session load/save not supported in this mbedtls version */
	goto bail;
#endif

	msc = &wsi->io->tls.ssl->ssl;
	if (mbedtls_ssl_set_session(msc, &session)) {
		/*
		 * Nothing was installed, so we are about to do a full
		 * handshake... lws_tls_session_is_reused() must not tell the
		 * application otherwise.
		 */
		mbedtls_ssl_session_free(&session);
		goto bail;
	}
	mbedtls_ssl_session_free(&session);

	lwsl_tlssess("%s: %s\n", __func__, (const char *)&ts[1]);
	wsi->tls_session_reused = 1;

	/* keep our session list sorted in lru -> mru order */

	lws_dll2_remove(&ts->list);
	lws_dll2_add_tail(&ts->list, &wsi->a.vhost->tls_sessions);

	lws_tls_session_cache_unlock(wsi->a.vhost); /* } cache ------- */

	return 1;

bail:
	lws_tls_session_cache_unlock(wsi->a.vhost); /* } cache ------- */
	return 0;
}

int
lws_tls_backend_conn_info(struct lws *wsi, lws_tls_conn_info_t *ci)
{
	struct lws_tls_conn *conn = (struct lws_tls_conn *)wsi->io->tls.ssl;
	const char *p;

	p = mbedtls_ssl_get_version(&conn->ssl);
	if (p)
		lws_strncpy(ci->version, p, sizeof(ci->version));
	p = mbedtls_ssl_get_ciphersuite(&conn->ssl);
	if (p)
		lws_strncpy(ci->cipher, p, sizeof(ci->cipher));

	/* mbedtls has no api to tell us the negotiated group */

	return 0;
}

int
lws_tls_session_is_reused(struct lws *wsi)
{
#if defined(LWS_WITH_CLIENT)
	struct lws *nwsi = lws_get_network_wsi(wsi);

	if (!nwsi)
		return 0;

	return nwsi->tls_session_reused;
#else
	return 0;
#endif
}

static int
lws_tls_session_destroy_dll(struct lws_dll2 *d, void *user)
{
	lws_tls_scm_t *ts = lws_container_of(d, lws_tls_scm_t, list);

	__lws_tls_session_destroy(ts);

	return 0;
}

void
lws_tls_session_vh_destroy(struct lws_vhost *vh)
{
	lws_dll2_foreach_safe(&vh->tls_sessions, NULL,
			      lws_tls_session_destroy_dll);
}

static void
lws_tls_session_expiry_cb(lws_sorted_usec_list_t *sul)
{
	lws_tls_scm_t *ts = lws_container_of(sul, lws_tls_scm_t, sul_ttl);
	struct lws_vhost *vh = lws_dll2_owner_container(&ts->list,
						struct lws_vhost, tls_sessions);

	lws_tls_session_cache_lock(vh); /* ------- cache { */
	__lws_tls_session_destroy(ts);
	lws_tls_session_cache_unlock(vh); /* } cache ------- */
}

/*
 * Called after SSL_accept on the wsi
 */

int
lws_tls_session_new_mbedtls(struct lws *wsi)
{
	char buf[LWS_SESSION_TAG_LEN];
	mbedtls_ssl_context *msc;
	struct lws_vhost *vh;
	lws_tls_scm_t *ts;
	size_t nl;
	mbedtls_ssl_session temp_session;
#if (_LWS_ENABLED_LOGS & LLL_INFO)
	const char *disposition = "reuse";
#endif

	vh = wsi->a.vhost;
	if ((vh->options & LWS_SERVER_OPTION_DISABLE_TLS_SESSION_CACHE) ||
	    vh->being_destroyed)
		return 0;

	if (lws_tls_session_tag_from_wsi(wsi, buf, sizeof(buf)))
		return 0;

	nl = strlen(buf);

	msc = &wsi->io->tls.ssl->ssl;

	/*
	 * mbedtls clients run at VERIFY_OPTIONAL, so the handshake completes
	 * even when the peer cert did not verify... lws only decides about it
	 * afterwards, in lws_tls_client_confirm_peer_cert().  We are called
	 * from the handshake completion and again from lws_ssl_close(), ie,
	 * both before and after that decision, so check the result ourselves:
	 * a session from a connection we are going to reject must not enter
	 * the cache (nor evict a genuine entry from it).  This is what openssl
	 * gets from only caching in its new_session_cb.
	 */

	if (lws_mbedtls_verify_result(wsi)) {
		lwsl_tlssess("%s: %s: not caching unverified session\n",
			     __func__, buf);

		return 0;
	}

	mbedtls_ssl_session_init(&temp_session);

	lws_tls_session_cache_lock(vh); /* ------- cache { */

	ts = __lws_tls_session_lookup_by_name(vh, buf);

	if (!ts) {
		/*
		 * We have to make our own, new session
		 */

		if (lws_dll2_count(&vh->tls_sessions) &&
		    lws_dll2_count(&vh->tls_sessions) >=
					     vh->tls_session_cache_max) {

			/*
			 * We have reached the vhost's session cache limit,
			 * prune the LRU / head
			 */
			ts = lws_container_of(lws_dll2_get_head(&vh->tls_sessions),
					      lws_tls_scm_t, list);

			lwsl_tlssess("%s: pruning oldest session (hit max %u)\n",
				     __func__,
				     (unsigned int)vh->tls_session_cache_max);

			lws_vhost_lock(vh); /* -------------- vh { */
			__lws_tls_session_destroy(ts);
			lws_vhost_unlock(vh); /* } vh --------------  */
		}

		ts = lws_malloc(sizeof(*ts) + nl + 1, __func__);

		if (!ts)
			goto bail;

		memset(ts, 0, sizeof(*ts));
		memcpy(&ts[1], buf, nl + 1);

		ts->ser_data = lws_malloc(sizeof(*ts->ser_data), __func__);
		if (!ts->ser_data) {
			lws_free(ts);
			goto bail;
		}

		if (mbedtls_ssl_get_session(msc, &temp_session)) {
			lws_tls_session_ser_free(ts);
			lws_free(ts);
			/* no joy for whatever reason */
			goto bail;
		}

#if defined(LWS_HAVE_mbedtls_ssl_session_save)
		if (mbedtls_ssl_session_save(&temp_session, ts->ser_data->data,
					     sizeof(ts->ser_data->data),
					     &ts->ser_data->len)) {
			/* Serialization failed, cache entry will be invalid */
			lws_tls_session_ser_free(ts);
		}
#else
		/* Session save not supported in this mbedtls version */
		lws_tls_session_ser_free(ts);
#endif

		lws_dll2_add_tail(&ts->list, &vh->tls_sessions);

		__lws_tls_session_ttl_schedule(vh, &ts->sul_ttl,
				lws_tls_session_expiry_cb,
				(int64_t)vh->tls.tls_session_cache_ttl *
								LWS_US_PER_SEC);

#if (_LWS_ENABLED_LOGS & LLL_INFO)
		disposition = "new";
#endif
	} else {
		if (mbedtls_ssl_get_session(msc, &temp_session))
			/* no joy for whatever reason */
			goto bail;

		if (!ts->ser_data) {
			ts->ser_data = lws_malloc(sizeof(*ts->ser_data), __func__);
			if (!ts->ser_data)
				goto bail;
		}

#if defined(LWS_HAVE_mbedtls_ssl_session_save)
		if (mbedtls_ssl_session_save(&temp_session, ts->ser_data->data,
					     sizeof(ts->ser_data->data),
					     &ts->ser_data->len)) {
			/* Serialization failed, cache entry will be invalid */
			lws_tls_session_ser_free(ts);
		}
#else
		/* Session save not supported in this mbedtls version */
		lws_tls_session_ser_free(ts);
#endif

		/* keep our session list sorted in lru -> mru order */

		lws_dll2_remove(&ts->list);
		lws_dll2_add_tail(&ts->list, &vh->tls_sessions);
	}
	mbedtls_ssl_session_free(&temp_session);

	lws_tls_session_cache_unlock(vh); /* } cache ------- */

	lwsl_tlssess("%s: %s: %s %s, (%s:%u)\n", __func__,
		     wsi->lc.gutag, disposition, buf, vh->name,
		     (unsigned int)lws_dll2_count(&vh->tls_sessions));

	/*
	 * indicate we will hold on to the SSL_SESSION reference, and take
	 * responsibility to call SSL_SESSION_free() on it ourselves
	 */

	return 1;

bail:
	mbedtls_ssl_session_free(&temp_session);
	lws_tls_session_cache_unlock(vh); /* } cache ------- */

	return 0;
}

#if defined(LWS_TLS_SYNTHESIZE_CB)

/*
 * On openssl, there is an async cb coming when the server issues the session
 * information on the link, so we can pick it up and update the cache at the
 * right time.
 *
 * On mbedtls and some version at least of borning ssl, this cb is either not
 * part of the tls library apis or fails to arrive.
 */

void
lws_sess_cache_synth_cb(lws_sorted_usec_list_t *sul)
{
	struct lws_lws_tls *tls = lws_container_of(sul, struct lws_lws_tls,
						   sul_cb_synth);
	struct lws *wsi = lws_container_of(tls, struct lws_io_adjunct, tls)->wsi;

	lws_tls_session_new_mbedtls(wsi);
}
#endif

void
lws_tls_session_cache(struct lws_vhost *vh, uint32_t ttl)
{
	/* Default to 1hr max recommendation from RFC5246 F.1.4 */
	vh->tls.tls_session_cache_ttl = !ttl ? 3600 : ttl;
}

int
lws_tls_session_dump_save_flags(struct lws_vhost *vh, const char *host,
				uint16_t port, unsigned int flags,
				lws_tls_sess_cb_t cb_save, void *opq)
{
	/* there seems no serialization / deserialization helper in mbedtls */
	lwsl_warn("%s: only supported on openssl atm\n", __func__);

	return 1;
}

int
lws_tls_session_dump_load_flags(struct lws_vhost *vh, const char *host,
				uint16_t port, unsigned int flags,
				lws_tls_sess_cb_t cb_load, void *opq)
{
	/* there seems no serialization / deserialization helper in mbedtls */
	lwsl_warn("%s: only supported on openssl atm\n", __func__);

	return 1;
}
