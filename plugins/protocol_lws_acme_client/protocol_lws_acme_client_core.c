/*
 * libwebsockets ACME client protocol plugin
 *
 * Copyright (C) 2010 - 2022 Andy Green <andy@warmcat.com>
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
 *  This implementation follows draft 7 of the IETF standard, and falls back
 *  to whatever differences exist for Boulder's tls-sni-01 challenge.
 *  tls-sni-02 is also supported.
 */

#if !defined (LWS_PLUGIN_STATIC)
#if !defined(LWS_DLL)
#define LWS_DLL
#endif
#if !defined(LWS_INTERNAL)
#define LWS_INTERNAL
#endif
#include <libwebsockets.h>
#endif

#include "../../lib/tls/private-lib-tls.h"

#include <string.h>
#include <errno.h>
#include <stdlib.h>
#include <ctype.h>

#include <sys/stat.h>
#include <fcntl.h>
#include "lws-acme-client.h"

#if !defined(WIN32)
#include <sys/socket.h>
#include <sys/un.h>

#include "private-acme-client.h"

#if (_LWS_ENABLED_LOGS & (LLL_WARN | LLL_NOTICE))
static const char *
acme_state_name(lws_acme_state s)
{
	static const char *const n[] = {
		"DIRECTORY", "NEW-NONCE", "NEW-ACCOUNT", "NEW-ORDER",
		"AUTHZ", "START-CHALL", "POLLING", "POLLING-CSR",
		"DOWNLOAD-CERT", "CHALL-REASON", "FINISHED",
	};

	return s <= ACME_STATE_FINISHED ? n[s] : "unknown";
}
#endif

static void
acme_aging_next_cert(struct per_vhost_data__lws_acme_client *vhd);
static void
lws_acme_timer_cb(lws_sorted_usec_list_t *sul);
static void
acme_ipc_arm(struct per_vhost_data__lws_acme_client *vhd);

/*
 * Point a -latest[-fullchain].crt / -latest.key symlink at the newly
 * written timestamped file (linked by its basename, it is in the same
 * dir).  Whatever it pointed at before stays linked as -previous, which
 * the zone signer's ${DANE1/...} publishes the TLSA for.
 */

static void
acme_link_rotate(const char *latest, const char *written)
{
	const char *target = strrchr(written, '/') ? strrchr(written, '/') + 1 :
						     written;

#if defined(LWS_WITH_DIR)
	if (lws_dir_symlink_rotate(latest, target, "-latest", "-previous"))
		lwsl_err("%s: unable to link %s -> %s: %s\n", __func__, latest,
			 target, strerror(errno));
#else
	unlink(latest);
#if !defined(WIN32)
	if (symlink(target, latest))
		lwsl_err("%s: unable to link %s -> %s: %s\n", __func__, latest,
			 target, strerror(errno));
#endif
#endif
}

static void
acme_ipc_sign_jwt(struct per_vhost_data__lws_acme_client *vhd, char *jwt, size_t jwt_len)
{
	jwt[0] = '\0';
#if defined(LWS_WITH_JOSE)
	lws_system_blob_t *b = lws_system_get_blob(vhd->context, LWS_SYSBLOB_TYPE_EXT_AUTH1, 0);
	if (b) {
		size_t hex_len = lws_system_blob_get_size(b);
		if (hex_len > 0) {
			char hex[129];
			char temp[2048];
			struct lws_jwk jwk;
			uint8_t key[sizeof(hex) / 2];
			size_t klen;

			if (hex_len >= sizeof(hex)) hex_len = sizeof(hex) - 1;
			if (lws_system_blob_get(b, (uint8_t *)hex, &hex_len, 0))
				return;
			hex[hex_len] = '\0';

			/*
			 * The blob is the key as hex; a short or malformed one
			 * must not be padded out with whatever was already in
			 * the key buffer, or we sign with uninitialised bytes
			 */
			if (hex_len < 2 || (hex_len & 1))
				return;

			klen = hex_len / 2;
			if (lws_hex_to_byte_array(hex, key, (int)klen) !=
								(int)klen) {
				lwsl_vhost_err(vhd->vhost,
					       "acme: bad IPC auth key blob");

				return;
			}

			/*
			 * The key is on the stack: lws_malloc() is not exported
			 * to plugins, so a heap one could not be released by
			 * lws_jwk_destroy()'s lws_free_set_NULL() safely.  Take
			 * the element back off the jwk before destroying it.
			 */
			memset(&jwk, 0, sizeof(jwk));
			jwk.kty = LWS_GENCRYPTO_KTY_OCT;
			jwk.e[LWS_GENCRYPTO_OCT_KEYEL_K].len = (uint32_t)klen;
			jwk.e[LWS_GENCRYPTO_OCT_KEYEL_K].buf = key;

			/*
			 * "sub" tells the root daemon it is us: it takes the
			 * saves of keys and certs from nobody else, see the
			 * dnssec-monitor's monitor-ipc-auth.c
			 */
			uint64_t now = (uint64_t)time(NULL);
			lws_jwt_sign_compact(vhd->context, &jwk, "HS256", jwt, &jwt_len, temp, sizeof(temp),
			    "{\"iss\":\"acme-ipc\",\"aud\":\"dnssec-monitor\",\"sub\":\"acme-client\",\"iat\":%llu,\"nbf\":%llu,\"exp\":%llu}",
			    (unsigned long long)now, (unsigned long long)now, (unsigned long long)now + 300);

			jwk.e[LWS_GENCRYPTO_OCT_KEYEL_K].buf = NULL;
			jwk.e[LWS_GENCRYPTO_OCT_KEYEL_K].len = 0;
			lws_jwk_destroy(&jwk);
			lws_explicit_bzero(key, sizeof(key));
		}
	}
#endif
}

static int
acme_ipc_save_payload(struct per_vhost_data__lws_acme_client *vhd, const char *req, const char *domain, const char *filename, const char *payload, size_t payload_len)
{
	char header[3072];
	char jwt[2048] = {0};
	char esc_domain[512], esc_filename[512];
	int n;

	acme_ipc_sign_jwt(vhd, jwt, sizeof(jwt));

	/*
	 * The payload below is escaped as it is copied, but these header fields
	 * come from the on-disk config (a domain directory name, a common name)
	 * and would otherwise be able to close the JSON string and inject
	 * another "req" key into a request to the root-privileged daemon.  req
	 * is a literal at every call site and jwt is our own base64url compact
	 * JWS, so those two need no escaping
	 */
	lws_json_purify(esc_domain, domain, (int)sizeof(esc_domain), NULL);
	lws_json_purify(esc_filename, filename, (int)sizeof(esc_filename), NULL);

	int hlen = lws_snprintf(header, sizeof(header), "{\"req\":\"%s\",\"jwt\":\"%s\",\"domain\":\"%s\",\"subdomain\":\"%s\",\"zone\":\"", req, jwt, esc_domain, esc_filename);

	size_t est_len = (size_t)hlen + (payload_len * 2) + 4;
	char *dyn_buf = malloc(est_len);
	if (!dyn_buf)
		return 1;

	memcpy(dyn_buf, header, (size_t)hlen);
	size_t pos = (size_t)hlen;
	for (size_t i = 0; i < payload_len; i++) {
		char c = payload[i];
		if (c == '\n') { dyn_buf[pos++] = '\\'; dyn_buf[pos++] = 'n'; }
		else if (c == '\r') { dyn_buf[pos++] = '\\'; dyn_buf[pos++] = 'r'; }
		else if (c == '\t') { dyn_buf[pos++] = '\\'; dyn_buf[pos++] = 't'; }
		else if (c == '"') { dyn_buf[pos++] = '\\'; dyn_buf[pos++] = '"'; }
		else if (c == '\\') { dyn_buf[pos++] = '\\'; dyn_buf[pos++] = '\\'; }
		else { dyn_buf[pos++] = c; }
	}
	dyn_buf[pos++] = '"'; dyn_buf[pos++] = '}'; dyn_buf[pos++] = '\n';

	n = !vhd->ipc || lws_async_ipc_queue_payload(vhd->ipc, dyn_buf, pos);

	/* the payload may be a private key (save_key, save_auth_key) */
	lws_explicit_bzero(dyn_buf, pos);
	free(dyn_buf);

	if (n)
		return 1;

	/* each request is answered by exactly one line, see acme_ipc_line() */
	vhd->ipc_pending_saves++;
	acme_ipc_arm(vhd);

	return 0;
}

static void
lws_acme_core_trigger_resign(struct per_vhost_data__lws_acme_client *vhd)
{
	acme_ipc_save_payload(vhd, "trigger_resign", "none", "none", "", 0);
}

/* ask the root daemon for the account key it stored for the active cert */

static int
acme_ipc_get_auth_key(struct per_vhost_data__lws_acme_client *vhd)
{
	const char *fp = vhd->active_cert->pvop[LWS_TLS_SET_AUTH_PATH],
		   *domain = acme_cert_zone(vhd->active_cert),
		   *fn;
	char req[3072], jwt[2048], esc_domain[512], esc_fn[512];
	int n;

	if (!vhd->ipc || !fp || !domain)
		return 1;

	fn = strrchr(fp, '/');
	fn = fn ? fn + 1 : fp;

	acme_ipc_sign_jwt(vhd, jwt, sizeof(jwt));

	/* config-derived, so escaped before it enters the IPC JSON */
	lws_json_purify(esc_domain, domain, (int)sizeof(esc_domain), NULL);
	lws_json_purify(esc_fn, fn, (int)sizeof(esc_fn), NULL);

	n = lws_snprintf(req, sizeof(req), "{\"req\":\"get_auth_key\","
			 "\"jwt\":\"%s\",\"domain\":\"%s\","
			 "\"subdomain\":\"%s\"}\n", jwt, esc_domain, esc_fn);
	if ((size_t)n >= sizeof(req) - 1 ||
	    lws_async_ipc_queue_payload(vhd->ipc, req, (size_t)n))
		return 1;

	/* answered by exactly one line, see acme_ipc_line() */
	vhd->ipc_key_pending = 1;
	acme_ipc_arm(vhd);

	return 0;
}

/*
 * Ask the root daemon for the CSR waiting for the active cert, whose key its
 * client holds: the cert distribution server's stub filed it under the pki
 * root, where only the daemon can read it
 */

static int
acme_ipc_get_csr(struct per_vhost_data__lws_acme_client *vhd)
{
	const char *domain = acme_cert_zone(vhd->active_cert),
		   *cn = vhd->active_cert->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME];
	char req[3072], jwt[2048], esc_domain[512], esc_cn[512];
	int n;

	if (!vhd->ipc || !domain || !cn)
		return 1;

	acme_ipc_sign_jwt(vhd, jwt, sizeof(jwt));

	/* config-derived, so escaped before it enters the IPC JSON */
	lws_json_purify(esc_domain, domain, (int)sizeof(esc_domain), NULL);
	lws_json_purify(esc_cn, cn, (int)sizeof(esc_cn), NULL);

	n = lws_snprintf(req, sizeof(req), "{\"req\":\"get_csr\","
			 "\"jwt\":\"%s\",\"domain\":\"%s\","
			 "\"subdomain\":\"%s\"}\n", jwt, esc_domain, esc_cn);
	if ((size_t)n >= sizeof(req) - 1 ||
	    lws_async_ipc_queue_payload(vhd->ipc, req, (size_t)n))
		return 1;

	/* answered by exactly one line, see acme_ipc_line() */
	vhd->ipc_csr_pending = 1;
	acme_ipc_arm(vhd);

	return 0;
}

#else
static int
acme_ipc_save_payload(struct per_vhost_data__lws_acme_client *vhd, const char *req, const char *domain, const char *filename, const char *payload, size_t payload_len)
{
	return 1;
}

static void
lws_acme_core_trigger_resign(struct per_vhost_data__lws_acme_client *vhd)
{
}

static int
acme_ipc_get_auth_key(struct per_vhost_data__lws_acme_client *vhd)
{
	return 1;
}

static int
acme_ipc_get_csr(struct per_vhost_data__lws_acme_client *vhd)
{
	return 1;
}
#endif

static int
callback_chall_http01(struct lws *wsi, enum lws_callback_reasons reason,
        void *user, void *in, size_t len)
{
	struct lws_vhost *vhost = lws_get_vhost(wsi);
	/*
	 * The temp vhost's user is the vhd, not the acquisition: the vhost
	 * destroy is asynchronous and can leave wsi bound to it after the ac
	 * has been freed
	 */
	struct per_vhost_data__lws_acme_client *vhd = lws_vhost_user(vhost);
	uint8_t buf[LWS_PRE + 2048], *start = &buf[LWS_PRE], *p = start,
		*end = &buf[sizeof(buf) - 1];
	int n;

	if (!vhd)
		return lws_callback_http_dummy(wsi, reason, user, in, len);

	switch (reason) {
	case LWS_CALLBACK_HTTP:
		lwsl_wsi_notice(wsi, "CA connection received, key_auth %s",
			    vhd->chall_key_auth);

		if (lws_add_http_header_status(wsi, HTTP_STATUS_OK, &p, end)) {
			lwsl_wsi_warn(wsi, "add status failed");
			return -1;
		}

		if (lws_add_http_header_by_token(wsi,
					WSI_TOKEN_HTTP_CONTENT_TYPE,
					(unsigned char *)"text/plain", 10,
					&p, end)) {
			lwsl_wsi_warn(wsi, "add content_type failed");
			return -1;
		}

		n = (int)strlen(vhd->chall_key_auth);
		if (lws_add_http_header_content_length(wsi, (lws_filepos_t)n, &p, end)) {
			lwsl_wsi_warn(wsi, "add content_length failed");
			return -1;
		}

		if (lws_add_http_header_by_token(wsi,
					WSI_TOKEN_HTTP_CONTENT_DISPOSITION,
					(unsigned char *)"attachment", 10,
					&p, end)) {
			lwsl_wsi_warn(wsi, "add content_dispo failed");
			return -1;
		}

		if (lws_finalize_write_http_header(wsi, start, &p, end)) {
			lwsl_wsi_warn(wsi, "finalize http header failed");
			return -1;
		}

		lws_callback_on_writable(wsi);
		return 0;

	case LWS_CALLBACK_HTTP_WRITEABLE:
		p += lws_snprintf((char *)p, lws_ptr_diff_size_t(end, p), "%s",
				  vhd->chall_key_auth);
		// lwsl_notice("%s: len %d\n", __func__, lws_ptr_diff(p, start));
		if (lws_write(wsi, (uint8_t *)start, lws_ptr_diff_size_t(p, start),
			      LWS_WRITE_HTTP_FINAL) != lws_ptr_diff(p, start)) {
			lwsl_wsi_err(wsi, "_write content failed");
			return 1;
		}

		if (lws_http_transaction_completed(wsi))
			return -1;

		return 0;

	default:
		break;
	}

	return lws_callback_http_dummy(wsi, reason, user, in, len);
}

static const struct lws_protocols chall_http01_protocols[] = {
	{ "http", callback_chall_http01, 0, 0, 0, NULL, 0 },
	{ NULL, NULL, 0, 0, 0, NULL, 0 }
};

/*
 * The JWS alg to sign with, from the account key: RS256 for RSA, ES256 or
 * ES384 for an EC key on the matching curve (RFC 8555 6.2 / RFC 7518 3.1).
 * NULL if we have no alg the key can sign with.
 */

static int
acme_crv_is(const lws_gc_elem_t *crv, const char *name)
{
	size_t n = strlen(name);

	/* generated keys count the NUL in the element length, parsed ones don't */
	return crv->buf && (crv->len == n || (crv->len == n + 1 && !crv->buf[n])) &&
	       !memcmp(crv->buf, name, n);
}

static const char *
acme_jws_alg(const struct lws_jwk *jwk)
{
	switch (jwk->kty) {
	case LWS_GENCRYPTO_KTY_RSA:
		return "RS256";
	case LWS_GENCRYPTO_KTY_EC:
		if (acme_crv_is(&jwk->e[LWS_GENCRYPTO_EC_KEYEL_CRV], "P-256"))
			return "ES256";
		if (acme_crv_is(&jwk->e[LWS_GENCRYPTO_EC_KEYEL_CRV], "P-384"))
			return "ES384";
		break;
	default:
		break;
	}

	return NULL;
}

static int
jws_create_packet(struct lws_jwe *jwe, const char *payload, size_t len,
		  const char *nonce, const char *url, const char *kid,
		  char *out, size_t out_len, struct lws_context *context)
{
	char *buf, *start, *p, *end, *p1, *end1;
	struct lws_jws jws;
	int n, m;

	lws_jws_init(&jws, &jwe->jwk, context);

	/*
	 * This buffer is local to the function, the actual output is prepared
	 * into out.  Only the plaintext protected header
	 * (which contains the public key, 512 bytes for 4096b) goes in
	 * here temporarily.
	 */
	n = LWS_PRE + 2048;
	buf = malloc((unsigned int)n);
	if (!buf) {
		lwsl_warn("%s: malloc %d failed\n", __func__, n);
		return -1;
	}

	p = start = buf + LWS_PRE;
	end = buf + n - LWS_PRE - 1;

	/*
	 * temporary JWS protected header plaintext
	 */
	if (!jwe->jose.alg || !jwe->jose.alg->alg)
		goto bail;

	/* the header names the alg we will actually sign with */
	p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "{\"alg\":\"%s\"",
			  jwe->jose.alg->alg);
	if (kid)
		p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), ",\"kid\":\"%s\"", kid);
	else {
		p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), ",\"jwk\":");
		m = lws_ptr_diff(end, p);
		n = lws_jwk_export(&jwe->jwk, 0, p, &m);
		if (n < 0) {
			lwsl_notice("failed to export jwk\n");
			goto bail;
		}
		p += n;
	}
	p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), ",\"url\":\"%s\"", url);
	p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), ",\"nonce\":\"%s\"}", nonce);

	/*
	 * prepare the signed outer JSON with all the parts in
	 */
	p1 = out;
	end1 = out + out_len - 1;

	p1 += lws_snprintf(p1, lws_ptr_diff_size_t(end1, p1), "{\"protected\":\"");
	jws.map_b64.buf[LJWS_JOSE] = p1;
	n = lws_jws_base64_enc(start, lws_ptr_diff_size_t(p, start), p1, lws_ptr_diff_size_t(end1, p1));
	if (n < 0) {
		lwsl_notice("%s: failed to encode protected\n", __func__);
		goto bail;
	}
	jws.map_b64.len[LJWS_JOSE] = (uint32_t)n;
	p1 += n;

	p1 += lws_snprintf(p1, lws_ptr_diff_size_t(end1, p1), "\",\"payload\":\"");
	jws.map_b64.buf[LJWS_PYLD] = p1;
	n = lws_jws_base64_enc(payload, len, p1, lws_ptr_diff_size_t(end1, p1));
	if (n < 0) {
		lwsl_notice("%s: failed to encode payload\n", __func__);
		goto bail;
	}
	jws.map_b64.len[LJWS_PYLD] = (uint32_t)n;
	p1 += n;

	p1 += lws_snprintf(p1, lws_ptr_diff_size_t(end1, p1), "\",\"signature\":\"");

	/*
	 * taking the b64 protected header and the b64 payload, sign them
	 * and place the signature into the packet
	 */
	n = lws_jws_sign_from_b64(&jwe->jose, &jws, p1, lws_ptr_diff_size_t(end1, p1));
	if (n < 0) {
		lwsl_notice("sig gen failed\n");

		goto bail;
	}
	jws.map_b64.buf[LJWS_SIG] = p1;
	jws.map_b64.len[LJWS_SIG] = (uint32_t)n;

	p1 += n;
	p1 += lws_snprintf(p1, lws_ptr_diff_size_t(end1, p1), "\"}");

	free(buf);

	return lws_ptr_diff(p1, out);

bail:
	lws_jws_destroy(&jws);
	free(buf);

	return -1;
}

static int
callback_acme_client(struct lws *wsi, enum lws_callback_reasons reason,
		void *user, void *in, size_t len);

#define LWS_PLUGIN_PROTOCOL_LWS_ACME_CLIENT \
{ \
	"lws-acme-client-core", \
	callback_acme_client, \
	0, \
	512, \
	0, (void *)&acme_core_ops, 0 \
}


static int
lws_acme_report_status(struct lws_vhost *v, int state, const char *json)
{
	lws_callback_vhost_protocols_vhost(v, LWS_CALLBACK_VHOST_CERT_UPDATE,
					   (void *)json, (unsigned int)state);

	return 0;
}

/*
 * Notice: trashes i and url
 */
static struct lws *
lws_acme_client_connect(struct lws_context *context, struct lws_vhost *vh,
		struct lws **pwsi, struct lws_client_connect_info *i,
		char *url, const char *method)
{
	const char *p;
	char path[200];
	lws_parse_uri_t *puri;
	struct lws *wsi;

	memset(i, 0, sizeof(*i));
	i->port = 443;
	puri = lws_parse_uri_create(url);
	if (!puri) {
		lwsl_err("unable to parse uri %s\n", url);
		return NULL;
	}

	{
		const struct lws_protocols *prot = lws_vhost_name_to_protocol(vh, "lws-acme-client-core");
		struct per_vhost_data__lws_acme_client *vhd = prot ? 
			(struct per_vhost_data__lws_acme_client *)lws_protocol_vh_priv_get(vh, prot) : NULL;
		
		if (vhd && vhd->active_cert && vhd->active_cert->pvop[LWS_TLS_SET_DIR_URL]) {
			lws_parse_uri_t *puri_dir = lws_parse_uri_create(vhd->active_cert->pvop[LWS_TLS_SET_DIR_URL]);
			if (puri_dir) {
				if (strcmp(puri_dir->host, puri->host)) {
					lwsl_err("ACME SSRF attempt blocked! URL %s doesn't match dir host %s\n", url, puri_dir->host);
					lws_parse_uri_destroy(&puri);
					lws_parse_uri_destroy(&puri_dir);
					return NULL;
				}
				lws_parse_uri_destroy(&puri_dir);
			}
		}
	}

	i->address = puri->host;
	i->port = puri->port;
	p = puri->path;

	/* add back the leading / on path */
	if (p[0] != '/') {
		path[0] = '/';
		lws_strncpy(path + 1, p, sizeof(path) - 1);
		i->path = path;
	} else
		i->path = p;

	i->context = context;
	i->vhost = vh;
	/*
	 * The host check above is only applied to URLs we connect to
	 * ourselves.  If lws followed a 3xx for us, it would go to whatever
	 * host the Location names and the handshake would rebuild and send
	 * our signed JWS (contact, order identifiers, CSR) there.  RFC 8555
	 * has no step that redirects, so a 3xx is just a failed step
	 */
	i->ssl_connection = LCCSCF_USE_SSL | LCCSCF_HTTP_NO_FOLLOW_REDIRECT;
	i->host = i->address;
	i->origin = i->address;
	i->method = method;
	i->pwsi = pwsi;
	i->protocol = "lws-acme-client-core";
	/*
	 * Pin http/1.1: if we let the context default ALPN be offered, CAs
	 * like LE negotiate h2, and the h1 transaction wedges trying to adopt
	 * the h2 mux instead of issuing the request, with no error
	 */
	i->alpn = "http/1.1";

	wsi = lws_client_connect_via_info(i);
	if (!wsi) {
		lws_snprintf(path, sizeof(path) - 1,
			     "Unable to connect to %s", url);
		lwsl_notice("%s: %s\n", __func__, path);
		lws_acme_report_status(vh, LWS_CUS_FAILED, path);
	} else {
        lwsl_vhost_notice(vh, "ACME Network Call Initiated: %s %s [wsi=%p]", method, url, wsi);
    }

	if (puri)
		lws_parse_uri_destroy(&puri);

	return wsi;
}

/*
 * The private key for the cert we are asking for: scrub it before letting it
 * go, whether the attempt is over or we are about to make another
 */

static void
acme_privkey_discard(struct acme_connection *ac)
{
	if (!ac->alloc_privkey_pem)
		return;

	lws_explicit_bzero(ac->alloc_privkey_pem, ac->len_privkey_pem);
	free(ac->alloc_privkey_pem);
	ac->alloc_privkey_pem = NULL;
	ac->len_privkey_pem = 0;
}

/* the acquisition and everything it collected */

static void
acme_connection_free(struct acme_connection *ac)
{
	acme_privkey_discard(ac);
	acme_cert_rx_free(&ac->crx);
	free(ac->csr);
	free(ac);
}

static void
lws_acme_finished(struct per_vhost_data__lws_acme_client *vhd)
{
	lwsl_notice("%s\n", __func__);

	lws_sul_cancel(&vhd->sul_watchdog);

	if (vhd->ac) {
		/*
		 * We must not try to close ac->cwsi here: if the connection
		 * was adopted into h2 by ALPN, it became an internal nwsi that
		 * we get no close notification for, so the pointer can name an
		 * already-freed wsi.  h1 transaction connections clean up via
		 * their own lws timeouts, and CLIENT_CONNECTION_ERROR /
		 * CLOSED_CLIENT_HTTP null ac->cwsi as they go.
		 */
		vhd->ac->cwsi = NULL;

		if (vhd->ac->vhost)
			lws_vhost_destroy(vhd->ac->vhost);
		acme_connection_free(vhd->ac);
	}

	/* acme_cb_dir's accumulator pointed into the ac we just freed */

	vhd->dest = NULL;
	vhd->pos = 0;
	vhd->len = 0;

	lws_jwk_destroy(&vhd->jwk);

	/*
	 * This runs at the end of each acquisition attempt, not on vhost
	 * destroy: dns_base_dir, the cert_configs list and the periodic
	 * aging timer are persistent state and must survive it
	 */

	vhd->ac = NULL;
#if defined(LWS_WITH_ESP32)
	lws_esp32.acme = 0; /* enable scanning */
#endif
}

/*
 * The acquisition is over, one way or the other: look at the certs again
 * soon, rather than at the next hourly evaluation, since the one that ended
 * stopped the last evaluation before it reached the certs after it
 */

static void
acme_evaluate_again(struct per_vhost_data__lws_acme_client *vhd)
{
	lws_sul_schedule(vhd->context, 0, &vhd->sul_aging, lws_acme_timer_cb,
			 5 * LWS_US_PER_SEC);
}

/* end the acquisition in progress as a failure, and back off that cert */

static void
acme_fail_acquisition(struct per_vhost_data__lws_acme_client *vhd,
		      const char *reason)
{
	if (vhd->ops && vhd->ops->challenge_cleanup)
		vhd->ops->challenge_cleanup(vhd->vhost, vhd->challenge_priv);

	lws_acme_report_status(vhd->vhost, LWS_CUS_FAILED, reason);
	lws_acme_finished(vhd);

	if (vhd->active_cert) {
		acme_renew_failed(vhd->active_cert, lws_now_usecs());

		lwsl_vhost_warn(vhd->vhost, "acme: %s: failed acquisition #%d "
				"(%s), next attempt in %llds",
				vhd->active_cert->pvop[
					LWS_TLS_REQ_ELEMENT_COMMON_NAME] ?
				vhd->active_cert->pvop[
					LWS_TLS_REQ_ELEMENT_COMMON_NAME] :
					"unknown",
				vhd->active_cert->fail_count,
				reason ? reason : "unknown",
				(long long)((vhd->active_cert->retry_not_before -
					     lws_now_usecs()) / LWS_USEC_PER_SEC));
	}

	acme_evaluate_again(vhd);
}

/*
 * IPC with the root daemon
 *
 * Every request we send is answered by one line (see acme_ipc_line()), and
 * we must never take one request's answer for another's.  So when anything
 * goes wrong with the connection, or an answer does not come in time, we
 * drop the connection with everything outstanding on it, and treat each
 * outstanding request as failed: late answers on the old connection can't
 * reach us, and a fresh connection starts with nothing outstanding.
 */

#define ACME_IPC_REPLY_TIMEOUT_US (30 * LWS_US_PER_SEC)

static int
acme_ipc_cb(const struct lws_async_ipc_cb_args *args);
static void
acme_ipc_fail_cb(lws_sorted_usec_list_t *sul);

static int
acme_ipc_open(struct per_vhost_data__lws_acme_client *vhd)
{
	struct lws_async_ipc_info ipc_info;

	memset(&ipc_info, 0, sizeof(ipc_info));
	ipc_info.cx		= vhd->context;
	ipc_info.uds_path	= vhd->ipc_uds_path;
	ipc_info.cb		= acme_ipc_cb;
	ipc_info.opaque		= vhd;

	vhd->ipc = lws_async_ipc_create(&ipc_info);

	return !vhd->ipc;
}

/* (re)start the reply timeout if anything is outstanding, else stop it */

static void
acme_ipc_arm(struct per_vhost_data__lws_acme_client *vhd)
{
	if (vhd->ipc_failing)
		return; /* the failure handling is already scheduled */

	if (vhd->ipc_pending_saves || vhd->ipc_key_pending ||
	    vhd->ipc_csr_pending || vhd->aging_current_cert)
		lws_sul_schedule(vhd->context, 0, &vhd->sul_ipc,
				 acme_ipc_fail_cb, ACME_IPC_REPLY_TIMEOUT_US);
	else
		lws_sul_cancel(&vhd->sul_ipc);
}

/*
 * Handled from the event loop rather than from inside the async ipc callback
 * that reports it: the connection can fail synchronously inside
 * lws_async_ipc_queue_payload(), ie, while a caller is still using the state
 * the failure handling would free
 */

static void
acme_ipc_fail(struct per_vhost_data__lws_acme_client *vhd)
{
	vhd->ipc_failing = 1;
	lws_sul_schedule(vhd->context, 0, &vhd->sul_ipc, acme_ipc_fail_cb, 1);
}

/*
 * Drop the connection and everything outstanding on it.  An aging validity
 * check that was waiting counts as failed, and aging moves on to the next
 * cert, on a new connection.  The caller deals with an acquisition that was
 * waiting for its account key, or its client's CSR.
 */

static void
acme_ipc_abandon(struct per_vhost_data__lws_acme_client *vhd)
{
	lws_sul_cancel(&vhd->sul_ipc);
	vhd->ipc_failing = 0;
	vhd->ipc_pending_saves = 0;
	vhd->ipc_key_pending = 0;
	vhd->ipc_csr_pending = 0;
	vhd->ipc_rx.len = 0;
	lws_explicit_bzero(vhd->ipc_rx.buf, sizeof(vhd->ipc_rx.buf));

	lws_async_ipc_destroy(&vhd->ipc);
	if (acme_ipc_open(vhd))
		lwsl_vhost_err(vhd->vhost, "acme: unable to recreate IPC");

	if (vhd->aging_current_cert) {
		lwsl_vhost_warn(vhd->vhost, "acme_aging: validity check abandoned");
		vhd->aging_current_cert = lws_dll2_get_next(vhd->aging_current_cert);
		acme_aging_next_cert(vhd);
	}
}

static void
acme_ipc_fail_cb(lws_sorted_usec_list_t *sul)
{
	struct per_vhost_data__lws_acme_client *vhd = lws_container_of(sul,
			struct per_vhost_data__lws_acme_client, sul_ipc);
	int had_saves = vhd->ipc_pending_saves, had_key = vhd->ipc_key_pending,
	    had_csr = vhd->ipc_csr_pending;

	lwsl_vhost_warn(vhd->vhost, "acme: IPC with the root daemon failed or "
			"stalled with %d save(s)%s%s%s outstanding", had_saves,
			had_key ? ", the account key" : "",
			had_csr ? ", the client's CSR" : "",
			vhd->aging_current_cert ? " and a validity check" : "");

	acme_ipc_abandon(vhd);

	/*
	 * what this acquisition asked the daemon to store may not be stored,
	 * or it can't go on without the account key or CSR it was waiting for
	 */
	if ((had_saves || had_key || had_csr) && vhd->ac)
		acme_fail_acquisition(vhd, "IPC with the root daemon failed");
}

/*
 * If any single acquisition attempt wedges (eg, the CA connection stops
 * responding, or a connection error is not noticed), the busy marker vhd->ac
 * would otherwise block all future renewal attempts until restart
 */
static void
lws_acme_watchdog_cb(lws_sorted_usec_list_t *sul)
{
	struct per_vhost_data__lws_acme_client *vhd = lws_container_of(sul,
			struct per_vhost_data__lws_acme_client, sul_watchdog);

	if (!vhd->ac)
		return;

#if (_LWS_ENABLED_LOGS & LLL_WARN)
	{
		const char *cn = vhd->active_cert ?
				vhd->active_cert->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME] : NULL;
		lwsl_vhost_warn(vhd->vhost, "ACME transaction watchdog timeout for %s "
				"(state %s), abandoning this attempt",
				cn ? cn : "unknown",
				acme_state_name(vhd->ac->state));
	}
#endif

	/*
	 * Answers still owed to this attempt must not be counted against
	 * anything later, so they go with it
	 */
	if (vhd->ipc_pending_saves || vhd->ipc_key_pending ||
	    vhd->ipc_csr_pending)
		acme_ipc_abandon(vhd);

	acme_fail_acquisition(vhd, "ACME transaction watchdog timeout");
}


/*
 * The account key, and so our account at the CA, last from one acquisition
 * to the next.  Where the root daemon stores it, only it can read it, so if
 * we can't load it ourselves, we ask the daemon for it, and only make a new
 * key, and so a new account, when it has none either.  Given the same key,
 * the CA's newAccount answers with the account we already have.
 */

/* is the key in vhd->jwk one we can sign with?  If not, it is dropped */

static int
acme_auth_key_usable(struct per_vhost_data__lws_acme_client *vhd,
		     const char *from)
{
	if (acme_jws_alg(&vhd->jwk))
		return 1;

	/* we make P-256 keys, but an older or imported one may differ */
	lwsl_vhost_err(vhd->vhost, "acme: account key %s is not RSA, "
		       "P-256 or P-384, unable to sign with it", from);
	lws_jwk_destroy(&vhd->jwk);

	return 0;
}

/* make a new account key in vhd->jwk, and store it */

static int
acme_auth_key_create(struct per_vhost_data__lws_acme_client *vhd)
{
	struct lws_genec_ctx ecdsa;
	int n;

	vhd->jwk.kty = LWS_GENCRYPTO_KTY_EC;

	lwsl_notice("Generating ACME P-256 keypair... "
			"will take a little while\n");

	memset(&ecdsa, 0, sizeof(ecdsa));

	if (lws_genecdsa_create(&ecdsa, vhd->context, NULL)) {
		lwsl_vhost_warn(vhd->vhost, "failed to create ecdsa ctx");
		return 1;
	}

	n = lws_genecdsa_new_keypair(&ecdsa, "P-256", vhd->jwk.e);
	lws_genec_destroy(&ecdsa);

	if (n) {
		lwsl_vhost_warn(vhd->vhost, "failed to create keypair");
		return 1;
	}

	lwsl_notice("...keypair generated\n");

	if (lws_jwk_save(&vhd->jwk, vhd->active_cert->pvop[LWS_TLS_SET_AUTH_PATH])) {
		const char *fp = vhd->active_cert->pvop[LWS_TLS_SET_AUTH_PATH];
		const char *fn = strrchr(fp, '/');
		int buflen = 4096, r = -1;
		char *buf;

		lwsl_vhost_notice(vhd->vhost, "falling back to ACME footprint IPC to save %s", fp);

		/*
		 * Q-35/Q-31: the unprivileged ACME client cannot write the
		 * real key path, so it exports the JWK into heap and relays
		 * it to the privileged daemon via acme_ipc_save_payload(),
		 * which stores it at the real path.  The private key never
		 * touches the filesystem on this side.
		 */

		buf = malloc((size_t)buflen);
		if (buf) {
			int n = lws_jwk_export(&vhd->jwk, LWSJWKF_EXPORT_PRIVATE,
					       buf, &buflen);

			if (n > 0)
				r = acme_ipc_save_payload(vhd, "save_auth_key",
					acme_cert_zone(vhd->active_cert),
					fn ? fn + 1 : fp, buf, (size_t)n);

			lws_explicit_bzero(buf, 4096);
			free(buf);
		}

		if (r) {
			lwsl_vhost_warn(vhd->vhost, "unable to save %s via footprint IPC", fp);
			return 1;
		}
	}

	return 0;
}

/* we have the account key: start talking to the CA */

static void
acme_acquisition_connect(struct per_vhost_data__lws_acme_client *vhd)
{
	char buf[128];

	lws_acme_report_status(vhd->vhost, LWS_CUS_CREATE_KEYS,
			"Auth keys ready");

	/*
	 * So if we don't have it, the first job is get the directory.
	 *
	 * If we already have the directory, jump straight into trying
	 * to register our key.
	 *
	 * We always try to register the key... if it's not the first
	 * time, the CA answers with the account it already has for it
	 */
	if (!vhd->ac->urls[0][0]) {
		vhd->ac->state = ACME_STATE_DIRECTORY;
		lws_snprintf(buf, sizeof(buf) - 1, "%s",
				vhd->active_cert->pvop[LWS_TLS_SET_DIR_URL]);
	} else {
		vhd->ac->state = ACME_STATE_NEW_ACCOUNT;
		lws_snprintf(buf, sizeof(buf) - 1, "%s",
				vhd->ac->urls[JAD_NEW_ACCOUNT_URL]);
	}

	if (lws_acme_client_connect(vhd->context, vhd->vhost,
				&vhd->ac->cwsi, &vhd->ac->i, buf, "GET"))
		return;

	/* it can fail before it returns, and then it is already over */
	if (vhd->ac)
		acme_fail_acquisition(vhd, "unable to connect to the CA");
}

/*
 * The root daemon's answer to get_auth_key: the stored key as base64url of
 * its JWK, or that there is none.  The line holds the private key, so the
 * caller scrubs it after.
 */

static void
acme_ipc_auth_key(struct per_vhost_data__lws_acme_client *vhd,
		  const char *line, size_t len, int ok)
{
#if (_LWS_ENABLED_LOGS & (LLL_WARN | LLL_NOTICE))
	const char *cn = vhd->active_cert->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME];
#endif

	if (!ok) {
		if (lws_json_simple_strcmp(line, len, "\"none\":", "true")) {
			/* not that it has none, so we must not replace it */
			lwsl_vhost_warn(vhd->vhost, "acme: %s: root daemon could "
					"not give us the account key: %.*s", cn,
					(int)len, line);
			acme_fail_acquisition(vhd, "account key unavailable");
			return;
		}

		lwsl_vhost_notice(vhd->vhost, "acme: %s: no account key stored, "
				  "making one (and so a new account)", cn);
		if (acme_auth_key_create(vhd)) {
			acme_fail_acquisition(vhd, "unable to make an account key");
			return;
		}
		acme_acquisition_connect(vhd);
		return;
	}

	if (acme_ipc_auth_key_import(line, len, &vhd->jwk)) {
		acme_fail_acquisition(vhd, "root daemon's account key malformed");
		return;
	}

	if (!acme_auth_key_usable(vhd, "from the root daemon")) {
		acme_fail_acquisition(vhd, "no usable account key");
		return;
	}

	lwsl_vhost_notice(vhd->vhost, "acme: %s: using the stored account key",
			  cn);
	acme_acquisition_connect(vhd);
}

/*
 * Get the account key, then go on to the CA.  Returns nonzero if the
 * acquisition failed here, which has then already been dealt with.
 */

static int
acme_acquisition_auth_key(struct per_vhost_data__lws_acme_client *vhd)
{
	const char *auth_path = vhd->active_cert->pvop[LWS_TLS_SET_AUTH_PATH];

	lws_acme_report_status(vhd->vhost, LWS_CUS_CREATE_KEYS,
			"Getting the account key");

	if (!lws_jwk_load(&vhd->jwk, auth_path, NULL, NULL)) {
		if (!acme_auth_key_usable(vhd, auth_path)) {
			acme_fail_acquisition(vhd, "no usable account key");
			return 1;
		}
		acme_acquisition_connect(vhd);
		return 0;
	}

	/* it goes on in acme_ipc_auth_key() when the daemon answers */
	if (!acme_ipc_get_auth_key(vhd))
		return 0;

	/* there's no daemon to ask: it's ours to make */
	if (acme_auth_key_create(vhd)) {
		acme_fail_acquisition(vhd, "unable to make an account key");
		return 1;
	}
	acme_acquisition_connect(vhd);

	return 0;
}

/*
 * The root daemon's answer to get_csr, for a cert whose key its client holds.
 * Without the CSR there is nothing to ask the CA to sign, so the attempt ends
 * before anything is asked of the CA.
 */

static void
acme_ipc_csr(struct per_vhost_data__lws_acme_client *vhd, const char *line,
	     size_t len, int ok)
{
	if (ok)
		vhd->ac->csr = acme_ipc_csr_dup(line, len);

	if (!vhd->ac->csr) {
		lwsl_vhost_warn(vhd->vhost, "acme: %s: root daemon gave us no "
				"usable CSR from its client: %.*s",
				vhd->active_cert->pvop[
					LWS_TLS_REQ_ELEMENT_COMMON_NAME],
				(int)len, line);
		acme_fail_acquisition(vhd, "no CSR from the cert's client");
		return;
	}

	lwsl_vhost_notice(vhd->vhost, "acme: %s: issuing for its client's CSR",
			  vhd->active_cert->pvop[
				LWS_TLS_REQ_ELEMENT_COMMON_NAME]);
	acme_acquisition_auth_key(vhd);
}

static int
lws_acme_start_acquisition(struct per_vhost_data__lws_acme_client *vhd,
		struct lws_vhost *v);

LWS_VISIBLE void
lws_acme_core_destroy_vhost(struct per_vhost_data__lws_acme_client *vhd);

static void
lws_acme_start_acquisition_cb(lws_sorted_usec_list_t *sul)
{
	struct per_vhost_data__lws_acme_client *vhd = lws_container_of(sul,
			struct per_vhost_data__lws_acme_client, sul_acquisition);

	lws_acme_start_acquisition(vhd, vhd->vhost);
}

static int
lws_acme_start_acquisition(struct per_vhost_data__lws_acme_client *vhd,
		struct lws_vhost *v)
{
	/* ...and we were given enough info to do the update? */

	if (!vhd->active_cert || !vhd->active_cert->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME])
		return -1;

	if (vhd->ac) {
		lwsl_vhost_notice(vhd->vhost, "acme: acquisition already in progress, ignoring trigger");
		return 0;
	}

	/*
	 * ...well... we should try to do something about it then...
	 */
	lwsl_vhost_notice(vhd->vhost, "ACME cert needs creating / updating: %s "
			"(via vhost %s)", vhd->active_cert->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME], lws_get_vhost_name(vhd->vhost));

	vhd->ac = malloc(sizeof(*vhd->ac));
	if (!vhd->ac) {
		lwsl_vhost_err(vhd->vhost, "acme: OOM allocating acquisition");

		return 1;
	}
	memset(vhd->ac, 0, sizeof(*vhd->ac));

	/* a healthy acquisition, including the 20s dns-01 propagation wait
	 * and LE-side validation polling, completes in well under this; the
	 * watchdog unwedges stuck ones */
	lws_sul_schedule(vhd->context, 0, &vhd->sul_watchdog,
			 lws_acme_watchdog_cb, 600 * LWS_US_PER_SEC);

	vhd->ac->real_vh_port = lws_get_vhost_port(vhd->vhost);
	vhd->ac->real_vh_name = lws_get_vhost_name(vhd->vhost);
	vhd->ac->real_vh_iface = lws_get_vhost_iface(vhd->vhost);

	lws_acme_report_status(vhd->vhost, LWS_CUS_STARTING, NULL);

	if (!vhd->active_cert->client_key)
		return acme_acquisition_auth_key(vhd);

	/*
	 * Its client holds the key, so the CSR is the client's: we have it
	 * before we ask anything of the CA, rather than find at the finalize
	 * that there is none.  It goes on in acme_ipc_csr() when the daemon
	 * answers; only the daemon can read where it was filed.
	 */
	if (!acme_ipc_get_csr(vhd))
		return 0;

	acme_fail_acquisition(vhd, "no root daemon to get the client's CSR from");

	return 1;
}

LWS_VISIBLE int
lws_acme_core_cert_aging(struct per_vhost_data__lws_acme_client *vhd,
			 const struct lws_acme_cert_aging_args *caa);

static void
lws_acme_timer_cb(lws_sorted_usec_list_t *sul)
{
    struct per_vhost_data__lws_acme_client *vhd =
        lws_container_of(sul, struct per_vhost_data__lws_acme_client, sul_aging);

    /* first, so an evaluation can bring the next one forward */
    lws_sul_schedule(vhd->context, 0, &vhd->sul_aging, lws_acme_timer_cb, 3600 * LWS_US_PER_SEC);
    lws_acme_core_cert_aging(vhd, NULL);
}

/*
 * Bring our certs up to date with the conf.d files, see acme-configs.c.  Ones
 * that went or changed can only be freed when nothing is using any: no
 * evaluation is walking them and no acquisition is under way or about to
 * start.  Then active_cert is left over from the last acquisition, and must
 * not be left pointing at one that goes.
 */

static void
acme_configs_rescan(struct per_vhost_data__lws_acme_client *vhd)
{
	struct acme_sync s;

	memset(&s, 0, sizeof(s));
	s.owner		= &vhd->cert_configs;
	s.base_dir	= vhd->dns_base_dir;
	s.may_free	= !vhd->ac && !vhd->aging_current_cert &&
			  lws_dll2_is_detached(&vhd->sul_acquisition.list);

	if (s.may_free)
		vhd->active_cert = NULL;

	acme_configs_sync(&s);

	if (s.added || s.removed)
		lwsl_vhost_notice(vhd->vhost, "acme: %d certs configured (%d "
				  "new or changed, %d gone)",
				  (int)lws_dll2_count(&vhd->cert_configs),
				  s.added, s.removed);
}

#if defined(LWS_WITH_SYS_SMD)

/*
 * {"acme":"force-reissue","domain":"example.com",
 *  "common-name":"www.example.com"} on LWSSMDCL_CERTS asks for the cert we
 * manage for that common-name in that domain to be issued now, however much
 * validity it has left, if any, and even if it is backing off after failures.
 *
 * It's taken up when the next evaluation starts, which is brought forward to
 * now: that's when we look at the conf.d files again, so a cert the monitor
 * only just added can be asked for straight away.  If an evaluation or an
 * acquisition is already under way, it waits until that is over.  Either way
 * the requester is told on LWSSMDCL_CERTS what came of it,
 *
 * {"acme":"force-reissue-result","domain":"example.com",
 *  "common-name":"www.example.com","status":"ok"}
 *
 * or "status":"error" with a "msg" saying why.
 *
 * A cert whose key its client holds can't be issued until the client sends a
 * CSR, so forcing its reissue leaves the request with the root daemon for the
 * client to be told of, see acme_client_key_not_due().
 *
 * {"acme":"csr-waiting","domain":"example.com",
 *  "common-name":"www.example.com"} is from the cert distribution server: such
 * a client's CSR is waiting.  It brings the evaluation forward too, so the
 * client is not kept waiting until the next hourly one.
 */

#define ACME_FORCED_MAX 16

struct acme_forced {
	lws_dll2_t	list;
	char		domain[128];
	char		cn[128];
};

static const char * const acme_smd_paths[] = {
	"acme",
	"domain",
	"common-name",
};

struct acme_smd_req {
	char acme[32];
	char domain[128];
	char cn[128];
};

static signed char
acme_smd_req_cb(struct lejp_ctx *ctx, char reason)
{
	struct acme_smd_req *r = (struct acme_smd_req *)ctx->user;

	if (reason != LEJPCB_VAL_STR_END || !ctx->path_match)
		return 0;

	switch (ctx->path_match - 1) {
	case 0:
		lws_strncpy(r->acme, ctx->buf, sizeof(r->acme));
		break;
	case 1:
		lws_strncpy(r->domain, ctx->buf, sizeof(r->domain));
		break;
	case 2:
		lws_strncpy(r->cn, ctx->buf, sizeof(r->cn));
		break;
	}

	return 0;
}

/* domain and cn are plausible hostnames, so they can go in the JSON as-is */

static void
acme_forced_result(struct per_vhost_data__lws_acme_client *vhd,
		   const char *domain, const char *cn, const char *err)
{
	if (err)
		lwsl_vhost_warn(vhd->vhost, "acme: reissue of %s (%s) not "
				"forced: %s", cn, domain, err);
	else
		lwsl_vhost_notice(vhd->vhost, "acme: reissue of %s (%s) forced",
				  cn, domain);

	if (lws_smd_msg_printf(vhd->context, LWSSMDCL_CERTS,
			       "{\"acme\":\"force-reissue-result\","
			       "\"domain\":\"%s\",\"common-name\":\"%s\","
			       "\"status\":\"%s\"%s%s%s}", domain, cn,
			       err ? "error" : "ok", err ? ",\"msg\":\"" : "",
			       err ? err : "", err ? "\"" : ""))
		lwsl_vhost_warn(vhd->vhost, "acme: unable to say how the "
				"reissue of %s went", cn);
}

/*
 * The evaluation is starting with the configs up to date: take up the forced
 * reissues waiting for it.  err says why none can be done now, if so.
 */

static void
acme_forced_take(struct per_vhost_data__lws_acme_client *vhd, const char *err)
{
	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhd->forced)) {
		struct acme_forced *f = lws_container_of(d, struct acme_forced,
							 list);
		struct lws_acme_cert_config *cfg = NULL;

		if (!err) {
			cfg = acme_configs_find(&vhd->cert_configs, f->domain,
						f->cn);
			if (cfg)
				cfg->force_reissue = 1;
		}

		acme_forced_result(vhd, f->domain, f->cn, err ? err :
				   (cfg ? NULL : "the ACME client has no "
						 "config for this cert"));

		lws_dll2_remove(&f->list);
		free(f);
	} lws_end_foreach_dll_safe(d, d1);
}

static void
acme_forced_free_all(struct per_vhost_data__lws_acme_client *vhd)
{
	lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
				   lws_dll2_get_head(&vhd->forced)) {
		lws_dll2_remove(d);
		free(lws_container_of(d, struct acme_forced, list));
	} lws_end_foreach_dll_safe(d, d1);
}

static int
acme_smd_cb(void *opaque, lws_smd_class_t _class, lws_usec_t timestamp,
	    void *buf, size_t len)
{
	struct per_vhost_data__lws_acme_client *vhd =
			(struct per_vhost_data__lws_acme_client *)opaque;
	struct acme_smd_req r;
	struct acme_forced *f;
	struct lejp_ctx ctx;
	int m;

	memset(&r, 0, sizeof(r));
	lejp_construct(&ctx, acme_smd_req_cb, &r, acme_smd_paths,
		       LWS_ARRAY_SIZE(acme_smd_paths));
	m = lejp_parse(&ctx, (const uint8_t *)buf, (int)len);
	lejp_destruct(&ctx);

	if (m < 0)
		return 0;

	if (!strcmp(r.acme, "csr-waiting")) {
		/*
		 * The cert distribution server filed a CSR from a client that
		 * holds its cert's key.  Which cert it is for, and whether it
		 * is issued, is for the evaluation to find out from the root
		 * daemon: this only brings it forward, as below.
		 */
		lws_sul_schedule(vhd->context, 0, &vhd->sul_aging,
				 lws_acme_timer_cb, 1);
		return 0;
	}

	/* our own results come here too */
	if (strcmp(r.acme, "force-reissue"))
		return 0;

	/* nothing that isn't a hostname gets as far as being logged */
	if (!acme_valid_hostname(r.domain) || !acme_valid_hostname(r.cn))
		return 0;

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&vhd->forced)) {
		f = lws_container_of(d, struct acme_forced, list);
		if (!strcmp(f->domain, r.domain) && !strcmp(f->cn, r.cn))
			return 0; /* it's already waiting */
	} lws_end_foreach_dll(d);

	if (lws_dll2_count(&vhd->forced) >= ACME_FORCED_MAX) {
		acme_forced_result(vhd, r.domain, r.cn,
				   "too many reissues are waiting");
		return 0;
	}

	f = malloc(sizeof(*f));
	if (!f) {
		acme_forced_result(vhd, r.domain, r.cn, "OOM");
		return 0;
	}
	memset(f, 0, sizeof(*f));
	lws_strncpy(f->domain, r.domain, sizeof(f->domain));
	lws_strncpy(f->cn, r.cn, sizeof(f->cn));
	lws_dll2_add_tail(&f->list, &vhd->forced);

	/*
	 * Evaluate now, the timer puts itself back to hourly after.  If an
	 * evaluation or acquisition is already running this one declines, and
	 * the request waits for the next, which follows it soon
	 */
	lws_sul_schedule(vhd->context, 0, &vhd->sul_aging, lws_acme_timer_cb, 1);

	return 0;
}
#endif

/*
 * The CA issued the cert: note how long it is good for, so the log says what
 * we got, and so does the line saying it was stored
 */

static void
acme_cert_note_validity(struct per_vhost_data__lws_acme_client *vhd,
			struct acme_connection *ac, size_t leaf_len)
{
	union lws_tls_cert_info_results ir;
	struct lws_x509_cert *x = NULL;
	uint8_t *pem;

	ac->not_after = 0;

	pem = malloc(leaf_len + 1);
	if (!pem)
		return;
	memcpy(pem, ac->crx.pem, leaf_len);
	pem[leaf_len] = '\0';

	/* mbedtls needs the terminating NUL counted in the PEM's length */
	if (!lws_x509_create(&x)) {
		if (!lws_x509_parse_from_pem(x, pem, leaf_len + 1) &&
		    !lws_x509_info(x, LWS_TLS_CERT_INFO_VALIDITY_TO, &ir, 0))
			ac->not_after = ir.time;
		lws_x509_destroy(&x);
	}
	free(pem);

	if (ac->not_after)
		lwsl_vhost_notice(vhd->vhost, "acme: %s: the CA issued a cert "
				  "valid for %lld days, storing it",
				  vhd->active_cert->pvop[
					LWS_TLS_REQ_ELEMENT_COMMON_NAME],
				  (long long)((ac->not_after -
					(time_t)lws_now_secs()) / 86400));
	else
		lwsl_vhost_warn(vhd->vhost, "acme: %s: unable to read the "
				"dates of the cert the CA issued, storing it "
				"anyway", vhd->active_cert->pvop[
					LWS_TLS_REQ_ELEMENT_COMMON_NAME]);
}

/* the new cert is fetched and stored: the acquisition is over */

static void
acme_acquisition_succeeded(struct per_vhost_data__lws_acme_client *vhd)
{
	int superseded = vhd->ac && vhd->ac->csr_superseded;

	if (vhd->active_cert)
		lwsl_vhost_notice(vhd->vhost, "acme: %s: renewed, the new cert "
				  "is stored, valid for %lld more days",
				  vhd->active_cert->pvop[
					LWS_TLS_REQ_ELEMENT_COMMON_NAME],
				  (long long)(vhd->ac && vhd->ac->not_after ?
					(vhd->ac->not_after -
					 (time_t)lws_now_secs()) / 86400 : 0));

	lws_acme_finished(vhd);
	lws_acme_report_status(vhd->vhost, LWS_CUS_SUCCESS, NULL);
	/* cert fetched AND stored: clear its acquisition failure backoff */
	if (vhd->active_cert)
		acme_renew_succeeded(vhd->active_cert);

	/*
	 * Its client sent another CSR while this one was being issued, so the
	 * cert just stored is for a key the client may no longer have.  The
	 * newer CSR is issued without waiting for this cert to age, but no
	 * sooner than after a failure: a client that keeps replacing its CSR
	 * must not have us ask the CA for cert after cert.
	 */
	if (superseded && vhd->active_cert) {
		vhd->active_cert->reissue_owed = 1;
		lwsl_vhost_warn(vhd->vhost, "acme: %s: its client sent another "
				"CSR meanwhile, issuing that in %llds",
				vhd->active_cert->pvop[
					LWS_TLS_REQ_ELEMENT_COMMON_NAME],
				(long long)(acme_renew_failed(vhd->active_cert,
					lws_now_usecs()) / LWS_USEC_PER_SEC));
	}

	acme_evaluate_again(vhd);
}

/* the cert was fetched, and every save we asked the daemon for is answered */

static void
acme_ipc_saves_done(struct per_vhost_data__lws_acme_client *vhd)
{
	struct acme_connection *ac = vhd->ac;

	if (ac->save_refused) {
		/*
		 * If it was only noting the CSR as issued that failed, the
		 * cert is stored but its client is never told so: issue its
		 * CSR again once the backoff allows, rather than when the new
		 * cert is old enough
		 */
		if (ac->csr_marked && vhd->active_cert)
			vhd->active_cert->reissue_owed = 1;
		acme_fail_acquisition(vhd, ac->csr_marked ?
			"root daemon could not note the CSR as issued" :
			"root daemon could not store the cert");
		return;
	}

	/*
	 * The cert was for its client's CSR: only now that it is stored, have
	 * the daemon note that CSR as issued, so it stops waiting, and the
	 * cert distribution server knows the cert is the one for it.  Its
	 * answer brings us back here.
	 */
	if (ac->csr && !ac->csr_marked) {
		ac->csr_marked = 1;
		if (!acme_ipc_save_payload(vhd, "csr_issued",
				acme_cert_zone(vhd->active_cert),
				vhd->active_cert->pvop[
					LWS_TLS_REQ_ELEMENT_COMMON_NAME],
				ac->csr, strlen(ac->csr)))
			return;

		if (vhd->active_cert)
			vhd->active_cert->reissue_owed = 1;
		acme_fail_acquisition(vhd, "unable to tell the root daemon the "
					   "CSR is issued");
		return;
	}

	acme_acquisition_succeeded(vhd);
}

/*
 * A cert whose key its client holds is not being issued on this evaluation:
 * say why, since it can be for want of its client, however little life the
 * cert has left.  A reissue that was forced can't happen without a CSR either,
 * so it is left with the root daemon as a request the client is told of when
 * it next asks the cert distribution server, and the CSR it then sends is
 * issued whatever life the cert has left.
 */

static void
acme_client_key_not_due(struct per_vhost_data__lws_acme_client *vhd,
			struct lws_acme_cert_config *cfg,
			const struct acme_ipc_reply *r)
{
	const char *cn = cfg->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME];

	if (r->csr_waiting) {
		lwsl_vhost_notice(vhd->vhost, "acme: cert %s: its client's CSR "
				  "is waiting, but the cert is only %d days "
				  "old (%d left): too soon to reissue it "
				  "unforced", cn,
				  r->total_days - r->days_left, r->days_left);
		return;
	}

	if (cfg->force_reissue) {
		cfg->force_reissue = 0;
		if (acme_ipc_save_payload(vhd, "csr_renew", acme_cert_zone(cfg),
					  cn, "", 0))
			lwsl_vhost_warn(vhd->vhost, "acme: cert %s: unable to "
					"leave the forced reissue for its "
					"client", cn);
		else
			lwsl_vhost_notice(vhd->vhost, "acme: cert %s: its "
					  "client holds the key, the forced "
					  "reissue waits for its CSR", cn);
		return;
	}

	if (!r->ok)
		lwsl_vhost_notice(vhd->vhost, "acme: cert %s: no cert yet, "
				  "waiting for its client's CSR", cn);
	else if (r->total_days && r->days_left <= (r->total_days / 4))
		lwsl_vhost_warn(vhd->vhost, "acme: cert %s: %d days left, total "
				"%d, and still no CSR from its client", cn,
				r->days_left, r->total_days);
	else
		lwsl_vhost_notice(vhd->vhost, "acme: cert %s: %d days left, "
				  "total %d (its client holds the key)", cn,
				  r->days_left, r->total_days);
}

/* the answer to the aging validity check for vhd->aging_current_cert */

static void
acme_ipc_validity(struct per_vhost_data__lws_acme_client *vhd,
		  const struct acme_ipc_reply *r)
{
	struct lws_acme_cert_config *cfg = lws_container_of(
			vhd->aging_current_cert, struct lws_acme_cert_config, list);
	lws_usec_t now = lws_now_usecs();

	switch (acme_renew_verdict(cfg, r, now)) {
	case ACME_RENEW_NOT_DUE:
		if (cfg->client_key)
			acme_client_key_not_due(vhd, cfg, r);
		else
			lwsl_vhost_notice(vhd->vhost, "acme: cert %s: %d days left, total %d (skip renewal)", cfg->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME], r->days_left, r->total_days);
		vhd->aging_current_cert = lws_dll2_get_next(vhd->aging_current_cert);
		acme_aging_next_cert(vhd);
		return;

	case ACME_RENEW_BACKOFF:
		/* a recent acquisition for this failed: don't hammer the CA
		 * with repeated orders for the same cert, but the certs after
		 * it are still looked at */
		lwsl_vhost_notice(vhd->vhost, "acme_aging: %s still needs a cert "
			"(%d days left) but backing off, next attempt in %llds",
			cfg->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME], r->days_left,
			(long long)((cfg->retry_not_before - now) /
				    LWS_USEC_PER_SEC));
		vhd->aging_current_cert = lws_dll2_get_next(vhd->aging_current_cert);
		acme_aging_next_cert(vhd);
		return;

	case ACME_RENEW_DUE:
		break;
	}

	if (cfg->force_reissue)
		lwsl_vhost_notice(vhd->vhost, "acme_aging: cert %s has %d days left (total %d). Forced reissue!", cfg->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME], r->days_left, r->total_days);
	else if (cfg->client_key && r->ok)
		lwsl_vhost_notice(vhd->vhost, "acme_aging: cert %s has %d days left (total %d). Issuing for its client's CSR!", cfg->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME], r->days_left, r->total_days);
	else if (!r->ok)
		lwsl_notice("acme_aging: triggering acquisition for %s: root daemon could not read cert\n", cfg->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME]);
	else
		lwsl_vhost_notice(vhd->vhost, "acme_aging: cert %s has %d days left (total %d). Triggering renewal!", cfg->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME], r->days_left, r->total_days);

	cfg->force_reissue = 0;
	vhd->active_cert = cfg;
	for (int n = 0; n < LWS_TLS_TOTAL_COUNT; n++) {
		if (vhd->aging_caa.element_overrides[n])
			vhd->active_cert->pvop[n] = vhd->aging_caa.element_overrides[n];
	}
	lws_sul_schedule(vhd->context, 0, &vhd->sul_acquisition,
			 lws_acme_start_acquisition_cb, 100 * LWS_US_PER_MS);
	vhd->aging_current_cert = NULL;
}

/*
 * One complete line from the daemon.  Each of our requests gets exactly one
 * answer line, but lines that answer nothing of ours come too, so match them
 * by what they answer, not by arrival
 */

static int
acme_ipc_line(void *opaque, const char *line, size_t len)
{
	struct per_vhost_data__lws_acme_client *vhd =
			(struct per_vhost_data__lws_acme_client *)opaque;
	struct acme_ipc_reply r;

	acme_ipc_classify(line, len, &r);

	switch (r.type) {
	case ACME_IPC_LINE_SAVE:
		if (!vhd->ipc_pending_saves)
			break; /* not ours */
		vhd->ipc_pending_saves--;

		if (!r.ok) {
			lwsl_vhost_warn(vhd->vhost, "acme: root daemon refused "
					"a save: %.*s", (int)len, line);
			if (r.stores_cert && vhd->ac)
				vhd->ac->save_refused = 1;
		} else if (r.superseded && vhd->ac)
			vhd->ac->csr_superseded = 1;

		acme_ipc_arm(vhd);

		if (!vhd->ipc_pending_saves && vhd->ac && vhd->ac->saves_awaited)
			acme_ipc_saves_done(vhd);
		break;

	case ACME_IPC_LINE_VALIDITY:
		if (!vhd->aging_current_cert)
			break; /* not ours */

		acme_ipc_validity(vhd, &r);
		acme_ipc_arm(vhd);
		break;

	case ACME_IPC_LINE_AUTH_KEY:
		if (!vhd->ipc_key_pending)
			break; /* not ours */
		vhd->ipc_key_pending = 0;
		acme_ipc_arm(vhd);

		if (vhd->ac)
			acme_ipc_auth_key(vhd, line, len, r.ok);

		/* the line was the private key: don't leave it lying around */
		lws_explicit_bzero(vhd->ipc_rx.buf, sizeof(vhd->ipc_rx.buf));
		break;

	case ACME_IPC_LINE_CSR:
		if (!vhd->ipc_csr_pending)
			break; /* not ours */
		vhd->ipc_csr_pending = 0;
		acme_ipc_arm(vhd);

		if (vhd->ac)
			acme_ipc_csr(vhd, line, len, r.ok);
		break;

	case ACME_IPC_LINE_REFUSED:
		if (!vhd->ipc_pending_saves && !vhd->ipc_key_pending &&
		    !vhd->ipc_csr_pending && !vhd->aging_current_cert)
			break;

		/* it was one of ours, but which?  Everything outstanding fails */
		lwsl_vhost_warn(vhd->vhost, "acme: root daemon refused a request: "
				"%.*s", (int)len, line);
		acme_ipc_fail(vhd);

		return 1; /* nothing more on this connection is taken as an answer */

	default:
		break;
	}

	return 0;
}

static int
acme_ipc_cb(const struct lws_async_ipc_cb_args *args)
{
	struct per_vhost_data__lws_acme_client *vhd = args->opaque;

	switch (args->state) {
	case LWS_ASYNC_IPC_STATE_TIMEOUT:
	case LWS_ASYNC_IPC_STATE_ERROR:
		/* the connection and its queue are gone, and anything owed on it */
		lwsl_vhost_err(vhd->vhost, "acme: IPC with the root daemon %s",
			       args->state == LWS_ASYNC_IPC_STATE_TIMEOUT ?
					"timed out" : "failed");
		acme_ipc_fail(vhd);
		break;

	case LWS_ASYNC_IPC_STATE_CONNECTED:
		vhd->ipc_rx.len = 0;
		break;

	case LWS_ASYNC_IPC_STATE_RX:
		if (!vhd->ipc_failing)
			acme_ipc_rx(&vhd->ipc_rx, (const char *)args->data,
				    args->len, acme_ipc_line, vhd);
		break;

	default:
		break;
	}

	return 0;
}

static int
callback_acme_client(struct lws *wsi, enum lws_callback_reasons reason,
		void *user, void *in, size_t len)
{
	struct per_vhost_data__lws_acme_client *vhd =
		(struct per_vhost_data__lws_acme_client *)
		lws_protocol_vh_priv_get(lws_get_vhost(wsi),
				lws_get_protocol(wsi));
	char buf[LWS_PRE + 2536], *start = buf + LWS_PRE, *p = start,
		 *end = buf + sizeof(buf) - 1, digest[32], *failreason = NULL;
	struct lws_acme_cert_aging_args *caa;
	struct acme_connection *ac = NULL;
	unsigned char **pp, *pend;
	const char *content_type;
	struct lws_jwe jwe;
	char full_latest[256];
	struct lws *cwsi;
	size_t leaf_len;
	int n, m;

	if (vhd)
		ac = vhd->ac;

	lws_jwe_init(&jwe, lws_get_context(wsi));

	switch ((int)reason) {
	case LWS_CALLBACK_PROTOCOL_INIT:
		if (lws_cmdline_option_cx(lws_get_context(wsi), "--lws-stub"))
			return 0;
		if (!in)
			return 0;

		/* ACME now runs globally in the root-monitor */
		if (lws_cmdline_option_cx(lws_get_context(wsi), "--lws-dht-dnssec-monitor-root"))
			return 0;

		if (!vhd) {
			vhd = lws_protocol_vh_priv_zalloc(lws_get_vhost(wsi),
					lws_get_protocol(wsi),
					sizeof(struct per_vhost_data__lws_acme_client));
			if (!vhd)
				return -1;
			vhd->context = lws_get_context(wsi);
			vhd->protocol = lws_get_protocol(wsi);
			vhd->vhost = lws_get_vhost(wsi);
		}

		if (vhd->dns_base_dir) {
			lwsl_notice("acme_core: Already fully initialized\n");
			return 0;
		}

        lws_dll2_owner_clear(&vhd->cert_configs);
		{
			lws_system_policy_t *policy;
			if (lws_system_parse_policy(vhd->context, "/etc/lwsws/policy", &policy)) {
				lwsl_err("acme: couldn't parse global policy. Plugin disabled.\n");
				return -1;
			}
			vhd->dns_base_dir = strdup(policy->dns_base_dir);
			lws_system_policy_free(policy);

			const struct lws_protocol_vhost_options *pvo = (const struct lws_protocol_vhost_options *)in;
			while (pvo) {
				if (!strcmp(pvo->name, "uds-path"))
					vhd->uds_path = pvo->value;
				pvo = pvo->next;
			}

			vhd->ipc_uds_path = vhd->uds_path;
			if (!vhd->ipc_uds_path)
				vhd->ipc_uds_path = lws_cmdline_option_cx(
						vhd->context, "--uds-path");
			if (!vhd->ipc_uds_path)
				vhd->ipc_uds_path = "/var/run/lws-dnssec-monitor.sock";

			acme_ipc_open(vhd);
		}

		/*
		 * We're still root here, so we can read every config: later
		 * rescans only see the ones the monitor shared with us
		 */
		acme_configs_rescan(vhd);

        /* Start polling domain cert lifetimes */
        lws_sul_schedule(vhd->context, 0, &vhd->sul_aging, lws_acme_timer_cb, 5 * LWS_US_PER_SEC);

#if defined(LWS_WITH_SYS_SMD)
		if (!vhd->smd_peer)
			vhd->smd_peer = lws_smd_register(vhd->context, vhd, 0,
							 LWSSMDCL_CERTS, acme_smd_cb);
#endif

		break;

	case LWS_CALLBACK_PROTOCOL_DESTROY:
		if (vhd) {
			lws_acme_core_destroy_vhost(vhd);
			if (vhd->ipc)
				lws_async_ipc_destroy(&vhd->ipc);
		}
		break;

	case LWS_CALLBACK_VHOST_CERT_AGING:
		if (!vhd)
			break;

		caa = (struct lws_acme_cert_aging_args *)in;
		if (vhd->vhost != caa->vh)
			return 1;

		lws_acme_core_cert_aging(vhd, caa);
		break;

	/*
	 * Client
	 */

	case LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP:
		if (!ac)
			break;

		ac->resp = (int)lws_http_client_http_response(wsi);
        lwsl_vhost_notice(vhd->vhost, "ACME Received Response: [wsi=%p] HTTP %d (State %d)", wsi, ac->resp, ac->state);

		/* we never follow a redirect, see lws_acme_client_connect() */
		if (ac->resp >= 300 && ac->resp < 400) {
			lwsl_vhost_warn(vhd->vhost, "acme: %s: HTTP %d redirect "
					"refused", acme_state_name(ac->state),
					ac->resp);
			goto failed;
		}

		/* we get a new nonce each time */
		if (lws_hdr_total_length(wsi, WSI_TOKEN_REPLAY_NONCE) &&
				lws_hdr_copy(wsi, ac->replay_nonce,
					sizeof(ac->replay_nonce),
					WSI_TOKEN_REPLAY_NONCE) < 0) {
			lwsl_vhost_warn(vhd->vhost, "nonce too large");

			goto failed;
		}

		switch (ac->state) {
		case ACME_STATE_DIRECTORY:
			lejp_construct(&ac->jctx, acme_cb_dir, vhd, acme_jdir_tok,
					LWS_ARRAY_SIZE(acme_jdir_tok));
			break;

		case ACME_STATE_NEW_NONCE:
			/*
			 *  we try to register our keys next.
			 *  It's OK if it ends up they're already registered,
			 *  this eliminates any gaps where we stored the key
			 *  but registration did not complete for some reason...
			 */
			ac->state = ACME_STATE_NEW_ACCOUNT;
			lws_acme_report_status(vhd->vhost, LWS_CUS_REG, NULL);

			lws_strncpy(buf, ac->urls[JAD_NEW_ACCOUNT_URL], sizeof(buf));
			cwsi = lws_acme_client_connect(vhd->context, vhd->vhost,
					&ac->cwsi, &ac->i, buf, "POST");
			if (!cwsi) {
				lwsl_vhost_warn(vhd->vhost, "failed to connect to acme");
				goto failed;
			}

			return -1;

		case ACME_STATE_NEW_ACCOUNT:
			if (ac->resp >= 400) {
				lwsl_vhost_warn(vhd->vhost, "new-account failed with HTTP %d! We will keep connection open to read the JSON error body.", ac->resp);
				/* Do not goto failed here, so we can read the JSON body explaining why! */
			} else if (!lws_hdr_total_length(wsi,
						  WSI_TOKEN_HTTP_LOCATION)) {
				lwsl_vhost_warn(vhd->vhost, "no Location, HTTP %d", ac->resp);
				goto failed;
			}

			if (lws_hdr_copy(wsi, ac->acct_id, sizeof(ac->acct_id),
					 WSI_TOKEN_HTTP_LOCATION) < 0) {
				lwsl_vhost_warn(vhd->vhost, "Location too large");
				goto failed;
			}

			ac->kid = ac->acct_id;

			lwsl_vhost_notice(vhd->vhost, "Location: %s", ac->acct_id);
			break;

		case ACME_STATE_NEW_ORDER:
			if (lws_hdr_copy(wsi, ac->order_url,
					 sizeof(ac->order_url),
					 WSI_TOKEN_HTTP_LOCATION) < 0) {
				lwsl_vhost_warn(vhd->vhost, "missing cert location");

				goto failed;
			}

			lejp_construct(&ac->jctx, acme_cb_order, ac, acme_jorder_tok,
					LWS_ARRAY_SIZE(acme_jorder_tok));
			break;

		case ACME_STATE_AUTHZ:
			lejp_construct(&ac->jctx, acme_cb_authz, vhd, acme_jauthz_tok,
					LWS_ARRAY_SIZE(acme_jauthz_tok));
			break;

		case ACME_STATE_START_CHALL:
		case ACME_STATE_CHALL_REASON:
			lejp_construct(&ac->jctx, acme_cb_chac, ac, acme_jchac_tok,
					LWS_ARRAY_SIZE(acme_jchac_tok));
			break;

		case ACME_STATE_POLLING:
		case ACME_STATE_POLLING_CSR:
			lejp_construct(&ac->jctx, acme_cb_order, ac, acme_jorder_tok,
					LWS_ARRAY_SIZE(acme_jorder_tok));
			break;

		case ACME_STATE_DOWNLOAD_CERT:
			/* a retried download must not append to the last one */
			acme_cert_rx_free(&ac->crx);
			break;

		default:
			break;
		}
		break;

	case LWS_CALLBACK_CLIENT_APPEND_HANDSHAKE_HEADER:
		if (!ac)
			break;

		switch (ac->state) {
		case ACME_STATE_DIRECTORY:
		case ACME_STATE_NEW_NONCE:
			break;

		case ACME_STATE_NEW_ACCOUNT:
			p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "{"
				"\"termsOfServiceAgreed\":true"
				",\"contact\": [\"mailto:%s\"]}",
				vhd->active_cert->pvop[LWS_TLS_REQ_ELEMENT_EMAIL]);

			lws_strncpy(ac->active_url, ac->urls[JAD_NEW_ACCOUNT_URL], sizeof(ac->active_url));
pkt_add_hdrs:
			/*
			 * The alg follows the account key, so the key must be
			 * in the jwe before we choose it: lws_jwe_init() left
			 * jwe.jwk zeroed
			 */
			jwe.jwk = vhd->jwk;
			{
				const char *alg = acme_jws_alg(&jwe.jwk);

				if (!alg || lws_gencrypto_jws_alg_to_definition(
							alg, &jwe.jose.alg)) {
					ac->len = 0;
					lwsl_vhost_warn(vhd->vhost, "acme: no JWS "
							"alg for the account key");
					goto failed;
				}
			}

			ac->len = jws_create_packet(&jwe,
					start, lws_ptr_diff_size_t(p, start),
					ac->replay_nonce,
					ac->active_url,
					ac->kid,
					&ac->buf[LWS_PRE],
					sizeof(ac->buf) - LWS_PRE,
					lws_get_context(wsi));
			if (ac->len < 0) {
				ac->len = 0;
				lwsl_notice("jws_create_packet failed\n");
				goto failed;
			}
			ac->buf[LWS_PRE + ac->len] = '\0';
			lwsl_vhost_notice(vhd->vhost, "ACME POST payload to %s:\n%s", ac->active_url, &ac->buf[LWS_PRE]);


			pp = (unsigned char **)in;
			pend = (*pp) + len;

			ac->pos = 0;
			content_type = "application/jose+json";

			if (lws_add_http_header_by_token(wsi,
						WSI_TOKEN_HTTP_CONTENT_TYPE,
						(uint8_t *)content_type, 21, pp,
						pend)) {
				lwsl_vhost_warn(vhd->vhost, "could not add content type");
				goto failed;
			}

			n = lws_snprintf(buf, sizeof(buf), "%d", ac->len);
			if (lws_add_http_header_by_token(wsi,
						WSI_TOKEN_HTTP_CONTENT_LENGTH,
						(uint8_t *)buf, n, pp, pend)) {
				lwsl_vhost_warn(vhd->vhost, "could not add content length");
				goto failed;
			}

			lws_client_http_body_pending(wsi, 1);
			lws_callback_on_writable(wsi);
			break;

		case ACME_STATE_NEW_ORDER:
			p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
					"{"
					"\"identifiers\":[{"
					"\"type\":\"dns\","
					"\"value\":\"%s\""
					"}]"
					"%s%s%s"
					"}",
			vhd->active_cert->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME],
			(vhd->active_cert->profile && vhd->active_cert->profile[0]) ? ",\"profile\":\"" : "",
			(vhd->active_cert->profile && vhd->active_cert->profile[0]) ? vhd->active_cert->profile : "",
			(vhd->active_cert->profile && vhd->active_cert->profile[0]) ? "\"" : "");

			lws_strncpy(ac->active_url, ac->urls[JAD_NEW_ORDER_URL], sizeof(ac->active_url));
			goto pkt_add_hdrs;

		case ACME_STATE_AUTHZ:
			lws_strncpy(ac->active_url, ac->authz_url, sizeof(ac->active_url));
			goto pkt_add_hdrs;

		case ACME_STATE_START_CHALL:
			p = start;
			end = &buf[sizeof(buf) - 1];

			p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "{}");
			lws_strncpy(ac->active_url, ac->challenge_uri, sizeof(ac->active_url));
			goto pkt_add_hdrs;

		case ACME_STATE_POLLING:
			lws_strncpy(ac->active_url, ac->order_url, sizeof(ac->active_url));
			goto pkt_add_hdrs;

		case ACME_STATE_CHALL_REASON:
			/* POST-as-GET of the challenge */
			lws_strncpy(ac->active_url, ac->challenge_uri, sizeof(ac->active_url));
			goto pkt_add_hdrs;

		case ACME_STATE_POLLING_CSR:
			if (ac->goes_around) {
				lws_strncpy(ac->active_url, ac->order_url, sizeof(ac->active_url));
				goto pkt_add_hdrs;
			}
			if (ac->csr) {
				/*
				 * Its client made the key and the CSR: the CA
				 * gets that, checked to be base64url and to
				 * fit when it came.  The CA refuses it unless
				 * it asks for exactly the order's name, which
				 * we chose, and is signed with its own key.
				 */
				p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
						  "{\"csr\":\"%s\"}", ac->csr);
				lws_strncpy(ac->active_url, ac->finalize_url, sizeof(ac->active_url));
				goto pkt_add_hdrs;
			}
			lwsl_vhost_notice(vhd->vhost, "Generating ACME CSR... may take a little while");
			/* the CSR creator allocates a new key unconditionally */
			acme_privkey_discard(ac);
			p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "{\"csr\":\"");
			n = lws_tls_acme_sni_csr_create_ecdsa(vhd->context,
					&vhd->active_cert->pvop[0],
					(uint8_t *)p, lws_ptr_diff_size_t(end, p),
					&ac->alloc_privkey_pem,
					&ac->len_privkey_pem);
			if (n < 0) {
				lwsl_vhost_warn(vhd->vhost, "CSR generation failed");
				goto failed;
			}
			p += n;
			p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "\"}");
			lws_strncpy(ac->active_url, ac->finalize_url, sizeof(ac->active_url));
			goto pkt_add_hdrs;

		case ACME_STATE_DOWNLOAD_CERT:
			lws_strncpy(ac->active_url, ac->cert_url, sizeof(ac->active_url));
			goto pkt_add_hdrs;
			break;

		default:
			break;
		}
		break;

	case LWS_CALLBACK_CLIENT_HTTP_WRITEABLE:

		if (!ac)
			break;

		if (ac->pos == ac->len)
			break;

		ac->buf[LWS_PRE + ac->len] = '\0';
		if (lws_write(wsi, (uint8_t *)ac->buf + LWS_PRE,
					(size_t)ac->len, LWS_WRITE_HTTP_FINAL) < 0)
			return -1;

		ac->pos = ac->len;
		lws_client_http_body_pending(wsi, 0);
		break;

	/* chunked content */
	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP_READ:
		if (!ac)
			return -1;

		switch (ac->state) {
		case ACME_STATE_POLLING_CSR:
		case ACME_STATE_POLLING:
		case ACME_STATE_START_CHALL:
		case ACME_STATE_CHALL_REASON:
		case ACME_STATE_AUTHZ:
		case ACME_STATE_NEW_ORDER:
		case ACME_STATE_DIRECTORY:

			lwsl_notice("ACME JSON: %.*s\n", (int)len, (const char *)in);
			m = lejp_parse(&ac->jctx, (uint8_t *)in, (int)len);
			if (m < 0 && m != LEJP_CONTINUE) {
				lwsl_notice("lejp parse failed %d\n", m);
				goto failed;
			}
			break;

		case ACME_STATE_NEW_ACCOUNT:
			if (ac->resp >= 400) {
				/* Print the error body directly so we can see why Let's Encrypt rejected the request */
				char errbuf[2048];
				size_t copylen = len < sizeof(errbuf) - 1 ? len : sizeof(errbuf) - 1;
				memcpy(errbuf, in, copylen);
				errbuf[copylen] = '\0';
				lwsl_vhost_warn(vhd->vhost, "Let's Encrypt Error Body: %s", errbuf);
			}
			break;

		case ACME_STATE_DOWNLOAD_CERT:
			/*
			 * The PEM leaf followed by its chain, in as many reads
			 * as the CA likes: collected whole, see acme_cert_rx
			 */
			if (acme_cert_rx_append(&ac->crx, in, len)) {
				lwsl_vhost_err(vhd->vhost, "ACME cert body over %u",
					       (unsigned int)ACME_CERT_CHAIN_MAX);
				goto failed;
			}
			break;
		default:
			break;
		}
		break;

	/* unchunked content */
	case LWS_CALLBACK_RECEIVE_CLIENT_HTTP:
		if (!ac)
			return -1;

		switch (ac->state) {
		default:
			{
				char buffer[2048 + LWS_PRE];
				char *px = buffer + LWS_PRE;
				int lenx = sizeof(buffer) - LWS_PRE;

				if (lws_http_client_read(wsi, &px, &lenx) < 0)
					return -1;
			}
			break;
		}
		break;

	case LWS_CALLBACK_COMPLETED_CLIENT_HTTP:

		if (!ac)
			return -1;

		switch (ac->state) {
		case ACME_STATE_DIRECTORY:
			lejp_destruct(&ac->jctx);

			/* check dir validity */

			for (n = 0; n < 6; n++)
				lwsl_notice("   %d: %s\n", n, ac->urls[n]);

			ac->state = ACME_STATE_NEW_NONCE;

			lws_strncpy(buf, ac->urls[JAD_NEW_NONCE_URL], sizeof(buf));
			cwsi = lws_acme_client_connect(vhd->context, vhd->vhost,
					&ac->cwsi, &ac->i, buf,
					"GET");
			if (!cwsi) {
				lwsl_notice("%s: failed to connect to acme\n",
						__func__);
				goto failed;
			}
			return -1; /* close the completed client connection */

		case ACME_STATE_NEW_ACCOUNT:
			if ((ac->resp >= 200 && ac->resp < 299) ||
			    ac->resp == 409) {
				/*
				 * Our account already existed, or exists now.
				 *
				 */
				ac->state = ACME_STATE_NEW_ORDER;

				lws_strncpy(buf, ac->urls[JAD_NEW_ORDER_URL], sizeof(buf));
				cwsi = lws_acme_client_connect(vhd->context,
						vhd->vhost, &ac->cwsi,
						&ac->i, buf, "POST");
				if (!cwsi)
					lwsl_notice("%s: failed to connect\n",
							__func__);

				/* close the completed client connection */
				return -1;
			} else {
				lwsl_notice("newAccount replied %d\n",
						ac->resp);
				goto failed;
			}
			return -1; /* close the completed client connection */

		case ACME_STATE_NEW_ORDER:
			lejp_destruct(&ac->jctx);
			if (!ac->authz_url[0]) {
				lwsl_notice("no authz\n");
				goto failed;
			}

			/*
			 * Move on to requesting a cert auth.
			 */
			ac->state = ACME_STATE_AUTHZ;
			lws_acme_report_status(vhd->vhost, LWS_CUS_AUTH,
					NULL);

			lws_strncpy(buf, ac->authz_url, sizeof(buf));
			cwsi = lws_acme_client_connect(vhd->context,
					vhd->vhost, &ac->cwsi,
					&ac->i, buf, "POST");
			if (!cwsi)
				lwsl_notice("%s: failed to connect\n", __func__);

			return -1; /* close the completed client connection */

		case ACME_STATE_AUTHZ:
			lejp_destruct(&ac->jctx);
			if (ac->resp / 100 == 4) {
				lws_snprintf(buf, sizeof(buf),
						"Auth failed: %s", ac->detail);
				failreason = buf;
				lwsl_vhost_warn(vhd->vhost, "auth failed");
				goto failed;
			}
			lwsl_vhost_info(vhd->vhost, "chall: %s (%d)\n", ac->chall_token, ac->resp);
			if (!ac->chall_token[0]) {
				lwsl_vhost_warn(vhd->vhost, "no challenge");
				goto failed;
			}

			ac->state = ACME_STATE_START_CHALL;
			lws_acme_report_status(vhd->vhost, LWS_CUS_CHALLENGE,
					NULL);

			/* compute the key authorization */

			p = ac->key_auth;
			end = p + sizeof(ac->key_auth) - 1;

			p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "%s.", ac->chall_token);
			lws_jwk_rfc7638_fingerprint(&vhd->jwk, digest);
			n = lws_jws_base64_enc(digest, 32, p, lws_ptr_diff_size_t(end, p));
			if (n < 0)
				goto failed;

			lwsl_vhost_notice(vhd->vhost, "key_auth: '%s'", ac->key_auth);

			int is_dns = vhd->active_cert && vhd->active_cert->challenge_type == LWS_ACME_CHALLENGE_TYPE_DNS_01;

			if (is_dns) {
				if (!vhd->ops || !vhd->ops->challenge_start) {
					lwsl_vhost_err(vhd->vhost, "dns-01 ops not provided");
					goto failed;
				}

				const char *zone = acme_cert_zone(vhd->active_cert),
					   *cn = vhd->active_cert->pvop[
						LWS_TLS_REQ_ELEMENT_COMMON_NAME];
				char chall_name[256];

				/* the TXT goes in the zone, so it must be about a name in it */
				if (!zone || !cn ||
				    acme_dns01_name(zone, cn, chall_name,
						    sizeof(chall_name))) {
					lws_snprintf(buf, sizeof(buf),
						"dns-01: %s is not in the zone %s",
						cn ? cn : "?", zone ? zone : "?");
					failreason = buf;
					lwsl_vhost_err(vhd->vhost, "%s", buf);
					goto failed;
				}

				n = vhd->ops->challenge_start(vhd->vhost, vhd->challenge_priv,
					ac->chall_token, ac->key_auth, zone,
					chall_name);

				if (n) {
					lwsl_vhost_err(vhd->vhost, "dns-01 challenge start failed");
					goto failed;
				}
				return -1; /* dns-01 is asynchronous, it will reconnect Let's Encrypt after the propagation delay! */
			} else {
				/*
				 * The temp vhost is destroyed asynchronously, so
				 * the mount, the mountpoint string, the .user and
				 * the key auth it serves all have to outlive the
				 * ac: they live in the vhd
				 */
				lws_snprintf(vhd->chall_mountpoint,
						sizeof(vhd->chall_mountpoint),
						"/.well-known/acme-challenge/%s",
						ac->chall_token);
				lws_strncpy(vhd->chall_key_auth, ac->key_auth,
					    sizeof(vhd->chall_key_auth));

				memset(&vhd->chall_mount, 0,
				       sizeof(vhd->chall_mount));
				vhd->chall_mount.protocol = "http";
				vhd->chall_mount.mountpoint = vhd->chall_mountpoint;
				vhd->chall_mount.mountpoint_len = (unsigned char)
					strlen(vhd->chall_mountpoint);
				vhd->chall_mount.origin_protocol = LWSMPRO_CALLBACK;

				memset(&vhd->chall_ci, 0, sizeof(vhd->chall_ci));
				vhd->chall_ci.mounts = &vhd->chall_mount;

				/* listen on the same port as the vhost that triggered us */
				vhd->chall_ci.port = 80;

				/* make ourselves protocols[0] for the new vhost */
				vhd->chall_ci.protocols = chall_http01_protocols;

				/*
				 * vhost .user points to the vhd that owns the
				 * temporary vhost
				 */
				vhd->chall_ci.user = vhd;

				ac->vhost = lws_create_vhost(lws_get_context(wsi),
						&vhd->chall_ci);
				if (!ac->vhost)
					goto failed;
			}

			lwsl_vhost_notice(vhd->vhost, "challenge_uri %s", ac->challenge_uri);

			/*
			 * The challenge-specific vhost is up... let the ACME
			 * server know we are ready to roll...
			 */
			ac->goes_around = 0;
			cwsi = lws_acme_client_connect(vhd->context, vhd->vhost,
						       &ac->cwsi, &ac->i,
						       ac->challenge_uri,
						       "POST");
			if (!cwsi) {
				lwsl_vhost_warn(vhd->vhost, "Connect failed");
				goto failed;
			}
			return -1; /* close the completed client connection */

		case ACME_STATE_START_CHALL:
			lwsl_vhost_notice(vhd->vhost, "COMPLETED start chall: %s",
				          ac->challenge_uri);
poll_again:
			ac->state = ACME_STATE_POLLING;
			lws_acme_report_status(vhd->vhost, LWS_CUS_CHALLENGE,
					       NULL);

			if (ac->goes_around++ == 200) {
				lwsl_notice("%s: too many chall retries\n",
						__func__);

				goto failed;
			}

			lws_strncpy(buf, ac->order_url, sizeof(buf));
			cwsi = lws_acme_client_connect(vhd->context, vhd->vhost,
						       &ac->cwsi, &ac->i, buf,
						       "POST");
			if (!cwsi) {
				lwsl_vhost_warn(vhd->vhost, "failed to connect to acme");

				goto failed;
			}
			return -1; /* close the completed client connection */

		case ACME_STATE_POLLING:

			if (ac->resp == 202 && strcmp(ac->status, "invalid") &&
					       strcmp(ac->status, "valid"))
				goto poll_again;

			if (!strcmp(ac->status, "pending"))
				goto poll_again;

			if (!strcmp(ac->status, "invalid")) {
				/*
				 * The order only says that it failed: the
				 * CA's reason is in the challenge's error, so
				 * ask for the challenge before we give up
				 */
				ac->state = ACME_STATE_CHALL_REASON;
				ac->detail[0] = '\0';
				lws_strncpy(buf, ac->challenge_uri, sizeof(buf));
				cwsi = lws_acme_client_connect(vhd->context,
						vhd->vhost, &ac->cwsi, &ac->i,
						buf, "POST");
				if (!cwsi) {
					lwsl_vhost_warn(vhd->vhost, "Challenge "
							"failed, reason unknown");
					failreason = (char *)"Challenge Invalid";
					goto failed;
				}
				return -1; /* close the completed client connection */
			}

			lwsl_vhost_notice(vhd->vhost, "ACME challenge passed");

			if (vhd->ops && vhd->ops->challenge_cleanup)
				vhd->ops->challenge_cleanup(vhd->vhost, vhd->challenge_priv);

			/*
			 * The challenge was validated... so delete the
			 * temp vhost now its job is done
			 */
			if (ac->vhost)
				lws_vhost_destroy(ac->vhost);
			ac->vhost = NULL;

			/*
			 * now our JWK is accepted as authorized to make
			 * requests for the domain, next move is create the
			 * CSR signed with the JWK, and send it to the ACME
			 * server to request the actual certs.
			 */
			ac->state = ACME_STATE_POLLING_CSR;
			lws_acme_report_status(vhd->vhost, LWS_CUS_REQ, NULL);
			ac->goes_around = 0;

			lws_strncpy(buf, ac->finalize_url, sizeof(buf));
			cwsi = lws_acme_client_connect(vhd->context, vhd->vhost,
						       &ac->cwsi, &ac->i, buf,
						       "POST");
			if (!cwsi) {
				lwsl_vhost_warn(vhd->vhost, "Failed to connect to acme");

				goto failed;
			}
			return -1; /* close the completed client connection */

		case ACME_STATE_CHALL_REASON:
			lwsl_vhost_warn(vhd->vhost, "Challenge for %s failed: %s",
					vhd->active_cert ? vhd->active_cert->pvop[
					    LWS_TLS_REQ_ELEMENT_COMMON_NAME] :
					    "unknown",
					ac->detail[0] ? ac->detail :
							"the CA gave no reason");
			lws_snprintf(buf, sizeof(buf), "Challenge Invalid: %s",
				     ac->detail);
			failreason = buf;
			goto failed;

		case ACME_STATE_POLLING_CSR:
			if (ac->resp < 200 || ac->resp > 202) {
				lwsl_notice("CSR poll failed on resp %d\n",
						ac->resp);
				goto failed;
			}

			if (ac->resp != 200 || ac->cert_url[0] == '\0') {
				if (ac->goes_around++ == 200) {
					lwsl_vhost_warn(vhd->vhost, "Too many retries");

					goto failed;
				}
				lws_strncpy(buf, ac->order_url, sizeof(buf));
				cwsi = lws_acme_client_connect(vhd->context,
						vhd->vhost,
						&ac->cwsi, &ac->i, buf,
						"POST");
				if (!cwsi) {
					lwsl_vhost_warn(vhd->vhost,
						"Failed to connect to acme");

					goto failed;
				}
				/* close the completed client connection */
				return -1;
			}

			ac->state = ACME_STATE_DOWNLOAD_CERT;

			lws_strncpy(buf, ac->cert_url, sizeof(buf));
			cwsi = lws_acme_client_connect(vhd->context, vhd->vhost,
						       &ac->cwsi, &ac->i, buf,
						       "POST");
			if (!cwsi) {
				lwsl_vhost_warn(vhd->vhost, "Failed to connect to acme");

				goto failed;
			}
			return -1;

		case ACME_STATE_DOWNLOAD_CERT:

			if (ac->resp != 200) {
				lwsl_vhost_warn(vhd->vhost, "Download cert failed on resp %d",
					    ac->resp);
				goto failed;
			}
			lwsl_vhost_notice(vhd->vhost, "The cert was sent..");

			lws_acme_report_status(vhd->vhost, LWS_CUS_ISSUE, NULL);

			/*
			 * That means we have the issued cert and its chain
			 * in ac->crx, and the key in ac->alloc_privkey_pem,
			 * length in ac->len_privkey_pem.  The .crt gets the
			 * leaf alone, the -fullchain.crt the whole body
			 */
			leaf_len = acme_cert_leaf_len(&ac->crx);
			if (!leaf_len) {
				lwsl_vhost_err(vhd->vhost, "Unable to find ACME cert!");
				goto failed;
			}
			acme_cert_note_validity(vhd, ac, leaf_len);

			{
				char cert_ts[256], key_ts[256], full_ts[256];
				const char *cert_latest = vhd->active_cert->pvop[LWS_TLS_SET_CERT_PATH];
				const char *key_latest = vhd->active_cert->pvop[LWS_TLS_SET_KEY_PATH];
				char timebuf[64];
				time_t t;
				struct tm *tm;
				int fd_cert = -1, fd_key = -1, fd_full = -1;
				char *p;

				time(&t);
#if defined(WIN32) || defined(_WIN32)
				struct tm tmp;
				tm = localtime_s(&tmp, &t) == 0 ? &tmp : NULL;
#else
				struct tm tmp;
				tm = localtime_r(&t, &tmp);
#endif
				if (tm)
					strftime(timebuf, sizeof(timebuf), "%Y%m%d-%H%M%S", tm);
				else
					timebuf[0] = '\0';

				lws_strncpy(cert_ts, cert_latest, sizeof(cert_ts));
				p = (char *)strstr(cert_ts, "-latest.crt");
				if (p)
					lws_snprintf(p, sizeof(cert_ts) - (size_t)(p - cert_ts), "-%s.crt", timebuf);

				if (acme_cert_fullchain_path(cert_latest, full_latest,
							     sizeof(full_latest))) {
					lwsl_vhost_err(vhd->vhost, "no fullchain "
						       "path for %s", cert_latest);
					goto failed;
				}

				lws_strncpy(full_ts, full_latest, sizeof(full_ts));
				p = (char *)strstr(full_ts, "-latest-fullchain.crt");
				if (p)
					lws_snprintf(p, sizeof(full_ts) - (size_t)(p - full_ts), "-%s-fullchain.crt", timebuf);

				lws_strncpy(key_ts, key_latest, sizeof(key_ts));
				p = (char *)strstr(key_ts, "-latest.key");
				if (p)
					lws_snprintf(p, sizeof(key_ts) - (size_t)(p - key_ts), "-%s.key", timebuf);

#if !defined(LWS_WITH_ESP32)
				fd_cert = lws_open(cert_ts, LWS_O_WRONLY | LWS_O_CREAT | LWS_O_TRUNC
#ifdef WIN32
					| O_BINARY
#endif
					, 0644);
				if (fd_cert < 0) {
					lwsl_vhost_notice(vhd->vhost, "falling back to IPC footprint to save %s", cert_ts);
					const char *fn = strrchr(cert_ts, '/');
					if (fn) fn++; else fn = cert_ts;
					int r = acme_ipc_save_payload(vhd, "save_cert", acme_cert_zone(vhd->active_cert), fn, ac->crx.pem, leaf_len);
					if (r) {
						lwsl_vhost_err(vhd->vhost, "unable to create cert file %s", cert_ts);
						goto failed;
					}
				} else {
					n = lws_plat_write_cert(vhd->vhost, 0, fd_cert, ac->crx.pem, leaf_len);
					close(fd_cert);
					if (n) {
						lwsl_vhost_err(vhd->vhost, "unable to write ACME cert!");
						goto failed;
					}
				}

				if (ac->csr) {
					/*
					 * A cert issued for its client's CSR
					 * has no key here: the client has it,
					 * and it is not ours to store, or to
					 * hand to any vhost
					 */
				} else if ((fd_key = lws_open(key_ts, LWS_O_WRONLY | LWS_O_CREAT | LWS_O_TRUNC
#ifdef WIN32
					| O_BINARY
#endif
					, 0600)) < 0) {
					lwsl_vhost_notice(vhd->vhost, "falling back to IPC footprint to save %s", key_ts);
					const char *fn = strrchr(key_ts, '/');
					if (fn) fn++; else fn = key_ts;
					int r = acme_ipc_save_payload(vhd, "save_key", acme_cert_zone(vhd->active_cert), fn, ac->alloc_privkey_pem, ac->len_privkey_pem);
					if (r) {
						lwsl_vhost_err(vhd->vhost, "unable to create key file %s", key_ts);
						goto failed;
					}
				} else {
					n = lws_plat_write_cert(vhd->vhost, 1, fd_key, ac->alloc_privkey_pem, ac->len_privkey_pem);
					close(fd_key);
					if (n) {
						lwsl_vhost_err(vhd->vhost, "unable to write ACME key!");
						goto failed;
					}
				}

				fd_full = lws_open(full_ts, LWS_O_WRONLY | LWS_O_CREAT | LWS_O_TRUNC
#ifdef WIN32
					| O_BINARY
#endif
					, 0644);
				if (fd_full < 0) {
					lwsl_vhost_notice(vhd->vhost, "falling back to IPC footprint to save %s", full_ts);
					const char *fn = strrchr(full_ts, '/');
					if (fn) fn++; else fn = full_ts;
					int r = acme_ipc_save_payload(vhd, "save_cert", acme_cert_zone(vhd->active_cert), fn, ac->crx.pem, ac->crx.len);
					if (r) {
						lwsl_vhost_err(vhd->vhost, "unable to create fullchain file %s", full_ts);
					}
				} else {
					n = lws_plat_write_cert(vhd->vhost, 0, fd_full, ac->crx.pem, ac->crx.len);
					close(fd_full);
					if (n) {
						lwsl_vhost_err(vhd->vhost, "unable to write ACME fullchain cert!");
						fd_full = -1; /* nothing to link to */
					}
				}

				/*
				 * Symlink update, keeping the outgoing ones as
				 * -previous, for the files we wrote ourselves.
				 * The root daemon links the ones it saves for
				 * us once it has them: we can't, the dir is
				 * not ours, and they may not be there yet.
				 */
				if (fd_cert >= 0)
					acme_link_rotate(cert_latest, cert_ts);
				if (fd_full >= 0)
					acme_link_rotate(full_latest, full_ts);
				if (fd_key >= 0)
					acme_link_rotate(key_latest, key_ts);

				lwsl_vhost_notice(vhd->vhost, "Updated certs written for %s "
						"to %s and %s",
					vhd->active_cert->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME],
					cert_ts,
					ac->csr ? "its client's own key" : key_ts);
#else
				n = lws_plat_write_cert(vhd->vhost, 0, 0, ac->crx.pem, leaf_len);
				if (n) {
					lwsl_vhost_err(vhd->vhost, "unable to write ACME cert!");
					goto failed;
				}

				n = lws_plat_write_cert(vhd->vhost, 1, 0, ac->alloc_privkey_pem, ac->len_privkey_pem);
				if (n) {
					lwsl_vhost_err(vhd->vhost, "unable to write ACME key!");
					goto failed;
				}
				lwsl_vhost_notice(vhd->vhost, "Updated certs written securely via NVS.");
#endif
			}

			/*
			 * Notify lws there was a cert update.  The copies we
			 * hand over are what the vhosts load, so they get the
			 * chain, not the leaf alone: the vhosts it is for are
			 * the ones serving the -latest-fullchain.crt.  One
			 * serving the leaf -latest.crt sees its file renewed.
			 */

			if (!ac->csr &&
			    lws_tls_cert_updated(vhd->context, full_latest,
					vhd->active_cert->pvop[LWS_TLS_SET_KEY_PATH],
						ac->crx.pem, ac->crx.len,
						ac->alloc_privkey_pem,
						ac->len_privkey_pem))
				lwsl_vhost_err(vhd->vhost, "acme: %s: a vhost "
					"serving it could not load the new "
					"cert, see above",
					vhd->active_cert->pvop[
					LWS_TLS_REQ_ELEMENT_COMMON_NAME]);

			/* the last answer finishes it, acme_ipc_line() */
			ac->saves_awaited = 1;
			if (vhd->ipc_pending_saves > 0)
				lwsl_vhost_notice(vhd->vhost, "Waiting for %d IPC saves to complete...", vhd->ipc_pending_saves);
			else
				acme_ipc_saves_done(vhd);

			return -1;

		default:
			break;
		}
		break;

	/*
	 * Without this, any CA connection failure (TLS trust, network, DNS)
	 * leaves vhd->ac set forever, and every subsequent aging pass aborts
	 * with "already busy" until restart
	 */
	case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
		if (vhd && vhd->ac && wsi == vhd->ac->cwsi) {
			/*
			 * Only a failure of the current transaction connection
			 * is fatal for the acquisition: older step connections
			 * are deliberately closed with -1 after their successor
			 * connected, and lws reports those closes this way too
			 */
			lwsl_vhost_warn(vhd->vhost, "ACME connection failed: %s",
					in ? (const char *)in : "unknown");
			/* the failed: return -1 below closes this wsi */
			vhd->ac->cwsi = NULL;
			failreason = in ? (char *)in : (char *)"connection failed";
			goto failed;
		}
		break;

	/* keep ac->cwsi nulled when its connection goes away by itself, so
	 * lws_acme_finished() can rely on it only ever naming a live wsi */
	case LWS_CALLBACK_CLOSED_CLIENT_HTTP:
		if (vhd && vhd->ac && wsi == vhd->ac->cwsi)
			vhd->ac->cwsi = NULL;
		break;

	case LWS_CALLBACK_USER + 0xac33:
		if (!vhd)
			break;
		cwsi = lws_acme_client_connect(vhd->context, vhd->vhost,
				&ac->cwsi, &ac->i,
				ac->challenge_uri,
				"GET");
		if (!cwsi) {
			lwsl_vhost_warn(vhd->vhost, "Failed to connect");
			goto failed;
		}
		break;

	default:
		break;
	}

	return 0;

failed:
	lwsl_vhost_warn(vhd->vhost, "Failed out");
	acme_fail_acquisition(vhd, failreason);

	return -1;
}

#if !defined (LWS_PLUGIN_STATIC)

LWS_VISIBLE struct per_vhost_data__lws_acme_client *
lws_acme_core_init_vhost(struct lws_context *context, struct lws_vhost *vh,
			 const struct lws_protocol_vhost_options *pvo,
			 const struct lws_acme_challenge_ops *ops, void *priv)
{
	struct per_vhost_data__lws_acme_client *vhd;

	vhd = (struct per_vhost_data__lws_acme_client *)
	      lws_protocol_vh_priv_get(vh, lws_vhost_name_to_protocol(vh, "lws-acme-client-core"));

	if (!vhd) {
		vhd = lws_protocol_vh_priv_zalloc(vh,
				lws_vhost_name_to_protocol(vh, "lws-acme-client-core"),
				sizeof(struct per_vhost_data__lws_acme_client));
		if (!vhd)
			return NULL;

		vhd->context = context;
		vhd->protocol = lws_vhost_name_to_protocol(vh, "lws-acme-client-core");
		vhd->vhost = vh;
	}

	vhd->ops = ops;
	vhd->challenge_priv = priv;

	return vhd;
}

LWS_VISIBLE void
lws_acme_core_destroy_vhost(struct per_vhost_data__lws_acme_client *vhd)
{
	if (vhd) {
		lws_sul_cancel(&vhd->sul_aging);
		lws_sul_cancel(&vhd->sul_acquisition);
		lws_sul_cancel(&vhd->sul_ipc);
#if defined(LWS_WITH_SYS_SMD)
		if (vhd->smd_peer) {
			lws_smd_unregister(vhd->smd_peer);
			vhd->smd_peer = NULL;
		}
		acme_forced_free_all(vhd);
#endif
		lws_acme_finished(vhd);

		vhd->active_cert = NULL;
		vhd->aging_current_cert = NULL;
		acme_configs_free_all(&vhd->cert_configs);

		if (vhd->dns_base_dir) {
			free(vhd->dns_base_dir);
			vhd->dns_base_dir = NULL;
		}
	}
}

static void
acme_aging_next_cert(struct per_vhost_data__lws_acme_client *vhd)
{
	while (vhd->aging_current_cert) {
		struct lws_acme_cert_config *cfg = lws_container_of(vhd->aging_current_cert, struct lws_acme_cert_config, list);

		lwsl_vhost_notice(vhd->vhost, "acme_aging: checking cert CN: %s\n", cfg->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME] ? cfg->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME] : "unknown");

		const char *env_dir = vhd->aging_is_production ? "production" : "staging";
		const char *domain = acme_cert_zone(cfg);
		const char *cn = cfg->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME];

		if (domain && cn) {
			if (acme_cert_set_paths(vhd->dns_base_dir, cfg, env_dir))
				lwsl_vhost_err(vhd->vhost, "acme_aging: %s: "
					       "unable to set cert paths", cn);

			if (vhd->aging_is_production)
				cfg->pvop[LWS_TLS_SET_DIR_URL] = "https://acme-v02.api.letsencrypt.org/directory";
			else
				cfg->pvop[LWS_TLS_SET_DIR_URL] = "https://acme-staging-v02.api.letsencrypt.org/directory";

			if (vhd->aging_global_email[0]) {
				static char safe_global_email[128];
				lws_strncpy(safe_global_email, vhd->aging_global_email, sizeof(safe_global_email));
				cfg->pvop[LWS_TLS_REQ_ELEMENT_EMAIL] = safe_global_email;
			}

			/*
			 * The global profile (eg, "shortlived") from the dnssec
			 * monitor's settings applies to all certs; without it in
			 * the newOrder, the CA defaults to its classic 90-day
			 * profile
			 */
			if (vhd->aging_global_profile[0]) {
				static char safe_global_profile[128];
				lws_strncpy(safe_global_profile, vhd->aging_global_profile, sizeof(safe_global_profile));
				cfg->profile = safe_global_profile;
			}
		}

		if (!cfg->pvop[LWS_TLS_SET_CERT_PATH] || !cfg->pvop[LWS_TLS_SET_KEY_PATH]) {
			lwsl_vhost_notice(vhd->vhost, "acme_aging: skipping %s: missing cert/key paths in pvop\n", cfg->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME]);
			vhd->aging_current_cert = lws_dll2_get_next(vhd->aging_current_cert);
			continue;
		}

		char disabled_path[512];
		if (domain) {
			lws_snprintf(disabled_path, sizeof(disabled_path), "%s/domains/%s/acme_disabled",
				vhd->dns_base_dir, domain);
			if (access(disabled_path, F_OK) == 0) {
				lwsl_vhost_notice(vhd->vhost, "acme_aging: skipping %s: acme_disabled file present at %s\n", domain, disabled_path);
				vhd->aging_current_cert = lws_dll2_get_next(vhd->aging_current_cert);
				continue;
			}
		}

		/* Asynchronous IPC validity check */
		char req_buf[2048];
		char jwt[2048] = {0};
		char esc_domain[512], esc_cn[512];

		acme_ipc_sign_jwt(vhd, jwt, sizeof(jwt));

		/* config-derived, so escape it before it enters the IPC JSON */
		lws_json_purify(esc_domain, domain, (int)sizeof(esc_domain), NULL);
		lws_json_purify(esc_cn, cn, (int)sizeof(esc_cn), NULL);

		int len = lws_snprintf(req_buf, sizeof(req_buf), "{\"req\":\"get_cert_validity\",\"jwt\":\"%s\",\"domain\":\"%s\",\"subdomain\":\"%s\"}\n",
				jwt, esc_domain, esc_cn);

		if (vhd->ipc && !lws_async_ipc_queue_payload(vhd->ipc, req_buf,
							     (size_t)len)) {
			/* we continue iterating when it is answered, or fails */
			acme_ipc_arm(vhd);
			return;
		} else {
			lwsl_vhost_err(vhd->vhost, "acme_aging: async IPC not available");
			vhd->aging_current_cert = lws_dll2_get_next(vhd->aging_current_cert);
			continue;
		}
	}

	lwsl_vhost_notice(vhd->vhost, "acme_aging: completed evaluation of all certs\n");

#if defined(LWS_WITH_SYS_SMD)
	/* a forced reissue came while we were busy: don't leave it an hour */
	if (lws_dll2_get_head(&vhd->forced))
		lws_sul_schedule(vhd->context, 0, &vhd->sul_aging,
				 lws_acme_timer_cb, 1);
#endif
}

LWS_VISIBLE int
lws_acme_core_cert_aging(struct per_vhost_data__lws_acme_client *vhd,
			 const struct lws_acme_cert_aging_args *caa)
{
	/* caa != NULL means we were called from lws vhost cert aging rather
	 * than our own periodic scan: identify the caller in the logs so
	 * concurrent entries can be told apart */
#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
	const char *src = caa ? "vhost-cert-aging" : "periodic-scan";
#endif

	if (!vhd) {
		lwsl_notice("acme_aging: aborting, no vhd\n");
		return 0;
	}

	/* If we are already doing an ACME check, busy. Try again later */
	if (vhd->ac) {
#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
		const char *cn = vhd->active_cert ?
				vhd->active_cert->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME] : NULL;
		lwsl_vhost_notice(vhd->vhost, "acme_aging: aborting (%s), "
				"acquisition for %s already in progress (state %s)\n",
				src, cn ? cn : "unknown",
				acme_state_name(vhd->ac->state));
#endif
		return 0;
	}

	/* Prevent re-entrancy if already iterating */
	if (vhd->aging_current_cert) {
#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
		struct lws_acme_cert_config *cfg = lws_container_of(vhd->aging_current_cert,
				struct lws_acme_cert_config, list);
		const char *cn = cfg->pvop[LWS_TLS_REQ_ELEMENT_COMMON_NAME];
		lwsl_vhost_notice(vhd->vhost, "acme_aging: aborting (%s), "
				"already iterating cert configs (at %s)\n",
				src, cn ? cn : "unknown");
#endif
		return 0;
	}

	vhd->aging_is_production = 0;
#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
	int has_config = 0;
#endif
	int global_enabled = 1;
	vhd->aging_global_email[0] = '\0';
	vhd->aging_global_profile[0] = '\0';

	if (caa)
		vhd->aging_caa = *caa;
	else
		memset(&vhd->aging_caa, 0, sizeof(vhd->aging_caa));

	char d_path[1024];
	lws_snprintf(d_path, sizeof(d_path), "%s/acme_config.json", vhd->dns_base_dir);
	int fd_cfg = open(d_path, O_RDONLY);
	if (fd_cfg >= 0) {
		char buf[1024];
		ssize_t nr = read(fd_cfg, buf, sizeof(buf) - 1);
		if (nr > 0) {
			buf[nr] = '\0';
			if ((char *)strstr(buf, "\"production\": true") || (char *)strstr(buf, "\"production\":true"))
				vhd->aging_is_production = 1;
			if ((char *)strstr(buf, "\"enabled\": false") || (char *)strstr(buf, "\"enabled\":false"))
				global_enabled = 0;

			const char *email_start = strstr(buf, "\"email\": \"");
			if (email_start) {
				email_start += 10;
				const char *email_end = strchr(email_start, '"');
				if (email_end && (size_t)(email_end - email_start) < sizeof(vhd->aging_global_email)) {
					memcpy(vhd->aging_global_email, email_start, (size_t)(email_end - email_start));
					vhd->aging_global_email[(size_t)(email_end - email_start)] = '\0';
				}
			}

			const char *profile_start = strstr(buf, "\"profile\": \"");
			if (profile_start) {
				profile_start += 12;
				const char *profile_end = strchr(profile_start, '"');
				if (profile_end && (size_t)(profile_end - profile_start) < sizeof(vhd->aging_global_profile)) {
					memcpy(vhd->aging_global_profile, profile_start, (size_t)(profile_end - profile_start));
					vhd->aging_global_profile[(size_t)(profile_end - profile_start)] = '\0';
				}
			}
#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
			has_config = 1;
#endif
		}
		close(fd_cfg);
	} else {
		lwsl_notice("acme_aging: failed to open acme_config.json at %s\n", d_path);
	}

	/* the monitor may have added or removed certs since we last looked */
	acme_configs_rescan(vhd);

	if (!global_enabled) {
		lwsl_notice("acme_aging: global ACME is disabled in acme_config.json\n");
#if defined(LWS_WITH_SYS_SMD)
		acme_forced_take(vhd, "ACME is disabled");
#endif
		return 0;
	}

#if defined(LWS_WITH_SYS_SMD)
	acme_forced_take(vhd, NULL);
#endif

	if (!lws_dll2_get_head(&vhd->cert_configs)) {
		lwsl_vhost_notice(vhd->vhost, "acme_aging: aborting (%s), no certs are configured\n", src);
		return 0;
	}

	lwsl_notice("acme_aging: starting evaluation of cert_configs (has_config: %d, is_production: %d, profile: %s)\n",
			has_config, vhd->aging_is_production,
			vhd->aging_global_profile[0] ? vhd->aging_global_profile : "ca default");

	/* Start evaluating from the head */
	vhd->aging_current_cert = lws_dll2_get_head(&vhd->cert_configs);
	acme_aging_next_cert(vhd);

	return 0;
}

LWS_VISIBLE void
lws_acme_core_notify_challenge_ready(struct per_vhost_data__lws_acme_client *vhd)
{
    struct acme_connection *ac = vhd->ac;
    if (!ac) return;
    ac->goes_around = 0;
    struct lws *cwsi = lws_acme_client_connect(vhd->context, vhd->vhost,
                           &ac->cwsi, &ac->i,
                           ac->challenge_uri,
                           "POST");
    if (!cwsi) {
        lwsl_vhost_warn(vhd->vhost, "Connect failed");
        // goto failed; // Not easy to jump to failed here, let poll timeout handle it
    }
}

LWS_VISIBLE void
lws_acme_core_destroy_vhost(struct per_vhost_data__lws_acme_client *vhd);

/*
 * The challenge plugin could not get its challenge in place, eg, the zone
 * with the dns-01 TXT was never signed: the server was not told to validate
 * it, so this attempt just ends, failed, without a failed validation
 */

static void
lws_acme_core_challenge_failed(struct per_vhost_data__lws_acme_client *vhd,
			       const char *reason)
{
	if (!vhd->ac)
		return;

	lwsl_vhost_warn(vhd->vhost, "acme: challenge failed: %s", reason);
	acme_fail_acquisition(vhd, reason);
}

LWS_VISIBLE int
lws_acme_core_cert_aging(struct per_vhost_data__lws_acme_client *vhd,
			 const struct lws_acme_cert_aging_args *caa);

LWS_VISIBLE void
lws_acme_core_notify_challenge_ready(struct per_vhost_data__lws_acme_client *vhd);

static const struct lws_acme_core_ops acme_core_ops = {
	.init_vhost = lws_acme_core_init_vhost,
	.destroy_vhost = lws_acme_core_destroy_vhost,
	.cert_aging = lws_acme_core_cert_aging,
	.notify_challenge_ready = lws_acme_core_notify_challenge_ready,
	.trigger_resign = lws_acme_core_trigger_resign,
	.acme_ipc_save_payload = acme_ipc_save_payload,
	.challenge_failed = lws_acme_core_challenge_failed,
};

LWS_VISIBLE const struct lws_protocols lws_acme_client_protocols[] = {
	LWS_PLUGIN_PROTOCOL_LWS_ACME_CLIENT
};

/*
 * The exported lws_plugin_protocol_t struct MUST be named EXACTLY the same as
 * your plugin's shared object suffix (after removing 'libprotocol_').
 * lwsws uses this exact string directly in its dlsym() lookup on startup.
 */
LWS_VISIBLE const lws_plugin_protocol_t lws_acme_client_core = {
	.hdr = {
		.name = "acme client core",
		._class = "lws_protocol_plugin",
		.lws_build_hash = LWS_BUILD_HASH,
		.api_magic = LWS_PLUGIN_API_MAGIC
	},

	.protocols = lws_acme_client_protocols,
	.count_protocols = LWS_ARRAY_SIZE(lws_acme_client_protocols),
	.extensions = NULL,
	.count_extensions = 0,
};

#endif
