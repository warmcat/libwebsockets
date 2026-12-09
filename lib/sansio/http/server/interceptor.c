/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2025 Andy Green <andy@warmcat.com>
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

/*
 * The visit and pass cookies are signed with the same jwk, iss, aud and sub,
 * and the client chooses which cookie name it presents a token under, so the
 * signed purpose is the only thing telling the two apart (G-171).
 */
#define LWS_INTERCEPTOR_PUR_VISIT	"lws-interceptor-visit"
#define LWS_INTERCEPTOR_PUR_PASS	"lws-interceptor-pass"

/* deliberately a plain singly-linked chain: parsed once from mount
 * options, only walked read-only when matching connections */
struct lws_interceptor_cidr {
	struct lws_interceptor_cidr	*next;
	lws_sockaddr46			sa46;
	int				len;
};

struct vhd_interceptor {
	struct lws_context		*context;
	struct lws_vhost		*vhost;
	struct lws_jwk			jwk;
	const char			*cookie_name;
	const char			*jwt_issuer;
	const char			*jwt_audience;
	const char			*asset_dir;
	char				jwt_alg[32];
	int				jwt_expiry;
	int				pre_delay_ms;
	int				post_delay_ms;
	const struct lws_interceptor_ops	*ops;

	unsigned int			count_served;
	unsigned int			count_passed;
	unsigned int			count_valid;

	unsigned int			last_served;
	unsigned int			last_passed;
	unsigned int			last_valid;
	char				loadavg[16];

	const char			*auth_header_name;
	int				always_pass;

	lws_sorted_usec_list_t		sul_stats;
	/* a pass cookie from another address on these nets is still good */
	struct lws_interceptor_cidr	*cidr_head;
	/* peers on these nets are let through unasked */
	struct lws_interceptor_cidr	*bypass_cidr_head;
	int				stats_logging;
	/* our pvos, for the "bypass-paths" among them */
	const struct lws_protocol_vhost_options *pvo;
};

struct pss_interceptor {
	lws_sorted_usec_list_t		sul;
	struct lws			*wsi;
	char				*js_buf;
	size_t				js_len;
	size_t				js_sent;
	/*
	 * Where the deferred cookie mint redirects to, captured when the sul
	 * is armed: it fires seconds later, and must not read the ah then
	 * (C-460)
	 */
	char				redirect_uri[512];
};

/*
 * Every pvo called name holds one CIDR, as an lwsws JSON array of strings
 * gives them, prepended to *head.  A bad one fails the whole config.
 */
static int
lws_interceptor_cidrs_parse(struct vhd_interceptor *vhd,
			    const struct lws_protocol_vhost_options *pvo,
			    const char *name, struct lws_interceptor_cidr **head)
{
	struct lws_interceptor_cidr *cidr;

	while ((pvo = lws_pvo_search(pvo, name))) {
		cidr = malloc(sizeof(*cidr));
		if (!cidr) {
			lwsl_vhost_err(vhd->vhost, "%s: OOM", __func__);
			return 1;
		}

		if (!pvo->value || lws_parse_cidr(pvo->value, &cidr->sa46,
						  &cidr->len)) {
			lwsl_vhost_err(vhd->vhost, "Bad %s CIDR %s%s", name,
				       pvo->value ? pvo->value : "(null)",
				       pvo->value && strchr(pvo->value, ':') ?
				       " (an IPv6 net needs its \"::\", eg, "
				       "2001:db8:1:2::/62)" : "");
			free(cidr);
			return 1;
		}

		cidr->next = *head;
		*head = cidr;
		pvo = pvo->next;
	}

	return 0;
}

static void
lws_interceptor_cidrs_destroy(struct lws_interceptor_cidr **head)
{
	struct lws_interceptor_cidr *cidr;

	while (*head) {
		cidr = *head;
		*head = cidr->next;
		free(cidr);
	}
}

static int
lws_interceptor_cidrs_match(const struct lws_interceptor_cidr *cidr,
			    const lws_sockaddr46 *sa46)
{
	for (; cidr; cidr = cidr->next)
		if (!lws_sa46_on_net(sa46, &cidr->sa46, cidr->len))
			return 1;

	return 0;
}

/*
 * Is the peer, as the transport itself sees it, on one of the "bypass-cidrs"
 * nets?  Nothing the client sends, eg, X-Forwarded-For, is consulted.  A peer
 * not yet known, eg, sending QUIC 0-RTT, is not.
 */
static int
lws_interceptor_bypass_peer(struct lws *wsi, struct vhd_interceptor *vhd)
{
	lws_sockaddr46 sa46;
	char ip[64];

	return vhd->bypass_cidr_head &&
	       lws_io_peer_address(wsi, ip, sizeof(ip)) &&
	       !lws_sa46_parse_numeric_address(ip, &sa46) &&
	       lws_interceptor_cidrs_match(vhd->bypass_cidr_head, &sa46);
}

static void
lws_interceptor_init_jwt_cookie(struct lws_jwt_sign_set_cookie *ck,
			    struct vhd_interceptor *vhd, const char *ip,
			    const char *cookie_name, const char *purpose)
{
	memset(ck, 0, sizeof(*ck));
	ck->alg		= vhd->jwt_alg;
	ck->iss		= vhd->jwt_issuer;
	ck->aud		= vhd->jwt_audience;
	ck->jwk		= &vhd->jwk;
	if (ip)
		lws_strncpy(ck->sub, ip, sizeof(ck->sub));
	ck->cookie_name	= cookie_name;
	ck->purpose	= purpose;
}

static void
stats_cb(lws_sorted_usec_list_t *sul)
{
	struct vhd_interceptor *vhd = lws_container_of(sul, struct vhd_interceptor,
						   sul_stats);
#if defined(__linux__)
	int fd = open("/proc/loadavg", O_RDONLY);

	vhd->loadavg[0] = '\0';
	if (fd >= 0) {
		int n = (int)read(fd, vhd->loadavg, sizeof(vhd->loadavg) - 1);
		close(fd);
		if (n > 0) {
			char *sp;

			vhd->loadavg[n] = '\0';
			sp = (char *)strchr(vhd->loadavg, ' ');
			if (sp)
				*sp = '\0';
		}
	}
#endif

	vhd->last_served = vhd->count_served;
	vhd->last_passed = vhd->count_passed;
	vhd->last_valid = vhd->count_valid;

	if (vhd->stats_logging &&
	    (vhd->count_served || vhd->count_passed || vhd->count_valid)) {
		lwsl_vhost_notice(vhd->vhost, "interceptor stats: protocol %s, "
				  "served: %u, passed: %u, valid_jwt: %u, load: %s",
				  vhd->ops ? vhd->ops->name : "none",
				  vhd->count_served, vhd->count_passed,
				  vhd->count_valid, vhd->loadavg);
	}

	vhd->count_served = 0;
	vhd->count_passed = 0;
	vhd->count_valid = 0;

	lws_sul_schedule(vhd->context, 0, &vhd->sul_stats, stats_cb,
			 60LL * LWS_USEC_PER_SEC);
}

static void
lws_interceptor_inject_header(struct lws *wsi, struct vhd_interceptor *vhd, const char *value)
{
	char h[256];
	int n, cur_len = 0;
	char *p;

	if (!vhd->auth_header_name)
		return;

	/* Authoritatively remove any existing copy of the header to prevent spoofing */
	lws_http_zap_header(wsi, vhd->auth_header_name);

	/*
	 * The claim string is spliced into the onward request head as a
	 * header line: a CR / LF inside it would end the line early and let
	 * the token issuer smuggle extra headers to the backend.  Treat such
	 * a value as absent (the header is still zapped and emitted empty).
	 */
	if (value && lws_hdr_add_value_bad((const unsigned char *)value,
					   (int)strlen(value))) {
		lwsl_wsi_notice(wsi, "control bytes in claim, injecting empty");
		value = NULL;
	}

	n = lws_snprintf(h, sizeof(h), "%s: %s\x0d\x0a", vhd->auth_header_name,
			 value ? value : "");

	if (wsi->http.extra_onward_headers)
		cur_len = (int)strlen(wsi->http.extra_onward_headers);

	p = lws_realloc(wsi->http.extra_onward_headers, (size_t)cur_len + (size_t)n + 1,
			"extra headers");
	if (!p)
		return;

	wsi->http.extra_onward_headers = p;
	memcpy(p + cur_len, h, (size_t)n);
	p[cur_len + n] = '\0';
}

/*
 * Append s to *p, percent-encoding every byte except the RFC 3986 unreserved
 * ones (and '/', if keep_slash).  Returns nonzero if it would not fit before
 * end, which is reserved for the NUL.
 */

static int
lws_interceptor_pct_encode(char **p, const char *end, const char *s,
			   size_t len, int keep_slash)
{
	static const char hex[] = "0123456789ABCDEF";
	unsigned char c;

	while (len--) {
		c = (unsigned char)*s++;

		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '-' || c == '.' ||
		    c == '_' || c == '~' || (keep_slash && c == '/')) {
			if (*p + 1 > end)
				return 1;
			*(*p)++ = (char)c;
			continue;
		}

		if (*p + 3 > end)
			return 1;
		*(*p)++ = '%';
		*(*p)++ = hex[c >> 4];
		*(*p)++ = hex[c & 0xf];
	}

	return 0;
}

/*
 * Compose a Location back to this request's own url into out: its path, then,
 * if args, its urlargs other than lws_interceptor_ok, then, if add_ok,
 * lws_interceptor_ok=1.
 *
 * The path and args in the ah have already been url-decoded, so they can't go
 * back out as they are (G-173): a decoded '\' makes "/\host", which browsers
 * follow to //host, off-site; and a decoded '?', '#' or '&' would change what
 * the url means.  So they are percent-encoded again.  Anything that is not
 * a single-slash, path-absolute target, or that does not fit, becomes "/".
 */

static void
lws_interceptor_location(struct lws *wsi, char *out, size_t len,
			 const char *path, int args, int add_ok)
{
	char *p = out, *end = out + len - 1, frag[256];
	int f = 0, first = 1;
	const char *eq;
	size_t nl;

	if (path[0] != '/' || path[1] == '/' ||
	    lws_interceptor_pct_encode(&p, end, path, strlen(path), 1))
		goto bail;

	while (args && lws_hdr_copy_fragment(wsi, frag, (int)sizeof(frag),
					     WSI_TOKEN_HTTP_URI_ARGS, f++) >= 0) {
		nl = strlen(frag);
		eq = memchr(frag, '=', nl);
		if (eq)
			nl = lws_ptr_diff_size_t(eq, frag);

		if (nl == 18 && !strncmp(frag, "lws_interceptor_ok", 18))
			continue;

		if (p + 1 > end)
			goto bail;
		*p++ = first ? '?' : '&';
		first = 0;

		if (lws_interceptor_pct_encode(&p, end, frag, nl, 0))
			goto bail;
		if (!eq)
			continue;

		if (p + 1 > end)
			goto bail;
		*p++ = '=';
		if (lws_interceptor_pct_encode(&p, end, eq + 1,
					       strlen(eq + 1), 0))
			goto bail;
	}

	if (add_ok) {
		if (p + 21 > end)
			goto bail;
		*p++ = first ? '?' : '&';
		memcpy(p, "lws_interceptor_ok=1", 20);
		p += 20;
	}

	*p = '\0';

	return;

bail:
	lws_strncpy(out, "/", len);
}

static int
lws_interceptor_redirect(struct lws *wsi, const char *path)
{
	char buf[LWS_PRE + 1024], *p = buf + LWS_PRE, *end = buf + sizeof(buf) - 1,
	     loc[512];

	lws_interceptor_location(wsi, loc, sizeof(loc), path, 0, 0);

	if (lws_add_http_header_status(wsi, HTTP_STATUS_SEE_OTHER,
				       (unsigned char **)&p, (unsigned char *)end))
		return 1;
	if (lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_LOCATION,
					 (unsigned char *)loc, (int)strlen(loc),
					 (unsigned char **)&p, (unsigned char *)end))
		return 1;
	if (lws_finalize_http_header(wsi, (unsigned char **)&p,
				     (unsigned char *)end))
		return 1;

	lws_write(wsi, (unsigned char *)buf + LWS_PRE,
		  lws_ptr_diff_size_t(p, buf + LWS_PRE),
		  LWS_WRITE_HTTP_HEADERS | LWS_WRITE_H2_STREAM_END);

	return lws_http_transaction_completed(wsi);
}

/*
 * Compose the url the successful visitor is sent back to: the one he asked
 * for, plus lws_interceptor_ok=1 so the reload is let through.  Reads the ah,
 * so it must be called while the request is being handled, never from the
 * deferred timer.
 */

static void
lws_interceptor_ok_uri(struct lws *wsi, char *uri, size_t uri_len)
{
	char path[512];
	int n;

	n = lws_hdr_copy(wsi, path, (int)sizeof(path), WSI_TOKEN_GET_URI);
	if (n <= 0)
		n = lws_hdr_copy(wsi, path, (int)sizeof(path),
				 WSI_TOKEN_POST_URI);
	if (n <= 0) {
		uri[0] = '\0';

		return;
	}

	lws_interceptor_location(wsi, uri, uri_len, path, 1, 1);
}

static int
lws_interceptor_issue_cookie(struct lws *wsi, const char *redirect_uri)
{
	struct vhd_interceptor *vhd = (struct vhd_interceptor *)lws_protocol_vh_priv_get(
			lws_get_vhost(wsi), lws_get_protocol(wsi));
	char buf[LWS_PRE + 2048], *p = buf + LWS_PRE, *end = buf + sizeof(buf) - 1;
	struct lws_jwt_sign_set_cookie ck;
	char ip[64];

	if (!vhd)
		return 1;

	/* the cookie is the peer's: one not yet known gets none */
	if (!lws_io_peer_address(wsi, ip, sizeof(ip)))
		return 1;

#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
	{
		char desc[LWS_PEER_DESC_LEN];

		lwsl_vhost_notice(vhd->vhost, "%s: %s minting cookie '%s' for "
				  "peer %s", __func__,
				  wsi->role_ops ? wsi->role_ops->name : "?",
				  vhd->cookie_name,
				  lws_io_peer_describe(wsi, desc, sizeof(desc),
						LWS_PEER_DESC_BARE_SINGLE));
	}
#endif

	lws_interceptor_init_jwt_cookie(&ck, vhd, ip, vhd->cookie_name,
					LWS_INTERCEPTOR_PUR_PASS);
	ck.expiry_unix_time	= (unsigned long)vhd->jwt_expiry;

	if (lws_add_http_header_status(wsi, HTTP_STATUS_SEE_OTHER,
				(unsigned char **)&p, (unsigned char *)end))
		return 1;

	if (lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_CONTENT_TYPE,
				(unsigned char *)"text/html", 9,
				(unsigned char **)&p, (unsigned char *)end))
		return 1;

	if (lws_add_http_header_content_length(wsi, 0,
				(unsigned char **)&p, (unsigned char *)end))
		return 1;

	if (lws_jwt_sign_token_set_http_cookie(wsi, &ck, (uint8_t **)&p,
				(uint8_t *)end)) {
		lwsl_vhost_err(vhd->vhost, "%s: failed to sign JWT", __func__);
		return 1;
	}

	if (vhd->ops && vhd->ops->on_delay_expired)
		vhd->ops->on_delay_expired(wsi);

	/* Redirect back to the same URL plus lws_interceptor_ok=1 (reloading it) */
	if (redirect_uri && redirect_uri[0] &&
	    lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_LOCATION,
					 (unsigned char *)redirect_uri,
					 (int)strlen(redirect_uri),
					 (unsigned char **)&p,
					 (unsigned char *)end))
		return 1;

	if (lws_finalize_http_header(wsi, (unsigned char **)&p,
				(unsigned char *)end))
		return 1;

	lws_write(wsi, (unsigned char *)buf + LWS_PRE,
			lws_ptr_diff_size_t(p, buf + LWS_PRE),
			LWS_WRITE_HTTP_HEADERS | LWS_WRITE_H2_STREAM_END);

	vhd->count_passed++;

	return lws_http_transaction_completed(wsi);
}

static void
interceptor_cb(lws_sorted_usec_list_t *sul)
{
	struct pss_interceptor *pss = lws_container_of(sul, struct pss_interceptor, sul);

	lws_interceptor_issue_cookie(pss->wsi, pss->redirect_uri);
}

int
lws_interceptor_check(struct lws *wsi, const struct lws_protocols *prot)
{
	char buf[LWS_PRE + 2048], junk[256], ip[64], sub_claim[64];
	struct lws_jwt_sign_set_cookie ck;
	struct vhd_interceptor *vhd = NULL;
	size_t s, claim_len;
	const char *cp;

	vhd = (struct vhd_interceptor *)lws_protocol_vh_priv_get(
			lws_get_vhost(wsi), prot);


	if (!vhd) {
		lwsl_vhost_notice(lws_get_vhost(wsi), "%s: vhd not found", __func__);
		return 1;
	}

	/*
	 * The peer's copy of the header we stamp onward is snipped up front,
	 * whatever we decide below: the inject paths zap it again before they
	 * stamp, but a request we refuse or let through without stamping
	 * must not carry the peer's version to anything reading the ah
	 * either.
	 */
	if (vhd->auth_header_name)
		lws_http_zap_header(wsi, vhd->auth_header_name);

	/*
	 * Paths the config excuses are let through for anybody, unasked: the
	 * onward header says nobody was identified.
	 */
	if (lws_http_interceptor_bypass(wsi, vhd->pvo, "bypass-paths") ||
	    lws_interceptor_bypass_peer(wsi, vhd)) {
		lws_interceptor_inject_header(wsi, vhd, NULL);

		return 0;
	}

	lws_interceptor_init_jwt_cookie(&ck, vhd, NULL, vhd->cookie_name,
					LWS_INTERCEPTOR_PUR_PASS);

	s = sizeof(buf);
	if (lws_jwt_get_http_cookie_validate_jwt(wsi, &ck, buf, &s)) {
		// lwsl_notice("%s: JWT validation failed for cookie '%s'\n", __func__, vhd->cookie_name);
		lws_interceptor_inject_header(wsi, vhd, NULL);

		return vhd->always_pass ? 0 : 1;
	}

	// lwsl_notice("%s: JWT validation passed for cookie '%s', payload: %.*s\n", __func__, vhd->cookie_name, (int)s, buf);

	cp = lws_json_simple_find(buf, s, "\"sub\":", &claim_len);
	if (!cp) {
		lwsl_vhost_notice(vhd->vhost, "%s: sub claim missing in JWT", __func__);
		return 1;
	}

	if (claim_len >= sizeof(sub_claim))
		claim_len = sizeof(sub_claim) - 1;

	memcpy(sub_claim, cp, claim_len);
	sub_claim[claim_len] = '\0';

	/*
	 * Only for the peer it was given to.  One not yet known, eg, sending
	 * QUIC 0-RTT, can't be told from anyone who wrote its address
	 */
	if (!lws_io_peer_address(wsi, ip, sizeof(ip))) {
		lwsl_vhost_info(vhd->vhost, "%s: peer not yet known", __func__);
		lws_interceptor_inject_header(wsi, vhd, NULL);
		return vhd->always_pass ? 0 : 1;
	}
	if (strcmp(sub_claim, ip)) {
		lws_sockaddr46 sa46, sa46_sub;
		int allow = 0;

		if (!lws_sa46_parse_numeric_address(ip, &sa46)) {
			if (!lws_sa46_parse_numeric_address(sub_claim, &sa46_sub) &&
			    !lws_sa46_compare_ads(&sa46, &sa46_sub))
				allow = 1;
			else
				allow = lws_interceptor_cidrs_match(
							vhd->cidr_head, &sa46);
		}

		if (!allow) {
#if (_LWS_ENABLED_LOGS & LLL_NOTICE)
			char desc[LWS_PEER_DESC_LEN];

			lwsl_vhost_notice(vhd->vhost, "%s: %s IP mismatch %s vs %s",
					  __func__,
					  wsi->role_ops ? wsi->role_ops->name : "?",
					  sub_claim,
					  lws_io_peer_describe(wsi, desc,
						sizeof(desc),
						LWS_PEER_DESC_BARE_SINGLE));
#endif
			lws_interceptor_inject_header(wsi, vhd, NULL);
			return vhd->always_pass ? 0 : 1;
		}
	}

	lwsl_vhost_notice(vhd->vhost, "valid JWT for %s: expires in %lds",
			  sub_claim, (long)(ck.expiry_unix_time -
				  (unsigned long)lws_wsi_now_wall(wsi)));

	if (lws_get_urlarg_by_name(wsi, "lws_interceptor_ok", junk, sizeof(junk))) {
		lws_interceptor_inject_header(wsi, vhd, sub_claim);
		return 1;
	}

	vhd->count_valid++;
	lws_interceptor_inject_header(wsi, vhd, sub_claim);

	return 0;
}

int
lws_interceptor_handle_http(struct lws *wsi, void *user, const struct lws_interceptor_ops *ops)
{
	struct pss_interceptor *pss = (struct pss_interceptor *)user;
	struct vhd_interceptor *vhd = (struct vhd_interceptor *)lws_protocol_vh_priv_get(
			lws_get_vhost(wsi), lws_get_protocol(wsi));
	char buf[LWS_PRE + 2048], *p = buf + LWS_PRE, *end = buf + sizeof(buf) - 1;
	char argbuf[256] = "", junk[256], ip[64], uri[512], loc[512];
	char vbuf[LWS_JWT_COOKIE_ASCII_LEN];
	const char *ctype = "text/html", *file_part, *iat_p;
	struct lws_jwt_sign_set_cookie vck;
	int n, js_len, auth_valid = 0;
	char js_buf[512], *p1, sub_claim[64];
	size_t vs, iat_len, claim_len;
	const char *cp_sub;
	long long iat;

	if (!vhd)
		return 1;

	sub_claim[0] = '\0';
	lws_interceptor_init_jwt_cookie(&vck, vhd, NULL, vhd->cookie_name,
					LWS_INTERCEPTOR_PUR_PASS);
	vs = sizeof(buf);
	if (!lws_jwt_get_http_cookie_validate_jwt(wsi, &vck, buf, &vs)) {
		auth_valid = 1;
		cp_sub = lws_json_simple_find(buf, vs, "\"sub\":", &claim_len);
		if (cp_sub) {
			if (claim_len >= sizeof(sub_claim))
				claim_len = sizeof(sub_claim) - 1;
			memcpy(sub_claim, cp_sub, claim_len);
			sub_claim[claim_len] = '\0';
		}
	}

	n = lws_hdr_copy(wsi, (char *)uri, sizeof(uri), WSI_TOKEN_GET_URI);
	if (n <= 0)
		n = lws_hdr_copy(wsi, (char *)uri, sizeof(uri), WSI_TOKEN_HEAD_URI);
	if (n <= 0)
		n = lws_hdr_copy(wsi, (char *)uri, sizeof(uri), WSI_TOKEN_POST_URI);
	if (n < 0) {
		lwsl_vhost_notice(vhd->vhost, "%s: can't get URI", __func__);
		return 1;
	}

	/*
	 * The cookies we mint and check here are the peer's.  One not yet
	 * known, eg, sending QUIC 0-RTT, is sent back to ask again, which it
	 * does once it is known
	 */
	if (!lws_io_peer_address(wsi, ip, sizeof(ip)))
		return lws_interceptor_redirect(wsi, uri);

	if (lws_get_urlarg_by_name(wsi, "lws_interceptor_ok", junk, sizeof(junk))) {
		lws_interceptor_location(wsi, loc, sizeof(loc), uri, 1, 0);

		if (lws_add_http_header_status(wsi, HTTP_STATUS_SEE_OTHER,
					(unsigned char **)&p, (unsigned char *)end))
			return 1;
		if (lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_LOCATION,
					(unsigned char *)loc, (int)strlen(loc),
					(unsigned char **)&p, (unsigned char *)end))
			return 1;
		if (lws_finalize_http_header(wsi, (unsigned char **)&p,
					(unsigned char *)end))
			return 1;

		lws_write(wsi, (unsigned char *)buf + LWS_PRE,
				lws_ptr_diff_size_t(p, buf + LWS_PRE),
				LWS_WRITE_HTTP_HEADERS | LWS_WRITE_H2_STREAM_END);

		return lws_http_transaction_completed(wsi);
	}

	/*
	 * HEAD is handled like GET: the page and asset selection is the same,
	 * lws_serve_http_file() already answers a HEAD with headers only (and,
	 * on h2 / h3, END_STREAM on the headers).  The generated config js
	 * does its own HEAD handling below.
	 */
	if (lws_hdr_total_length(wsi, WSI_TOKEN_GET_URI) ||
	    lws_hdr_total_length(wsi, WSI_TOKEN_HEAD_URI)) {
		file_part = uri;

		p1 = (char *)strrchr(uri, '/');
		if (p1)
			file_part = p1 + 1;

		if (file_part[0] && strcmp(file_part, "..") &&
		    strcmp(file_part, ".") && !(char *)strstr(file_part, "..")) {

			if (lws_nstrstr(file_part, strlen(file_part), "interceptor-config.js", 21)) {
				js_len = lws_snprintf(js_buf, sizeof(js_buf),
						"var lws_interceptor_pre_delay_ms = %d;\n"
						"var lws_interceptor_post_delay_ms = %d;\n"
						"var lws_auth_user = \"%s\";\n"
						"var lws_auth_valid = %d;\n"
						"var lws_interceptor_served = %u;\n"
						"var lws_interceptor_passed = %u;\n"
						"var lws_interceptor_valid = %u;\n"
						"var lws_system_load = \"%s\";\n",
						vhd->pre_delay_ms, vhd->post_delay_ms,
						sub_claim, auth_valid,
						vhd->last_served, vhd->last_passed,
						vhd->last_valid, vhd->loadavg);

				if (ops && ops->get_config_js)
					js_len += ops->get_config_js(wsi, js_buf + js_len,
								     sizeof(js_buf) - (size_t)js_len);

				if (lws_add_http_header_status(wsi, HTTP_STATUS_OK, (unsigned char **)&p, (unsigned char *)end))
					return 1;
				if (lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_CONTENT_TYPE,
								 (unsigned char *)"application/javascript", 22,
								 (unsigned char **)&p, (unsigned char *)end))
					return 1;
				if (lws_add_http_header_content_length(wsi, (lws_filepos_t)js_len, (unsigned char **)&p,
									(unsigned char *)end))
					return 1;
				/*
				 * The body is about this visitor (lws_auth_user,
				 * the plugin's session state): no cache may keep
				 * it for anybody else, and no other origin may
				 * include it as a script to read the globals
				 * (CORS does not cover <script src>)
				 */
				if (lws_add_http_header_by_token(wsi, WSI_TOKEN_HTTP_CACHE_CONTROL,
								 (unsigned char *)"no-store", 8,
								 (unsigned char **)&p, (unsigned char *)end))
					return 1;
				if (lws_add_http_header_by_name(wsi,
						(unsigned char *)"cross-origin-resource-policy:",
						(unsigned char *)"same-origin", 11,
						(unsigned char **)&p, (unsigned char *)end))
					return 1;
				if (lws_finalize_http_header(wsi, (unsigned char **)&p, (unsigned char *)end))
					return 1;

				/*
				 * Unlike lws_serve_http_file(), nothing below
				 * lws_write() drops a body for HEAD (G-174): the
				 * headers, with the GET's content-length, are
				 * the whole response, and on h2 / h3 they end
				 * the stream.
				 */
				if (wsi->http.method_head) {
					if (lws_write(wsi, (unsigned char *)buf + LWS_PRE,
						      lws_ptr_diff_size_t(p, buf + LWS_PRE),
						      LWS_WRITE_HTTP_HEADERS |
						      LWS_WRITE_H2_STREAM_END) < 0)
						return -1;

					return lws_http_transaction_completed(wsi);
				}

				lws_write(wsi, (unsigned char *)buf + LWS_PRE, lws_ptr_diff_size_t(p, buf + LWS_PRE), LWS_WRITE_HTTP_HEADERS);

				pss->js_buf = lws_malloc((size_t)js_len + LWS_PRE, "interceptor js");
				if (!pss->js_buf)
					return -1;
				memcpy(pss->js_buf + LWS_PRE, js_buf, (size_t)js_len);
				pss->js_len = (size_t)js_len;
				pss->js_sent = 0;

				lws_callback_on_writable(wsi);

				return 0;
			}

			lws_snprintf(argbuf, sizeof(argbuf), "%s/%s",
				     vhd->asset_dir ? vhd->asset_dir : ".", file_part);

			lws_fop_flags_t flags = LWS_O_RDONLY;
			lws_fop_fd_t ffd;

			ctype = lws_get_mimetype(argbuf, lws_find_mount(wsi, uri, (int)n));
			if (!ctype)
				ctype = "text/html";


			ffd = lws_vfs_file_open(wsi->a.context->fops, argbuf, &flags);
			if (ffd) {
				lws_vfs_file_close(&ffd);
				if (!lws_serve_http_file(wsi, argbuf, ctype, NULL, 0))
					return 0;
			}
		}

		ctype = "text/html";
		lws_snprintf(argbuf, sizeof(argbuf), "%s/index.html",
			     vhd->asset_dir ? vhd->asset_dir : ".");

		vhd->count_served++;

		lws_interceptor_init_jwt_cookie(&vck, vhd, ip, "lws_interceptor_v",
						LWS_INTERCEPTOR_PUR_VISIT);
		vck.expiry_unix_time = 3600; /* valid for 1h */

		lwsl_vhost_info(vhd->vhost,
				  "%s: %s minting cookie 'lws_interceptor_v' for peer %s",
				  __func__,
				  wsi->role_ops ? wsi->role_ops->name : "?",
				  ip);

		if (ops && ops->init_visit_cookie) {
			/* Plugin can add its own claims here if it wants */
			char ebuf[512];

			ebuf[0] = '\0';
			if (!ops->init_visit_cookie(wsi, ebuf, sizeof(ebuf))) {
				vck.extra_json = ebuf;
				vck.extra_json_len = strlen(ebuf);
			}
		}

		/*
		 * The cookie goes to lws_serve_http_file() as "other_headers",
		 * which are always ascii "name: value\r\n" lines... building it
		 * with the wsi header apis here would produce hpack when the
		 * wsi is h2, which cannot be mixed into the response headers.
		 *
		 * The page carries this visitor's fresh visit cookie: no cache
		 * may keep it, whatever the gated mount's cache policy is.
		 */
		n = lws_snprintf(vbuf, sizeof(vbuf), "cache-control: no-store\x0d\x0a");
		if (!lws_jwt_sign_token_set_cookie_ascii(wsi, &vck, vbuf + n,
							sizeof(vbuf) - (size_t)n))
			return lws_serve_http_file(wsi, argbuf, ctype, vbuf,
						    (int)strlen(vbuf));

		lwsl_vhost_err(vhd->vhost, "%s: failed to sign visit cookie", __func__);
		goto serve_file;
	}

	if (lws_hdr_total_length(wsi, WSI_TOKEN_POST_URI)) {
		unsigned long pre_delay_sec = (unsigned long)(vhd->pre_delay_ms / 1000);
		unsigned long min_req_sec = pre_delay_sec > 1 ? pre_delay_sec - 1 : 0;

		vs = sizeof(vbuf);

		lws_interceptor_init_jwt_cookie(&vck, vhd, ip, "lws_interceptor_v",
						LWS_INTERCEPTOR_PUR_VISIT);

		if (lws_jwt_get_http_cookie_validate_jwt(wsi, &vck, vbuf, &vs)) {
			lwsl_vhost_notice(vhd->vhost, "%s: POST: missing or invalid visit cookie", __func__);
			return lws_interceptor_redirect(wsi, uri);
		}

		iat_p = lws_json_simple_find(vbuf, vs, "\"iat\":", &iat_len);
		if (!iat_p) {
			lwsl_vhost_notice(vhd->vhost, "%s: POST: visit cookie missing iat", __func__);
			return lws_interceptor_redirect(wsi, uri);
		}
		iat = atoll(iat_p);

		if (ops && ops->verify) {
			lws_interceptor_result_t res = ops->verify(wsi, NULL, 0);
			if (res == LWS_INTERCEPTOR_RET_REJECT)
				return lws_interceptor_redirect(wsi, uri);
			if (res == LWS_INTERCEPTOR_RET_PASS) {
				lws_interceptor_ok_uri(wsi, pss->redirect_uri,
						       sizeof(pss->redirect_uri));

				return lws_interceptor_issue_cookie(wsi,
							pss->redirect_uri);
			}

			/* RET_DELAYED falls through to timer setup */
		}

		if ((unsigned long)lws_wsi_now_wall(wsi) <
					(unsigned long)iat + min_req_sec) {
			lwsl_vhost_notice(vhd->vhost, "%s: POST: pre-delay not met", __func__);
			return lws_interceptor_redirect(wsi, uri);
		}

		lws_set_timeout(wsi, PENDING_TIMEOUT_CLIENT_CONN_IDLE, 25);
		pss->wsi = wsi;
		lws_interceptor_ok_uri(wsi, pss->redirect_uri,
				       sizeof(pss->redirect_uri));
		lws_sul_schedule(vhd->context, 0, &pss->sul, interceptor_cb,
				(lws_usec_t)vhd->post_delay_ms * LWS_US_PER_MS);
		return 0;
	}

serve_file:
	if (lws_serve_http_file(wsi, argbuf, ctype, NULL, 0))
		return 1;

	return 0;
}

int
lws_callback_interceptor(struct lws *wsi, enum lws_callback_reasons reason,
		     void *user, void *in, size_t len,
		     const struct lws_interceptor_ops *ops)
{
	struct vhd_interceptor *vhd = (struct vhd_interceptor *)lws_protocol_vh_priv_get(
			lws_get_vhost(wsi), lws_get_protocol(wsi));
	struct pss_interceptor *pss = (struct pss_interceptor *)user;
	const char *cp;

	switch (reason) {
	case LWS_CALLBACK_PROTOCOL_INIT:

		if (!in)
			return 0;

		vhd = lws_protocol_vh_priv_zalloc(lws_get_vhost(wsi),
				lws_get_protocol(wsi), sizeof(struct vhd_interceptor));
		if (!vhd)
			return -1;

		vhd->context		= lws_get_context(wsi);
		vhd->vhost		= lws_get_vhost(wsi);
		vhd->cookie_name	= "lws_interceptor_jwt";
		vhd->jwt_expiry		= 600; /* 10 mins */
		vhd->pre_delay_ms	= 2000;
		vhd->post_delay_ms	= 5000;
		vhd->jwt_issuer		= "lws";
		vhd->jwt_audience	= "lws";
		lws_strncpy(vhd->jwt_alg, "HS256", sizeof(vhd->jwt_alg));
		vhd->ops		= ops;
		vhd->pvo		= (const struct lws_protocol_vhost_options *)in;

		if (!lws_pvo_get_str(in, "jwt-issuer", &vhd->jwt_issuer))
			lwsl_vhost_info(vhd->vhost, "Using default jwt-issuer");

		if (!lws_pvo_get_str(in, "jwt-audience", &vhd->jwt_audience))
			lwsl_vhost_info(vhd->vhost, "Using default jwt-audience");

		if (!lws_pvo_get_str(in, "jwt-alg", &cp))
			lws_strncpy(vhd->jwt_alg, cp, sizeof(vhd->jwt_alg));

		if (!lws_pvo_get_str(in, "jwt-expiry", &cp))
			vhd->jwt_expiry = atoi(cp);

		if (!lws_pvo_get_str(in, "pre-delay-ms", &cp))
			vhd->pre_delay_ms = atoi(cp);

		if (!lws_pvo_get_str(in, "post-delay-ms", &cp))
			vhd->post_delay_ms = atoi(cp);

		if (!lws_pvo_get_str(in, "cookie-name", &cp))
			vhd->cookie_name = cp;

		if (!lws_pvo_get_str(in, "jwt-jwk", &cp)) {
			if (cp[0] == '{' || lws_jwk_load(&vhd->jwk, cp, NULL, NULL)) {
				if (lws_jwk_import(&vhd->jwk, NULL, NULL, cp, strlen(cp))) {
					lwsl_vhost_err(vhd->vhost, "%s: failed to load/import JWK", __func__);
					return -1;
				}
			}
		} else {
			lwsl_vhost_warn(vhd->vhost, "%s: jwt-jwk PVO required", __func__);
			return -1;
		}

		if (!lws_pvo_get_str(in, "asset-dir", &vhd->asset_dir))
			if (!strncmp(vhd->asset_dir, "file://", 7))
				vhd->asset_dir += 7;

		if (!lws_pvo_get_str(in, "stats-logging", &cp))
			vhd->stats_logging = !!atoi(cp);

		if (!lws_pvo_get_str(in, "auth-header-name", &vhd->auth_header_name))
			lwsl_vhost_info(vhd->vhost, "Auth header injection enabled: %s",
				  vhd->auth_header_name);

		if (!lws_pvo_get_str(in, "always-pass", &cp))
			vhd->always_pass = !!atoi(cp);

		if (lws_interceptor_cidrs_parse(vhd, in, "cidr-allow",
						&vhd->cidr_head) ||
		    lws_interceptor_cidrs_parse(vhd, in, "bypass-cidrs",
						&vhd->bypass_cidr_head)) {
			/*
			 * Failing, lws frees vhd and sends us no
			 * PROTOCOL_DESTROY: nothing of ours may outlive it
			 */
			lws_interceptor_cidrs_destroy(&vhd->cidr_head);
			lws_interceptor_cidrs_destroy(&vhd->bypass_cidr_head);
			lws_jwk_destroy(&vhd->jwk);
			return -1;
		}

		/*
		 * lws-login's "whitelist" refuses everybody else: it is not
		 * ours, and taking it to mean "let these through" would be
		 * the opposite of what it says there
		 */
		if (lws_pvo_search(in, "whitelist"))
			lwsl_vhost_warn(vhd->vhost, "%s: ignoring \"whitelist\", "
					"use \"bypass-cidrs\" to let nets "
					"through unasked",
					ops ? ops->name : "?");

		/* only once nothing can fail: the sul is in vhd */
		lws_sul_schedule(vhd->context, 0, &vhd->sul_stats,
				 stats_cb, 60LL * LWS_USEC_PER_SEC);
		break;

	case LWS_CALLBACK_PROTOCOL_DESTROY:
		if (vhd) {
			lws_sul_cancel(&vhd->sul_stats);
			lws_jwk_destroy(&vhd->jwk);
			lws_interceptor_cidrs_destroy(&vhd->cidr_head);
			lws_interceptor_cidrs_destroy(&vhd->bypass_cidr_head);
		}
		break;

	case LWS_CALLBACK_HTTP_INTERCEPTOR_CHECK:
		return lws_interceptor_check(wsi, (const struct lws_protocols *)in);

	case LWS_CALLBACK_HTTP_DROP_PROTOCOL:
	case LWS_CALLBACK_CLOSED_HTTP:
		if (pss) {
			lws_sul_cancel(&pss->sul);
			lws_free_set_NULL(pss->js_buf);
		}
		break;

	case LWS_CALLBACK_HTTP_WRITEABLE:
	{
		int n;

		if (!pss || !pss->js_buf)
			break;

		n = lws_write(wsi, (unsigned char *)pss->js_buf + LWS_PRE + pss->js_sent,
			      pss->js_len - pss->js_sent, LWS_WRITE_HTTP_FINAL);
		if (n < 0)
			return -1;

		pss->js_sent += (size_t)n;
		if (pss->js_sent == pss->js_len) {
			lws_free_set_NULL(pss->js_buf);
			if (lws_http_transaction_completed(wsi))
				return -1;
		} else {
			lws_callback_on_writable(wsi);
		}
		return 0;
	}

	case LWS_CALLBACK_HTTP:
		return lws_interceptor_handle_http(wsi, pss, ops);

	case LWS_CALLBACK_HTTP_BODY:
	case LWS_CALLBACK_HTTP_BODY_COMPLETION:
		return 0;

	case LWS_CALLBACK_HTTP_FILE_COMPLETION:
		if (lws_http_transaction_completed(wsi))
			return -1;
		break;

	default:
		break;
	}

	return 0;
}
