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
 *
 * Server side HTTP Digest Access Authentication, RFC 7616, against an htdigest
 * format file: lines of
 *
 *   user:realm:HA1
 *
 * HA1 being the hex MD5 (as apache's htdigest writes) or SHA-256 of
 * "user:realm:password".  The file's lines for the realm decide which of the
 * two algorithms are offered.  Only qop=auth is spoken.
 *
 * Nothing is kept per client.  A nonce is
 *
 *   hex(issue time (8) | random (8) | hmac-sha256(key, both | realm)[0..15])
 *
 * keyed by a secret of the context's, so any connection, or h2 / h3 stream,
 * can tell a nonce this context issued for the realm from one it did not, and
 * how old it is.  A nonce is good for LWS_DIGEST_NONCE_SECS.
 * Credentials that are right for a nonce that is not good (too old, or from
 * before a restart) are refused with stale=true, which has the client answer
 * the fresh nonce without asking its user again.
 *
 * So within a nonce's life, what a client sent can be sent again by somebody
 * who saw it, for the same method and uri: nc is not tracked.  That is the
 * usual tradeoff of stateless digest auth, and like the rest of it is only a
 * concern without tls.
 */

#include "private-lib-core.h"

#define LWS_DIGEST_NONCE_SECS	300
#define LWS_DIGEST_NONCE_PLAIN	16
#define LWS_DIGEST_NONCE_MAC	16
#define LWS_DIGEST_NONCE_RAW	(LWS_DIGEST_NONCE_PLAIN + LWS_DIGEST_NONCE_MAC)
#define LWS_DIGEST_HEX_MAX	(LWS_GENHASH_LARGEST * 2 + 1)
#define LWS_DIGEST_USER_MAX	128

/* most preferred first, as they are offered (RFC 7616 3.7) */

static const struct lws_digest_alg {
	const char		*name;
	enum lws_genhash_types	type;
} algs[] = {
	{ "SHA-256",	LWS_GENHASH_TYPE_SHA256 },
	{ "MD5",	LWS_GENHASH_TYPE_MD5 },
};

#define LWS_DIGEST_ALG_MD5	1

/* the Authorization parameters we use, in the order of digest_params[] */

enum {
	LDP_USERNAME,
	LDP_REALM,
	LDP_NONCE,
	LDP_URI,
	LDP_RESPONSE,
	LDP_QOP,
	LDP_ALGORITHM,
	LDP_NC,
	LDP_CNONCE,

	LDP_COUNT
};

static const char * const digest_params[] = {
	"username", "realm", "nonce", "uri", "response", "qop", "algorithm",
	"nc", "cnonce",
};

struct lws_digest_val {
	const char	*p;
	size_t		len;
};

/*
 * Nonces
 */

/*
 * The context's nonce key is made when the first vhost that asks for digest
 * auth is checked (lws_http_mounts_check()), so before anything can ask for a
 * nonce, and a context with no digest auth draws no random for it.  Left
 * unmade, anybody could mint a nonce we would take for ours: without it the
 * vhost is refused.
 */

int
lws_http_digest_auth_init(struct lws_context *cx)
{
	if (cx->digest_nonce_key_set)
		return 0;

	if (lws_get_random(cx, cx->digest_nonce_key,
			   sizeof(cx->digest_nonce_key)) !=
					sizeof(cx->digest_nonce_key)) {
		lwsl_cx_err(cx, "unable to get random for digest nonces");

		return 1;
	}
	cx->digest_nonce_key_set = 1;

	return 0;
}

static int
lws_digest_nonce_mac(struct lws_context *cx, const uint8_t *plain,
		     const char *realm, uint8_t *mac)
{
	struct lws_genhmac_ctx hc;

	if (!cx->digest_nonce_key_set)
		return 1;

	if (lws_genhmac_init(&hc, LWS_GENHMAC_TYPE_SHA256, cx->digest_nonce_key,
			     sizeof(cx->digest_nonce_key)))
		return 1;

	if (lws_genhmac_update(&hc, plain, LWS_DIGEST_NONCE_PLAIN) ||
	    lws_genhmac_update(&hc, realm, strlen(realm))) {
		lws_genhmac_destroy(&hc, NULL);

		return 1;
	}

	return lws_genhmac_destroy(&hc, mac);
}

static int
lws_digest_nonce_issue(struct lws *wsi, const char *realm, char *nonce,
		       size_t len)
{
	uint8_t raw[LWS_DIGEST_NONCE_RAW], mac[LWS_GENHASH_LARGEST];
	uint64_t t = (uint64_t)lws_wsi_now_wall(wsi);

	/* the fault: a nonce that was issued too long ago to be good now */
	if (lws_fi(&wsi->a.vhost->fic, "digest_nonce_old"))
		t -= 2 * LWS_DIGEST_NONCE_SECS;

	lws_ser_wu64be(raw, t);
	if (lws_get_random(wsi->a.context, raw + 8, 8) != 8 ||
	    lws_digest_nonce_mac(wsi->a.context, raw, realm, mac))
		return 1;
	memcpy(raw + LWS_DIGEST_NONCE_PLAIN, mac, LWS_DIGEST_NONCE_MAC);

	lws_hex_from_byte_array(raw, sizeof(raw), nonce, len);

	return 0;
}

/* Is it a nonce we issued for the realm, recently enough? */

static int
lws_digest_nonce_good(struct lws *wsi, const char *realm,
		      const struct lws_digest_val *v)
{
	uint8_t raw[LWS_DIGEST_NONCE_RAW], mac[LWS_GENHASH_LARGEST];
	uint64_t t, now = (uint64_t)lws_wsi_now_wall(wsi);

	if (v->len != sizeof(raw) * 2 ||
	    lws_hex_len_to_byte_array(v->p, v->len, raw, sizeof(raw)) !=
							(int)sizeof(raw) ||
	    lws_digest_nonce_mac(wsi->a.context, raw, realm, mac) ||
	    lws_timingsafe_bcmp(raw + LWS_DIGEST_NONCE_PLAIN, mac,
				LWS_DIGEST_NONCE_MAC))
		return 0;

	t = lws_ser_ru64be(raw);

	/* one from our future means the clock went back: not good either */

	return t <= now && now - t <= LWS_DIGEST_NONCE_SECS;
}

/*
 * The htdigest file
 */

struct lws_htdigest_want {
	const char			*realm;
	const struct lws_digest_val	*user;	/* NULL: no line is wanted */
	int				alg;	/* which of the user's lines */
	char				*ha1;	/* LWS_DIGEST_HEX_MAX */
	unsigned int			seen;	/* b0.. = algs[] the realm has */
	int				found;
};

#if !defined(LWS_PLAT_FREERTOS) && defined(LWS_WITH_FILE_OPS)
static void
lws_htdigest_line(struct lws_htdigest_want *w, const char *line, size_t len)
{
	const char *c1, *c2 = NULL, *p;
	size_t rl = strlen(w->realm), hl, n;
	int alg;

	if (len && line[len - 1] == '\r')
		len--;

	/*
	 * user:realm:HA1.  The user has no colon in it (RFC 7617 2), nor has
	 * the hex, so the first and the last colon are the separators
	 */

	c1 = memchr(line, ':', len);
	if (!c1)
		return;
	for (p = line + len - 1; p > c1; p--)
		if (*p == ':') {
			c2 = p;
			break;
		}
	if (!c2 || lws_ptr_diff_size_t(c2, c1) - 1 != rl ||
	    memcmp(c1 + 1, w->realm, rl))
		return;

	hl = lws_ptr_diff_size_t(line + len, c2) - 1;
	for (alg = 0; alg < (int)LWS_ARRAY_SIZE(algs); alg++)
		if (hl == lws_genhash_size(algs[alg].type) * 2)
			break;
	if (alg == (int)LWS_ARRAY_SIZE(algs))
		return;

	for (n = 0; n < hl; n++)
		if (!((c2[1 + n] >= '0' && c2[1 + n] <= '9') ||
		      (c2[1 + n] >= 'a' && c2[1 + n] <= 'f') ||
		      (c2[1 + n] >= 'A' && c2[1 + n] <= 'F')))
			return;

	w->seen |= 1u << alg;

	if (!w->user || w->found || alg != w->alg ||
	    lws_ptr_diff_size_t(c1, line) != w->user->len ||
	    memcmp(line, w->user->p, w->user->len))
		return;

	/* HA1 is hashed as the lowercase hex it is (RFC 7616 3.4.2) */

	for (n = 0; n < hl; n++)
		w->ha1[n] = (char)tolower((unsigned char)c2[1 + n]);
	w->ha1[hl] = '\0';
	w->found = 1;
}
#endif

/*
 * Walks the file's lines for w->realm.  The lines hold what is as good as
 * the passwords, for digest auth: nothing of them is left behind on the stack.
 */

static void
lws_htdigest_scan(const char *filename, struct lws_htdigest_want *w)
{
#if !defined(LWS_PLAT_FREERTOS) && defined(LWS_WITH_FILE_OPS)
	char buf[256], line[LWS_DIGEST_USER_MAX + LWS_HTTP_AUTH_REALM_MAX +
			    LWS_DIGEST_HEX_MAX + 4];
	size_t ll = 0;
	int fd, n, m, over = 0;

	fd = lws_open(filename, O_RDONLY);
	if (fd < 0) {
		lwsl_err("%s: can't open htdigest file %s\n", __func__,
			 filename);
		return;
	}

	for (;;) {
		n = (int)read(fd, buf, LWS_POSIX_LENGTH_CAST(sizeof(buf)));
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;

		for (m = 0; m < n; m++) {
			if (buf[m] == '\n') {
				if (!over)
					lws_htdigest_line(w, line, ll);
				ll = 0;
				over = 0;
				continue;
			}
			/* a line too long to be one of ours is none of them */
			if (ll == sizeof(line)) {
				over = 1;
				continue;
			}
			line[ll++] = buf[m];
		}
	}

	/* the last line may end with the file */
	if (ll && !over)
		lws_htdigest_line(w, line, ll);

	close(fd);

	lws_explicit_bzero(buf, sizeof(buf));
	lws_explicit_bzero(line, sizeof(line));
#else
	(void)filename;
	(void)w;
#endif
}

/*
 * The request-target the client says it signed
 */

static int
lws_digest_hex(const char *p)
{
	int hi = char_to_hex(p[0]), lo = char_to_hex(p[1]);

	if (hi < 0 || lo < 0)
		return -1;

	return (hi << 4) | lo;
}

/*
 * The uri is the request-target as the client sent it.  We only have the
 * request's after the header parser has dealt with it (lws_parse_urldecode()):
 * the path with its %xx decoded, runs of / made one, and . and .. segments
 * resolved, and the query apart, as arguments each decoded in its own way.
 *
 * So the uri gets the same treatment here, to see if it names what the
 * request did.  Where this differs from the parser, on something only a
 * contrived path has, the two don't match and the request is refused.  That
 * is the safe side: what matters is that credentials made for one resource
 * can't be used on a request for another.
 *
 * Writes the path into out, NUL terminated, then the query, NUL terminated:
 * out has room for len + 2.  *query is set to the query, which is empty if
 * there is none.  Returns nonzero if the uri is not one we can compare.
 */

static int
lws_digest_uri_canon(const char *uri, size_t len, char *out, char **query)
{
	size_t n = 0, o = 0, seg, plen, n2;
	int c, enc, post_eq = 0, dots;

	if (!len || uri[0] != '/')
		return 1;

	/* the path: decoded, up to the first literal ? */

	while (n < len && uri[n] != '?') {
		c = (uint8_t)uri[n++];
		if (c == '%') {
			if (len - n < 2 || (c = lws_digest_hex(uri + n)) < 0)
				return 1;
			n += 2;
		}
		if (c < 0x20 || c == 0x7f)
			return 1;
		out[o++] = (char)c;
	}

	/*
	 * ... then its segments resolved, in place: what is written never
	 * passes what is still to be read
	 */

	plen = o;
	o = 0;
	n2 = 0;
	while (n2 < plen) {
		/* at a /, or a run of them, then the segment after it */
		while (n2 < plen && out[n2] == '/')
			n2++;
		seg = n2;
		while (n2 < plen && out[n2] != '/')
			n2++;
		dots = 0;
		if (out[seg] == '.' && (n2 - seg == 1 ||
					(n2 - seg == 2 && out[seg + 1] == '.')))
			dots = (int)(n2 - seg);

		if (dots == 2) {
			/*
			 * Up a level, if there is one.  The parser keeps the
			 * / before the level for a /../, and not for a final
			 * /.. unless it is the root's
			 */
			if (o > 1 && out[o - 1] == '/')
				o--;
			while (o && out[o - 1] != '/')
				o--;
			if (o > 1 && n2 == plen)
				o--;
			if (!o)
				out[o++] = '/';
			continue;
		}

		/* a segment starts after a /, as does the end after one */

		if (!o || out[o - 1] != '/')
			out[o++] = '/';
		if (n2 == seg || dots)
			continue;

		memmove(out + o, out + seg, n2 - seg);
		o += n2 - seg;
	}
	out[o++] = '\0';
	*query = out + o;

	/*
	 * The query, as the parser leaves its arguments and lws_hdr_copy()
	 * joins them: split at literal & and ;, + a space, and an encoded =
	 * in an argument's name made _
	 */

	if (n < len)
		n++; /* the ? */
	while (n < len) {
		c = (uint8_t)uri[n++];
		enc = 0;
		if (c == '%') {
			if (len - n < 2 || (c = lws_digest_hex(uri + n)) < 0)
				return 1;
			n += 2;
			enc = 1;
		}
		if (c < 0x20 || c == 0x7f)
			return 1;
		if (!enc && (c == '&' || c == ';')) {
			c = '&';
			post_eq = 0;
		} else if (c == '=' && enc && !post_eq)
			c = '_';
		else if (c == '=')
			post_eq = 1;
		else if (c == '+' && !enc)
			c = ' ';
		out[o++] = (char)c;
	}
	out[o] = '\0';

	return 0;
}

/*
 * Does the client's uri name the request it came on?  work has room for
 * 2 x (uri->len + 2) + the request's query.
 */

static int
lws_digest_uri_is_request(struct lws *wsi, const struct lws_digest_val *uri,
			  char *work)
{
	char *path, *query, *req_query = work + uri->len + 2;
	int path_len, al;

	if (lws_http_get_uri_and_method(wsi, &path, &path_len) < 0 ||
	    lws_digest_uri_canon(uri->p, uri->len, work, &query))
		return 0;

	if (strlen(work) != (size_t)path_len ||
	    memcmp(work, path, (size_t)path_len))
		return 0;

	al = lws_hdr_total_length(wsi, WSI_TOKEN_HTTP_URI_ARGS);
	req_query[0] = '\0';
	if (al && lws_hdr_copy(wsi, req_query, al + 1,
			       WSI_TOKEN_HTTP_URI_ARGS) < 0)
		return 0;

	return !strcmp(query, req_query);
}

/* the request's method, as the client names it in what it signed */

static const char *
lws_digest_method(struct lws *wsi)
{
	char *path;
	int len;

#if defined(LWS_WITH_HTTP2) || defined(LWS_ROLE_H3)
	if (lws_hdr_total_length(wsi, WSI_TOKEN_HTTP_COLON_METHOD))
		return lws_hdr_simple_ptr(wsi, WSI_TOKEN_HTTP_COLON_METHOD);
#endif

	return lws_http_method_name(lws_http_get_uri_and_method(wsi, &path,
								&len));
}

/*
 * H(a ":" b ":" ...) as lowercase hex, for up to 6 parts
 */

static int
lws_digest_hash(enum lws_genhash_types type, char *hex,
		const struct lws_digest_val *part, int parts)
{
	uint8_t raw[LWS_GENHASH_LARGEST];
	struct lws_genhash_ctx hc;
	int n;

	if (lws_genhash_init(&hc, type))
		return 1;

	for (n = 0; n < parts; n++)
		if ((n && lws_genhash_update(&hc, ":", 1)) ||
		    lws_genhash_update(&hc, part[n].p, part[n].len)) {
			lws_genhash_destroy(&hc, NULL);

			return 1;
		}

	if (lws_genhash_destroy(&hc, raw))
		return 1;

	lws_hex_from_byte_array(raw, lws_genhash_size(type), hex,
				LWS_DIGEST_HEX_MAX);

	return 0;
}

/*
 * Authorization: Digest name=value, name="value"...  Fills v[] with the
 * parameters we know, their values copied into store, each NUL terminated:
 * the tokenizer's tokens only last until its next one.  store has room for
 * the header.  Returns nonzero if it is not a well formed set of Digest
 * credentials.
 */

static int
lws_digest_parse(const char *hdr, struct lws_digest_val *v, char *store)
{
	struct lws_tokenize ts;
	lws_tokenize_elem e;
	int pend = -1, started = 0, n;
	/* pend: -1 = name due, -2 = comma due, -3 = value to skip, else LDP_ */

	lws_tokenize_init(&ts, hdr, LWS_TOKENIZE_F_MINUS_NONTERM |
				    LWS_TOKENIZE_F_NO_INTEGERS |
				    LWS_TOKENIZE_F_RFC7230_DELIMS |
				    LWS_TOKENIZE_F_CHUNK);

	do {
		e = lws_tokenize(&ts);
		switch (e) {
		case LWS_TOKZE_TOKEN:
			if (!started) {
				if (ts.token_len != 6 ||
				    strncasecmp(ts.token, "Digest", 6))
					return 1;
				started = 1;
				break;
			}
			/* fallthru */
		case LWS_TOKZE_QUOTED_STRING:
		case LWS_TOKZE_TOKEN_CHUNK:
		case LWS_TOKZE_QUOTED_STRING_CHUNK:
			/* a value, or with _CHUNK, the next piece of a long one */
			if (!started || pend == -1 || pend == -2)
				return 1;
			if (pend >= 0) {
				memcpy(store, ts.token, ts.token_len);
				store += ts.token_len;
				v[pend].len += ts.token_len;
			}
			if (e == LWS_TOKZE_TOKEN_CHUNK ||
			    e == LWS_TOKZE_QUOTED_STRING_CHUNK)
				break;
			if (pend >= 0)
				*store++ = '\0';
			pend = -2;
			break;

		case LWS_TOKZE_TOKEN_NAME_EQUALS:
			if (!started || pend != -1)
				return 1;

			for (n = 0; n < LDP_COUNT; n++)
				if (strlen(digest_params[n]) == ts.token_len &&
				    !strncasecmp(ts.token, digest_params[n],
						 ts.token_len))
					break;
			if (n == LDP_COUNT) {
				/* eg, opaque or userhash: nothing to us */
				pend = -3;
				break;
			}
			if (v[n].p)
				/* given twice */
				return 1;
			v[n].p = store;
			pend = n;
			break;

		case LWS_TOKZE_DELIMITER:
			if (*ts.token != ',' || pend != -2)
				return 1;
			pend = -1;
			break;

		case LWS_TOKZE_ENDED:
			break;

		default:
			return 1;
		}
	} while (e > 0);

	/* it ended after a value, not inside a parameter */

	return pend != -2;
}

/* a value that goes on into the htdigest lookup, or the hash, as it is */

static int
lws_digest_val_plain(const struct lws_digest_val *v, size_t max)
{
	size_t n;

	if (!v->p || !v->len || v->len > max)
		return 0;

	for (n = 0; n < v->len; n++)
		if ((uint8_t)v->p[n] < 0x20 || v->p[n] == 0x7f ||
		    v->p[n] == '\\')
			return 0;

	return 1;
}

static int
lws_digest_val_is(const struct lws_digest_val *v, const char *s)
{
	return v->p && v->len == strlen(s) && !strncasecmp(v->p, s, v->len);
}

/*
 * LCBA_CONTINUE: the request has credentials for a->realm that the htdigest
 * file bears out, made for this request, with a nonce of ours that is still
 * good.  wsi->http.basic_auth_user is then the user.
 *
 * LCBA_FAILED_AUTH: it is due the challenge, with wsi->http.digest_auth_stale
 * saying if the credentials were right, and only the nonce not good.
 *
 * LCBA_END_TRANSACTION: it is not something to challenge: malformed, or
 * credentials made for some other request.
 */

enum lws_check_basic_auth_results
lws_http_digest_auth_check(struct lws *wsi, const struct lws_http_auth *a)
{
	char ha1[LWS_DIGEST_HEX_MAX], ha2[LWS_DIGEST_HEX_MAX],
	     expect[LWS_DIGEST_HEX_MAX], resp[LWS_DIGEST_HEX_MAX];
	enum lws_check_basic_auth_results ret = LCBA_END_TRANSACTION;
	const char *realm = lws_http_auth_realm(a), *method;
	struct lws_digest_val v[LDP_COUNT], part[6];
	struct lws_htdigest_want w;
	int m, al, alg, good;
	size_t n, hl;
	char *hdr;

	wsi->http.digest_auth_stale = 0;

	if (!a->login_file)
		return LCBA_FAILED_AUTH;

	/* Did he send auth?  As a single header? */

	m = lws_hdr_total_length(wsi, WSI_TOKEN_HTTP_AUTHORIZATION);
	if (!m)
		return LCBA_FAILED_AUTH;

	if (lws_hdr_fragment_length(wsi, WSI_TOKEN_HTTP_AUTHORIZATION, 0) != m) {
		lwsl_wsi_info(wsi, "fragmented auth header not allowed");
		return LCBA_FAILED_AUTH;
	}

	/*
	 * The header, its values, then room to compare its uri with the
	 * request's
	 */

	al = lws_hdr_total_length(wsi, WSI_TOKEN_HTTP_URI_ARGS);
	hdr = lws_malloc(2 * ((size_t)m + 1) + 2 * ((size_t)m + 2) +
			 (size_t)al + 1, __func__);
	if (!hdr)
		return LCBA_END_TRANSACTION;

	if (lws_hdr_copy(wsi, hdr, m + 1, WSI_TOKEN_HTTP_AUTHORIZATION) != m)
		goto bail;

	memset(v, 0, sizeof(v));
	if (lws_digest_parse(hdr, v, hdr + m + 1)) {
		lwsl_wsi_info(wsi, "not well formed Digest credentials");
		/* another scheme's are due our challenge, as none would be */
		if (strncasecmp(hdr, "Digest", 6))
			ret = LCBA_FAILED_AUTH;
		goto bail;
	}

	/*
	 * What a client answering our challenge sends.  We only offer
	 * qop=auth: without it there is no cnonce, and a server it took a
	 * challenge from could have chosen the plaintext it hashed (RFC 7616
	 * 5.8).  No algorithm means MD5.
	 */

	alg = LWS_DIGEST_ALG_MD5;
	if (v[LDP_ALGORITHM].p)
		for (alg = 0; alg < (int)LWS_ARRAY_SIZE(algs); alg++)
			if (lws_digest_val_is(&v[LDP_ALGORITHM], algs[alg].name))
				break;
	if (alg == (int)LWS_ARRAY_SIZE(algs)) {
		lwsl_wsi_info(wsi, "algorithm we did not offer");
		goto bail;
	}
	hl = lws_genhash_size(algs[alg].type) * 2;

	if (!lws_digest_val_plain(&v[LDP_USERNAME], LWS_DIGEST_USER_MAX) ||
	    memchr(v[LDP_USERNAME].p, ':', v[LDP_USERNAME].len) ||
	    !lws_digest_val_plain(&v[LDP_URI], (size_t)m) ||
	    !lws_digest_val_plain(&v[LDP_NONCE], (size_t)m) ||
	    !lws_digest_val_plain(&v[LDP_CNONCE], (size_t)m) ||
	    !v[LDP_REALM].p || !v[LDP_RESPONSE].p ||
	    v[LDP_RESPONSE].len != hl ||
	    !v[LDP_NC].p || v[LDP_NC].len != 8 ||
	    !lws_digest_val_is(&v[LDP_QOP], "auth")) {
		lwsl_wsi_info(wsi, "Digest credentials not as we ask for them");
		goto bail;
	}

	for (n = 0; n < 8; n++)
		if (char_to_hex(v[LDP_NC].p[n]) < 0)
			goto bail;

	/* credentials for another realm are none for this one */

	if (v[LDP_REALM].len != strlen(realm) ||
	    memcmp(v[LDP_REALM].p, realm, v[LDP_REALM].len)) {
		ret = LCBA_FAILED_AUTH;
		goto bail;
	}

	/*
	 * The uri is what the response covers, and must be what the request
	 * asks for (RFC 7616 3.4.6), or credentials seen on one request could
	 * be used on a request for something else
	 */

	method = lws_digest_method(wsi);
	if (!method ||
	    !lws_digest_uri_is_request(wsi, &v[LDP_URI], hdr + 2 * (m + 1))) {
		lwsl_wsi_notice(wsi, "Digest credentials for another request");
		goto bail;
	}

	/*
	 * A user the file doesn't have fails on the response like one with
	 * the wrong password, having cost the same work
	 */

	memset(&w, 0, sizeof(w));
	w.realm = realm;
	w.user = &v[LDP_USERNAME];
	w.alg = alg;
	w.ha1 = ha1;
	/*
	 * Stand-in HA1 text of the right length for a user not in the file:
	 * w.found decides, not what HA1 holds
	 */
	memset(ha1, 'x', hl);
	ha1[hl] = '\0';
	lws_htdigest_scan(a->login_file, &w);

	/* HA2 = H(method:uri), response = H(HA1:nonce:nc:cnonce:qop:HA2) */

	part[0].p = method;
	part[0].len = strlen(method);
	part[1] = v[LDP_URI];
	if (lws_digest_hash(algs[alg].type, ha2, part, 2))
		goto bail_ha1;

	part[0].p = ha1;
	part[0].len = hl;
	part[1] = v[LDP_NONCE];
	part[2] = v[LDP_NC];
	part[3] = v[LDP_CNONCE];
	part[4].p = "auth";
	part[4].len = 4;
	part[5].p = ha2;
	part[5].len = hl;
	if (lws_digest_hash(algs[alg].type, expect, part, 6))
		goto bail_ha1;

	/* hex is hex in either case */

	for (n = 0; n < hl; n++)
		resp[n] = (char)tolower((unsigned char)v[LDP_RESPONSE].p[n]);

	good = !lws_timingsafe_bcmp(expect, resp, (uint32_t)hl) && w.found;
	ret = LCBA_FAILED_AUTH;
	if (!good) {
		lwsl_wsi_notice(wsi, "digest auth failed");
		goto bail_ha1;
	}

	if (!lws_digest_nonce_good(wsi, realm, &v[LDP_NONCE])) {
		/* he knows the password: he just needs a nonce that is good */
		lwsl_wsi_info(wsi, "digest auth nonce is stale");
		wsi->http.digest_auth_stale = 1;
		goto bail_ha1;
	}

	/*
	 * Keep the authorized user name on the wsi, as basic auth does: the
	 * caller publishes it in the request headers too, with
	 * lws_http_basic_auth_rewrite(), once the request has met every check
	 * it is going to.
	 */

	lws_free(wsi->http.basic_auth_user);
	wsi->http.basic_auth_user = lws_malloc(v[LDP_USERNAME].len + 1,
					       __func__);
	if (!wsi->http.basic_auth_user) {
		ret = LCBA_END_TRANSACTION;
		goto bail_ha1;
	}
	memcpy(wsi->http.basic_auth_user, v[LDP_USERNAME].p,
	       v[LDP_USERNAME].len);
	wsi->http.basic_auth_user[v[LDP_USERNAME].len] = '\0';

	lwsl_wsi_info(wsi, "digest auth accepted for '%s'",
		      wsi->http.basic_auth_user);

	ret = LCBA_CONTINUE;

bail_ha1:
	lws_explicit_bzero(ha1, sizeof(ha1));
	lws_explicit_bzero(expect, sizeof(expect));
bail:
	lws_free(hdr);

	return ret;
}

/*
 * The 401's challenges: one for each algorithm the htdigest file has lines
 * in the realm for, the client answering the first it can (RFC 7616 3.7).
 * A file with none for the realm lets nobody in, whatever is offered.
 */

int
lws_http_digest_auth_challenge(struct lws *wsi, const struct lws_http_auth *a,
			       unsigned char **p, unsigned char *end)
{
	char nonce[LWS_DIGEST_NONCE_RAW * 2 + 1],
	     buf[LWS_HTTP_AUTH_REALM_MAX + sizeof(nonce) + 96];
	const char *realm = lws_http_auth_realm(a);
	int stale = wsi->http.digest_auth_stale, alg, n;
	struct lws_htdigest_want w;

	wsi->http.digest_auth_stale = 0;

	memset(&w, 0, sizeof(w));
	w.realm = realm;
	if (a->login_file)
		lws_htdigest_scan(a->login_file, &w);
	if (!w.seen)
		w.seen = (1u << LWS_ARRAY_SIZE(algs)) - 1;

	if (lws_digest_nonce_issue(wsi, realm, nonce, sizeof(nonce)))
		return -1;

	for (alg = 0; alg < (int)LWS_ARRAY_SIZE(algs); alg++) {
		if (!(w.seen & (1u << alg)))
			continue;

		n = lws_snprintf(buf, sizeof(buf),
				 "Digest realm=\"%s\", nonce=\"%s\", "
				 "algorithm=%s, qop=\"auth\"%s", realm, nonce,
				 algs[alg].name, stale ? ", stale=true" : "");
		if (lws_add_http_header_by_token(wsi,
				WSI_TOKEN_HTTP_WWW_AUTHENTICATE,
				(unsigned char *)buf, n, p, end))
			return -1;
	}

	return 0;
}
