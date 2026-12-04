/*
 * lws-auth-redirect: whether a redirect_uri is one a registered client may be
 * sent to
 *
 * Written in 2010-2026 by Andy Green <andy@warmcat.com>
 *
 * This file is made available under the Creative Commons CC0 1.0
 * Universal Public Domain Dedication.
 *
 * lws-auth-server decides it for the logins it hands a session to, and
 * lws-login for where it sends the browser afterwards, against the same
 * registrations (lws-auth-feed's redirect uris).  Both plugins include this,
 * so they decide it the same way.
 */

#if !defined(__LWS_AUTH_REDIRECT_H__)
#define __LWS_AUTH_REDIRECT_H__

/*
 * The browser resolves the redirect_uri it is sent to by the WHATWG URL
 * rules: in the path, "%2e" in any case is a '.', a '\' is a '/' for http(s),
 * and tab / CR / LF are dropped.  Read the path the way it will, and refuse
 * one with a ".." segment, which would leave the registered path prefix;
 * anything that would need its bytes dropped is refused outright.  An
 * escaped '/' ("%2f") is taken as a '/' as well, since the page it reaches
 * may decode it.
 */
static LWS_INLINE int
lws_auth_redirect_uri_unsafe(const char *uri)
{
	const char *p = strstr(uri, "://");
	int dots = 0, seg = 1; /* dots so far in a segment that is all dots */

	/*
	 * The authority is compared with the registration as it is.  A "://"
	 * after the first '/', '?' or '#' is not the scheme's, and then there
	 * is no authority: all of it is read as a path
	 */
	if (p && lws_ptr_diff_size_t(p, uri) == strcspn(uri, "/?#")) {
		p += 3;
		while (*p && *p != '/' && *p != '\\' && *p != '?' && *p != '#') {
			if ((unsigned char)*p <= ' ' || *p == 0x7f)
				return 1;
			p++;
		}
	} else
		p = uri;

	while (1) {
		char c = *p;

		if (c && ((unsigned char)c <= ' ' || c == 0x7f))
			return 1;

		if (c == '%' && p[1] == '2' && (p[2] == 'e' || p[2] == 'E')) {
			c = '.';
			p += 2;
		} else if (c == '%' && p[1] == '2' && (p[2] == 'f' || p[2] == 'F')) {
			c = '/';
			p += 2;
		} else if (c == '\\')
			c = '/';

		if (!c || c == '/' || c == '?' || c == '#') {
			/* the segment that just ended */
			if (seg && dots == 2)
				return 1;
			if (!c || c == '?' || c == '#')
				return 0;

			dots = 0;
			seg = 1;
		} else if (c == '.')
			dots++;
		else
			seg = 0;

		p++;
	}
}

/*
 * Is redirect_uri under one of the comma-separated registered uris?  The
 * scheme and authority compare case-insensitively, the path exactly, and
 * the registered part must end at a path, query or fragment boundary of
 * redirect_uri.
 */
static LWS_INLINE int
lws_auth_redirect_uri_listed(const char *redirect_uri, const char *uris)
{
	const char *p = uris;

	while (p && *p) {
		const char *comma, *ps;
		size_t len, alen;
		char next;

		while (*p == ' ' || *p == '\r' || *p == '\n')
			p++;
		comma = strchr(p, ',');
		len = comma ? lws_ptr_diff_size_t(comma, p) : strlen(p);
		while (len && (p[len - 1] == ' ' || p[len - 1] == '\r' ||
			       p[len - 1] == '\n'))
			len--;
		while (len && p[len - 1] == '/')
			len--;

		if (len) {
			/* where the registration's path starts, if it has one */
			ps = strstr(p, "://");
			ps = ps && ps < p + len ? ps + 3 : p;
			while (ps < p + len && *ps != '/' && *ps != '?' &&
			       *ps != '#')
				ps++;
			alen = lws_ptr_diff_size_t(ps, p);

			if (!strncasecmp(redirect_uri, p, alen) &&
			    !strncmp(redirect_uri + alen, ps, len - alen)) {
				next = redirect_uri[len];
				if (next == '\0' || next == '/' || next == '?' ||
				    next == '#')
					return 1;
			}
		}

		p = comma ? comma + 1 : NULL;
	}

	return 0;
}

/*
 * redirect_uri is safe to follow and under one of the comma-separated
 * registered uris
 */
static LWS_INLINE int
lws_auth_redirect_uri_ok(const char *redirect_uri, const char *uris)
{
	return redirect_uri && redirect_uri[0] && uris &&
	       !lws_auth_redirect_uri_unsafe(redirect_uri) &&
	       lws_auth_redirect_uri_listed(redirect_uri, uris);
}

#endif
