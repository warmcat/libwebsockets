/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2020 Andy Green <andy@warmcat.com>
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

#ifdef LWS_HAVE_SYS_TYPES_H
#include <sys/types.h>
#endif
#include <signal.h>
#if defined(__linux__) && defined(__GLIBC__)
#include <sys/auxv.h>
#endif

void
lws_ser_wu16be(uint8_t *b, uint16_t u)
{
	*b++ = (uint8_t)(u >> 8);
	*b = (uint8_t)u;
}

void
lws_ser_wu32be(uint8_t *b, uint32_t u32)
{
	*b++ = (uint8_t)(u32 >> 24);
	*b++ = (uint8_t)(u32 >> 16);
	*b++ = (uint8_t)(u32 >> 8);
	*b = (uint8_t)u32;
}

void
lws_ser_wu64be(uint8_t *b, uint64_t u64)
{
	lws_ser_wu32be(b, (uint32_t)(u64 >> 32));
	lws_ser_wu32be(b + 4, (uint32_t)u64);
}

uint16_t
lws_ser_ru16be(const uint8_t *b)
{
	return (uint16_t)(((uint32_t)b[0] << 8) | (uint32_t)b[1]);
}

uint32_t
lws_ser_ru32be(const uint8_t *b)
{
	/*
	 * b[n] promotes to int, so b[0] << 24 with b[0] >= 0x80 is signed
	 * left-shift overflow (UB)... compose in uint32_t instead
	 */

	return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
	       ((uint32_t)b[2] << 8)  |  (uint32_t)b[3];
}

uint64_t
lws_ser_ru64be(const uint8_t *b)
{
	return (((uint64_t)lws_ser_ru32be(b)) << 32) | lws_ser_ru32be(b + 4);
}

int
lws_vbi_encode(uint64_t value, void *buf)
{
	uint8_t *p = (uint8_t *)buf, b;

	if (value > 0xfffffff) {
		assert(0);
		return -1;
	}

	do {
		b = value & 0x7f;
		value >>= 7;
		if (value)
			*p++ = (0x80 | b);
		else
			*p++ = b;
	} while (value);

	return lws_ptr_diff(p, buf);
}

int
lws_vbi_decode(const void *buf, uint64_t *value, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf, *end = p + len;
	uint64_t v = 0;
	int s = 0;

	while (p < end) {
		v |= (((uint64_t)(*p)) & 0x7f) << s;
		/*
		 * lws_vbi_encode() sets the continuation bit on every byte
		 * except the last one, so a CLEAR top bit is what ends the
		 * value... and we must report the number of bytes consumed,
		 * including the terminating one, not its offset
		 */
		if (!(*p & 0x80)) {
			*value = v;

			return lws_ptr_diff(p, buf) + 1;
		}
		s += 7;
		if (s >= 64)
			return 0;
		p++;
	}

	return 0;
}

signed char char_to_hex(const char c)
{
	if (c >= '0' && c <= '9')
		return (signed char)(c - '0');

	if (c >= 'a' && c <= 'f')
		return (signed char)(c - 'a' + 10);

	if (c >= 'A' && c <= 'F')
		return (signed char)(c - 'A' + 10);

	return (signed char)-1;
}

int
lws_hex_len_to_byte_array(const char *h, size_t hlen, uint8_t *dest, int max)
{
	uint8_t *odest = dest;

	while (max-- && hlen > 1) {
		int t = char_to_hex(*h++), t1;

		if (!*h || t < 0)
			return -1;

		t1 = char_to_hex(*h++);
		if (t1 < 0)
			return -1;

		*dest++ = (uint8_t)((t << 4) | t1);
		hlen -= 2;
	}

	if (hlen > 1)
		/*
		 * We ran out of dest before we ran out of hex input... report
		 * that rather than silently handing back a truncated version
		 * of a length-checked field
		 */
		return -1;

	return lws_ptr_diff(dest, odest);
}

int
lws_hex_to_byte_array(const char *h, uint8_t *dest, int max)
{
	return lws_hex_len_to_byte_array(h, strlen(h), dest, max);
}

static char *hexch = "0123456789abcdef";

void
lws_hex_from_byte_array(const uint8_t *src, size_t slen, char *dest, size_t len)
{
	char *end;

	if (!len)
		/*
		 * len - 1 would be SIZE_MAX, ie, end would be before dest and
		 * the loop bound would never fire; and there is nowhere to
		 * put the terminating NUL either
		 */
		return;

	end = &dest[len - 1];

	while (slen-- && dest != end) {
		uint8_t b = *src++;
		*dest++ = hexch[b >> 4];
		if (dest == end)
			break;
		*dest++ = hexch[b & 0xf];
	}

	*dest = '\0';
}

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
/*
 * Fault injection can put a seeded PRNG in place of the platform's random
 * source, so a test run is reproducible from its seed (the sansIO harness
 * records byte transcripts that way).  It is its own xoshiro256 stream,
 * context->random_xos, not the fault context's, so faults that consume
 * fic.xos do not move it.  The bytes are predictable: nothing drawn while it
 * is on is fit for keys.
 */
void
lws_fi_random_seed(struct lws_context *cx, uint64_t seed)
{
	if (!cx->random_prng) {
#if defined(LWS_WITH_NETWORK) && LWS_MAX_SMP > 1
		pthread_mutex_init(&cx->random_lock, NULL);
#endif
		cx->random_prng = 1;
	}

	lws_xos_init(&cx->random_xos, seed);

	lwsl_cx_warn(cx, "random is a seeded PRNG, NOT random: never use "
			 "this for real keys");
}

void
lws_fi_random_destroy(struct lws_context *cx)
{
	if (!cx->random_prng)
		return;

#if defined(LWS_WITH_NETWORK) && LWS_MAX_SMP > 1
	pthread_mutex_destroy(&cx->random_lock);
#endif
	cx->random_prng = 0;
}

static size_t
lws_fi_random(struct lws_context *cx, void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	size_t n = len;

#if defined(LWS_WITH_NETWORK) && LWS_MAX_SMP > 1
	pthread_mutex_lock(&cx->random_lock); /* leaf lock */
#endif
	while (n) {
		uint64_t r = lws_xos(&cx->random_xos);
		int b = 8;

		while (n && b--) {
			*p++ = (uint8_t)r;
			r >>= 8;
			n--;
		}
	}
#if defined(LWS_WITH_NETWORK) && LWS_MAX_SMP > 1
	pthread_mutex_unlock(&cx->random_lock);
#endif

	return len;
}
#endif

size_t
lws_get_random(struct lws_context *context, void *buf, size_t len)
{
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	if (context->random_prng)
		return lws_fi_random(context, buf, len);
#endif

	return lws_plat_get_random(context, buf, len);
}

int
lws_hex_random(struct lws_context *context, char *dest, size_t len)
{
	size_t n;
	uint8_t b, *r;

	if (!len)
		/*
		 * len - 1 would be SIZE_MAX, giving n = 2^63 and an r that is
		 * 2^63 bytes before dest
		 */
		return 1;

	n = ((len - 1) / 2) + 1;
	r = (uint8_t *)dest + len - n;

	if (lws_get_random(context, r, n) != n)
		return 1;

	while (len >= 3) {
		b = *r++;
		*dest++ = hexch[b >> 4];
		*dest++ = hexch[b & 0xf];
		len -= 2;
	}

	if (len == 2)
		*dest++ = hexch[(*r) >> 4];

	*dest = '\0';

	return 0;
}

#if defined(_DEBUG)
void
lws_assert_fourcc(uint32_t fourcc, uint32_t expected)
{
	if (fourcc == expected)
		return;

	lwsl_err("%s: fourcc mismatch, expected %c%c%c%c, saw %c%c%c%c\n",
			__func__, (int)(expected >> 24), (int)((expected >> 16) & 0xff),
			(int)((expected >> 8) & 0xff),(int)( expected & 0xff),
			(int)(fourcc >> 24), (int)((fourcc >> 16) & 0xff),
			(int)((fourcc >> 8) & 0xff), (int)(fourcc & 0xff));

	assert(0);
}
#endif

#if !defined(LWS_PLAT_OPTEE) && !defined(LWS_PLAT_BAREMETAL)

#if defined(LWS_WITH_FILE_OPS)
int lws_open(const char *__file, int __oflag, ...)
{
	va_list ap;
	int n;

	va_start(ap, __oflag);
	if (((__oflag & O_CREAT) == O_CREAT)
#if defined(O_TMPFILE)
		|| ((__oflag & O_TMPFILE) == O_TMPFILE)
#endif
	)
#if defined(WIN32)
		/* last arg is really a mode_t.  But windows... */
		n = open(__file, __oflag, va_arg(ap, uint32_t));
#else
		/* ... and some other toolchains...
		 *
		 * error: second argument to 'va_arg' is of promotable type 'mode_t'
		 * (aka 'unsigned short'); this va_arg has undefined behavior because
		 * arguments will be promoted to 'int'
		 */
		n = open(__file, __oflag, (mode_t)va_arg(ap, unsigned int));
#endif
	else
		n = open(__file, __oflag);
	va_end(ap);

	if (n != -1 && lws_plat_apply_FD_CLOEXEC(n)) {
		close(n);

		return -1;
	}

	return n;
}
#endif
#endif

int
lws_pthread_self_to_tsi(struct lws_context *context)
{
#if defined(LWS_WITH_NETWORK) && LWS_MAX_SMP > 1
	pthread_t ps = pthread_self();
	struct lws_context_per_thread *pt = &context->pt[0];
	int n;

	/* case that we have SMP build, but don't use it */
	if (context->count_threads == 1)
		return 0;

	for (n = 0; n < context->count_threads; n++) {
		pthread_t self;

		/* its own thread writes it, see lws_service_tsi() */
		lws_pthread_t_get(&pt->self, &self);
		if (pthread_equal(ps, self))
			return n;
		pt++;
	}

	return -1;
#else
	return 0;
#endif
}

void *
lws_context_user(struct lws_context *context)
{
	return context->user_space;
}

void
lws_explicit_bzero(void *p, size_t len)
{
	volatile uint8_t *vp = p;

	while (len--)
		*vp++ = 0;
}

#if !(defined(LWS_PLAT_OPTEE) && !defined(LWS_WITH_NETWORK))

/**
 * lws_now_secs() - seconds since 1970-1-1
 *
 */
unsigned long
lws_now_secs(void)
{
	struct timeval tv;

	gettimeofday(&tv, NULL);

	return (unsigned long)tv.tv_sec;
}

#endif

#if defined(LWS_WITH_SERVER)
const char *
lws_canonical_hostname(struct lws_context *context)
{
	return (const char *)context->canonical_hostname;
}
#endif

int
lws_get_count_threads(struct lws_context *context)
{
	return context->count_threads;
}

static const unsigned char e0f4[] = {
	0xa0 | ((2 - 1) << 2) | 1, /* e0 */
	0x80 | ((4 - 1) << 2) | 1, /* e1 */
	0x80 | ((4 - 1) << 2) | 1, /* e2 */
	0x80 | ((4 - 1) << 2) | 1, /* e3 */
	0x80 | ((4 - 1) << 2) | 1, /* e4 */
	0x80 | ((4 - 1) << 2) | 1, /* e5 */
	0x80 | ((4 - 1) << 2) | 1, /* e6 */
	0x80 | ((4 - 1) << 2) | 1, /* e7 */
	0x80 | ((4 - 1) << 2) | 1, /* e8 */
	0x80 | ((4 - 1) << 2) | 1, /* e9 */
	0x80 | ((4 - 1) << 2) | 1, /* ea */
	0x80 | ((4 - 1) << 2) | 1, /* eb */
	0x80 | ((4 - 1) << 2) | 1, /* ec */
	0x80 | ((2 - 1) << 2) | 1, /* ed */
	0x80 | ((4 - 1) << 2) | 1, /* ee */
	0x80 | ((4 - 1) << 2) | 1, /* ef */
	0x90 | ((3 - 1) << 2) | 2, /* f0 */
	0x80 | ((4 - 1) << 2) | 2, /* f1 */
	0x80 | ((4 - 1) << 2) | 2, /* f2 */
	0x80 | ((4 - 1) << 2) | 2, /* f3 */
	0x80 | (0 << 2) | 2, /* f4 */

	0,			   /* s0 */
	0x80 | ((4 - 1) << 2) | 0, /* s2 */
	0x80 | ((4 - 1) << 2) | 1, /* s3 */
};

int
lws_check_byte_utf8(unsigned char state, unsigned char c)
{
	unsigned char s = state;

	if (!s) {
		if (c >= 0x80) {
			if (c < 0xc2 || c > 0xf4)
				return -1;
			if (c < 0xe0)
				return 0x80 | ((4 - 1) << 2);
			else
				return e0f4[c - 0xe0];
		}

		return s;
	}
	if (c < (s & 0xf0) || c >= (s & 0xf0) + 0x10 + ((s << 2) & 0x30))
		return -1;

	return e0f4[21 + (s & 3)];
}

int
lws_check_utf8(unsigned char *state, const unsigned char *buf, size_t len)
{
	unsigned char s = *state;

	while (len--) {
		unsigned char c = *buf++;

		if (!s) {
			if (c >= 0x80) {
				if (c < 0xc2 || c > 0xf4)
					return 1;
				if (c < 0xe0)
					s = 0x80 | ((4 - 1) << 2);
				else
					s = e0f4[c - 0xe0];
			}
		} else {
			if (c < (s & 0xf0) ||
			    c >= (s & 0xf0) + 0x10 + ((s << 2) & 0x30))
				return 1;
			s = e0f4[21 + (s & 3)];
		}
	}

	*state = s;

	return 0;
}

size_t
lws_utf8_trim_partial(char *s, size_t len)
{
	size_t n = len, cont = 0, need;
	unsigned char c;

	/* step back over up to 3 continuation bytes to the last lead byte */

	while (n && cont < 3 && ((unsigned char)s[n - 1] & 0xc0) == 0x80) {
		n--;
		cont++;
	}

	if (!n)
		return len;

	c = (unsigned char)s[n - 1];
	if (c < 0xc0)
		/* ends in ASCII, or it is not ours to judge */
		return len;

	need = c >= 0xf0 ? 4 : (c >= 0xe0 ? 3 : 2);
	if (cont + 1 >= need)
		/* the last sequence is complete */
		return len;

	s[n - 1] = '\0';

	return n - 1;
}


char *
lws_strdup(const char *s)
{
	size_t l = strlen(s) + 1;
	char *d = lws_malloc(l, "strdup");

	if (d)
		memcpy(d, s, l);

	return d;
}

const char *
lws_nstrstr(const char *buf, size_t len, const char *name, size_t nl)
{
	const char *end = buf + len - nl + 1;
	size_t n;

	if (nl > len)
		/* it cannot be found if the needle is longer than the haystack */
		return NULL;

	while (buf < end) {
		if (*buf != name[0]) {
			buf++;
			continue;
		}

		if (nl == 1)
			/* single char match, we are done */
			return buf;

		if (buf[nl - 1] == name[nl - 1]) {
			/*
			 * This is looking interesting then... the first
			 * and last chars match, let's check the insides
			 */
			n = 1;
			while (n < nl && buf[n] == name[n])
				n++;

			if (n == nl)
				/* it's a hit */
				return buf;
		}

		buf++;
	}

	return NULL;
}

/*
 * name wants to be something like "\"myname\":"
 */

const char *
lws_json_simple_find(const char *buf, size_t len, const char *name, size_t *alen)
{
	size_t nl = strlen(name);
	const char *np = lws_nstrstr(buf, len, name, nl),
		   *end = buf + len, *as;
	int qu = 0;

	if (!np)
		return NULL;

	np += nl;

	while (np < end && (*np == ' ' || *np == '\t'))
		np++;

	if (np >= end)
		return NULL;

	/*
	 * The arg could be lots of things after "name": with JSON, commonly a
	 * string like "mystring", true, false, null, [...] or {...} ... we want
	 * to handle common, simple cases cheaply with this; the user can choose
	 * a full JSON parser like lejp if it's complicated.  So if no opening
	 * quote, return until a terminator like , ] }.  If there's an opening
	 * quote, return until closing quote, handling escaped quotes.
	 */

	if (*np == '\"') {
		qu = 1;
		np++;
	}

	as = np;
	while (np < end &&
	       (!qu || *np != '\"') && /* end quote is EOT if quoted */
	       (qu || (*np != '}' && *np != ']' && *np != ',')) /* delimiters */
	) {
		/*
		 * Skip the next char if quoted escape... but only if it is
		 * actually inside the buffer, or a trailing '\' would let np
		 * end up at end + 1 and *alen count a byte that isn't there
		 */
		if (qu && *np == '\\' && np + 1 < end)
			np++;
		np++;
	}

	*alen = (unsigned int)lws_ptr_diff(np, as);

	return as;
}

int
lws_json_simple_strcmp(const char *buf, size_t len, const char *name,
		       const char *comp)
{
	size_t al;
	const char *hit = lws_json_simple_find(buf, len, name, &al);

	if (!hit)
		return -1;

	if (al != strlen(comp))
		return -1;

	return strncmp(hit, comp, al);
}

static const char *hex = "0123456789ABCDEF";

const char *
lws_sql_purify(char *escaped, const char *string, size_t len)
{
	const char *p = string;
	char *q = escaped;

	while (*p && len > 2) {
		len--;
		if (*p == '\'') {
			*q++ = '\'';
			*q++ = '\'';
			len --;
			p++;
		} else
			*q++ = *p++;
	}
	*q = '\0';

	return escaped;
}

int
lws_sql_purify_len(const char *p)
{
	int olen = 0;

	while (*p) {
		if (*p++ == '\'')
			olen++;
		olen++;
	}

	return olen;
}

const char *
lws_json_purify(char *escaped, const char *string, int len, int *in_used)
{
	return lws_json_purify_flags(escaped, string, len, in_used, 0);
}

const char *
lws_json_purify_flags(char *escaped, const char *string, int len, int *in_used,
		      int flags)
{
	const char *p = string, *op = string;
	char *q = escaped;
	int inlim = 0x7fffffff;

	if (!p) {
		escaped[0] = '\0';
		if (in_used)
			*in_used = 0;

		return escaped;
	}

	/*
	 * If the caller set a positive input cap, respect it.  This is
	 * needed for processing chunks of non-NUL-terminated data, eg,
	 * blobs or diffs.  Otherwise, the cap is effectively unlimited and
	 * we stop on the NUL or when the output buffer is full.
	 */

	if (in_used && *in_used > 0)
		inlim = *in_used;

	while ((int)(p - op) < inlim && *p && len > 6) {
		unsigned char c = (unsigned char)*p;

		len--;
		if (c == '\t') {
			p++;
			*q++ = '\\';
			*q++ = 't';
			len--;
			continue;
		}

		if (c == '\n') {
			p++;
			*q++ = '\\';
			*q++ = 'n';
			len--;
			continue;
		}

		if (c == '\r') {
			p++;
			*q++ = '\\';
			*q++ = 'r';
			len--;
			continue;
		}

		if (c == '\\') {
			p++;
			*q++ = '\\';
			*q++ = '\\';
			len--;
			continue;
		}

		/*
		 * The HTML_SAFE flag also escapes chars that are legal JSON
		 * but would be interpreted as markup if the JSON is inlined
		 * into an HTML page.  Notice c is unsigned: we must not
		 * "escape" high-bit set UTF-8 bytes as if they were control
		 * characters.
		 */

		if (c == '\"' || c < 0x20 ||
		    ((flags & LWS_JSON_PURIFY_FLAG_HTML_SAFE) &&
		     (c == '&' || c == '<' || c == '>' || c == '='))) {
			*q++ = '\\';
			*q++ = 'u';
			*q++ = '0';
			*q++ = '0';
			*q++ = hex[(c >> 4) & 15];
			*q++ = hex[c & 15];
			len -= 5;
			p++;
		} else
			*q++ = *p++;
	}

	/*
	 * If we stopped because the output is full, rather than at the end of
	 * the input or the caller's input cap, we may have copied only the
	 * start of a multibyte UTF-8 sequence.  A browser fails a ws TEXT
	 * frame holding that, so back off to the start of the sequence: every
	 * byte >= 0x80 was copied 1:1, so the output backs off in step.
	 *
	 * Test the cap before looking at *p: a capped input need not be
	 * NUL-terminated, so at the cap *p is past the caller's data.
	 */
	if ((int)(p - op) < inlim && *p) {
		int back = 0;

		while (back < 3 && p > op &&
		       ((unsigned char)*p & 0xc0) == 0x80) {
			p--;
			q--;
			back++;
		}
		/* *p is now the lead byte, or the input was not UTF-8 */
		if (((unsigned char)*p & 0xc0) != 0xc0) {
			/* not a sequence we cut: keep what we had */
			p += back;
			q += back;
		}
	}

	*q = '\0';

	if (in_used)
		*in_used = lws_ptr_diff(p, string);

	return escaped;
}

int
lws_json_purify_len(const char *string)
{
	int len = 0;
	const char *p = string;

	while (*p) {
		if (*p == '\t' || *p == '\n' || *p == '\r') {
			p++;
			len += 2;
			continue;
		}

		if (*p == '\"' || *p == '\\' ||
		    (unsigned char)*p < 0x20) {
			len += 6;
			p++;
			continue;
		}
		p++;
		len++;
	}

	return len;
}

/*
 * Names that open a device instead of a file on Windows, whatever extension
 * follows them.  They are neutralised on every platform, so a name comes out
 * the same wherever it was purified.
 */

static const char * const win_device_names[] = {
	"CON", "PRN", "AUX", "NUL",
	"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
	"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
};

void
lws_filename_purify_inplace(char *filename)
{
	char *start = filename;
	size_t stem, n;

	if (!*filename)
		return;

	while (*filename) {
		unsigned char c = (unsigned char)*filename;

		if (c == '.' && filename[1] == '.') {
			*filename = '_';
			filename[1] = '_';
		}

		/*
		 * Both separators on every platform: '\\' is a separator on
		 * Windows, and the name may be used there, or come from there.
		 * ':' names a drive or an NTFS stream, the others are refused
		 * by Windows filesystems or are shell / format metacharacters
		 */

		if (c < 0x20 || c == 0x7f ||
		    c == '/' || c == '\\' || c == ':' ||
		    c == '*' || c == '?' || c == '"' ||
		    c == '<' || c == '>' || c == '|' ||
		    c == '$' || c == '%')
			*filename = '_';

		filename++;
	}

	/*
	 * With ".." gone, a leading '.' goes too, so the result is never ".",
	 * ".." or a hidden file
	 */

	if (*start == '.')
		*start = '_';

	/* the stem is what comes before the first '.', less trailing spaces */

	for (stem = 0; start[stem] && start[stem] != '.'; stem++)
		;
	while (stem && start[stem - 1] == ' ')
		stem--;

	for (n = 0; n < LWS_ARRAY_SIZE(win_device_names); n++)
		if (strlen(win_device_names[n]) == stem &&
		    !strncasecmp(start, win_device_names[n], stem)) {
			*start = '_';
			break;
		}
}

const char *
lws_urlencode(char *escaped, const char *string, int len)
{
	const char *p = string;
	char *q = escaped;

	while (*p && len > 3) {
		len--;
		if (*p == ' ') {
			*q++ = '+';
			p++;
			continue;
		}
		if ((*p >= '0' && *p <= '9') ||
		    (*p >= 'A' && *p <= 'Z') ||
		    (*p >= 'a' && *p <= 'z')) {
			*q++ = *p++;
			continue;
		}
		*q++ = '%';
		*q++ = hex[(*p >> 4) & 0xf];
		*q++ = hex[*p & 0xf];

		len -= 2;
		p++;
	}
	*q = '\0';

	return escaped;
}

int
lws_urldecode(char *string, const char *escaped, int len)
{
	int state = 0, n;
	char sum = 0;

	if (len < 1)
		return -1;

	/*
	 * \p len is the size of the output buffer, and we always write the
	 * NUL... so we can only emit len - 1 decoded chars
	 */

	while (*escaped && len > 1) {
		switch (state) {
		case 0:
			if (*escaped == '%') {
				state++;
				escaped++;
				continue;
			}
			if (*escaped == '+') {
				escaped++;
				*string++ = ' ';
				len--;
				continue;
			}
			*string++ = *escaped++;
			len--;
			break;
		case 1:
			n = char_to_hex(*escaped);
			if (n < 0)
				return -1;
			escaped++;
			sum = (char)(n << 4);
			state++;
			break;

		case 2:
			n = char_to_hex(*escaped);
			if (n < 0)
				return -1;
			escaped++;
			*string++ = (char)(sum | n);
			len--;
			state = 0;
			break;
		}

	}
	*string = '\0';

	return 0;
}

/*
 * Copy the url formof rel into dest, using base to fill in missing context
 *
 * If base is https://x.com/y/z.html
 *
 *   a.html               -> https://x.com/y/a/html
 *   ../b.html            -> https://x.com/b.html
 *   /c.html              -> https://x.com/c.html
 *   https://y.com/a.html -> https://y.com/a.html
 *
 * If base is file:///path/to/origin/basis
 *
 *   a.html               -> file:///path/to/origin/basis/a.html
 *   ../b.html            -> file:///path/to/origin/basis/../b.html
 *   /c.html              -> file:///path/to/origin/basis/c.html
 */

int
lws_http_rel_to_url(char *dest, size_t len, const char *base, const char *rel)
{
	size_t n = 0, ps = 0;
	char d = 0;

	// lwsl_err("%s: base %s, rel %s\n", __func__, base, rel);

	/*
	 * Every way out reports a result that does not fit in len as a
	 * failure: a truncated url names some other resource
	 */

	if (len < 3)
		return 1;

	if (rel[0] == '/' && rel[1] == '/')
		return lws_snprintf(dest, len, "https:%s", rel) >= (int)len;

	if (!strncmp(rel, "https://", 8) ||
	    !strncmp(rel, "http://", 7) ||
	    !strncmp(rel, "file://", 7)) {
		/* rel is already a full url, just copy it */
		if (strlen(rel) >= len)
			return 1;
		lws_strncpy(dest, rel, len);
		return 0;
	}

	if (!strncmp(base, "file://", 7)) {
		n = strlen(base);
		while (n > 7) {
			if (base[n - 1] == '/' && base[n - 2] != '/') {
				n--;
				break;
			}
			n--;
		}
		if (*rel == '/')
			rel++;

		return lws_snprintf(dest, len, "%.*s/%s", (int)n, base, rel) >=
								(int)len;
	}

	/* we're going to be using the first part of base at least */

	while (n < len - 2 && base[n]) {
		dest[n] = base[n];
		if (d && base[n] == '/') {
			n++;
			ps = n;
			(void)ps;
			//if (rel[0] == '/') {
				break;
			//}
		}
		if (n && base[n] == '/' && base[n - 1] == '/')
			d = 1;
		n++;
	}

	if (!n || n >= len - 2)
		return 1;

	/* if we did not have a '/' after the hostname, add one */
	if (dest[n - 1] != '/') {
		ps = n;
		(void)ps;
		dest[n++] = '/';
	}

	/* is rel an absolute path we should just use with the hostname? */
	if (rel[0] != '/') {

		/*
		 * Apply the rest of the basename, without the file part,
		 * end with last / if any
		 */

		ps = n;
		while (n < len - 2 && base[n]) {
			dest[n] = base[n];
			n++;
			if (base[n] == '/')
				ps = n;
		}

		n = ps;

		if (n >= len - 2)
			return 1;

		/* if we did not have a '/' after the base path, add one */
		if (dest[n - 1] != '/')
			dest[n++] = '/';
	}

	/*
	 * append rel... dest ends with a '/' here, so an absolute path's own
	 * leading '/' is already there
	 */

	if (rel[0] == '/')
		rel++;

	if (strlen(rel) >= len - n)
		return 1;

	lws_strncpy(dest + n, rel, len - n);

	return 0;
}

/*
 * The dynamic loader ignores LD_LIBRARY_PATH and friends for set-uid / set-gid
 * / file-capability (AT_SECURE) processes precisely so an unprivileged caller
 * cannot steer what the privileged process does.  Environment variables that
 * make lws pick code to load or run have to follow the same rule, or they
 * reintroduce what the loader closed off.  Nonzero means the environment came
 * from a less-privileged caller and must not be acted on.
 */

int
lws_environment_untrusted(void)
{
#if defined(__linux__) && defined(__GLIBC__)
	return !!getauxval(AT_SECURE);
#elif defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || \
      defined(__APPLE__)
	return !!issetugid();
#else
	return 0;
#endif
}

#if !defined(LWS_PLAT_FREERTOS)
void
lws_get_effective_uid_gid(struct lws_context *context, uid_t *uid, gid_t *gid)
{
	*uid = context->uid;
	*gid = context->gid;
}
#endif

int
lws_snprintf(char *str, size_t size, const char *format, ...)
{
	va_list ap;
	int n;

	if (!str || !size)
		return 0;

	va_start(ap, format);
	n = vsnprintf(str, size, format, ap);
	va_end(ap);

	if (n >= (int)size)
		return (int)size;

	return n;
}

char *
lws_strncpy(char *dest, const char *src, size_t size)
{
	if (!size)
		/* size - 1 would be SIZE_MAX, ie, an unbounded strncpy() */
		return dest;

	strncpy(dest, src, size - 1);
	dest[size - 1] = '\0';

	return dest;
}

int
lws_timingsafe_bcmp(const void *a, const void *b, uint32_t len)
{
	const uint8_t *pa = a, *pb = b;
	uint8_t sum = 0;

	while (len--)
		sum |= (uint8_t)(*pa++ ^ *pb++);

	return sum;
}

/*
 * token_len sentinel meaning "we are discarding the remainder of a token
 * that already overflowed collect[] in an earlier call": for non-chunked
 * users, LWS_TOKZE_TOO_LONG applies to the whole token, so the rest of it
 * must be discarded until it terminates... it must never be re-collected
 * from the middle and returned as if a fresh, valid token had appeared.
 */
#define LWS_TOKENIZE_DISCARDING	((size_t)-1)

lws_tokenize_elem
lws_tokenize(struct lws_tokenize *ts)
{
	const char *rfc7230_delims = "(),/:;<=>?@[\\]{}";
	char c, flo = 0, d_minus = '-', d_dot = '.', d_star = '*', s_minus = '\0',
	     s_dot = '\0', s_star = '\0', d_eq = '=', s_eq = '\0', d_plus = '+', s_plus = '\0', skipping = 0;
	signed char num = (ts->flags & LWS_TOKENIZE_F_NO_INTEGERS) ? 0 : -1;
	int utf8 = ts->utf8;

	/* for speed, compute the effect of the flags outside the loop */

	if (ts->flags & LWS_TOKENIZE_F_MINUS_NONTERM) {
		d_minus = '\0';
		s_minus = '-';
	}
	if (ts->flags & LWS_TOKENIZE_F_DOT_NONTERM) {
		d_dot = '\0';
		s_dot = '.';
	}
	if (ts->flags & LWS_TOKENIZE_F_ASTERISK_NONTERM) {
		d_star = '\0';
		s_star = '*';
	}
	if (ts->flags & LWS_TOKENIZE_F_EQUALS_NONTERM) {
		d_eq = '\0';
		s_eq = '=';
	}
	if (ts->flags & LWS_TOKENIZE_F_PLUS_NONTERM) {
		d_plus = '\0';
		s_plus = '+';
	}

	if (!ts->dry)
		ts->token = ts->collect;
	ts->dry = 0;

	if (ts->reset_token) {
		ts->state = LWS_TOKZS_LEADING_WHITESPACE;
		ts->token_len = 0;
		ts->reset_token = 0;
	} else if (ts->token_len == sizeof(ts->collect) - 1) {
		/*
		 * The last call hit the collect[] limit... chunked users
		 * restart collection here (they concatenate _CHUNK results),
		 * but a non-chunked caller coming back for more results
		 * mid-token is having the rest of the overlong token
		 * discarded: re-collecting it from the middle would
		 * fabricate a "valid" token out of the overlong token's
		 * tail.
		 */
		ts->token_len = (ts->flags & LWS_TOKENIZE_F_CHUNK) ?
					0 : LWS_TOKENIZE_DISCARDING;
	}

	/* any carried UTF-8 decode state is ours now */
	ts->utf8 = 0;

	while (ts->len) {
		c = *ts->start++;
		ts->len--;

		utf8 = lws_check_byte_utf8((unsigned char)utf8, (unsigned char)c);
		if (utf8 < 0)
			return LWS_TOKZE_ERR_BROKEN_UTF8;

		if (!c) {
			/*
			 * we reached the NUL terminating the string...
			 * don't let a further call read past it
			 */
			ts->len = 0;
			break;
		}

		if (skipping) {
			if (c != '\r' && c != '\n')
				continue;
			else
				skipping = 0;
		}

		/* comment */

		if (ts->flags & LWS_TOKENIZE_F_HASH_COMMENT &&
		    ts->state != LWS_TOKZS_QUOTED_STRING &&
		    c == '#') {
			skipping = 1;
			continue;
		}

		/* whitespace */

		if (c == ' ' || c == '\t' || c == '\n' || c == '\r' ||
		    c == '\f') {
			if (c == '\r' && !ts->crlf)
				ts->line++;
			if (c == '\n') {
				ts->line++;
				ts->crlf = 1;
			}
			switch (ts->state) {
			case LWS_TOKZS_LEADING_WHITESPACE:
			case LWS_TOKZS_TOKEN_POST_TERMINAL:
				continue;
			case LWS_TOKZS_QUOTED_STRING:
				goto agg_l;
			case LWS_TOKZS_TOKEN:
				/* we want to scan forward to look for = */

				ts->state = LWS_TOKZS_TOKEN_POST_TERMINAL;
				continue;
			}
		} else
			ts->crlf = 0;

		/* quoted string */

		if (c == '\"') {
			if (ts->state == LWS_TOKZS_TOKEN_POST_TERMINAL) {
				/* report the pending token next time */
				ts->start--;
				ts->len++;
				goto token_or_numeric;
			}

			if (ts->state == LWS_TOKZS_QUOTED_STRING) {
				ts->reset_token = 1;

				if (ts->token_len == LWS_TOKENIZE_DISCARDING) {
					ts->token_len = 0;
					return LWS_TOKZE_TOO_LONG;
				}

				return LWS_TOKZE_QUOTED_STRING;
			}

			/* starting a quoted string */

			if (ts->flags & LWS_TOKENIZE_F_COMMA_SEP_LIST) {
				if (ts->delim == LWSTZ_DT_NEED_DELIM)
					return LWS_TOKZE_ERR_COMMA_LIST;
				ts->delim = LWSTZ_DT_NEED_DELIM;
			}

			ts->state = LWS_TOKZS_QUOTED_STRING;
			ts->effline = ts->line;
			ts->token = ts->collect;
			ts->token_len = 0;

			continue;
		}

		/* token= aggregation */

		if (!(ts->flags & LWS_TOKENIZE_F_EQUALS_NONTERM) &&
		    c == '=' && (ts->state == LWS_TOKZS_TOKEN_POST_TERMINAL ||
				 ts->state == LWS_TOKZS_TOKEN)) {

			ts->reset_token = 1;

			if (ts->token_len == LWS_TOKENIZE_DISCARDING) {
				/*
				 * The name part overran collect[] in an earlier
				 * call... we must not hand it back as a valid
				 * NAME_EQUALS with token_len still holding the
				 * discard sentinel
				 */
				ts->token_len = 0;
				return LWS_TOKZE_TOO_LONG;
			}

			if (num == 1)
				return LWS_TOKZE_ERR_NUM_ON_LHS;
			/* swallow the = */
			return LWS_TOKZE_TOKEN_NAME_EQUALS;
		}

		/* optional token: aggregation */

		if ((ts->flags & LWS_TOKENIZE_F_AGG_COLON) && c == ':' &&
		    (ts->state == LWS_TOKZS_TOKEN_POST_TERMINAL ||
		     ts->state == LWS_TOKZS_TOKEN)) {
			ts->reset_token = 1;

			if (ts->token_len == LWS_TOKENIZE_DISCARDING) {
				/* as for NAME_EQUALS above */
				ts->token_len = 0;
				return LWS_TOKZE_TOO_LONG;
			}

			/* swallow the : */
			return LWS_TOKZE_TOKEN_NAME_COLON;
		}

		/* aggregate . in a number as a float */

		if (c == '.' && !(ts->flags & LWS_TOKENIZE_F_NO_FLOATS) &&
		    ts->state == LWS_TOKZS_TOKEN && num == 1) {
			if (flo)
				return LWS_TOKZE_ERR_MALFORMED_FLOAT;
			flo = 1;
			goto agg_l;
		}

		/*
		 * Delimiter... by default anything that:
		 *
		 *  - isn't matched earlier, or
		 *  - is [A-Z, a-z, 0-9, _], and
		 *  - is not part of a (by now validated) utf8 char
		 *
		 * is a "delimiter", it marks the end of a token and is itself
		 * reported as a single LWS_TOKZE_DELIMITER each time.
		 *
		 * However with LWS_TOKENIZE_F_RFC7230_DELIMS flag, tokens may
		 * contain any noncontrol character that isn't defined in
		 * rfc7230_delims, and only characters listed there are treated
		 * as delimiters.
		 */

		if (!((unsigned char)c & 0x80) &&
		     ((ts->flags & LWS_TOKENIZE_F_RFC7230_DELIMS &&
		       (char *)strchr(rfc7230_delims, c) && c > 32) ||
		       ((!(ts->flags & LWS_TOKENIZE_F_RFC7230_DELIMS) &&
		        (c < '0' || c > '9') && (c < 'A' || c > 'Z') &&
		        (c < 'a' || c > 'z') && c != '_') &&
		        c != s_minus && c != s_dot && c != s_star && c != s_eq && c != s_plus) ||
		        c == d_minus ||
			c == d_dot ||
			c == d_star ||
			c == d_eq ||
			c == d_plus
		    ) &&
		    !((ts->flags & LWS_TOKENIZE_F_COLON_NONTERM) && c == ':') &&
		    !((ts->flags & LWS_TOKENIZE_F_SLASH_NONTERM) && c == '/')) {
			switch (ts->state) {
			case LWS_TOKZS_LEADING_WHITESPACE:
				if (ts->flags & LWS_TOKENIZE_F_COMMA_SEP_LIST) {
					if (c != ',' ||
					    ts->delim != LWSTZ_DT_NEED_DELIM)
						return LWS_TOKZE_ERR_COMMA_LIST;
					ts->delim = LWSTZ_DT_NEED_NEXT_CONTENT;
				}

				ts->effline = ts->line;
				ts->token = ts->start - 1;
				ts->token_len = 1;
				ts->reset_token = 1;

				return LWS_TOKZE_DELIMITER;

			case LWS_TOKZS_QUOTED_STRING:
agg_l:
				if (ts->token_len == LWS_TOKENIZE_DISCARDING)
					/* overlong token content: discard */
					continue;
				ts->collect[ts->token_len++] = c;
				if (ts->token_len == sizeof(ts->collect) - 1) {
					/* the token, maybe a multibyte char, goes on */
					ts->utf8 = (uint8_t)utf8;
					if (ts->flags & LWS_TOKENIZE_F_CHUNK) {
						ts->collect[ts->token_len] = '\0';
						return (ts->state == LWS_TOKZS_QUOTED_STRING) ?
							LWS_TOKZE_QUOTED_STRING_CHUNK :
							LWS_TOKZE_TOKEN_CHUNK;
					}
					/*
					 * Non-chunked: the whole token is overlong.
					 * reset_token may still be set from when
					 * this token started; clear it or the
					 * next call "resets" mid-token and
					 * re-collects the tail as a fresh token
					 * instead of discarding it.
					 */
					ts->reset_token = 0;
					return LWS_TOKZE_TOO_LONG;
				}
				ts->collect[ts->token_len] = '\0';
				continue;

			case LWS_TOKZS_TOKEN_POST_TERMINAL:
			case LWS_TOKZS_TOKEN:
				/* report the delimiter next time */
				ts->start--;
				ts->len++;
				goto token_or_numeric;
			}
		}

		/* anything that's not whitespace or delimiter is payload */

		switch (ts->state) {
		case LWS_TOKZS_LEADING_WHITESPACE:

			if (ts->flags & LWS_TOKENIZE_F_COMMA_SEP_LIST) {
				if (ts->delim == LWSTZ_DT_NEED_DELIM) {
					ts->reset_token = 1;

					return LWS_TOKZE_ERR_COMMA_LIST;
				}
				ts->delim = LWSTZ_DT_NEED_DELIM;
			}

			ts->effline = ts->line;
			ts->state = LWS_TOKZS_TOKEN;
			ts->reset_token = 1;

			ts->token = ts->collect; //ts->start - 1;
			ts->collect[0] = c;
			ts->token_len = 1;
			goto checknum_l;

		case LWS_TOKZS_QUOTED_STRING:
		case LWS_TOKZS_TOKEN:
			if (ts->token_len == LWS_TOKENIZE_DISCARDING)
				/* overlong token content: discard */
				continue;
			ts->collect[ts->token_len++] = c;
			if (ts->token_len == sizeof(ts->collect) - 1) {
				/* the token, maybe a multibyte char, goes on */
				ts->utf8 = (uint8_t)utf8;
				if (ts->flags & LWS_TOKENIZE_F_CHUNK) {
					ts->collect[ts->token_len] = '\0';
					return (ts->state == LWS_TOKZS_QUOTED_STRING) ?
						LWS_TOKZE_QUOTED_STRING_CHUNK :
						LWS_TOKZE_TOKEN_CHUNK;
				}
				/*
				 * Non-chunked: the whole token is overlong.
				 * reset_token may still be set from when this
				 * token started; clear it or the next call
				 * "resets" mid-token and re-collects the tail
				 * as a fresh token instead of discarding it.
				 */
				ts->reset_token = 0;
				return LWS_TOKZE_TOO_LONG;
			}
			ts->collect[ts->token_len] = '\0';
checknum_l:
			if (!(ts->flags & LWS_TOKENIZE_F_NO_INTEGERS)) {
				if (c < '0' || c > '9')
					num = 0;
				else
					if (num < 0)
						num = 1;
			}
			continue;

		case LWS_TOKZS_TOKEN_POST_TERMINAL:
			/* report the new token next time */
			ts->start--;
			ts->len++;
			goto token_or_numeric;
		}
	}

	/* we ran out of content */

	if (ts->flags & LWS_TOKENIZE_F_EXPECT_MORE) {
		ts->reset_token = 0;
		ts->dry = 1;
		/* we may be partway through a multibyte char */
		ts->utf8 = (uint8_t)utf8;
		return LWS_TOKZE_WANT_READ;
	}

	if (utf8) /* ended partway through a multibyte char */
		return LWS_TOKZE_ERR_BROKEN_UTF8;

	if (ts->state == LWS_TOKZS_QUOTED_STRING) {
		if (ts->token_len == LWS_TOKENIZE_DISCARDING) {
			ts->reset_token = 1;
			ts->token_len = 0;
			return LWS_TOKZE_TOO_LONG;
		}
		return LWS_TOKZE_ERR_UNTERM_STRING;
	}

	if (ts->state != LWS_TOKZS_TOKEN_POST_TERMINAL &&
	    ts->state != LWS_TOKZS_TOKEN) {
		if ((ts->flags & LWS_TOKENIZE_F_COMMA_SEP_LIST) &&
		     ts->delim == LWSTZ_DT_NEED_NEXT_CONTENT)
			return LWS_TOKZE_ERR_COMMA_LIST;

		return LWS_TOKZE_ENDED;
	}

	/* report the pending token */

token_or_numeric:

	if (ts->token_len == LWS_TOKENIZE_DISCARDING) {
		/* the whole pending token overran collect[]: TOO_LONG it */
		ts->reset_token = 1;
		ts->token_len = 0;
		return LWS_TOKZE_TOO_LONG;
	}

	ts->reset_token = 1;

	if (num != 1)
		return LWS_TOKZE_TOKEN;
	if (flo)
		return LWS_TOKZE_FLOAT;

	return LWS_TOKZE_INTEGER;
}


int
lws_tokenize_cstr(struct lws_tokenize *ts, char *str, size_t max)
{
	if (ts->token_len == LWS_TOKENIZE_DISCARDING ||
	    ts->token_len + 1 >= max)
		return 1;

	memcpy(str, ts->token, ts->token_len);
	str[ts->token_len] = '\0';

	return 0;
}

void
lws_tokenize_init(struct lws_tokenize *ts, const char *start, int flags)
{
	ts->start = start;
	ts->len = 0x7fffffff;
	ts->flags = (uint16_t)(unsigned int)flags;
	ts->delim = LWSTZ_DT_NEED_FIRST_CONTENT;
	ts->token = NULL;
	ts->token_len = 0;
	ts->line = 0;
	ts->effline = 0;
	ts->dry = 0;
	ts->reset_token = 0;
	ts->crlf = 0;
	ts->utf8 = 0;
	ts->state = LWS_TOKZS_LEADING_WHITESPACE;
}


typedef enum {
	LWS_EXPS_LITERAL,
	LWS_EXPS_OPEN_OR_LIT,
	LWS_EXPS_NAME_OR_CLOSE,
	LWS_EXPS_DRAIN,
} lws_strexp_state;

void
lws_strexp_init(lws_strexp_t *exp, void *priv, lws_strexp_expand_cb cb,
		 char *out, size_t olen)
{
	memset(exp, 0, sizeof(*exp));
	exp->cb = cb;
	exp->out = out;
	exp->olen = olen;
	exp->state = LWS_EXPS_LITERAL;
	exp->priv = priv;
}

void
lws_strexp_reset_out(lws_strexp_t *exp, char *out, size_t olen)
{
	exp->out = out;
	exp->olen = olen;
	exp->pos = 0;
}

int
lws_strexp_expand(lws_strexp_t *exp, const char *in, size_t len,
		  size_t *pused_in, size_t *pused_out)
{
	size_t used = 0;
	int n;

	/*
	 * We can be re-entered after having reported LSTRX_FILLED_OUT with the
	 * out buffer exactly full.  Unless the caller did
	 * lws_strexp_reset_out(), there is no room for another char, nor for
	 * the NUL we write at out[pos] at the end... report it filled again
	 * rather than writing at out[olen]
	 */

	if (exp->out && exp->pos >= exp->olen) {
		*pused_in = 0;
		*pused_out = exp->pos;

		return LSTRX_FILLED_OUT;
	}

	while (used < len) {

		switch (exp->state) {
		case LWS_EXPS_LITERAL:
			if (*in == '$') {
				exp->state = LWS_EXPS_OPEN_OR_LIT;
				break;
			}

			if (exp->out)
				exp->out[exp->pos] = *in;
			exp->pos++;
			/*
			 * Compare rather than subtract: if pos ever reached
			 * olen, olen - pos underflows in size_t and the guard
			 * silently stops working
			 */
			if (exp->pos >= exp->olen) {
				*pused_in = used + 1;
				*pused_out = exp->pos;
				return LSTRX_FILLED_OUT;
			}
			break;

		case LWS_EXPS_OPEN_OR_LIT:
			if (*in == '{') {
				exp->state = LWS_EXPS_NAME_OR_CLOSE;
				exp->name_pos = 0;
				exp->exp_ofs = 0;
				break;
			}
			/*
			 * Treat as a literal.  If we can't be sure the '$' +
			 * this char (and a following byte for the NUL) will
			 * fit in the out buffer, report the out buffer as
			 * filled rather than failing: the caller can reset
			 * the out buffer and call us again to continue, the
			 * pending '$' has already been consumed.
			 */
			if (exp->pos + 3 > exp->olen) {
				*pused_in = used;
				*pused_out = exp->pos;

				return LSTRX_FILLED_OUT;
			}

			if (exp->out) {
				exp->out[exp->pos++] = '$';
				exp->out[exp->pos++] = *in;
			} else
				exp->pos += 2;
			if (*in != '$')
				exp->state = LWS_EXPS_LITERAL;
			break;

		case LWS_EXPS_NAME_OR_CLOSE:
			if (*in == '}') {
				exp->name[exp->name_pos] = '\0';
				exp->state = LWS_EXPS_DRAIN;
				goto drain_l;
			}
			if (exp->name_pos >= sizeof(exp->name) - 1) {
				/*
				 * The other returns all report how much in /
				 * out was consumed, as the api docs promise;
				 * don't leave the caller's counters
				 * uninitialized on this one
				 */
				*pused_in = used;
				*pused_out = exp->pos;

				return LSTRX_FATAL_NAME_TOO_LONG;
			}

			exp->name[exp->name_pos++] = *in;
			break;

		case LWS_EXPS_DRAIN:
drain_l:
			*pused_in = used;
			n = exp->cb(exp->priv, exp->name, exp->out, &exp->pos,
				    exp->olen, &exp->exp_ofs);
			*pused_out = exp->pos;
			if (n == LSTRX_FILLED_OUT ||
			    n == LSTRX_FATAL_NAME_UNKNOWN)
				return n;

			exp->state = LWS_EXPS_LITERAL;

			/*
			 * The cb is allowed to report DONE having exactly
			 * filled the out buffer.  We must not re-enter LITERAL
			 * in that state: there is no room left for another
			 * char, nor for the NUL we write at out[pos] at the
			 * end, and olen - pos would underflow.  Report the out
			 * buffer as filled instead.  The drain itself is
			 * complete, so the resume point is after the '}'.
			 */

			if (exp->pos >= exp->olen) {
				*pused_in = used + 1;
				*pused_out = exp->pos;

				return LSTRX_FILLED_OUT;
			}
			break;
		}

		used++;
		in++;
	}

	if (exp->out)
		exp->out[exp->pos] = '\0';
	*pused_in = used;
	*pused_out = exp->pos;

	return LSTRX_DONE;
}

int
lws_strcmp_wildcard(const char *wildcard, size_t wlen, const char *check,
		    size_t clen)
{
	const char *wc_end = wildcard + wlen, *cend = check + clen,
		   *star_wc = NULL, *star_check = NULL;

	/*
	 * Single-star backtracking: remember where we were in both strings
	 * when we met the most recent '*'.  On a mismatch, let that '*'
	 * swallow one more byte of check and retry the rest of the wildcard
	 * from just after it.  Retrying from an earlier '*' can never help,
	 * since whatever an earlier '*' could absorb, the latest one can
	 * absorb instead, so there is no stack and no exponential
	 * backtracking: the worst case is O(wlen * clen).
	 */

	while (check < cend) {
		if (wildcard < wc_end && *wildcard == '*') {
			/* first try the '*' matching nothing */
			star_wc = ++wildcard;
			star_check = check;
			continue;
		}

		if (wildcard < wc_end && *wildcard == *check) {
			wildcard++;
			check++;
			continue;
		}

		if (!star_wc)
			/* a literal mismatch with no '*' to fall back on */
			return 1;

		wildcard = star_wc;
		check = ++star_check;
	}

	/* check is used up: what is left of wildcard must all be '*' */

	while (wildcard < wc_end && *wildcard == '*')
		wildcard++;

	return wildcard != wc_end;
}

#if defined(LWS_WITH_NETWORK) && LWS_MAX_SMP > 1

/*
 * Only the thread taking or giving back the lock writes lock_owner, but every
 * thread that wants the lock first reads it, to see if it is the owner
 * already (lws_pthread_t_get()).  lock_depth is only read after lock_owner
 * said it is ours.
 */

static int
lws_mutex_refcount_owner_is_me(const struct lws_mutex_refcount *mr)
{
	pthread_t o;

	lws_pthread_t_get(&mr->lock_owner, &o);

	return pthread_equal(o, pthread_self());
}

static void
lws_mutex_refcount_owner_set(struct lws_mutex_refcount *mr, pthread_t o)
{
	lws_pthread_t_set(&mr->lock_owner, &o);
}

void
lws_mutex_refcount_init(struct lws_mutex_refcount *mr)
{
	pthread_mutex_init(&mr->lock, NULL);
	mr->last_lock_reason = NULL;
	mr->lock_depth = 0;
	mr->metadata = 0;
	memset(&mr->lock_owner, 0, sizeof(pthread_t));
}

void
lws_mutex_refcount_destroy(struct lws_mutex_refcount *mr)
{
	pthread_mutex_destroy(&mr->lock);
}

void
lws_mutex_refcount_lock(struct lws_mutex_refcount *mr, const char *reason)
{
	/* if true, this sequence is atomic because our thread has the lock
	 *
	 *  - if true, only guy who can race to make it untrue is our thread,
	 *    and we are here.
	 *
	 *  - if false, only guy who could race to make it true is our thread,
	 *    and we are here
	 *
	 *  - it can be false and change to a different tid that is also false
	 */
	if (lws_mutex_refcount_owner_is_me(mr)) {
		/* atomic because we only change it if we own the lock */
		mr->lock_depth++;
		return;
	}

	pthread_mutex_lock(&mr->lock);
	/* atomic because only we can have the lock */
	mr->last_lock_reason = reason;
	lws_mutex_refcount_owner_set(mr, pthread_self());
	mr->lock_depth = 1;
	//lwsl_notice("tid %d: lock %s\n", mr->tid, reason);
}

void
lws_mutex_refcount_unlock(struct lws_mutex_refcount *mr)
{
	pthread_t none;

	if (--mr->lock_depth)
		/* atomic because only thread that has the lock can unlock */
		return;

	mr->last_lock_reason = "free";
	memset(&none, 0, sizeof(none));
	lws_mutex_refcount_owner_set(mr, none);
	// lwsl_notice("tid %d: unlock %s\n", mr->tid, mr->last_lock_reason);
	pthread_mutex_unlock(&mr->lock);
}

void
lws_mutex_refcount_assert_held(struct lws_mutex_refcount *mr)
{
	assert(lws_mutex_refcount_owner_is_me(mr) && mr->lock_depth);
}

/*
 * Lock order checking, for debug builds: see the lock order comment above
 * lws_context_lock() in private-lib-core.h.  Only whether the calling thread
 * owns a lock is looked at, which only the calling thread can change.
 */

static int
lws_mutex_refcount_held_by_me(const struct lws_mutex_refcount *mr)
{
	return lws_mutex_refcount_owner_is_me(mr) && mr->lock_depth;
}

/*
 * The context lock is taken first: a thread holding a pt lock may only take it
 * if it holds it already
 */

void
lws_context_lock_checked(struct lws_context *cx, const char *reason)
{
	int n;

	if (!lws_mutex_refcount_held_by_me(&cx->mr))
		for (n = 0; n < cx->count_threads; n++)
			if (lws_mutex_refcount_held_by_me(&cx->pt[n].mr)) {
				lwsl_cx_err(cx, "lock order: %s takes the "
					    "context lock holding pt %d's (%s)",
					    reason, n,
					    cx->pt[n].mr.last_lock_reason);
				assert(0);
			}

	lws_mutex_refcount_lock(&cx->mr, reason);
}

/*
 * A thread holds the locks of two pts only while it also holds the context
 * lock
 */

void
lws_pt_lock_checked(struct lws_context_per_thread *pt, const char *reason)
{
	struct lws_context *cx = pt->context;
	int n;

	if (cx && !lws_mutex_refcount_held_by_me(&pt->mr) &&
	    !lws_mutex_refcount_held_by_me(&cx->mr))
		for (n = 0; n < cx->count_threads; n++)
			if (&cx->pt[n] != pt &&
			    lws_mutex_refcount_held_by_me(&cx->pt[n].mr)) {
				lwsl_cx_err(cx, "lock order: %s takes a second "
					    "pt lock holding pt %d's (%s) "
					    "without the context lock", reason,
					    n, cx->pt[n].mr.last_lock_reason);
				assert(0);
			}

	lws_mutex_refcount_lock(&pt->mr, reason);
}

#if defined(_DEBUG)
/*
 * A lock that nests with pt locks either way round, but only under the
 * context lock, eg, SMD's lock_peers: a thread holding a pt lock may only
 * take it if it holds the context lock too
 */

void
lws_lock_order_check_gated(struct lws_context *cx, const char *reason)
{
	int n;

	if (lws_mutex_refcount_held_by_me(&cx->mr))
		return;

	for (n = 0; n < cx->count_threads; n++)
		if (lws_mutex_refcount_held_by_me(&cx->pt[n].mr)) {
			lwsl_cx_err(cx, "lock order: %s holds pt %d's lock (%s) "
				    "without the context lock", reason, n,
				    cx->pt[n].mr.last_lock_reason);
			assert(0);
		}
}
#endif

#endif /* SMP */

#if !defined(LWS_PLAT_FREERTOS) && !defined(LWS_PLAT_BAREMETAL)

#if !defined(LWS_PLAT_ANDROID) && defined(LWS_WITH_NETWORK)
static const struct lws_switches builtins[] = {
	{ "-d", "Log level (eg, -d15)" },
	{ "--log-spew-tail", "Lines of a log spew to retain and replay (default 10)" },
	{ "--fault-injection", "Inject fault at named point" },
	{ "--fault-seed", "Random seed for fault injection" },
	{ "--ignore-sigterm", "Ignore sigterm" },
	{ "--ssproxy-port", "SSProxy port" },
	{ "--ssproxy-iface", "SSProxy interface" },
	{ "--ssproxy-ads", "SSProxy address" },
	{ "--lws-stub", "LWS Stub" },
	{ "--h1", "Force HTTP/1.1 (client)" },
	{ "--h2", "Force HTTP/2 (client)" },
	{ "--h3", "Force HTTP/3 (client)" },
	{ "-4", "Force IPv4-only (disables IPv6)" },
	{ "-6", "Force IPv6-only (disables IPv4)" },
	{ "--cpd-bypass", "Bypass captive portal detect" },
	{ "--quic-pad-crypto", "Pad QUIC Handshake Crypto for tests" },
	{ "--quic-only-latest", "Offer QUIC v2, and move to it when offered" },
	{ "--quic-force-retry", "Force QUIC to always send a Retry packet" },
	{ "--0rtt", "Allow QUIC 0-RTT early data" },
	{ "--quic-initial-cwnd", "Initial QUIC congestion window (cwnd) in bytes" },
	{ "--0rtt-max-size", "Max tls over tcp 0-RTT early data size in bytes (QUIC is flow controlled)" },
	{ "--quic-rx-window", "QUIC receive window per stream and connection in bytes" },
	{ "--uv", "Run on a libuv event loop (if built in)" },
	{ "--event", "Run on a libevent event loop (if built in)" },
	{ "--ev", "Run on a libev event loop (if built in)" },
	{ "--glib", "Run on a glib event loop (if built in)" },
	{ "--sd", "Run on an sd-event event loop (if built in)" },
	{ "--uloop", "Run on a uloop event loop (if built in)" },
	{ "-h", "Print this help" },
	{ "--help", "Print this help" },
};

/*
 * The same event loop switches the eventlib-foreign example takes (the
 * LWS_EVLIB environment variable, handled in lws_create_context() because
 * most examples assign info.options after calling this, does the same for a
 * whole ctest run: LWS_EVLIB=uv ctest ...)
 */

static const struct {
	const char	*name;
	uint64_t	option;
} evlib_names[] = {
	{ "uv",		LWS_SERVER_OPTION_LIBUV },
	{ "event",	LWS_SERVER_OPTION_LIBEVENT },
	{ "ev",		LWS_SERVER_OPTION_LIBEV },
	{ "glib",	LWS_SERVER_OPTION_GLIB },
	{ "sd",		LWS_SERVER_OPTION_SDEVENT },
	{ "uloop",	LWS_SERVER_OPTION_ULOOP },
};

enum opts {
	OPT_DEBUGLEVEL,
	OPT_LOG_SPEW_TAIL,
	OPT_FAULTINJECTION,
	OPT_FAULT_SEED,
	OPT_IGNORE_SIGTERM,
	OPT_SSPROXY_PORT,
	OPT_SSPROXY_IFACE,
	OPT_SSPROXY_ADS,
	OPT_LWS_STUB,
	OPT_H1,
	OPT_H2,
	OPT_H3,
	OPT_IP4,
	OPT_IP6,
	OPT_CPD_BYPASS,
	OPT_QUIC_PAD_CRYPTO,
	OPT_QUIC_ONLY_LATEST,
	OPT_QUIC_FORCE_RETRY,
	OPT_0RTT,
	OPT_QUIC_INITIAL_CWND,
	OPT_0RTT_MAX_SIZE,
	OPT_QUIC_RX_WINDOW,
	OPT_EVLIB_UV,
	OPT_EVLIB_EVENT,
	OPT_EVLIB_EV,
	OPT_EVLIB_GLIB,
	OPT_EVLIB_SD,
	OPT_EVLIB_ULOOP,
	OPT_HELP1,
	OPT_HELP2,
};
#endif


void
lws_switches_print_help(const char *prog, const struct lws_switches *switches,
			 size_t count)
{
	size_t i;

	lws_set_log_level(LLL_USER | LLL_ERR | LLL_WARN | LLL_NOTICE, NULL);

	lwsl_user("\nUsage: %s [options]\n", prog);
	lwsl_user("\n");

	for (i = 0; i < count; i++)
		lwsl_user("  %-20s %s\n", switches[i].sw, switches[i].doc);

#if !defined(LWS_PLAT_FREERTOS) && !defined(LWS_PLAT_BAREMETAL) && !defined(LWS_PLAT_ANDROID) && defined(LWS_WITH_NETWORK)
	lwsl_user("\n  (Also supports LWS built-in options)\n\n");
	for (i = 0; i < LWS_ARRAY_SIZE(builtins); i++)
		lwsl_user("  %-20s %s\n", builtins[i].sw, builtins[i].doc);
#endif

	lwsl_user("\n");
}

const char *
lws_cmdline_options(int argc, const char * const *argv, const char *val, const char *last)
{
	int c = 1, hit = 0, glue = 0;
	size_t n = 0;
	const char *p;

	if (val) {
		n = strlen(val);
		/*
		 * Only a single-letter switch like -d (-d15), or a val that
		 * ends in '=' itself (--lws-stub=), may have its value glued
		 * on.  Any other switch matches an argument that is exactly
		 * the switch, or the switch followed by =value, never one that
		 * merely starts with it: --0rtt must not match --0rtt-max-size.
		 */
		glue = (n == 2 && val[0] == '-' && val[1] != '-') ||
		       (n && val[n - 1] == '=');
	}

	while (c < argc) {

		if (val && strncmp(argv[c], val, n)) /* skip if not matching val */
			goto bump;

		if (val && !glue && argv[c][n] && argv[c][n] != '=')
			goto bump; /* longer switch that starts with val */

		if (!val && argv[c][0] == '-') /* looking for non-switch */
			goto bump;

		if (!val && argv[c][0] != '-') { /* looking for non-switch */
			p = argv[c];
			goto try;
		}

		if (c < argc - 1 && !*(argv[c] + n)) {
			/* coverity treats unchecked argv as "tainted" */
			if (!argv[c + 1] || strlen(argv[c + 1]) > 1024)
				return NULL;

			p = argv[c + 1];
			goto try;
		}

		if (argv[c][n] == '=') {
			p =  &argv[c][n + 1];
			goto try;
		}

		p = argv[c] + n;

try:
		if (last && !hit) {
			if (p == last)
				hit = 1;
			goto bump;
		}

		return p;
bump:
		c++;
	}

	return NULL;
}

const char *
lws_cmdline_options_cx(const struct lws_context *cx, const char *val, const char *last)
{
	if (!cx->argc)
		return NULL;

	if (!cx->stdin_argc)
		return lws_cmdline_options((int)cx->argc, cx->argv, val, last);

	return lws_cmdline_options((int)cx->stdin_argc, cx->stdin_argv, val, last);
}

const char *
lws_cmdline_option_cx(const struct lws_context *cx, const char *val)
{
	return lws_cmdline_options_cx(cx, val, NULL);
}

const char *
lws_cmdline_option_cx_argv0(const struct lws_context *cx)
{
	if (!cx->argc || !cx->argv)
		return NULL;

	if (!cx->stdin_argc)
		return cx->argv[0];

	return cx->stdin_argv[0];
}


const char *
lws_cmdline_option(int argc, const char **argv, const char *val)
{
	return lws_cmdline_options(argc, argv, val, NULL);
}
#endif

#if !defined(LWS_PLAT_FREERTOS) && !defined(LWS_PLAT_BAREMETAL) && !defined(LWS_PLAT_ANDROID) && defined(LWS_WITH_NETWORK)
static void
lws_sigterm_catch(int sig)
{
	/* installed to swallow SIGTERM: teardown comes from the
	 * caller's own service loop logic, not the signal */
}
#endif

void
_lws_context_info_defaults(struct lws_context_creation_info *info,
			  const char *sspol)
{
	memset(info, 0, sizeof *info);
	/* the small fd lookup scheme, sized for a client with a few connections */
	info->fd_limit_per_thread = LWS_FD_LIMIT_PER_THREAD_MIN + 6;
#if defined(LWS_WITH_NETWORK)
        info->port = CONTEXT_PORT_NO_LISTEN;
#endif
#if defined(LWS_WITH_SECURE_STREAMS) && !defined(LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY)
        info->pss_policies_json = sspol;
#endif
#if defined(LWS_WITH_SECURE_STREAMS_PROXY_API)
        // We no longer override info->protocols here.
        // Instead, the ssproxy protocol is appended in lws_create_vhost.
#endif
       	info->options = LWS_SERVER_OPTION_EXPLICIT_VHOSTS |
       		LWS_SERVER_OPTION_H2_JUST_FIX_WINDOW_UPDATE_OVERFLOW |
       		LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT;
}

#if !defined(LWS_PLAT_FREERTOS) && !defined(LWS_PLAT_BAREMETAL) && !defined(LWS_PLAT_ANDROID) && defined(LWS_WITH_NETWORK)
int
lws_cmdline_passfail(int argc, const char **argv, int actual)
{
	int expected = 0;
	const char *p;

	if ((p = lws_cmdline_option(argc, argv, "--expected-exit")))
		expected = atoi(p);

	if (actual == expected) {
		lwsl_user("Completed: OK (seen expected %d)\n", actual);

		return 0;
	}

	lwsl_err("Completed: failed: exit %d, expected %d\n", actual, expected);

	return 1;
}

void
lws_cmdline_option_handle_builtin(int argc, const char **argv,
				  struct lws_context_creation_info *info)
{
	const char *p;
	int n, m, logs = info->default_loglevel ? info->default_loglevel :
				LLL_USER | LLL_ERR | LLL_WARN | LLL_NOTICE;
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	uint64_t seed = (uint64_t)lws_now_usecs();
#endif

	info->argc = argc;
	info->argv = argv;

	for (n = 0; n < (int)LWS_ARRAY_SIZE(builtins); n++) {
		p = lws_cmdline_option(argc, argv, builtins[n].sw);
		if (!p)
			continue;

		m = atoi(p);

		switch (n) {
		case OPT_DEBUGLEVEL:
			logs = m;
			break;

		case OPT_LOG_SPEW_TAIL:
			lws_log_spew_tail_lines((unsigned int)(m < 0 ? 0 : m));
			break;

#if defined(LWS_WITH_SECURE_STREAMS_PROXY_API)
		case OPT_SSPROXY_PORT:
			/* connect to ssproxy via UDS by default, else via
			 * tcp connection to this port */
			info->ss_proxy_port = (uint16_t)atoi(p);
			break;

		case OPT_SSPROXY_IFACE:
			/* UDS "proxy.ss.lws" in abstract namespace, else this socket
			 * path; when -p given this can specify the network interface
			 * to bind to */
			info->ss_proxy_bind = p;
			break;

		case OPT_SSPROXY_ADS:
			info->ss_proxy_address = p;
			break;
#endif

		case OPT_FAULTINJECTION:
#if !defined(LWS_WITH_SYS_FAULT_INJECTION)
			lwsl_err("%s: FAULT_INJECTION not built\n", __func__);
#endif
			lws_fi_deserialize(&info->fic, p);
			break;

		case OPT_FAULT_SEED:
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
			seed = (uint64_t)atoll(p);
#endif
			break;

		case OPT_IGNORE_SIGTERM:
#if !defined(LWS_PLAT_FREERTOS)
			signal(SIGTERM, lws_sigterm_catch);
#endif
			break;

		case OPT_LWS_STUB:
			info->lws_stub = p;
			break;

		case OPT_H1:
			info->options |= LWS_SERVER_OPTION_CMDLINE_FORCE_H1;
			break;
		case OPT_H2:
			info->options |= LWS_SERVER_OPTION_CMDLINE_FORCE_H2;
			break;
		case OPT_H3:
			info->options |= LWS_SERVER_OPTION_CMDLINE_FORCE_H3;
			break;
		case OPT_IP4:
			info->options |= LWS_SERVER_OPTION_DISABLE_IPV6;
			info->options &= ~(uint64_t)LWS_SERVER_OPTION_DISABLE_IPV4;
			break;
		case OPT_IP6:
			info->options |= LWS_SERVER_OPTION_DISABLE_IPV4;
			info->options &= ~(uint64_t)LWS_SERVER_OPTION_DISABLE_IPV6;
			break;
		case OPT_CPD_BYPASS:
			info->options |= LWS_SERVER_OPTION_CPD_BYPASS;
			break;
		case OPT_QUIC_PAD_CRYPTO:
			info->options |= LWS_SERVER_OPTION_QUIC_PAD_CRYPTO;
			break;
		case OPT_QUIC_ONLY_LATEST:
			info->options |= LWS_SERVER_OPTION_QUIC_LATEST_VERSION;
			break;
		case OPT_QUIC_FORCE_RETRY:
			info->options |= LWS_SERVER_OPTION_QUIC_FORCE_RETRY;
			break;
		case OPT_0RTT:
			info->options |= LWS_SERVER_OPTION_ALLOW_EARLY_DATA;
			break;
		case OPT_QUIC_INITIAL_CWND:
			info->quic_initial_cwnd = (uint32_t)atoll(p);
			break;
		case OPT_0RTT_MAX_SIZE:
			info->quic_0rtt_max_size = (uint32_t)atoll(p);
			break;
		case OPT_QUIC_RX_WINDOW:
			info->quic_rx_window = (uint32_t)atoll(p);
			break;

		case OPT_EVLIB_UV:
		case OPT_EVLIB_EVENT:
		case OPT_EVLIB_EV:
		case OPT_EVLIB_GLIB:
		case OPT_EVLIB_SD:
		case OPT_EVLIB_ULOOP:
			info->options |= evlib_names[n - OPT_EVLIB_UV].option;
			break;

		case OPT_HELP1:
		case OPT_HELP2:
			lws_set_log_level(logs, NULL);
			lws_switches_print_help(argv[0], NULL, 0);
			exit(0);
		}
	}


#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	lws_xos_init(&info->fic.xos, seed);
#endif
	lws_set_log_level(logs, NULL);

#if defined(LWS_WITH_CRASH_BACKTRACE)
	/* a crash says where, eg, in the ctest output of a test that died */
	if (lws_crash_backtrace_install())
		lwsl_warn("%s: no crash backtraces\n", __func__);
#endif

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	if (lws_dll2_count(&info->fic.fi_owner))
		lwsl_notice("%s: Fault Injection seed %llu\n", __func__,
				(unsigned long long)seed);
#endif
}
#endif

const lws_humanize_unit_t humanize_schema_si[] = {
	{ "Pi", LWS_PI }, { "Ti", LWS_TI }, { "Gi", LWS_GI },
	{ "Mi", LWS_MI }, { "Ki", LWS_KI }, { "", 1 },
	{ NULL, 0 }
};
const lws_humanize_unit_t humanize_schema_si_bytes[] = {
	{ "PiB", LWS_PI }, { "TiB", LWS_TI }, { "GiB", LWS_GI },
	{ "MiB", LWS_MI }, { "KiB", LWS_KI }, { "B", 1 },
	{ NULL, 0 }
};
const lws_humanize_unit_t humanize_schema_us[] = {
	{ "y",  (uint64_t)365 * 24 * 3600 * LWS_US_PER_SEC },
	{ "d",  (uint64_t)24 * 3600 * LWS_US_PER_SEC },
	{ "hr", (uint64_t)3600 * LWS_US_PER_SEC },
	{ "min", 60 * LWS_US_PER_SEC },
	{ "s", LWS_US_PER_SEC },
	{ "ms", LWS_US_PER_MS },
#if defined(WIN32)
	{ "us", 1 },
#else
	{ "μs", 1 },
#endif
	{ NULL, 0 }
};

/* biggest ull is 18446744073709551615 (20 chars) */

/*
 * \p max is how many bytes are available at \p r, including the NUL we always
 * write... so we can emit at most max - 1 digits
 */

static int
decim(char *r, size_t max, uint64_t v, char chars, char leading)
{
	uint64_t q = 1;
	char *ro = r;
	int n = 1;

	if (!max)
		return 0;

	while ((leading || v > (q * 10) - 1) && n < 20 && n < chars) {
		q = q * 10;
		n++;
	}

	/* n is how many chars needed */

	if ((size_t)n > max - 1)
		n = (int)(max - 1);

	/*
	 * q is 10^(n-1) or larger here, so it cannot reach 0 before we have
	 * emitted n digits... make that visible to the compiler / analyzers
	 */

	while (n-- && q) {
		*r++ = (char)('0' + (char)((v / q) % 10));
		q = q / 10;
	}

	*r = '\0';

	return lws_ptr_diff(r, ro);
}

int
lws_humanize(char *p, size_t len, uint64_t v, const lws_humanize_unit_t *schema)
{
	const lws_humanize_unit_t *s = NULL;
	char *obuf = p, *end = p + len;

	if (!len)
		return 0;

	do {
		if (v >= schema->factor || schema->factor == 1) {
			if (schema[1].name)
				s = &schema[1];

			if (schema->factor == 1) {
				p += decim(p, lws_ptr_diff_size_t(end, p), v,
					   4, 0);
				p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
						"%s", schema->name);
				return lws_ptr_diff(p, obuf);
			}

			p += decim(p, lws_ptr_diff_size_t(end, p),
				   v / schema->factor, 4, 0);
			if (s) {
				uint64_t iif = schema->factor / s->factor;

				/*
				 * decim() always leaves p pointing at its NUL,
				 * ie, at end - 1 at worst... we need one byte
				 * for the separator and one for the NUL after
				 * it before we may write the separator
				 */

				if (s->factor * 1000 == schema->factor ||
				    s->factor * 1024 == schema->factor) { /* decimal */
					uint64_t d = (v % schema->factor) / (schema->factor / 1000);

					if (d && lws_ptr_diff_size_t(end, p) > 1) {
						/* we want, eg 123ms rather than 123.000ms */
						*p++ = '.';
						p += decim(p, lws_ptr_diff_size_t(end, p),
							   d, 3, 1);
					}
				} else if (lws_ptr_diff_size_t(end, p) > 1) {
					/* imperial fraction, eg, h:m */
					*p++ = ':';
					p += decim(p, lws_ptr_diff_size_t(end, p),
						   (v % schema->factor) / s->factor,
							iif >= 100 ? 3 : (iif >= 10 ? 2 : 1), 1);
				}
			}
			p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "%s", schema->name);
			return lws_ptr_diff(p, obuf);
		}
		schema++;
	} while (schema->name);

	assert(0);
	lws_strncpy(p, "unknown value", len);

	return 0;
}

int
lws_humanize_pad(char *p, size_t len, uint64_t v, const lws_humanize_unit_t *schema)
{
	size_t m, w = 0, n = (size_t)lws_humanize(p, len, v, schema);
	const lws_humanize_unit_t *s = schema;
	int t;

	if (!n)
		return 0;

	while (s->name) {
		if (strlen(s->name) > w)
			w = strlen(s->name);
		s++;
	}

	/*
	 * lws_humanize() can produce more than the pad width (eg, "1000.001KiB"
	 * is 11 chars against a pad width of 3 + 1 + 3 + 3)... m is size_t, so
	 * we must not let it go negative, and the shifted result plus its NUL
	 * has to fit in the caller's buffer.  Either way, hand back what
	 * lws_humanize() produced, unpadded.
	 */

	if (n >= 3 + 1 + 3 + w)
		return (int)n;

	m = (3 + 1 + 3 + w) - n;

	if (m + n + 1 > len)
		return (int)n;

	for (t = (int)n - 1; t >= 0; t--)
		p[(size_t)t + m] = p[t];
	p[m + n] = '\0';

	for (t = 0; t < (int)m; t++)
		p[t] = ' ';

	return (int)(n + m);
}

/*
 * -1 = fail
 *  0 = continue
 *  1 = hit
 */

#define LWS_MINILEX_FAIL_CODING 8

int
lws_minilex_parse(const uint8_t *lex, int16_t *ps, const uint8_t c, int *match)
{
	if (*ps == (int16_t)-1)
		return LWS_MINILEX_FAIL;

	while (1) {
		if (lex[*ps] & (1 << 7)) {
			/* 1-byte, fail on mismatch */
			if ((lex[*ps] & 0x7f) != c)
				goto nope;

			/* go forward */
			if (lex[++(*ps)] == LWS_MINILEX_FAIL_CODING)
				goto nope;

			if (lex[*ps] < LWS_MINILEX_FAIL_CODING) {
				/* this is a terminal marker */
				*match = (int)lex[++(*ps)];
				return LWS_MINILEX_MATCH;
			}

			return LWS_MINILEX_CONTINUE;
		}

		if (lex[*ps] == LWS_MINILEX_FAIL_CODING)
			goto nope;

		/* b7 = 0, end or 3-byte */
		if (lex[*ps] < LWS_MINILEX_FAIL_CODING) {
			/* this is a terminal marker */
			*match = (int)lex[++(*ps)];
			return LWS_MINILEX_MATCH;
		}

		if (lex[*ps] == c) { /* goto-on-match */
			*ps = (int16_t)(*ps + (lex[(*ps) + 1]) +
					      (lex[(*ps) + 2] << 8));
			return LWS_MINILEX_CONTINUE;
		}

		/* fall thru to next */
		*ps = (int16_t)((*ps) + 3);
	}

nope:
	*ps = (int16_t)-1;

	return LWS_MINILEX_FAIL;
}

unsigned int
lws_sigbits(uintptr_t u)
{
	uintptr_t mask = (uintptr_t)(0xffllu << ((sizeof(u) - 1) * 8)),
		  m1   = (uintptr_t)(0x80llu << ((sizeof(u) - 1) * 8));
	unsigned int n;

	for (n = sizeof(u) * 8; n > 0; n -= 8) {
		if (u & mask)
			break;
		mask >>= 8;
		m1 >>= 8;
	}

	if (!n)
		return 1; /* not bits are set, we need at least 1 to represent */

	while (!(u & m1)) {
		n--;
		m1 >>= 1;
	}

	return n;
}

/*
 * The whole parts are staged in int64 and the result saturated at the
 * int32 limits: operands the callers already bounded (css lengths are
 * capped at 1e6 whole) still multiply past 2^31, and sums of many such
 * values reach it too, and signed overflow is UB rather than a wrap
 */

static int32_t
lws_fx_sat(int64_t w)
{
	if (w > INT32_MAX)
		return INT32_MAX;
	if (w < -INT32_MAX)
		return -INT32_MAX;

	return (int32_t)w;
}

/*
 * lws_fx_t is sign-magnitude: the value is |whole| + |frac| / 1e8, negated
 * if either is negative, and both carry the sign in the canonical form
 * (-0.08 is whole 0, frac -8000000).  Add and subtract go through the
 * signed int64 count of 1e-8 units and back, so results in (-1, 0) and
 * mixed-sign operands come out right; the earlier per-field carry logic
 * gave 10 - 10.5 = -1.5 and -0.5 + -0.5 = -0.10.
 */

static int64_t
lws_fx_to_i64(const lws_fx_t *a)
{
	int64_t m = (int64_t)(a->whole < 0 ? -(int64_t)a->whole : a->whole) *
		    LWS_FX_FRACTION_MSD +
		    (a->frac < 0 ? -(int64_t)a->frac : a->frac);

	return lws_neg(a) ? -m : m;
}

static void
lws_fx_from_i64(lws_fx_t *r, int64_t v)
{
	int64_t m = v < 0 ? -v : v, w = m / LWS_FX_FRACTION_MSD;
	int32_t f = (int32_t)(m % LWS_FX_FRACTION_MSD);

	r->whole = lws_fx_sat(w);
	r->frac = f;
	if (v < 0) {
		r->whole = -r->whole;
		r->frac = -f;
	}
}

const lws_fx_t *
lws_fx_add(lws_fx_t *r, const lws_fx_t *a, const lws_fx_t *b)
{
	lws_fx_from_i64(r, lws_fx_to_i64(a) + lws_fx_to_i64(b));

	return r;
}

const lws_fx_t *
lws_fx_sub(lws_fx_t *r, const lws_fx_t *a, const lws_fx_t *b)
{
	lws_fx_from_i64(r, lws_fx_to_i64(a) - lws_fx_to_i64(b));

	return r;
}

const lws_fx_t *
lws_fx_mul(lws_fx_t *r, const lws_fx_t *a, const lws_fx_t *b)
{
	int64_t _c1, _c2, w;
	int32_t t;
	char neg = 0;

	assert(a->frac < LWS_FX_FRACTION_MSD);
	assert(b->frac < LWS_FX_FRACTION_MSD);

	/* we can't use r as a temp, because it may alias on to a, b */

	w = (int64_t)a->whole * b->whole;

	if (!lws_neg(a) && !lws_neg(b)) {
		_c2 = (((int64_t)((int64_t)a->frac) * (int64_t)b->frac) /
							LWS_FX_FRACTION_MSD);
		_c1 = ((int64_t)a->frac * ((int64_t)b->whole)) +
		        (((int64_t)a->whole) * (int64_t)b->frac) + _c2;
		w += _c1 / LWS_FX_FRACTION_MSD;
	} else
		if (lws_neg(a) && !lws_neg(b)) {
			_c2 = (((int64_t)((int64_t)-a->frac) * (int64_t)b->frac) /
								LWS_FX_FRACTION_MSD);
			_c1 = ((int64_t)-a->frac * (-(int64_t)b->whole)) +
			       (((int64_t)a->whole) * (int64_t)b->frac) - _c2;
			w += _c1 / LWS_FX_FRACTION_MSD;
			neg = 1;
		} else
			if (!lws_neg(a) && lws_neg(b)) {
				_c2 = (((int64_t)((int64_t)a->frac) * (int64_t)-b->frac) /
									LWS_FX_FRACTION_MSD);
				_c1 = ((int64_t)a->frac * ((int64_t)b->whole)) -
				       (((int64_t)a->whole) * (int64_t)-b->frac) - _c2;
				w += _c1 / LWS_FX_FRACTION_MSD;
				neg = 1;
			} else {
				_c2 = (((int64_t)((int64_t)-a->frac) * (int64_t)-b->frac) /
									LWS_FX_FRACTION_MSD);
				_c1 = ((int64_t)-a->frac * ((int64_t)b->whole)) +
				       (((int64_t)a->whole) * (int64_t)-b->frac) - _c2;
				w -= _c1 / LWS_FX_FRACTION_MSD;
			}

	t = (int32_t)(_c1 % LWS_FX_FRACTION_MSD);
	/* don't need a,b any further... now we can write to r */
	r->whole = lws_fx_sat(w);
	if (neg ^ !!(t < 0))
		r->frac = -t;
	else
		r->frac = t;

	return r;
}

/*
 * Long division of the binary 32.32 magnitudes, done unsigned: both are below
 * 2^63, so the remainder can always be doubled without loss, and the whole
 * part of the quotient is kept apart from its 32 fraction bits so it can
 * saturate, since a large value over a small one does not fit 32.32.
 * Dividing by zero gives zero.
 */

const lws_fx_t *
lws_fx_div(lws_fx_t *r, const lws_fx_t *a, const lws_fx_t *b)
{
	uint64_t n = (uint64_t)lws_fix64_abs(a), d = (uint64_t)lws_fix64_abs(b),
		 w = 0, f = 0;
	int64_t q;
	int c = 0;

	if (d) {
		w = n / d;
		n %= d;

		while (n && c < 32) {
			n <<= 1;
			f <<= 1;
			if (n >= d) {
				n -= d;
				f |= 1;
			}
			c++;
		}
		f <<= 32 - c;

		if (w > (uint64_t)INT32_MAX)
			w = (uint64_t)INT32_MAX;
	}

	/*
	 * The quotient is 32.32 binary: lws_fix3232() rounds its fraction to
	 * the nearest 1e-8, not down, so eg, 1.5 / 100 is 0.015, not
	 * 0.01499999
	 */

	q = (int64_t)((w << 32) | f);
	if (lws_neg(a) ^ lws_neg(b))
		q = -q;
	lws_fix3232(r, q);

	return r;
}

/* there is no real root of a negative value: the result is zero */

const lws_fx_t *
lws_fx_sqrt(lws_fx_t *r, const lws_fx_t *a)
{
	uint64_t t, q = 0, b = 1ull << 62, v;

	if (lws_neg(a)) {
		r->whole = 0;
		r->frac = 0;

		return r;
	}

	v = ((uint64_t)a->whole << 32) +
	    (((uint64_t)a->frac << 32) / LWS_FX_FRACTION_MSD);

	while (b > 0x40) {
		t = q + b;
		if (v >= t) {
			v -= t;
			q = t + b;
		}
		v <<= 1;
		b >>= 1;
	}

	r->whole = (int32_t)(q >> 48);
	r->frac = (int32_t)((((q >> 16) & 0xffffffff) *
					LWS_FX_FRACTION_MSD) >> 32);

	return r;
}

/*
 * Fixed-point trigonometry, in the same pure-int64 style as the operators
 * above: usable on targets with no FPU, and with results that are identical
 * on every platform.  Internally, values are handled in signed 1e-8-scaled
 * units (the same scale as lws_fx_t's fraction) using only int64 add, sub,
 * mul, div and remainder.
 *
 * Accuracy is a few units of the fraction (ie, around 1e-8) for sin, cos and
 * atan2 on arguments of modest size, degrading slowly for very large angle
 * magnitudes because of the integer range reduction.  tan is computed from
 * the sin and cos and has correspondingly reduced accuracy near its poles,
 * where the result is clamped to the largest representable lws_fx_t.
 */

/* 2π, π, π/2 and π/4 in 1e-8 fractional units, rounded to nearest */

/*
 * sin() on |x| <= ~π/2, via the nested odd Taylor form through x^15 / 15!,
 * giving a truncation error below 1e-11 over the whole input range.
 *
 * sin(x) = x(1 - m/6(1 - m/20(1 - m/42(1 - m/72(1 - m/110(1 - m/156(1 -
 *							       m/210))))))
 *
 * where m = x^2 and the denominators are (2n)(2n+1).
 */

static int64_t
fx_sin_core(int64_t x)
{
	int64_t m = (x * x) / 100000000, a;

	/* each line is a = 1e8·(1 - M·A/d), with m and a at 1e8 scale and
	 * rounding divisions to keep the accumulated error to a few units */

	a = 100000000 - m / 210;
	a = 100000000 - (m * a + 7800000000ll) / 15600000000ll;
	a = 100000000 - (m * a + 5500000000ll) / 11000000000ll;
	a = 100000000 - (m * a + 3600000000ll) / 7200000000ll;
	a = 100000000 - (m * a + 2100000000ll) / 4200000000ll;
	a = 100000000 - (m * a + 1000000000ll) / 2000000000ll;
	a = 100000000 - (m * a + 300000000ll) / 600000000ll;

	return (x * a + 50000000) / 100000000;
}

/* signed 1e8-scaled value of a, independent of which of the equivalent
 * { whole, frac } sign conventions a uses */

static int64_t
fx_to_1e8(const lws_fx_t *a)
{
	return (int64_t)a->whole * 100000000 + a->frac;
}

/* set r to the normalized form of signed 1e8-scaled v */

static void
fx_from_1e8(lws_fx_t *r, int64_t v)
{
	r->whole = (int32_t)(v / 100000000);
	r->frac = (int32_t)(v % 100000000);
}

/* sin() for any angle in 1e8-scaled radians, returns sin(x)·1e8 */

static int64_t
fx_sin_1e8(int64_t x)
{
	int64_t res;

	x %= 628318531;			/* 2π -> (-2π, 2π) */
	if (x >= 314159266)		/* π */
		x -= 628318531;
	else
		if (x <= -314159267)
			x += 628318531;

	/* reflect into |x| <= π/2 + a fraction */

	if (x > 157079633)		/* π/2 */
		x = 314159265 - x;
	else
		if (x < -157079633)
			x = -314159265 - x;

	res = fx_sin_core(x);
	if (res > 100000000)
		res = 100000000;
	if (res < -100000000)
		res = -100000000;

	return res;
}

const lws_fx_t *
lws_fx_sin(lws_fx_t *r, const lws_fx_t *a)
{
	fx_from_1e8(r, fx_sin_1e8(fx_to_1e8(a)));

	return r;
}

const lws_fx_t *
lws_fx_cos(lws_fx_t *r, const lws_fx_t *a)
{
	/* cos(x) = sin(x + π/2) */

	fx_from_1e8(r, fx_sin_1e8(fx_to_1e8(a) + 157079633));

	return r;
}

const lws_fx_t *
lws_fx_tan(lws_fx_t *r, const lws_fx_t *a)
{
	int64_t s = fx_sin_1e8(fx_to_1e8(a));
	int64_t c = fx_sin_1e8(fx_to_1e8(a) + 157079633);
	int64_t res;

	/*
	 * Only exact multiples of π/2 in the 1e8 representation can produce
	 * c == 0; clamp the result to the largest representable magnitude.
	 */

	if (!c)
		res = s > 0 ? 214748364700000000ll : -214748364700000000ll;
	else {
		res = (s * 100000000ll) / c;
		if (res > 214748364700000000ll)
			res = 214748364700000000ll;
		if (res < -214748364700000000ll)
			res = -214748364700000000ll;
	}

	fx_from_1e8(r, res);

	return r;
}

/*
 * atan() on |z| <= tan(π/8) by odd Taylor through z^13 / 13 (truncation
 * error below 2e-7 radians).
 */

static int64_t
fx_atan_core(int64_t z)
{
	int64_t m = (z * z) / 100000000, c;

	c = 100000000ll / 13;
	c = -100000000ll / 11 + (m * c) / 100000000ll;
	c = 100000000ll / 9 + (m * c) / 100000000ll;
	c = -100000000ll / 7 + (m * c) / 100000000ll;
	c = 100000000ll / 5 + (m * c) / 100000000ll;
	c = -100000000ll / 3 + (m * c) / 100000000ll;
	c = 100000000ll + (m * c) / 100000000ll;

	return (z * c) / 100000000ll;
}

const lws_fx_t *
lws_fx_atan2(lws_fx_t *r, const lws_fx_t *y, const lws_fx_t *x)
{
	int64_t ax = fx_to_1e8(x), ay = fx_to_1e8(y);
	char swap = 0;
	int64_t u, a;

	if (ax < 0)
		ax = -ax;
	if (ay < 0)
		ay = -ay;

	if (!ax && !ay) {
		fx_from_1e8(r, 0);	/* undefined, return 0 */
		return r;
	}

	/* only the ratio matters, so prescale into a safe range */

	while (ax > 90000000000ll) {
		ax >>= 8;
		ay >>= 8;
	}

	if (ay > ax) {
		int64_t t = ax;
		ax = ay;
		ay = t;
		swap = 1;
	}

	u = (ay * 100000000ll) / ax;			/* [0, 1e8] */

	if (u > 41421356)		/* > tan(π/8) */
		/* atan(u) = π/4 + atan((u - 1) / (1 + u)) */
		a = 78539816ll + fx_atan_core(
			((u - 100000000ll) * 100000000ll) /
						 (100000000ll + u));
	else
		a = fx_atan_core(u);

	if (swap)
		a = 157079633ll - a;			/* [0, π/2] */

	if (fx_to_1e8(x) < 0)
		a = fx_to_1e8(y) < 0 ? a - 314159265ll
				     : 314159265ll - a;
	else
		if (fx_to_1e8(y) < 0)
			a = -a;

	fx_from_1e8(r, a);

	return r;
}

/* returns < 0 if a < b, >0 if a > b, or 0 if exactly equal */

int
lws_fx_comp(const lws_fx_t *a, const lws_fx_t *b)
{
	if (a->whole < b->whole)
		return -1;
	if (a->whole > b->whole)
                return 1;

	if (a->frac < b->frac)
		return -1;

	if (a->frac > b->frac)
		return 1;

	return 0;
}

int
lws_fx_roundup(const lws_fx_t *a)
{
	/*
	 * The arithmetic saturates whole at +/-INT32_MAX, so a saturated
	 * value with any frac must stay saturated rather than overflow
	 */

	if (!a->frac)
		return a->whole;

	if (lws_neg(a))
		return a->whole <= -INT32_MAX ? -INT32_MAX : a->whole - 1;

	return a->whole == INT32_MAX ? INT32_MAX : a->whole + 1;
}

LWS_VISIBLE LWS_EXTERN int
lws_fx_rounddown(const lws_fx_t *a)
{
	return a->whole;
}

LWS_VISIBLE LWS_EXTERN const char *
lws_fx_string(const lws_fx_t *a, char *buf, size_t size)
{
	int n, m = 7;

	if (lws_neg(a))
		n = lws_snprintf(buf, size - 1, "-%d.%08d",
				 (int)(a->whole < 0 ? -a->whole : a->whole),
				 (int)(a->frac < 0 ? -a->frac : a->frac));
	else
		n = lws_snprintf(buf, size - 1, "%d.%08d", (int)a->whole,
				 (int)a->frac);

	while (m-- && buf[n - 1] == '0')
		n--;

	buf[n] = '\0';

	return buf;
}

/*
 * Convert a fixed number of ASCII decimal digits to an unsigned value.  The
 * tokenizer has already established the characters are all '0' - '9' and the
 * length matches the expected field width, so this cannot overflow.
 */
static unsigned int
iso8601_dec(const char *t, size_t len)
{
	unsigned int v = 0;

	while (len--)
		v = (v * 10u) + (unsigned int)(*t++ - '0');

	return v;
}

/*
 * Require a bounded region to consist of exactly three fixed-width integer
 * fields separated by single, identical separators:
 *
 *   date:  dddd-dd-dd   (first field width 4, separator '-')
 *   time:  dd:dd:dd     (first field width 2, separator ':')
 *
 * Returns 0 if the region matches that shape exactly, else nonzero.
 */
static int
iso8601_triplet(const char *s, size_t len, char sep, int w0, unsigned int *v)
{
	lws_tokenize_t ts;
	int stage;

	lws_tokenize_init(&ts, s, 0);
	ts.len = len;

	for (stage = 0; stage < 5; stage++) {
		ts.e = (int8_t)lws_tokenize(&ts);

		if (!(stage & 1)) {
			/* expecting a zero-padded integer field */
			int w = stage ? 2 : w0;

			if (ts.e != LWS_TOKZE_INTEGER ||
			    ts.token_len != (size_t)w)
				return 1;
			v[stage >> 1] = iso8601_dec(ts.token, ts.token_len);
			continue;
		}

		/* expecting a single copy of the separator */
		if (ts.e != LWS_TOKZE_DELIMITER || ts.token_len != 1 ||
		    ts.token[0] != sep)
			return 1;
	}

	/* the region must end cleanly after the third field */

	return lws_tokenize(&ts) != LWS_TOKZE_ENDED;
}

/*
 * Returns 0 if all len characters at t are ASCII decimal digits.
 */
static int
iso8601_alldigits(const char *t, size_t len)
{
	while (len--) {
		if (*t < '0' || *t > '9')
			return 1;
		t++;
	}

	return 0;
}

/*
 * Validate the shape of anything trailing the seconds, ie, an optional
 * fraction, then an optional zone indicator:
 *
 *   [ "." d+ ] [ ( "Z" | "z" | ("+" | "-") dd [ ":" dd ] ) ]
 *
 * These are validated but otherwise ignored; as has always been the case
 * the time itself is interpreted as UTC.  Returns 0 if the trailing part is
 * wellformed or absent, else nonzero.
 */
static int
iso8601_suffix(const char *s, size_t len)
{
	/* where we are in the optional trailing [fraction][zone] sequence */
	enum { SUF_TZ, SUF_DIGITS, SUF_MM_OPT, SUF_DONE } st = SUF_TZ;
	lws_tokenize_t ts;
	int seen_frac = 0;

	lws_tokenize_init(&ts, s, 0);
	ts.len = len;

	do {
		ts.e = (int8_t)lws_tokenize(&ts);

		switch (st) {
		case SUF_TZ:
			if (ts.e == LWS_TOKZE_ENDED)
				return 0;
			if (!seen_frac && ts.e == LWS_TOKZE_DELIMITER &&
			    ts.token_len == 1 && ts.token[0] == '.') {
				seen_frac = 1;
				st = SUF_DIGITS;
				break;
			}
			if (ts.e == LWS_TOKZE_TOKEN && ts.token_len == 1 &&
			    (ts.token[0] == 'Z' || ts.token[0] == 'z')) {
				st = SUF_DONE;
				break;
			}
			if (ts.e == LWS_TOKZE_DELIMITER && ts.token_len == 1 &&
			    (ts.token[0] == '+' || ts.token[0] == '-')) {
				if ((int8_t)lws_tokenize(&ts) !=
							LWS_TOKZE_INTEGER ||
				    ts.token_len != 2)
					return 1;
				st = SUF_MM_OPT;
				break;
			}
			return 1;

		case SUF_DIGITS:
			/*
			 * The fraction digits... since 'Z' is part of the
			 * tokenizer's token charset, a zone 'Z' directly
			 * behind the digits arrives glommed onto them as a
			 * single TOKEN, eg ".123Z" -> "123Z"
			 */
			if (ts.e == LWS_TOKZE_INTEGER) {
				st = SUF_TZ;
				break;
			}
			if (ts.e == LWS_TOKZE_TOKEN && ts.token_len > 1 &&
			    (ts.token[ts.token_len - 1] == 'Z' ||
			     ts.token[ts.token_len - 1] == 'z') &&
			    !iso8601_alldigits(ts.token, ts.token_len - 1)) {
				st = SUF_DONE;
				break;
			}
			return 1;

		case SUF_MM_OPT:
			if (ts.e == LWS_TOKZE_ENDED)
				return 0;
			if (ts.e == LWS_TOKZE_DELIMITER && ts.token_len == 1 &&
			    ts.token[0] == ':') {
				if ((int8_t)lws_tokenize(&ts) !=
							LWS_TOKZE_INTEGER ||
				    ts.token_len != 2)
					return 1;
				st = SUF_DONE;
				break;
			}
			return 1;

		case SUF_DONE:
			return ts.e != LWS_TOKZE_ENDED;
		}
	} while (1);
}

lws_usec_t
lws_parse_iso8601(const char *ads)
{
	unsigned int v[3] = { 0, 0, 0 };
	struct tm tm;
	size_t slen;

	if (!ads)
		return 0;

	slen = strlen(ads);

	memset(&tm, 0, sizeof(tm));

	/* the date is a fixed-width YYYY-MM-DD at the start */

	if (slen < 10 || iso8601_triplet(ads, 10, '-', 4, v))
		return 0;

	if (v[1] < 1 || v[1] > 12 || v[2] < 1 || v[2] > 31)
		return 0;

	tm.tm_year = (int)v[0] - 1900;
	tm.tm_mon  = (int)v[1] - 1;
	tm.tm_mday = (int)v[2];

	/* an optional complete HH:MM:SS may follow behind 'T', 't' or ' ' */

	if (slen > 10) {
		size_t tl = slen - 11 > 8 ? 8 : slen - 11;

		if ((ads[10] != 'T' && ads[10] != 't' && ads[10] != ' ') ||
		    iso8601_triplet(ads + 11, tl, ':', 2, v) ||
		    v[0] > 23 || v[1] > 59 || v[2] > 59)
			return 0;

		tm.tm_hour = (int)v[0];
		tm.tm_min  = (int)v[1];
		tm.tm_sec  = (int)v[2];

		/* any trailing fraction / zone indicator must be wellformed */

		if (slen > 19 && iso8601_suffix(ads + 19, slen - 19))
			return 0;
	}

#if defined(LWS_HAVE_TIMEGM)
	return (lws_usec_t)timegm(&tm);
#else
	return (lws_usec_t)mktime(&tm); /* flawed but better than nothing */
#endif
}
