/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2026 Andy Green <andy@warmcat.com>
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
 * Pure key-value bank image handling, see private-kv-image.h
 */

#include <string.h>
#include "private-kv-image.h"

uint32_t
lws_crc32(uint32_t crc, const void *buf, size_t len);

#define REC_HDR 4

static uint32_t
image_crc(uint32_t seq, const uint8_t *recs, size_t len)
{
	uint8_t s[4] = { (uint8_t)seq, (uint8_t)(seq >> 8),
			 (uint8_t)(seq >> 16), (uint8_t)(seq >> 24) };

	return lws_crc32(lws_crc32(0, s, sizeof(s)), recs, len);
}

int
lws_kv_image_valid(const uint8_t *bank, size_t bank_size, uint32_t *seq)
{
	lws_kv_hdr_t h;

	if (!bank || bank_size < sizeof(h))
		return 0;

	memcpy(&h, bank, sizeof(h));
	if (h.magic != LWS_KV_MAGIC || h.len > bank_size - sizeof(h))
		return 0;
	if (image_crc(h.seq, bank + sizeof(h), h.len) != h.crc)
		return 0;

	if (seq)
		*seq = h.seq;

	return 1;
}

const uint8_t *
lws_kv_image_current(const uint8_t *a, const uint8_t *b, size_t bank_size)
{
	uint32_t sa, sb;
	int va = lws_kv_image_valid(a, bank_size, &sa),
	    vb = lws_kv_image_valid(b, bank_size, &sb);

	if (va && vb)
		/* seq may have wrapped: the later one is ahead by < 2^31 */
		return (int32_t)(sb - sa) > 0 ? b : a;

	return va ? a : (vb ? b : NULL);
}

/*
 * Walk the records of a valid image: returns the next record at or after *pos
 * or NULL at the end, or if a record runs past the image (can't happen if the
 * crc matched what we wrote, but it costs nothing to check)
 */

static const uint8_t *
rec_next(const uint8_t *recs, size_t len, size_t *pos, size_t *rlen)
{
	const uint8_t *r = recs + *pos;
	size_t l;

	if (*pos + REC_HDR > len)
		return NULL;

	l = REC_HDR + (size_t)r[0] + (size_t)r[1] +
	    ((size_t)r[2] | ((size_t)r[3] << 8));
	if (*pos + l > len)
		return NULL;

	*rlen = l;
	*pos += l;

	return r;
}

static int
rec_is(const uint8_t *r, const char *ns, size_t nsl, const char *key,
       size_t kl)
{
	return r[0] == nsl && r[1] == kl &&
	       !memcmp(r + REC_HDR, ns, nsl) &&
	       !memcmp(r + REC_HDR + nsl, key, kl);
}

const uint8_t *
lws_kv_image_find(const uint8_t *bank, const char *ns, const char *key,
		  size_t *vlen)
{
	size_t nsl = strlen(ns), kl = strlen(key), pos = 0, rl;
	const uint8_t *recs = bank + sizeof(lws_kv_hdr_t), *r;
	lws_kv_hdr_t h;

	memcpy(&h, bank, sizeof(h));

	while ((r = rec_next(recs, h.len, &pos, &rl)))
		if (rec_is(r, ns, nsl, key, kl)) {
			*vlen = rl - REC_HDR - nsl - kl;
			return r + REC_HDR + nsl + kl;
		}

	return NULL;
}

int
lws_kv_image_rebuild(uint8_t *out, size_t bank_size, const uint8_t *cur,
		     const char *ns, const char *key, const void *val,
		     size_t vlen)
{
	size_t nsl = strlen(ns), kl = strlen(key), o = sizeof(lws_kv_hdr_t),
	       pos = 0, rl, ol = 0;
	const uint8_t *r, *old = NULL;
	lws_kv_hdr_t h, nh;

	if (!nsl || nsl > 255 || !kl || kl > 255 || vlen > 0xffff)
		return LWS_KV_INVAL;

	if (cur) {
		memcpy(&h, cur, sizeof(h));
		old = lws_kv_image_find(cur, ns, key, &ol);
	} else
		memset(&h, 0, sizeof(h));

	/* spare the flash an erase if nothing would change */

	if (val ? (old && ol == vlen && !memcmp(old, val, vlen)) : !old)
		return LWS_KV_UNCHANGED;

	memset(out, 0xff, bank_size);

	/* carry over everything else */

	if (cur)
		while ((r = rec_next(cur + sizeof(h), h.len, &pos, &rl))) {
			if (rec_is(r, ns, nsl, key, kl))
				continue;
			if (o + rl > bank_size)
				return LWS_KV_NOSPACE;
			memcpy(out + o, r, rl);
			o += rl;
		}

	if (val) {
		if (o + REC_HDR + nsl + kl + vlen > bank_size)
			return LWS_KV_NOSPACE;
		out[o++] = (uint8_t)nsl;
		out[o++] = (uint8_t)kl;
		out[o++] = (uint8_t)vlen;
		out[o++] = (uint8_t)(vlen >> 8);
		memcpy(out + o, ns, nsl);
		o += nsl;
		memcpy(out + o, key, kl);
		o += kl;
		if (vlen)
			memcpy(out + o, val, vlen);
		o += vlen;
	}

	nh.magic = LWS_KV_MAGIC;
	nh.seq = h.seq + 1;
	nh.len = (uint32_t)(o - sizeof(nh));
	nh.crc = image_crc(nh.seq, out + sizeof(nh), nh.len);
	memcpy(out, &nh, sizeof(nh));

	return LWS_KV_REBUILT;
}
