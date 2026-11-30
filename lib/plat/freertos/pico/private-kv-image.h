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
 * A small key-value store image, one flash bank's worth, kept as a whole:
 *
 *   [ lws_kv_hdr_t ][ rec ][ rec ] ... [ 0xff padding to the bank size ]
 *
 *   rec: u8 nslen, u8 keylen, u16 vlen (LE), ns, key, value (no NULs, no pad)
 *
 * The crc covers the seq and the records, so a bank that was only partly
 * programmed when the power went is seen as invalid, and the other bank, with
 * the previous image, is used.  Writes build a whole new image into the bank
 * that isn't current, with seq + 1.
 *
 * This part is pure: no flash or OS, so it can be tested on a PC.
 */

#if !defined(__LWS_PRIVATE_KV_IMAGE_H__)
#define __LWS_PRIVATE_KV_IMAGE_H__

#include <stddef.h>
#include <stdint.h>

#define LWS_KV_MAGIC		0x3156574cu /* "LWV1" */

typedef struct lws_kv_hdr {
	uint32_t		magic;
	uint32_t		seq;
	uint32_t		len;	/* bytes of records after the header */
	uint32_t		crc;	/* lws_crc32 over seq, then the records */
} lws_kv_hdr_t;

/* nonzero if bank holds a complete image; *seq is then its sequence */
int
lws_kv_image_valid(const uint8_t *bank, size_t bank_size, uint32_t *seq);

/*
 * Of two banks, the one holding the latest valid image, or NULL if neither
 * is valid (eg, erased flash)
 */
const uint8_t *
lws_kv_image_current(const uint8_t *a, const uint8_t *b, size_t bank_size);

/* the value of ns / key in a valid image, or NULL; *vlen is set if found */
const uint8_t *
lws_kv_image_find(const uint8_t *bank, const char *ns, const char *key,
		  size_t *vlen);

#define LWS_KV_REBUILT		0	/* out holds the new image */
#define LWS_KV_UNCHANGED	1	/* same value / nothing to delete */
#define LWS_KV_NOSPACE		-1	/* won't fit in a bank */
#define LWS_KV_INVAL		-2	/* ns or key empty or too long */

/*
 * Build in out (bank_size, filled with 0xff past the image) the image cur
 * would become after setting ns / key to val, or deleting it if val is NULL.
 * cur may be NULL for an empty store.  The new image has seq cur's seq + 1.
 */
int
lws_kv_image_rebuild(uint8_t *out, size_t bank_size, const uint8_t *cur,
		     const char *ns, const char *key, const void *val,
		     size_t vlen);

#endif
