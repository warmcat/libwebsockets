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
 * RP2350 flash partition table lookups, via the bootrom.
 *
 * The bootrom maps the partition it booted at XIP_BASE (address translation),
 * so the plain XIP window shows the running image, not raw flash.  Partitions
 * are found by their storage offset, and read through the untranslated
 * XIP_NOCACHE_NOALLOC_NOTRANSLATE_BASE window.  flash_range_erase() and
 * flash_range_program() take storage offsets, as found here.
 */

#if !defined(__LWS_PRIVATE_PICO_PART_H__)
#define __LWS_PRIVATE_PICO_PART_H__

#include <stdint.h>

/* the id the partition table gives the lws kv store partition: "lws-kv" */
#if !defined(LWS_PICO_KV_PART_ID)
#define LWS_PICO_KV_PART_ID		0x00006c77732d6b76ull
#endif

typedef struct lws_pico_part {
	uint32_t	ofs;	/* storage offset in flash */
	uint32_t	len;	/* bytes */
	uint32_t	flags;	/* PICOBIN_PARTITION_FLAGS_ ... */
	int		index;	/* in the partition table */
} lws_pico_part_t;

/* raw, untranslated and uncached view of flash storage offset ofs */
#define lws_pico_flash_ptr(ofs) \
	((const uint8_t *)(XIP_NOCACHE_NOALLOC_NOTRANSLATE_BASE + (ofs)))

/*
 * 0 and *p filled if found, nonzero if no partition table, or no such
 * partition
 */
int
lws_pico_part_by_id(uint64_t id, lws_pico_part_t *p);

int
lws_pico_part_by_index(int index, lws_pico_part_t *p);

/* the partition this image was booted from */
int
lws_pico_part_running(lws_pico_part_t *p);

/* the other half of the A/B pair this image was booted from */
int
lws_pico_part_ota_target(lws_pico_part_t *p);

#endif
