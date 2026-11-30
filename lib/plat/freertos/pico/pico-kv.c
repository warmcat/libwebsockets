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
 * Key-value store in two flash banks, the halves of the "lws-kv" partition
 * (id LWS_PICO_KV_PART_ID) in the partition table, the pico-sdk counterpart of
 * ESP-IDF's NVS for lws' purposes: wifi credentials, lws_settings,
 * lws_plat_write_file() etc.  See private-kv-image.h for the format.
 *
 * The partition must be a multiple of two flash sectors; each bank is half of
 * it, and a write needs a heap buffer the size of a bank, so keep it small:
 * 8KiB gives 4KiB banks.
 *
 * Reads are straight from the untranslated XIP window (the plain one shows
 * the booted A/B partition at XIP_BASE).  Writes rebuild the whole image in a
 * heap buffer, then erase and program the bank that isn't current, inside
 * flash_safe_execute(), so nothing may run from, or touch, flash or PSRAM
 * (also on the QMI) meanwhile.  With FreeRTOS on one core and the other core
 * doing its own thing, pico_flash can't arrange that for the other core: the
 * application must, eg, by PICO_FLASH_ASSUME_CORE1_SAFE with core 1 running
 * from SRAM, or its own get_flash_safety_helper().
 *
 * Writes cost a sector erase (tens of ms, interrupts off): they're meant for
 * settings, not logging.
 */

#include "private-lib-core.h"
#include "private-kv-image.h"
#include "private-pico-part.h"

#include <hardware/flash.h>
#include <pico/flash.h>
#include <pico/mutex.h>

auto_init_mutex(lws_pico_kv_mutex);

/* where the kv partition is, found on first use, under the mutex */
static uint32_t kv_ofs, kv_bank_size;
static char kv_state; /* 0 = not looked yet, 1 = ok, 2 = unusable */

static int
kv_locate(void)
{
	lws_pico_part_t p;

	if (kv_state)
		return kv_state == 1 ? 0 : -1;

	kv_state = 2;
	if (lws_pico_part_by_id(LWS_PICO_KV_PART_ID, &p)) {
		lwsl_err("%s: no lws-kv partition (id 0x%llx) in the "
			 "partition table\n", __func__,
			 (unsigned long long)LWS_PICO_KV_PART_ID);
		return -1;
	}
	if (!p.len || p.len % (2 * FLASH_SECTOR_SIZE)) {
		lwsl_err("%s: lws-kv partition size %u isn't a multiple of "
			 "two sectors\n", __func__, (unsigned int)p.len);
		return -1;
	}

	kv_ofs = p.ofs;
	kv_bank_size = p.len / 2;
	kv_state = 1;

	return 0;
}

static const uint8_t *
bank(int n)
{
	return lws_pico_flash_ptr(kv_ofs + ((unsigned int)n * kv_bank_size));
}

static const uint8_t *
current(void)
{
	return lws_kv_image_current(bank(0), bank(1), kv_bank_size);
}

typedef struct {
	uint32_t	ofs;
	const uint8_t	*img;
} kv_prog_t;

static void
kv_prog(void *param)
{
	kv_prog_t *p = (kv_prog_t *)param;

	flash_range_erase(p->ofs, kv_bank_size);
	flash_range_program(p->ofs, p->img, kv_bank_size);
}

static int
kv_write(const char *ns, const char *key, const void *val, size_t len)
{
	const uint8_t *c;
	uint8_t *img = NULL;
	kv_prog_t p;
	int n = -1;

	mutex_enter_blocking(&lws_pico_kv_mutex);

	if (kv_locate())
		goto bail;

	img = lws_malloc(kv_bank_size, __func__);
	if (!img)
		goto bail;

	c = current();
	n = lws_kv_image_rebuild(img, kv_bank_size, c, ns, key, val, len);
	switch (n) {
	case LWS_KV_REBUILT:
		p.ofs = kv_ofs + (c == bank(0) ? kv_bank_size : 0);
		p.img = img;
		n = flash_safe_execute(kv_prog, &p, 1000);
		if (n != PICO_OK) {
			lwsl_err("%s: flash_safe_execute %d\n", __func__, n);
			n = -1;
			break;
		}
		n = current() == lws_pico_flash_ptr(p.ofs) ? 0 : -1;
		if (n)
			lwsl_err("%s: verify failed\n", __func__);
		break;
	case LWS_KV_UNCHANGED:
		n = 0;
		break;
	case LWS_KV_NOSPACE:
		lwsl_err("%s: %s/%s won't fit\n", __func__, ns, key);
		n = -1;
		break;
	default:
		n = -1;
		break;
	}

bail:
	mutex_exit(&lws_pico_kv_mutex);
	lws_free(img);

	return n;
}

int
lws_plat_kv_get(const char *ns, const char *key, void *dest, size_t *len)
{
	const uint8_t *c, *v = NULL;
	size_t vl = 0;
	int n = 1;

	if (!*ns || !*key)
		return -1;

	mutex_enter_blocking(&lws_pico_kv_mutex);

	if (kv_locate()) {
		mutex_exit(&lws_pico_kv_mutex);
		return -1;
	}

	c = current();
	if (c)
		v = lws_kv_image_find(c, ns, key, &vl);
	if (v) {
		n = 0;
		if (dest) {
			if (vl > *len)
				n = -1;
			else
				memcpy(dest, v, vl);
		}
		*len = vl;
	}

	mutex_exit(&lws_pico_kv_mutex);

	return n;
}

int
lws_plat_kv_set(const char *ns, const char *key, const void *src, size_t len)
{
	if (!src)
		return -1;

	return kv_write(ns, key, src, len);
}

int
lws_plat_kv_delete(const char *ns, const char *key)
{
	return kv_write(ns, key, NULL, 0);
}
