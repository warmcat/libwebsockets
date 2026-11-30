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
 * RP2350 partition table lookups, see private-pico-part.h
 */

#include "private-lib-core.h"
#include "private-pico-part.h"

#include <hardware/flash.h>
#include <pico/bootrom.h>
#include <boot/picobin.h>

/* the bootrom's documented minimum for load_partition_table() */
#define PT_WORKAREA_SIZE	3264

#define PT_FLAGS		(PT_INFO_PARTITION_LOCATION_AND_FLAGS | \
				 PT_INFO_PARTITION_ID)

/*
 * A normal boot leaves the partition table loaded, but eg, a watchdog or RAM
 * boot may not have
 */

static int
pt_load(void)
{
	static char loaded;
	uint8_t *wa;
	int n;

	if (loaded)
		return 0;

	wa = lws_malloc(PT_WORKAREA_SIZE, __func__); /* word-aligned */
	if (!wa)
		return -1;

	n = rom_load_partition_table(wa, PT_WORKAREA_SIZE, false);
	lws_free(wa);
	if (n) {
		lwsl_err("%s: load_partition_table %d\n", __func__, n);
		return -1;
	}

	loaded = 1;

	return 0;
}

/*
 * Walk the table looking for a partition by id (want_index < 0) or by index.
 * 0 and *p filled if found.
 */

static int
pt_find(uint64_t want_id, int want_index, lws_pico_part_t *p)
{
	uint32_t buf[(PARTITION_TABLE_MAX_PARTITIONS * 4) + 1], loc, fl;
	int n, i = 1, index = 0;
	uint64_t id;

	if (pt_load())
		return -1;

	n = rom_get_partition_table_info(buf, LWS_ARRAY_SIZE(buf), PT_FLAGS);
	if (n <= 0 || buf[0] != PT_FLAGS)
		return -1;

	while (i + 2 <= n) {
		loc = buf[i++];
		fl = buf[i++];
		id = 0;
		if (fl & PICOBIN_PARTITION_FLAGS_HAS_ID_BITS) {
			if (i + 2 > n)
				break;
			id = buf[i] | ((uint64_t)buf[i + 1] << 32);
			i += 2;
		}

		if (want_index < 0 ?
			((fl & PICOBIN_PARTITION_FLAGS_HAS_ID_BITS) &&
			 id == want_id) : index == want_index) {
			uint32_t first = (loc &
				PICOBIN_PARTITION_LOCATION_FIRST_SECTOR_BITS) >>
				PICOBIN_PARTITION_LOCATION_FIRST_SECTOR_LSB,
				last = (loc &
				PICOBIN_PARTITION_LOCATION_LAST_SECTOR_BITS) >>
				PICOBIN_PARTITION_LOCATION_LAST_SECTOR_LSB;

			if (last < first)
				return -1;

			p->ofs = first * FLASH_SECTOR_SIZE;
			p->len = (last + 1 - first) * FLASH_SECTOR_SIZE;
			p->flags = fl;
			p->index = index;

			return 0;
		}
		index++;
	}

	return 1;
}

int
lws_pico_part_by_id(uint64_t id, lws_pico_part_t *p)
{
	return pt_find(id, -1, p);
}

int
lws_pico_part_by_index(int index, lws_pico_part_t *p)
{
	if (index < 0)
		return -1;

	return pt_find(0, index, p);
}

int
lws_pico_part_running(lws_pico_part_t *p)
{
	boot_info_t bi;

	if (!rom_get_boot_info(&bi) || bi.partition < 0)
		return -1;

	return lws_pico_part_by_index(bi.partition, p);
}

int
lws_pico_part_ota_target(lws_pico_part_t *p)
{
	lws_pico_part_t r;
	int other;

	if (lws_pico_part_running(&r))
		return -1;

	if (((r.flags & PICOBIN_PARTITION_FLAGS_LINK_TYPE_BITS) >>
				PICOBIN_PARTITION_FLAGS_LINK_TYPE_LSB) ==
				PICOBIN_PARTITION_FLAGS_LINK_TYPE_A_PARTITION)
		/* we are the B partition, it points to its A */
		other = (int)((r.flags &
				PICOBIN_PARTITION_FLAGS_LINK_VALUE_BITS) >>
				PICOBIN_PARTITION_FLAGS_LINK_VALUE_LSB);
	else
		/* we are an A partition, if we have a B */
		other = rom_get_b_partition((uint)r.index);

	if (other < 0 || other == r.index)
		return -1;

	return lws_pico_part_by_index(other, p);
}
