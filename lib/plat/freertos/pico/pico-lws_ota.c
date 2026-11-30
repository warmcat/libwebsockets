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
 * lws_ota platform implementation for the RP2350 bootrom's A/B partitions
 *
 * The partition table has an A/B pair of image partitions.  The update is
 * written into the half we didn't boot from, and we reboot into it with a
 * bootrom "flash update" boot (lws_pico_reboot() knows to do that).
 *
 * OTA images are built "try before you buy" (TBYB, PICO_CRT0_IMAGE_TYPE_TBYB):
 * the bootrom only boots one by a flash update boot, and starts the watchdog
 * for it.  Until the image reports itself good, via the ota_report_current()
 * op, any reset boots the old image again.  The bootrom's watchdog is ~16s at
 * most, too short to get on the network and check in; at lws_plat_init() we
 * take it over, and feed it until LWS_PICO_OTA_TRIAL_SECS after boot.  If the
 * image wasn't reported good by then, or it hangs, it's reset and the old
 * image boots.  Reporting good does the bootrom's explicit buy, after which
 * the new image is the one that boots normally.
 *
 * The image's first sector is held back until the rest is written, and the
 * target's first sector is erased at the start, so an interrupted update can
 * never look like a bootable image.
 *
 * As on esp32, the platform OTA work runs in its own task, created in
 * ota_start() and ending after doing ABORT or FINALIZE.  Async completions
 * are passed back to the main code by lws_cancel_service().  The task uses
 * the lws_ota_t until it ends.  lws doesn't free it before taking the ABORT
 * or FINALIZE completion, except when it is destroyed from outside (eg,
 * context destroy): then it calls lws_plat_ota_detach(), which waits for the
 * task to end.
 */

#include "private-lib-core.h"
#include "private-pico-part.h"

#include <hardware/flash.h>
#include <hardware/watchdog.h>
#include <pico/bootrom.h>
#include <boot/picobin.h>
#include <pico/flash.h>

/* how long a trial boot has to report itself good, from lws_plat_init() */
#if !defined(LWS_PICO_OTA_TRIAL_SECS)
#define LWS_PICO_OTA_TRIAL_SECS		300
#endif

/* the watchdog period while we feed it in the trial */
#define TRIAL_WDT_MS			8000

/* the bootrom wants this much scratch for explicit_buy and pick_ab */
#define BOOTROM_WORKAREA		4096

/* where lws_plat_kv keeps our notes, the same keys as esp32 */
#define OTA_KV_NS			"lws-ota"

typedef struct {
	lws_ota_t			*g;

	TaskHandle_t			th;
	SemaphoreHandle_t		sem; /* given by the task as it ends */
	lws_pico_part_t			part; /* where the update goes */
	uint8_t				*sec; /* the sector being filled */
	uint8_t				*sec0; /* the image's first, written last */
	uint32_t			sec_ofs; /* image offset of sec */
	uint32_t			fill; /* bytes in sec */
	volatile uint8_t		detached;
	uint8_t				begun; /* buffers and part are valid */
} _lws_ota_process_t;

static _lws_ota_process_t pop;

typedef struct {
	uint32_t			ofs;
	const uint8_t			*data; /* NULL = just erase */
} ota_prog_t;

static void
ota_prog(void *param)
{
	ota_prog_t *p = (ota_prog_t *)param;

	flash_range_erase(p->ofs, FLASH_SECTOR_SIZE);
	if (p->data)
		flash_range_program(p->ofs, p->data, FLASH_SECTOR_SIZE);
}

/* erase, and program if data, one sector at flash storage offset ofs */

static int
ota_sector(uint32_t ofs, const uint8_t *data)
{
	ota_prog_t p;
	int n;

	p.ofs = ofs;
	p.data = data;

	n = flash_safe_execute(ota_prog, &p, 1000);
	if (n != PICO_OK) {
		lwsl_err("%s: flash_safe_execute %d\n", __func__, n);
		return -1;
	}

	if (data && memcmp(lws_pico_flash_ptr(ofs), data, FLASH_SECTOR_SIZE)) {
		lwsl_err("%s: verify failed at 0x%x\n", __func__,
			 (unsigned int)ofs);
		return -1;
	}

	return 0;
}

static void
ota_buffers_free(void)
{
	lws_free_set_NULL(pop.sec);
	lws_free_set_NULL(pop.sec0);
	pop.begun = 0;
}

/* the filled (or last, padded) sector is done with */

static int
ota_sector_out(void)
{
	if (pop.sec_ofs + FLASH_SECTOR_SIZE > pop.part.len) {
		lwsl_err("%s: image overflows partition\n", __func__);
		return -1;
	}

	if (pop.fill < FLASH_SECTOR_SIZE)
		memset(pop.sec + pop.fill, 0xff, FLASH_SECTOR_SIZE - pop.fill);

	if (!pop.sec_ofs)
		/* held back until everything else is written */
		memcpy(pop.sec0, pop.sec, FLASH_SECTOR_SIZE);
	else
		if (ota_sector(pop.part.ofs + pop.sec_ofs, pop.sec))
			return -1;

	pop.sec_ofs += FLASH_SECTOR_SIZE;
	pop.fill = 0;

	return 0;
}

static int
ota_append(const uint8_t *d, size_t len)
{
	while (len) {
		size_t c = FLASH_SECTOR_SIZE - pop.fill;

		if (c > len)
			c = len;
		memcpy(pop.sec + pop.fill, d, c);
		pop.fill += (uint32_t)c;
		d += c;
		len -= c;

		if (pop.fill == FLASH_SECTOR_SIZE && ota_sector_out())
			return -1;
	}

	return 0;
}

static void
ota_task_completed(lws_ota_t *g)
{
	if (pop.detached)
		/* lws is waiting in lws_plat_ota_detach() and wants no
		 * completions now, the task ending is what it waits for */
		return;

	g->async_completed = 1;
	lws_cancel_service(g->cx);
}

static int
ota_start(lws_ota_t *g)
{
	if (lws_pico_part_ota_target(&pop.part)) {
		lwsl_err("%s: no A/B partition to update into, the partition "
			 "table needs a pair, and to boot from one\n", __func__);
		return LWSOTARET_NOSLOT;
	}

	if (g->expected_size > pop.part.len) {
		lwsl_err("%s: image %u bigger than partition %d (%u)\n",
			 __func__, (unsigned int)g->expected_size,
			 pop.part.index, (unsigned int)pop.part.len);
		return LWSOTARET_NOSLOT;
	}

	pop.sec = lws_malloc(FLASH_SECTOR_SIZE, __func__);
	pop.sec0 = lws_malloc(FLASH_SECTOR_SIZE, __func__);
	if (!pop.sec || !pop.sec0) {
		ota_buffers_free();
		return LWSOTARET_FAILED;
	}
	pop.sec_ofs = 0;
	pop.fill = 0;
	pop.begun = 1;

	/*
	 * Whatever was in the target, it must not look like an image while
	 * we fill it.  The rest is erased a sector at a time as the writes
	 * reach it, meanwhile lws fetches the next part.
	 */

	if (ota_sector(pop.part.ofs, NULL)) {
		ota_buffers_free();
		return LWSOTARET_FAILED;
	}

	lwsl_notice("%s: updating partition %d at 0x%x\n", __func__,
		    pop.part.index, (unsigned int)pop.part.ofs);

	return LWSOTARET_OK;
}

static int
ota_finalize(lws_ota_t *g)
{
	char s[24];
	struct timeval tv;

	if (pop.fill && ota_sector_out())
		return LWSOTARET_FAILED;

	if (!pop.sec_ofs) {
		lwsl_err("%s: empty image\n", __func__);
		return LWSOTARET_FAILED;
	}

	/* everything else is in place, now it may look like an image */

	if (ota_sector(pop.part.ofs, pop.sec0))
		return LWSOTARET_FAILED;

	lws_pico_flash_update_ofs = pop.part.ofs;

	/*
	 * Set the latest fw unixtime to the new guy, so we don't try it again
	 * even if it rolls back.  Set the time we updated.
	 */

	lws_snprintf(s, sizeof(s), "%llu", (unsigned long long)g->unixtime);
	lws_plat_kv_set(OTA_KV_NS, "fw_unixtime", s, strlen(s));
	if (!gettimeofday(&tv, NULL)) {
		lws_snprintf(s, sizeof(s), "%llu",
			     (unsigned long long)tv.tv_sec);
		lws_plat_kv_set(OTA_KV_NS, "upd_unixtime", s, strlen(s));
	}

	lwsl_notice("%s: partition %d ready, %u bytes\n", __func__,
		    pop.part.index, (unsigned int)pop.sec_ofs);

	return LWSOTARET_OK;
}

static void
ota_task(void *_g)
{
	lws_ota_t *g = (lws_ota_t *)_g;
	uint32_t no;

	while (1) {

		xTaskNotifyWaitIndexed(0, 0, ULONG_MAX, &no, portMAX_DELAY);

		/* something to do */

		g->async_r = LWSOTARET_ONGOING;

		switch (no) {

		case LWS_OTA_ASYNC_START:
			g->async_r = (lws_ota_ret_t)ota_start(g);
			ota_task_completed(g);
			break;

		case LWS_OTA_ASYNC_WRITE:
			g->async_r = LWSOTARET_FAILED;
			if (pop.begun && !ota_append((const uint8_t *)g->buf,
						     g->buf_len))
				g->async_r = LWSOTARET_OK;

			ota_task_completed(g);
			break;

		case LWS_OTA_ASYNC_ABORT:
		case LWS_OTA_ASYNC_FINALIZE:

			/*
			 * An aborted update leaves the target's first sector
			 * erased, so there is nothing more to undo
			 */
			g->async_r = LWSOTARET_OK;
			if (no == LWS_OTA_ASYNC_FINALIZE)
				g->async_r = pop.begun ?
					(lws_ota_ret_t)ota_finalize(g) :
					LWSOTARET_FAILED;

			ota_buffers_free();

			/*
			 * Once lws sees this completion, it may free g at
			 * any time: we must not touch g after it
			 */
			ota_task_completed(g);

			/* if lws_plat_ota_detach() is waiting, it can go on */
			xSemaphoreGive(pop.sem);
			vTaskDelete(NULL);

			return;
		}
	}
}

/*
 * lws only queues an op when none is in flight, and nothing after ABORT or
 * FINALIZE, so the task is alive and waiting whenever this is called
 */

void
lws_plat_ota_queue(lws_ota_t *g, lws_ota_async_t a)
{
	if (!pop.th || pop.g != g) {
		lwsl_err("%s: no ota task for %p\n", __func__, (void *)g);
		return;
	}

	g->async_last = a;
	xTaskNotify(pop.th, (uint32_t)a, eSetValueWithOverwrite);
}

int
lws_plat_ota_start(lws_ota_t *g)
{
	/*
	 * The last task, if any, gives the semaphore as it ends (unless
	 * lws_plat_ota_detach() already took it)
	 */
	if (pop.g && xSemaphoreTake(pop.sem, 0) != pdTRUE) {
		lwsl_err("%s: ota task still active\n", __func__);
		return 1;
	}

	if (pop.sem)
		vSemaphoreDelete(pop.sem);
	pop.sem = NULL;
	pop.g = NULL;
	pop.th = NULL;
	pop.detached = 0;
	pop.begun = 0;

	pop.sem = xSemaphoreCreateBinary();
	if (!pop.sem)
		return 1;

	/* below lws' own task, flash work goes on while lws waits */
	if (xTaskCreate(ota_task, "ota", 1024, g, tskIDLE_PRIORITY + 1,
			&pop.th) != pdPASS) {
		pop.th = NULL;
		return 1;
	}

	pop.g = g;
	g->op = (lws_ota_process_t)&pop;

	lws_plat_ota_queue(g, LWS_OTA_ASYNC_START);

	return 0;
}

/*
 * lws is about to free g, eg because the context is being destroyed, while
 * our task may still be using it.  Make the task abort and end, and wait for
 * that, so g outlives everything the task does with it.
 */

void
lws_plat_ota_detach(lws_ota_t *g)
{
	if (pop.g != g)
		return;

	pop.detached = 1;

	/*
	 * Only lws (on this thread) queues ABORT or FINALIZE, and the task only
	 * ends after one of those.  If neither was queued, the task is still
	 * alive (perhaps busy with a write, it sees the notification after)
	 * and needs telling.  If one was, the task is ending or has ended and
	 * given the semaphore, and must not be notified.
	 */

	if (g->async_last != LWS_OTA_ASYNC_ABORT &&
	    g->async_last != LWS_OTA_ASYNC_FINALIZE)
		lws_plat_ota_queue(g, LWS_OTA_ASYNC_ABORT);

	/*
	 * Flash ops can take a while, but we must not let g be freed under
	 * the task, so wait however long it takes
	 */
	xSemaphoreTake(pop.sem, portMAX_DELAY);

	pop.th = NULL;
	pop.g = NULL;
	g->op = NULL;
}

/*
 * The trial of a new image
 */

static TimerHandle_t trial_timer;
static TickType_t trial_deadline;
static enum {
	TRIAL_UNCHECKED,
	TRIAL_RUNNING,
	TRIAL_NONE,		/* not a trial boot, or bought already */
} trial;

static void
trial_cb(TimerHandle_t t)
{
	if ((int32_t)(xTaskGetTickCount() - trial_deadline) >= 0) {
		/* stop feeding it: the watchdog resets us, the old one boots */
		lwsl_err("%s: trial image not reported good in %ds, "
			 "rolling back\n", __func__, LWS_PICO_OTA_TRIAL_SECS);
		xTimerStop(t, 0);
		return;
	}

	watchdog_update();
}

void
lws_pico_ota_trial_check(void)
{
	boot_info_t bi;

	if (trial != TRIAL_UNCHECKED)
		return;

	trial = TRIAL_NONE;
	if (!rom_get_boot_info(&bi) ||
	    (bi.boot_type & ~BOOT_TYPE_CHAINED_FLAG) != BOOT_TYPE_FLASH_UPDATE ||
	    !(bi.tbyb_and_update_info & BOOT_TBYB_AND_UPDATE_FLAG_BUY_PENDING))
		return;

	/*
	 * The bootrom started the watchdog for this trial boot.  Take it over
	 * with our own period, which we keep feeding until the deadline.  If
	 * we can't make the timer, it bites in TRIAL_WDT_MS: rolling back is
	 * the safe thing.
	 */

	watchdog_enable(TRIAL_WDT_MS, true);
	trial_deadline = xTaskGetTickCount() +
			 pdMS_TO_TICKS(LWS_PICO_OTA_TRIAL_SECS * 1000u);
	trial_timer = xTimerCreate("ota-trial", pdMS_TO_TICKS(1000), pdTRUE,
				   NULL, trial_cb);
	if (!trial_timer || xTimerStart(trial_timer, 0) != pdPASS) {
		lwsl_err("%s: no trial timer, rolling back\n", __func__);
		return;
	}

	trial = TRIAL_RUNNING;
	lwsl_warn("%s: trial boot of partition %d, %ds to report good\n",
		  __func__, bi.partition, LWS_PICO_OTA_TRIAL_SECS);
}

/*
 * After the buy, a normal boot should pick us.  It's the image versions that
 * decide; if it doesn't, eg, because the new image's version isn't newer,
 * make the other half unbootable so it does.
 */

static void
ota_ensure_picked(uint8_t *wa)
{
	lws_pico_part_t r, o;
	int a, picked;

	if (lws_pico_part_running(&r) || lws_pico_part_ota_target(&o))
		return;

	a = r.index < o.index ? r.index : o.index;
	picked = rom_pick_ab_partition_during_update((uint32_t *)wa,
						     BOOTROM_WORKAREA,
						     (uint)a);
	if (picked == r.index)
		return;

	lwsl_warn("%s: bootrom would pick partition %d over us (%d), "
		  "erasing its first sector\n", __func__, picked, r.index);
	ota_sector(o.ofs, NULL);
}

int
lws_plat_ota_report_current(lws_ota_t *g, int bad)
{
	uint8_t *wa;
	int n;

	(void)g;

	if (trial != TRIAL_RUNNING) {
		if (bad)
			lwsl_warn("%s: not a trial boot, nothing to roll "
				  "back to\n", __func__);
		return LWSOTARET_OK;
	}

	if (bad) {
		/* a normal boot won't boot an unbought trial image */
		lwsl_err("%s: trial image reported bad, rolling back\n",
			 __func__);
		watchdog_reboot(0, 0, 10);
		while (1)
			;
	}

	wa = lws_malloc(BOOTROM_WORKAREA, __func__); /* word-aligned */
	if (!wa)
		return LWSOTARET_FAILED;

	n = rom_explicit_buy(wa, BOOTROM_WORKAREA);
	if (n) {
		/* the trial goes on, and rolls back at the deadline */
		lwsl_err("%s: explicit_buy %d\n", __func__, n);
		lws_free(wa);
		return LWSOTARET_FAILED;
	}

	xTimerStop(trial_timer, 0);
	watchdog_disable();
	trial = TRIAL_NONE;

	ota_ensure_picked(wa);
	lws_free(wa);

	lwsl_notice("%s: trial image bought\n", __func__);

	return LWSOTARET_OK;
}

int
lws_plat_ota_get_last_fw_unixtime(uint64_t *fw_unixtime)
{
	char buf[24];
	size_t l = sizeof(buf) - 1;

	if (lws_plat_kv_get(OTA_KV_NS, "fw_unixtime", buf, &l)) {
		lwsl_notice("%s: not in settings\n", __func__);
		return 1;
	}
	buf[l] = '\0';

	*fw_unixtime = (uint64_t)atoll(buf);

	return 0;
}
