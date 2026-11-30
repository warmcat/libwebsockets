/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2019 Andy Green <andy@warmcat.com>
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

#if defined(LWS_PICO_PLATFORM)
#include <malloc.h>
#include <unistd.h>
#include <pico/time.h>
#include <pico/rand.h>
#include <pico/bootrom.h>
#include <boot/picoboot_constants.h>
#include <hardware/watchdog.h>

/* set when lws_ota wrote a new image there, see pico/pico-lws_ota.c */
uint32_t lws_pico_flash_update_ofs;

int
lws_pico_reboot(void)
{
	if (lws_pico_flash_update_ofs)
		/*
		 * Have the bootrom prefer the partition we updated: this is
		 * the only way it will boot a try-before-you-buy image
		 */
		rom_reboot(REBOOT2_FLAG_REBOOT_TYPE_FLASH_UPDATE |
			   REBOOT2_FLAG_NO_RETURN_ON_SUCCESS, 10,
			   XIP_BASE + lws_pico_flash_update_ofs, 0);

	watchdog_reboot(0, 0, 10);
	while (1)
		;

	return 1;
}

/*
 * newlib's heap grows by sbrk() from the end of .bss up to __StackLimit, so
 * what's free is newlib's free list plus what sbrk() can still give it
 */
size_t
lws_plat_free_heap(void)
{
	extern char __StackLimit;
	struct mallinfo mi = mallinfo();
	char *brk = sbrk(0);

	return (size_t)mi.fordblks +
	       (brk != (char *)-1 && brk < &__StackLimit ?
			(size_t)(&__StackLimit - brk) : 0);
}

/*
 * The pico-sdk's newlib glue has no filesystem syscalls past open / close /
 * read / write / lseek / fstat, but parts of lws call stat(), unlink() and
 * rename() (which newlib builds on link() + unlink()).  Like ESP-IDF's VFS
 * with nothing mounted, they fail with ENOSYS.  They're weak, so a build that
 * brings a filesystem can provide the real ones, and they live here because
 * this object is always linked: libc's _stat_r() etc are only seen after
 * libwebsockets.a has been scanned, so a stubs-only object would be skipped.
 */

int _stat(const char *path, struct stat *st);
int _link(const char *old, const char *new_);
int _unlink(const char *path);

__weak int
_stat(const char *path, struct stat *st)
{
	(void)path;
	(void)st;
	errno = ENOSYS;

	return -1;
}

__weak int
_link(const char *old, const char *new_)
{
	(void)old;
	(void)new_;
	errno = ENOSYS;

	return -1;
}

__weak int
_unlink(const char *path)
{
	(void)path;
	errno = ENOSYS;

	return -1;
}
#endif

#if defined(LWS_ESP_PLATFORM)
#include <esp_memory_utils.h>
#include <esp_timer.h>

/*
 * New allocations in the bulk arena come from PSRAM, and others are left to
 * IDF's malloc() policy, ie, internal RAM below
 * CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL.  A block that's moved stays in the heap
 * it is in, since IDF's realloc() would apply its policy to it again.  If the
 * heap a block should come from can't give it, eg, there is no PSRAM, it
 * comes from wherever malloc() can find it.
 */

void *
lws_plat_realloc_arena(void *ptr, size_t size, int arena)
{
	void *v;

	if (ptr) {
		if (esp_ptr_external_ram(ptr)) {
			v = heap_caps_realloc(ptr, size,
					      MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
			if (v)
				return v;
		}

		return realloc(ptr, size);
	}

	if (arena == LWS_ALLOC_ARENA_BULK) {
		v = heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
		if (v)
			return v;
	}

	return malloc(size);
}
#endif

/* the sockets use it too, so it can't live in the LWS_WITH_FILE_OPS file */
int lws_plat_apply_FD_CLOEXEC(int n)
{
	return 0;
}

/*
 * Normally you don't want this, use lws_sul instead inside the event loop.
 * But sometimes for drivers it makes sense, so there's an internal-only
 * crossplatform api for it.
 */

void
lws_msleep(unsigned int ms)
{
	vTaskDelay(portTICK_PERIOD_MS > ms ? 1 : ms / portTICK_PERIOD_MS);
}

/*
 * Like CLOCK_MONOTONIC on other platforms, this mustn't jump when the wall
 * clock is set, eg, by SNTP.  On ESP-IDF, gettimeofday() is also slow: it
 * costs 15us on an ESP32-S3, where esp_timer_get_time() is a register read.
 */

lws_usec_t
lws_now_usecs(void)
{
#if defined(LWS_ESP_PLATFORM)
	return (lws_usec_t)esp_timer_get_time();
#elif defined(LWS_PICO_PLATFORM)
	/* the 64-bit 1MHz system timer, a register read */
	return (lws_usec_t)time_us_64();
#else
	struct timeval tv;
	gettimeofday(&tv, NULL);
	return ((lws_usec_t)tv.tv_sec * LWS_US_PER_SEC) + (lws_usec_t)tv.tv_usec;
#endif
}

size_t
lws_plat_get_random(struct lws_context *context, void *buf, size_t len)
{
#if defined(LWS_WITH_ESP32)
	uint8_t *pb = buf;

	while (len) {
		uint32_t r = esp_random();
		uint8_t *p = (uint8_t *)&r;
		int b = 4;

		if (len < (size_t)b)
			b = len;

		len -= b;

		while (b--)
			*pb++ = p[b];
	}

	return pb - (uint8_t *)buf;
#elif defined(LWS_PICO_PLATFORM)
	/*
	 * pico_rand mixes the ring oscillator, timer and bus performance
	 * counter entropy into a 128-bit xoroshiro state... not a TRNG, but
	 * independent of whether a tls library is in the build
	 */
	uint8_t *pb = buf;
	size_t l = len;

	(void)context;

	while (l) {
		uint32_t r = get_rand_32();
		size_t b = l < 4 ? l : 4;

		memcpy(pb, &r, b);
		pb += b;
		l -= b;
	}

	return len;
#else
#if defined(LWS_WITH_MBEDTLS)
#if !defined(LWS_MBEDTLS_PSA_RNG)
	int n;

	n = mbedtls_ctr_drbg_random(&context->mcdc, buf, len);
	if (!n)
		return len;

	/* failed */

	lwsl_err("%s: mbedtls_ctr_drbg_random returned 0x%x\n", __func__, n);
#else
	/* mbedTLS 4 removed ctr_drbg; PSA provides the RNG */
	psa_status_t st = psa_generate_random((uint8_t *)buf, len);

	if (st == PSA_SUCCESS)
		return len;

	lwsl_err("%s: psa_generate_random returned %d\n", __func__, (int)st);
#endif
#endif
	return 0;
#endif
}


void lwsl_emit_syslog(int level, const char *line)
{
	lwsl_emit_stderr(level, line);
}

int
lws_plat_drop_app_privileges(struct lws_context *context, int actually_init)
{
	return 0;
}

int
lws_plat_user_to_uid(const char *username, uid_t *puid)
{
	return 1;
}

int
lws_plat_group_to_gid(const char *groupname, gid_t *pgid)
{
	return 1;
}

int
lws_plat_recommended_rsa_bits(void)
{
	/*
	 * 2048-bit key generation takes up to a minute on ESP32, 4096
	 * is like 15 minutes +
	 */
	return 2048;
}

#if defined(LWS_PLAT_CALLERS)
#include <esp_debug_helpers.h>
#include <esp_cpu_utils.h>

int
lws_plat_callers(uintptr_t *pcs, int max, int skip)
{
	esp_backtrace_frame_t f;
	int m = 0;

	/*
	 * This spills the register windows to the stack, and gives the frame
	 * of the function calling us, whose next_pc is its caller
	 */
	esp_backtrace_get_start(&f.pc, &f.sp, &f.next_pc);
	f.exc_frame = NULL;

	while (f.next_pc && m < max) {
		if (skip)
			skip--;
		else
			pcs[m++] = (uintptr_t)esp_cpu_process_stack_pc(
							f.next_pc);
		if (!esp_backtrace_get_next_frame(&f))
			break;
	}

	return m;
}
#endif

static void
lws_plat_timer_sync_cb(void *p, uint32_t u)
{
	(void)u;

	xSemaphoreGive((SemaphoreHandle_t)p);
}

void
lws_plat_timer_delete_sync(TimerHandle_t t)
{
	SemaphoreHandle_t s;

	if (!t)
		return;

	xTimerDelete(t, portMAX_DELAY);

	if (xTaskGetCurrentTaskHandle() == xTimerGetTimerDaemonTaskHandle())
		/* the timer task would wait on itself */
		return;

	/*
	 * The timer task deals with what it is sent in order, and runs the
	 * callbacks: once it has run this, the delete is done, and no callback
	 * of the timer is running, or will
	 */

	s = xSemaphoreCreateBinary();
	if (!s) {
		/* can't wait for it... at worst a callback is still running */
		lwsl_err("%s: OOM for timer sync\n", __func__);
		return;
	}
	if (xTimerPendFunctionCall(lws_plat_timer_sync_cb, s, 0,
				   portMAX_DELAY) == pdPASS)
		xSemaphoreTake(s, portMAX_DELAY);
	vSemaphoreDelete(s);
}
