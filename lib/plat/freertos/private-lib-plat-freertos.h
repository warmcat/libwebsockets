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
 *
 * Included from lib/private-lib-core.h if LWS_PLAT_FREERTOS
 */

#if !defined(LWS_ESP_PLATFORM)
#define SOMAXCONN 3
#endif

/*
 * Without esp_timer or the pico-sdk timer, lws_now_usecs() is gettimeofday()
 * time, so it steps when the system clock is set, and scheduled suls must be
 * moved by the same step
 */
#if !defined(LWS_ESP_PLATFORM) && !defined(LWS_PICO_PLATFORM)
#define LWS_PLAT_NOW_USECS_IS_SYSTIME
#endif

/* ESP-IDF code placement attribute, meaningless elsewhere */
#if !defined(LWS_ESP_PLATFORM) && !defined(IRAM_ATTR)
#define IRAM_ATTR
#endif

#if defined(LWS_AMAZON_RTOS)
 int
 open(const char *path, int oflag, ...);
#else
 #include <fcntl.h>
#endif

 #include <strings.h>
 #include <unistd.h>
 #include <sys/stat.h>
 #include <sys/types.h>
 #include <sys/time.h>
 #include <netdb.h>

 #ifndef __cplusplus
  #include <errno.h>
 #endif
 #include <signal.h>
#if !defined(LWS_AMAZON_RTOS)
 #include <sys/socket.h>
#endif

#if defined(LWS_AMAZON_RTOS)
 #include "FreeRTOS.h"
#if defined(LWS_WITH_SYS_ASYNC_DNS)
 #include "FreeRTOS_IP.h"
#endif
 #include "timers.h"
#if defined(LWS_ESP_PLATFORM)
 #include <esp_attr.h>
#endif
 #include <semphr.h>
#else
#if defined(LWS_ESP_PLATFORM)
 #include "freertos/timers.h"
 #include "freertos/semphr.h"
 #include <esp_attr.h>
#if !defined(ETHER_ADDR_LEN)
#define ETHER_ADDR_LEN 6
#endif
 #include <esp_system.h>
 #include <esp_task_wdt.h>
#else
 #include <FreeRTOS.h>
 #include <timers.h>
 #include <semphr.h>
#endif
#endif

#if defined(LWS_ESP_PLATFORM)
#include <esp_heap_caps.h>
/* how much heap an allocation really holds, so lws can account for it */
#define LWS_PLAT_ALLOC_SIZE
#define lws_plat_alloc_size(_p) heap_caps_get_allocated_size(_p)
#if defined(__XTENSA__)
/* lws_plat_callers() can say who called, by walking the register windows */
#define LWS_PLAT_CALLERS
#endif
/*
 * With PSRAM, the free heap is internal RAM and PSRAM together, but some
 * things can only have internal RAM, eg, the wifi driver, lwip and DMA: it's
 * running out of that which fails, however much PSRAM is free
 */
#define LWS_PLAT_HEAP_INTERNAL
#define lws_plat_heap_free_internal() \
		heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)
/* the bulk arena (lws_alloc_arena_set()) is PSRAM, if there is any */
#define LWS_PLAT_REALLOC_ARENA
void *
lws_plat_realloc_arena(void *ptr, size_t size, int arena);
#endif

#if defined(LWS_WITH_ESP32)
#include "lwip/apps/sntp.h"
#include <errno.h>
#endif

#include <lwip/sockets.h>

/*
 * lws reads the C library's errno after lwIP socket calls.  With
 * LWIP_PROVIDE_ERRNO, lwIP sets a plain "int errno" of its own instead (the
 * pico-sdk's cyw43 lwIP + FreeRTOS library defines it), so lws never sees
 * EWOULDBLOCK and closes connections as if a read had failed.  Fix it in
 * lwipopts.h: #undef LWIP_PROVIDE_ERRNO, #define LWIP_ERRNO_STDINCLUDE 1
 */
#if defined(LWIP_PROVIDE_ERRNO) && !defined(LWS_ESP_PLATFORM)
#error "lwIP must use the C library errno: in lwipopts.h, #undef LWIP_PROVIDE_ERRNO and #define LWIP_ERRNO_STDINCLUDE 1"
#endif

/*
 * lwIP's defaults make the posix names function-like macros, eg,
 * #define read(s,mem,len) lwip_read(s,mem,len).  lws has ops struct members
 * with those names, transport->read(), io_ops->close(), netdev ops->connect()
 * and so on: the preprocessor mangles every call through them.  The macros
 * also send our read(), write() and close() of file fds to lwIP, which only
 * knows about sockets.  Fix it in lwipopts.h, so the socket names are real
 * functions and the io names are left to the C library:
 * #define LWIP_COMPAT_SOCKETS 2, #define LWIP_POSIX_SOCKETS_IO_NAMES 0
 */
#if defined(read) || defined(write) || defined(close) || defined(connect)
#error "lwIP must not provide the posix names as macros: in lwipopts.h, #define LWIP_COMPAT_SOCKETS 2 and #define LWIP_POSIX_SOCKETS_IO_NAMES 0"
#endif

 #if defined(LWS_BUILTIN_GETIFADDRS)
  #include "./misc/getifaddrs.h"
 #endif

 #define LWS_ERRNO errno
 #define LWS_EAGAIN EAGAIN
 #define LWS_EALREADY EALREADY
 #define LWS_EINPROGRESS EINPROGRESS
 #define LWS_EINTR EINTR
 #define LWS_EISCONN EISCONN
 #define LWS_ENOTCONN ENOTCONN
 #define LWS_EWOULDBLOCK EWOULDBLOCK
 #define LWS_EADDRINUSE EADDRINUSE
 #define LWS_ECONNABORTED ECONNABORTED

 #define lws_set_blocking_send(wsi)

 #ifndef LWS_NO_FORK
  #ifdef LWS_HAVE_SYS_PRCTL_H
   #include <sys/prctl.h>
  #endif
 #endif

#if !defined(MSG_NOSIGNAL)
#define MSG_NOSIGNAL 0
#endif

/* lwIP's, see lws_plat_set_nonblocking() */
#define compatible_close(x) lwip_close(x)
#define lws_plat_socket_offset() LWIP_SOCKET_OFFSET

struct lws_context;
struct lws;

/*
 * context->lws_lookup[] is indexed by the lwip socket slot number, ie, by
 * (sockfd - LWIP_SOCKET_OFFSET).  Those slots are handed out globally by lwip
 * to everything in the image (dhcp, sntp, mdns, the app...) and have nothing
 * to do with how many fds lws itself was configured for; context->max_fds is
 * routinely tuned down on an MCU with info.fd_limit_per_thread, and the core's
 * "fd too high" guard in __insert_wsi_socket_into_fds() is skipped exactly
 * when that was done.
 *
 * So the table is sized to cover the whole possible socket index space, and
 * the three accessors below range-check the index anyway.
 */

#define lws_plat_lookup_entries() ((unsigned int)getdtablesize())

int
insert_wsi(const struct lws_context *context, struct lws *wsi);

struct lws *
wsi_from_fd(const struct lws_context *context, int fd);

int
delete_from_fd(const struct lws_context *context, int fd);

/* one table for every service thread, so which one doesn't matter */
#define wsi_from_fd_tsi(_cx, _tsi, _fd) wsi_from_fd(_cx, _fd)
#define delete_from_fd_tsi(_cx, _tsi, _fd) delete_from_fd(_cx, _fd)

#define LWS_PLAT_TIMER_TYPE		TimerHandle_t
#define LWS_PLAT_TIMER_CB(name, var)	void name(TimerHandle_t var)
#define LWS_PLAT_TIMER_CB_GET_OPAQUE(x) pvTimerGetTimerID(x)
#define LWS_PLAT_TIMER_CREATE(name, interval, repeat, opaque, cb) \
	xTimerCreate(name, pdMS_TO_TICKS(interval) ? pdMS_TO_TICKS(interval) : 1, \
			repeat ? pdTRUE : 0, opaque, cb)
/*
 * Deleting a timer is only queued to the timer task, where its callbacks
 * run: this waits until it has been deleted, so its callback can't run
 * afterwards, eg, on what it was given, which may be freed next
 */
#define LWS_PLAT_TIMER_DELETE(ptr)	lws_plat_timer_delete_sync(ptr)

void
lws_plat_timer_delete_sync(TimerHandle_t t);
#define LWS_PLAT_TIMER_START(ptr)	xTimerStart(ptr, 0)
/*
 * The only way to start a timer from interrupt context, eg, a gpio ISR.  The
 * timer task gets to run at the next tick, we don't yield to it immediately.
 */
#define LWS_PLAT_TIMER_START_FROM_ISR(ptr) xTimerStartFromISR(ptr, NULL)
#define LWS_PLAT_TIMER_STOP(ptr)	xTimerStop(ptr, 0)

/*
 * Free heap, for lws' heap reporting.  On ESP-IDF it is the IDF heap.  The
 * pico-sdk FreeRTOS builds use newlib malloc for everything (heap_3), so it is
 * what newlib has free plus what sbrk() can still hand it.  Otherwise it is the
 * FreeRTOS heap_4 / heap_5 pool.
 */
#if defined(LWS_ESP_PLATFORM)
#define lws_plat_free_heap() ((size_t)esp_get_free_heap_size())
#elif defined(LWS_PICO_PLATFORM)
size_t
lws_plat_free_heap(void);

/* storage offset of the partition lws_ota just wrote an image into, or 0 */
extern uint32_t lws_pico_flash_update_ofs;

/* takes over the watchdog if this is a trial boot of an OTA image */
void
lws_pico_ota_trial_check(void);
#else
#define lws_plat_free_heap() ((size_t)xPortGetFreeHeapSize())
#endif
