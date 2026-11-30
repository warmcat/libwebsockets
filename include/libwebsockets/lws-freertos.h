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
 *
 * This is included from libwebsockets.h if LWS_PLAT_FREERTOS
 */

typedef int lws_sockfd_type;
typedef int lws_filefd_type;

#if defined(LWS_AMAZON_RTOS)
#include <FreeRTOS.h>
#include <event_groups.h>
#include <string.h>
#include "timers.h"
#include <lwip/sockets.h>

/*
 * Later lwip (at least 2.1.12) already defines these in its own headers
 * protected by the same test as used here... if POLLIN / POLLOUT already exist
 * then assume no need to declare those and struct pollfd.
 *
 * Older lwip needs these declarations done here.
 */

#if !defined(POLLIN) && !defined(POLLOUT)

struct pollfd {
	lws_sockfd_type fd; /**< fd related to */
	short events; /**< which POLL... events to respond to */
	short revents; /**< which POLL... events occurred */
};
#define POLLIN		0x0001
#define POLLPRI		0x0002
#define POLLOUT		0x0004
#define POLLERR		0x0008
#define POLLHUP		0x0010
#define POLLNVAL	0x0020

#endif

#else /* LWS_AMAZON_RTOS */
#if defined(LWS_ESP_PLATFORM)
#include <freertos/FreeRTOS.h>
#include <freertos/event_groups.h>
#include "freertos/timers.h"
#else
/* generic FreeRTOS + lwIP, eg, pico-sdk */
#include <FreeRTOS.h>
#include <event_groups.h>
#include <timers.h>
#include <lwip/sockets.h>
#include <lwip/netdb.h>
#endif

#if defined(LWS_PICO_PLATFORM)
/*
 * Key-value store in flash, the pico-sdk counterpart of NVS, see
 * lib/plat/freertos/pico/pico-kv.c.  It lives in the partition table's
 * partition with id 0x6c77732d6b76 ("lws-kv"), whose two halves are
 * alternated between.  ns and key are 1..255 chars; values can be up to 64KB
 * but everything has to fit in half the partition.
 */

/**
 * lws_plat_kv_get() - get a value from the flash kv store
 *
 * \param ns: namespace
 * \param key: key within the namespace
 * \param dest: where to copy the value, or NULL to just learn its length
 * \param len: in: dest size, out: the value's length
 *
 * Returns 0 if found (and copied, if dest), 1 if absent, -1 if dest was too
 * small or ns / key are empty
 */
LWS_VISIBLE LWS_EXTERN int
lws_plat_kv_get(const char *ns, const char *key, void *dest, size_t *len);

/**
 * lws_plat_kv_set() - set a value in the flash kv store
 *
 * \param ns: namespace
 * \param key: key within the namespace
 * \param src: the value
 * \param len: its length, may be 0
 *
 * Returns 0 if stored (or the same value was already stored, which costs no
 * flash write), else -1.  A write erases a flash sector with interrupts off.
 */
LWS_VISIBLE LWS_EXTERN int
lws_plat_kv_set(const char *ns, const char *key, const void *src, size_t len);

/**
 * lws_plat_kv_delete() - remove a key from the flash kv store
 *
 * \param ns: namespace
 * \param key: key within the namespace
 *
 * Returns 0 if it is now absent, else -1
 */
LWS_VISIBLE LWS_EXTERN int
lws_plat_kv_delete(const char *ns, const char *key);

/**
 * lws_pico_reboot() - reboot, into a new OTA image if one was just written
 *
 * For lws_system_ops_t .reboot.  After lws_ota finalized an update into the
 * other A/B partition, this does the bootrom "flash update" boot that tries
 * the new image.  Otherwise it's a normal watchdog reboot.  Doesn't return.
 */
LWS_VISIBLE LWS_EXTERN int
lws_pico_reboot(void);
#endif
#include <string.h>

#if defined(LWS_ESP_PLATFORM)
#include "esp_wifi.h"
#include "esp_system.h"
#include "esp_event.h"
//#include "esp_event_loop.h"
#include "nvs.h"
#include "driver/gpio.h"
#include "spi_flash_mmap.h"

#include "lwip/sockets.h"
#include "lwip/netdb.h"
#if defined(LWS_WITH_DRIVERS)
#include "libwebsockets/lws-gpio.h"
extern const lws_gpio_ops_t lws_gpio_plat;
#endif
#endif

#endif /* LWS_AMAZON_RTOS */

#if !defined(CONFIG_FREERTOS_HZ)
#define CONFIG_FREERTOS_HZ 100
#endif
