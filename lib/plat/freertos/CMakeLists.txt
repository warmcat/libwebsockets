#
# libwebsockets - small server side websockets and web server implementation
#
# Copyright (C) 2010 - 2020 Andy Green <andy@warmcat.com>
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to
# deal in the Software without restriction, including without limitation the
# rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
# sell copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
# FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
# IN THE SOFTWARE.
#
# The strategy is to only export to PARENT_SCOPE
#
#  - changes to LIB_LIST
#  - changes to SOURCES
#  - includes via include_directories
#
# and keep everything else private

include_directories(. esp32)

list(APPEND SOURCES
	plat/freertos/freertos-fds.c
	plat/freertos/freertos-init.c
	plat/freertos/freertos-misc.c
	plat/freertos/freertos-pipe.c
	plat/freertos/freertos-service.c
	plat/freertos/freertos-sockets.c
	misc/romfs.c)

if (LWS_ESP_PLATFORM AND LWS_WITH_DRIVERS)
	list(APPEND SOURCES plat/freertos/esp32/drivers/settings-esp32.c
			    plat/freertos/esp32/drivers/spi-esp32.c
			    plat/freertos/esp32/drivers/epd-direct-esp32.c
			    plat/freertos/esp32/drivers/epd-direct-16l-esp32s3.S
			    plat/freertos/esp32/drivers/epd-direct-runner-esp32.c)
	if (LWS_WITH_NETWORK)
		list(APPEND SOURCES plat/freertos/esp32/drivers/netdev/wifi-esp32.c)
	endif()
endif()
if (LWS_PICO_PLATFORM)
	list(APPEND SOURCES plat/freertos/pico/pico-kv.c
			    plat/freertos/pico/kv-image.c
			    plat/freertos/pico/pico-part.c)
	if (LWS_WITH_DRIVERS)
		list(APPEND SOURCES
			    plat/freertos/pico/drivers/settings-pico.c)
		if (LWS_WITH_NETWORK)
			list(APPEND SOURCES
			    plat/freertos/pico/drivers/netdev/wifi-pico.c
			    plat/freertos/pico/drivers/netdev/dhcps-pico.c)
		endif()
	endif()
endif()
if (LWS_WITH_FILE_OPS)
	list(APPEND SOURCES plat/freertos/freertos-file.c)
endif()
if (LWS_WITH_SYS_ASYNC_DNS OR LWS_WITH_SYS_NTPCLIENT)
	list(APPEND SOURCES plat/freertos/freertos-resolv.c)
endif()
if (LWS_WITH_SYS_INFO)
	list(APPEND SOURCES plat/freertos/freertos-sysinfo.c)
endif()

if (LWS_ESP_PLATFORM AND LWS_WITH_OTA)
	list(APPEND SOURCES plat/freertos/esp32/esp32-lws_ota.c)
endif()
if (LWS_PICO_PLATFORM AND LWS_WITH_OTA)
	list(APPEND SOURCES plat/freertos/pico/pico-lws_ota.c)
endif()


#
# Keep explicit parent scope exports at end
#

exports_to_parent_scope()
