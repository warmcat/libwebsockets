cmake_minimum_required(VERSION 3.13)
set(PICO_BOARD pimoroni_pico_plus2_w_rp2350)
set(PICO_PLATFORM rp2350-arm-s)
include(pico_sdk_import.cmake)
include(FreeRTOS_Kernel_import.cmake)
project(lws_demo C CXX ASM)
pico_sdk_init()

# OTA needs tls (mbedtls), secure streams and a signed manifest server
option(LWS_DEMO_WITH_OTA "lws OTA into the A/B partitions" OFF)
set(LWS_DEMO_OTA_SERVER "libwebsockets.org" CACHE STRING "OTA image server")
set(LWS_DEMO_OTA_PATH "firmware/examples/" CACHE STRING
    "OTA url path on the server, the variant dir is under it")

# config headers shared by FreeRTOS, lwIP and lws
add_library(demo_config INTERFACE)
target_include_directories(demo_config INTERFACE ${CMAKE_CURRENT_LIST_DIR})

# lws: FreeRTOS + lwIP sockets platform, http/ws server only to start
set(LWS_PLAT_FREERTOS 1 CACHE BOOL "" FORCE)
set(LWS_WITH_SHARED OFF CACHE BOOL "" FORCE)
set(LWS_WITH_HTTP2 OFF CACHE BOOL "" FORCE)
set(LWS_WITH_HTTP3 OFF CACHE BOOL "" FORCE)
set(LWS_IPV6 ON CACHE BOOL "" FORCE)
# netdevs, settings in the kv store, and being an AP to be given credentials
set(LWS_WITH_DRIVERS ON CACHE BOOL "" FORCE)
set(LWS_WITH_SYS_CAPTIVE_DNS ON CACHE BOOL "" FORCE)
# we boot in 1970: the boot holds at TIME_VALID until ntp sets the clock
set(LWS_WITH_SYS_NTPCLIENT ON CACHE BOOL "" FORCE)
set(LWS_WITH_MINIMAL_EXAMPLES OFF CACHE BOOL "" FORCE)
set(LWS_WITHOUT_TESTAPPS ON CACHE BOOL "" FORCE)
set(LWS_WITHOUT_TEST_SERVER ON CACHE BOOL "" FORCE)
set(LWS_WITHOUT_TEST_CLIENT ON CACHE BOOL "" FORCE)
set(LWS_WITH_EXPORT_LWSTARGETS OFF CACHE BOOL "" FORCE)
if (LWS_DEMO_WITH_OTA)
	# the sdk's mbedtls, configured by our mbedtls_config.h
	set(LWS_WITH_SSL ON CACHE BOOL "" FORCE)
	set(LWS_WITH_MBEDTLS ON CACHE BOOL "" FORCE)
	set(LWS_WITH_SECURE_STREAMS ON CACHE BOOL "" FORCE)
	set(LWS_WITH_OTA ON CACHE BOOL "" FORCE)
	set(LWS_WITH_TLS_JIT_TRUST ON CACHE BOOL "" FORCE)
	# so lws' mbedtls probes see what lws will be built against
	set(LWS_MBEDTLS_INCLUDE_DIRS
		${PICO_MBEDTLS_PATH}/include
		${PICO_SDK_PATH}/src/rp2_common/pico_mbedtls/include
		${CMAKE_CURRENT_LIST_DIR} CACHE STRING "" FORCE)
	set(LWS_MBEDTLS_DEFINITIONS
		-DMBEDTLS_CONFIG_FILE=\"pico_mbedtls_config.h\"
		CACHE STRING "" FORCE)
	set(LWS_OTA_VARIANT "rp2350-pico-plus2-w-demo" CACHE STRING "" FORCE)
else()
	set(LWS_WITH_SSL OFF CACHE BOOL "" FORCE)
	set(LWS_WITH_SECURE_STREAMS OFF CACHE BOOL "" FORCE)
	set(LWS_WITH_OTA OFF CACHE BOOL "" FORCE)
endif()
add_subdirectory(libwebsockets)
# Give lws the FreeRTOS, lwIP and pico headers + defines it compiles against.
# Linking the SDK's INTERFACE libraries would also add their sources to lws
# (and build them with lws' -Werror), so take only the transitive include
# dirs and defines, as SYSTEM so SDK headers don't trip lws' warnings.
add_library(demo_sdk_usage INTERFACE)
target_link_libraries(demo_sdk_usage INTERFACE demo_config FreeRTOS-Kernel
		      pico_cyw43_arch_lwip_sys_freertos pico_stdlib
		      pico_flash hardware_flash pico_rand pico_bootrom
		      hardware_watchdog)
if (LWS_DEMO_WITH_OTA)
	target_link_libraries(demo_sdk_usage INTERFACE pico_mbedtls)
endif()
target_include_directories(websockets SYSTEM PRIVATE
	$<TARGET_PROPERTY:demo_sdk_usage,INTERFACE_INCLUDE_DIRECTORIES>
	# newlib has no sockets headers: lwIP's posix compat provides netdb.h
	${PICO_LWIP_PATH}/src/include/compat/posix)
target_compile_definitions(websockets PRIVATE
	$<TARGET_PROPERTY:demo_sdk_usage,INTERFACE_COMPILE_DEFINITIONS>)

# the flash layout, see partitions.json: loaded once, before any image
pico_init_picotool()
add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/lws_pt.uf2
	COMMAND picotool partition create --quiet
		${CMAKE_CURRENT_LIST_DIR}/partitions.json
		${CMAKE_CURRENT_BINARY_DIR}/lws_pt.uf2
	DEPENDS ${CMAKE_CURRENT_LIST_DIR}/partitions.json
	VERBATIM)
add_custom_target(lws_pt ALL DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/lws_pt.uf2)

# One firmware build.  TBYB makes the "try before you buy" image that OTA
# delivers: the bootrom only boots it from a flash update boot, and it must
# report itself good or the previous image comes back.  The plain build is
# for loading with picotool / BOOTSEL, it boots normally from the start.

function(demo_firmware TARGET TBYB)
	add_executable(${TARGET} main.c)
	target_compile_definitions(${TARGET} PRIVATE
		LWS_DEMO_OTA_SERVER=\"${LWS_DEMO_OTA_SERVER}\"
		LWS_DEMO_OTA_PATH=\"${LWS_DEMO_OTA_PATH}\"
		CYW43_TASK_STACK_SIZE=1024
		NO_SYS=0
		# core 1 isn't running yet; when it does ingest, it must be
		# parked in SRAM, off flash and PSRAM, while lws writes flash
		PICO_FLASH_ASSUME_CORE1_SAFE=1
		# fw-version.cmake seals it, which adds the end block
		PICO_CRT0_INCLUDE_PICOBIN_END_BLOCK=0)
	if (TBYB)
		target_compile_definitions(${TARGET} PRIVATE
			PICO_CRT0_IMAGE_TYPE_TBYB=1)
	endif()
	target_include_directories(${TARGET} PRIVATE
		${PROJECT_BINARY_DIR}/libwebsockets
		${PROJECT_SOURCE_DIR}/libwebsockets/include)
	target_link_libraries(${TARGET}
		demo_config
		pico_cyw43_arch_lwip_sys_freertos
		pico_stdlib
		# heap_3: FreeRTOS allocates from newlib malloc, one heap
		FreeRTOS-Kernel-Heap3
		pico_flash
		hardware_flash
		pico_rand
		pico_bootrom
		hardware_watchdog
		websockets)
	if (LWS_DEMO_WITH_OTA)
		target_link_libraries(${TARGET} pico_mbedtls)
	endif()
	pico_enable_stdio_usb(${TARGET} 1)
	pico_enable_stdio_uart(${TARGET} 1)
	# before pico_add_extra_outputs() makes the .bin / .uf2 from the elf
	add_custom_command(TARGET ${TARGET} POST_BUILD
		COMMAND ${CMAKE_COMMAND} -DPICOTOOL=$<TARGET_FILE:picotool>
			-DELF=$<TARGET_FILE:${TARGET}>
			-P ${CMAKE_CURRENT_LIST_DIR}/fw-version.cmake
		VERBATIM)
	pico_add_extra_outputs(${TARGET})
endfunction()

demo_firmware(lws_demo OFF)
demo_firmware(lws_demo_ota ON)
