#
# libwebsockets - small server side websockets and web server implementation
#
# Copyright (C) 2010 - 2026 Andy Green <andy@warmcat.com>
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

cmake_minimum_required(VERSION 3.10...4.0)

set(CMAKE_EXPORT_COMPILE_COMMANDS 1)

if (PICO_SDK_PATH)
	include(cmake/pico_sdk_import.cmake)
endif()

# General Advice
#
# For selecting between DEBUG / RELEASE, use -DCMAKE_BUILD_TYPE=DEBUG or =RELEASE
#   debug builds include source level debug info and extra logging

set(LWS_WITH_BUNDLED_ZLIB_DEFAULT OFF)
if(WIN32)
	set(LWS_WITH_BUNDLED_ZLIB_DEFAULT ON)
endif()

set(LWS_ROLE_RAW 1)
set(LWS_WITH_POLL 1)

if (ESP_PLATFORM AND NOT (DEFINED IDF_TARGET AND IDF_TARGET STREQUAL "linux"))
	set(LWS_ESP_PLATFORM 1)
	#set(CMAKE_TOOLCHAIN_FILE contrib/cross-esp32.cmake)
	# Don't set LWIP_PROVIDE_ERRNO on ESP-IDF: it bakes a plain
	# `extern int errno` into lws_config_private.h, but IDF v6's picolibc and
	# the newlib in recent IDF 5.x toolchains make errno thread-local, and the
	# link then fails ("TLS definition ... mismatches non-TLS reference").
	# lws uses the libc errno on every IDF version.
endif()

# it's at this point any toolchain file is brought in
project(libwebsockets C)

# Tells require_lws_config() in plugins and minimal examples that they are
# being built as part of lws, so a requirement the build config doesn't meet
# just skips them, rather than being an error as it is building them alone.
set(LWS_BUILDING_IN_TREE 1)
if (LWS_WITH_SECURE_STREAMS_CPP)
	enable_language(CXX)
endif()

# On macOS, check for the Apple Silicon Homebrew path and add it to the search prefix.
# This makes find_package(), find_library(), etc. automatically find things
# installed in /opt/homebrew on Apple Silicon machines, without breaking
# the default /usr/local search on older Intel machines.
if (APPLE)
    if (EXISTS "/opt/homebrew/bin/brew")
        list (PREPEND CMAKE_PREFIX_PATH "/opt/homebrew")
    endif()
endif()

include(CheckFunctionExists)
include(CheckSymbolExists)
include(CheckIncludeFile)
include(CheckIncludeFiles)
include(CheckLibraryExists)
include(CheckTypeSize)
include(CheckCSourceCompiles)
include(CMakePushCheckState)
include(GNUInstallDirs)
include(CTest)

if (PICO_SDK_PATH)
	pico_sdk_init()
endif()

if (ESP_PLATFORM AND NOT (DEFINED IDF_TARGET AND IDF_TARGET STREQUAL "linux"))
       include_directories(
		$ENV{IDF_PATH}/components/esp_hw_support/include/soc/
		$ENV{IDF_PATH}/components/freertos/include/
		$ENV{IDF_PATH}/components/lwip/include/
		$ENV{IDF_PATH}/components/freertos/esp_additions/include/
		$ENV{IDF_PATH}/components/freertos/esp_additions/include/freertos/
		$ENV{IDF_PATH}/components/freertos/FreeRTOS-Kernel/include/
		$ENV{IDF_PATH}/components/freertos/FreeRTOS-Kernel/portable/linux/include/
		$ENV{IDF_PATH}/components/xtensa/${CONFIG_IDF_TARGET}/include/
		$ENV{IDF_PATH}/components/freertos/include/esp_additions
		$ENV{IDF_PATH}/components/hal/include
		$ENV{IDF_PATH}/components/esp_rom/${CONFIG_IDF_TARGET}/include/${CONFIG_IDF_TARGET}/
		$ENV{IDF_PATH}/components/soc/${CONFIG_IDF_TARGET}/include/
		$ENV{IDF_PATH}/components/soc/${CONFIG_IDF_TARGET}/register/
		$ENV{IDF_PATH}/components/soc/include/
		$ENV{IDF_PATH}/components/esp_hw_support/include
		$ENV{IDF_PATH}/components/hal/${CONFIG_IDF_TARGET}/include/
		$ENV{IDF_PATH}/components/app_update/include/
		$ENV{IDF_PATH}/components/bootloader_support/include
		$ENV{IDF_PATH}/components/lwip/port/include
		$ENV{IDF_PATH}/components/lwip/port/freertos/include
		$ENV{IDF_PATH}/components/lwip/port/esp32xx/include
		$ENV{IDF_PATH}/components/freertos/config/include/freertos/
		$ENV{IDF_PATH}/components/freertos/config/${CONFIG_IDF_TARGET_ARCH}/include
		$ENV{IDF_PATH}/components/freertos/FreeRTOS-Kernel/portable/${CONFIG_IDF_TARGET_ARCH}/include
		$ENV{IDF_PATH}/components/freertos/FreeRTOS-Kernel/portable/${CONFIG_IDF_TARGET_ARCH}/include/freertos
		$ENV{IDF_PATH}/components/freertos/config/include
		$ENV{IDF_PATH}/components/esp_driver_gpio/include
		$ENV{IDF_PATH}/components/esp_driver_spi/include
		$ENV{IDF_PATH}/components/esp_driver_ledc/include
		$ENV{IDF_PATH}/components/esp_partition/include
		$ENV{IDF_PATH}/components/spi_flash/include
		$ENV{IDF_PATH}/components/esp_app_format/include
		$ENV{IDF_PATH}/components/esp_bootloader_format/include
		$ENV{IDF_PATH}/components/esp_system/include/
	)

	if (CONFIG_IDF_TARGET_ARCH_RISCV)
                include_directories(
                       $ENV{IDF_PATH}/components/freertos/port/riscv/include
                       $ENV{IDF_PATH}/components/riscv/include)
        else()
                include_directories(
                       $ENV{IDF_PATH}/components/freertos/port/xtensa/include
                       $ENV{IDF_PATH}/components/xtensa/include)
        endif()

endif()


#
# Select features recommended for PC distro packaging
#
option(LWS_WITH_DISTRO_RECOMMENDED "Enable features recommended for distro packaging" OFF)
option(LWS_FOR_GITOHASHI "Enable features recommended for use with gitohashi" OFF)
option(LWS_FOR_SAI "Enable the features sai needs, for its server, web, builder, virt and other daemons" OFF)

#
# Compiler features
#
option(DISABLE_WERROR "Avoid treating compiler warnings as fatal errors" OFF)

#
# Major individual features
#
option(LWS_WITH_NETWORK "Compile with network-related code" ON)
option(LWS_ROLE_H1 "Compile with support for http/1 (needed for ws)" ON)
option(LWS_ROLE_WS "Compile with support for websockets" ON)
option(LWS_ROLE_MQTT "Build with support for MQTT client" OFF)
if (DEFINED LWS_WITH_UDP AND NOT LWS_WITH_UDP)
	set(LWS_QUIC_DEFAULT OFF)
else()
	set(LWS_QUIC_DEFAULT ON)
endif()
option(LWS_WITH_HTTP3 "Compile with support for HTTP/3" ${LWS_QUIC_DEFAULT})
option(LWS_ROLE_QUIC "Build with support for QUIC transport" ${LWS_WITH_HTTP3})
option(LWS_WITH_QUIC_TRACE "QUIC: each connection keeps a ring of its last packets, PTOs and handshake steps, logged by lws_quic_dump() and when a client connection goes before its handshake completes.  Diagnostic, ~800 bytes a connection, off by default." OFF)
option(LWS_WITH_QUIC_DEBUG_SET_KEYS "QUIC: log every APP-level traffic-secret install (incoming vs installed bytes, resolved cipher). Diagnostic only, off by default." OFF)
option(LWS_ROLE_DBUS "Compile with support for DBUS" OFF)
option(LWS_ROLE_RAW_PROXY "Raw packet proxy" OFF)
option(LWS_ROLE_RAW_FILE "Compile with support for raw files" ON)
option(LWS_WITH_HTTP2 "Compile with server support for HTTP/2" ON)
option(LWS_WITH_LS_QPACK "Compile tests against ls-qpack for correctness testing" OFF)
option(LWS_WITH_LWSWS "Libwebsockets Webserver" OFF)
option(LWS_WITH_CGI "Include CGI (spawn process with network-connected stdin/out/err) APIs" OFF)
option(LWS_IPV4 "Compile with support for ipv4" ON)
option(LWS_IPV6 "Compile with support for ipv6" ON)
option(LWS_UNIX_SOCK "Compile with support for UNIX domain socket if OS supports it" ON)
option(LWS_WITH_PLUGINS "Support plugins for protocols and extensions (implies LWS_WITH_PLUGINS_API)" OFF)
option(LWS_WITH_PLUGINS_BUILTIN "Build the plugin protocols directly into lws library" OFF)
option(LWS_WITH_HTTP_PROXY "Support for active HTTP proxying" OFF)
option(LWS_WITH_TLS_PASSTHROUGH "Pass a vhost's TLS connections, chosen by their SNI, to another server undecrypted, and accept PROXY v2 headers from trusted proxies" OFF)
option(LWS_WITH_ZIP_FOPS "Support serving pre-zipped files" OFF)
option(LWS_WITH_SOCKS5 "Allow use of SOCKS5 proxy on client connections" OFF)
option(LWS_WITH_PEER_LIMITS "Track peers and restrict resources a single peer can allocate" OFF)
option(LWS_WITH_ACCESS_LOG "Support generating Apache-compatible access logs" OFF)
option(LWS_WITH_RANGES "Support http ranges (RFC7233)" OFF)
option(LWS_WITH_THREADPOOL "Managed worker thread pool support (relies on pthreads)" OFF)
option(LWS_WITH_HTTP_STREAM_COMPRESSION "Support HTTP stream compression" OFF)
option(LWS_WITH_HTTP_BROTLI "Also offer brotli http stream compression (requires LWS_WITH_HTTP_STREAM_COMPRESSION)" OFF)
option(LWS_WITH_ASYNC_QUEUE "HTTP file serving uses async io in a separate thread" OFF)
option(LWS_WITH_ACME "Enable support for ACME automatic cert acquisition + maintenance (letsencrypt etc)" OFF)
option(LWS_WITH_HUBBUB "Enable libhubbub rewriting support" OFF)
option(LWS_WITH_ALSA "Enable alsa audio example" OFF)
option(LWS_WITH_OPUS "Enable opus audio codec" OFF)
option(LWS_WITH_ALEXA "Enable Alexa example" OFF)
option(LWS_WITH_GTK "Enable gtk example" OFF)
option(LWS_WITH_FTS "Full Text Search support" OFF)
option(LWS_WITH_SYS_ASYNC_DNS "Nonblocking internal IPv4 + IPv6 DNS resolver" ON)
option(LWS_WITH_SYS_ASYNC_DNS_DNSSEC "Include DNSSEC parsing/validation in async-dns (requires crypto)" OFF)
option(LWS_WITH_AUTHORITATIVE_DNS "Authoritative DNS zone signer / server" OFF)
option(LWS_WITH_SYS_NTPCLIENT "Build in tiny ntpclient good for tls date validation and run via lws_system" OFF)
option(LWS_WITH_SYS_INFO "System information snapshot: the interfaces and their addresses, hostname, OS, RAM, time, resolver and lws build, see READMEs/README.sysinfo.md" ON)
option(LWS_WITH_SYS_WHOIS "Build in tiny recursive whois client run via lws_system" OFF)
option(LWS_WITH_SYS_DHCP_CLIENT "Build in tiny DHCP client" OFF)
option(LWS_WITH_SYS_CAPTIVE_DNS "Build in tiny DNS responder answering every name with one address, for a captive portal, run via lws_system" OFF)
option(LWS_WITH_HTTP_BASIC_AUTH "Support Basic Auth" ON)
option(LWS_WITH_HTTP_DIGEST_AUTH "Support Digest Auth (caution deprecated crypto)" ON)
option(LWS_WITH_HTTP_UNCOMMON_HEADERS "Include less common http header support" ON)
option(LWS_WITH_SYS_STATE "lws_system state support" ON)
option(LWS_WITH_SYS_SMD "Lws System Message Distribution" ON)
if (LWS_WITH_SYS_ASYNC_DNS)
	# The async dns resolver detects platform DNS server config changes by
	# watching for them and distributing the new server set on SMD... it
	# depends on SMD being built in
	set(LWS_WITH_SYS_SMD ON)
endif()
option(LWS_WITH_SYS_FAULT_INJECTION "Enable fault injection support.  For tests, never for deployment: it hands its QUIC connections' keys to whoever asks (lws_quic_set_taps())" OFF)
option(LWS_WITH_SYS_METRICS "Lws Metrics API" OFF)
option(LWS_WITH_LATENCY "Event loop latency tracking and monitoring (see ../READMEs/README.LWS_WITH_LATENCY.md)" OFF)
option(LWS_WITH_UPNG "Enable stateful PNG stream decoder" ON)
option(LWS_WITH_GZINFLATE "Enable internal minimal gzip inflator" ON)
option(LWS_WITH_FUZZERS "Build libFuzzer targets against untrusted-input parsers in ./fuzz (needs clang).  Never for deployment: the lib is instrumented, and hands its QUIC connections' keys to the fuzz targets" OFF)
# The quic taps (lws_quic_set_taps()) hand out connections' traffic secrets,
# so they are only in builds that are never deployed: fuzzing ones, and fault
# injection ones, whose tests record and check quic connections by them
if (LWS_WITH_FUZZERS OR LWS_WITH_SYS_FAULT_INJECTION)
	set(LWS_WITH_QUIC_TAPS 1)
endif()
option(LWS_WITH_JPEG "Enable stateful JPEG stream decoder" ON)
option(LWS_WITH_SVG "Enable stateful SVG linewise renderer" ON)
option(LWS_WITH_GIF "Enable stateful GIF linewise decoder" ON)
option(LWS_WITH_DLO "Enable Display List Objects" ON)
option(LWS_WITH_WEBRTC "Enable WebRTC" OFF)
option(LWS_WITH_WEBRTC_MIXER "Enable WebRTC mixer (gstreamer)" OFF)
option(LWS_WITH_TRANSCODE "Enable video transcoding support (requires ffmpeg)" OFF)
option(LWS_WITH_V4L2 "Enable V4L2 support (Linux only)" OFF)
option(LWS_WITH_LIBV4L2 "Link against libv4l2 if available" OFF)
option(LWS_WITH_AUTH_SERVER "Include auth server plugin and its assets" OFF)
option(LWS_WITH_EMAIL "Include the async SMTP client, lws_smtpc" OFF)
option(LWS_WITH_LOG_SHIP "Keep a backlog of this process' log lines and ship them to a log ingestor when it asks, see READMEs/README.log-ship.md" OFF)
option(LWS_WITH_QRCODEGEN "Include qrcodegen library natively" OFF)
option(LWS_WITH_MEDIA_RK_MPI "Compile with Rockchip MPI hardware pipelines" OFF)

#
# Secure Streams
#
option(LWS_WITH_SECURE_STREAMS "Secure Streams protocol-agnostic API" ON)
option(LWS_WITH_SECURE_STREAMS_CPP "Secure Streams C++ classes" OFF)
option(LWS_WITH_SECURE_STREAMS_PROXY_API "Secure Streams support to work across processes" OFF)
option(LWS_WITH_SECURE_STREAMS_SYS_AUTH_API_AMAZON_COM "Auth support for api.amazon.com" OFF)
option(LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY "Secure Streams Policy is hardcoded only" OFF)
option(LWS_WITH_SECURE_STREAMS_AUTH_SIGV4 "Secure Streams Auth support for AWS Sigv4" OFF)
option(LWS_WITH_SECURE_STREAMS_BUFFER_DUMP "Secure Streams protocol buffer dump" OFF)
option(LWS_WITH_SS_DIRECT_PROTOCOL_STR "Secure Streams directly set/get metadata w/o policy" OFF)
option(LWS_ONLY_SSPC "Remove everything from library except standalone SSPC client support" OFF)

#
# CTest options
#
# If you build with LWS_WITH_MINIMAL_EXAMPLES, you can use CTest / make test to run
# examples that can give a pass/fail response.  All of the ctests run against local
# server peers only, they do not need any internet routing.
#

if (NOT LWS_IPV4)
	set(LWS_CTEST_SERVER_RESOLVE "::1")
	set(LWS_CTEST_SERVER_URL_RESOLVE "[::1]")
elseif(NOT LWS_IPV6)
	set(LWS_CTEST_SERVER_RESOLVE "127.0.0.1")
	set(LWS_CTEST_SERVER_URL_RESOLVE "127.0.0.1")
else()
	set(LWS_CTEST_SERVER_RESOLVE "localhost")
	set(LWS_CTEST_SERVER_URL_RESOLVE "localhost")
endif()


#
# TLS library options... all except mbedTLS are basically OpenSSL variants.
#
option(LWS_WITH_SSL "Include SSL support (defaults to OpenSSL or similar, mbedTLS if LWS_WITH_MBEDTLS is set)" ON)
set(LWS_MBEDTLS_DEFAULT OFF)
if (ESP_PLATFORM)
	set(LWS_MBEDTLS_DEFAULT ON)
endif()
option(LWS_WITH_MBEDTLS "Use mbedTLS (>=2.0) replacement for OpenSSL. When setting this, you also may need to specify LWS_MBEDTLS_LIBRARIES and LWS_MBEDTLS_INCLUDE_DIRS" ${LWS_MBEDTLS_DEFAULT})
option(LWS_WITH_BEARSSL "Use BearSSL replacement for OpenSSL. When setting this, you also may need to specify LWS_BEARSSL_LIBRARIES and LWS_BEARSSL_INCLUDE_DIRS" OFF)
set(LWS_BEARSSL_PROFILE "full" CACHE STRING "BearSSL profile to use (e.g. full, client, minimal)")
option(LWS_WITH_BORINGSSL "Use BoringSSL replacement for OpenSSL" OFF)
option(LWS_WITH_AWSLC "Use AWSLC replacement for OpenSSL" OFF)
option(LWS_WITH_OPENHITLS "Use openHITLS replacement for OpenSSL. When setting this, you also may need to specify OPENHITLS_LIBRARIES and OPENHITLS_INCLUDE_DIRS" OFF)
option(LWS_WITH_CYASSL "Use CyaSSL replacement for OpenSSL. When setting this, you also need to specify LWS_CYASSL_LIBRARIES and LWS_CYASSL_INCLUDE_DIRS" OFF)
option(LWS_WITH_WOLFSSL "Use wolfSSL replacement for OpenSSL. When setting this, you also may need to specify LWS_WOLFSSL_LIBRARIES and LWS_WOLFSSL_INCLUDE_DIRS" OFF)

option(LWS_WITH_GNUTLS "Use GnuTLS for SSL" OFF)

#
# Schannel is the default on Windows, so it must be decided before HTTP3 goes
# looking for a TLS library to force on below
#
if (WIN32 AND NOT (LWS_WITH_BORINGSSL OR LWS_WITH_AWSLC OR LWS_WITH_MBEDTLS OR LWS_WITH_WOLFSSL OR LWS_WITH_CYASSL OR LWS_WITH_BEARSSL OR LWS_WITH_GNUTLS OR LWS_WITH_OPENHITLS))
	set(LWS_SCHANNEL_DEFAULT ON)
else()
	set(LWS_SCHANNEL_DEFAULT OFF)
endif()
if (WIN32)
	option(LWS_WITH_SCHANNEL "Use Windows SChannel for SSL" ${LWS_SCHANNEL_DEFAULT})
endif()
if (LWS_WITH_HTTP3 AND LWS_WITH_SSL AND NOT (LWS_WITH_BORINGSSL OR LWS_WITH_AWSLC OR LWS_WITH_MBEDTLS OR LWS_WITH_WOLFSSL OR LWS_WITH_CYASSL OR LWS_WITH_BEARSSL OR LWS_WITH_SCHANNEL OR ESP_PLATFORM OR LWS_WITH_ESP32 OR LWS_WITH_OPENHITLS))
       set(LWS_WITH_GNUTLS ON CACHE BOOL "Use GnuTLS for SSL" FORCE)
endif()

if (LWS_WITH_BEARSSL)
	set(LWS_ROLE_QUIC 0)
	set(LWS_WITH_HTTP3 0)
endif()

if (NOT (LWS_WITH_BORINGSSL OR LWS_WITH_AWSLC OR LWS_WITH_MBEDTLS OR LWS_WITH_WOLFSSL OR LWS_WITH_CYASSL OR LWS_WITH_GNUTLS OR LWS_WITH_BEARSSL OR LWS_WITH_SCHANNEL))
    set(LWS_ROLE_QUIC 0)
    set(LWS_WITH_HTTP3 0)
endif()

option(LWS_SSL_CLIENT_USE_OS_CA_CERTS "SSL support should make use of the OS-installed CA root certs" ON)
option(LWS_SSL_CLIENT_DEFER_OS_CA_CERTS "GnuTLS: load the OS CA root certs as a vhost's first client tls connection starts, which waits for it before connecting, not when the vhost is created: saves megabytes per tls vhost that never connects out" OFF)
option(LWS_TLS_LOG_PLAINTEXT_RX "For debugging log the received plaintext as soon as decrypted" OFF)
option(LWS_TLS_LOG_PLAINTEXT_TX "For debugging log the transmitted plaintext just before encryption" OFF)
option(LWS_WITH_TLS_SESSIONS "Enable persistent, resumable TLS sessions" ON)
option(LWS_WITH_TLS_JIT_TRUST "Enable dynamically computing which trusted TLS CA is needed to be instantiated" OFF)
if (LWS_WITH_SSL AND (LWS_ROLE_H1 OR LWS_WITH_HTTP2 OR LWS_ROLE_WS OR LWS_ROLE_MQTT))
	set(DEFAULT_TCP_TLS ON)
else()
	set(DEFAULT_TCP_TLS OFF)
endif()
option(LWS_WITH_TCP_TLS "Compile TCP TLS specific files" ${DEFAULT_TCP_TLS})

if (LWS_WITH_OPENHITLS)
	set(LWS_WITH_SSL ON)
endif()
if (NOT LWS_WITH_SSL AND LWS_WITH_HTTP_DIGEST_AUTH)
	# its hashes and the server's nonce HMAC come from the tls library
	message(STATUS "LWS_WITH_HTTP_DIGEST_AUTH requires LWS_WITH_SSL, disabling it")
	set(LWS_WITH_HTTP_DIGEST_AUTH OFF)
endif()



#
# Event library options (may select multiple, or none for default poll()
#
option(LWS_WITH_LIBEV "Compile with support for libev" OFF)
option(LWS_WITH_LIBUV "Compile with support for libuv" OFF)
option(LWS_WITH_LIBEVENT "Compile with support for libevent" OFF)
option(LWS_WITH_GLIB "Compile with support for glib event loop" OFF)
option(LWS_WITH_SDEVENT "Compile with support for sd-event loop" OFF)
option(LWS_WITH_ULOOP "Compile with support for uloop" OFF)

if (UNIX)
# since v4.1, on unix platforms default is build any event libs as runtime plugins
option(LWS_WITH_EVLIB_PLUGINS "Compile event lib support into runtime-selected plugins" ON)
else()
# otherwise default to linking the event lib(s) to libwebsockets.so
option(LWS_WITH_EVLIB_PLUGINS "Compile event lib support into runtime-selected plugins" OFF)
endif()
#
# LWS Drivers
#

option(LWS_WITH_DRIVERS "With generic drivers for gpio, i2c, display etc" OFF)

#
# Static / Dynamic build options
#
option(LWS_WITH_STATIC "Build the static version of the library" ON)
option(LWS_WITH_SHARED "Build the shared version of the library" ON)
set(websockets_shared ${LWS_WITH_SHARED})
option(LWS_LINK_TESTAPPS_DYNAMIC "Link the test apps to the shared version of the library. Default is to link statically" OFF)
option(LWS_STATIC_PIC "Build the static version of the library with position-independent code" OFF)
option(LWS_SUPPRESS_DEPRECATED_API_WARNINGS "Turn off complaints about, eg, openssl 3 deprecated api usage" ON)

#
# Specific platforms
#
option(LWS_WITH_ESP32 "Build for ESP32" OFF)
option(LWS_PLAT_OPTEE "Build for OPTEE" OFF)
option(LWS_PLAT_FREERTOS "Build for FreeRTOS" OFF)
# FreeRTOS under the Raspberry Pi pico-sdk, eg, RP2350 + cyw43 + lwIP
if (LWS_PLAT_FREERTOS AND DEFINED PICO_SDK_VERSION_STRING)
	set(LWS_PICO_PLATFORM 1)
endif()
option(LWS_PLAT_ANDROID "Android flavour of unix platform" OFF)
option(LWS_PLAT_BAREMETAL "Build for deeply embedded baremetal" OFF)

#
# Client / Server / Test Apps build control
#
option(LWS_WITHOUT_CLIENT "Don't build the client part of the library" OFF)
option(LWS_WITHOUT_SERVER "Don't build the server part of the library" OFF)
option(LWS_WITHOUT_TESTAPPS "Don't build the libwebsocket-test-apps" OFF)
option(LWS_WITHOUT_TEST_SERVER "Don't build the test server" OFF)
option(LWS_WITHOUT_TEST_SERVER_EXTPOLL "Don't build the test server version that uses external poll" OFF)
option(LWS_WITHOUT_TEST_PING "Don't build the ping test application" OFF)
option(LWS_WITHOUT_TEST_CLIENT "Don't build the client test application" OFF)
#
# Extensions (permessage-deflate)
#
option(LWS_WITHOUT_EXTENSIONS "Don't compile with extensions" ON)
#
# Helpers + misc
#
option(LWS_WITHOUT_BUILTIN_GETIFADDRS "Don't use the BSD getifaddrs implementation from libwebsockets if it is missing (this will result in a compilation error) ... The default is to assume that your libc provides it. On some systems such as uclibc it doesn't exist." OFF)
option(LWS_FALLBACK_GETHOSTBYNAME "Also try to do dns resolution using gethostbyname if getaddrinfo fails" OFF)
option(LWS_WITHOUT_BUILTIN_SHA1 "Don't build the lws sha-1 (eg, because openssl will provide it" OFF)
option(LWS_WITHOUT_DAEMONIZE "Don't build the daemonization api" ON)
option(LWS_SSL_SERVER_WITH_ECDH_CERT "Include SSL server use ECDH certificate" OFF)
option(LWS_WITH_LEJP "With the Lightweight JSON Parser" ON)
option(LWS_WITH_CBOR "With the Lightweight LECP CBOR Parser" OFF)
option(LWS_WITH_CBOR_FLOAT "Build floating point types if building CBOR LECP" ON)
option(LWS_WITH_SQLITE3 "Require SQLITE3 support" OFF)
option(LWS_WITH_LHP "With the Lightweight HTML5 parser" ON)
option(LWS_WITH_LHP_UA_FLASH "Carry lhp's default (user-agent) stylesheet as const tables instead of parsing it into the cascade arenas on every page: ~19KB less heap per parse for ~17KB of const data" ON)
option(LWS_WITH_HL "With the streaming syntax highlighting tokenizer" ON)
option(LWS_WITH_HL_LANG_C "With the C language driver for the syntax highlighting tokenizer" ON)
option(LWS_WITH_HL_LANG_DIFF "With the diff language driver for the syntax highlighting tokenizer" ON)
option(LWS_WITH_MD "With the streaming markdown to events renderer" ON)
option(LWS_WITH_STRUCT_JSON "Generic struct serialization to and from JSON" OFF)
option(LWS_WITH_STRUCT_SQLITE3 "Generic struct serialization to and from SQLITE3" OFF)
option(LWS_WITH_JSONRPC "JSON RPC support" ON)
option(LWS_WITH_STUB "Formalized stub API for IPC" ON)
if (LWS_WITH_ESP32)
option(LWS_WITH_DIR "Directory scanning api support" OFF)
option(LWS_WITH_LEJP_CONF "With LEJP configuration parser as used by lwsws" OFF)
else()
option(LWS_WITH_DIR "Directory scanning api support" ON)
option(LWS_WITH_LEJP_CONF "With LEJP configuration parser as used by lwsws" ON)
endif()
option(LWS_WITH_NO_LOGS "Disable all logging other than _err and _user from being compiled in" OFF)
set(LWS_LOGGING_BITFIELD_SET 0 CACHE STRING "Bitfield describing which log levels to force included into the build")
set(LWS_LOGGING_BITFIELD_CLEAR 0 CACHE STRING "Bitfield describing which log levels to force removed from the build")
option(LWS_LOGS_TIMESTAMP "Timestamp at start of logs" ON)
option(LWS_LOG_TAG_LIFECYCLE "Log tagged object lifecycle as NOTICE" ON)
option(LWS_AVOID_SIGPIPE_IGN "Android 7+ reportedly needs this" OFF)
option(LWS_WITH_JOSE "JOSE JSON Web Signature / Encryption / Keys (RFC7515/6/) API" OFF)
option(LWS_WITH_COSE "COSE CBOR Signature / Encryption / Keys (RFC8152) API" OFF)
if (LWS_WITH_COSE)
	# COSE key and signature parsing is built on LECP; there is no COSE
	# without it
	set(LWS_WITH_CBOR ON)
endif()
option(LWS_WITH_GENCRYPTO "Enable support for Generic Crypto apis independent of TLS backend" OFF)
option(LWS_WITH_SELFTESTS "Selftests run at context creation" OFF)
option(LWS_WITH_GCOV "Build with gcov-format coverage instrumentation (gcc or clang); see READMEs/README.coverage.md" OFF)
option(LWS_WITH_EXPORT_LWSTARGETS "Export libwebsockets CMake targets.  Disable if they conflict with an outer cmake project." ON)
option(LWS_REPRODUCIBLE "Build libwebsockets reproducible. It removes the build user and hostname from the build" ON)
if (ESP_PLATFORM OR LWS_WITH_ESP32 OR LWS_PLAT_BAREMETAL OR LWS_PLAT_FREERTOS)
option(LWS_WITH_MINIMAL_EXAMPLES "Also build the normally standalone minimal examples, for QA" OFF)
else()
option(LWS_WITH_MINIMAL_EXAMPLES "Also build the normally standalone minimal examples, for QA" ON)
endif()
option(LWS_WITH_LWSAC "lwsac Chunk Allocation api" ON)
option(LWS_WITH_CUSTOM_HEADERS "Store and allow querying custom HTTP headers (H1 only)" ON)
option(LWS_WITH_DISKCACHE "Hashed cache directory with lazy LRU deletion to size limit (unrelated to lws_cache_ttl)" OFF)
option(LWS_WITH_ASAN "Build with gcc runtime sanitizer options enabled (needs libasan)" OFF)
option(LWS_WITH_LEJP_CONF "With LEJP configuration parser as used by lwsws" OFF)
option(LWS_WITH_ZLIB "Include zlib support (required for extensions)" OFF)
option(LWS_WITH_BUNDLED_ZLIB "Use bundled zlib version (Windows only)" ${LWS_WITH_BUNDLED_ZLIB_DEFAULT})
option(LWS_WITH_MINIZ "Use miniz instead of zlib" OFF)
if (LWS_WITH_MINIZ AND NOT LWS_WITHOUT_EXTENSIONS)
	message(FATAL_ERROR "Miniz does not support api needed by ws compression extension, either disable LWS_WITH_MINIZ or LWS_WITHOUT_EXTENSIONS must be ON")
endif()

option(LWS_WITH_EXTERNAL_POLL "Support external POLL integration using callback messages (not recommended)" OFF)
option(LWS_WITH_LWS_DSH "Support lws_dsh_t Disordered Shared Heap" OFF)
option(LWS_CLIENT_HTTP_PROXYING "Support external http proxies for client connections" ON)
option(LWS_WITH_FILE_OPS "Support file operations vfs" ON)
option(LWS_WITH_UDP "Platform supports UDP" ON)
if (NOT LWS_WITH_NETWORK AND LWS_WITH_SYS_INFO)
	# the snapshot is mostly about the network interfaces and resolver
	message(STATUS "LWS_WITH_SYS_INFO requires LWS_WITH_NETWORK, disabling it")
	set(LWS_WITH_SYS_INFO OFF)
endif()
if (NOT LWS_WITH_UDP AND LWS_WITH_SYS_ASYNC_DNS)
	# the async dns resolver talks to nameservers over UDP, and its public
	# header (lws-async-dns.h) is compiled out without LWS_WITH_UDP
	message(STATUS "LWS_WITH_SYS_ASYNC_DNS requires LWS_WITH_UDP, disabling it")
	set(LWS_WITH_SYS_ASYNC_DNS OFF)
	set(LWS_WITH_SYS_ASYNC_DNS_DNSSEC OFF)
endif()
if ((NOT LWS_WITH_UDP OR NOT LWS_WITH_NETWORK) AND LWS_WITH_SYS_CAPTIVE_DNS)
	# it answers dns queries, which come over UDP
	message(STATUS "LWS_WITH_SYS_CAPTIVE_DNS requires LWS_WITH_UDP, disabling it")
	set(LWS_WITH_SYS_CAPTIVE_DNS OFF)
endif()
option(LWS_WITH_SPAWN "Spawn subprocesses with piped stdin/out/stderr" OFF)
option(LWS_WITH_FSMOUNT "Overlayfs and fallback mounting apis" OFF)
option(LWS_WITH_FANALYZER "Enable gcc -fanalyzer if compiler supports" OFF)
option(LWS_HTTP_HEADERS_ALL "Override header reduction optimization and include all like older lws versions" OFF)
option(LWS_WITH_SUL_DEBUGGING "Enable zombie lws_sul checking on object deletion" OFF)
option(LWS_WITH_STATE_TRACE "Diagnostic only: append every distinct wsi role/state transition seen by the process to $LWS_STATE_TRACE_FILE (stderr if unset), to derive the transition tables. Off by default." OFF)
option(LWS_WITH_STATE_CHECK "Debug only: check every wsi role/state transition against the per-machine transition tables in lib/sansio/wsi-state.c and abort on one that is not listed. Off by default." OFF)
option(LWS_WITH_SERVBUF_CHECK "Debug only: track which code owns which range of the per-thread pt->serv_buf scratch buffer, abort on an overlapping claim or on a claim held across a service pass. Off by default." OFF)
option(LWS_WITH_SANSIO_LINK_TEST "Also link the sansIO half alone as a shared library (websockets-sansio), with only the substrate neither half owns and the platform's injected clock, random source and file access, and every unresolved symbol an error: it links only when sansIO needs nothing of IO's but the io_ops (READMEs/README.sans-io-split.md).  Not on MSVC.  Off by default." OFF)
option(LWS_WITH_PLUGINS_API "Build generic lws_plugins apis (see LWS_WITH_PLUGINS to also build protocol plugins)" OFF)

# both dlopened and builtin protocol plugins need the generic plugin apis at
# runtime to register and bind their protocols (see lws_plugins_handle_builtin)
if (LWS_WITH_PLUGINS OR LWS_WITH_PLUGINS_BUILTIN)
	set(LWS_WITH_PLUGINS_API ON)
endif()
option(LWS_WITH_CONMON "Collect introspectable connection latency stats on individual client connections" ON)
option(LWS_WITH_WOL "Wake On Lan support" ON)
option(LWS_WITHOUT_EVENTFD "Force using pipe instead of eventfd" OFF)
if (UNIX OR WIN32)
	option(LWS_WITH_CACHE_NSCOOKIEJAR "Build file-backed lws-cache-ttl that uses netscape cookie jar format (linux-only)" ON)
else()
	option(LWS_WITH_CACHE_NSCOOKIEJAR "Build file-backed lws-cache-ttl that uses netscape cookie jar format (linux-only)" OFF)
endif()

option(LWS_WITH_DLO_ASSET_CACHE "Document asset cache for lhp, so fetched images and css are reused rather than fetched again: in memory, and over LWS_WITH_CACHE_BLOB where it builds (implied by LWS_WITH_LHP)" ON)
option(LWS_WITH_CACHE_BLOB "Build file-backed lws-cache-ttl blob level over the hashed diskcache layout, for the document asset cache (posix, implied by LWS_WITH_LHP where it can build)" ON)

if (${CMAKE_SYSTEM_NAME} MATCHES "Linux")
	option(LWS_WITH_NETLINK "Monitor Netlink for Routing Table changes" ON)
	option(LWS_WITH_BINDTODEVICE "Use bind to interface socket option" ON)
	option(LWS_WITH_LIBCAP "Enable libcap" ON)
else()
	set(LWS_WITH_NETLINK 0)
	set(LWS_WITH_BINDTODEVICE 0)
	set(LWS_WITH_LIBCAP OFF)
endif()

if (LWS_WITH_NETLINK OR LWS_WITH_ESP32 OR ESP_PLATFORM)
	set(LWS_WITH_ROUTING 1)
else()
	set(LWS_WITH_ROUTING 0)
endif()
option(LWS_WITH_MCUFONT_ENCODER "Build the ttf to mcufont encoder" OFF)
option(LWS_WITH_WAKE_LOGGING "Log each wake reason" OFF)
option(LWS_WITH_EXTIP "Include ExtIP IP tracking support" OFF)
option(LWS_WITH_DHT "Include DHT frontend client APIs" OFF)
set(LWS_WITH_DHT_BACKEND_DEFAULT OFF)
if (LWS_WITH_DHT)
	set(LWS_WITH_DHT_BACKEND_DEFAULT ON)
endif()
option(LWS_WITH_DHT_BACKEND "Include full DHT backend node functionality" ${LWS_WITH_DHT_BACKEND_DEFAULT})
option(LWS_WITH_TRANSPORT_SEQUENCER "Include Transport Sequencer APIs" OFF)
option(LWS_WITH_MNEMONIC "Include mnemonic key generation support" OFF)
option(LWS_WITH_DTLS "Compile with support for Generic DTLS" OFF)

#
# Compressed backtraces
#
option(LWS_WITH_COMPRESSED_BACKTRACES "Build with support for compressed backtraces" OFF)
set(LWS_COMPRESSED_BACKTRACES_SNIP_PRE 2 CACHE STRING "Amount of callstack to snip from top")
set(LWS_COMPRESSED_BACKTRACES_SNIP_POST 1 CACHE STRING "Amount of callstack to snip from bottom")
option(LWS_WITH_ALLOC_METADATA_LWS "Build lws_*alloc() with compressed backtraces (requires WITH_COMPRESSED_BACKTRACES)" OFF)
#
# Caches, pools and lists account for the heap they hold on the context, see
# READMEs/README.lws_footprint.md.  Independent of CMAKE_BUILD_TYPE.
#
option(LWS_WITH_FOOTPRINT "Build lws_footprint heap accounting for caches and lists" OFF)
#
# Who asked lws_*alloc() for what is live, listed by lws_footprint_dump().  It
# costs a header on every allocation, so it's for finding where the heap goes,
# not for production builds.
#
option(LWS_WITH_ALLOC_SITES "lws_footprint_dump() lists lws_*alloc() heap by who asked for it (a header per allocation)" OFF)
if (LWS_WITH_ALLOC_SITES AND NOT LWS_WITH_FOOTPRINT)
	message(FATAL_ERROR "LWS_WITH_ALLOC_SITES needs LWS_WITH_FOOTPRINT")
endif()
if (LWS_WITH_ALLOC_SITES AND LWS_WITH_ALLOC_METADATA_LWS)
	message(FATAL_ERROR "LWS_WITH_ALLOC_SITES and LWS_WITH_ALLOC_METADATA_LWS both put metadata in front of allocations, choose one")
endif()

#
# A backtrace on stderr when the process crashes, see
# READMEs/README.lws_backtrace.md.  Builds with the minimal examples are for QA,
# where a test that crashed saying where saves reproducing it.
#
set(LWS_WITH_CRASH_BACKTRACE_DEFAULT OFF)
if (LWS_WITH_MINIMAL_EXAMPLES)
	set(LWS_WITH_CRASH_BACKTRACE_DEFAULT ON)
endif()
option(LWS_WITH_CRASH_BACKTRACE "lws_cmdline_option_handle_builtin() prints a backtrace if the process crashes (needs execinfo.h, or DbgHelp on windows)" ${LWS_WITH_CRASH_BACKTRACE_DEFAULT})

#
# Over The Air updates
#
option(LWS_WITH_OTA "Build with support for Over The Air update download and validation" OFF)
set(LWS_OTA_VARIANT "set-LWS_OTA_VARIANT" CACHE STRING "Build Variant ID for OTA filtering")
set(LWS_OTA_PUBLIC_JWKS_FILE "$ENV{HOME}/.lws_ota/libwebsockets.org-ota-v2.public.jwks" CACHE STRING "Filepath of the public JWK Set whose every key must have signed an update manifest")
if (LWS_WITH_OTA)
	if (NOT EXISTS "${LWS_OTA_PUBLIC_JWKS_FILE}")
		message(FATAL_ERROR "LWS_WITH_OTA needs LWS_OTA_PUBLIC_JWKS_FILE, the public JWK Set update manifests are checked against: ${LWS_OTA_PUBLIC_JWKS_FILE} isn't there (see READMEs/README.lws_ota.md)")
	endif()
	# the file is plain JSON, it goes in a C string literal
	file(READ "${LWS_OTA_PUBLIC_JWKS_FILE}" LWS_OTA_PUBLIC_JWKS)
	string(REPLACE "\\" "\\\\" LWS_OTA_PUBLIC_JWKS "${LWS_OTA_PUBLIC_JWKS}")
	string(REPLACE "\"" "\\\"" LWS_OTA_PUBLIC_JWKS "${LWS_OTA_PUBLIC_JWKS}")
	string(REGEX REPLACE "[\r\n]+" " " LWS_OTA_PUBLIC_JWKS "${LWS_OTA_PUBLIC_JWKS}")
endif()


if (${CMAKE_SYSTEM_NAME} MATCHES "SunOS")
       # its openssl has md5 deprecated
       set(LWS_SUPPRESS_DEPRECATED_API_WARNINGS 1)
endif()

if (MSVC)
	option(LWS_MSVC_STATIC_RUNTIME "Link to static MSVC runtime" OFF)
endif()


if (DEFINED CACHE{LIB_SUFFIX})
	message(WARNING "LIB_SUFFIX is deprecated and has no effect. Use CMAKE_INSTALL_LIBDIR and/or LWS_INSTALL_LIB_DIR instead.")
endif()

#
# to use miniz, enable both LWS_WITH_ZLIB and LWS_WITH_MINIZ
#
# End of user settings
#

# sets of sub-options implied by other options
#
set(LIB_LIST "")
set(LIB_LIST_AT_END)
set(LWS_LIBRARIES)
set(LWS_OPENSSL_SUPPORT 0)
include(CMakeLists-implied-options.txt)

#
# Structural helpers for cmake in subdirs
#

macro(add_subdir_include_directories arg1)
	add_subdirectory(${arg1})
	include_directories(${_CMAKE_INC_LIST})
endmacro()

macro(add_subdir_include_directories_local arg1)
	add_subdirectory(${arg1})
	list(APPEND CMAKE_INC_LIST_TEMP ${_CMAKE_INC_LIST})
endmacro()

macro(add_subdir_include_directories_local_end)
	set(_CMAKE_INC_LIST ${CMAKE_INC_LIST_TEMP} PARENT_SCOPE)
endmacro()


macro(exports_to_parent_scope)
	set(SOURCES ${SOURCES} PARENT_SCOPE)
	if (LIB_LIST)
		set(LIB_LIST ${LIB_LIST} PARENT_SCOPE)
	endif()
	get_property(_CURR DIRECTORY PROPERTY INCLUDE_DIRECTORIES) 
	set(_CMAKE_INC_LIST ${_CURR} PARENT_SCOPE)
	if (LWS_LIB_BUILD_INC_PATHS)
		set(LWS_LIB_BUILD_INC_PATHS ${LWS_LIB_BUILD_INC_PATHS} PARENT_SCOPE)
	endif()
	if (DEFINED LIB_LIST_AT_END)
		set(LIB_LIST_AT_END ${LIB_LIST_AT_END} PARENT_SCOPE)
	endif()
endmacro()

macro(export_to_parent_intermediate)
	set(SOURCES ${SOURCES} PARENT_SCOPE)
	if (LIB_LIST)
		set(LIB_LIST ${LIB_LIST} PARENT_SCOPE)
	endif()
	set(_CMAKE_INC_LIST ${_CMAKE_INC_LIST} PARENT_SCOPE)
	if (LWS_LIB_BUILD_INC_PATHS)
		set(LWS_LIB_BUILD_INC_PATHS ${LWS_LIB_BUILD_INC_PATHS} PARENT_SCOPE)
	endif()
	if (DEFINED LIB_LIST_AT_END)
		set(LIB_LIST_AT_END ${LIB_LIST_AT_END} PARENT_SCOPE)
	endif()
endmacro()

#
# Try to find the current Git hash
#

find_package(Git)
if(GIT_EXECUTABLE)
	execute_process(
		WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
		COMMAND "${GIT_EXECUTABLE}" describe --tags --always
		OUTPUT_VARIABLE GIT_HASH
		OUTPUT_STRIP_TRAILING_WHITESPACE
		)
	set(LWS_BUILD_HASH ${GIT_HASH})

	# append the build user and hostname
	if (NOT LWS_REPRODUCIBLE)
		execute_process(
			WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
			COMMAND "whoami"
			OUTPUT_VARIABLE GIT_USER
			OUTPUT_STRIP_TRAILING_WHITESPACE
			)
		execute_process(
			WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
			COMMAND "hostname"
			OUTPUT_VARIABLE GIT_HOST
			OUTPUT_STRIP_TRAILING_WHITESPACE
			)
		string(REGEX REPLACE "([^\\])[\\]([^\\])" "\\1\\\\\\\\\\2" GIT_USER ${GIT_USER})
		set(LWS_HASH_PREFIX ${GIT_USER}@${GIT_HOST}-)
		set(LWS_BUILD_HASH ${LWS_HASH_PREFIX}${GIT_HASH})
	endif()

	message("Git commit hash: ${LWS_BUILD_HASH}")
endif()

if ("${LWS_BUILD_HASH}" STREQUAL "")
	set(LWS_BUILD_HASH "unknown")
endif()

set(PACKAGE "libwebsockets")
set(CPACK_RPM_PACKAGE_LICENSE "MIT")
set(CPACK_PACKAGE_NAME "${PACKAGE}")
set(CPACK_PACKAGE_VERSION_MAJOR "5")
set(CPACK_PACKAGE_VERSION_MINOR "1")
set(CPACK_PACKAGE_VERSION_PATCH_NUMBER "99")

set(CPACK_PACKAGE_VERSION_PATCH "${CPACK_PACKAGE_VERSION_PATCH_NUMBER}-${LWS_BUILD_HASH}")
set(CPACK_PACKAGE_RELEASE 1)

set(CPACK_PACKAGE_VERSION "${CPACK_PACKAGE_VERSION_MAJOR}.${CPACK_PACKAGE_VERSION_MINOR}.${CPACK_PACKAGE_VERSION_PATCH}")
set(CPACK_PACKAGE_VENDOR "andy@warmcat.com")
set(CPACK_PACKAGE_CONTACT "andy@warmcat.com")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "${PACKAGE} ${CPACK_PACKAGE_VERSION}")
set(SOVERSION "23")
if(NOT CPACK_GENERATOR)
    if(UNIX)
        set(CPACK_GENERATOR "TGZ")
    else()
        set(CPACK_GENERATOR "ZIP")
    endif()
endif()
set(CPACK_SOURCE_GENERATOR "TGZ")
set(CPACK_SOURCE_PACKAGE_FILE_NAME "${CPACK_PACKAGE_NAME}-${CPACK_PACKAGE_VERSION}")
set(VERSION "${CPACK_PACKAGE_VERSION}")

set(CPACK_RPM_PACKAGE_RELEASE_DIST ON)
set(CPACK_RPM_FILE_NAME "RPM-DEFAULT")
# below makes path length problems in CI
set(CPACK_RPM_DEBUGINFO_PACKAGE OFF)
# below makes some kind of chimera rpm with binaries and sources
set(CPACK_RPM_PACKAGE_SOURCES OFF)
set(CPACK_RPM_INSTALL_WITH_EXEC ON)
set(CPACK_RPM_COMPONENT_INSTALL ON)

set(CPACK_DEBIAN_FILE_NAME "DEB-DEFAULT")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_DEBUGINFO_PACKAGE ON)
set(CPACK_DEBIAN_PACKAGE_SOURCE ON)
set(CPACK_DEBIAN_COMPONENT_INSTALL ON)


set(LWS_LIBRARY_VERSION ${CPACK_PACKAGE_VERSION})
set(LWS_LIBRARY_VERSION_MAJOR ${CPACK_PACKAGE_VERSION_MAJOR})
set(LWS_LIBRARY_VERSION_MINOR ${CPACK_PACKAGE_VERSION_MINOR})
set(LWS_LIBRARY_VERSION_PATCH ${CPACK_PACKAGE_VERSION_PATCH_NUMBER})
set(LWS_LIBRARY_VERSION_PATCH_ELABORATED ${CPACK_PACKAGE_VERSION_PATCH})

if(NOT DEFINED CMAKE_BUILD_TYPE)
	set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type")
endif()

option(LWS_WITH_AV1_ENCODE "Enable AV1 encoding in webrtc mixer" ON)
if (NOT CMAKE_MODULE_PATH)
	set(CMAKE_MODULE_PATH "")
endif()
set(CMAKE_MODULE_PATH ${CMAKE_MODULE_PATH} "${PROJECT_SOURCE_DIR}/cmake/")


if (CMAKE_TOOLCHAIN_FILE)
	message(STATUS "CMAKE_TOOLCHAIN_FILE='${CMAKE_TOOLCHAIN_FILE}'")
endif()

if (WIN32)
message(STATUS "LWS_BUILTIN_PLUGIN_NAMES: ${LWS_BUILTIN_PLUGIN_NAMES}")
message(STATUS "CONFIG_SCOPE: ${LWS_BUILTIN_PLUGIN_NAMES}")
	message("LWS_HAVE_SSL_set_tlsext_host_name: ${LWS_HAVE_SSL_set_tlsext_host_name}")
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/win32port/version.rc.in ${CMAKE_CURRENT_BINARY_DIR}/win32port/version.rc @ONLY)
	set(RESOURCES ${CMAKE_CURRENT_BINARY_DIR}/win32port/version.rc)
       include_directories("${CMAKE_CURRENT_SOURCE_DIR}/win32port/win32helpers")
endif()

include_directories(include)

# Allow the user to override installation directories.
set(LWS_INSTALL_LIB_DIR       ${CMAKE_INSTALL_LIBDIR} CACHE PATH "Installation directory for libraries")
set(LWS_INSTALL_BIN_DIR       ${CMAKE_INSTALL_BINDIR} CACHE PATH "Installation directory for executables")
set(LWS_INSTALL_INCLUDE_DIR   ${CMAKE_INSTALL_INCLUDEDIR} CACHE PATH "Installation directory for header files")
set(LWS_INSTALL_EXAMPLES_DIR  ${CMAKE_INSTALL_BINDIR} CACHE PATH "Installation directory for example files")
set(LWS_INSTALL_PLUGIN_DIR    "${CMAKE_INSTALL_PREFIX}/share/libwebsockets-test-server/plugins" CACHE PATH "Installation directory for plugins")
set(LWS_INSTALL_FONTS_DIR     "share/libwebsockets/fonts" CACHE PATH "Installation directory for the mcufont repository")

# The install destination must stay prefix-relative so cpack can stage it
# (an absolute one is installed to the live filesystem instead of the
# package tree); the runtime LWS_FONTS_DIR in lws_config.h wants the
# absolute path the fonts will be found at
if(IS_ABSOLUTE "${LWS_INSTALL_FONTS_DIR}")
	set(LWS_ABSOLUTE_INSTALL_FONTS_DIR "${LWS_INSTALL_FONTS_DIR}")
else()
	set(LWS_ABSOLUTE_INSTALL_FONTS_DIR "${CMAKE_INSTALL_PREFIX}/${LWS_INSTALL_FONTS_DIR}")
endif()

if(IS_ABSOLUTE "${LWS_INSTALL_LIB_DIR}")
	set(LWS_ABSOLUTE_INSTALL_LIBDIR "${LWS_INSTALL_LIB_DIR}")
	set(PKG_CONFIG_LIBDIR "${LWS_INSTALL_LIB_DIR}")
else()
	set(LWS_ABSOLUTE_INSTALL_LIBDIR "${CMAKE_INSTALL_PREFIX}/${LWS_INSTALL_LIB_DIR}")
	set(PKG_CONFIG_LIBDIR "\${exec_prefix}/${LWS_INSTALL_LIB_DIR}")
endif()

if(IS_ABSOLUTE "${LWS_INSTALL_INCLUDE_DIR}")
	set(PKG_CONFIG_INCLUDEDIR "${LWS_INSTALL_INCLUDE_DIR}")
else()
	set(PKG_CONFIG_INCLUDEDIR "\${prefix}/${LWS_INSTALL_INCLUDE_DIR}")
endif()

# if you gave LWS_WITH_MINIZ, point to MINIZ here if not found
# automatically

set(LWS_ZLIB_LIBRARIES CACHE PATH "Path to the zlib/miniz library")
set(LWS_ZLIB_INCLUDE_DIRS CACHE PATH "Path to the zlib/miniz include directory")
set(LWS_SQLITE3_LIBRARIES CACHE PATH "Path to the sqlite3 library")
set(LWS_SQLITE3_INCLUDE_DIRS CACHE PATH "Path to the sqlite3 include directory")
set(LWS_LIBMOUNT_INCLUDE_DIRS CACHE PATH "Path to the libmount include directory")
set(LWS_LIBMOUNT_LIBRARIES CACHE PATH "Path to the libmount library")
# on unix, these are in the toolchain.  On win32 you have to put them somewhere
# yourself and point to them here
set(LWS_EXT_PTHREAD_INCLUDE_DIR CACHE PATH "Path to an external pthreads include directory")
set(LWS_EXT_PTHREAD_LIBRARIES CACHE PATH "Path to an external pthreads library")


if (LWS_WITH_HTTP_STREAM_COMPRESSION)
	set(LWS_WITH_ZLIB 1)
endif()

if (LWS_WITH_ZLIB AND NOT LWS_WITH_BUNDLED_ZLIB)
	if ("${LWS_ZLIB_LIBRARIES}" STREQUAL "" OR "${LWS_ZLIB_INCLUDE_DIRS}" STREQUAL "")
	else()
		set(ZLIB_LIBRARIES ${LWS_ZLIB_LIBRARIES})
		set(ZLIB_INCLUDE_DIRS ${LWS_ZLIB_INCLUDE_DIRS})
		set(ZLIB_FOUND 1)
	endif()
endif()


if (LWS_WITH_SQLITE3)
	if ("${LWS_SQLITE3_LIBRARIES}" STREQUAL "" OR "${LWS_SQLITE3_INCLUDE_DIRS}" STREQUAL "")
	else()
		set(SQLITE3_LIBRARIES ${LWS_SQLITE3_LIBRARIES})
		set(SQLITE3_INCLUDE_DIRS ${LWS_SQLITE3_INCLUDE_DIRS})
		set(SQLITE3_FOUND 1)
	endif()
endif()

include_directories("${PROJECT_BINARY_DIR}")

# Check for different inline keyword versions.
foreach(KEYWORD "inline" "__inline__" "__inline")
	set(CMAKE_REQUIRED_DEFINITIONS "-DKEYWORD=${KEYWORD}")
	CHECK_C_SOURCE_COMPILES(
		"
		#include <stdio.h>
		static KEYWORD void a() {}
		int main(int argc, char **argv) { a(); return 0; }
		" LWS_HAVE_${KEYWORD})
endforeach()

if (NOT LWS_HAVE_inline)
	if (LWS_HAVE___inline__)
		set(inline __inline__)
	elseif(LWS_HAVE___inline)
		set(inline __inline)
	endif()
endif()

# Put the libraries and binaries that get built into directories at the
# top of the build tree rather than in hard-to-find leaf directories. 
SET(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/bin")
SET(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib")
SET(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/lib")

SET(LWS_INSTALL_PATH "${CMAKE_INSTALL_PREFIX}")

# Put absolute path of dynamic libraries into the object code. Some
# architectures, notably Mac OS X, need this.
SET(CMAKE_INSTALL_NAME_DIR "${CMAKE_INSTALL_PREFIX}/${LWS_INSTALL_LIB_DIR}")

if (LWS_WITHOUT_BUILTIN_SHA1)
	set(LWS_SHA1_USE_OPENSSL_NAME 1)
endif()

CHECK_C_SOURCE_COMPILES(
	"#include <malloc.h>
	int main(int argc, char **argv) { return malloc_trim(0); }
	" LWS_HAVE_MALLOC_TRIM)
if (NOT ESP_PLATFORM)
	# esp-idf has one, but it's a stub that always says 0
	CHECK_C_SOURCE_COMPILES(
		"#include <malloc.h>
		int main(int argc, char **argv) { return (int)malloc_usable_size((void *)0); }
		" LWS_HAVE_MALLOC_USABLE_SIZE)
endif()

if (PICO_SDK_PATH)
	set(CMAKE_REQUIRED_DEFINITIONS "-Dxxexit=exit")
endif()

CHECK_FUNCTION_EXISTS(fork LWS_HAVE_FORK)
CHECK_FUNCTION_EXISTS(getenv LWS_HAVE_GETENV)
CHECK_FUNCTION_EXISTS(getppid LWS_HAVE_GETPPID)
CHECK_FUNCTION_EXISTS(sigaction LWS_HAVE_SIGACTION)
CHECK_FUNCTION_EXISTS(malloc LWS_HAVE_MALLOC)
CHECK_FUNCTION_EXISTS(memset LWS_HAVE_MEMSET)
CHECK_FUNCTION_EXISTS(realloc LWS_HAVE_REALLOC)
CHECK_FUNCTION_EXISTS(socket LWS_HAVE_SOCKET)
CHECK_FUNCTION_EXISTS(strerror LWS_HAVE_STRERROR)
CHECK_FUNCTION_EXISTS(vfork LWS_HAVE_VFORK)
CHECK_FUNCTION_EXISTS(execvpe LWS_HAVE_EXECVPE)
CHECK_FUNCTION_EXISTS(getifaddrs LWS_HAVE_GETIFADDRS)
CHECK_FUNCTION_EXISTS(snprintf LWS_HAVE_SNPRINTF)
CHECK_FUNCTION_EXISTS(_snprintf LWS_HAVE__SNPRINTF)
CHECK_FUNCTION_EXISTS(_vsnprintf LWS_HAVE__VSNPRINTF)
CHECK_FUNCTION_EXISTS(getloadavg LWS_HAVE_GETLOADAVG)
CHECK_FUNCTION_EXISTS(atoll LWS_HAVE_ATOLL)
CHECK_FUNCTION_EXISTS(_atoi64 LWS_HAVE__ATOI64)
CHECK_FUNCTION_EXISTS(_stat32i64 LWS_HAVE__STAT32I64)
CHECK_FUNCTION_EXISTS(clock_gettime LWS_HAVE_CLOCK_GETTIME)
CHECK_FUNCTION_EXISTS(localtime_r LWS_HAVE_LOCALTIME_R)
CHECK_FUNCTION_EXISTS(gmtime_r LWS_HAVE_GMTIME_R)
CHECK_FUNCTION_EXISTS(ctime_r LWS_HAVE_CTIME_R)
CHECK_FUNCTION_EXISTS(getgrgid_r LWS_HAVE_GETGRGID_R)
CHECK_FUNCTION_EXISTS(getgrnam_r LWS_HAVE_GETGRNAM_R)
CHECK_FUNCTION_EXISTS(getpwuid_r LWS_HAVE_GETPWUID_R)
CHECK_FUNCTION_EXISTS(getpwnam_r LWS_HAVE_GETPWNAM_R)
CHECK_FUNCTION_EXISTS(timegm LWS_HAVE_TIMEGM)
CHECK_C_SOURCE_COMPILES("#include <malloc.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_IN6ADDR_H)
CHECK_C_SOURCE_COMPILES("#include <memory.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_MEMORY_H)
CHECK_C_SOURCE_COMPILES("#include <netinet/in.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_NETINET_IN_H)
CHECK_C_SOURCE_COMPILES("#include <stdint.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_STDINT_H)
CHECK_C_SOURCE_COMPILES("#include <stdlib.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_STDLIB_H)
CHECK_C_SOURCE_COMPILES("#include <strings.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_STRINGS_H)
CHECK_C_SOURCE_COMPILES("#include <string.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_STRING_H)
CHECK_C_SOURCE_COMPILES("#include <sys/prctl.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_SYS_PRCTL_H)
CHECK_C_SOURCE_COMPILES("#include <sys/socket.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_SYS_SOCKET_H)
CHECK_C_SOURCE_COMPILES("#include <sys/sockio.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_SYS_SOCKIO_H)
CHECK_C_SOURCE_COMPILES("#include <sys/stat.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_SYS_STAT_H)
CHECK_C_SOURCE_COMPILES("#include <sys/types.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_SYS_TYPES_H)
CHECK_C_SOURCE_COMPILES("#include <unistd.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_UNISTD_H)
CHECK_C_SOURCE_COMPILES("#include <vfork.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_VFORK_H)
CHECK_C_SOURCE_COMPILES("#include <malloc.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_MALLOC_H)
CHECK_C_SOURCE_COMPILES("#include <pthread.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_PTHREAD_H)
CHECK_C_SOURCE_COMPILES("#include <inttypes.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_INTTYPES_H)
CHECK_C_SOURCE_COMPILES("#include <sys/resource.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_SYS_RESOURCE_H)
CHECK_C_SOURCE_COMPILES("#include <linux/ipv6.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_LINUX_IPV6_H)
CHECK_C_SOURCE_COMPILES("#include <sys/types.h>\n#include <net/if_ether.h>\n void main(void) { while (1) ; } void xxexit(void){}" LWS_HAVE_NET_IF_ETHER_H)
if (LWS_HAVE_SYS_TYPES_H)
	CHECK_C_SOURCE_COMPILES("#include <sys/types.h>\n#include <net/ethernet.h>\n void main(void) { while (1) ; } void xxexit(void){}" LWS_HAVE_NET_ETHERNET_H)
else()
	CHECK_C_SOURCE_COMPILES("#include <net/ethernet.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_NET_ETHERNET_H)
endif()
CHECK_C_SOURCE_COMPILES("#include <systemd/sd-daemon.h>\nvoid main(void) { while(1) ; } void xxexit(void){}" LWS_HAVE_SYSTEMD_H)

if (${CMAKE_SYSTEM_NAME} MATCHES "SunOS")
	unset(LWS_HAVE_CTIME_R CACHE)
endif()


if (LWS_EXT_PTHREAD_INCLUDE_DIR)
	set(LWS_HAVE_PTHREAD_H 1)
endif()

if(CMAKE_SYSTEM_NAME MATCHES "Darwin")
	if(CMAKE_OSX_DEPLOYMENT_TARGET LESS "10.12")
		message("No clock_gettime found on macOS ${CMAKE_OSX_DEPLOYMENT_TARGET}. Disabling LWS_HAVE_CLOCK_GETTIME.")
		set(LWS_HAVE_CLOCK_GETTIME 0)
	endif()
endif()

if (NOT LWS_HAVE_GETIFADDRS)
	if (LWS_WITHOUT_BUILTIN_GETIFADDRS)
		message(FATAL_ERROR "No getifaddrs was found on the system. Turn off the LWS_WITHOUT_BUILTIN_GETIFADDRS compile option to use the supplied BSD version.")
	endif()
	set(LWS_BUILTIN_GETIFADDRS 1)
endif()

if (LWS_EXT_PTHREAD_INCLUDE_DIR)
	set(CMAKE_REQUIRED_INCLUDES ${CMAKE_REQUIRED_INCLUDES};${LWS_EXT_PTHREAD_INCLUDE_DIR})
	include_directories(${LWS_EXT_PTHREAD_INCLUDE_DIR})

#	list(APPEND LIB_LIST_AT_END ${LWS_EXT_PTHREAD_LIBRARIES})
	set(CMAKE_REQUIRED_FLAGS ${CMAKE_REQUIRED_FLAGS} " -DHAVE_STRUCT_TIMESPEC=1")
endif()

#
# add libs here that need to be at the end of the link order
#

if (LWS_WITH_MNEMONIC AND NOT LWS_WITH_GENCRYPTO)
	message(FATAL_ERROR "LWS_WITH_MNEMONIC requires LWS_WITH_GENCRYPTO")
endif()

if (LWS_EXT_PTHREAD_INCLUDE_DIR)
	list(APPEND LIB_LIST_AT_END ${LWS_EXT_PTHREAD_LIBRARIES})
endif()

if (LWS_WITH_ZLIB AND NOT LWS_WITH_BUNDLED_ZLIB)
	list(APPEND LIB_LIST_AT_END "${ZLIB_LIBRARIES}")
endif()


if (LWS_WITHOUT_CLIENT OR LWS_WITHOUT_SERVER)
	set(LWS_WITH_STUB OFF)
endif()

if (WIN32 OR MSVC)

	CHECK_C_SOURCE_COMPILES("#include <winsock2.h>
				 #include <afunix.h>
				 int main() { return 0; }" LWS_HAVE_WIN32_AFUNIX_H)

	if (LWS_UNIX_SOCK AND NOT LWS_HAVE_WIN32_AFUNIX_H)
		message("No afunix.h found. Disabling LWS_UNIX_SOCK.")
		set(LWS_WITH_UNIX_SOCK OFF)
	endif()
endif()

if (LWS_WITH_CRASH_BACKTRACE)
	if (WIN32)
		# DbgHelp names the frames, from the .pdb where there is one
		list(APPEND LIB_LIST_AT_END dbghelp.lib)
	else()
		# glibc and macOS have backtrace() in libc, the BSDs in
		# libexecinfo
		CHECK_INCLUDE_FILE(execinfo.h LWS_HAVE_EXECINFO_H)
		if (LWS_HAVE_EXECINFO_H)
			CHECK_FUNCTION_EXISTS(backtrace_symbols_fd LWS_HAVE_BACKTRACE_SYMBOLS_FD)
			if (NOT LWS_HAVE_BACKTRACE_SYMBOLS_FD)
				find_library(LWS_EXECINFO_LIBRARIES NAMES execinfo)
				if (LWS_EXECINFO_LIBRARIES)
					list(APPEND LIB_LIST_AT_END ${LWS_EXECINFO_LIBRARIES})
					set(LWS_HAVE_BACKTRACE_SYMBOLS_FD 1)
				endif()
			endif()
		endif()
		if (NOT LWS_HAVE_BACKTRACE_SYMBOLS_FD)
			message(STATUS "No backtrace_symbols_fd(): disabling LWS_WITH_CRASH_BACKTRACE")
			set(LWS_WITH_CRASH_BACKTRACE OFF)
		else()
			# libexecinfo counts frames in size_t, glibc and macOS
			# in int: a redeclaration only compiles if it matches
			CHECK_C_SOURCE_COMPILES(
				"#include <stddef.h>
				#include <execinfo.h>
				size_t backtrace(void **, size_t);
				int main(void) { return 0; }
				" LWS_HAVE_BACKTRACE_SIZE_T)
		endif()
	endif()
endif()

if (LWS_WITH_LIBCAP)
	find_path(LIBCAP_INCLUDE_DIRS NAMES sys/capability.h)
	find_library(LIBCAP_LIBRARIES NAMES cap)
	if (LIBCAP_INCLUDE_DIRS AND LIBCAP_LIBRARIES)
		set(LWS_HAVE_LIBCAP ON)
		set(LWS_HAVE_SYS_CAPABILITY_H ON)
		include_directories("${LIBCAP_INCLUDE_DIRS}")
		list(APPEND LIB_LIST_AT_END ${LIBCAP_LIBRARIES})
	else()
		set(LWS_HAVE_LIBCAP OFF)
		set(LWS_HAVE_SYS_CAPABILITY_H OFF)
	endif()
else()
   set(LWS_HAVE_LIBCAP OFF)
   set(LWS_HAVE_SYS_CAPABILITY_H OFF)
endif()

if (LWS_WITH_ALSA)
	find_path(LWS_ALSA_INCLUDE_DIRS NAMES alsa/asoundlib.h)
	find_library(LWS_ALSA_LIBRARIES NAMES asound)
	if (LWS_ALSA_INCLUDE_DIRS AND LWS_ALSA_LIBRARIES)
		set(LWS_HAVE_ALSA ON)
		include_directories("${LWS_ALSA_INCLUDE_DIRS}")
		list(APPEND LIB_LIST_AT_END ${LWS_ALSA_LIBRARIES})
	else()
		message(FATAL_ERROR "LWS_WITH_ALSA is set but alsa/asoundlib.h or libasound not found")
	endif()
endif()

if (LWS_WITH_OPUS)
	find_path(LWS_OPUS_INCLUDE_DIRS NAMES opus/opus.h)
	find_library(LWS_OPUS_LIBRARIES NAMES opus)
	if (LWS_OPUS_INCLUDE_DIRS AND LWS_OPUS_LIBRARIES)
		set(LWS_HAVE_OPUS ON)
		include_directories("${LWS_OPUS_INCLUDE_DIRS}")
		list(APPEND LIB_LIST_AT_END ${LWS_OPUS_LIBRARIES})
	else()
		message(FATAL_ERROR "LWS_WITH_OPUS is set but opus/opus.h or libopus not found")
	endif()
endif()

if (LWS_WITH_TRANSCODE)
	find_package(PkgConfig)
	if (PKG_CONFIG_FOUND)
		pkg_check_modules(FFMPEG libavcodec libswscale libavutil)
		pkg_check_modules(RAV1E rav1e)
	endif()

	if (FFMPEG_FOUND)
		set(LWS_HAVE_FFMPEG 1)
		include_directories(${FFMPEG_INCLUDE_DIRS})
		list(APPEND LIB_LIST_AT_END ${FFMPEG_LIBRARIES})
	else()
		message(FATAL_ERROR "LWS_WITH_TRANSCODE is set but ffmpeg components (libavcodec, libswscale, libavutil) not found")
	endif()

	if (RAV1E_FOUND)
		set(LWS_HAVE_RAV1E 1)
		include_directories(${RAV1E_INCLUDE_DIRS})
		list(APPEND LIB_LIST_AT_END ${RAV1E_LIBRARIES})
	endif()
endif()

if (LWS_WITH_V4L2)
	CHECK_INCLUDE_FILE(linux/videodev2.h LWS_HAVE_LINUX_VIDEODEV2_H)
	if (NOT LWS_HAVE_LINUX_VIDEODEV2_H)
		message(FATAL_ERROR "LWS_WITH_V4L2 is set but linux/videodev2.h not found")
	endif()
endif()

if (LWS_WITH_LIBV4L2)
    find_library(LIBV4L2_LIBRARIES NAMES v4l2)
    find_path(LIBV4L2_INCLUDE_DIRS NAMES libv4l2.h)
    if (LIBV4L2_LIBRARIES AND LIBV4L2_INCLUDE_DIRS)
        set(LWS_HAVE_LIBV4L2 1)
        include_directories("${LIBV4L2_INCLUDE_DIRS}")
        list(APPEND LIB_LIST_AT_END ${LIBV4L2_LIBRARIES})
        list(APPEND LIB_LIST ${LIBV4L2_LIBRARIES})
    else()
        message(FATAL_ERROR "LWS_WITH_LIBV4L2 enabled but libv4l2 not found")
    endif()
endif()


if (LWS_WITH_ZLIB AND NOT LWS_WITH_BUNDLED_ZLIB)
	if (LWS_WITH_MINIZ)
		CHECK_INCLUDE_FILE(miniz.h LWS_HAVE_ZLIB_H)
	else()
		CHECK_INCLUDE_FILE(zlib.h LWS_HAVE_ZLIB_H)
	endif()
endif()

CHECK_INCLUDE_FILES("stdlib.h;stdarg.h;string.h" STDC_HEADERS)

if (NOT CMAKE_REQUIRED_FLAGS)
	set(CMAKE_REQUIRED_FLAGS "")
endif()
if (NOT CMAKE_REQUIRED_INCLUDES)
	set(CMAKE_REQUIRED_INCLUDES "")
endif()
if (NOT CMAKE_REQUIRED_LIBRARIES)
	set(CMAKE_REQUIRED_LIBRARIES "")
endif()

CHECK_C_SOURCE_COMPILES("#include <stdint.h> 
	int main(void) {
		intptr_t test = 1;
		return 0;
	}" LWS_HAS_INTPTR_T)

if ((CMAKE_C_COMPILER_ID MATCHES "Clang") OR
    (CMAKE_CXX_COMPILER_ID MATCHES "Clang"))
	set(COMPILER_IS_CLANG ON)
endif()

if (LWS_HAVE_PTHREAD_H AND NOT LWS_PLAT_FREERTOS)
	CHECK_C_SOURCE_COMPILES("
		#ifndef _GNU_SOURCE
		#define _GNU_SOURCE
		#endif
		#include <pthread.h>
		int main(void) {
		#ifdef __PTW32_H
			pthread_t th = {0,0};
		#else
			pthread_t th = 0;
		#endif
			pthread_setname_np(th, NULL);
			return 0;
		}" LWS_HAS_PTHREAD_SETNAME_NP)
endif()

CHECK_C_SOURCE_COMPILES("#include <stddef.h>
	#include <getopt.h>
	int main(void) {
		void *p = (void *)getopt_long;
		return p != NULL;
	}" LWS_HAS_GETOPT_LONG)

CHECK_C_SOURCE_COMPILES("#include <linux/rtnetlink.h>
	int main(void) {
		int test = RTA_PREF;
		return 0;
	}" LWS_HAVE_RTA_PREF)

CHECK_C_SOURCE_COMPILES("#include <sys/types.h>
	int main(void) {
		suseconds_t x = 0;
		return (int)x;
	}" LWS_HAVE_SUSECONDS_T)

if (NOT PID_T_SIZE)
	set(pid_t int)
endif()

if (NOT SIZE_T_SIZE)
	set(size_t "unsigned int")
endif()

if (NOT LWS_HAVE_MALLOC)
	set(malloc rpl_malloc)
endif()

if (NOT LWS_HAVE_REALLOC)
	set(realloc rpl_realloc)
endif()




if (CMAKE_COMPILER_IS_GNUCC OR CMAKE_COMPILER_IS_GNUCXX OR COMPILER_IS_CLANG)
    include (CheckCCompilerFlag)
    CHECK_C_COMPILER_FLAG(-fvisibility=hidden LWS_HAVE_VISIBILITY)
    if (LWS_WITH_FANALYZER)
	    CHECK_C_COMPILER_FLAG(-fanalyzer LWS_HAVE_FANALYZER)
    endif()
    if (LWS_HAVE_VISIBILITY)
                set(VISIBILITY_FLAG -fvisibility=hidden)
    endif()
    if (LWS_WITH_GCOV)
	    set (GCOV_FLAGS "-fprofile-arcs -ftest-coverage ")
    else()
	    set(GCOV_FLAGS "")
    endif()

	if (LWS_WITH_ASAN)
		#
		# Undefined behaviour stops the program with its report, rather
		# than a trap: a trap is a bare SIGILL with nothing to read, and
		# the checks clang can't trap on (eg, -fsanitize=function) were
		# left as log lines the test ran past.
		#
		set (ASAN_FLAGS "-fsanitize=address -fsanitize=undefined -fsanitize-address-use-after-scope -fno-sanitize-recover=undefined")
		if (NOT COMPILER_IS_CLANG)
			set (ASAN_FLAGS "${ASAN_FLAGS} -fsanitize=pointer-compare -fsanitize=pointer-subtract -fsanitize=leak")
		endif()
		message("Enabling ASAN")
	else()
		set(ASAN_FLAGS "")
	endif()

	check_c_compiler_flag("-Wignored-qualifiers" LWS_GCC_HAS_IGNORED_QUALIFIERS)
	check_c_compiler_flag("-Wtype-limits" LWS_GCC_HAS_TYPE_LIMITS)
	check_c_compiler_flag("-Wno-deprecated-declarations" LWS_GCC_HAS_NO_DEPRECATED_DECLARATIONS)

	if (LWS_GCC_HAS_IGNORED_QUALIFIERS)
		set(CMAKE_C_FLAGS "-Wignored-qualifiers ${CMAKE_C_FLAGS}" )
	endif()

	if (LWS_GCC_HAS_TYPE_LIMITS)
		set(CMAKE_C_FLAGS "-Wtype-limits ${CMAKE_C_FLAGS}" )
	endif()

	if (LWS_WITH_FANALYZER AND LWS_HAVE_FANALYZER)
		set(CMAKE_C_FLAGS "-fanalyzer ${CMAKE_C_FLAGS}" )
	endif()

	if (CMAKE_COMPILER_IS_CLANG OR CMAKE_C_COMPILER_VERSION VERSION_GREATER 4.4)
		set(CMAKE_C_FLAGS "-Wuninitialized ${CMAKE_C_FLAGS}")
	endif()

	# always warn all and generate debug info
	if (UNIX AND NOT LWS_PLAT_FREERTOS)
		set(CMAKE_C_FLAGS "-Wall -Wextra -Wno-unused-parameter -Wconversion -Wsign-compare -Wstrict-aliasing ${VISIBILITY_FLAG} -Wundef ${GCOV_FLAGS} ${CMAKE_C_FLAGS} ${ASAN_FLAGS}" )
		set(CMAKE_CXX_FLAGS "-Wall -Wextra -Wno-unused-parameter -Wconversion -Wsign-compare -Wstrict-aliasing ${VISIBILITY_FLAG} -Wundef ${GCOV_FLAGS} ${CMAKE_CXX_FLAGS} ${ASAN_FLAGS}" )
	else()
		set(CMAKE_C_FLAGS "-Wall -Wsign-compare ${VISIBILITY_FLAG} ${GCOV_FLAGS} ${CMAKE_C_FLAGS}" )
		set(CMAKE_CXX_FLAGS "-Wall -Wsign-compare ${VISIBILITY_FLAG} ${GCOV_FLAGS} ${CMAKE_CXX_FLAGS} ${ASAN_FLAGS}" )
	endif()

	if (PICO_SDK_PATH)
		set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Wno-unused-parameter -Wconversion -Wsign-compare -Wstrict-aliasing -Wundef -nolibc")
	endif()

	#
	# backtrace() walks the stack by unwind tables.  Most targets emit
	# them for C anyway, but eg 32-bit ARM doesn't unless asked, and then
	# the crash backtrace has no frames in it at all.
	#
	if (LWS_WITH_CRASH_BACKTRACE AND NOT WIN32)
		CHECK_C_COMPILER_FLAG(-funwind-tables LWS_HAVE_FUNWIND_TABLES)
		if (LWS_HAVE_FUNWIND_TABLES)
			set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -funwind-tables")
		endif()
	endif()

	if (ESP_PLATFORM AND (CONFIG_IDF_TARGET_ESP32 OR CONFIG_IDF_TARGET_ESP32S2 OR CONFIG_IDF_TARGET_ESP32S3))
		set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -mlongcalls")
	endif()

	if ("${DISABLE_WERROR}" STREQUAL "OFF")
		set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Werror")
	endif()

	if (LWS_SUPPRESS_DEPRECATED_API_WARNINGS)
		set(CMAKE_C_FLAGS "-Wno-deprecated ${CMAKE_C_FLAGS}")
		set(CMAKE_CXX_FLAGS "-Wno-deprecated ${CMAKE_CXX_FLAGS}")
		if (LWS_GCC_HAS_NO_DEPRECATED_DECLARATIONS)
			set(CMAKE_C_FLAGS "-Wno-deprecated-declarations ${CMAKE_C_FLAGS}")
			set(CMAKE_CXX_FLAGS "-Wno-deprecated-declarations ${CMAKE_CXX_FLAGS}")
		endif()
	endif()
endif ()

if ((CMAKE_COMPILER_IS_GNUCC OR CMAKE_COMPILER_IS_GNUCXX) AND NOT LWS_WITHOUT_TESTAPPS)
	if (UNIX AND LWS_HAVE_PTHREAD_H AND NOT (${CMAKE_SYSTEM_NAME} MATCHES "QNX"))
	# jeez clang understands -pthread but dies if he sees it at link time!
	# http://stackoverflow.com/questions/2391194/what-is-gs-pthread-equiv-in-clang
	set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -pthread" )
	# list(APPEND LIB_LIST_AT_END -lpthread)
    endif()
endif()

if (COMPILER_IS_CLANG)

	# otherwise osx blows a bunch of openssl deprecated api errors
	set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-deprecated-declarations" )
	if (UNIX AND LWS_HAVE_PTHREAD_H)
		set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -pthread -Wno-error=unused-command-line-argument" )
		set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -pthread -Wno-error=unused-command-line-argument" )
	endif()
endif()

if (LWS_WITH_ASAN)
	set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} ${ASAN_FLAGS}")
	set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} ${ASAN_FLAGS}")
endif()

#
# Apple's ld (Xcode 15 and later) warns when a library is on the link line
# more than once.  lws's targets pass their dependencies on to what links
# them, and apps also add LIBWEBSOCKETS_DEP_LIBS, which can repeat some of
# them: harmless, each is used once, but a warning nobody should act on.
# Older ld doesn't know the switch, so only use it if the linker takes it.
#
if (APPLE AND NOT CMAKE_VERSION VERSION_LESS 3.14)
	set(_lws_req_lo ${CMAKE_REQUIRED_LINK_OPTIONS})
	set(CMAKE_REQUIRED_LINK_OPTIONS "-Wl,-no_warn_duplicate_libraries")
	CHECK_C_SOURCE_COMPILES("int main(void) { return 0; }"
				LWS_LD_NO_WARN_DUPLICATE_LIBRARIES)
	set(CMAKE_REQUIRED_LINK_OPTIONS ${_lws_req_lo})
	if (LWS_LD_NO_WARN_DUPLICATE_LIBRARIES)
		foreach(_lws_lf EXE SHARED MODULE)
			set(CMAKE_${_lws_lf}_LINKER_FLAGS
			    "${CMAKE_${_lws_lf}_LINKER_FLAGS} -Wl,-no_warn_duplicate_libraries")
		endforeach()
	endif()
endif()

if (${CMAKE_SYSTEM_NAME} MATCHES "SunOS")
		list(APPEND LIB_LIST_AT_END -lsocket)
		if ((CMAKE_COMPILER_IS_GNUCC OR CMAKE_COMPILER_IS_GNUCXX))
			set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-conversion")
		endif()
endif()

if (WINCE)
	list(APPEND LIB_LIST_AT_END ws2.lib)
elseif (WIN32)
	list(APPEND LIB_LIST_AT_END ws2_32.lib userenv.lib psapi.lib iphlpapi.lib crypt32.lib)
endif()

if (MSVC)
	# Turn off pointless microsoft security warnings.
	add_definitions(-D_CRT_SECURE_NO_DEPRECATE -D_CRT_NONSTDC_NO_DEPRECATE)
	# Fail the build if any warnings, unless DISABLE_WERROR is set (mirrors
	# the GCC/Clang -Werror gating above).
	if ("${DISABLE_WERROR}" STREQUAL "OFF")
		add_compile_options(/W3 /WX)
	else()
		add_compile_options(/W3)
	endif()
	# Unbreak MSVC broken preprocessor __VA_ARGS__ behaviour
	if (MSVC_VERSION GREATER 1925)
		add_compile_options(/Zc:preprocessor /wd5105)
	else()
		add_compile_options(/experimental:preprocessor /wd5105)
	endif()
	# Prebuilt third-party static libs, eg, mbedtls, often name .pdb files
	# for their debug info that weren't installed with them.  The linker
	# then warns LNK4099 for every object it takes from them and links it
	# without debug info, which is all it can do: the warning says nothing
	# about lws, and comes from every link
	foreach (lt EXE SHARED MODULE)
		set(CMAKE_${lt}_LINKER_FLAGS "${CMAKE_${lt}_LINKER_FLAGS} /ignore:4099")
	endforeach()
	if (LWS_MSVC_STATIC_RUNTIME AND NOT LWS_WITH_STATIC)
		message(FATAL_ERROR "Incompatible options: when LWS_MSVC_STATIC_RUNTIME=ON, must also set LWS_WITH_STATIC=ON")
	endif()
	if (LWS_MSVC_STATIC_RUNTIME)
		if (LWS_WITH_SHARED)
			message(FATAL_ERROR "Incompatible options: when LWS_MSVC_STATIC_RUNTIME=ON, must also set LWS_WITH_SHARED=OFF")
		endif()
		if (${CMAKE_VERSION} VERSION_GREATER 3.15 OR ${CMAKE_VERSION} VERSION_EQUAL 3.15)
			set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded$<$<CONFIG:Debug>:Debug>)
		else()
			# Link the runtime library statically so that MSVCR*.DLL is not required at runtime.
			# https://msdn.microsoft.com/en-us/library/2kzt1wy3.aspx
			# This is achieved by replacing msvc option /MD with /MT and /MDd with /MTd
			# http://www.cmake.org/Wiki/CMake_FAQ#How_can_I_build_my_MSVC_application_with_a_static_runtime.3F
			foreach (flag_var
					CMAKE_CXX_FLAGS CMAKE_CXX_FLAGS_DEBUG CMAKE_CXX_FLAGS_RELEASE
					CMAKE_CXX_FLAGS_MINSIZEREL CMAKE_CXX_FLAGS_RELWITHDEBINFO)
				if(${flag_var} MATCHES "/MD")
					string(REGEX REPLACE "/MD" "/MT" ${flag_var} "${${flag_var}}")
				endif()
			endforeach()
		endif()
	else()
		set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded$<$<CONFIG:Debug>:Debug>DLL)
	endif()
endif(MSVC)

if (MINGW)
	set(LWS_MINGW_SUPPORT 1)
	set(CMAKE_C_FLAGS "-D__USE_MINGW_ANSI_STDIO ${CMAKE_C_FLAGS}")
	add_definitions(-DWINVER=0x0A00 -D_WIN32_WINNT=0x0A00)
endif()

if (HDR_PRIVATE)
	source_group("Headers Private"  FILES ${HDR_PRIVATE})
endif()
if (HDR_PUBLIC)
	source_group("Headers Public"   FILES ${HDR_PUBLIC})
endif()
if (SOURCES)
	source_group("Sources"          FILES ${SOURCES})
endif()
if (RESOURCES)
	source_group("Resources"        FILES ${RESOURCES})
endif()


#
# ZLIB (needed for deflate extension and if LWS_WITH_HTTP_STREAM_COMPRESSION)
#
if (LWS_WITH_ZLIB)
	if (NOT ZLIB_FOUND)
		if (LWS_WITH_MINIZ)
			find_package(Miniz REQUIRED)
			set(ZLIB_INCLUDE_DIRS ${MINIZ_INCLUDE_DIR})
			set(ZLIB_LIBRARIES ${MINIZ_LIBRARIES})
		else()
			find_package(ZLIB REQUIRED)
		endif()
	endif()
	message("zlib/miniz include dirs: ${ZLIB_INCLUDE_DIRS}")
	message("zlib/miniz libraries: ${ZLIB_LIBRARIES}")
	include_directories(${ZLIB_INCLUDE_DIRS})
	# done later at end of link list
	# list(APPEND LIB_LIST ${ZLIB_LIBRARIES})
	set(CMAKE_REQUIRED_LIBRARIES ${CMAKE_REQUIRED_LIBRARIES} ${ZLIB_LIBRARIES})
	list(APPEND LIB_LIST_AT_END ${ZLIB_LIBRARIES})
endif()


if (LWS_WITH_FSMOUNT AND ${CMAKE_SYSTEM_NAME} STREQUAL "Linux")
	if (NOT LWS_LIBMOUNT_INCLUDE_DIRS STREQUAL "")
		include_directories(${LWS_LIBMOUNT_INCLUDE_DIRS})
		message("libmount include dir: ${LWS_LIBMOUNT_INCLUDE_DIRS}")
	endif()
	if (NOT LWS_LIBMOUNT_LIBRARIES STREQUAL "")
		message("libmount libraries: ${LWS_LIBMOUNT_LIBRARIES}")
		list(APPEND LIB_LIST ${LWS_LIBMOUNT_LIBRARIES})
	else()
		list(APPEND LIB_LIST mount)
	endif()
endif()


if (LWS_WITH_SQLITE3)
	if (NOT SQLITE3_FOUND)
		find_path(SQLITE3_INCLUDE_DIRS NAMES sqlite3.h)
		find_library(SQLITE3_LIBRARIES NAMES sqlite3)
		if(SQLITE3_INCLUDE_DIRS AND SQLITE3_LIBRARIES)
			set(SQLITE3_FOUND 1)
		endif()
	endif()
	message("sqlite3 include dir: ${SQLITE3_INCLUDE_DIRS}")
	message("sqlite3 libraries: ${SQLITE3_LIBRARIES}")
	include_directories("${SQLITE3_INCLUDE_DIRS}")
	list(APPEND LIB_LIST ${SQLITE3_LIBRARIES})
endif()


if (LWS_WITH_HUBBUB)
	find_library(LIBHUBBUB_LIBRARIES NAMES hubbub)
	list(APPEND LIB_LIST ${LIBHUBBUB_LIBRARIES} )
endif()

if (LWS_WITH_PLUGINS_BUILTIN)
	add_subdirectory(plugins)

	set(PLUGIN_EXTERNS "")
	set(PLUGIN_PTRS "")
	foreach(PLUGIN ${LWS_BUILTIN_PLUGIN_NAMES})
		string(REGEX MATCH "^[^_-]+[-_](.*)$" MATCHED "${PLUGIN}")
		set(PLUGIN_STRUCT_NAME ${CMAKE_MATCH_1})
		string(APPEND PLUGIN_EXTERNS "extern const lws_plugin_protocol_t ${PLUGIN_STRUCT_NAME};\n")
		string(APPEND PLUGIN_PTRS "    &${PLUGIN_STRUCT_NAME},\n")
	endforeach()

	set(PLUGIN_BUILTIN_C_CONTENT "
/* Generated by CMake */
#include <libwebsockets.h>
${PLUGIN_EXTERNS}
const lws_plugin_protocol_t *builtin_pcols[] = {
${PLUGIN_PTRS}
    NULL
};
")
	file(WRITE "${PROJECT_BINARY_DIR}/lws_builtin_plugin_pcols.c" "${PLUGIN_BUILTIN_C_CONTENT}")
	list(APPEND SOURCES "${PROJECT_BINARY_DIR}/lws_builtin_plugin_pcols.c")

	# plugins built into the lib may need extra libs (eg, hls -> ffmpeg)
	if (LWS_PLUGIN_BUILTIN_LIBS)
		list(APPEND LIB_LIST ${LWS_PLUGIN_BUILTIN_LIBS})
	endif()
endif()


#
# Append the "at end" pieces to the lib list
#
list(APPEND LIB_LIST ${LIB_LIST_AT_END})

#
# Second-level CMakeLists
#

if (LWS_WITH_FUZZERS)
	#
	# Instrument the whole lib for libFuzzer coverage + ASan + UBSan, for
	# the targets in ./fuzz.  The fuzz targets themselves add the libFuzzer
	# runtime when they link.  Requires clang and libclang-rt-*-dev.
	#
	# UBSan doesn't recover, so undefined behaviour (signed overflow, a
	# shift past the width, an index past a fixed array...) is a finding
	# with its report and artifact like any ASan one, not a log line the
	# fuzzer runs past.  Not -fsanitize-undefined-trap-on-error: a trap is
	# a bare SIGILL with no report.
	#
	set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g")
endif()

include_directories("${PROJECT_SOURCE_DIR}/lib")
add_subdirectory(lib)

if (LWS_DEP_LIB_PATHS)
	link_directories(${LWS_DEP_LIB_PATHS})
endif()

if(WIN32 AND NOT CYGWIN)
  set(DEF_INSTALL_CMAKE_DIR cmake)
else()
  set(DEF_INSTALL_CMAKE_DIR ${CMAKE_INSTALL_LIBDIR}/cmake/libwebsockets)
endif()
                
message(STATUS "LWS_BUILTIN_PLUGIN_NAMES: ${LWS_BUILTIN_PLUGIN_NAMES}")
message(STATUS "CONFIG_SCOPE: ${LWS_BUILTIN_PLUGIN_NAMES}")
message("LWS_HAVE_SSL_set_tlsext_host_name: ${LWS_HAVE_SSL_set_tlsext_host_name}")
configure_file(${PROJECT_SOURCE_DIR}/cmake/LwsCheckRequirements.cmake
		${PROJECT_BINARY_DIR}${CMAKE_FILES_DIRECTORY}/LwsCheckRequirements.cmake
		@ONLY)
		
message(STATUS "LWS_BUILTIN_PLUGIN_NAMES: ${LWS_BUILTIN_PLUGIN_NAMES}")
message(STATUS "CONFIG_SCOPE: ${LWS_BUILTIN_PLUGIN_NAMES}")
message("LWS_HAVE_SSL_set_tlsext_host_name: ${LWS_HAVE_SSL_set_tlsext_host_name}")
configure_file(${PROJECT_SOURCE_DIR}/cmake/LwsCheckRequirements.cmake
		${PROJECT_BINARY_DIR}/LwsCheckRequirements.cmake
		@ONLY)  

# Generate version info for both build-tree and install-tree.
message(STATUS "LWS_BUILTIN_PLUGIN_NAMES: ${LWS_BUILTIN_PLUGIN_NAMES}")
message(STATUS "CONFIG_SCOPE: ${LWS_BUILTIN_PLUGIN_NAMES}")
message("LWS_HAVE_SSL_set_tlsext_host_name: ${LWS_HAVE_SSL_set_tlsext_host_name}")
configure_file(${PROJECT_SOURCE_DIR}/cmake/libwebsockets-config-version.cmake.in
                ${PROJECT_BINARY_DIR}/libwebsockets-config-version.cmake 
                @ONLY)

#
# The public headers include those of the TLS provider and, for a builtin
# libuv build, libuv's: consumers (and their require_lws_config() probes)
# need those directories on their include path too, not only lws's own,
# since eg homebrew keeps them outside the compiler's default search.
# The lib subdir collected them into LWS_PUBLIC_INCLUDES.
#
set(LWS_DEP_INCLUDE_DIRS ${LWS_PUBLIC_INCLUDES})
if (LWS_DEP_INCLUDE_DIRS)
	list(REMOVE_DUPLICATES LWS_DEP_INCLUDE_DIRS)
endif()

# Generate the config file for the build-tree.
set(LWS__INCLUDE_DIRS 
    "${PROJECT_SOURCE_DIR}/include"
    "${PROJECT_BINARY_DIR}/include"
    "${PROJECT_SOURCE_DIR}/lib"
    "${PROJECT_BINARY_DIR}"
    ${LWS_DEP_INCLUDE_DIRS})
set(LIBWEBSOCKETS_INCLUDE_DIRS ${LWS__INCLUDE_DIRS} CACHE PATH "Libwebsockets include directories")
message(STATUS "LWS_BUILTIN_PLUGIN_NAMES: ${LWS_BUILTIN_PLUGIN_NAMES}")
message(STATUS "CONFIG_SCOPE: ${LWS_BUILTIN_PLUGIN_NAMES}")
message("LWS_HAVE_SSL_set_tlsext_host_name: ${LWS_HAVE_SSL_set_tlsext_host_name}")
configure_file(${PROJECT_SOURCE_DIR}/cmake/libwebsockets-config.cmake.in
                ${PROJECT_BINARY_DIR}/libwebsockets-config.cmake 
                @ONLY)
set(LWS_INSTALL_CMAKE_DIR ${DEF_INSTALL_CMAKE_DIR} CACHE PATH "Installation directory for CMake files")

# Export targets (This is used for other CMake projects to easily find the libraries and include files).
if (LWS_WITH_EXPORT_LWSTARGETS)
    export(TARGETS ${LWS_LIBRARIES}
            FILE "${PROJECT_BINARY_DIR}/LibwebsocketsTargets.cmake")
endif()



set(libwebsockets_DIR ${PROJECT_BINARY_DIR})
set(CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}/cmake")
message("DIR ${libwebsockets_DIR} CMP ${CMAKE_MODULE_PATH}")

if (LWS_WITH_MINIMAL_EXAMPLES)
	if (LWS_WITH_SECURE_STREAMS)
		add_subdirectory(minimal-examples)
	endif()
	add_subdirectory(minimal-examples-lowlevel)
endif()

if (NOT LWS_WITHOUT_TESTAPPS)
	add_subdirectory(test-apps)
endif()

if (LWS_WITH_FUZZERS)
	add_subdirectory(fuzz)
endif()

if (NOT LWS_WITH_PLUGINS_BUILTIN)
add_subdirectory(plugins)
endif()
add_subdirectory(lwsws)
if (PICO_SDK_PATH)
	link_libraries(pico_stdlib PRIVATE)
endif()

if (LWS_WITH_MCUFONT_ENCODER)
	add_subdirectory(contrib/mcufont/encoder)
	# a server using plugins/protocol_lws_mcufonts runs it to make pages
	install(TARGETS lws-mcufont-encoder
		RUNTIME DESTINATION "${LWS_INSTALL_BIN_DIR}" COMPONENT dev)
endif()

#
# Commands ctest runs before it starts any test, that tests' CMakeLists
# register in LWS_CTEST_PRE_TEST, eg, api-test-plugins loading the plugins
# once.  Each is a whole command line, quoted as it needs.  ctest reads them
# from CTestCustom.cmake where it runs, and runs no tests if one fails.
#

get_property(_lws_pre_test GLOBAL PROPERTY LWS_CTEST_PRE_TEST)
if (_lws_pre_test)
	set(_lws_ctc "set(CTEST_CUSTOM_PRE_TEST")
	foreach(_c ${_lws_pre_test})
		string(REPLACE "\\" "\\\\" _c "${_c}")
		string(REPLACE "\"" "\\\"" _c "${_c}")
		string(APPEND _lws_ctc "\n\t\"${_c}\"")
	endforeach()
	file(GENERATE OUTPUT "${PROJECT_BINARY_DIR}/CTestCustom.cmake"
		      CONTENT "${_lws_ctc})\n")
endif()

# Generate the lws_config.h that includes all the public compilation settings.
message(STATUS "LWS_BUILTIN_PLUGIN_NAMES: ${LWS_BUILTIN_PLUGIN_NAMES}")
message(STATUS "CONFIG_SCOPE: ${LWS_BUILTIN_PLUGIN_NAMES}")
message("LWS_HAVE_SSL_set_tlsext_host_name: ${LWS_HAVE_SSL_set_tlsext_host_name}")
configure_file(
       "${PROJECT_SOURCE_DIR}/cmake/lws_config.h.in"
       "${PROJECT_BINARY_DIR}/lws_config.h")
       
add_custom_command(
		OUTPUT ${PROJECT_BINARY_DIR}/include/lws_config.h
			${PROJECT_BINARY_DIR}/include/libwebsockets.h
		COMMENT "Creating build include dir"
		COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_SOURCE_DIR}/include/libwebsockets.h
     			${CMAKE_CURRENT_BINARY_DIR}/include/libwebsockets.h
		COMMAND ${CMAKE_COMMAND} -E copy_directory ${CMAKE_CURRENT_SOURCE_DIR}/include/libwebsockets/
			${CMAKE_CURRENT_BINARY_DIR}/include/libwebsockets
		COMMAND ${CMAKE_COMMAND} -E copy ${PROJECT_BINARY_DIR}/lws_config.h
     			${CMAKE_CURRENT_BINARY_DIR}/include/lws_config.h
		MAIN_DEPENDENCY ${PROJECT_BINARY_DIR}/lws_config.h
		DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/include/libwebsockets.h
)

add_custom_target(GENHDR DEPENDS  ${PROJECT_BINARY_DIR}/include/lws_config.h)
if (CMAKE_VERSION VERSION_GREATER_EQUAL 3.15)
    set_property(TARGET GENHDR APPEND PROPERTY ADDITIONAL_CLEAN_FILES
	    "${PROJECT_BINARY_DIR}/include/libwebsockets")
endif()


file(GLOB HDR_PUBLIC1 RELATIVE ${CMAKE_CURRENT_SOURCE_DIR} include/libwebsockets/*.h)
file(GLOB HDR_PUBLIC2 RELATIVE ${CMAKE_CURRENT_SOURCE_DIR} include/libwebsockets.h)
file(GLOB HDR_PUBLIC3 RELATIVE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR}/include/lws_config.h)
list(APPEND HDR_PUBLIC ${HDR_PUBLIC1} ${HDR_PUBLIC2} ${HDR_PUBLIC3})

set_source_files_properties(${HDR_PUBLIC} PROPERTIES GENERATED 1)

if (LWS_WITH_STATIC)
	add_dependencies(websockets GENHDR)
endif()
if (LWS_WITH_SHARED)
	add_dependencies(websockets_shared GENHDR)
endif()

if (LWS_ONLY_SSPC)
		target_compile_definitions(websockets PUBLIC STANDALONE)
endif()


#
#
# Installation preparations.
#

export(PACKAGE libwebsockets)

install(DIRECTORY include/libwebsockets
	DESTINATION "${LWS_INSTALL_INCLUDE_DIR}" COMPONENT dev)

# the mcufont repository: faces an app can register from storage at runtime
# with lws_fonts_register_dir(cx, LWS_FONTS_DIR)
if (LWS_WITH_DLO)
	install(DIRECTORY contrib/mcufont/fonts/
		DESTINATION "${LWS_INSTALL_FONTS_DIR}" COMPONENT examples
		FILES_MATCHING PATTERN "*.mcufont")
endif()
install(FILES ${PROJECT_BINARY_DIR}/include/libwebsockets.h ${PROJECT_BINARY_DIR}/include/lws_config.h
	DESTINATION "${LWS_INSTALL_INCLUDE_DIR}" COMPONENT dev)
install(CODE "
	execute_process(COMMAND useradd -r -M lwsws-priv ERROR_QUIET)
	execute_process(COMMAND useradd -r -M lwsws ERROR_QUIET)
")

# Generate the config file for the installation tree.
get_filename_component(LWS_ABSOLUTE_INSTALL_CMAKE_DIR ${LWS_INSTALL_CMAKE_DIR} ABSOLUTE)
get_filename_component(LWS_ABSOLUTE_INSTALL_INCLUDE_DIR ${LWS_INSTALL_INCLUDE_DIR} ABSOLUTE)
file(RELATIVE_PATH 
    REL_INCLUDE_DIR 
    "${LWS_ABSOLUTE_INSTALL_CMAKE_DIR}"
    "${LWS_ABSOLUTE_INSTALL_INCLUDE_DIR}") # Calculate the relative directory from the cmake dir.

if (DEFINED REL_INCLUDE_DIR)
    set(LWS__INCLUDE_DIRS "\${LWS_CMAKE_DIR}/${REL_INCLUDE_DIR}" ${LWS_DEP_INCLUDE_DIRS})
endif()

set(STRIPPED_LIB_LIST_AT_END "")
foreach(lib_path IN LISTS LIB_LIST_AT_END)
    if(IS_ABSOLUTE "${lib_path}" AND "${lib_path}" MATCHES "\\.framework$")
        # a mac framework found by find_library: it is linked by name
        # with -framework, not as a library
        get_filename_component(lib_name "${lib_path}" NAME_WE)
        list(APPEND STRIPPED_LIB_LIST_AT_END "-framework ${lib_name}")
    elseif(IS_ABSOLUTE "${lib_path}" AND NOT "${lib_path}" MATCHES "^-")
        get_filename_component(lib_name "${lib_path}" NAME_WE)
        string(REGEX REPLACE "^lib" "" lib_name "${lib_name}")
        list(APPEND STRIPPED_LIB_LIST_AT_END "-l${lib_name}")
    else()
        list(APPEND STRIPPED_LIB_LIST_AT_END "${lib_path}")
    endif()
endforeach()
set(LIB_LIST_AT_END ${STRIPPED_LIB_LIST_AT_END})

message(STATUS "LWS_BUILTIN_PLUGIN_NAMES: ${LWS_BUILTIN_PLUGIN_NAMES}")
message(STATUS "CONFIG_SCOPE: ${LWS_BUILTIN_PLUGIN_NAMES}")
message("LWS_HAVE_SSL_set_tlsext_host_name: ${LWS_HAVE_SSL_set_tlsext_host_name}")
configure_file(${PROJECT_SOURCE_DIR}/cmake/libwebsockets-config.cmake.in
                ${PROJECT_BINARY_DIR}${CMAKE_FILES_DIRECTORY}/libwebsockets-config.cmake
                @ONLY)

set_target_properties(${LWS_LIBRARIES}
		PROPERTIES PUBLIC_HEADER "${HDR_PUBLIC}")

# Install the LibwebsocketsConfig.cmake and LibwebsocketsConfigVersion.cmake
install(FILES
               "${PROJECT_BINARY_DIR}${CMAKE_FILES_DIRECTORY}/libwebsockets-config.cmake"
               "${PROJECT_BINARY_DIR}/libwebsockets-config-version.cmake"
               "${PROJECT_BINARY_DIR}${CMAKE_FILES_DIRECTORY}/LwsCheckRequirements.cmake"
               DESTINATION "${LWS_INSTALL_CMAKE_DIR}" COMPONENT dev)

# Install exports for the install-tree.
if (LWS_WITH_EXPORT_LWSTARGETS)
    install(EXPORT LibwebsocketsTargets
            DESTINATION "${LWS_INSTALL_CMAKE_DIR}" COMPONENT dev)

    # CMake inherently bakes absolute SYSROOT paths into exported target configurations
    # when INTERFACE_LINK_LIBRARIES are resolved. We scrub them here natively so downstream
    # cross-compilation environments (like Yocto) don't flag them as buildpath QA errors.
    install(CODE "
        if(DEFINED ENV{DESTDIR})
            set(DESTDIR \"\$ENV{DESTDIR}/\")
        else()
            set(DESTDIR \"\")
        endif()

        set(SYSROOT_PATH \"${CMAKE_SYSROOT}\")
        if (NOT SYSROOT_PATH STREQUAL \"\")
            file(GLOB TARGET_CMAKES \"\${DESTDIR}\${CMAKE_INSTALL_PREFIX}/${LWS_INSTALL_CMAKE_DIR}/*.cmake\")
            foreach(TARGET_CMAKE \${TARGET_CMAKES})
                file(READ \"\${TARGET_CMAKE}\" TARGET_CMAKE_CONTENT)
                string(REPLACE \"\${SYSROOT_PATH}\" \"\" TARGET_CMAKE_CONTENT \"\${TARGET_CMAKE_CONTENT}\")
                file(WRITE \"\${TARGET_CMAKE}\" \"\${TARGET_CMAKE_CONTENT}\")
            endforeach()
        endif()
    " COMPONENT dev)
endif()

# build subdir is not part of sources
set(CPACK_SOURCE_IGNORE_FILES $(CPACK_SOURCE_IGNORE_FILES) "/.git/" "/build/" "\\\\.tgz$" "\\\\.tar\\\\.gz$")

# Most people are more used to "make dist" compared to "make package_source"
# Target names are global: only claim generic ones when we are top-level
if (CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
	add_custom_target(dist COMMAND "${CMAKE_MAKE_PROGRAM}" package_source)
endif()

# "make coverage": summarize the gcov counters left by the last ctest run in
# this tree, see READMEs/README.coverage.md
if (LWS_WITH_GCOV AND CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
	find_program(LWS_PYTHON3 NAMES python3 python)
	if (LWS_PYTHON3)
		add_custom_target(coverage
			COMMAND ${LWS_PYTHON3} ${PROJECT_SOURCE_DIR}/scripts/coverage-report.py
			WORKING_DIRECTORY ${PROJECT_BINARY_DIR}
			COMMENT "Summarizing coverage from the last ctest run"
			VERBATIM)
	endif()
endif()



# This must always be last!
include(CPack)
