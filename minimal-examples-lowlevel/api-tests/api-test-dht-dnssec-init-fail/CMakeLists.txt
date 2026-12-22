project(lws-api-test-dht-dnssec-init-fail C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-dht-dnssec-init-fail)
# main.c builds the plugin in itself
set(SRCS main.c)

set(requirements 1)
require_lws_config(LWS_WITH_DHT 1 requirements)
require_lws_config(LWS_WITH_DHT_BACKEND 1 requirements)
require_lws_config(LWS_WITH_JOSE 1 requirements)
require_lws_config(LWS_WITH_GENCRYPTO 1 requirements)
require_lws_config(LWS_WITH_SYS_ASYNC_DNS_DNSSEC 1 requirements)
require_lws_config(LWS_WITH_AUTHORITATIVE_DNS 1 requirements)

if (requirements AND NOT WIN32)

	add_executable(${SAMP} ${SRCS})

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()

	# loopback UDP ports picked at build time, so parallel CI can not collide
	lws_get_free_port(PORT_DHT_INIT_FAIL_A)
	lws_get_free_port(PORT_DHT_INIT_FAIL_B)

	add_test(NAME api-test-dht-dnssec-init-fail COMMAND
		 $<TARGET_FILE:${SAMP}> --port-a ${PORT_DHT_INIT_FAIL_A}
					--port-b ${PORT_DHT_INIT_FAIL_B})
	set_tests_properties(api-test-dht-dnssec-init-fail PROPERTIES
		TIMEOUT 20
		WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
		ENVIRONMENT "LD_LIBRARY_PATH=${CMAKE_BINARY_DIR}/lib")

endif()
