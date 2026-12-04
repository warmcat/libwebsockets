project(lws-api-test-extip-nonce C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-extip-nonce)
set(SRCS main.c)

#
# The extip client only takes a reply that echoes its request's nonce, and the
# server answers only requests that carry one
#
set(requirements 1)
require_lws_config(LWS_WITH_EXTIP 1 requirements)
require_lws_config(LWS_WITH_UDP 1 requirements)
require_lws_config(LWS_WITH_SYS_ASYNC_DNS 1 requirements)
require_lws_config(LWS_WITH_SYS_SMD 1 requirements)

if (requirements)
	add_executable(${SAMP} ${SRCS})
	# the plugin under test, built in
	target_include_directories(${SAMP} PRIVATE
		${CMAKE_SOURCE_DIR}/plugins/protocol_lws_extip)

	# two udp ports: the plugin's server, then the test's own socket
	lws_get_free_ports(PORT_EXTIP_NONCE 2)
	add_test(NAME api-test-extip-nonce
		 COMMAND lws-api-test-extip-nonce --port ${PORT_EXTIP_NONCE})
	set_tests_properties(api-test-extip-nonce PROPERTIES TIMEOUT 60)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()
endif()
