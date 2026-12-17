project(lws-api-test-extip-retry C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-extip-retry)
set(SRCS main.c)

#
# The extip client keeps at it until it has an address: it looks its server
# up again after a failed lookup, and replaces a socket it lost
#
set(requirements 1)
require_lws_config(LWS_WITH_EXTIP 1 requirements)
require_lws_config(LWS_WITH_UDP 1 requirements)
require_lws_config(LWS_WITH_IPV4 1 requirements)
require_lws_config(LWS_WITH_SYS_ASYNC_DNS 1 requirements)
require_lws_config(LWS_WITH_SYS_SMD 1 requirements)

if (requirements)
	add_executable(${SAMP} ${SRCS})
	# the plugin under test, built in
	target_include_directories(${SAMP} PRIVATE
		${CMAKE_SOURCE_DIR}/plugins/protocol_lws_extip)

	# the fake nameserver's udp port, and the fake extip server's
	lws_get_free_port(PORT_EXTIP_RETRY_NS)
	lws_get_free_port(PORT_EXTIP_RETRY_SRV)
	add_test(NAME api-test-extip-retry
		 COMMAND lws-api-test-extip-retry --port ${PORT_EXTIP_RETRY_SRV})
	set_tests_properties(api-test-extip-retry PROPERTIES
			     WORKING_DIRECTORY .
			     ENVIRONMENT "LWS_ASYNCDNS_PORT=${PORT_EXTIP_RETRY_NS};LWS_ASYNCDNS_RESOLV_CONF=extip-retry-resolv.conf"
			     TIMEOUT 60)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()
endif()
