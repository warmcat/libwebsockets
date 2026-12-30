project(lws-api-test-h3-iface C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-h3-iface)
set(SRCS main.c)

#
# An h3 vhost given an iface by name is reached over quic at the iface's
# addresses, also the one it gets after the vhost was created.  The h3 client
# is in the same process.  It makes the iface in a user and network namespace
# of its own, so Linux only.  It exits 77, skipped, where it can't make it.
#
set(requirements 1)
require_lws_config(LWS_ROLE_H3 1 requirements)
require_lws_config(LWS_WITH_CLIENT 1 requirements)
require_lws_config(LWS_WITHOUT_SERVER 0 requirements)
require_lws_config(LWS_WITH_IPV4 1 requirements)
require_lws_config(LWS_WITH_IPV6 1 requirements)

if (requirements AND CMAKE_SYSTEM_NAME STREQUAL "Linux")

	add_executable(${SAMP} ${SRCS})

	set(H3I_CERTS ${CMAKE_SOURCE_DIR}/minimal-examples-lowlevel/api-tests/api-test-ws-close)

	add_test(NAME api-test-h3-iface
		 COMMAND lws-api-test-h3-iface
			 --cert ${H3I_CERTS}/localhost-100y.cert
			 --key ${H3I_CERTS}/localhost-100y.key)
	# without netlink, the second address waits for the periodic retry
	set_tests_properties(api-test-h3-iface
			     PROPERTIES TIMEOUT 90 SKIP_RETURN_CODE 77)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()

endif()
