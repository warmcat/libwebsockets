project(lws-api-test-quic-reset-key C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-quic-reset-key)
set(SRCS main.c)

#
# two vhosts with quic listeners, and a udp probe asking both for resets
#
set(requirements 1)
require_lws_config(LWS_ROLE_H3 1 requirements)
require_lws_config(LWS_WITHOUT_SERVER 0 requirements)
require_lws_config(LWS_WITH_IPV4 1 requirements)

if (requirements AND NOT WIN32)
	add_executable(${SAMP} ${SRCS})

	set(QRK_CERTS ${CMAKE_SOURCE_DIR}/minimal-examples-lowlevel/api-tests/api-test-ws-close)

	# the two vhosts' listeners
	lws_get_free_ports(PORT_QRK 2)

	add_test(NAME api-test-quic-reset-key
		 COMMAND lws-api-test-quic-reset-key
			 -p ${PORT_QRK}
			 --cert ${QRK_CERTS}/localhost-100y.cert
			 --key ${QRK_CERTS}/localhost-100y.key)
	set_tests_properties(api-test-quic-reset-key PROPERTIES TIMEOUT 20)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()
endif()
