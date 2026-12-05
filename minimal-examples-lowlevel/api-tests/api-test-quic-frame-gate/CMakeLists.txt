project(lws-api-test-quic-frame-gate C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-quic-frame-gate)
set(SRCS main.c)

#
# An h3 server sent Initials, each carrying a frame RFC 9000 12.4 keeps out
# of Initial packets, or one of a type nobody knows, or a PING: it must
# close the first kind with PROTOCOL_VIOLATION, the second with
# FRAME_ENCODING_ERROR, and not the PING's
#
set(requirements 1)
require_lws_config(LWS_ROLE_H3 1 requirements)
require_lws_config(LWS_WITHOUT_SERVER 0 requirements)
require_lws_config(LWS_WITH_GENCRYPTO 1 requirements)
require_lws_config(LWS_WITH_IPV4 1 requirements)

if (requirements AND NOT WIN32)
	add_executable(${SAMP} ${SRCS})

	set(QFG_CERTS ${CMAKE_SOURCE_DIR}/minimal-examples-lowlevel/api-tests/api-test-ws-close)

	lws_get_free_ports(PORT_QFG 1)
	add_test(NAME api-test-quic-frame-gate
		 COMMAND lws-api-test-quic-frame-gate
			 -p ${PORT_QFG}
			 --cert ${QFG_CERTS}/localhost-100y.cert
			 --key ${QFG_CERTS}/localhost-100y.key)
	set_tests_properties(api-test-quic-frame-gate PROPERTIES TIMEOUT 30)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()
endif()
