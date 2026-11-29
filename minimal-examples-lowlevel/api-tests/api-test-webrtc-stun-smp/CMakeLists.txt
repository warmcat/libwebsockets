project(lws-api-test-webrtc-stun-smp C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

#
# The lws-webrtc protocol is built into the test from the plugin's source,
# which main.c includes, so it can look at the sessions and pack the STUN
# requests a peer would send
#

set(SAMP lws-api-test-webrtc-stun-smp)
set(SRCS main.c)

set(requirements 1)
require_pthreads(requirements)
require_lws_config(LWS_WITH_WEBRTC 1 requirements)
require_lws_config(LWS_ROLE_WS 1 requirements)
require_lws_config(LWS_WITH_CLIENT 1 requirements)
require_lws_config(LWS_WITH_SERVER 1 requirements)

# its peer is a plain POSIX udp socket on a thread of its own
if (requirements AND NOT WIN32)

	add_executable(${SAMP} ${SRCS})
	target_include_directories(${SAMP} PRIVATE
		${CMAKE_SOURCE_DIR}/plugins/protocol_lws_webrtc)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${PTHREAD_LIB}
			${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${PTHREAD_LIB}
			${LIBWEBSOCKETS_DEP_LIBS})
	endif()

	lws_get_free_port(PORT_WEBRTC_STUN_SMP)
	lws_get_free_port(PORT_WEBRTC_STUN_SMP_UDP)

	add_test(NAME api-test-webrtc-stun-smp
		 COMMAND lws-api-test-webrtc-stun-smp
			 -p ${PORT_WEBRTC_STUN_SMP}
			 -u ${PORT_WEBRTC_STUN_SMP_UDP})
	set_tests_properties(api-test-webrtc-stun-smp PROPERTIES
			     WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
			     TIMEOUT 60)

endif()
