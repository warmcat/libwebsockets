project(lws-api-test-ss-server-foreach-smp C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-ss-server-foreach-smp)
set(SRCS main.c)

set(requirements 1)
require_pthreads(requirements)
require_lws_config(LWS_WITH_SECURE_STREAMS 1 requirements)
require_lws_config(LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY 0 requirements)
require_lws_config(LWS_WITH_SYS_SMD 1 requirements)
require_lws_config(LWS_ROLE_RAW 1 requirements)
require_lws_config(LWS_WITH_SERVER 1 requirements)

# its clients are plain POSIX sockets on threads of its own
if (requirements AND NOT WIN32)
	add_executable(${SAMP} ${SRCS})

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${PTHREAD_LIB}
			${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${PTHREAD_LIB}
			${LIBWEBSOCKETS_DEP_LIBS})
	endif()

	lws_get_free_port(PORT_SS_SRV_FEC)

	# the policy names the server port, so it's generated per-build
	configure_file(policy.json.in policy.json @ONLY)

	add_test(NAME api-test-ss-server-foreach-smp
		 COMMAND lws-api-test-ss-server-foreach-smp
			 -c ${CMAKE_CURRENT_BINARY_DIR}/policy.json
			 -p ${PORT_SS_SRV_FEC})
	set_tests_properties(api-test-ss-server-foreach-smp PROPERTIES
			     TIMEOUT 60)
endif()
