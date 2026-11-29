project(lws-api-test-login-smp C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-login-smp)
set(SRCS main.c)

set(requirements 1)
require_pthreads(requirements)
require_lws_config(LWS_WITH_JOSE 1 requirements)
require_lws_config(LWS_ROLE_H1 1 requirements)
require_lws_config(LWS_WITH_CLIENT 1 requirements)
require_lws_config(LWS_WITH_SERVER 1 requirements)
# protocol_lws_login only builds with lws_struct JSON, for the auth feed,
# which is a ws client
require_lws_config(LWS_WITH_STRUCT_JSON 1 requirements)
require_lws_config(LWS_ROLE_WS 1 requirements)

# its browsers are plain POSIX sockets on threads of its own
if (requirements AND NOT WIN32)
	add_executable(${SAMP} ${SRCS})
	# the plugin under test, built in
	target_include_directories(${SAMP} PRIVATE
		${CMAKE_SOURCE_DIR}/plugins/protocol_lws_login)

	# the server listens on ports the kernel picks, so no port to allocate
	add_test(NAME api-test-login-smp COMMAND lws-api-test-login-smp)
	set_tests_properties(api-test-login-smp PROPERTIES TIMEOUT 60)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${PTHREAD_LIB}
			${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${PTHREAD_LIB}
			${LIBWEBSOCKETS_DEP_LIBS})
	endif()
endif()
