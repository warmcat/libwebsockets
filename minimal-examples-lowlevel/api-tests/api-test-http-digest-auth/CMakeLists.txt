project(lws-api-test-http-digest-auth C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-http-digest-auth)
set(SRCS main.c)

set(requirements 1)
require_lws_config(LWS_ROLE_H1 1 requirements)
require_lws_config(LWS_WITH_CLIENT 1 requirements)
require_lws_config(LWS_WITH_SERVER 1 requirements)
require_lws_config(LWS_WITH_FILE_OPS 1 requirements)
require_lws_config(LWS_WITH_HTTP_BASIC_AUTH 1 requirements)
require_lws_config(LWS_WITH_HTTP_DIGEST_AUTH 1 requirements)

if (requirements)
	add_executable(${SAMP} ${SRCS})

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()

	lws_get_free_port(PORT_DA_H1)
	lws_get_free_port(PORT_DA_H2C)
	lws_get_free_port(PORT_DA_TLS)
	lws_get_free_port(PORT_DA_H3)
	lws_get_free_port(PORT_DA_OLD)

	add_test(NAME api-test-http-digest-auth
		 COMMAND lws-api-test-http-digest-auth
			 --server ${LWS_CTEST_SERVER_RESOLVE}
			 -p ${PORT_DA_H1} --h2c-port ${PORT_DA_H2C}
			 --tls-port ${PORT_DA_TLS} --h3-port ${PORT_DA_H3}
			 --old-port ${PORT_DA_OLD})
	set_tests_properties(api-test-http-digest-auth PROPERTIES
			     WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
			     TIMEOUT 180)
endif()
