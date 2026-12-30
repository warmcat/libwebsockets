project(lws-api-test-tls-mem-cert C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-tls-mem-cert)
set(SRCS main.c)

#
# tls server vhosts given their cert and key in memory, with and without
# LWS_SERVER_OPTION_IGNORE_MISSING_CERT, and an h1 client in the same
# process.  The certs are the ones of api-test-tls-renew.
#
set(requirements 1)
require_lws_config(LWS_ROLE_H1 1 requirements)
require_lws_config(LWS_WITH_NETWORK 1 requirements)
require_lws_config(LWS_WITH_CLIENT 1 requirements)
require_lws_config(LWS_WITHOUT_SERVER 0 requirements)
require_lws_config(LWS_WITH_TLS 1 requirements)

if (requirements)
	add_executable(${SAMP} ${SRCS})

	# a server vhost per case
	lws_get_free_ports(PORT_TLS_MEM_CERT 2)

	add_test(NAME api-test-tls-mem-cert
		 COMMAND lws-api-test-tls-mem-cert
			 -p ${PORT_TLS_MEM_CERT}
			 -s ${LWS_CTEST_SERVER_RESOLVE}
			 --certs ${CMAKE_CURRENT_SOURCE_DIR}/../api-test-tls-renew)
	set_tests_properties(api-test-tls-mem-cert PROPERTIES
			     WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
			     TIMEOUT 60)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()
endif()
