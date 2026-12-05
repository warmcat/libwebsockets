project(lws-api-test-tls-cipher-list C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-tls-cipher-list)
set(SRCS main.c)

#
# Server and client vhosts with usable and unusable cipher lists: only the
# unusable ones must fail to be created.  Schannel and BearSSL take no cipher
# lists, they ignore them
#
set(requirements 1)
require_lws_config(LWS_WITH_TLS 1 requirements)
require_lws_config(LWS_WITH_SCHANNEL 0 requirements)
require_lws_config(LWS_WITH_BEARSSL 0 requirements)
require_lws_config(LWS_WITH_CLIENT 1 requirements)
require_lws_config(LWS_WITH_SERVER 1 requirements)

if (requirements)
	add_executable(${SAMP} ${SRCS})

	set(TCL_CERTS ${CMAKE_SOURCE_DIR}/minimal-examples-lowlevel/api-tests/api-test-ws-close)

	# a port for each server case, see main.c
	lws_get_free_ports(PORT_TCL 9)

	add_test(NAME api-test-tls-cipher-list
		 COMMAND lws-api-test-tls-cipher-list --port ${PORT_TCL}
			 --cert ${TCL_CERTS}/localhost-100y.cert
			 --key ${TCL_CERTS}/localhost-100y.key)
	set_tests_properties(api-test-tls-cipher-list PROPERTIES TIMEOUT 60)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()
endif()
