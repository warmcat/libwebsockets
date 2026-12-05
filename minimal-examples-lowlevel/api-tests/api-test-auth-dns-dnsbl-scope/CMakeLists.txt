project(lws-api-test-auth-dns-dnsbl-scope C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-auth-dns-dnsbl-scope)
set(SRCS main.c
	 ../../../plugins/protocol_lws_auth_dns/protocol_lws_auth_dns.c)

set(requirements 1)
require_lws_config(LWS_WITH_SERVER 1 requirements)
require_lws_config(LWS_WITH_AUTHORITATIVE_DNS 1 requirements)
# the plugin drives the internal async resolver
require_lws_config(LWS_WITH_SYS_ASYNC_DNS 1 requirements)

if (requirements AND NOT WIN32)

	add_executable(${SAMP} ${SRCS})

	# the auth dns server under test, and the resolver stub
	lws_get_free_port(PORT_AUTH_DNS_SCOPE)
	lws_get_free_port(PORT_DNSBL_SCOPE_STUB)

	add_test(NAME api-test-auth-dns-dnsbl-scope
		 COMMAND lws-api-test-auth-dns-dnsbl-scope
		 -p ${PORT_AUTH_DNS_SCOPE} -b ${PORT_DNSBL_SCOPE_STUB})
	set_tests_properties(api-test-auth-dns-dnsbl-scope PROPERTIES
			     WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/minimal-examples-lowlevel/api-tests/api-test-auth-dns-dnsbl-scope
			     TIMEOUT 60)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()

endif()
