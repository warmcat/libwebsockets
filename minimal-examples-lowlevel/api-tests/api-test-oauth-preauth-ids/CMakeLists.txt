project(lws-api-test-oauth-preauth-ids C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-oauth-preauth-ids)
set(SRCS main.c)

#
# lws-oauth-preauth knows waiting devices by an id of its own, not the serial
# they claim, so an identify reaches the device the admin is looking at; and
# only an admin's live session, from a page that may, listens
#
set(requirements 1)
require_lws_config(LWS_WITH_JOSE 1 requirements)
require_lws_config(LWS_WITH_STRUCT_JSON 1 requirements)
require_lws_config(LWS_ROLE_H1 1 requirements)
require_lws_config(LWS_ROLE_WS 1 requirements)
require_lws_config(LWS_WITH_CLIENT 1 requirements)
require_lws_config(LWS_WITH_SERVER 1 requirements)

if (requirements)
	add_executable(${SAMP} ${SRCS})
	# the plugin under test, built in
	target_include_directories(${SAMP} PRIVATE
		${CMAKE_SOURCE_DIR}/plugins/protocol_lws_oauth_preauth)

	# the server listens on a port the kernel picks, so no port to allocate
	add_test(NAME api-test-oauth-preauth-ids
		 COMMAND lws-api-test-oauth-preauth-ids
			 --server ${LWS_CTEST_SERVER_RESOLVE})
	set_tests_properties(api-test-oauth-preauth-ids PROPERTIES TIMEOUT 60)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()
endif()
