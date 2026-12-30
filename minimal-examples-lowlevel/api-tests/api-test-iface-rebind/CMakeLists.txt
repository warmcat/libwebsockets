project(lws-api-test-iface-rebind C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-iface-rebind)
set(SRCS main.c)

#
# A vhost on an iface listens again when netlink tells it the iface lost the
# address it listens on, and stays where it is when the iface only gets
# another one.  It changes the addresses in a user and network namespace of
# its own, so Linux only.  It exits 77, skipped, where it can't change them.
#
set(requirements 1)
require_lws_config(LWS_ROLE_H1 1 requirements)
require_lws_config(LWS_WITH_SERVER 1 requirements)
require_lws_config(LWS_WITH_NETLINK 1 requirements)

if (requirements AND CMAKE_SYSTEM_NAME STREQUAL "Linux")

	add_executable(${SAMP} ${SRCS})
	add_test(NAME api-test-iface-rebind
		 COMMAND lws-api-test-iface-rebind)
	set_tests_properties(api-test-iface-rebind
			     PROPERTIES TIMEOUT 30 SKIP_RETURN_CODE 77)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()

endif()
