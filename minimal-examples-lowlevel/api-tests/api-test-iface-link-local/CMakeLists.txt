project(lws-api-test-iface-link-local C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-iface-link-local)
set(SRCS main.c)

#
# A vhost on an iface with no ipv6 address listens on its ipv4 one, one on an
# iface whose ipv6 address is link-local listens there, and one on an iface
# with no ipv4 address listens on its ipv6 one.  It makes such ifaces in a
# user and network namespace of its own, so Linux only.  It exits 77, skipped,
# where it can't make them.
#
set(requirements 1)
require_lws_config(LWS_ROLE_H1 1 requirements)
require_lws_config(LWS_WITH_SERVER 1 requirements)
require_lws_config(LWS_WITH_IPV6 1 requirements)

if (requirements AND CMAKE_SYSTEM_NAME STREQUAL "Linux")

	add_executable(${SAMP} ${SRCS})
	add_test(NAME api-test-iface-link-local
		 COMMAND lws-api-test-iface-link-local)
	set_tests_properties(api-test-iface-link-local
			     PROPERTIES TIMEOUT 30 SKIP_RETURN_CODE 77)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()

endif()
