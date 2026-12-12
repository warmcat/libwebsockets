project(lws-api-test-dht-clock C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-dht-clock)
set(SRCS main.c)

set(requirements 1)
require_lws_config(LWS_WITH_DHT 1 requirements)

if (requirements)

	add_executable(${SAMP} ${SRCS})

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()

	if (NOT WIN32)
		#
		# two loopback udp ports leased at build time, so parallel CI
		# instances cannot collide: the node's, then the peer's
		#
		lws_get_free_ports(PORT_DHT_CLOCK 2)

		add_test(NAME api-test-dht-clock COMMAND
			 $<TARGET_FILE:${SAMP}> --port ${PORT_DHT_CLOCK})
		set_tests_properties(api-test-dht-clock PROPERTIES
			TIMEOUT 30
			WORKING_DIRECTORY .
			ENVIRONMENT "LD_LIBRARY_PATH=${CMAKE_BINARY_DIR}/lib")
	endif()

endif()
