project(lws-api-test-captive-dns-smp C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-captive-dns-smp)
set(SRCS main.c)

#
# The captive portal's dns started and stopped from different service
# threads, asked over UDP by a thread of our own
#
set(requirements 1)
require_pthreads(requirements)
require_lws_config(LWS_WITH_SYS_CAPTIVE_DNS 1 requirements)
require_lws_config(LWS_WITH_NETWORK 1 requirements)
require_lws_config(LWS_WITH_UDP 1 requirements)

# it asks with plain POSIX sockets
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

	lws_get_free_port(PORT_CAPTIVE_DNS_SMP_A)
	lws_get_free_port(PORT_CAPTIVE_DNS_SMP_B)

	add_test(NAME api-test-captive-dns-smp
		 COMMAND lws-api-test-captive-dns-smp
			 --port ${PORT_CAPTIVE_DNS_SMP_A}
			 --port2 ${PORT_CAPTIVE_DNS_SMP_B})
	set_tests_properties(api-test-captive-dns-smp PROPERTIES TIMEOUT 60)
endif()
