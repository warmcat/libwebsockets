project(lws-api-test-tls-quic-floor C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-tls-quic-floor)
set(SRCS main.c)

#
# Which vhosts still talk TLS 1.2: on wolfSSL, the ones that do QUIC don't.
# The TLS 1.2 ends are made with SSL_OP_NO_TLSv1_3, so it is for the OpenSSL
# family, less the members that don't have that option.  A result var other
# than "requirements" is only the last check's, so each is checked on its own
#
set(requirements 1)
require_lws_config(LWS_ROLE_H1 1 requirements)
require_lws_config(LWS_WITH_NETWORK 1 requirements)
require_lws_config(LWS_WITH_CLIENT 1 requirements)
require_lws_config(LWS_WITHOUT_SERVER 0 requirements)
require_lws_config(LWS_WITH_TLS 1 requirements)
foreach(_tqf_backend LWS_WITH_MBEDTLS LWS_WITH_GNUTLS LWS_WITH_SCHANNEL
		     LWS_WITH_BEARSSL LWS_WITH_OPENHITLS LWS_WITH_BORINGSSL
		     LWS_WITH_AWSLC)
	require_lws_config(${_tqf_backend} 0 _tqf_met)
	if (NOT _tqf_met)
		set(requirements 0)
	endif()
endforeach()

if (requirements)
	add_executable(${SAMP} ${SRCS})

	set(TQF_CERTS ${CMAKE_SOURCE_DIR}/minimal-examples-lowlevel/api-tests/api-test-ws-close)
	lws_get_free_port(PORT_TLS_QUIC_FLOOR_12)
	lws_get_free_port(PORT_TLS_QUIC_FLOOR_QUIC)

	add_test(NAME api-test-tls-quic-floor
		 COMMAND lws-api-test-tls-quic-floor
			 -p ${PORT_TLS_QUIC_FLOOR_12}
			 --port-quic ${PORT_TLS_QUIC_FLOOR_QUIC}
			 -s ${LWS_CTEST_SERVER_RESOLVE}
			 --cert ${TQF_CERTS}/localhost-100y.cert
			 --key ${TQF_CERTS}/localhost-100y.key)
	set_tests_properties(api-test-tls-quic-floor PROPERTIES
			     WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
			     TIMEOUT 60)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()
endif()
