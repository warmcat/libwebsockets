project(lws-api-test-tls-conn-info C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-tls-conn-info)
set(SRCS main.c)

#
# A server vhost per step and a client in the same process: both ends of an
# h1, h2 and h3 connection describe what its tls negotiated, the same way
#
set(requirements 1)
require_lws_config(LWS_WITH_TLS 1 requirements)
require_lws_config(LWS_WITH_CLIENT 1 requirements)
require_lws_config(LWS_WITHOUT_SERVER 0 requirements)

if (requirements)
	add_executable(${SAMP} ${SRCS})

	set(TCI_CERTS ${CMAKE_SOURCE_DIR}/minimal-examples-lowlevel/api-tests/api-test-ws-close)

	# a step per port: h1, h2, h3 and h1 without tls
	lws_get_free_ports(PORT_TCI 4)

	add_test(NAME api-test-tls-conn-info
		 COMMAND lws-api-test-tls-conn-info --port ${PORT_TCI}
			 --cert ${TCI_CERTS}/localhost-100y.cert
			 --key ${TCI_CERTS}/localhost-100y.key)
	set_tests_properties(api-test-tls-conn-info PROPERTIES TIMEOUT 60)

	#
	# With an OpenSSL that has ML-KEM, restrict both ends to the RFC 10024
	# hybrid group: every step must then see a post-quantum group
	#
	set(have_mlkem 1)
	require_lws_config(LWS_HAVE_OPENSSL_ML_KEM 1 have_mlkem)
	if (have_mlkem)
		lws_get_free_ports(PORT_TCI_PQ 4)

		add_test(NAME api-test-tls-conn-info-pq
			 COMMAND lws-api-test-tls-conn-info --port ${PORT_TCI_PQ}
				 --cert ${TCI_CERTS}/localhost-100y.cert
				 --key ${TCI_CERTS}/localhost-100y.key
				 --groups X25519MLKEM768 --expect-pq)
		set_tests_properties(api-test-tls-conn-info-pq PROPERTIES
				     TIMEOUT 60)
	endif()

	#
	# On GnuTLS, lws puts the ML-KEM hybrid groups first by default: with
	# no cipher list, every step must see a post-quantum group.  A GnuTLS
	# without them (older, or built without leancrypto) skips
	#
	if (LWS_WITH_GNUTLS)
		lws_get_free_ports(PORT_TCI_PQD 4)

		add_test(NAME api-test-tls-conn-info-pq-default
			 COMMAND lws-api-test-tls-conn-info --port ${PORT_TCI_PQD}
				 --cert ${TCI_CERTS}/localhost-100y.cert
				 --key ${TCI_CERTS}/localhost-100y.key
				 --expect-pq --skip-without-pq)
		set_tests_properties(api-test-tls-conn-info-pq-default
				     PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)
	endif()

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()
endif()
