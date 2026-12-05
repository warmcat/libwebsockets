project(lws-api-test-quic-initial-keys C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-quic-initial-keys)
set(SRCS main.c)

#
# An h3 server and its client in one process, with a udp relay between them
# that opens every Initial, and checks every Retry's tag, with keys it makes
# itself from the RFCs' constants: plainly, and after a Retry, in v1, and
# when both ends offer v2, so the server moves the connection to it
#
set(requirements 1)
require_lws_config(LWS_ROLE_H3 1 requirements)
require_lws_config(LWS_WITH_CLIENT 1 requirements)
require_lws_config(LWS_WITHOUT_SERVER 0 requirements)
require_lws_config(LWS_WITH_GENCRYPTO 1 requirements)
require_lws_config(LWS_WITH_IPV4 1 requirements)
set(has_fault_injection 1)
require_lws_config(LWS_WITH_SYS_FAULT_INJECTION 1 has_fault_injection)

if (requirements AND NOT WIN32)
	add_executable(${SAMP} ${SRCS})

	set(QIK_CERTS ${CMAKE_SOURCE_DIR}/minimal-examples-lowlevel/api-tests/api-test-ws-close)

	lws_get_free_ports(PORT_QIK 1)
	add_test(NAME api-test-quic-initial-keys
		 COMMAND lws-api-test-quic-initial-keys
			 -p ${PORT_QIK}
			 --cert ${QIK_CERTS}/localhost-100y.cert
			 --key ${QIK_CERTS}/localhost-100y.key)
	set_tests_properties(api-test-quic-initial-keys PROPERTIES TIMEOUT 30)

	lws_get_free_ports(PORT_QIK_RETRY 1)
	add_test(NAME api-test-quic-initial-keys-retry
		 COMMAND lws-api-test-quic-initial-keys
			 -p ${PORT_QIK_RETRY} --retry
			 --cert ${QIK_CERTS}/localhost-100y.cert
			 --key ${QIK_CERTS}/localhost-100y.key)
	set_tests_properties(api-test-quic-initial-keys-retry PROPERTIES
			     ENVIRONMENT "LWS_QUIC_FORCE_RETRY=1"
			     TIMEOUT 30)

	lws_get_free_ports(PORT_QIK_V2 1)
	add_test(NAME api-test-quic-initial-keys-v2
		 COMMAND lws-api-test-quic-initial-keys
			 -p ${PORT_QIK_V2} --v2
			 --cert ${QIK_CERTS}/localhost-100y.cert
			 --key ${QIK_CERTS}/localhost-100y.key)
	set_tests_properties(api-test-quic-initial-keys-v2 PROPERTIES TIMEOUT 30)

	lws_get_free_ports(PORT_QIK_V2_RETRY 1)
	add_test(NAME api-test-quic-initial-keys-v2-retry
		 COMMAND lws-api-test-quic-initial-keys
			 -p ${PORT_QIK_V2_RETRY} --v2 --retry
			 --cert ${QIK_CERTS}/localhost-100y.cert
			 --key ${QIK_CERTS}/localhost-100y.key)
	set_tests_properties(api-test-quic-initial-keys-v2-retry PROPERTIES
			     ENVIRONMENT "LWS_QUIC_FORCE_RETRY=1"
			     TIMEOUT 30)

	#
	# The server's transport parameters name v1 as the version it chose,
	# though it moved to v2: the client must refuse the connection
	#
	if (has_fault_injection)
		lws_get_free_ports(PORT_QIK_V2_CHOSEN 1)
		add_test(NAME api-test-quic-initial-keys-v2-chosen
			 COMMAND lws-api-test-quic-initial-keys
				 -p ${PORT_QIK_V2_CHOSEN} --v2
				 --fault-injection "wsi/quic_tp_chosen_original"
				 --cert ${QIK_CERTS}/localhost-100y.cert
				 --key ${QIK_CERTS}/localhost-100y.key)
		set_tests_properties(api-test-quic-initial-keys-v2-chosen
				     PROPERTIES TIMEOUT 30)
	endif()

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()
endif()
