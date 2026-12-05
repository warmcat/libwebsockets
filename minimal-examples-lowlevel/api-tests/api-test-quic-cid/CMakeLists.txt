project(lws-api-test-quic-cid C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-quic-cid)
set(SRCS main.c)

#
# An h3 server and its client in one process, with a udp relay between them
# that watches which connection IDs each end sends to: with fault injection,
# each end moves through the other's CIDs, the other replacing those it
# retires, and a retired CID no longer reaches the connection; or each end
# is given more CIDs than it allows, and refuses them
#
set(requirements 1)
require_lws_config(LWS_ROLE_H3 1 requirements)
require_lws_config(LWS_WITH_CLIENT 1 requirements)
require_lws_config(LWS_WITHOUT_SERVER 0 requirements)
require_lws_config(LWS_WITH_IPV4 1 requirements)
require_lws_config(LWS_WITH_SYS_FAULT_INJECTION 1 requirements)

if (requirements AND NOT WIN32)
	add_executable(${SAMP} ${SRCS})

	set(QC_CERTS ${CMAKE_SOURCE_DIR}/minimal-examples-lowlevel/api-tests/api-test-ws-close)

	lws_get_free_ports(PORT_QC 1)
	add_test(NAME api-test-quic-cid
		 COMMAND lws-api-test-quic-cid
			 -p ${PORT_QC}
			 --fault-injection "wsi/quic_cid_rotate"
			 --cert ${QC_CERTS}/localhost-100y.cert
			 --key ${QC_CERTS}/localhost-100y.key)
	set_tests_properties(api-test-quic-cid PROPERTIES TIMEOUT 30)

	lws_get_free_ports(PORT_QC_OVER 1)
	add_test(NAME api-test-quic-cid-over-limit
		 COMMAND lws-api-test-quic-cid
			 -p ${PORT_QC_OVER} --over-limit
			 --fault-injection "wsi/quic_cid_over_limit"
			 --cert ${QC_CERTS}/localhost-100y.cert
			 --key ${QC_CERTS}/localhost-100y.key)
	set_tests_properties(api-test-quic-cid-over-limit PROPERTIES TIMEOUT 30)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()
endif()
