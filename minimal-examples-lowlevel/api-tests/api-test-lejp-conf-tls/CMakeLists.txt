project(lws-api-test-lejp-conf-tls C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-api-test-lejp-conf-tls)
set(SRCS main.c)

#
# The lwsws globals' tls policy reaches the vhosts, which may override it: a
# client checks the key exchange group each vhost's handshake used
#
set(requirements 1)
require_lws_config(LWS_WITH_LEJP_CONF 1 requirements)
require_lws_config(LWS_WITH_TLS 1 requirements)
require_lws_config(LWS_WITH_CLIENT 1 requirements)
require_lws_config(LWS_WITH_SERVER 1 requirements)

#
# lws_tls_conn_info() must be able to name the group: GnuTLS, OpenSSL 3.2+,
# BoringSSL or AWS-LC
#
set(names_group 0)
set(_r 1)
require_lws_config(LWS_WITH_GNUTLS 1 _r)
if (_r)
	set(names_group 1)
endif()
set(_r 1)
require_lws_config(LWS_HAVE_SSL_get0_group_name 1 _r)
if (_r)
	set(names_group 1)
endif()
set(_r 1)
require_lws_config(LWS_HAVE_SSL_get_curve_name 1 _r)
if (_r)
	set(names_group 1)
endif()

if (requirements AND names_group)
	add_executable(${SAMP} ${SRCS})

	set(LCT_CERTS ${CMAKE_SOURCE_DIR}/minimal-examples-lowlevel/api-tests/api-test-ws-close)

	lws_get_free_ports(PORT_LCT 2)

	add_test(NAME api-test-lejp-conf-tls
		 COMMAND lws-api-test-lejp-conf-tls --port ${PORT_LCT}
			 --cert ${LCT_CERTS}/localhost-100y.cert
			 --key ${LCT_CERTS}/localhost-100y.key)
	set_tests_properties(api-test-lejp-conf-tls PROPERTIES TIMEOUT 60)

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()
endif()
