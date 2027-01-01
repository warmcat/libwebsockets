project(lws-minimal-http-client C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)
list(APPEND CMAKE_MODULE_PATH ${LWS_CMAKE_DIR})
include(CheckCSourceCompiles)
include(LwsCheckRequirements)

set(SAMP lws-minimal-http-client)
set(SRCS minimal-http-client.c)

set(has_fault_injection 1)
set(has_h2 1)
set(has_h3 1)
set(has_plugins 1)
set(has_ss_policy_parse 1)
set(has_no_system_vhost 1)
set(has_async_dns 1)
set(has_mbedtls 1)
set(has_basic_auth 1)

set(requirements 1)

require_lws_config(LWS_ROLE_H1 1 requirements)
require_lws_config(LWS_WITH_CLIENT 1 requirements)
require_lws_config(LWS_WITH_SYS_STATE 1 requirements)
require_lws_config(LWS_WITH_TLS 1 requirements)

require_lws_config(LWS_ROLE_H2 1 has_h2)
require_lws_config(LWS_ROLE_H3 1 has_h3)
if (LWS_WITH_MBEDTLS)
	set(has_h3 0)
endif()
require_lws_config(LWS_WITH_SYS_FAULT_INJECTION 1 has_fault_injection)
require_lws_config(LWS_WITH_EVLIB_PLUGINS 1 has_plugins)
require_lws_config(LWS_WITH_EVENT_LIBS 1 has_plugins)

require_lws_config(LWS_WITH_SECURE_STREAMS 1 has_ss_policy_parse)
require_lws_config(LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY 0 has_ss_policy_parse)

require_lws_config(LWS_WITH_SYS_ASYNC_DNS 0 has_no_system_vhost)
require_lws_config(LWS_WITH_SYS_NTPCLIENT 0 has_no_system_vhost)
require_lws_config(LWS_WITH_SYS_DHCP_CLIENT 0 has_no_system_vhost)

require_lws_config(LWS_WITH_SYS_ASYNC_DNS 1 has_async_dns)
require_lws_config(LWS_WITH_MBEDTLS 1 has_mbedtls)
require_lws_config(LWS_WITH_HTTP_BASIC_AUTH 1 has_basic_auth)

message("FI ${has_fault_injection}")

if (requirements)
	add_executable(${SAMP} ${SRCS})

	find_program(VALGRIND "valgrind")

	if (websockets_shared)
		target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
		add_dependencies(${SAMP} websockets_shared)
	else()
		target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
	endif()

	#
	# Tests against built server running locally (needs daemonization...)
	#
	lws_get_free_port(PORT_HC_SRV)

	if (NOT WIN32 AND LWS_WITH_SERVER AND LWS_WITH_TLS)
		add_test(NAME st_hc_srv COMMAND
			${CMAKE_SOURCE_DIR}/scripts/ctest-background.sh
					hc_srv
					$<TARGET_FILE:test-server>
					-r ${CMAKE_BINARY_DIR}/share/libwebsockets-test-server/
					-s --port ${PORT_HC_SRV} )
		add_test(NAME ki_hc_srv COMMAND
			${CMAKE_SOURCE_DIR}/scripts/ctest-background-kill.sh hc_srv
					$<TARGET_FILE_NAME:test-server> --port ${PORT_HC_SRV})

		set_tests_properties(st_hc_srv PROPERTIES
							 WORKING_DIRECTORY .
							 FIXTURES_SETUP hc_srv
							 TIMEOUT 800)
		set_tests_properties(ki_hc_srv PROPERTIES
							 FIXTURES_CLEANUP hc_srv)

		set(mytests http-client-warmcat-h1)
		if (has_h2)
			add_test(NAME http-client-warmcat COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} )
			list(APPEND mytests http-client-warmcat)
		endif()

		add_test(NAME http-client-warmcat-h1 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --h1)
		
		if (has_h3)
			add_test(NAME http-client-h3 COMMAND lws-minimal-http-client --h3 -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} -d 1039)
			list(APPEND mytests http-client-h3)
		endif()
				     
		if (has_fault_injection)

			message("... has LWS_WITH_SYS_FAULT_INJECTION")
		
			# creation related faults
		
			list(APPEND mytests http-client-fi-ctx1)
			add_test(NAME http-client-fi-ctx1 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "ctx_createfail1")
			
			list(APPEND mytests http-client-fi-ctx2)
			add_test(NAME http-client-fi-ctx2 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "ctx_createfail_evlib_sel")
			
			list(APPEND mytests http-client-fi-ctx3)
			add_test(NAME http-client-fi-ctx3 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "ctx_createfail_oom_ctx")
			
			list(APPEND mytests http-client-fi-ctx4)
			add_test(NAME http-client-fi-ctx4 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "ctx_createfail_privdrop")

			list(APPEND mytests http-client-fi-ctx5)
			add_test(NAME http-client-fi-ctx5 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "ctx_createfail_maxfds")
			
			list(APPEND mytests http-client-fi-ctx6)
			add_test(NAME http-client-fi-ctx6 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "ctx_createfail_oom_fds")
			
			list(APPEND mytests http-client-fi-ctx7)
			add_test(NAME http-client-fi-ctx7 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "ctx_createfail_plat_init")
			
			list(APPEND mytests http-client-fi-ctx8)
			add_test(NAME http-client-fi-ctx8 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "ctx_createfail_evlib_init")
			
			list(APPEND mytests http-client-fi-ctx9)
			add_test(NAME http-client-fi-ctx9 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "ctx_createfail_evlib_pt")
			
			if (NOT has_no_system_vhost)
			
				list(APPEND mytests http-client-fi-ctx10)
				add_test(NAME http-client-fi-ctx10 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "ctx_createfail_sys_vh")
			
				list(APPEND mytests http-client-fi-ctx11)
				add_test(NAME http-client-fi-ctx11 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "ctx_createfail_sys_vh_init")
				
			endif()
			
			list(APPEND mytests http-client-fi-ctx12)
			add_test(NAME http-client-fi-ctx12 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "ctx_createfail_def_vh")
			

			list(APPEND mytests http-client-fi-vh1)
			add_test(NAME http-client-fi-vh1 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "vh/vh_create_oom")
			
			list(APPEND mytests http-client-fi-vh2)
			add_test(NAME http-client-fi-vh2 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "vh/vh_create_pcols_oom")
			
			list(APPEND mytests http-client-fi-vh3)
			add_test(NAME http-client-fi-vh3 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "vh/vh_create_ssl_srv")

			list(APPEND mytests http-client-fi-vh4)
			add_test(NAME http-client-fi-vh4 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "vh/vh_create_ssl_cli")
			
			list(APPEND mytests http-client-fi-vh5)
			add_test(NAME http-client-fi-vh5 COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 5 --fault-injection "vh/vh_create_srv_init")


			list(APPEND mytests http-client-fi-dnsfail)
			add_test(NAME http-client-fi-dnsfail COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 3 --fault-injection "wsi=user/dnsfail")
			
			list(APPEND mytests http-client-fi-connfail)
			add_test(NAME http-client-fi-connfail COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 3 --fault-injection "wsi=user/connfail")
			
			list(APPEND mytests http-client-fi-user-est-fail)
			add_test(NAME http-client-fi-user-est-fail COMMAND lws-minimal-http-client -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 3 --fault-injection "wsi/user_reject_at_est")	

			#
			# An h3 client whose quic bind fails, here at making
			# its Initial keys, is a connection that could not be
			# started, as the caller hears from the connect
			#
			if (has_h3)
				list(APPEND mytests http-client-fi-quic-bindfail)
				add_test(NAME http-client-fi-quic-bindfail COMMAND lws-minimal-http-client --h3 -l --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} --expected-exit 3 --fault-injection "wsi=user/quic_cli_initial_keys")
			endif()
		else()
			message("... NO LWS_WITH_SYS_FAULT_INJECTION")
		endif()
		if (has_mbedtls)
			list(APPEND mytests http-client-mbedtls-wrong-ca)
			add_test(NAME http-client-mbedtls-wrong-ca COMMAND lws-minimal-http-client --server ${LWS_CTEST_SERVER_RESOLVE} -p ${PORT_HC_SRV} -w --expected-exit 3)
			message("... adding mbedtls wrong CA test")
		else()
			message("... skipping mbedtls wrong CA test")
		endif()
	
		foreach(N IN LISTS mytests)
			set_tests_properties(${N} PROPERTIES
			     WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/minimal-examples-lowlevel/http-client/minimal-http-client
			     FIXTURES_REQUIRED "hc_srv"
			     TIMEOUT 60)
		endforeach()

		#
		# Basic Auth credentials must not follow a redirect to another
		# host, nor from https to http.  The fixture redirects everything
		# to its plain http listener under a different host name than
		# the one we dial, and answers 403 there if it sees an
		# Authorization header.  So the client must refuse the redirect
		# itself when it has credentials (exit 4), and follow it when it
		# has none.
		#
		add_executable(lws-minimal-http-client-redirect-fixture
			       redirect-fixture.c)
		if (websockets_shared)
			target_link_libraries(lws-minimal-http-client-redirect-fixture
					      websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
			add_dependencies(lws-minimal-http-client-redirect-fixture
					 websockets_shared)
		else()
			target_link_libraries(lws-minimal-http-client-redirect-fixture
					      websockets ${LIBWEBSOCKETS_DEP_LIBS})
		endif()

		lws_get_free_port(PORT_HC_REDIR)
		lws_get_free_port(PORT_HC_REDIR_TLS)

		# the redirects name the other spelling of the loopback host
		if ("${LWS_CTEST_SERVER_RESOLVE}" STREQUAL "localhost")
			set(HC_REDIR_TO 127.0.0.1)
		else()
			set(HC_REDIR_TO localhost)
		endif()

		set(HC_REDIR_CERTS ${CMAKE_SOURCE_DIR}/minimal-examples-lowlevel/http-server/minimal-http-server-tls)

		add_test(NAME st_hc_redir COMMAND
			${CMAKE_SOURCE_DIR}/scripts/ctest-background.sh
				hc_redir
				$<TARGET_FILE:lws-minimal-http-client-redirect-fixture>
				--port ${PORT_HC_REDIR} --port-tls ${PORT_HC_REDIR_TLS}
				--to ${HC_REDIR_TO}
				--cert ${HC_REDIR_CERTS}/localhost-100y.cert
				--key ${HC_REDIR_CERTS}/localhost-100y.key)
		add_test(NAME ki_hc_redir COMMAND
			${CMAKE_SOURCE_DIR}/scripts/ctest-background-kill.sh hc_redir
				$<TARGET_FILE_NAME:lws-minimal-http-client-redirect-fixture>)
		set_tests_properties(st_hc_redir PROPERTIES
				     WORKING_DIRECTORY .
				     FIXTURES_SETUP hc_redir
				     ENVIRONMENT "SAI_LIST_PORT=${PORT_HC_REDIR_TLS}"
				     TIMEOUT 60)
		set_tests_properties(ki_hc_redir PROPERTIES
				     FIXTURES_CLEANUP hc_redir)

		set(redirtests)

		# without Basic Auth, --user / --password do nothing to test
		if (has_basic_auth)
			list(APPEND redirtests http-client-redirect-creds
					       http-client-redirect-creds-tls)
			add_test(NAME http-client-redirect-creds COMMAND
				 lws-minimal-http-client --nossl
					--server ${LWS_CTEST_SERVER_RESOLVE}
					-p ${PORT_HC_REDIR}
					--user user --password password
					--expected-exit 4)
			add_test(NAME http-client-redirect-creds-tls COMMAND
				 lws-minimal-http-client -l
					--server ${LWS_CTEST_SERVER_RESOLVE}
					-p ${PORT_HC_REDIR_TLS}
					--user user --password password
					--expected-exit 4)
		endif()

		# the 127.0.0.1 the redirect names is only there in dual-stack
		if ("${LWS_CTEST_SERVER_RESOLVE}" STREQUAL "localhost")
			list(APPEND redirtests http-client-redirect-nocreds)
			add_test(NAME http-client-redirect-nocreds COMMAND
				 lws-minimal-http-client --nossl
					--server ${LWS_CTEST_SERVER_RESOLVE}
					-p ${PORT_HC_REDIR})
		endif()

		#
		# Without credentials too, lws must refuse the tls listener's
		# redirect to plain http, since we don't set
		# LCCSCF_ACCEPT_TLS_DOWNGRADE_REDIRECTS (exit 3), over h1, over
		# the h2 we get by default and over h3, where the request is a
		# stream of the tls connection
		#
		list(APPEND redirtests http-client-redirect-downgrade
				       http-client-redirect-downgrade-h1)
		add_test(NAME http-client-redirect-downgrade COMMAND
			 lws-minimal-http-client -l
				--server ${LWS_CTEST_SERVER_RESOLVE}
				-p ${PORT_HC_REDIR_TLS} --expected-exit 3)
		add_test(NAME http-client-redirect-downgrade-h1 COMMAND
			 lws-minimal-http-client -l --h1
				--server ${LWS_CTEST_SERVER_RESOLVE}
				-p ${PORT_HC_REDIR_TLS} --expected-exit 3)
		if (has_h3)
			list(APPEND redirtests http-client-redirect-downgrade-h3)
			add_test(NAME http-client-redirect-downgrade-h3 COMMAND
				 lws-minimal-http-client -l --h3
					--server ${LWS_CTEST_SERVER_RESOLVE}
					-p ${PORT_HC_REDIR_TLS} --expected-exit 3)
		endif()

		foreach(N IN LISTS redirtests)
			set_tests_properties(${N} PROPERTIES
			     WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/minimal-examples-lowlevel/http-client/minimal-http-client
			     FIXTURES_REQUIRED "hc_redir"
			     TIMEOUT 60)
		endforeach()
	endif()

endif()
