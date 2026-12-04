project(lws-api-test-sa46-scope C)
cmake_minimum_required(VERSION 3.10)
find_package(libwebsockets CONFIG REQUIRED)

set(SAMP lws-api-test-sa46-scope)
set(SRCS main.c)

add_executable(${SAMP} ${SRCS})
add_test(NAME api-test-sa46-scope COMMAND lws-api-test-sa46-scope)

if (websockets_shared)
	target_link_libraries(${SAMP} websockets_shared ${LIBWEBSOCKETS_DEP_LIBS})
	add_dependencies(${SAMP} websockets_shared)
else()
	target_link_libraries(${SAMP} websockets ${LIBWEBSOCKETS_DEP_LIBS})
endif()
