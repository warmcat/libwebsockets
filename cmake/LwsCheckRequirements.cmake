# If we are being built as part of lws, eg, a plugin, or a minimal example
# with LWS_WITH_MINIMAL_EXAMPLES, confirm current build config supports
# reqconfig, else skip building ourselves.
#
# If we are being built externally, confirm installed lws was configured to
# support reqconfig, else error out with a helpful message about the problem.
#

include(CheckIncludeFile)

MACRO(require_lws_config reqconfig _val result)

	if (DEFINED ${reqconfig})
	if (${reqconfig})
		set (rq 1)
	else()
		set (rq 0)
	endif()
	else()
		set(rq 0)
	endif()

	if (${_val} EQUAL ${rq})
		set(SAME 1)
	else()
		set(SAME 0)
	endif()

	string(COMPARE EQUAL "${result}" requirements _cmp)

	if (DEFINED SAMP)
		set(_rq_name ${SAMP})
	else()
		get_filename_component(_rq_name ${CMAKE_CURRENT_SOURCE_DIR} NAME)
	endif()

	# we go in the first clause if in-tree
	if (LWS_BUILDING_IN_TREE AND NOT ${SAME})
		# just the first unmet requirement, the rest are moot
		if (_cmp AND ${result})
			if (${_val})
				message("${_rq_name}: skipping as lws being built without ${reqconfig} (${_val} / ${rq})")
			else()
				message("${_rq_name}: skipping as lws built with ${reqconfig} (${_val} / ${rq})")
			endif()
		endif()
		set(${result} 0)
		set(MET 0)
	else()
		if (LWS_BUILDING_IN_TREE)
			set(MET ${SAME})
		else()
			CHECK_C_SOURCE_COMPILES("#include <libwebsockets.h>\nint main(void) {\n#if defined(${reqconfig})\n return 0;\n#else\n fail;\n#endif\n return 0;\n}\n" HAS_${reqconfig})
			if (NOT DEFINED HAS_${reqconfig} OR NOT HAS_${reqconfig})
				set(HAS_${reqconfig} 0)
			else()
				set(HAS_${reqconfig} 1)
			endif()
			if ((HAS_${reqconfig} AND ${_val}) OR (NOT HAS_${reqconfig} AND NOT ${_val}))
				set(MET 1)
			else()
				set(MET 0)
			endif()
		endif()
		if (NOT MET AND _cmp)
			if (${_val})
				message(FATAL_ERROR "This project requires lws must have been configured with ${reqconfig}")
			else()
				message(FATAL_ERROR "Lws configuration of ${reqconfig} is incompatible with this project")
			endif()
		endif()

		# for non-requirements result vars, export whether the requirement
		# was met, so callers can gate optional features on it (eg, proxy
		# api ctests).  "requirements" keeps its earlier-failed sticky 0.

		if (NOT _cmp)
			set(${result} ${MET})
		endif()

	endif()
ENDMACRO()

MACRO(require_pthreads result)
	CHECK_INCLUDE_FILE(pthread.h LWS_HAVE_PTHREAD_H)
	if (NOT LWS_HAVE_PTHREAD_H)
		if (LWS_BUILDING_IN_TREE)
			set(${result} 0)
			message("${SAMP}: skipping as no pthreads")
		else()
			message(FATAL_ERROR "threading support requires pthreads")
		endif()
	else()
		if (WIN32)
			set(PTHREAD_LIB ${LWS_EXT_PTHREAD_LIBRARIES})
		else()
			if (NOT ${CMAKE_SYSTEM_NAME} MATCHES "QNX")
				set(PTHREAD_LIB pthread)
			endif()
		endif()
	endif()
ENDMACRO()

#
# Test ports are leased at configure time from a counter shared by every lws
# build tree configured by the same user on the machine, so trees whose tests
# run at the same time, eg, parallel CI builds, don't share any ports.  The
# counter runs from the first port of the lease range to its last, and wraps.
#
# The lease range is LWS_PORT_LEASE_FIRST to LWS_PORT_LEASE_LAST where the
# host leaves that alone, else the low one, see _lws_port_lease_range().
#
set(LWS_PORT_LEASE_FIRST 15000)
set(LWS_PORT_LEASE_LAST 30000)
# clear of the ports examples have by default: 2200, 2222, and 7043 and up
set(LWS_PORT_LEASE_LOW_FIRST 2300)
set(LWS_PORT_LEASE_LOW_LAST 6999)
# less than this many low ports under the host's own is not worth moving to
set(LWS_PORT_LEASE_LOW_MIN 2000)

#
# The counter is per user: one user can't write another's file in /tmp.  A
# process started by a service manager, eg, launchd for a CI builder, may not
# have USER set, which would give it a counter of its own and leases the
# user's other trees also get.  So find the user some other way then.
#
function(_lws_port_counter_file VAR_NAME)
	if (CMAKE_HOST_WIN32)
		set(_dir "$ENV{TEMP}")
		set(_who "$ENV{USERNAME}")
	else()
		set(_dir "/tmp")
		set(_who "$ENV{USER}")
		if ("${_who}" STREQUAL "")
			set(_who "$ENV{LOGNAME}")
		endif()
		if ("${_who}" STREQUAL "")
			execute_process(COMMAND id -un
					OUTPUT_VARIABLE _who
					OUTPUT_STRIP_TRAILING_WHITESPACE
					ERROR_QUIET)
		endif()
	endif()

	if ("${_who}" STREQUAL "")
		set(_who "default")
	endif()

	set(${VAR_NAME} "${_dir}/lws_port_counter_${_who}" PARENT_SCOPE)
endfunction()

# four hex digits, as /proc/net shows a port, to decimal

function(_lws_hex4_to_dec HEX VAR_NAME)
	string(TOUPPER "${HEX}" _hex)
	set(_v 0)
	foreach(_i RANGE 3)
		string(SUBSTRING "${_hex}" ${_i} 1 _c)
		string(FIND "0123456789ABCDEF" "${_c}" _d)
		math(EXPR _v "${_v} * 16 + ${_d}")
	endforeach()
	set(${VAR_NAME} ${_v} PARENT_SCOPE)
endfunction()

#
# The ports the host gives a socket that asks for any port, as every client
# socket does, as "first;last".  Empty where we don't know how to ask.
#
function(_lws_host_ephemeral_ports VAR_NAME)
	set(_out)

	if (CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux")
		# eg, "32768\t60999"
		if (EXISTS "/proc/sys/net/ipv4/ip_local_port_range")
			file(STRINGS "/proc/sys/net/ipv4/ip_local_port_range"
			     _out LIMIT_COUNT 1)
		endif()
	elseif (NOT CMAKE_HOST_WIN32)
		# FreeBSD and macOS have these, each answers on a line of its own
		find_program(LWS_SYSCTL sysctl)
		mark_as_advanced(LWS_SYSCTL)
		if (LWS_SYSCTL)
			execute_process(COMMAND ${LWS_SYSCTL} -n
						net.inet.ip.portrange.first
						net.inet.ip.portrange.last
					OUTPUT_VARIABLE _out
					ERROR_QUIET
					RESULT_VARIABLE _r)
			if (NOT _r EQUAL 0)
				set(_out)
			endif()
		endif()
	endif()

	set(_range)
	if ("${_out}" MATCHES "^[ \t\r\n]*([0-9]+)[ \t\r\n]+([0-9]+)[ \t\r\n]*$")
		set(_lo ${CMAKE_MATCH_1})
		set(_hi ${CMAKE_MATCH_2})
		# only what can be a range of ports
		if (_lo GREATER 0 AND NOT _hi LESS _lo AND _hi LESS 65536)
			set(_range ${_lo} ${_hi})
		endif()
	endif()

	set(${VAR_NAME} "${_range}" PARENT_SCOPE)
endfunction()

#
# The range leases come from, worked out once per configure.
#
# It has to be clear of the ports the host itself gives out.  A socket of
# another test, or of anything else on the machine, that was given a leased
# port has the test that leased it fail to bind it; or, for a udp socket on
# one local address, the BSDs let the test bind the port on every address,
# and then give the other socket the datagrams sent to the test.
#
# Linux, macOS and Windows by default give out ports from 32768 up, clear of
# LWS_PORT_LEASE_FIRST to LWS_PORT_LEASE_LAST.  FreeBSD gives out 10000 to
# 65535, and the others can be told to: where the host's range reaches into
# ours, the leases come instead from as much of LWS_PORT_LEASE_LOW_FIRST to
# LWS_PORT_LEASE_LOW_LAST as is under the host's range.  If that is too
# little, the leases are as they were, and we say so.
#
function(_lws_port_lease_range FIRST_VAR LAST_VAR)
	get_property(_range GLOBAL PROPERTY LWS_PORT_LEASE_RANGE)

	if (NOT _range)
		set(_first ${LWS_PORT_LEASE_FIRST})
		set(_last ${LWS_PORT_LEASE_LAST})

		_lws_host_ephemeral_ports(_eph)
		if (_eph)
			list(GET _eph 0 _eph_first)
			list(GET _eph 1 _eph_last)

			if (NOT _eph_first GREATER _last AND
			    NOT _eph_last LESS _first)
				set(_low_last ${LWS_PORT_LEASE_LOW_LAST})
				if (NOT _eph_first GREATER _low_last)
					math(EXPR _low_last "${_eph_first} - 1")
				endif()
				math(EXPR _n "${_low_last} - ${LWS_PORT_LEASE_LOW_FIRST} + 1")

				if (_n LESS LWS_PORT_LEASE_LOW_MIN)
					message(STATUS "Test ports: the host gives out ${_eph_first} - ${_eph_last} itself, leases from ${_first} - ${_last} may meet them")
				else()
					set(_first ${LWS_PORT_LEASE_LOW_FIRST})
					set(_last ${_low_last})
					message(STATUS "Test ports: leasing from ${_first} - ${_last}, the host gives out ${_eph_first} - ${_eph_last} itself")
				endif()
			endif()
		endif()

		set(_range ${_first} ${_last})
		set_property(GLOBAL PROPERTY LWS_PORT_LEASE_RANGE "${_range}")
	endif()

	list(GET _range 0 _first)
	list(GET _range 1 _last)
	set(${FIRST_VAR} ${_first} PARENT_SCOPE)
	set(${LAST_VAR} ${_last} PARENT_SCOPE)
endfunction()

#
# The ports in the lease range something on this machine already has a socket
# on, eg, a test server a killed CI job left running.  A lease of one of
# those would have its test die of EADDRINUSE.  It's looked at once per
# configure, before any of the configure's leases.
#
# It's only what was in use at configure time: a port taken between then and
# the test running can't be seen here.  Where the platform's tools aren't
# there to ask, the list is empty and leases are as they were.
#
function(_lws_ports_in_use VAR_NAME)
	get_property(_have GLOBAL PROPERTY LWS_PORTS_IN_USE_DONE)
	if (_have)
		get_property(_ports GLOBAL PROPERTY LWS_PORTS_IN_USE)
		set(${VAR_NAME} "${_ports}" PARENT_SCOPE)
		return()
	endif()

	set(_found)

	if (CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux")
		# eg, "   0: 0100007F:7487 00000000:0000 0A ...", local first
		foreach(_f tcp tcp6 udp udp6)
			if (EXISTS "/proc/net/${_f}")
				file(STRINGS "/proc/net/${_f}" _lines
				     REGEX "^ *[0-9]+: [0-9A-Fa-f]+:[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f] ")
				foreach(_l ${_lines})
					string(REGEX REPLACE
					       "^ *[0-9]+: [0-9A-Fa-f]+:([0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]) .*"
					       "\\1" _hex "${_l}")
					_lws_hex4_to_dec(${_hex} _p)
					list(APPEND _found ${_p})
				endforeach()
			endif()
		endforeach()
	else()
		#
		# The BSDs and macOS show an address as "*.29854" or
		# "127.0.0.1.29854", Windows as "0.0.0.0:29854".  Every number of
		# four or five digits after a . or : is taken as a port: one that
		# is something else, or a peer's port, only costs a lease being
		# skipped.
		#
		find_program(LWS_NETSTAT netstat)
		mark_as_advanced(LWS_NETSTAT)
		if (LWS_NETSTAT)
			execute_process(COMMAND ${LWS_NETSTAT} -an
					OUTPUT_VARIABLE _out
					ERROR_QUIET
					RESULT_VARIABLE _r)
			if (_r EQUAL 0)
				string(REGEX MATCHALL "[.:][0-9][0-9][0-9][0-9][0-9]?"
				       _nums "${_out}")
				foreach(_n ${_nums})
					string(SUBSTRING "${_n}" 1 -1 _p)
					list(APPEND _found ${_p})
				endforeach()
			endif()
		endif()
	endif()

	_lws_port_lease_range(_first _last)

	set(_ports)
	foreach(_p ${_found})
		if (NOT _p LESS _first AND NOT _p GREATER _last)
			list(APPEND _ports ${_p})
		endif()
	endforeach()
	if (_ports)
		list(REMOVE_DUPLICATES _ports)
	endif()

	set_property(GLOBAL PROPERTY LWS_PORTS_IN_USE "${_ports}")
	set_property(GLOBAL PROPERTY LWS_PORTS_IN_USE_DONE 1)
	set(${VAR_NAME} "${_ports}" PARENT_SCOPE)
endfunction()

#
# lws_get_free_ports(VAR_NAME COUNT)
#
# Lease a contiguous block of COUNT adjacent ports under the counter lock,
# returning the base (lowest) port in VAR_NAME.  Use this when a single test
# process listens on several ports at once (eg, multi-stage tests that create
# a fresh vhost per stage), so the block cannot be punched full of holes by
# sibling tests grabbing individual ports between separate lws_get_free_port()
# calls in parallel CI.
#
# A block with a port in it something already has a socket on is passed over
# for the next one after that port.
#
function(lws_get_free_ports VAR_NAME COUNT)
	_lws_port_counter_file(COUNTER_FILE)
	_lws_port_lease_range(_first _last)
	_lws_ports_in_use(_in_use)

	file(LOCK "${COUNTER_FILE}.lock" GUARD PROCESS TIMEOUT 10)

	# not one the caller's scope has
	set(port "")
	if (EXISTS "${COUNTER_FILE}")
		file(READ "${COUNTER_FILE}" port)
		string(STRIP "${port}" port)
	endif()
	if (NOT port MATCHES "^[0-9]+$")
		set(port ${_first})
	endif()

	#
	# Each pass either takes the block or moves past a port in it that is
	# in use, so it's done within one trip around the range.  If the whole
	# range somehow looks in use, take the block anyway, as before.
	#
	math(EXPR _tries "${_last} - ${_first} + 1")
	while (1)
		math(EXPR _end "${port} + ${COUNT} - 1")
		if (port LESS _first OR _end GREATER _last)
			set(port ${_first})
			math(EXPR _end "${port} + ${COUNT} - 1")
		endif()

		set(_busy)
		if (_in_use AND _tries GREATER 0)
			foreach(_p RANGE ${port} ${_end})
				list(FIND _in_use ${_p} _idx)
				if (NOT _idx EQUAL -1)
					set(_busy ${_p})
				endif()
			endforeach()
		endif()

		if (NOT _busy)
			break()
		endif()

		message(STATUS "lws_get_free_ports: port ${_busy} is in use, not leasing it")
		math(EXPR port "${_busy} + 1")
		math(EXPR _tries "${_tries} - 1")
	endwhile()

	math(EXPR next_port "${port} + ${COUNT}")
	file(WRITE "${COUNTER_FILE}" "${next_port}")

	file(LOCK "${COUNTER_FILE}.lock" RELEASE)

	set(${VAR_NAME} ${port} PARENT_SCOPE)
endfunction()

# lws_get_free_port(VAR_NAME): lease one port, as above

function(lws_get_free_port VAR_NAME)
	lws_get_free_ports(_port 1)
	set(${VAR_NAME} ${_port} PARENT_SCOPE)
endfunction()
