set(PLUGIN_NAME protocol_lws_oauth_preauth)
set(requirements 1)
require_lws_config(LWS_WITHOUT_SERVER 0 requirements)
require_lws_config(LWS_WITH_JOSE 1 requirements)
require_lws_config(LWS_ROLE_H1 1 requirements)
# it takes the auth feed's snapshots as lws_struct JSON
require_lws_config(LWS_WITH_STRUCT_JSON 1 requirements)
# it is a ws protocol, and its auth feed is a ws client
require_lws_config(LWS_ROLE_WS 1 requirements)

if (requirements)
	create_plugin(${PLUGIN_NAME} "" "protocol_lws_oauth_preauth.c" "" "")
	if (NOT LWS_WITH_PLUGINS_BUILTIN)
		target_compile_definitions(${PLUGIN_NAME} PRIVATE LWS_BUILDING_SHARED)
	endif()
endif()
