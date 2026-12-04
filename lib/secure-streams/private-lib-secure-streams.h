/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2019 - 2021 Andy Green <andy@warmcat.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 */

#if !defined(__LWS_PRIVATE_SS_H__)
#define __LWS_PRIVATE_SS_H__

/* current SS Serialization protocol version */
#define LWS_SSS_CLIENT_PROTOCOL_VERSION 1

#if defined(STANDALONE)
#define lws_context lws_context_standalone
struct lws_context_standalone;
#endif

/*
 * Secure Stream state
 */

typedef enum {
	SSSEQ_IDLE,
	SSSEQ_TRY_CONNECT,
	SSSEQ_TRY_CONNECT_NAUTH,
	SSSEQ_TRY_CONNECT_SAUTH,
	SSSEQ_RECONNECT_WAIT,
	SSSEQ_DO_RETRY,
	SSSEQ_CONNECTED,
} lws_ss_seq_state_t;

/*
 * Where the client's incoming multipart parser is in the response body.  The
 * delimiter is matched against u.http.boundary, which is CRLF--boundary, in
 * the PREAMBLE and PART states.
 */

enum lws_ss_multipart_state {
	LWSSS_MP_PREAMBLE,	/* before the first delimiter, discarded */
	LWSSS_MP_PART,		/* inside a part, issued to the app */
	LWSSS_MP_TAIL,		/* matched a delimiter, what follows it? */
	LWSSS_MP_TAIL_DASH,	/* seen one '-' after the delimiter */
	LWSSS_MP_TAIL_LWSP,	/* transport padding before the CRLF */
	LWSSS_MP_TAIL_CR,	/* seen the CR of the delimiter line CRLF */
	LWSSS_MP_EPILOGUE,	/* after the close delimiter, discarded */
};

struct lws_sss_proxy_conn;

/**
 * lws_ss_handle_t: publicly-opaque secure stream object implementation
 */

typedef struct lws_ss_handle {
	lws_ss_info_t		info;	  /**< copy of stream creation info */

	lws_lifecycle_t		lc;

#if defined(LWS_WITH_SYS_METRICS)
	lws_metrics_caliper_compose(cal_txn)
#endif

	struct lws_dll2		list;	  /**< pt lists active ss */
	struct lws_dll2		to_list;  /**< pt lists ss with pending to-s */
#if defined(LWS_WITH_SERVER)
	struct lws_dll2		cli_list;  /**< same server clients list */
#endif
#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	lws_fi_ctx_t		fic;	/**< Fault Injection context */
#endif

	struct lws_dll2_owner   src_list; /**< server's list of bound sources */

	struct lws_context      *context; /**< lws context we are created on */
	const lws_ss_policy_t	*policy;  /**< system policy for stream */

	struct lws		*wsi;	  /**< the stream wsi if any */
	/*
	 * Source address client connections bind to, or NULL for any.  Only
	 * lws' own streams set it, eg, an internet check for a new address
	 */
	const char		*iface;
	/*
	 * Why the last connection ended, kept from its wsi when it went: see
	 * lws_ss_close_cause()
	 */
	const char		*close_cause;
	int			close_cause_arg;

	struct lws_sss_proxy_conn *conn_if_sspc_onw;

	lws_ss_metadata_t	*metadata;
#if defined(LWS_WITH_SS_DIRECT_PROTOCOL_STR)
	lws_ss_metadata_t	*instant_metadata; /**< for set instant metadata */
	struct lwsac            *imd_ac;           /**< for get custom header */
#endif
	const lws_ss_policy_t	*rideshare;
	struct lws_ss_handle	*h_in_svc;

#if defined(LWS_WITH_CONMON)
	char			*conmon_json;
#endif
#if defined(LWS_WITH_SERVER)
	lws_dll2_t		sink_bind; /* if bound to / owned by a sink */
	lws_sorted_usec_list_t	sul_txreq; /* pending tx req to peer */
	struct lws_ss_handle	*sink_local_bind; /* nonproxy sink peer */
#endif

	lws_sorted_usec_list_t	sul_timeout;
	lws_sorted_usec_list_t	sul;
#if defined(LWS_WITH_FILE_OPS)
	lws_sorted_usec_list_t	fops_sul;
	lws_fop_fd_t		fop_fd;
#endif
	lws_ss_tx_ordinal_t	txord;

	/* protocol-specific connection helpers */

	union {

		/* ...for http-related protocols... */

		struct {

			/* common to all http-related protocols */

			/*
			 * incoming multipart parsing, reset at the start of
			 * each response
			 */

			char boundary[24];	/* CRLF--boundary from headers */
			uint8_t boundary_len;	/* length of CRLF--boundary */
			uint8_t boundary_seq;	/* current match amount */
			uint8_t mp_state;	/* enum lws_ss_multipart_state */

			uint8_t som:1;	/* SOM sent for the current part */


			uint8_t good_respcode:1; /* 200 type response code */

			union {
				struct { /* LWSSSP_H1 */
					int32_t rx_credit;
					/**< rx the user still allows us,
					 * while credit_on */
					uint8_t credit_on:1;
					/**< the user manages our rx by
					 * tx credit, eg, lws_flow */
					uint8_t rx_paused:1;
					/**< we stopped reading the conn */
				} h1;
				struct { /* LWSSSP_H2 */
#if defined(WIN32) || defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
					uint8_t dummy;
#endif
				} h2;
				struct { /* LWSSSP_H3 */
#if defined(WIN32) || defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
					uint8_t dummy;
#endif
				} h3;
				struct { /* LWSSSP_WS */
#if defined(WIN32) || defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
					uint8_t dummy;
#endif
				} ws;
			} u;
		} http;

		/* details for non-http related protocols... */
#if defined(LWS_ROLE_MQTT)
		struct {
			lws_mqtt_topic_elem_t		topic_qos;
			lws_mqtt_topic_elem_t		sub_top;
			lws_mqtt_subscribe_param_t 	sub_info;
			lws_mqtt_subscribe_param_t 	shadow_sub;
			/* allocation that must be destroyed with conn */
			void				*heap_baggage;
			const char			*subscribe_to;
			size_t				subscribe_to_len;
			struct lws_buflist		*buflist_unacked;
			uint32_t			unacked_size;
			uint8_t				retry_count;
			uint8_t				send_unacked:1;
			/* a WRITEABLE waited for the stream's ack */
			uint8_t				tx_deferred:1;
		} mqtt;
#endif
#if defined(LWS_WITH_SYS_SMD)
		struct {
			struct lws_smd_peer		*smd_peer;
			lws_sorted_usec_list_t		sul_write;
		} smd;
#endif
	} u;

	unsigned long		writeable_len;

	lws_ss_constate_t	connstate;/**< public connection state */
	lws_ss_seq_state_t	seqstate; /**< private connection state */
	lws_ss_state_return_t	pending_ret; /**< holds desired disposition
						* for ss during CCE */

#if defined(LWS_WITH_SERVER)
	int			txn_resp;
#endif

	uint16_t		retry;	  /**< retry / backoff tracking */
#if defined(LWS_WITH_CONMON)
	uint16_t		conmon_len;
#endif
	int16_t			temp16;

	uint8_t			tsi;	  /**< service thread idx, usually 0 */
	uint8_t			subseq;	  /**< emulate SOM tracking */
	uint8_t			txn_ok;	  /**< 1 = transaction was OK */
	uint8_t			prev_ss_state;

	uint8_t			txn_resp_set:1; /**< user code set one */
	uint8_t			txn_resp_pending:1; /**< we have yet to send */
	uint8_t			txn_n_acked:1; /** < set if we did NACK or ACK */
	uint8_t			hanging_som:1;
	uint8_t			inside_msg:1;
	uint8_t			being_serialized:1; /* we are not the consumer */
	uint8_t			destroying:1;
	uint8_t			ss_dangling_connected:1;
	uint8_t			proxy_onward:1; /* opaque is conn */
	uint8_t			inside_connect:1; /* set if we are currently
						   * creating the onward
						   * connect */
	uint8_t			destroy_pending:1; /* the user code gave up
						    * on us inside the connect
						    * call, we are destroyed
						    * once it returns */
} lws_ss_handle_t;

/* connection helper that doesn't need to hang around after connection starts */

union lws_ss_contemp {
#if defined(LWS_ROLE_MQTT)
	lws_mqtt_client_connect_param_t ccp;
#else
#if defined(WIN32) || defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
	uint8_t	dummy;
#endif
#endif
};

/*
 * When allocating the opaque handle, we overallocate for:
 *
 *  1) policy->nauth_plugin->alloc (.nauthi) if any
 *  2) policy->sauth_plugin->alloc (.sauthi) if any
 *  3) copy of creation info stream type pointed to by info.streamtype... this
 *     may be arbitrarily long and since it may be coming from socket ipc and be
 *     temporary at creation time, we need a place for the copy to stay in scope
 *  4) copy of info->streamtype contents
 */


/* the user object allocation is immediately after the ss object allocation */
#define ss_to_userobj(ss) ((void *)&(ss)[1])

/*
 * serialization parser state
 */

enum {
	KIND_C_TO_P,
	KIND_SS_TO_P,
};

typedef enum {
	RPAR_TYPE,
	RPAR_LEN_MSB,
	RPAR_LEN_LSB,

	RPAR_FLAG_B3,
	RPAR_FLAG_B2,
	RPAR_FLAG_B1,
	RPAR_FLAG_B0,

	RPAR_LATA3,
	RPAR_LATA2,
	RPAR_LATA1,
	RPAR_LATA0,

	RPAR_LATB7,
	RPAR_LATB6,
	RPAR_LATB5,
	RPAR_LATB4,
	RPAR_LATB3,
	RPAR_LATB2,
	RPAR_LATB1,
	RPAR_LATB0,

	RPAR_RIDESHARE_LEN,
	RPAR_RIDESHARE,

	RPAR_PERF,

	RPAR_RESULT_CREATION_DSH,
	RPAR_RESULT_CREATION_RIDESHARE,

	RPAR_METADATA_NAMELEN,
	RPAR_METADATA_NAME,
	RPAR_METADATA_VALUE,

	RPAR_PAYLOAD,

	RPAR_RX_TXCR_UPDATE,

	RPAR_STREAMTYPE,
	RPAR_INIT_PROVERS,
	RPAR_INIT_PID,
	RPAR_INITTXC0,

	RPAR_TXCR0,

	RPAR_TIMEOUT0,

	RPAR_PAYLEN0,

	RPAR_RESULT_CREATION,

	RPAR_STATEINDEX,
	RPAR_ORD3,
	RPAR_ORD2,
	RPAR_ORD1,
	RPAR_ORD0,
} rx_parser_t;

/*
 * LWS_SS_SER_STREAMTYPE_MAX_LEN is defined in
 * lws-secure-streams-client.h: the streamtype[] size here must follow it
 */

struct lws_ss_serialization_parser {
	char			streamtype[LWS_SS_SER_STREAMTYPE_MAX_LEN + 1];
	char			rideshare[32];
	char			metadata_name[32];

	uint64_t		ust_pwait;

	/*
	 * proxy: a client metadata value being received, staged here until
	 * all of it has arrived and it can be installed on the onward handle
	 */
	uint8_t			*mdstage;
	/*
	 * client: an rx metadata entry being received, staged here until all
	 * of its value has arrived and it can be listed on the handle
	 */
	struct lws_sspc_metadata *rxmd;
	/* client: where the next byte of that value goes */
	uint8_t			*rxmetaval;

	int			ps;
	lws_ss_constate_t	ctr;

	uint32_t		usd_phandling;
	uint32_t		flags;
	uint32_t		client_pid;
	int32_t			temp32;

	int32_t			txcr_out;
	int32_t			txcr_in;
	uint16_t		rem;

	uint8_t			type;
	uint8_t			frag1;
	uint8_t			slen;
	uint8_t			rsl_pos;
	uint8_t			rsl_idx;
	uint8_t			protocol_version;
};

/*
 * Unlike locally-fulfilled SS, SSS doesn't have to hold metadata on client side
 * but pass it through to the proxy.  The client side doesn't know the real
 * metadata names that are available in the policy (since it's hardcoded in code
 * no point passing them back to the client from the policy).  Because of that,
 * it doesn't know how many to allocate when we create the sspc_handle either.
 *
 * So we use a linked-list of changed-but-not-yet-proxied metadata allocated
 * on the heap and items removed as they are proxied out.  Anything on the list
 * is sent to the proxy before any requested tx is handled.
 *
 * This is also used to queue tx credit changes
 */

typedef struct lws_sspc_metadata {
	lws_dll2_t	list;
	char		name[32];  /* empty string, then actually TCXR */
	size_t		len;
	int		tx_cr_adjust;

	/* the value of length .len is overallocated after this */
} lws_sspc_metadata_t;

/* state of the upstream proxy onward connection */

enum {
	LWSSSPC_ONW_NONE,
	LWSSSPC_ONW_REQ,
	LWSSSPC_ONW_ONGOING,
	LWSSSPC_ONW_CONN,
};

typedef struct ss_proxy_onward {
	lws_ss_handle_t 	  *ss;
	struct lws_sss_proxy_conn *conn;
} ss_proxy_t;

extern const lws_transport_client_ops_t txp_ops_sspc_wsi;
extern const lws_transport_proxy_ops_t txp_ops_ssproxy_wsi;

typedef struct lws_sspc_handle {
	char			rideshare_list[128];

	lws_lifecycle_t		lc;

	lws_ss_info_t		ssi;
	lws_sorted_usec_list_t	sul_retry;

	lws_txp_path_client_t	txp_path;

	struct lws_ss_serialization_parser parser;

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	lws_fi_ctx_t		fic;	/**< Fault Injection context */
#endif

	lws_dll2_owner_t	metadata_owner;
	lws_dll2_owner_t	metadata_owner_rx;
	lws_dll2_owner_t	metadata_owner_synced;
	/*
	 * The last value of each named metadata that was sent to the proxy.
	 * If the proxy link is lost, the proxy side stream goes with it, and
	 * these are requeued to recreate its metadata on the new link, since
	 * the user code only sees CREATING (where it may set them) once.
	 */

	struct lws_dll2		client_list;
	struct lws_tx_credit	txc;

#if defined(LWS_WITH_SYS_METRICS)
	lws_metrics_caliper_compose(cal_txn)
#endif

	struct lws_dsh		*dsh;
	struct lws_context	*context;

	struct lws_sspc_handle	*h_in_svc;
	/*
	 * Used to detect illegal lws_sspc_destroy() calls while still
	 * being serviced
	 */

	lws_usec_t		us_earliest_write_req;
	lws_usec_t		us_start_upstream;
	lws_usec_t		us_timeout_set;

	unsigned long		writeable_len;

	lws_ss_conn_states_t	state;

	uint32_t		timeout_ms;
	uint32_t		ord;

	int16_t			temp16;

	uint8_t			rideshare_ofs[4];
	uint8_t			rsidx;

	uint8_t			prev_ss_state;

	uint8_t			conn_req_state:2;
	uint8_t			destroying:1;
	uint8_t			non_wsi:1;
	uint8_t			ignore_txc:1;
	uint8_t			pending_timeout_update:1;
	uint8_t			pending_writeable_len:1;
	uint8_t			creating_cb_done:1;
	/**< user code has seen CREATING, it only ever sees it once per handle
	 * even if the proxy link is lost and the proxy side stream recreated */
	uint8_t			ss_dangling_connected:1;
	uint8_t			timeout_armed:1;
	/**< user timeout is set and has not fired or been cancelled yet */
	uint8_t			onward_wanted:1;
	/**< the stream should be trying to have an onward connection, so a
	 * recreated proxy side stream must be asked to connect again */
	uint8_t			destroy_pending:1;
	/**< user code returned DESTROY_ME for a link retry, the handle is
	 * destroyed from sul_retry when nothing else is using it */
} lws_sspc_handle_t;

/*
 * Policy parsing builds one singly-linked chain per object type via
 * jpargs .heads[] / .curr[] (union u below), so named objects can be
 * looked up while later parts of the JSON are still parsing.  This is a
 * deliberate hand-rolled arrangement, not an lws_dll2 conversion
 * candidate: it is single-threaded parse-time state with no
 * mutation-during-walk (the walks only run between object allocations),
 * and the listed structs are also used for compiled-in policies where
 * extra dll2 members would bloat them on size-constrained targets.
 */
typedef struct backoffs {
	struct backoffs *next;
	const char *name;
	lws_retry_bo_t r;
} backoff_t;

union u {
	backoff_t		*b;
	lws_ss_x509_t		*x;
	lws_ss_trust_store_t	*t;
	lws_ss_policy_t		*p;
	lws_ss_auth_t		*a;
	lws_metric_policy_t	*m;
};

enum {
	LTY_BACKOFF,
	LTY_X509,
	LTY_TRUSTSTORE,
	LTY_POLICY,
	LTY_AUTH,
	LTY_METRICS,

	_LTY_COUNT /* always last */
};


/*
 * How many external auth blob slots (LWS_SYSBLOB_TYPE_EXT_AUTHn) a policy
 * "auth" object's .blob_index may select between... see blob_idx[] in
 * secure-streams/system/auth-sigv4/sign.c
 */

#define LWS_SS_POLICY_AUTH_BLOB_SLOTS 4

struct policy_cb_args {
	struct lejp_ctx jctx;
	struct lws_context *context;
	struct lwsac *ac;

	const char *socks5_proxy;

	struct lws_b64state b64;

	lws_ss_http_respmap_t respmap[16];

	struct lws_protocol_vhost_options *pvostack[4];

	union u heads[_LTY_COUNT];
	union u curr[_LTY_COUNT];

	uint8_t *p;

	/*
	 * for a non-overlay parse, the policy list that was in force when we
	 * started, so we can put it back if the new one does not parse
	 */
	const lws_ss_policy_t *prev_pss_policies;
	/*
	 * context->server_der_list as it was when we started.  Server certs
	 * this parse keeps are added in front of it, so everything before
	 * it on the list is ours, and it and everything after belongs to
	 * the policy that was in force.
	 */
	lws_ss_x509_t *prev_server_der_list;

	/*
	 * A metadata value longer than a lejp string chunk arrives in pieces;
	 * collect it here so the key makes one metadata item.  The policy
	 * metadata's value_length is a uint8_t, which is the limit.
	 */
	char md_value[255];
	size_t md_value_len;

	int count;
	int pvosp;
	char pending_respmap;

	uint8_t parse_data:1;
	uint8_t overlay:1;
	/*
	 * Set when the JSON is coming from an untrusted source, eg, fetched
	 * over the network.  Conveniences meant for app-provided policy, like
	 * "a buffer that doesn't start with { is a filename", are then refused.
	 */
	uint8_t untrusted:1;
	/*
	 * Set when lejp saw the whole document.  Until then the policy is
	 * whatever came before the end of the input, eg, a fetch cut short,
	 * and must not be installed.
	 */
	uint8_t complete:1;
};

/*
 * Mark the in-progress policy parse as being fed from an untrusted source
 */
void
lws_ss_policy_parse_untrusted(struct lws_context *context);

#if defined(LWS_WITH_SYS_SMD)
extern const lws_ss_policy_t pol_smd;
#endif


/*
 * returns one of
 *
 * 	LWSSSSRET_OK
 *	LWSSSSRET_DISCONNECT_ME
 *	LWSSSSRET_DESTROY_ME
 */
int
lws_ss_proxy_deserialize_parse(struct lws_ss_serialization_parser *par,
			       struct lws_context *context,
			       struct lws_dsh *dsh, const uint8_t *cp,
			       size_t len, lws_ss_conn_states_t *state,
			       void *parconn, lws_ss_handle_t **pss,
			       lws_ss_info_t *ssi);
int
lws_sspc_deserialize_parse(lws_sspc_handle_t *hh, const uint8_t *cp, size_t len,
			   lws_ss_handle_t **pss);

int
lws_ss_deserialize_tx_payload(struct lws_dsh *dsh, struct lws *wsi,
			      lws_ss_tx_ordinal_t ord, uint8_t *buf,
			      size_t *len, int *flags);

void
lws_sspc_sul_retry_cb(lws_sorted_usec_list_t *sul);

void
lws_sspc_connect_attempt(lws_sspc_handle_t *h);

const lws_ss_policy_t *
lws_ss_policy_lookup(const struct lws_context *context, const char *streamtype);

/* can be used as a cb from lws_dll2_foreach_safe() to destroy ss */
int
lws_ss_destroy_dll(struct lws_dll2 *d, void *user);

int
lws_sspc_destroy_dll(struct lws_dll2 *d, void *user);

void
lws_sspc_metadata_list_destroy(lws_dll2_owner_t *owner);

void
lws_sspc_relink_restore(lws_sspc_handle_t *h);

int
lws_ss_policy_set(struct lws_context *context, const char *name);

int
lws_ss_sys_fetch_policy(struct lws_context *context);

lws_ss_state_return_t
lws_ss_event_helper(lws_ss_handle_t *h, lws_ss_constate_t cs);

#if defined(LWS_WITH_SERVER)
int
lws_ss_server_accept_bind(struct lws *new_wsi);
#endif

lws_ss_state_return_t
_lws_ss_backoff(lws_ss_handle_t *h, lws_usec_t us_override);

lws_ss_state_return_t
lws_ss_backoff(lws_ss_handle_t *h);

void
lws_ss_network_improved(struct lws_context *cx);

int
_lws_ss_handle_state_ret_CAN_DESTROY_HANDLE(lws_ss_state_return_t r, struct lws *wsi,
			 lws_ss_handle_t **ph);

int
lws_ss_set_timeout_us(lws_ss_handle_t *h, lws_usec_t us);

void
ss_proxy_onward_txcr(void *userobj, int bump);

int
lws_ss_sys_auth_api_amazon_com(struct lws_context *context);

lws_ss_metadata_t *
lws_ss_get_handle_metadata(struct lws_ss_handle *h, const char *name);
lws_ss_metadata_t *
lws_ss_policy_metadata_index(const lws_ss_policy_t *p, size_t index);

#if defined(LWS_WITH_SS_DIRECT_PROTOCOL_STR)
lws_ss_metadata_t *
lws_ss_get_handle_instant_metadata(struct lws_ss_handle *h, const char *name);
#endif

lws_ss_metadata_t *
lws_ss_policy_metadata(const lws_ss_policy_t *p, const char *name);

int
lws_ss_exp_cb_metadata(void *priv, const char *name, char *out, size_t *pos,
			size_t olen, size_t *exp_ofs);

/*
 * The kinds of policy template whose ${metadata} slots a value from outside
 * the process may only fill in, not restructure (see lws_ss_slot_expand())
 */

typedef enum {
	LWSSS_SLOT_ENDPOINT,
	LWSSS_SLOT_URL_PATH,	/* the http / ws url path and query */
	LWSSS_SLOT_MQTT_TOPIC,
} lws_ss_slot_t;

typedef struct lws_ss_slot_exp {
	lws_ss_handle_t		*h;		/* set by caller */
	lws_ss_slot_t		slot;		/* set by caller */

	const char		*refused;	/* name of the outside metadata
						 * that would leave its slot,
						 * or NULL */
	const char		*outside;	/* name of an outside metadata
						 * that went in, or NULL */
	char			whole;		/* template is one "${name}" */
} lws_ss_slot_exp_t;

/*
 * Expand \p tmpl, a template of kind se->slot, into \p out as
 * lws_strexp_expand() does (out may be NULL to measure).  Returns the
 * lws_strexp_expand() result, and on return se->refused is set if an outside
 * value would have brought the template's structure into its slot: the
 * caller must not use the expansion then.
 */
int
lws_ss_slot_expand(lws_ss_slot_exp_t *se, const char *tmpl, char *out,
		   size_t olen, size_t *used_out);

int
lws_ss_munge_url_path(lws_ss_handle_t *h, struct lws_client_connect_info *i,
		      char *buf, size_t len);

int
_lws_ss_set_metadata(lws_ss_metadata_t *omd, const char *name,
		     const void *value, size_t len);

int
_lws_ss_alloc_set_metadata(lws_ss_metadata_t *omd, const char *name,
			   const void *value, size_t len);

lws_ss_state_return_t
_lws_ss_client_connect(lws_ss_handle_t *h, int is_retry, void *conn_if_sspc_onw);

lws_ss_state_return_t
_lws_ss_request_tx(lws_ss_handle_t *h);

int
__lws_ss_proxy_bind_ss_to_conn_wsi(void *parconn, size_t dsh_size);

/*
 * The size of the dsh the proxy keeps for a proxied stream of policy _pol,
 * which buffers what is passing through in both directions
 */
#define LWS_SS_PROXY_DSH_DEFAULT_SIZE	32768
#define lws_ss_proxy_dsh_size(_pol) ((_pol)->proxy_buflen ? \
		(size_t)(_pol)->proxy_buflen : \
		(size_t)LWS_SS_PROXY_DSH_DEFAULT_SIZE)

struct lws_vhost *
lws_ss_policy_ref_trust_store(struct lws_context *context,
			      const lws_ss_policy_t *pol, char doref);

lws_ss_state_return_t
lws_sspc_event_helper(lws_sspc_handle_t *h, lws_ss_constate_t cs,
		      lws_ss_tx_ordinal_t flags);

int
lws_ss_check_next_state(lws_lifecycle_t *lc, uint8_t *prevstate,
			lws_ss_constate_t cs);

int
lws_ss_check_next_state_ss(lws_ss_handle_t *ss, uint8_t *prevstate,
			   lws_ss_constate_t cs);

int
lws_ss_check_next_state_sspc(lws_sspc_handle_t *ss, uint8_t *prevstate,
			     lws_ss_constate_t cs);

void
lws_proxy_clean_conn_ss(struct lws *wsi);

int
lws_ss_cancel_notify_dll(struct lws_dll2 *d, void *user);

int
lws_sspc_cancel_notify_dll(struct lws_dll2 *d, void *user);

#if defined(LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY) || defined(LWS_WITH_SECURE_STREAMS_CPP)
int
lws_ss_policy_unref_trust_store(struct lws_context *context,
				const lws_ss_policy_t *pol);
#endif

int
lws_ss_sys_cpd(struct lws_context *cx);

#if defined(LWS_WITH_SECURE_STREAMS_AUTH_SIGV4)
int lws_ss_apply_sigv4(struct lws *wsi, struct lws_ss_handle *h,
		       unsigned char **p, unsigned char *end);
#endif

#if defined(_DEBUG)
void
lws_ss_assert_extant(struct lws_context *cx, int tsi, struct lws_ss_handle *h);
#else
#define lws_ss_assert_extant(_a, _b, _c)
#endif

#if defined(LWS_WITH_SECURE_STREAMS)
/* what a secstream_protocol_connect_munge_t returns */
enum {
	LWSSS_MUNGE_OK		= 0,
	LWSSS_MUNGE_FAIL	= 1, /* can't compose the connection */
	LWSSS_MUNGE_REFUSED	= 2, /* outside metadata would leave its slot */
};

typedef int (* const secstream_protocol_connect_munge_t)(lws_ss_handle_t *h,
		char *buf, size_t len, struct lws_client_connect_info *i,
		union lws_ss_contemp *ct);
#endif

typedef int (* const secstream_protocol_add_txcr_t)(lws_ss_handle_t *h, int add);

typedef int (* const secstream_protocol_get_txcr_t)(lws_ss_handle_t *h);

typedef void (* const secstream_protocol_destroy_t)(lws_ss_handle_t *h);

#if defined(LWS_WITH_SECURE_STREAMS)

struct ss_pcols {
	const char					*name;
	const char					*alpn;
	const struct lws_protocols			*protocol;
	secstream_protocol_connect_munge_t		munge;
	secstream_protocol_add_txcr_t			tx_cr_add;
	secstream_protocol_get_txcr_t			tx_cr_est;
	/* free what the protocol keeps on the handle, as it is destroyed */
	secstream_protocol_destroy_t			destroy;
};
#endif

/*
 * Because both sides of the connection share the conn, we allocate it
 * during accepted adoption, and both sides point to it.
 *
 * When .ss or .wsi close, they must NULL their entry here so no dangling
 * refereneces.
 *
 * The last one of the accepted side and the onward side to close frees it.
 */

lws_ss_state_return_t
lws_conmon_ss_json(lws_ss_handle_t *h);

void
ss_proxy_onward_link_req_writeable(lws_ss_handle_t *h_onward);

#define LWS_PROXY_CONN_MAGIC LWS_FOURCC('C', 'o', 'N', 'N')
#define assert_is_conn(_conn) lws_assert_fourcc(_conn->magic, LWS_PROXY_CONN_MAGIC)

struct lws_sss_proxy_conn {
#if defined(_DEBUG)
	uint32_t		magic;
#endif
	struct lws_ss_serialization_parser parser;

	lws_dsh_t		*dsh;	/* unified buffer for both sides */
	lws_txp_path_proxy_t	txp_path;
	lws_ss_handle_t		*ss;	/* the onward, ss side */

	lws_ss_conn_states_t	state;
	struct lws_context	*cx;

	char			onward_in_flow_control;
};

/*
 * Handlers for onward SS that divert the events and data into serialized
 * secure streams proxy.
 */

lws_ss_state_return_t
lws_sss_proxy_onward_state(void *userobj, void *sh, lws_ss_constate_t state,
			   lws_ss_tx_ordinal_t ack);

lws_ss_state_return_t
lws_sss_proxy_onward_tx(void *userobj, lws_ss_tx_ordinal_t ord, uint8_t *buf,
			size_t *len, int *flags);

lws_ss_state_return_t
lws_sss_proxy_onward_rx(void *userobj, const uint8_t *buf, size_t len, int flags);

void
lws_transport_set_link(lws_transport_mux_t *tm, int link_state);

lws_ss_state_return_t
lws_ss_proxy_destroy(struct lws_context *cx);

extern const struct ss_pcols ss_pcol_h1;
extern const struct ss_pcols ss_pcol_h2;
extern const struct ss_pcols ss_pcol_h3;
extern const struct ss_pcols ss_pcol_ws;
extern const struct ss_pcols ss_pcol_mqtt;
extern const struct ss_pcols ss_pcol_raw;

extern const struct lws_protocols protocol_secstream_h1;
extern const struct lws_protocols protocol_secstream_h2;
extern const struct lws_protocols protocol_secstream_h3;
extern const struct lws_protocols protocol_secstream_ws;
extern const struct lws_protocols protocol_secstream_mqtt;
extern const struct lws_protocols protocol_secstream_raw;

#if defined(STANDALONE)
#undef lws_context
#endif
#endif
