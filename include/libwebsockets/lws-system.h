 /*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2021 Andy Green <andy@warmcat.com>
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
 *
 * This provides a clean way to interface lws user code to be able to
 * work unchanged on different systems for fetching common system information,
 * and performing common system operations like reboot.
 */

/*
 * Types of system blob that can be set and retreived
 */

typedef enum {
	LWS_SYSBLOB_TYPE_AUTH,
	LWS_SYSBLOB_TYPE_CLIENT_CERT_DER = LWS_SYSBLOB_TYPE_AUTH + 2,
	LWS_SYSBLOB_TYPE_CLIENT_KEY_DER,
	LWS_SYSBLOB_TYPE_DEVICE_SERIAL,
	LWS_SYSBLOB_TYPE_DEVICE_FW_VERSION,
	LWS_SYSBLOB_TYPE_DEVICE_TYPE,
	LWS_SYSBLOB_TYPE_NTP_SERVER,
	LWS_SYSBLOB_TYPE_MQTT_CLIENT_ID,
	LWS_SYSBLOB_TYPE_MQTT_USERNAME,
	LWS_SYSBLOB_TYPE_MQTT_PASSWORD,

#if defined(LWS_WITH_SECURE_STREAMS_AUTH_SIGV4) || defined(LWS_WITH_JOSE)
	/* extend 4 more auth blobs, each has 2 slots */
	LWS_SYSBLOB_TYPE_EXT_AUTH1,
	LWS_SYSBLOB_TYPE_EXT_AUTH2 = LWS_SYSBLOB_TYPE_EXT_AUTH1 + 2,
	LWS_SYSBLOB_TYPE_EXT_AUTH3 = LWS_SYSBLOB_TYPE_EXT_AUTH2 + 2,
	LWS_SYSBLOB_TYPE_EXT_AUTH4 = LWS_SYSBLOB_TYPE_EXT_AUTH3 + 2,
	LWS_SYSBLOB_TYPE_EXT_AUTH4_1,
#endif

	LWS_SYSBLOB_TYPE_COUNT /* ... always last */
} lws_system_blob_item_t;

/* opaque generic blob whose content may be on-the-heap or pointed-to
 * directly case by case.  When it's on the heap, it can be produced by
 * appending (it's a buflist underneath).  Either way, it can be consumed by
 * copying out a given length from a given offset.
 */

typedef struct lws_system_blob lws_system_blob_t;

LWS_EXTERN LWS_VISIBLE void
lws_system_blob_direct_set(lws_system_blob_t *b, const uint8_t *ptr, size_t len);

LWS_EXTERN LWS_VISIBLE void
lws_system_blob_heap_empty(lws_system_blob_t *b);

LWS_EXTERN LWS_VISIBLE int
lws_system_blob_heap_append(lws_system_blob_t *b, const uint8_t *ptr, size_t len);

LWS_EXTERN LWS_VISIBLE size_t
lws_system_blob_get_size(lws_system_blob_t *b);

/* return 0 and sets *ptr to point to blob data if possible, nonzero = fail */
LWS_EXTERN LWS_VISIBLE int
lws_system_blob_get_single_ptr(lws_system_blob_t *b, const uint8_t **ptr);

LWS_EXTERN LWS_VISIBLE int
lws_system_blob_get(lws_system_blob_t *b, uint8_t *ptr, size_t *len, size_t ofs);

LWS_EXTERN LWS_VISIBLE void
lws_system_blob_destroy(lws_system_blob_t *b);

/*
 * Get the opaque blob for index idx of various system blobs.  Returns 0 if
 * *b was set otherwise nonzero means out of range
 */

LWS_EXTERN LWS_VISIBLE lws_system_blob_t *
lws_system_get_blob(struct lws_context *context, lws_system_blob_item_t type,
                    int idx);

/*
 * Lws view of system state... normal operation from user code perspective is
 * dependent on implicit (eg, knowing the date for cert validation) and
 * explicit dependencies.
 *
 * Bit of lws and user code can register notification handlers that can enforce
 * dependent operations before state transitions can complete.
 */

typedef enum { /* keep system_state_names[] in sync in context.c */
	LWS_SYSTATE_UNKNOWN,

	LWS_SYSTATE_CONTEXT_CREATED,	 /* context was just created */
	LWS_SYSTATE_PRE_PRIV_DROP,	 /* just before we drop privs */
	LWS_SYSTATE_INITIALIZED,	 /* protocols initialized.  Lws itself
					  * can operate normally */
	LWS_SYSTATE_COLLECTING_STDIN,	 /* we are waiting for stdin RX and / or
					  * closure.  This is skipped if
					  * system_ops.stdin_rx is NULL */
	LWS_SYSTATE_IFACE_COLDPLUG,	 /* existing net ifaces iterated */
	LWS_SYSTATE_DHCP,		 /* at least one net iface configured */
	LWS_SYSTATE_CPD_PRE_TIME,	 /* Captive portal detect without valid
					  * time, good for non-https tests... if
					  * you care about it, implement and
					  * call lws_system_ops_t
					  * .captive_portal_detect_request()
					  * and move the state forward according
					  * to the result. */
	LWS_SYSTATE_TIME_VALID,		 /* ntpclient ran, or hw time valid...
					  * tls cannot work until we reach here
					  */
	LWS_SYSTATE_CPD_POST_TIME,	 /* Captive portal detect after time was
					  * time, good for https tests... if
					  * you care about it, implement and
					  * call lws_system_ops_t
					  * .captive_portal_detect_request()
					  * and move the state forward according
					  * to the result. */

	LWS_SYSTATE_POLICY_VALID,	 /* user code knows how to operate... */
	LWS_SYSTATE_REGISTERED,		 /* device has an identity... */
	LWS_SYSTATE_AUTH1,		 /* identity used for main auth token */
	LWS_SYSTATE_AUTH2,		 /* identity used for optional auth */

	LWS_SYSTATE_ONE_TIME_UPDATES,	 /* pre-OPERATIONAL one-time updates,
					  * when a firmware needs to perform
					  * one-time upgrades to state before
					  * OPERATIONAL */

	LWS_SYSTATE_DNS,		 /* async dns has acquired at least one
					  * usable DNS server from the platform,
					  * or user code pinned one.  With
					  * LWS_WITH_SYS_ASYNC_DNS, transitions
					  * hold here until that's true */

	LWS_SYSTATE_OPERATIONAL,	 /* user code can operate normally */

	LWS_SYSTATE_POLICY_INVALID,	 /* user code is changing its policies
					  * drop everything done with old
					  * policy, switch to new then enter
					  * LWS_SYSTATE_POLICY_VALID */
	LWS_SYSTATE_CONTEXT_DESTROYING,	 /* Context is being destroyed */
	LWS_SYSTATE_AWAITING_MODAL_UPDATING,	 /* We're negotiating with the
						  * user code for update mode */
	LWS_SYSTATE_MODAL_UPDATING,	 /* We're updating the firmware */
} lws_system_states_t;

/* Captive Portal Detect -related */

typedef struct lws_system_seed {
	lws_dll2_t list;
	char hostname[128];
} lws_system_seed_t;

typedef struct lws_system_policy {
	char dns_base_dir[128];
	lws_dll2_owner_t seeds;
} lws_system_policy_t;

LWS_EXTERN LWS_VISIBLE int
lws_system_parse_policy(struct lws_context *cx, const char *filepath,
			lws_system_policy_t **_policy);

LWS_EXTERN LWS_VISIBLE void
lws_system_policy_free(lws_system_policy_t *policy);


typedef enum {
	LWS_CPD_UNKNOWN = 0,	/* test didn't happen ince last DHCP acq yet */
	LWS_CPD_INTERNET_OK,	/* no captive portal: our CPD test passed OK,
				 * we can go out on the internet */
	LWS_CPD_CAPTIVE_PORTAL,	/* we inferred we're behind a captive portal */
	LWS_CPD_NO_INTERNET,	/* we couldn't touch anything */
} lws_cpd_result_t;

#if defined(LWS_WITH_NETWORK)
/*
 * Where an external address report came from.  Each source's view is kept
 * separately, and the context's "best" external address for a family is
 * the one from the highest-ranked source that currently has one, so a
 * weaker source can't override a stronger one, and when a stronger one
 * loses sight of its address, the next one takes over.  From strongest:
 *
 *  - ROUTER: the router told us, in a reply it signed over our nonce, what
 *    is configured on its outward interfaces (lws-extip-router plugin)
 *  - EXTIP:  an extip server we chose saw our requests arriving from it
 *  - DHT:    a consensus of DHT peers saw us arriving from it
 */
typedef enum {
	LWS_EXTIP_SRC_DHT,
	LWS_EXTIP_SRC_EXTIP,
	LWS_EXTIP_SRC_ROUTER,

	LWS_EXTIP_SRC_COUNT /* always last */
} lws_extip_src_t;

/* values for lws_extip_report() status */
typedef enum {
	LWS_EXTIP_STATUS_DETECTED	= 0, /* source has (first) seen it */
	LWS_EXTIP_STATUS_CHANGED	= 1, /* source saw it change to this */
	LWS_EXTIP_STATUS_OFFLINE	= 2, /* source lost sight of any */
} lws_extip_status_t;
#endif

typedef void (*lws_attach_cb_t)(struct lws_context *context, int tsi, void *opaque);
struct lws_attach_item;

LWS_EXTERN LWS_VISIBLE int
lws_tls_jit_trust_got_cert_cb(struct lws_context *cx, void *got_opaque,
			      const uint8_t *skid, size_t skid_len,
			      const uint8_t *der, size_t der_len);

typedef struct lws_system_ops {
	int (*reboot)(void);
	int (*set_clock)(lws_usec_t us);
	int (*attach)(struct lws_context *context, int tsi, lws_attach_cb_t cb,
		      lws_system_states_t state, void *opaque,
		      struct lws_attach_item **get);
	/**< if \p get is NULL, add an attach callback request to the pt for
	 * \p cb with arg \p opaque, that should be called when we're at or past
	 * system state \p state.
	 *
	 * If \p get is non-NULL, look for the first listed item on the pt whose
	 * state situation is ready, and set *get to point to it.  If no items,
	 * or none where the system state is right, set *get to NULL.
	 *
	 * It's done like this so (*attach) can perform system-specific
	 * locking outside of lws core, for both getting and adding items the
	 * same so it is thread-safe.  A non-threadsafe helper
	 * __lws_system_attach() is provided to do the actual work inside the
	 * system-specific locking.
	 */
	int (*captive_portal_detect_request)(struct lws_context *context);
	/**< Check if we can go out on the internet cleanly, or if we are being
	 * redirected or intercepted by a captive portal.
	 * Start the check that proceeds asynchronously, and report the results
	 * by calling lws_captive_portal_detect_result() api
	 */

#if defined(LWS_WITH_NETWORK)
	int (*metric_report)(lws_metric_pub_t *mdata);
	/**< metric \p item is reporting an event of kind \p rpt,
	 * held in \p mdata... return 0 to leave the metric object as it is,
	 * or nonzero to reset it. */
#endif
	int (*jit_trust_query)(struct lws_context *cx, const uint8_t *skid,
			       size_t skid_len, void *got_opaque);
	/**< user defined trust store search, if we do trust a cert with SKID
	 * matching skid / skid_len, then it should get hold of the DER for the
	 * matching root CA and call
	 * lws_tls_jit_trust_got_cert_cb(..., got_opaque) before cleaning up and
	 * returning.  The DER should be destroyed if in heap before returning.
	 */

	int (*stdin_rx)(struct lws_context *cx, const char *buf, size_t len);
	/**< anything from stdin turns up here, eg, echo -n 123 | ./myapp will
	 * cause this to be called with buf = "123" and len=3.  If stdin closes
	 * before the event loop terminates, we will be called with buf = NULL
	 * and len = 0 and nothing further, since stdin will be closed.  This is
	 * very handy for passing secrets into your app that will not be visible
	 * to others via the commandline and with solid behaviours whenever the
	 * stdin source closes.
	 */

#if defined(LWS_WITH_OTA)
	lws_ota_ops_t		ota_ops;
	/**< Platform OTA interface to lws_ota, see lws-ota.h */
#endif

	uint32_t		wake_latency_us;
	/**< time taken for this device to wake from suspend, in us
	 */

#if defined(LWS_WITH_SYS_ASYNC_DNS)
	uint8_t			async_dns_dnssec_mode;
	/**< lws_async_dns_dnssec_mode_t: 0: LWS_ADNS_DNSSEC_OFF,
	 * 1: LWS_ADNS_DNSSEC_REQUIRE, 2: LWS_ADNS_DNSSEC_TOLERATE.  Any
	 * other value is logged and treated as REQUIRE.  The built-in root
	 * trust anchors are used unless you set your own with
	 * lws_async_dns_dnssec_set_root_anchors(). */
#endif

#if defined(LWS_WITH_NETWORK)
	/* (Removed report_external_ip_cb in favour of SMD integration) */
#endif
} lws_system_ops_t;

#if defined(LWS_WITH_NETWORK)
/**
 * lws_extip_report() - update external IP tracking state from callback
 *
 * \param cx: lws_context
 * \param src: source of the internal or external IP event
 * \param sa46: the address associated with the event (can be NULL or zeroed if offline)
 * \param af: the address family
 * \param status: a lws_extip_status_t
 * \param peers: optional peers information (for DHT)
 * \param num_peers: optional peer count
 *
 * This API is used by IP tracking plugins like `lws_extip` to formally
 * persist the external IP understanding into the context and broadcast it via SMD.
 *
 * The report only replaces what \p src said before for \p af.  The
 * context's best address for \p af is then the one from the highest-ranked
 * source that has one (see lws_extip_src_t), and an `ext-ips` SMD message
 * is broadcast only when that best address changes.  LWS_EXTIP_STATUS_OFFLINE,
 * or a NULL or zeroed \p sa46, withdraws \p src's address for \p af.
 */
LWS_VISIBLE LWS_EXTERN void
lws_extip_report(struct lws_context *cx, lws_extip_src_t src, const lws_sockaddr46 *sa46, int af, int status, const lws_sockaddr46 *peers, int num_peers);

/**
 * lws_extip_get_best() - query the context for the current best external IP
 *
 * \param cx: lws_context
 * \param af: AF_INET or AF_INET6
 * \param sa46: structure to write the best known IP into
 *
 * Returns 0 if sa46 contains a valid external IP, or nonzero if the external IP
 * for the requested family is unknown or offline.
 */
LWS_VISIBLE LWS_EXTERN int
lws_extip_get_best(struct lws_context *cx, int af, lws_sockaddr46 *sa46);
#endif

#if defined(LWS_WITH_SYS_STATE)

/**
 * lws_system_get_state_manager() - return the state mgr object for system state
 *
 * \param context: the lws_context
 *
 * The returned pointer can be used with the lws_state_ apis
 */

LWS_EXTERN LWS_VISIBLE lws_state_manager_t *
lws_system_get_state_manager(struct lws_context *context);

#endif

/* wrappers handle NULL members or no ops struct set at all cleanly */

#define LWSSYSGAUTH_HEX (1 << 0)

/**
 * lws_system_get_ops() - get ahold of the system ops struct from the context
 *
 * \param context: the lws_context
 *
 * Returns the system ops struct.  It may return NULL and if not, anything in
 * there may be NULL.
 */
LWS_EXTERN LWS_VISIBLE const lws_system_ops_t *
lws_system_get_ops(struct lws_context *context);

#if defined(LWS_WITH_SYS_STATE)

/**
 * lws_system_context_from_system_mgr() - return context from system state mgr
 *
 * \param mgr: pointer to specifically the system state mgr
 *
 * Returns the context from the system state mgr.  Helper since the lws_context
 * is opaque.
 */
LWS_EXTERN LWS_VISIBLE struct lws_context *
lws_system_context_from_system_mgr(lws_state_manager_t *mgr);

#endif

/**
 * __lws_system_attach() - get and set items on context attach list
 *
 * \param context: context to get or set attach items to
 * \param tsi: thread service index (normally 0)
 * \param cb: callback to call from context event loop thread
 * \param state: the lws_system state we have to be in or have passed through
 * \param opaque: optional pointer to user specific info given to callback
 * \param get: NULL, or pointer to pointer to take detached tail item on exit
 *
 * This allows other threads to enqueue callback requests to happen from a pt's
 * event loop thread safely.  The callback gets the context pointer and a user
 * opaque pointer that can be optionally given when the item is added to the
 * attach list.
 *
 * This api is the no-locking core function for getting and setting items on the
 * pt's attach list.  The lws_system operation (*attach) is the actual
 * api that user and internal code calls for this feature, it should perform
 * system-specific locking, call this helper, release the locking and then
 * return the result.  This api is public only so it can be used in the locked
 * implementation of (*attach).
 *
 * If get is NULL, then the call adds to the head of the pt attach list using
 * cb, state, and opaque; if get is non-NULL, then *get is set to the first
 * waiting attached item that meets the state criteria and that item is removed
 * from the list.
 *
 * This is a non-threadsafe helper only designed to be called from
 * implementations of struct lws_system's (*attach) operation where system-
 * specific locking has been applied around it, making it threadsafe.
 */
LWS_EXTERN LWS_VISIBLE int
__lws_system_attach(struct lws_context *context, int tsi, lws_attach_cb_t cb,
		    lws_system_states_t state, void *opaque,
		    struct lws_attach_item **get);


enum {
	LWSDH_IPV4_SUBNET_MASK		= 0,
	LWSDH_IPV4_BROADCAST,
	LWSDH_LEASE_SECS,
	LWSDH_REBINDING_SECS,
	LWSDH_RENEWAL_SECS,

	_LWSDH_NUMS_COUNT,

	LWSDH_SA46_IP			= 0,
	LWSDH_SA46_DNS_SRV_1,
	LWSDH_SA46_DNS_SRV_2,
	LWSDH_SA46_DNS_SRV_3,
	LWSDH_SA46_DNS_SRV_4,
	LWSDH_SA46_IPV4_ROUTER,
	LWSDH_SA46_NTP_SERVER,
	LWSDH_SA46_DHCP_SERVER,

	_LWSDH_SA46_COUNT,
};

/*
 * A system clock earlier than this, 06:42 Mon Jul 6 2020 UTC, has plainly not
 * been set
 */
#define LWS_SYSTEM_TIME_PLAUSIBLE_SECS	1594017754

/* where lws got the time it set the system clock to */

typedef enum {
	LWS_SYSTIME_SRC_NONE,		/**< lws didn't set it: the system clock
					 * is whatever the platform had */
	LWS_SYSTIME_SRC_RTC,		/**< from an rtc chip, see lws-rtc.h */
	LWS_SYSTIME_SRC_NTP,		/**< from ntp, see lws_ntpc_trigger() */
	LWS_SYSTIME_SRC_OTHER,		/**< from user code, eg, gps */
} lws_systime_src_t;

/**
 * lws_system_time_set() - set the system clock, and say where the time came from
 *
 * \param context: the lws_context
 * \param us: the time, in us since 1970-01-01 00:00:00 UTC
 * \param src: where the time came from
 *
 * How lws sets the system clock, from ntp or an rtc chip, and how user code
 * can, from somewhere else, eg, gps.  On FreeRTOS, lws steps the system clock
 * itself, moving any pending timers that were scheduled against it, so they
 * don't fire decades early or late.  On every platform, the time is then
 * given to lws_system_ops_t .set_clock() if there is one, whose
 * implementation decides what to do with it.  Time from ntp also sets the
 * context's rtc chip, if it has one.
 *
 * lws_system_time_source() says \p src from then on.  Returns 0.
 */
LWS_EXTERN LWS_VISIBLE int
lws_system_time_set(struct lws_context *context, lws_usec_t us,
		    lws_systime_src_t src);

/**
 * lws_system_time_source() - where the time lws set the system clock to came from
 *
 * \param context: the lws_context
 *
 * Returns LWS_SYSTIME_SRC_NONE until lws_system_time_set() was called, ie,
 * the system clock is whatever the platform had, then where the time it was
 * last given came from, eg, LWS_SYSTIME_SRC_RTC at boot, then
 * LWS_SYSTIME_SRC_NTP when ntp answered.
 */
LWS_EXTERN LWS_VISIBLE lws_systime_src_t
lws_system_time_source(struct lws_context *context);

#if defined(LWS_WITH_NETWORK)
typedef struct lws_dhcpc_ifstate {
	char				ifname[16];
	char				domain[64];
	uint8_t				mac[6];
	uint32_t			nums[_LWSDH_NUMS_COUNT];
	lws_sockaddr46			sa46[_LWSDH_SA46_COUNT];
} lws_dhcpc_ifstate_t;

typedef int (*dhcpc_cb_t)(void *opaque, lws_dhcpc_ifstate_t *is);

/**
 * lws_dhcpc_request() - add a network interface to dhcpc management
 *
 * \param c: the lws_context
 * \param i: the interface name, like "eth0"
 * \param af: address family
 * \param cb: the change callback
 * \param opaque: opaque pointer given to the callback
 *
 * Register a network interface as being managed by DHCP.  lws will proceed to
 * try to acquire an IP.  Requires LWS_WITH_SYS_DHCP_CLIENT at cmake.
 *
 * While there are interfaces registered and none has a lease, the boot waits
 * at LWS_SYSTATE_DHCP: so register before the boot gets there, eg, straight
 * after creating the context, if the later states should have the network.
 * With no interface registered, the boot does not wait there for the client.
 *
 * With LWS_WITH_SYS_ASYNC_DNS, the nameservers the lease names are added to
 * the resolver as by lws_async_dns_server_add(), so they are asked in place
 * of the platform's.  Those of a later lease replace them, and
 * lws_dhcpc_remove() takes them back.
 */
LWS_EXTERN LWS_VISIBLE int
lws_dhcpc_request(struct lws_context *c, const char *i, int af, dhcpc_cb_t cb,
		void *opaque);

/**
 * lws_dhcpc_remove() - remove a network interface to dhcpc management
 *
 * \param context: the lws_context
 * \param iface: the interface name, like "eth0"
 *
 * Remove handling of the network interface from dhcp.  The nameservers its
 * lease added to the resolver are removed from it.  \p iface NULL removes
 * every interface.
 */
LWS_EXTERN LWS_VISIBLE int
lws_dhcpc_remove(struct lws_context *context, const char *iface);

/**
 * lws_dhcpc_status() - has any interface reached BOUND state
 *
 * \param context: the lws_context
 * \param sa46: set to a DNS server from a bound interface, or NULL
 *
 * Returns 1 if any network interface managed by dhcpc has reached the BOUND
 * state (has acquired an IP, gateway and DNS server), otherwise 0.
 */
LWS_EXTERN LWS_VISIBLE int
lws_dhcpc_status(struct lws_context *context, lws_sockaddr46 *sa46);

/**
 * lws_ntpc_trigger() - ask the ntp client for the time again, now
 *
 * \param context: the lws_context
 *
 * lws asks ntp by itself only while the system clock is plainly unset.  On a
 * platform whose own time daemon sets the clock, a clock that merely looks
 * plausible may still be wrong, eg, a VM that booted an hour out and has not
 * been stepped yet.  An app that wants to know can ask for the time again with
 * this, and is told it through its lws_system_ops_t .set_clock(), whose
 * implementation decides what to do about it, eg, hold the system state below
 * LWS_SYSTATE_TIME_VALID until the system clock agrees.
 *
 * The query is retried until it is answered.  Returns 0 if it was started, or
 * nonzero if the context has no ntp client (it is built with
 * LWS_WITH_SYS_NTPCLIENT and runs on the system vhost).
 */
LWS_EXTERN LWS_VISIBLE int
lws_ntpc_trigger(struct lws_context *context);

#if defined(LWS_WITH_SYS_CAPTIVE_DNS)
/**
 * lws_captive_dns_start() - answer every name with one address, on it
 *
 * \param context: the lws_context
 * \param ads: the numeric address to listen on, and to answer every name with,
 *	       eg, "192.168.4.1" for a device that is an AP of its own
 * \param port: the UDP port to listen on, 0 for 53
 *
 * A captive portal: whoever joins a network we serve, eg, our own wifi AP, and
 * is given us as their DNS server, finds every name is us.  The OS of a phone
 * or laptop checks whether the network has internet by fetching a well-known
 * url, and when what it gets back is our page and not the answer it expects,
 * it tells the user the network wants them to sign in, and shows our page.
 * So the http server on \p ads should redirect requests for any other host to
 * its own pages.  See lws_wifi_provision_create(), which does both.
 *
 * Queries for the A record (or, with an IPv6 \p ads, the AAAA record) of any
 * name are answered with \p ads.  Other types, eg, AAAA for an IPv4 \p ads,
 * are answered as existing but having no records of that type, so a client
 * moves on to the A record at once.  The answers have a TTL of 0, so nothing
 * is remembered of them when the client leaves our network.
 *
 * It is on the system vhost, and it listens only on \p ads, so other networks
 * we are on don't see it.  There's one per context: starting it again moves
 * it.  Requires LWS_WITH_SYS_CAPTIVE_DNS at cmake.
 *
 * It listens on the service thread this is called from, or before the
 * service threads start, the first one.  With LWS_MAX_SMP > 1, call this and
 * lws_captive_dns_stop() from the same service thread, so that stopping it
 * frees its port at once, for starting it again there on the same port.
 * Started again from another thread than the one it listens on, the old one
 * is closed a little later by its own thread, so it can move to another
 * address or port at once, but not to the same one.
 *
 * Returns 0 if it is listening, else nonzero.
 */
LWS_EXTERN LWS_VISIBLE int
lws_captive_dns_start(struct lws_context *context, const char *ads, int port);

/**
 * lws_captive_dns_stop() - stop answering dns queries
 *
 * \param context: the lws_context
 *
 * Stops what lws_captive_dns_start() started, if anything.  From the service
 * thread it was started on, it has stopped, and its port is free, when this
 * returns.  From another, it stops a little later, on its own thread.
 */
LWS_EXTERN LWS_VISIBLE void
lws_captive_dns_stop(struct lws_context *context);

/**
 * lws_captive_dns_answer() - the answer to one dns query, as a captive portal
 *
 * \param q: the query, as it came in a UDP datagram
 * \param ql: the length of the query
 * \param ans: the address every name is
 * \param r: where to write the answer
 * \param rl: the room at \p r, 512 is always enough
 *
 * What lws_captive_dns_start() answers each datagram with, for testing it, or
 * answering queries that come some other way.  \p q is untrusted.  Anything
 * that isn't a single, well-formed question isn't answered at all, nor is a
 * response, so two of us can't answer each other forever.  A question with an
 * opcode other than QUERY is answered "not implemented".  The answer is never
 * more than 16 bytes longer than the question.
 *
 * Returns the length of the answer written at \p r, or 0 if there is none.
 */
LWS_EXTERN LWS_VISIBLE size_t
lws_captive_dns_answer(const uint8_t *q, size_t ql, const lws_sockaddr46 *ans,
		       uint8_t *r, size_t rl);
#endif

/**
 * lws_system_cpd_start() - helper to initiate captive portal detection
 *
 * \param context: the lws_context
 *
 * Resets the context's captive portal state to LWS_CPD_UNKNOWN and calls the
 * lws_system_ops_t captive_portal_detect_request() implementation to begin
 * testing the captive portal state.
 */
LWS_EXTERN LWS_VISIBLE int
lws_system_cpd_start(struct lws_context *context);

LWS_EXTERN LWS_VISIBLE void
lws_system_cpd_start_defer(struct lws_context *cx, lws_usec_t defer_us);


/**
 * lws_system_cpd_set() - report the result of the captive portal detection
 *
 * \param context: the lws_context
 * \param result: one of the LWS_CPD_ constants representing captive portal state
 *
 * Sets the context's captive portal detection state to result.  User captive
 * portal detection code would call this once it had a result from its test.
 */
LWS_EXTERN LWS_VISIBLE void
lws_system_cpd_set(struct lws_context *context, lws_cpd_result_t result);


/**
 * lws_system_cpd_state_get() - returns the last tested captive portal state
 *
 * \param context: the lws_context
 *
 * Returns one of the LWS_CPD_ constants indicating the system's understanding
 * of the current captive portal situation.
 */
LWS_EXTERN LWS_VISIBLE lws_cpd_result_t
lws_system_cpd_state_get(struct lws_context *context);

enum {
	LWS_SAS_FLAG__APPEND_COMMANDLINE	= (1 << 0)
};

/**
 * lws_system_adopt_stdin(): add stdin to be a wsi handled by the event loop
 *
 * \param cx: the lws_context
 *
 * The user code should call this after context creation.  It will add stdin
 * to the context event loop and handle it one of two ways
 *
 * 1) flags has LWS_SAS_FLAG__APPEND_COMMANDLINE set: internally manage the
 *    stdin input as additional commandline content that can be accessed
 *    alongside the official commandline context using the
 *    lws_cmdline_option_cx() api.  Note this a) requires you to pass your
 *    app argc and argv to the same-named context creation info struct members,
 *    and b) is only effective after context creation.  This is very useful if
 *    passing secrets to your app that can't appear on the commandline.  Or,
 *
 *  2) flags = 0: ignore the received stdin input internally, and call back
 *  rx data (and close) to lws_system to the .stdin_rx callback.
 *
 * The callback is called with a buffer and length for received RX from stdin,
 * which may be arbitrarily fragmented.  If it's called with a NULL buffer and
 * 0 length, it means stdin was closed.
 *
 * Your callback should process the provided RX passed to it, and choose to
 * return 0 to continue to wait for stdin RX, or nonzero to close stdin and
 * continue the lws_system state startup.
 */
LWS_EXTERN LWS_VISIBLE int
lws_system_adopt_stdin(struct lws_context *cx, unsigned int flags);


#endif

