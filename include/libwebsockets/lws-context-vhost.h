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
 */

/*! \defgroup context-and-vhost context and vhost related functions
 * ##Context and Vhost releated functions
 * \ingroup lwsapi
 *
 *
 *  LWS requires that there is one context, in which you may define multiple
 *  vhosts.  Each vhost is a virtual host, with either its own listen port
 *  or sharing an existing one.  Each vhost has its own SSL context that can
 *  be set up individually or left disabled.
 *
 *  If you don't care about multiple "site" support, you can ignore it and
 *  lws will create a single default vhost at context creation time.
 */
///@{

/*
 * NOTE: These public enums are part of the abi.  If you want to add one,
 * add it at where specified so existing users are unaffected.
 */


#define LWS_SERVER_OPTION_REQUIRE_VALID_OPENSSL_CLIENT_CERT	 ((1ll << 1) | \
								  (1ll << 12))
	/**< (VH) Don't allow the connection unless the client has a
	 * client cert that we recognize; provides
	 * LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT */
#define LWS_SERVER_OPTION_SKIP_SERVER_CANONICAL_NAME		  (1ll << 2)
	/**< (CTX) Don't try to get the server's hostname */
#define LWS_SERVER_OPTION_ALLOW_NON_SSL_ON_SSL_PORT		 ((1ll << 3) | \
								  (1ll << 12))
	/**< (VH) Allow non-SSL (plaintext) connections on the same
	 * port as SSL is listening.  If combined with
	 * LWS_SERVER_OPTION_REDIRECT_HTTP_TO_HTTPS it will try to
	 * force http connections on an https listener (eg, http://x.com:443) to
	 * redirect to an explicit https connection (eg, https://x.com)
	 */
#define LWS_SERVER_OPTION_LIBEV					 (1ll << 4)
	/**< (CTX) Use libev event loop */
#define LWS_SERVER_OPTION_DISABLE_IPV6				 (1ll << 5)
	/**< (VH) Disable IPV6 support */
#define LWS_SERVER_OPTION_DISABLE_OS_CA_CERTS			 (1ll << 6)
	/**< (VH) Don't load OS CA certs, you will need to load your
	 * own CA cert(s) */
#define LWS_SERVER_OPTION_PEER_CERT_NOT_REQUIRED		 (1ll << 7)
	/**< (VH) Accept connections with no valid Cert (eg, selfsigned) */
#define LWS_SERVER_OPTION_VALIDATE_UTF8				 (1ll << 8)
	/**< Deprecated, has no effect: what a ws peer sends as text is
	 * checked to be UTF-8 unless
	 * LWS_SERVER_OPTION_DISABLE_UTF8_VALIDATION says not to */
#define LWS_SERVER_OPTION_SSL_ECDH				 ((1ll << 9) | \
								  (1ll << 12))
	/**< (VH)  initialize ECDH ciphers */
#define LWS_SERVER_OPTION_LIBUV					(1ll << 10)
	/**< (CTX)  Use libuv event loop */
#define LWS_SERVER_OPTION_REDIRECT_HTTP_TO_HTTPS		((1ll << 11) |\
								 (1ll << 12))
	/**< (VH) Use an http redirect to force the client to ask for https.
	 * Notice if your http server issues the STS header and the client has
	 * ever seen that, the client will fail the http connection before it
	 * can actually do the redirect.
	 *
	 * Combine with LWS_SERVER_OPTION_REDIRECT_HTTP_TO_HTTPS to handle, eg,
	 * http://x.com:443 -> https://x.com
	 *
	 * (deprecated: use mount redirection) */
#define LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT			 (1ll << 12)
	/**< (CTX) Initialize the SSL library at all */
#define LWS_SERVER_OPTION_EXPLICIT_VHOSTS			 (1ll << 13)
	/**< (CTX) Only create the context when calling context
	 * create api, implies user code will create its own vhosts */
#define LWS_SERVER_OPTION_UNIX_SOCK				 (1ll << 14)
	/**< (VH) Use Unix socket */
#define LWS_SERVER_OPTION_STS					 (1ll << 15)
	/**< (VH) Send Strict Transport Security header, making
	 * clients subsequently go to https even if user asked for http */
#define LWS_SERVER_OPTION_IPV6_V6ONLY_MODIFY			 (1ll << 16)
	/**< (VH) Enable LWS_SERVER_OPTION_IPV6_V6ONLY_VALUE to take effect */
#define LWS_SERVER_OPTION_IPV6_V6ONLY_VALUE			 (1ll << 17)
	/**< (VH) if set, only ipv6 allowed on the vhost */
#define LWS_SERVER_OPTION_UV_NO_SIGSEGV_SIGFPE_SPIN		 (1ll << 18)
	/**< (CTX) Libuv only: Do not spin on SIGSEGV / SIGFPE.  A segfault
	 * normally makes the lib spin so you can attach a debugger to it
	 * even if it happened without a debugger in place.  You can disable
	 * that by giving this option.
	 */
#define LWS_SERVER_OPTION_JUST_USE_RAW_ORIGIN			 (1ll << 19)
	/**< For backwards-compatibility reasons, by default
	 * lws prepends "http://" to the origin you give in the client
	 * connection info struct.  If you give this flag when you create
	 * the context, only the string you give in the client connect
	 * info for .origin (if any) will be used directly.
	 */
#define LWS_SERVER_OPTION_FALLBACK_TO_RAW /* use below name */	 (1ll << 20)
#define LWS_SERVER_OPTION_FALLBACK_TO_APPLY_LISTEN_ACCEPT_CONFIG (1ll << 20)
	/**< (VH) if invalid http is coming in the first line, then abandon
	 * trying to treat the connection as http, and belatedly apply the
	 * .listen_accept_role / .listen_accept_protocol info struct members to
	 * the connection.  If they are NULL, for backwards-compatibility the
	 * connection is bound to "raw-skt" role, and in order of priority:
	 * 1) the vh protocol with a pvo named "raw", 2) the vh protocol with a
	 * pvo named "default", or 3) protocols[0].
	 *
	 * Must be combined with LWS_SERVER_OPTION_ALLOW_NON_SSL_ON_SSL_PORT
	 * to work with a socket listening with tls.
	 */

#define LWS_SERVER_OPTION_LIBEVENT				(1ll << 21)
	/**< (CTX) Use libevent event loop */

#define LWS_SERVER_OPTION_ONLY_RAW /* Use below name instead */	(1ll << 22)
#define LWS_SERVER_OPTION_ADOPT_APPLY_LISTEN_ACCEPT_CONFIG	(1ll << 22)
	/**< (VH) All connections to this vhost / port are bound to the
	 * role and protocol given in .listen_accept_role /
	 * .listen_accept_protocol.
	 *
	 * If those explicit user-controlled names are NULL, for backwards-
	 * compatibility the connection is bound to "raw-skt" role, and in order
	 * of priority: 1) the vh protocol with a pvo named "raw", 2) the vh
	 * protocol with a pvo named "default", or 3) protocols[0].
	 *
	 * It's much preferred to specify the role + protocol using the
	 * .listen_accept_role and .listen_accept_protocol in the info struct.
	 */
#define LWS_SERVER_OPTION_ALLOW_LISTEN_SHARE			(1ll << 23)
	/**< (VH) Set to allow multiple listen sockets on one interface +
	 * address + port.  The default is to strictly allow only one
	 * listen socket at a time.  This is automatically selected if you
	 * have multiple service threads.  Linux only.
	 */
#define LWS_SERVER_OPTION_CREATE_VHOST_SSL_CTX			(1ll << 24)
	/**< (VH) Force setting up the vhost SSL_CTX, even though the user
	 * code doesn't explicitly provide a cert in the info struct.  It
	 * implies the user code is going to provide a cert at the
	 * LWS_CALLBACK_OPENSSL_LOAD_EXTRA_SERVER_VERIFY_CERTS callback, which
	 * provides the vhost SSL_CTX * in the user parameter.
	 */
#define LWS_SERVER_OPTION_SKIP_PROTOCOL_INIT			(1ll << 25)
	/**< (VH) You probably don't want this.  It forces this vhost to not
	 * call LWS_CALLBACK_PROTOCOL_INIT on its protocols.  It's used in the
	 * special case of a temporary vhost bound to a single protocol.
	 */
#define LWS_SERVER_OPTION_IGNORE_MISSING_CERT			(1ll << 26)
	/**< (VH) Don't fail if the vhost TLS cert or key are missing, just
	 * continue.  The vhost won't be able to serve anything, but if for
	 * example the ACME plugin was configured to fetch a cert, this lets
	 * you bootstrap your vhost from having no cert to start with.
	 */
#define LWS_SERVER_OPTION_VHOST_UPG_STRICT_HOST_CHECK		(1ll << 27)
	/**< (VH) On this vhost, if the connection is being upgraded, insist
	 * that there's a Host: header and that the contents match the vhost
	 * name + port (443 / 80 are assumed if no :port given based on if the
	 * connection is using TLS).  The whole name must match, ignoring case,
	 * and an IPv6 literal is matched in its brackets.  For ws over an h2
	 * or h3 stream, and a WebTransport session over h3, the :authority is
	 * checked the same way.
	 *
	 * By default, without this flag, on upgrade lws just checks that the
	 * Host: header was given without checking the contents... this is to
	 * allow lax hostname mappings like localhost / 127.0.0.1, and CNAME
	 * mappings like www.mysite.com / mysite.com
	 */
#define LWS_SERVER_OPTION_HTTP_HEADERS_SECURITY_BEST_PRACTICES_ENFORCE (1ll << 28)
	/**< (VH) Send lws default HTTP headers recommended by Mozilla
	 * Observatory for security.  This is a helper option that sends canned
	 * headers on each http response enabling a VERY strict Content Security
	 * Policy.  The policy is so strict, for example it won't let the page
	 * run its own inline JS nor show images or take CSS from a different
	 * server.  In many cases your JS only comes from your server as do the
	 * image sources and CSS, so that is what you want... attackers hoping
	 * to inject JS into your DOM are completely out of luck since even if
	 * they succeed, it will be rejected for execution by the browser
	 * according to the strict CSP.  In other cases you have to deviate from
	 * the complete strictness, in which case don't use this flag: use the
	 * .headers member in the vhost init described in struct
	 * lws_context_creation_info instead to send the adapted headers
	 * yourself.
	 */

#define LWS_SERVER_OPTION_ALLOW_HTTP_ON_HTTPS_LISTENER		 (1ll << 29)
	/**< (VH) If you really want to allow HTTP connections on a tls
	 * listener, you can do it with this combined with
	 * LWS_SERVER_OPTION_ALLOW_NON_SSL_ON_SSL_PORT.  But this is allowing
	 * accidental loss of the security assurances provided by tls depending
	 * on the client using http when he meant https... it's not
	 * recommended.
	 */
#define LWS_SERVER_OPTION_FAIL_UPON_UNABLE_TO_BIND		 (1ll << 30)
	/**< (VH) When instantiating a new vhost and the specified port is
	 * already in use, a null value shall be return to signal the error.
	 */

#define LWS_SERVER_OPTION_H2_JUST_FIX_WINDOW_UPDATE_OVERFLOW	 (1ll << 31)
	/**< (VH) Indicates the connections using this vhost should ignore
	 * h2 WINDOW_UPDATE from broken peers and fix them up */

#define LWS_SERVER_OPTION_VH_H2_HALF_CLOSED_LONG_POLL            (1ll << 32)
        /**< (VH) Tell the vhost to treat half-closed remote clients as
         * entered into an immortal (ie, not subject to normal timeouts) long
         * poll mode.
         */
#define LWS_SERVER_OPTION_DISABLE_UTF8_VALIDATION                (1ll << 34)
        /**< (CTX, VH) Disable UTF-8 validation of what a websocket peer
         * sends as text: its TEXT messages, and the reason in its CLOSE.
         * By default, on a server and a client alike, both are validated
         * (RFC 6455 8.1): invalid UTF-8 in a TEXT message fails the
         * connection with status 1007, and a CLOSE whose reason is not
         * valid UTF-8 is given to the app, and answered, as status 1007
         * with no reason.
         */

        /****** add new things just above ---^ ******/

#define LWS_SERVER_OPTION_GLIB					 (1ll << 33)
	/**< (CTX) Use glib event loop */

#define LWS_SERVER_OPTION_QUIC_FORCE_RETRY			(1ll << 52)
	/**< (VH) For QUIC, force the server to always send a Retry packet.
	 * Normally used only for testing. */

#define LWS_SERVER_OPTION_H2_PRIOR_KNOWLEDGE			 (1ll << 34)
	/**< (VH) Tell the vhost to treat plain text http connections as
	 * H2 with prior knowledge (no upgrade request involved)
	 */

#define LWS_SERVER_OPTION_NO_LWS_SYSTEM_STATES			 (1ll << 35)
	/**< (CTX) Disable lws_system state, eg, because we are a secure streams
	 * proxy client that is not trying to track system state by itself. */

#define LWS_SERVER_OPTION_SS_PROXY				 (1ll << 36)
	/**< (VH) We are being a SS Proxy listen socket for the vhost */

#define LWS_SERVER_OPTION_SDEVENT			 	 (1ll << 37)
	/**< (CTX) Use sd-event loop */

#define LWS_SERVER_OPTION_ULOOP					 (1ll << 38)
	/**< (CTX) Use libubox / uloop event loop */

#define LWS_SERVER_OPTION_DISABLE_TLS_SESSION_CACHE		 (1ll << 39)
	/**< (VHOST) Disallow use of client tls caching (on by default) */

#define LWS_SERVER_OPTION_OPENSSL_AUTO_DH_PARAMETERS		 (1ll << 40)
	/**< Configure openssl to use the default built-in DH parameters
	 * to support TLSv1.2 Kx=DH ciphers (by calling SSL_CTX_set_dh_auto)
	 * This is needed when you want to enable TLSv1.2 ephemeral
	 * Diffie-Hellman (DH) key exchange ciphers
	 * (e.g. TLS_DHE_RSA_WITH_AES_256_GCM_SHA384). It's not recommended. */

#define LWS_SERVER_OPTION_MBEDTLS_VERIFY_CLIENT_CERT_POST_HANDSHAKE	 ((1ll << 41) | \
								 (1ll << 12))
	/**< (VH) An option to be used with mbedtls only, forces server to load 
	 * and store the client cert (without CA dependent check)
	 * to be able to verify it later (after the handshake);
	 * provides LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT.
	 * Note: LWS_SERVER_OPTION_REQUIRE_VALID_OPENSSL_CLIENT_CERT and
	 * LWS_SERVER_OPTION_PEER_CERT_NOT_REQUIRED are ignored if
	 * LWS_SERVER_OPTION_MBEDTLS_VERIFY_CLIENT_CERT_POST_HANDSHAKE is set */

#define LWS_SERVER_OPTION_VH_INSTANTIATE_ALL_PROTOCOLS		(1ll << 42)
	/**< (VH) force instantiation of all protocols for this vhost */

#define LWS_SERVER_OPTION_VH_SKIP_PRIV_DROP                     (1ll << 43)
        /**< Cause create vhost api to skip priv drop, requires caller
          *  to manage it themselves */

#define LWS_SERVER_OPTION_CMDLINE_FORCE_H1                      (1ll << 44)
        /**< (CTX) Set by core built-in options to force ALPN to HTTP/1.1 */

#define LWS_SERVER_OPTION_CMDLINE_FORCE_H2                      (1ll << 45)
        /**< (CTX) Set by core built-in options to force ALPN to H2 */

#define LWS_SERVER_OPTION_CMDLINE_FORCE_H3                      (1ll << 46)
        /**< (CTX) Set by core built-in options to force ALPN to H3 */

#define LWS_SERVER_OPTION_ALLOW_EARLY_DATA                      (1ll << 47)
        /**< (VH) Accept 0-RTT early data for QUIC/TLS 1.3 connections.
	 * Only gnutls builds honour it.  A gnutls older than 3.8.4 accepts
	 * none over QUIC: those gnutls crash a server that takes it.  The
	 * openssl-family backends never accept it, lws having no replay
	 * protection for early data there.  A QUIC client's address is not
	 * validated yet when its early data comes, so anyone may have written
	 * it: lws_get_peer_simple() reports the peer of such a request as not
	 * yet known */

#define LWS_SERVER_OPTION_CPD_BYPASS                            (1ll << 48)
        /**< (CTX) Bypass Captive Portal Detection and immediately assume internet is OK */

#define LWS_SERVER_OPTION_QUIC_PAD_CRYPTO                       (1ll << 49)
        /**< (VH) Pad the QUIC handshake crypto data to artificially hit anti-amplification limits */

#define LWS_SERVER_OPTION_QUIC_EARLY_KEY_UPDATE                 (1ll << 51)
	/**< CONTEXT: For testing. Trigger a QUIC early key update */

#define LWS_SERVER_OPTION_QUIC_LATEST_VERSION                   (1ll << 50)
        /**< (CTX) Offer QUIC v2 by compatible version negotiation (RFC 9368):
	 * clients start in v1 and offer v2 in their transport parameters, and
	 * servers move a connection whose client offers it to v2 (RFC 9369) */

#define LWS_SERVER_OPTION_SNI_FALLBACK                          (1ll << 53)
	/**< (VH) This vhost is the fallback for TLS connections arriving on
	 * its listen port with an SNI name that matches no vhost there.
	 * Without a vhost marked like this on the port, an unrecognized SNI
	 * name is refused with a fatal unrecognized_name alert rather than
	 * being served by whichever vhost happens to be first on the port,
	 * since that would decide the certificate shown and the client
	 * certificate policy applied by vhost creation order.  Connections
	 * that send no SNI at all are not affected either way, they stay on
	 * the vhost that accepted them. */

#define LWS_SERVER_OPTION_DISABLE_IPV4				 (1ll << 54)
	/**< (VH) Disable IPV4 support, eg, to force ipv6-only operation
	 * (the -6 commandline switch sets this at context level).  This is
	 * the mirror of LWS_SERVER_OPTION_DISABLE_IPV6: DNS results for the
	 * disabled family are filtered out and no listeners are created for
	 * it */

#define LWS_SERVER_OPTION_NO_HTTP_STREAM_COMPRESSION		 (1ll << 55)
	/**< (VH) This vhost never compresses its http responses on the fly
	 * (LWS_WITH_HTTP_STREAM_COMPRESSION), whatever the client's
	 * Accept-Encoding, eg, where responses mix secrets with what the
	 * client controls and compression would leak them (BREACH).  Its
	 * responses do not depend on Accept-Encoding then, so they carry no
	 * "vary: accept-encoding" for it either.  Files served already
	 * gzipped from a zip are not affected */

        /****** add new things just above ---^ ******/


#define lws_check_opt(c, f) ((((uint64_t)c) & ((uint64_t)f)) == ((uint64_t)f))

struct lws_plat_file_ops;
struct lws_ss_policy;
struct lws_ss_plugin;
struct lws_metric_policy;
struct lws_sss_ops;

typedef int (*lws_context_ready_cb_t)(struct lws_context *context);

#if defined(LWS_WITH_NETWORK)
typedef int (*lws_peer_limits_notify_t)(struct lws_context *ctx,
					lws_sockfd_type sockfd,
					lws_sockaddr46 *sa46);
#endif

/**
 * lws_quic_tx_credit_cb_t - Callback for dynamic QUIC TX credit window scaling
 *
 * \param wsi: The stream wsi, or the network wsi for connection-level flow control
 * \param current_window: The current window size (rx_window_size)
 * \param consumed_bytes: The number of bytes the application just consumed
 * \param time_since_last_update_us: Microseconds since the window was last scaled or initialized
 *
 * Return: The new window size (in bytes). If you return 0 or a value less than the
 *         current ungranted window, the window will not be scaled.
 */
typedef uint64_t (*lws_quic_tx_credit_cb_t)(struct lws *wsi, uint64_t current_window,
                                            uint64_t consumed_bytes, uint64_t time_since_last_update_us);

/*
 * Largest info->pt_serv_buf_size lws accepts, bigger requests are clamped to
 * it.  Each service thread takes twice this after the context allocation.
 */
#define LWS_PT_SERV_BUF_SIZE_MAX (16u * 1024u * 1024u)

/** struct lws_context_creation_info - parameters to create context and /or vhost with
 *
 * This is also used to create vhosts.... if LWS_SERVER_OPTION_EXPLICIT_VHOSTS
 * is not given, then for backwards compatibility one vhost is created at
 * context-creation time using the info from this struct.
 *
 * If LWS_SERVER_OPTION_EXPLICIT_VHOSTS is given, then no vhosts are created
 * at the same time as the context, they are expected to be created afterwards.
 */
/*
 * Per-service-thread fd budget, for info.fd_limit_per_thread
 *
 * A nonzero fd_limit_per_thread selects the small lookup scheme: the fds
 * table and the fd -> wsi lookup are sized to it instead of to the process
 * fd limit, and lookups walk the table.  The number has to cover more than
 * the connections the application itself makes.
 *
 * LWS_FD_LIMIT_INTERNAL is what lws itself holds on a service thread in this
 * build: the event pipe, the netlink socket, the async DNS resolver sockets,
 * the ntp and dhcp client sockets, and the slot it keeps free so a full table
 * is seen before an accept fails.  A nonzero fd_limit_per_thread below it is
 * raised to it at context creation.
 *
 * LWS_FD_LIMIT_PER_THREAD_MIN adds the overhead connections carry beyond
 * their own fd: the h2 or h3 network connection behind a client stream, the
 * connection a redirect opens before the first is gone, a listening vhost's
 * socket or two, and connections lingering in close.  Set
 *
 *   info.fd_limit_per_thread = LWS_FD_LIMIT_PER_THREAD_MIN + n;
 *
 * where n is the number of connections you mean to have open at once, or
 * leave it 0 to size everything to the process fd limit, which suits a
 * server.
 */
#if defined(LWS_WITH_NETLINK)
#define LWS_FD_LIMIT_INTERNAL_NETLINK	1
#else
#define LWS_FD_LIMIT_INTERNAL_NETLINK	0
#endif
#if defined(LWS_WITH_SYS_ASYNC_DNS)
#define LWS_FD_LIMIT_INTERNAL_ADNS	2 /* the resolver's query sockets */
#else
#define LWS_FD_LIMIT_INTERNAL_ADNS	0
#endif
#if defined(LWS_WITH_SYS_NTPCLIENT)
#define LWS_FD_LIMIT_INTERNAL_NTP	1
#else
#define LWS_FD_LIMIT_INTERNAL_NTP	0
#endif
#if defined(LWS_WITH_SYS_DHCP_CLIENT)
#define LWS_FD_LIMIT_INTERNAL_DHCP	1
#else
#define LWS_FD_LIMIT_INTERNAL_DHCP	0
#endif

#define LWS_FD_LIMIT_INTERNAL (1 /* event pipe */ + 1 /* kept free */ + \
			       LWS_FD_LIMIT_INTERNAL_NETLINK + \
			       LWS_FD_LIMIT_INTERNAL_ADNS + \
			       LWS_FD_LIMIT_INTERNAL_NTP + \
			       LWS_FD_LIMIT_INTERNAL_DHCP)

#define LWS_FD_LIMIT_PER_THREAD_MIN (LWS_FD_LIMIT_INTERNAL + 8 /* overhead */)

/* for .http_body_min_rate: a request body may arrive as slowly as it likes */
#define LWS_HTTP_BODY_MIN_RATE_NONE	0xffffffffu
/* for .mux_reset_limit: a connection's streams may be reset without limit */
#define LWS_MUX_RESET_LIMIT_NONE	0xffffu

struct lws_context_creation_info {
#if defined(LWS_WITH_NETWORK)
	const char *iface;
	/**< VHOST: NULL to bind the listen socket to all interfaces, or the
	 * interface name, eg, "eth2"
	 * With a name, the vhost listens on one address of the interface
	 * for each of ipv4 and ipv6.  With LWS_WITH_NETLINK, when the
	 * interface loses that address, eg, for a new DHCP lease, the vhost
	 * listens on one it has then; while it keeps it, other addresses it
	 * is given don't move the vhost, except from a link-local ipv6
	 * address to a wider one.  The quic listeners of an h3 vhost are at
	 * the same addresses as its tcp ones.
	 * If options specifies LWS_SERVER_OPTION_UNIX_SOCK, this member is
	 * the pathname of a UNIX domain socket. you can use the UNIX domain
	 * sockets in abstract namespace, by prepending an at symbol to the
	 * socket name. */
	const struct lws_protocols *protocols;
	/**< VHOST: Array of structures listing supported protocols and a
	 * protocol-specific callback for each one.  The list is ended with an
	 * entry that has a NULL callback pointer.  SEE ALSO .pprotocols below,
	 * which gives an alternative way to provide an array of pointers to
	 * protocol structs. */
#if defined(LWS_ROLE_WS)
	const struct lws_extension *extensions;
	/**< VHOST: NULL or array of lws_extension structs listing the
	 * extensions this context supports. */
#endif
#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3)
	const struct lws_token_limits *token_limits;
	/**< CONTEXT: NULL or struct lws_token_limits pointer which is
	 * initialized with a token length limit for each possible WSI_TOKEN_,
	 * 0 meaning no limit but the ah size.  A header value longer than its
	 * limit fails the whole request or response, it is not truncated */
	const char *http_proxy_address;
	/**< VHOST: If non-NULL, attempts to proxy via the given address.
	 * If proxy auth is required, use format
	 * "username:password\@server:port" */
	const struct lws_protocol_vhost_options *headers;
		/**< VHOST: pointer to optional linked list of per-vhost
		 * canned headers that are added to server responses */

	const struct lws_protocol_vhost_options *reject_service_keywords;
	/**< CONTEXT: Optional list of keywords and rejection codes + text.
	 *
	 * The keywords are checked for existing in the user agent string.
	 *
	 * Eg, "badrobot" "404 Not Found"
	 */
#endif
	const struct lws_protocol_vhost_options *pvo;
	/**< VHOST: pointer to optional linked list of per-vhost
	 * options made accessible to protocols.  A protocol named here is
	 * instantiated on the vhost.  If this is NULL, so are all of the
	 * vhost's own protocols, but a plugin protocol always needs to be
	 * named here (or LWS_SERVER_OPTION_VH_INSTANTIATE_ALL_PROTOCOLS) */
	const char *log_filepath;
	/**< VHOST: filepath to append logs to... this is opened before
	 *		any dropping of initial privileges.  These are
	 *		apache-compatible access logs; where a connection's peer
	 *		has more layers than its own address (eg, a trusted
	 *		front's PROXY v2 header), the host field is all of them,
	 *		as lws_peer_describe() gives with LWS_PEER_DESC_TOKEN |
	 *		LWS_PEER_DESC_BARE_SINGLE (see README.lwsws.md).  The
	 *		peer's text in the request, referrer and user agent is
	 *		written as printable ASCII only: a '"' as '\'', a C0
	 *		control as '_', and, as Apache does, a backslash as
	 *		"\\\\" and DEL or any byte above it as "\\xhh" */
#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3)
	const struct lws_http_mount *mounts;
	/**< VHOST: optional linked list of mounts for this vhost */
	const char *server_string;
	/**< CONTEXT: string used in HTTP headers to identify server
	 * software, if NULL, "libwebsockets". */

	const char *error_document_404;
	/**< VHOST: If non-NULL, when asked to serve a non-existent file,
	 *          lws attempts to server this url path instead.  Eg,
	 *          "/404.html" */
#endif
	int port;
	/**< VHOST: Port to listen on. Use CONTEXT_PORT_NO_LISTEN to suppress
	 * listening for a client. Use CONTEXT_PORT_NO_LISTEN_SERVER if you are
	 * writing a server but you are using \ref sock-adopt instead of the
	 * built-in listener.
	 *
	 * You can also set port to 0, in which case the kernel will pick
	 * a random port that is not already in use.  You can find out what
	 * port the vhost is listening on using lws_get_vhost_listen_port()
	 *
	 * If options specifies LWS_SERVER_OPTION_UNIX_SOCK, you should set
	 * port to 0 */

#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3)
	unsigned int http_proxy_port;
	/**< VHOST: If http_proxy_address was non-NULL, uses this port */
	unsigned int max_http_header_data2;
	/**< CONTEXT: if max_http_header_data is 0 and this
	 * is nonzero, this will be used in place of the default.  It's
	 * like this for compatibility with the original short version,
	 * this is unsigned int length. */
	unsigned int max_http_header_pool2;
	/**< CONTEXT: if max_http_header_pool is 0 and this
	 * is nonzero, this will be used in place of the default.  It's
	 * like this for compatibility with the original short version:
	 * this is unsigned int length. */
#endif

	int keepalive_timeout;
	/**< VHOST: (default = 0 = 5s, 31s for http/2) seconds to allow remote
	 * client to hold on to an idle HTTP/1.1 connection.  Timeout lifetime
	 * applied to idle h2 network connections */
#if defined(LWS_ROLE_H1) || defined(LWS_ROLE_H2) || defined(LWS_ROLE_H3)
	uint32_t	http2_settings[7];
	/**< VHOST:  if http2_settings[0] is nonzero, the values given in
	 *	      http2_settings[1]..[6] are used instead of the lws
	 *	      platform default values, except a 0 for
	 *	      H2SET_MAX_HEADER_LIST_SIZE keeps the default.  That one
	 *	      is also the SETTINGS_MAX_FIELD_SECTION_SIZE an h3 vhost
	 *	      advertises and enforces.
	 *	      Just leave all at 0 if you don't care.
	 */

	unsigned short max_http_header_data;
	/**< CONTEXT: The max amount of header payload that can be handled
	 * in an http request (unrecognized header payload is dropped) */
	unsigned short max_http_header_pool;
	/**< CONTEXT: The max number of connections with http headers that
	 * can be processed simultaneously (the corresponding memory is
	 * allocated and deallocated dynamically as needed).  If the pool is
	 * fully busy new incoming connections must wait for accept until one
	 * becomes free. 0 = allow as many ah as number of availble fds for
	 * the process */

#endif

#if defined(LWS_WITH_TLS)
	const char *ssl_private_key_password;
	/**< VHOST: NULL or the passphrase needed for the private key. (For
	 * backwards compatibility, this can also be used to pass the client
	 * cert passphrase when setting up a vhost client SSL context, but it is
	 * preferred to use .client_ssl_private_key_password for that.) */
	const char *ssl_cert_filepath;
	/**< VHOST: If libwebsockets was compiled to use ssl, and you want
	 * to listen using SSL, set to the filepath to fetch the
	 * server cert from, otherwise NULL for unencrypted.  (For backwards
	 * compatibility, this can also be used to pass the client certificate
	 * when setting up a vhost client SSL context, but it is preferred to
	 * use .client_ssl_cert_filepath for that.)
	 *
	 * Notice you can alternatively set a single DER or PEM from a memory
	 * buffer as the vhost tls cert using \p server_ssl_cert_mem and
	 * \p server_ssl_cert_mem_len.
	 */
	const char *ssl_private_key_filepath;
	/**<  VHOST: filepath to private key if wanting SSL mode;
	 * this should not be set to NULL when ssl_cert_filepath is set.
	 *
	 * Alteratively, the certificate and private key can both be set in
	 * the OPENSSL_LOAD_EXTRA_SERVER_VERIFY_CERTS callback directly via
	 * openSSL library calls.  This requires that
	 * LWS_SERVER_OPTION_CREATE_VHOST_SSL_CTX is set in the vhost info options
	 * to force initializtion of the SSL_CTX context.
	 *
	 * (For backwards compatibility, this can also be used
	 * to pass the client cert private key filepath when setting up a
	 * vhost client SSL context, but it is preferred to use
	 * .client_ssl_private_key_filepath for that.)
	 *
	 * Notice you can alternatively set a DER or PEM private key from a
	 * memory buffer as the vhost tls private key using
	 * \p server_ssl_private_key_mem and \p server_ssl_private_key_mem_len.
	 */
	const char *ssl_ca_filepath;
	/**< VHOST: CA certificate filepath or NULL.  (For backwards
	 * compatibility, this can also be used to pass the client CA
	 * filepath when setting up a vhost client SSL context,
	 * but it is preferred to use .client_ssl_ca_filepath for that.)
	 *
	 * Notice you can alternatively set a DER or PEM CA cert from a memory
	 * buffer using \p server_ssl_ca_mem and \p server_ssl_ca_mem_len.
	 */
	const char *ssl_cipher_list;
	/**< VHOST: List of valid ciphers to use ON TLS1.2 AND LOWER ONLY (eg,
	 * "RC4-MD5:RC4-SHA:AES128-SHA:AES256-SHA:HIGH:!DSS:!aNULL"
	 * or you can leave it as NULL to get "DEFAULT" (For backwards
	 * compatibility, this can also be used to pass the client cipher
	 * list when setting up a vhost client SSL context,
	 * but it is preferred to use .client_ssl_cipher_list for that.)
	 * SEE .tls1_3_plus_cipher_list and .client_tls_1_3_plus_cipher_list
	 * for the equivalent for tls1.3.
	 *
	 * For GnuTLS, this instead takes a GnuTLS Priority String.
	 *
	 * If the tls library can use nothing in the list, the vhost creation
	 * fails, rather than the vhost using the library defaults.  The same
	 * goes for the other cipher lists.  Schannel and BearSSL take no
	 * cipher lists and ignore them; openHiTLS takes only .tls_ciphers_iana.
	 *
	 * RECOMMENDATION: For OpenSSL and mbedTLS, it's recommended to use
	 * .tls_ciphers_iana instead. If .tls_ciphers_iana is provided, this
	 * field is ignored for those backends.
	 */
	const char *tls_ciphers_iana;
	/**< VHOST: Strict IANA-formatted comma-separated list of ciphers to use.
	 * If populated, this overrides ssl_cipher_list and provides cross-library
	 * consistency. (e.g. "TLS_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")
	 * Note: Only supported on OpenSSL and mbedTLS backends.  On OpenSSL,
	 * a list naming no TLS1.2 cipher leaves TLS1.2 its default ciphers.
	 */
	const char *ecdh_curve;
	/**< VHOST: Colon-separated list of TLS group names (eg,
	 * "X25519:P-384:P-521", or a single group name like "prime256v1")
	 * restricting the groups this vhost's server SSL_CTX will use for key
	 * exchange.  If NULL, the TLS library defaults are used.
	 *
	 * On the OpenSSL backend this is applied with
	 * SSL_CTX_set1_groups_list() where available (OpenSSL 1.1.0+); on
	 * older OpenSSL lacking that api, only a single curve name is
	 * understood, it is applied as the server tmp ECDH curve, and if this
	 * is NULL, "prime256v1" is used.  Other TLS backends ignore it (with
	 * GnuTLS, restrict groups via the priority string in
	 * \p ssl_cipher_list instead).
	 */
	const char *client_ecdh_curve;
	/**< VHOST: Colon-separated list of TLS group names restricting the
	 * groups this vhost's client SSL_CTX offers in the ClientHello.  If
	 * NULL, \p ecdh_curve is used instead, else the TLS library defaults.
	 *
	 * This is the way to stop clients offering groups that some servers
	 * cannot cope with, for example the post-quantum and ffdhe groups
	 * that OpenSSL 3.4+ includes in its defaults.  Only applied on the
	 * OpenSSL backend with SSL_CTX_set1_groups_list() available.
	 */
	const char *tls1_3_plus_cipher_list;
	/**< VHOST: List of valid ciphers to use for incoming server connections
	 * ON TLS1.3 AND ABOVE (eg, "TLS_CHACHA20_POLY1305_SHA256" on this vhost
	 * or you can leave it as NULL to get "DEFAULT".
	 * SEE .client_tls_1_3_plus_cipher_list to do the same on the vhost
	 * client SSL_CTX.
	 *
	 * RECOMMENDATION: It's recommended to use .tls_ciphers_iana instead.
	 * If .tls_ciphers_iana is provided, this field is ignored.
	 */

	const void *server_ssl_cert_mem;
	/**< VHOST: Alternative for \p ssl_cert_filepath that allows setting
	 * from memory instead of from a file.  At most one of
	 * \p ssl_cert_filepath or \p server_ssl_cert_mem should be non-NULL. */
	const void *server_ssl_private_key_mem;
	/**<  VHOST: Alternative for \p ssl_private_key_filepath allowing
	 * init from a private key in memory instead of a file.  At most one
	 * of \p ssl_private_key_filepath or \p server_ssl_private_key_mem
	 * should be non-NULL. */
	const void *server_ssl_ca_mem;
	/**< VHOST: Alternative for \p ssl_ca_filepath allowing
	 * init from a CA cert in memory instead of a file.  At most one
	 * of \p ssl_ca_filepath or \p server_ssl_ca_mem should be non-NULL. */

	long ssl_options_set;
	/**< VHOST: Any bits set here will be set as server SSL options */
	long ssl_options_clear;
	/**< VHOST: Any bits set here will be cleared as server SSL options */
	int simultaneous_ssl_restriction;
	/**< CONTEXT: 0 (no limit) or limit of simultaneous SSL sessions
	 * possible.  Client and server, tcp and QUIC connections all count.
	 * While it, or simultaneous_ssl_handshake_restriction, is reached,
	 * new connections are refused: the tls vhosts' tcp listeners stop
	 * accepting, and a new QUIC connection is refused once its client's
	 * address is validated (it takes no slot before then, so spoofed
	 * Initials cannot fill it).  Established QUIC connections carry on.*/
	int simultaneous_ssl_handshake_restriction;
	/**< CONTEXT: 0 (no limit) or limit of simultaneous SSL handshakes
	 * ongoing, counted and enforced like simultaneous_ssl_restriction */
	int ssl_info_event_mask;
	/**< VHOST: mask of ssl events to be reported on LWS_CALLBACK_SSL_INFO
	 * callback for connections on this vhost.  The mask values are of
	 * the form SSL_CB_ALERT, defined in openssl/ssl.h.  The default of
	 * 0 means no info events will be reported.
	 */
	unsigned int server_ssl_cert_mem_len;
	/**< VHOST: Server SSL context init: length of server_ssl_cert_mem in
	 * bytes */
	unsigned int server_ssl_private_key_mem_len;
	/**< VHOST: length of \p server_ssl_private_key_mem in memory */
	unsigned int server_ssl_ca_mem_len;
	/**< VHOST: length of \p server_ssl_ca_mem in memory */

	const char *alpn;
	/**< CONTEXT: If non-NULL, default list of advertised alpn, comma-
	 *	      separated
	 *
	 *     VHOST: If non-NULL, per-vhost list of advertised alpn, comma-
	 *	      separated
	 */


#if defined(LWS_WITH_CLIENT)
	const char *client_ssl_private_key_password;
	/**< VHOST: Client SSL context init: NULL or the passphrase needed
	 * for the private key */
	const char *client_ssl_cert_filepath;
	/**< VHOST: Client SSL context init: The certificate the client
	 * should present to the peer on connection */
	const void *client_ssl_cert_mem;
	/**< VHOST: Client SSL context init: client certificate memory buffer or
	 * NULL... use this to load client cert from memory instead of file */
	unsigned int client_ssl_cert_mem_len;
	/**< VHOST: Client SSL context init: length of client_ssl_cert_mem in
	 * bytes */
	const char *client_ssl_private_key_filepath;
	/**<  VHOST: Client SSL context init: filepath to client private key
	 * if this is set to NULL but client_ssl_cert_filepath is set, you
	 * can handle the LWS_CALLBACK_OPENSSL_LOAD_EXTRA_CLIENT_VERIFY_CERTS
	 * callback of protocols[0] to allow setting of the private key directly
	 * via tls library calls */
	const void *client_ssl_key_mem;
	/**< VHOST: Client SSL context init: client key memory buffer or
	 * NULL... use this to load client key from memory instead of file */
	const char *client_ssl_ca_filepath;
	/**< VHOST: Client SSL context init: CA certificate filepath or NULL */
	const void *client_ssl_ca_mem;
	/**< VHOST: Client SSL context init: CA certificate memory buffer or
	 * NULL... use this to load CA cert(s) from memory instead of file.
	 * Supports a single certificate (PEM or DER) or multiple concatenated
	 * PEM certificates across all TLS backends. */

	const char *client_ssl_cipher_list;
	/**< VHOST: Client SSL context init: List of valid ciphers to use (eg,
	* "RC4-MD5:RC4-SHA:AES128-SHA:AES256-SHA:HIGH:!DSS:!aNULL"
	* or you can leave it as NULL to get "DEFAULT"
	*
	* For GnuTLS, this instead takes a GnuTLS Priority String.
	*
	* If the tls library can use nothing in it, the vhost creation fails.
	*
	* RECOMMENDATION: For OpenSSL and mbedTLS, it's recommended to use
	* .client_tls_ciphers_iana instead. If .client_tls_ciphers_iana is provided,
	* this field is ignored for those backends.
	*/
	const char *client_tls_ciphers_iana;
	/**< VHOST: Strict IANA-formatted comma-separated list of ciphers to use.
	 * If populated, this overrides client_ssl_cipher_list and provides
	 * cross-library consistency.
	 * Note: Only supported on OpenSSL and mbedTLS backends.
	 */
	const char *client_tls_1_3_plus_cipher_list;
	/**< VHOST: List of valid ciphers to use for outgoing client connections
	 * ON TLS1.3 AND ABOVE on this vhost (eg,
	 * "TLS_CHACHA20_POLY1305_SHA256") or you can leave it as NULL to get
	 * "DEFAULT".
	 *
	 * RECOMMENDATION: It's recommended to use .client_tls_ciphers_iana instead.
	 * If .client_tls_ciphers_iana is provided, this field is ignored.
	 */

	long ssl_client_options_set;
	/**< VHOST: Any bits set here will be set as CLIENT SSL options */
	long ssl_client_options_clear;
	/**< VHOST: Any bits set here will be cleared as CLIENT SSL options */


	unsigned int client_ssl_ca_mem_len;
	/**< VHOST: Client SSL context init: length of client_ssl_ca_mem in
	 * bytes */
	unsigned int client_ssl_key_mem_len;
	/**< VHOST: Client SSL context init: length of client_ssl_key_mem in
	 * bytes */

#endif

#if !defined(LWS_WITH_MBEDTLS) && !defined(LWS_WITH_BEARSSL) && \
	!defined(LWS_WITH_OPENHITLS)
	SSL_CTX *provided_client_ssl_ctx;
	/**< CONTEXT: If non-null, swap out libwebsockets ssl
	  * implementation for the one provided by provided_ssl_ctx.
	  * Libwebsockets no longer is responsible for freeing the context
	  * if this option is selected. */
#elif defined(LWS_WITH_MBEDTLS)
	const char *mbedtls_client_preload_filepath;
	/**< CONTEXT: If NULL, no effect.  Otherwise it should point to a
	 * filepath where every created client SSL_CTX is preloaded from the
	 * system trust bundle.
	 *
	 * This sets a processwide variable that affects all contexts.
	 *
	 * Requires that the mbedtls provides mbedtls_x509_crt_parse_file(),
	 * else disabled.
	 */
#endif
#endif

	int ka_time;
	/**< CONTEXT: 0 for no TCP keepalive, otherwise apply this keepalive
	 * timeout to all libwebsocket sockets, client or server */
	int ka_probes;
	/**< CONTEXT: if ka_time was nonzero, after the timeout expires how many
	 * times to try to get a response from the peer before giving up
	 * and killing the connection */
	int ka_interval;
	/**< CONTEXT: if ka_time was nonzero, how long to wait before each ka_probes
	 * attempt */
	unsigned int timeout_secs;
	/**< VHOST: various processes involving network roundtrips in the
	 * library are protected from hanging forever by timeouts.  If
	 * nonzero, this member lets you set the timeout used in seconds.
	 * Otherwise a default timeout is used. */
	unsigned int connect_timeout_secs;
	/**< VHOST: client connections have this long to find a working server
	 * from the DNS results, or the whole connection times out.  If zero,
	 * a default timeout is used */
	int bind_iface;
	/**< VHOST: nonzero to strictly bind sockets to the interface name in
	 * .iface (eg, "eth2"), using SO_BIND_TO_DEVICE.
	 *
	 * Requires SO_BINDTODEVICE support from your OS and CAP_NET_RAW
	 * capability.
	 *
	 * Notice that common things like access network interface IP from
	 * your local machine use your lo / loopback interface and will be
	 * disallowed by this.
	 */
	unsigned int timeout_secs_ah_idle;
	/**< VHOST: seconds to allow a client to hold an ah without using it.
	 * It is also the deadline for a request's head: a tls connection
	 * takes its first ah, and so starts this, only when its handshake
	 * has completed, which timeout_secs bounds.  0 defaults to 10s. */
#endif /* WITH_NETWORK */

#if defined(LWS_WITH_TLS_SESSIONS)
	uint32_t			tls_session_timeout;
	/**< VHOST: seconds until timeout/ttl for newly created sessions.
	 * 0 means default timeout (defined per protocol, usually 300s). */
	uint32_t			tls_session_cache_max;
	/**< VHOST: 0 for default limit of 10, or the maximum number of
	 * client tls sessions we are willing to cache */
#endif

	gid_t gid;
	/**< CONTEXT: group id to change to after setting listen socket,
	 *   or -1. See also .username below. */
	uid_t uid;
	/**< CONTEXT: user id to change to after setting listen socket,
	 *   or -1.  See also .groupname below. */
	uint64_t options;
	/**< VHOST + CONTEXT: 0, or LWS_SERVER_OPTION_... bitfields */
	void *user;
	/**< VHOST + CONTEXT: optional user pointer that will be associated
	 * with the context when creating the context (and can be retrieved by
	 * lws_context_user(context), or with the vhost when creating the vhost
	 * (and can be retrieved by lws_vhost_user(vhost)).  You will need to
	 * use LWS_SERVER_OPTION_EXPLICIT_VHOSTS and create the vhost separately
	 * if you care about giving the context and vhost different user pointer
	 * values.
	 */
	unsigned int count_threads;
	/**< CONTEXT: how many contexts to create in an array, 0 = 1 */
	unsigned int fd_limit_per_thread;
	/**< CONTEXT: nonzero means restrict each service thread to this
	 * many fds, 0 means the default which is divide the process fd
	 * limit by the number of threads.
	 *
	 * Note if this is nonzero, and fd_limit_per_thread multiplied by the
	 * number of service threads is less than the process ulimit, then lws
	 * restricts internal lookup table allocation to the smaller size, and
	 * switches to a less efficient lookup scheme.  You should use this to
	 * trade off speed against memory usage if you know the lws context
	 * will only use a handful of fds.
	 *
	 * The count is the whole table, including the fds lws holds itself
	 * (LWS_FD_LIMIT_INTERNAL, the floor a nonzero value is raised to) and
	 * the overhead connections carry: set it to
	 * LWS_FD_LIMIT_PER_THREAD_MIN plus the connections you will have
	 * open at once.  A full table stops every listener accepting until a
	 * connection closes, logged once per thread at WARN.
	 */
	const char *vhost_name;
	/**< VHOST: name of vhost, must match external DNS name used to
	 * access the site, like "warmcat.com" as it's used to match
	 * Host: header and / or SNI name for SSL.
	 * CONTEXT: NULL, or the name to associate with the context for
	 * context-specific logging
	 */
#if defined(LWS_WITH_PLUGINS)
	const char * const *plugin_dirs;
	/**< CONTEXT: NULL, or NULL-terminated array of directories to
	 * scan for lws protocol plugins at context creation time */
#endif
	void *external_baggage_free_on_destroy;
	/**< CONTEXT: NULL, or pointer to something externally malloc'd, that
	 * should be freed when the context is destroyed.  This allows you to
	 * automatically sync the freeing action to the context destruction
	 * action, so there is no need for an external free() if the context
	 * succeeded to create.
	 */


	unsigned int pt_serv_buf_size;
	/**< CONTEXT: 0 = default of 4096.  This buffer is used by
	 * various service related features including file serving, it
	 * defines the max chunk of file that can be sent at once.
	 * At the risk of lws having to buffer failed large sends, it
	 * can be increased to, eg, 128KiB to improve throughput.  Values
	 * below LWS_PRE + 1024 or above LWS_PT_SERV_BUF_SIZE_MAX (16MiB)
	 * are clamped to those limits. */
#if defined(LWS_WITH_FILE_OPS)
	const struct lws_plat_file_ops *fops;
	/**< CONTEXT: NULL, or pointer to an array of fops structs, terminated
	 * by a sentinel with NULL .open.
	 *
	 * If NULL, lws provides just the platform file operations struct for
	 * backwards compatibility.
	 */
#endif

#if defined(LWS_WITH_SOCKS5)
	const char *socks_proxy_address;
	/**< VHOST: If non-NULL, attempts to proxy via the given address.
	 * If proxy auth is required, use format
	 * "username:password\@server:port" */
	unsigned int socks_proxy_port;
	/**< VHOST: If socks_proxy_address was non-NULL, uses this port
	 * if nonzero, otherwise requires "server:port" in .socks_proxy_address
	 */
#endif

#if defined(LWS_HAVE_SYS_CAPABILITY_H) && defined(LWS_HAVE_LIBCAP)
	cap_value_t caps[4];
	/**< CONTEXT: array holding Linux capabilities you want to
	 * continue to be available to the server after it transitions
	 * to a noprivileged user.  Usually none are needed but for, eg,
	 * .bind_iface, CAP_NET_RAW is required.  This gives you a way
	 * to still have the capability but drop root.
	 */
	char count_caps;
	/**< CONTEXT: count of Linux capabilities in .caps[].  0 means
	 * no capabilities will be inherited from root (the default) */
#endif
	void **foreign_loops;
	/**< CONTEXT: This is ignored if the context is not being started with
	 *		an event loop, ie, .options has a flag like
	 *		LWS_SERVER_OPTION_LIBUV.
	 *
	 *		NULL indicates lws should start its own even loop for
	 *		each service thread, and deal with closing the loops
	 *		when the context is destroyed.
	 *
	 *		Non-NULL means it points to an array of external
	 *		("foreign") event loops that are to be used in turn for
	 *		each service thread.  In the default case of 1 service
	 *		thread, it can just point to one foreign event loop.
	 */
	void (*signal_cb)(void *event_lib_handle, int signum);
	/**< CONTEXT: NULL: default signal handling.  Otherwise this receives
	 *		the signal handler callback.  event_lib_handle is the
	 *		native event library signal handle, eg uv_signal_t *
	 *		for libuv.
	 */
	struct lws_context **pcontext;
	/**< CONTEXT: if non-NULL, at the end of context destroy processing,
	 * the pointer pointed to by pcontext is written with NULL.  You can
	 * use this to let foreign event loops know that lws context destruction
	 * is fully completed.
	 */
	void (*finalize)(struct lws_vhost *vh, void *arg);
	/**< VHOST: NULL, or pointer to function that will be called back
	 *	    when the vhost is just about to be freed.  The arg parameter
	 *	    will be set to whatever finalize_arg is below.
	 */
	void *finalize_arg;
	/**< VHOST: opaque pointer lws ignores but passes to the finalize
	 *	    callback.  If you don't care, leave it NULL.
	 */
	const char *listen_accept_role;
	/**< VHOST: NULL for default, or force accepted incoming connections to
	 * bind to this role.  Uses the role names from their ops struct, eg,
	 * "raw-skt".
	 */
	const char *listen_accept_protocol;
	/**< VHOST: NULL for default, or force accepted incoming connections to
	 * bind to this vhost protocol name.
	 */
	const struct lws_protocols **pprotocols;
	/**< VHOST: NULL: use .protocols, otherwise ignore .protocols and use
	 * this array of pointers to protocols structs.  The end of the array
	 * is marked by a NULL pointer.
	 *
	 * This is preferred over .protocols, because it allows the protocol
	 * struct to be opaquely defined elsewhere, with just a pointer to it
	 * needed to create the context with it.  .protocols requires also
	 * the type of the user data to be known so its size can be given.
	 */

	const char *username; /**< CONTEXT: string username for post-init
	 * permissions.  Like .uid but takes a string username. */
	const char *groupname; /**< CONTEXT: string groupname for post-init
	 * permissions.  Like .gid but takes a string groupname. */
	const char *unix_socket_perms; /**< VHOST: if your vhost is listening
	 * on a unix socket, you can give a "username:groupname" string here
	 * to control the owner:group it's created with.  It's always created
	 * with 0660 mode. */
	const lws_system_ops_t *system_ops;
	/**< CONTEXT: hook up lws_system_ apis to system-specific
	 * implementations */
	const lws_retry_bo_t *retry_and_idle_policy;
	/**< VHOST: optional retry and idle policy to apply to this vhost.
	 *   Currently only the idle parts are applied to the connections.
	 */
#if defined(LWS_WITH_SYS_STATE)
	lws_state_notify_link_t * const *register_notifier_list;
	/**< CONTEXT: NULL, or pointer to an array of notifiers that should
	 * be registered during context creation, so they can see state change
	 * events from very early on.  The array should end with a NULL. */
#endif
#if defined(LWS_WITH_SECURE_STREAMS)
#if defined(LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY)
	const struct lws_ss_policy *pss_policies; /**< CONTEXT: point to first
	 * in a linked-list of streamtype policies prepared by user code */
#else
	const char *pss_policies_json; /**< CONTEXT: point to a string
	 * containing a JSON description of the secure streams policies.  Set
	 * to NULL if not using Secure Streams.
	 * If the platform supports files and the string does not begin with
	 * '{', lws treats the string as a filepath to open to get the JSON
	 * policy.
	 */
#endif
	const struct lws_ss_plugin **pss_plugins; /**< CONTEXT: point to an array
	 * of pointers to plugin structs here, terminated with a NULL ptr.
	 * Set to NULL if not using Secure Streams. */
	const char *ss_proxy_bind; /**< CONTEXT: NULL, or: ss_proxy_port == 0:
	 * point to a string giving the Unix Domain Socket address to use (start
	 * with @ for abstract namespace), ss_proxy_port nonzero: set the
	 * network interface address (not name, it's ambiguous for ipv4/6) to
	 * bind the tcp connection to the proxy to.
	 *
	 * A name in the Linux abstract namespace (starting with @, as the
	 * default "@proxy.ss.lws" does) has no filesystem permissions and
	 * belongs to whichever local process binds it first, whatever its
	 * user.  The proxy checks who its clients are (see .ss_proxy_perms),
	 * but sspc clients do not check who the proxy is: a local user who
	 * binds the name while the proxy is not listening, eg, before it
	 * starts or while it restarts, sees everything the clients send,
	 * metadata included, and answers them as it likes.  Where the
	 * proxy's identity matters, use a socket path in the filesystem
	 * instead, in a directory only the proxy's user may create files in,
	 * so the file's owner and permissions decide who can be the proxy
	 * and who can reach it.  Clients log the proxy's uid and gid when
	 * they connect, where the platform can tell them.
	 *
	 * For a proxy listening on tcp (lws_ss_proxy_create() with a port),
	 * NULL listens on the loopback address only (127.0.0.1, or ::1 if
	 * the build has no IPv4).  A bind that is not a numeric loopback
	 * address is refused unless .ss_proxy_tcp_allow_remote is set. */
	const char *ss_proxy_address; /**< CONTEXT: NULL, or if ss_proxy_port
	 * nonzero: the tcp address of the ss proxy to connect to */
	uint16_t ss_proxy_port; /* 0 = if connecting to ss proxy, do it via a
	 * Unix Domain Socket, "+@proxy.ss.lws" if ss_proxy_bind is NULL else
	 * the socket path given in ss_proxy_bind (start it with a + or +@);
	 * nonzero means connect via a tcp socket to the tcp address in
	 * ss_proxy_bind and the given port.  The tcp link has no
	 * authentication in either direction: the proxy cannot tell who its
	 * clients are, nor the clients who the proxy is. */
	const struct lws_transport_proxy_ops *txp_ops_ssproxy; /**< CONTEXT: NULL, or
	 * custom sss transport ops used for ss proxy communication.  NULL means
	 * to use the default wsi-based proxy server */
	const void *txp_ssproxy_info; /**< CONTEXT: NULL, or extra transport-
	 * specifi creation info to be used at \p txp_ops_ssproxy creation */
	const struct lws_transport_client_ops *txp_ops_sspc; /**< CONTEXT: NULL, or
	 * custom sss transport ops used for ss client communication to the ss
	 * proxy.  NULL means to use the default wsi-based client support */
#endif

#if defined(LWS_WITH_SECURE_STREAMS_PROXY_API)
#endif

	int rlimit_nofile;
	/**< 0 = inherit the initial ulimit for files / sockets from the startup
	 * environment.  Nonzero = try to set the limit for this process.
	 */
#if defined(LWS_WITH_PEER_LIMITS)
	lws_peer_limits_notify_t pl_notify_cb;
	/**< CONTEXT: NULL, or a callback to receive notifications each time a
	 * connection is being dropped because of peer limits.
	 *
	 * The callback provides the context, and an lws_sockaddr46 with the
	 * host at its limit, as the limits count it (see .ip_limit_wsi): an
	 * IPv4 address as AF_INET, also for an IPv4-mapped IPv6 peer, or an
	 * IPv6 /64 with the low 64 bits zero; the port is 0.  The sockfd is
	 * LWS_SOCK_INVALID for a QUIC connection, which has no socket of its
	 * own.  For a connection from a .proxy_v2_trusted proxy, it is the
	 * host of the client its PROXY v2 header named.  For a connection
	 * refused because the unproven budget (.unproven_limit_wsi) is spent,
	 * the sa46 is empty (family 0): its address is only hearsay, and must
	 * not be acted on, eg, blocked.
	 */
	unsigned short ip_limit_ah;
	/**< CONTEXT: max number of ah a single host may use simultaneously
	 *	      0 is no limit.  A host is as for .ip_limit_wsi.  This
	 *	      is a soft limit: if the limit is reached, connections
	 *	      from that host will wait in the ah waiting list and not
	 *	      be able to acquire an ah until a connection belonging
	 *	      to the host relinquishes one it already has.
	 */
	unsigned short ip_limit_wsi;
	/**< CONTEXT: max number of wsi a single host may use
	 *	      simultaneously.  0 is no limit.  This is a hard limit,
	 *	      connections from the same host will simply be dropped
	 *	      once it acquires the amount of simultaneous wsi /
	 *	      accepted connections given here.  A host is keyed as
	 *	      lws_sa46_host_key() keys it: an IPv4 address, whether it
	 *	      arrives as IPv4 or IPv4-mapped IPv6, or an IPv6 /64,
	 *	      since one IPv6 host commands its whole /64 and could
	 *	      otherwise use a fresh address, and budget, for every
	 *	      connection.  A QUIC server connection counts against
	 *	      .unproven_limit_wsi from its first Initial, and as one of
	 *	      its peer's from when QUIC has validated its address; one
	 *	      validated beyond the limit is closed with
	 *	      CONNECTION_REFUSED.
	 */

#endif /* PEER_LIMITS */

#if defined(LWS_WITH_SYS_FAULT_INJECTION)
	lws_fi_ctx_t				fic;
	/**< CONTEXT | VHOST: attach external Fault Injection context to the
	 * lws_context or vhost.  If creating the context + default vhost in
	 * one step, only the context binds to \p fi.  When creating a vhost
	 * otherwise this can bind to the vhost so the faults can be injected
	 * from the start.
	 */
#endif

#if defined(LWS_WITH_SYS_SMD)
	lws_smd_notification_cb_t		early_smd_cb;
	/**< CONTEXT: NULL, or an smd notification callback that will be registered
	 * immediately after the smd in the context is initialized.  This ensures
	 * you can get all notifications without having to intercept the event loop
	 * creation, eg, when using an event library.  Other callbacks can be
	 * registered later manually without problems.
	 */
	void					*early_smd_opaque;
	lws_smd_class_t				early_smd_class_filter;
	lws_usec_t				smd_ttl_us;
	/**< CONTEXT: SMD messages older than this many us are removed from the
	 * queue and destroyed even if not fully delivered yet.  If zero,
	 * defaults to 2 seconds (5 second for FREERTOS).  Messages sent before
	 * the context first services, eg, during context creation, only start
	 * aging from then.
	 */
	uint16_t				smd_queue_depth;
	/**< CONTEXT: Maximum queue depth, If zero defaults to 40
	 * (20 for FREERTOS) */
#endif

#if defined(LWS_WITH_SYS_METRICS)
	const struct lws_metric_policy		*metrics_policies;
	/**< CONTEXT: non-SS policy metrics policies */
	const char				*metrics_prefix;
	/**< CONTEXT: prefix for this context's metrics, used to distinguish
	 * metrics pooled from different processes / applications, so, eg what
	 * would be "cpu.svc" if this is NULL becomes "myapp.cpu.svc" is this is
	 * set to "myapp".  Policies are applied using the name with the prefix,
	 * if present.
	 */
#endif

	int					fo_listen_queue;
	/**< VHOST: 0 = no TCP_FASTOPEN, nonzero = enable TCP_FASTOPEN if the
	 * platform supports it, with the given queue length for the listen
	 * socket.
	 */

	const struct lws_plugin_evlib		*event_lib_custom;
	/**< CONTEXT: If non-NULL, override event library selection so it uses
	 * this custom event library implementation, instead of default internal
	 * loop.  Don't set any other event lib context creation flags in that
	 * case. it will be used automatically.  This is useful for integration
	 * where an existing application is using its own handrolled event loop
	 * instead of an event library, it provides a way to allow lws to use
	 * the custom event loop natively as if it were an "event library".
	 */

#if defined(LWS_WITH_TLS_JIT_TRUST)
	size_t					jitt_cache_max_footprint;
	/**< CONTEXT: 0 for no limit, else max bytes used by JIT Trust cache...
	 * LRU items are evicted to keep under this limit */
	int					vh_idle_grace_ms;
	/**< CONTEXT: 0 for default of 5000ms, or number of ms JIT Trust vhosts
	 * are allowed to live without active connections using them. */
#endif

	lws_log_cx_t				*log_cx;
	/**< CONTEXT: NULL to use the default, process-scope logging context,
	 * else a specific logging context to associate with this context */

#if defined(LWS_WITH_CACHE_NSCOOKIEJAR) && defined(LWS_WITH_CLIENT)
	const char				*http_nsc_filepath;
	/**< CONTEXT: Filepath to use for http netscape cookiejar file */

	size_t					http_nsc_heap_max_footprint;
	/**< CONTEXT: 0, or limit in bytes for heap usage of memory cookie
	 * cache */
	size_t					http_nsc_heap_max_items;
	/**< CONTEXT: 0, or the max number of items allowed in the cookie cache
	 * before destroying lru items to keep it under the limit */
	size_t					http_nsc_heap_max_payload;
	/**< CONTEXT: 0, or the maximum size of a single cookie we are able to
	 * handle */
#endif

#if defined(LWS_WITH_CACHE_BLOB)
	const char				*dlo_asset_cache_dir;
	/**< CONTEXT: NULL for no file-backed document asset cache, else the
	 * directory to use for a file-backed cache of assets fetched for html
	 * documents (images).  Still-valid cached copies are used instead of
	 * fetching again; fetched assets are written through to the cache.
	 * The cache maintains itself under its size limit in the background. */
#endif

#if defined(LWS_WITH_DLO_ASSET_CACHE)
	size_t					dlo_asset_cache_max_footprint;
	/**< CONTEXT: with dlo_asset_cache_dir, 0 for a default limit, else the
	 * max bytes the document asset cache may use on disk.  Without it, 0
	 * for no document asset cache, else the max bytes of heap for an
	 * in-memory only one, eg, for a device with no filesystem */
#endif

#if defined(LWS_WITH_SYS_ASYNC_DNS)
	const char				**async_dns_servers;
	/**< CONTEXT: NULL, or a pointer to an array of strings containing the
	 * numeric IP like "8.8.8.8" or "2001:4860:4860::8888" for a list of DNS
	 * server to forcibly add.  If given, the list of strings must be
	 * terminated with a NULL.  They are asked in place of the platform's
	 * own DNS servers, as with lws_async_dns_server_add().
	 */

#endif

#if defined(WIN32)
	unsigned int win32_connect_check_interval_usec;
	/**< CONTEXT: win32 needs client connection status checking at intervals
	 * to work reliably.  This sets the interval in us, up to 999999.  By
	 * default, it's 500us.
	 */
#endif

	int default_loglevel;
	/**< CONTEXT: 0 for LLL_USER, LLL_ERR, LLL_WARN, LLL_NOTICE enabled by default when
	 * using lws_cmdline_option_handle_builtin(), else set to the LLL_ flags you want
	 * to be the default before calling lws_cmdline_option_handle_builtin().  Your
	 * selected default loglevel can then be cleanly overridden using -d 1039 etc
	 * commandline switch */

	lws_sockfd_type		vh_listen_sockfd;
	/**< VHOST: 0 for normal vhost listen socket fd creation, if any.
	 * Nonzero to force the selection of an already-existing fd for the
	 * vhost's listen socket, which is already prepared.  This is intended
	 * for an external process having chosen the fd, which cannot then be
	 * zero.
	 */

#if defined(LWS_WITH_NETWORK)
	const char		*wol_if;
	/**< CONTEXT: NULL, or interface name to bind outgoing WOL packet to */
#endif

	const char		*lws_stub;
	/**< CONTEXT: if non-NULL, the name of the stub function requested
	 * via --lws-stub=... commandline switch.  Filled in by
	 * lws_cmdline_option_handle_builtin(). */
	int			argc;
	/**< CONTEXT: optionally pass the app commandline to the context, so we can use it
	 * as part of lws_cmdline_option_cx() */
	const char		**argv;
	/**< CONTEXT: optionally pass the app commandline to the context, so we can use it
	 * as part of lws_cmdline_option_cx() */

#if defined(LWS_WITH_ASYNC_QUEUE)
	uint8_t			count_async_threads;
	/**< CONTEXT: Max number of separate worker threads allowed
	 *   to be spawned for async operations like TLS accept and
	 *   file serving.  0 means 1 thread maximum if the feature
	 *   is enabled. */
#endif

	uint8_t			client_ssl_ctx_unshared;
	/**< VHOST: 0 (default) lets this vhost's client tls ctx be shared with
	 * other vhosts whose client tls configuration is identical (the
	 * OpenSSL and OpenHiTLS backends do this, to save the memory of a
	 * copy of the OS trust store per vhost).  Nonzero gives the vhost a
	 * client tls ctx of its own.  Set it if you will add trust to the
	 * vhost after creating it with lws_tls_client_vhost_extra_cert_mem(),
	 * which refuses to add to a ctx that another vhost is sharing: the
	 * other vhost would trust the cert too. */

	unsigned int			http_response_stall_secs;
	/**< VHOST: 0 for default (.timeout_secs, but at least 30), or the
	 * seconds a server's response may go without any more of it being
	 * sent, eg, because the peer stopped reading it, before it is given
	 * up on.  It bounds the stall, not the response: each piece sent
	 * starts it again, however long the whole response takes.
	 *
	 * A browser saving a big download to a slow device can stop reading
	 * for minutes while it drains its cache, and so can the server side of
	 * a proxy in front of us, while its own peer does that.  A larger
	 * value lets those through, at the price of a peer that never reads
	 * holding its connection, and eg, an open file, for that long.
	 * Immortal streams (eg, long polls) are not limited. */

	/* Add new things just above here ---^
	 * This is part of the ABI, don't needlessly break compatibility
	 *
	 * The below is to ensure later library versions with new
	 * members added above will see 0 (default) even if the app
	 * was not built against the newer headers.
	 */

	uint32_t			quic_mtu;
	/**< VHOST: 0 for default (1280), or the desired QUIC MTU for the vhost */

	lws_quic_tx_credit_cb_t		quic_tx_credit_cb;
	/**< VHOST: Callback for dynamic QUIC TX credit window scaling. If NULL, defaults to 50% refill batched logic. */

	const struct lws_cc_ops		*quic_cc_ops;
	/**< CONTEXT: QUIC congestion control algorithm ops to use. If NULL, defaults to &lws_cc_ops_newreno. */

	const char                      *quic_preferred_addresses;
	/**< VHOST: Comma-separated list of IPv4 and/or IPv6 preferred addresses (e.g., "1.2.3.4:443,[2001:db8::1]:443")
	 * to send to the client during the handshake to facilitate Connection Migration. */

	uint32_t			quic_initial_cwnd;
	/**< CONTEXT: 0 for default (10 * MTU), or the desired initial congestion window in bytes */

	uint32_t			quic_0rtt_max_size;
	/**< CONTEXT: 0 for default (16384), or the most early data a tls over
	 * tcp server lets a client send as 0-RTT (gnutls).  A QUIC server
	 * always advertises 0xffffffff, as RFC 9001 requires: QUIC's 0-RTT is
	 * bounded by its flow control instead */

	uint32_t			quic_rx_window;
	/**< CONTEXT: 0 for default (1MB, or 32KB on FreeRTOS), or the receive
	 * flow control window QUIC gives each stream and connection, up to
	 * 16MB.  The peer may send all of it before we consume any, so on
	 * small devices it should be small */

	uint64_t			max_http_body_size;
	/**< VHOST: 0 for default (100MB), or the desired max HTTP body size */

	const struct lws_io_ops		*io_ops;
	/**< CONTEXT: NULL for lws's own IO half, or the requests of IO
	 * supplied by an embedder of the sansIO half (see lws-io-ops.h) */

	const struct lws_plugin_protocol * const *plugins;
	/**< CONTEXT: NULL, or a NULL-terminated array of protocol plugin
	 * exports the application composed into itself, by building the
	 * plugin's source in rather than having lws dlopen it or build it in.
	 * lws treats them as it treats the plugins it finds itself: their
	 * .init and .deinit are called once for the context, and a builtin or
	 * dlopened plugin of the same hdr.name is not used at all, the
	 * application's copy wins.  Their protocols are given to vhosts as
	 * usual, in the vhost's info->pprotocols or info->protocols.  The
	 * array and what it points to must outlive the context. */

	const char *ss_proxy_perms;
	/**< CONTEXT: for an SS proxy listening on a Unix Domain Socket
	 * (lws_ss_proxy_create() with port 0), who may connect to it and use
	 * it.
	 *
	 * NULL (the default): only the proxy's own user, a process whose
	 * primary group is the proxy's group, or root.  The ids are .uid /
	 * .gid (or .username / .groupname) if given, else the process's
	 * effective ids.
	 *
	 * "user:group": only that user, a process whose primary group is that
	 * group, or root.  A socket in the filesystem is also created owned
	 * by user:group with mode 0660.
	 *
	 * "*": any local process.  Only use this if every process that can
	 * reach the socket may use the proxy and its policy.
	 *
	 * A socket in the Linux abstract namespace, like the default
	 * "@proxy.ss.lws", has no filesystem permissions, so the proxy checks
	 * each client's credentials (SO_PEERCRED) against the above.  For a
	 * socket in the filesystem, its permissions control access instead;
	 * without "user:group" they are as for any lws Unix Domain Socket
	 * vhost (see .unix_socket_perms).  A proxy listening on tcp has no
	 * peer check at all, see .ss_proxy_tcp_allow_remote. */

	uint32_t			tls_cert_grace_secs;
	/**< VHOST: a tls server vhost whose cert and key are files
	 * (.ssl_cert_filepath, .ssl_private_key_filepath) notices them being
	 * renewed on disk, eg, by a symlink moving onto new files, and
	 * switches to the new ones without disturbing its connections.  The
	 * new pair is loaded as soon as it is seen: this is how long after the
	 * new cert was issued or written, whichever is later, the vhost waits
	 * before serving it.  0 serves it at once.  A cert published in DNS
	 * for DANE should wait for the new record to have replaced cached
	 * copies of the old one.  Renewals handed to lws_tls_cert_updated()
	 * wait the same way.  A restart serves the newest pair at once. */

	const char			*tls_passthrough;
	/**< VHOST: NULL, or "host:port" ("[v6addr]:port" for an IPv6
	 * literal) of a server this vhost's TLS connections are passed to as
	 * they are, without being decrypted, so the server terminates the TLS
	 * itself.  The vhost is chosen as usual by the SNI name in the
	 * ClientHello, from the vhost names on the listener, and needs no
	 * certificate, mounts or protocols of its own.  The connection's first
	 * bytes are only looked at, not consumed, so a connection that is not
	 * for such a vhost goes on to the listener's own TLS as if nothing
	 * had happened.  Needs LWS_WITH_TLS_PASSTHROUGH. */

	uint8_t				tls_passthrough_proxy_v2;
	/**< VHOST: with .tls_passthrough, nonzero to tell the server who the
	 * client is in a PROXY v2 header (see lws-proxy-v2.h) before its
	 * bytes, along with the SNI name it asked for.  The server must then
	 * expect one from us, eg, with .proxy_v2_trusted. */

	const char			*proxy_v2_trusted;
	/**< VHOST: NULL, or a comma-separated list of numeric addresses or
	 * CIDR netblocks of proxies, eg, a tls passthrough, that send a PROXY
	 * v2 header ahead of the connections they forward to this vhost's
	 * listener.  A connection from one of them must start with exactly
	 * one valid header, or it is dropped, and the client it names is then
	 * the connection's peer address as lws reports it, eg, from
	 * lws_get_peer_simple().  A connection from anywhere else is never
	 * looked at for one, so nobody else can claim to be somebody they are
	 * not.  That holds for TCP, whose handshake proves where a connection
	 * is from.  A datagram's source is whatever its sender wrote, so on
	 * a QUIC listener, a header in a datagram from a trusted address is
	 * only hearsay: lws_peer_walk() shows the client as a
	 * LWS_PEER_KIND_RELAY claim above the relay, both hearsay until the
	 * client's QUIC connection validates its address through that relay,
	 * and only that proves the relay.  Hearsay never moves a proven relay
	 * nor pushes it out, but it can still make the listener spend work on
	 * Initials and remember unproven clients, as anyone sending Initials
	 * can, and it can disturb a client's handshake before it is proven:
	 * prefer a path to the relay that its address cannot be spoofed on,
	 * eg, loopback or a private link.  The list applies to every vhost
	 * sharing the listener.  With
	 * LWS_WITH_PEER_LIMITS, ip_limit_wsi and ip_limit_ah apply to the
	 * client named too, and a LOCAL header's connection to the proxy
	 * itself; until its header has been read, a proxy's connection counts
	 * against nobody.  Needs LWS_WITH_TLS_PASSTHROUGH. */

	uint32_t			quic_max_idle_timeout_ms;
	/**< VHOST: 0 for default (30000), or the max_idle_timeout in ms this
	 * vhost's QUIC connections advertise to their peer, as servers and as
	 * clients.  A connection is closed silently (RFC 9000 10.1) once it
	 * has been idle for the shorter of this and the peer's own value (but
	 * at least three PTOs): nothing arrived from the peer, and we sent it
	 * nothing it has to acknowledge, for that long.  It is a property of
	 * the transport, whatever streams are open: a peer keeps a quiet
	 * connection by sending something, eg, PING. */

	unsigned int			max_http_header_pool_per_mux;
	/**< CONTEXT: 0 for default, or how many of a thread's request header
	 * tables (ahs, see .max_http_header_pool) the streams of one h2 or h3
	 * server connection may hold at once while they wait on the peer.  A
	 * stream holds one from its HEADERS until its request is dispatched,
	 * or, for a request with a body, until all of its body has arrived.
	 * Streams the peer has finished sending on, eg, GETs waiting to be
	 * dispatched, don't count, and are never refused for it.  A new
	 * stream with more to come over the limit is refused on its own, with
	 * RST_STREAM REFUSED_STREAM on h2 or H3_REQUEST_REJECTED on h3, which
	 * tell the client it may retry; the connection and its other streams
	 * go on.  Without a limit, a few connections opening many streams
	 * whose bodies never finish could hold the whole pool, and nobody
	 * else's request could be read.
	 *
	 * The default is one less than the pool's ahs per fd of the thread,
	 * but at least 8, since clients (lws' own among them) commonly send
	 * several uploads on one connection at once and do not retry a
	 * refused stream.  With the default pool, 4 ahs per fd, that is 8:
	 * connections then need nearly half the fds to fill the pool, each
	 * keeping 8 bodies coming at .http_body_min_rate.  3 or less makes
	 * that need every fd, as on h1, at the price of refusing a fourth
	 * concurrent upload on a connection. */

	uint32_t			http_body_min_rate;
	/**< VHOST: 0 for default (500), the slowest a request body may arrive
	 * on average, in bytes per second, or LWS_HTTP_BODY_MIN_RATE_NONE for
	 * no limit beyond .timeout_secs between its pieces.  The body has
	 * .http_body_grace_secs from its request's headers, plus a second for
	 * each .http_body_min_rate bytes of it taken so far: one falling
	 * behind that is given up on as for a timeout, which resets an h2 or
	 * h3 stream, giving back what it holds, or closes an h1 connection.
	 * Each piece still has to come within .timeout_secs of the last.
	 *
	 * Without it, a peer trickling a byte of body every few seconds holds
	 * its request, and its header table, for as long as it likes.  The
	 * default, like Apache httpd's mod_reqtimeout MinRate, cuts no upload
	 * of any size going faster than 4 kbit/s.  Time the server itself is
	 * not taking the body counts too, eg, while rx flow control is off, or
	 * a cgi or the onward connection of a proxy mount is slow to take it.
	 * Immortal streams (eg, long polls) are not limited. */

	uint16_t			http_body_grace_secs;
	/**< VHOST: 0 for default (20), or the seconds a request body has
	 * before .http_body_min_rate starts to count against it */

	uint16_t			mux_reset_limit;
	/**< VHOST: 0 for default (200), the most streams of one h2 or h3
	 * server connection that may end before they are answered, on
	 * average per .mux_reset_window_secs, or LWS_MUX_RESET_LIMIT_NONE for
	 * no limit.  What counts is the peer resetting a stream we had not
	 * finished answering (h2 RST_STREAM, h3 RESET_STREAM or STOP_SENDING
	 * on a request stream), and us resetting one for any reason but
	 * having answered it (eg, a protocol error on it, its body coming
	 * too slowly, the app abandoning it), other than refusing it for
	 * want of a header table (see .max_http_header_pool_per_mux).  A
	 * burst of up to the limit is allowed, and room for more comes back
	 * at the limit per window.  Going over it ends the connection, with
	 * GOAWAY ENHANCE_YOUR_CALM on h2 or H3_EXCESSIVE_LOAD on h3.
	 *
	 * The concurrent stream limit counts only live streams, so without
	 * this a peer that resets each request as soon as it is dispatched,
	 * and sends the next, has requests dispatched, and their work
	 * started, as fast as the server can read them ("rapid reset",
	 * CVE-2023-44487).  Browsers reset streams too, eg, the requests of
	 * a page left before it finished loading, but nothing like 200 every
	 * 10s on one connection. */

	uint16_t			mux_reset_window_secs;
	/**< VHOST: 0 for default (10), the seconds .mux_reset_limit is per */

	uint8_t				ss_proxy_tcp_allow_remote;
	/**< CONTEXT: 0 (the default), or 1 to let an SS proxy listening on
	 * tcp (lws_ss_proxy_create() with a port) bind to an address that is
	 * not loopback, eg, for clients in containers or VMs.
	 *
	 * The tcp link has no client authentication: anybody who can reach
	 * the port can create any client streamtype in the proxy's policy,
	 * set its metadata and send payload, and the proxy fulfils it with
	 * whatever the policy binds to it, the system auth token, client
	 * certificates, signing keys, cookies.  So by default the listener
	 * is bound to loopback (127.0.0.1, or ::1 without IPv4) when no
	 * .ss_proxy_bind is given, and a bind that is not a numeric loopback
	 * address is refused.  Only set this where the network the listener
	 * is reachable from is itself trusted, eg, firewalled to the
	 * intended clients; lws warns about it when the proxy starts. */

	const struct lws_wifi_provision_info *wifi_provision;
	/**< CONTEXT: with LWS_WITH_DRIVERS, NULL, or how to be an AP to be
	 * given wifi credentials, see lws_wifi_provision_create().  If the
	 * boot comes to LWS_SYSTATE_DHCP with a wifi netdev that has no
	 * address, and user code didn't create one already, lws does with
	 * this, or the defaults if NULL: .cx is ours, and if .wnd is NULL,
	 * it's the first wifi netdev.  So a device with no credentials it can
	 * use becomes an AP by itself, with nothing but logs needed.  It must
	 * exist until the context is destroyed. */
	char				wifi_provision_disable;
	/**< CONTEXT: nonzero for lws not to become an AP by itself at boot,
	 * as described for .wifi_provision */

#if defined(LWS_WITH_PEER_LIMITS)
	unsigned int			unproven_limit_wsi;
	/**< CONTEXT: max number of wsi all peers whose address is unproven
	 * may use simultaneously, 0 is no limit.  A connection whose peer
	 * address is only hearsay (lws_get_peer_host_key() gives
	 * LWS_HOST_KEY_UNPROVEN), eg, a QUIC server connection before QUIC
	 * validated its address, might have any source address the sender
	 * chose to write, so it is not counted against that address's
	 * .ip_limit_wsi, but in this one budget shared by every such
	 * connection, until its address is proven and it moves to its own.
	 * Size it for the connections still proving their address you expect
	 * at once: a new one beyond it is dropped, eg, an unvalidated QUIC
	 * Initial, while connections already proven are not affected.
	 *
	 * A nonzero limit trades availability for bounded unproven state: an
	 * unvalidated QUIC connection lives until its handshake times out
	 * (.timeout_secs), so a sender spoofing source addresses, who never
	 * needs an answer, keeps the budget full with about
	 * unproven_limit_wsi / timeout_secs Initials a second, and every new
	 * QUIC client is refused meanwhile.  That is why the default is 0:
	 * unvalidated QUIC connections are still bounded per service thread
	 * by its half-open limit, which makes room for a new one by evicting
	 * the oldest, so real clients still get in. */
#endif

#if !defined(__STRICT_ANSI__)
	void *_unused[1]; /**< dummy */
#endif
};

/**
 * lws_create_context() - Create the websocket handler
 * \param info:	pointer to struct with parameters
 *
 *	This function creates the listening socket (if serving) and takes care
 *	of all initialization in one step.
 *
 *	If option LWS_SERVER_OPTION_EXPLICIT_VHOSTS is given, no vhost is
 *	created; you're expected to create your own vhosts afterwards using
 *	lws_create_vhost().  Otherwise a vhost named "default" is also created
 *	using the information in the vhost-related members, for compatibility.
 *
 *	After initialization, it returns a struct lws_context * that
 *	represents this server.  After calling, user code needs to take care
 *	of calling lws_service() with the context pointer to get the
 *	server's sockets serviced.  This must be done in the same process
 *	context as the initialization call.
 *
 *	The protocol callback functions are called for a handful of events
 *	including http requests coming in, websocket connections becoming
 *	established, and data arriving; it's also called periodically to allow
 *	async transmission.
 *
 *	HTTP requests are sent always to the FIRST protocol in protocol, since
 *	at that time websocket protocol has not been negotiated.  Other
 *	protocols after the first one never see any HTTP callback activity.
 *
 *	The server created is a simple http server by default; part of the
 *	websocket standard is upgrading this http connection to a websocket one.
 *
 *	This allows the same server to provide files like scripts and favicon /
 *	images or whatever over http and dynamic data over websockets all in
 *	one place; they're all handled in the user callback.
 */
LWS_VISIBLE LWS_EXTERN struct lws_context *
lws_create_context(const struct lws_context_creation_info *info);


/**
 * lws_context_destroy() - Destroy the websocket context
 * \param context:	Websocket context
 *
 *	This function closes any active connections and then frees the
 *	context.  After calling this, any further use of the context is
 *	undefined.
 *
 *	That includes apis documented as threadsafe from other threads, eg,
 *	lws_cancel_service() or lws_smd_msg_send(): those threads must have
 *	stopped using the context, eg, been joined, before this is called.
 */
LWS_VISIBLE LWS_EXTERN void
lws_context_destroy(struct lws_context *context);

/**
 * lws_tls_cleanup_process() - cleanup process-wide TLS allocations
 *
 *	This function can be called after the last context is destroyed to
 *	cleanup process-wide TLS allocations. For example, for OpenSSL it
 *	may call OPENSSL_cleanup() if supported.
 *	You should only call this if you are absolutely sure you will not
 *	reinitialize libwebsockets or the TLS library in this process.
 */
LWS_VISIBLE LWS_EXTERN void
lws_tls_cleanup_process(void);

typedef int (*lws_reload_func)(void);

/**
 * lws_context_deprecate() - Deprecate the websocket context
 *
 * \param context:	Websocket context
 * \param cb: Callback notified when old context listen sockets are closed
 *
 *	This function is used on an existing context before superceding it
 *	with a new context.
 *
 *	It closes any listen sockets in the context, so new connections are
 *	not possible.
 *
 *	And it marks the context to be deleted when the number of active
 *	connections into it falls to zero.
 *
 *	This is aimed at allowing seamless configuration reloads.
 *
 *	The callback cb will be called after the listen sockets are actually
 *	closed and may be reopened.  In the callback the new context should be
 *	configured and created.  (With libuv, socket close happens async after
 *	more loop events).
 */
LWS_VISIBLE LWS_EXTERN void
lws_context_deprecate(struct lws_context *context, lws_reload_func cb);

LWS_VISIBLE LWS_EXTERN int
lws_context_is_deprecated(struct lws_context *context);

/**
 * lws_set_proxy() - Setups proxy to lws_context.
 * \param vhost:	pointer to struct lws_vhost you want set proxy for
 * \param proxy: pointer to c string containing proxy in format address:port
 *
 * Returns 0 if proxy string was parsed and proxy was setup.
 * Returns -1 if proxy is NULL or has incorrect format.
 *
 * This is only required if your OS does not provide the http_proxy
 * environment variable (eg, OSX)
 *
 *   IMPORTANT! You should call this function right after creation of the
 *   lws_context and before call to connect. If you call this
 *   function after connect behavior is undefined.
 *   This function will override proxy settings made on lws_context
 *   creation with genenv() call.
 */
LWS_VISIBLE LWS_EXTERN int
lws_set_proxy(struct lws_vhost *vhost, const char *proxy);

/**
 * lws_set_socks() - Setup socks to lws_context.
 * \param vhost:	pointer to struct lws_vhost you want set socks for
 * \param socks: pointer to c string containing socks in format address:port
 *
 * Returns 0 if socks string was parsed and socks was setup.
 * Returns -1 if socks is NULL or has incorrect format.
 *
 * This is only required if your OS does not provide the socks_proxy
 * environment variable (eg, OSX)
 *
 *   IMPORTANT! You should call this function right after creation of the
 *   lws_context and before call to connect. If you call this
 *   function after connect behavior is undefined.
 *   This function will override proxy settings made on lws_context
 *   creation with genenv() call.
 */
LWS_VISIBLE LWS_EXTERN int
lws_set_socks(struct lws_vhost *vhost, const char *socks);

struct lws_vhost;

/**
 * lws_create_vhost() - Create a vhost (virtual server context)
 * \param context:	pointer to result of lws_create_context()
 * \param info:		pointer to struct with parameters
 *
 * This function creates a virtual server (vhost) using the vhost-related
 * members of the info struct.  You can create many vhosts inside one context
 * if you created the context with the option LWS_SERVER_OPTION_EXPLICIT_VHOSTS
 */
LWS_VISIBLE LWS_EXTERN struct lws_vhost *
lws_create_vhost(struct lws_context *context,
		 const struct lws_context_creation_info *info);

/**
 * lws_vhost_destroy() - Destroy a vhost (virtual server context)
 *
 * \param vh:		pointer to result of lws_create_vhost()
 *
 * This function destroys a vhost.  Normally, if you just want to exit,
 * then lws_destroy_context() will take care of everything.  If you want
 * to destroy an individual vhost and all connections and allocations, you
 * can do it with this.
 *
 * If the vhost has a listen sockets shared by other vhosts, it will be given
 * to one of the vhosts sharing it rather than closed.
 *
 * The vhost close is staged according to the needs of the event loop, and if
 * there are multiple service threads.  At the point the vhost itself if
 * about to be freed, if you provided a finalize callback and optional arg at
 * vhost creation time, it will be called just before the vhost is freed.
 */
LWS_VISIBLE LWS_EXTERN void
lws_vhost_destroy(struct lws_vhost *vh);

/**
 * struct lws_lejp_conf_defs - carrier for install-wide JSON conf defines
 *
 * Zero the struct to initialize it, pass it to
 * lwsws_get_config_globals_defs() and then to lwsws_get_config_vhosts_defs(),
 * and destroy it with lwsac_free(&defs->ac) once all the config files have
 * been walked.  Defines created in the "global" section of files walked by
 * lwsws_get_config_globals_defs() accumulate here, and stay visible (but
 * cannot be added to) in all files walked by lwsws_get_config_vhosts_defs().
 */
struct lws_lejp_conf_defs {
	struct lwsac		*ac;
	lws_dll2_owner_t	owner;
};

/**
 * lwsws_get_config_globals() - Parse a JSON server config file
 * \param info:		pointer to struct with parameters
 * \param d:		filepath of the config file
 * \param config_strings: storage for the config strings extracted from JSON,
 * 			  the pointer is incremented as strings are stored
 * \param len:		pointer to the remaining length left in config_strings
 *			  the value is decremented as strings are stored
 *
 * This function prepares a n lws_context_creation_info struct with global
 * settings from a file d.
 *
 * If the config strings arena is too small for the parsed content, the
 * parse fails and nonzero is returned.
 *
 * The JSON is preprocessed for scoped substitution defines: pairs whose
 * name starts with '=' define a symbol scoped to the object they appear in
 * (visible until the object closes, ie, defines at the root of the file
 * apply for the rest of that file), and ${NAME} sequences in string values
 * are expanded from the visible defines before the values are used.  It is
 * a parse error to reference an undefined symbol, to use an invalid define
 * name, or to give a define a non-string value.
 *
 * This variant parses with a fresh set of defines.  Use
 * lwsws_get_config_globals_defs() if you want root defines to stay visible
 * when the vhosts config is parsed later.
 *
 * Requires CMake option LWS_WITH_LEJP_CONF to have been enabled
 */
LWS_VISIBLE LWS_EXTERN int
lwsws_get_config_globals(struct lws_context_creation_info *info, const char *d,
			 char **config_strings, int *len);

/**
 * lwsws_get_config_globals_defs() - Parse a JSON server config file
 * \param defs:		caller's install-wide defines container, zeroed to
 * 			initialize; defines created in the "global" section of
 * 			the walked files accumulate into it
 * \param info:		pointer to struct with parameters
 * \param d:		filepath of the config file
 * \param config_strings: storage for the config strings extracted from JSON,
 * 			  the pointer is incremented as strings are stored
 * \param len:		pointer to the remaining length left in config_strings
 *			  the value is decremented as strings are stored
 *
 * Behaves as lwsws_get_config_globals(), except that defines created in the
 * "global" section of the walked files accumulate into \p defs, so they are
 * visible in later walked files, and can be made visible to a later
 * vhosts config walk by passing the same \p defs to
 * lwsws_get_config_vhosts_defs().  Destroy \p defs with lwsac_free(&defs->ac)
 * after the last config walk that uses it.
 *
 * Requires CMake option LWS_WITH_LEJP_CONF to have been enabled
 */
LWS_VISIBLE LWS_EXTERN int
lwsws_get_config_globals_defs(struct lws_lejp_conf_defs *defs,
			      struct lws_context_creation_info *info,
			      const char *d, char **config_strings, int *len);

/**
 * lwsws_get_config_vhosts() - Create vhosts from a JSON server config file
 * \param context:	pointer to result of lws_create_context()
 * \param info:		pointer to struct with parameters
 * \param d:		filepath of the config file
 * \param config_strings: storage for the config strings extracted from JSON,
 * 			  the pointer is incremented as strings are stored
 * \param len:		pointer to the remaining length left in config_strings
 *			  the value is decremented as strings are stored
 *
 * This function creates vhosts into a context according to the settings in
 *JSON files found in directory d.
 *
 * If the config strings arena is too small for the parsed content, the
 * parse fails and nonzero is returned.
 *
 * The JSON is preprocessed for scoped substitution defines as described at
 * lwsws_get_config_globals().
 *
 * This variant parses each file with a fresh set of defines.  Use
 * lwsws_get_config_vhosts_defs() with the same \p defs container filled by
 * lwsws_get_config_globals_defs() to have the globals config defines stay
 * visible in the vhost files.
 *
 * Requires CMake option LWS_WITH_LEJP_CONF to have been enabled
 */
LWS_VISIBLE LWS_EXTERN int
lwsws_get_config_vhosts(struct lws_context *context,
			struct lws_context_creation_info *info, const char *d,
			char **config_strings, int *len);

/**
 * lwsws_get_config_vhosts_defs() - Create vhosts from a JSON server config
 * file, with install-wide defines
 * \param defs:		caller's install-wide defines container previously
 * 			filled by lwsws_get_config_globals_defs(); the defines
 * 			in it are visible (read-only) in every walked file
 * \param context:	pointer to result of lws_create_context()
 * \param info:		pointer to struct with parameters
 * \param d:		filepath of the config file
 * \param config_strings: storage for the config strings extracted from JSON,
 * 			  the pointer is incremented as strings are stored
 * \param len:		pointer to the remaining length left in config_strings
 *			  the value is decremented as strings are stored
 *
 * Behaves as lwsws_get_config_vhosts(), except that the defines in \p defs
 * are visible in every walked file, where file-local defines may shadow
 * them.  Defines created in the walked files themselves remain scoped to
 * the file they were created in.  Destroy \p defs with lwsac_free(&defs->ac)
 * after this returns, when no further config walk will use it.
 *
 * Requires CMake option LWS_WITH_LEJP_CONF to have been enabled
 */
LWS_VISIBLE LWS_EXTERN int
lwsws_get_config_vhosts_defs(struct lws_lejp_conf_defs *defs,
			     struct lws_context *context,
			     struct lws_context_creation_info *info,
			     const char *d, char **config_strings, int *len);

/**
 * lws_get_vhost() - return the vhost a wsi belongs to
 *
 * \param wsi: which connection
 */
LWS_VISIBLE LWS_EXTERN struct lws_vhost *
lws_get_vhost(struct lws *wsi);

/**
 * lws_get_vhost_name() - returns the name of a vhost
 *
 * \param vhost: which vhost
 */
LWS_VISIBLE LWS_EXTERN const char *
lws_get_vhost_name(struct lws_vhost *vhost);

/**
 * lws_get_vhost_by_name() - returns the vhost with the requested name, or NULL
 *
 * \param context: the lws_context to look in
 * \param name: vhost name we are looking for
 *
 * Returns NULL, or the vhost with the name \p name
 */
LWS_VISIBLE LWS_EXTERN struct lws_vhost *
lws_get_vhost_by_name(struct lws_context *context, const char *name);

/**
 * lws_select_vhost_sni() - vhost for a TLS SNI name, or NULL to refuse him
 *
 * \param lv: the vhost that accepted the connection
 * \param servername: the SNI name the peer sent, NUL-terminated
 *
 * The candidates are only the vhosts served by the listener the connection
 * arrived on, ie, \p lv and the vhosts sharing its listen socket: the same
 * port *and* interface.  A vhost on the same port but another interface is
 * never selected, since its interface may be all that restricts who can
 * reach it.
 *
 * Returns the candidate whose name matches \p servername exactly, or failing
 * that the one that a *.name wildcard match resolves to, or failing that the
 * one marked LWS_SERVER_OPTION_SNI_FALLBACK, if any, or failing that the only
 * candidate, if there is just the one.
 *
 * Returns NULL if the name matches no vhost on the listener and no fallback
 * vhost was nominated there.  In that case the caller must refuse the connection
 * with a fatal unrecognized_name alert: continuing on an arbitrary vhost
 * would let the peer choose which certificate he is shown, and which client
 * certificate policy he meets, by naming something that does not exist.
 *
 * This is only for the TLS SNI decision.  Selecting a vhost from a Host:
 * header after the connection is up is a different question with a different
 * answer, since a server with a single vhost is reached by IP address all the
 * time.
 */
LWS_VISIBLE LWS_EXTERN struct lws_vhost *
lws_select_vhost_sni(struct lws_vhost *lv, const char *servername);

/**
 * lws_get_vhost_port() - returns the port a vhost listens on, or -1
 *
 * \param vhost: which vhost
 */
LWS_VISIBLE LWS_EXTERN int
lws_get_vhost_port(struct lws_vhost *vhost);

/**
 * lws_get_vhost_user() - returns the user pointer for the vhost
 *
 * \param vhost: which vhost
 */
LWS_VISIBLE LWS_EXTERN void *
lws_get_vhost_user(struct lws_vhost *vhost);

/**
 * lws_get_vhost_iface() - returns the binding for the vhost listen socket
 *
 * \param vhost: which vhost
 */
LWS_VISIBLE LWS_EXTERN const char *
lws_get_vhost_iface(struct lws_vhost *vhost);

/**
 * lws_vhost_user() - get the user data associated with the vhost
 * \param vhost: Websocket vhost
 *
 * This returns the optional user pointer that can be attached to
 * a vhost when it was created.  Lws never dereferences this pointer, it only
 * sets it when the vhost is created, and returns it using this api.
 */
LWS_VISIBLE LWS_EXTERN void *
lws_vhost_user(struct lws_vhost *vhost);

/**
 * lws_context_user() - get the user data associated with the context
 * \param context: Websocket context
 *
 * This returns the optional user allocation that can be attached to
 * the context the sockets live in at context_create time.  It's a way
 * to let all sockets serviced in the same context share data without
 * using globals statics in the user code.
 */
LWS_VISIBLE LWS_EXTERN void *
lws_context_user(struct lws_context *context);

LWS_VISIBLE LWS_EXTERN const char *
lws_vh_tag(struct lws_vhost *vh);

/**
 * lws_context_info_defaults() - zero and prepare a context creation info
 *
 * \param info: the creation info struct to initialize
 * \param sspol: the Secure Streams JSON policy to use, or NULL
 *
 * Zeroes \p info and sets defaults suited to a small client: no listen port,
 * LWS_SERVER_OPTION_EXPLICIT_VHOSTS, LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT,
 * the policy (when Secure Streams are built) and the small fd lookup scheme
 * with fd_limit_per_thread = LWS_FD_LIMIT_PER_THREAD_MIN + 6.
 *
 * That fds table, which also sizes the http header pool, is plenty for a
 * client with a few connections, but a server started from these defaults
 * stops accepting on all of its listeners once the table is full, until
 * something closes: a handful of idle connections is enough.  After calling
 * this, set info->fd_limit_per_thread to LWS_FD_LIMIT_PER_THREAD_MIN plus
 * the number of connections you mean to have open, or to 0 to size the
 * tables to the process fd limit, which is what a server wants.
 */
LWS_VISIBLE LWS_EXTERN void
_lws_context_info_defaults(struct lws_context_creation_info *info,
			   const char *sspol);

/**
 * lws_default_loop_exit() - ask lws_context_default_loop_run_destroy() to end
 *
 * \param cx: the lws context
 *
 * Safe to call from a signal handler or from any lws callback, and the
 * recommended way for an app that owns its service loop to stop: lws_service()
 * returns -1 afterwards, so the app leaves its loop and calls
 * lws_context_destroy().  On the default poll loop nothing else happens until
 * then.  On an event library's internal loop (eg, LWS_SERVER_OPTION_LIBUV
 * without a foreign loop) it starts the context destroy from inside the
 * service, which winds the loop down so that lws_service() returns -1, and
 * the app's lws_context_destroy() finalizes it.  lws_context_default_loop_run_destroy()
 * is that loop and final call in one helper.
 *
 * When lws is a guest on a foreign loop there is no lws loop to leave: the
 * off-ramp there is lws_context_destroy(), which detaches from the loop
 * asynchronously and clears info.pcontext when lws has gone, while the loop
 * itself carries on.
 */
LWS_VISIBLE LWS_EXTERN void
lws_default_loop_exit(struct lws_context *cx);

LWS_VISIBLE LWS_EXTERN void
lws_context_default_loop_run_destroy(struct lws_context *cx);

LWS_VISIBLE LWS_EXTERN int
lws_cmdline_passfail(int argc, const char **argv, int actual);

/**
 * lws_systemd_inherited_fd() - prepare vhost creation info for systemd exported fd if any
 *
 * \param index: 0+ index of exported fd
 * \param info: info struct to be prepared with related info, if any
 *
 * Returns 0 and points info to the related fd, aligning the other information
 * to the type of fd and port it is bound to, or returns nonzero if no such
 * inherited fd.
 */
LWS_VISIBLE LWS_EXTERN int
lws_systemd_inherited_fd(unsigned int index,
			 struct lws_context_creation_info *info);

/**
 * lws_context_is_being_destroyed() - find out if context is being destroyed
 *
 * \param context: the struct lws_context pointer
 *
 * Returns nonzero if the context has had lws_context_destroy() called on it...
 * when using event library loops the destroy process can be asynchronous.  In
 * the special case of libuv foreign loops, the failure to create the context
 * may have to do work on the foreign loop to reverse the partial creation,
 * meaning a failed context create cannot unpick what it did and return NULL.
 *
 * In that condition, a valid context that is already started the destroy
 * process is returned, and this test api will return nonzero as a way to
 * find out the create is in the middle of failing.
 */
LWS_VISIBLE LWS_EXTERN int
lws_context_is_being_destroyed(struct lws_context *context);

/*! \defgroup vhost-mounts Vhost mounts and options
 * \ingroup context-and-vhost-creation
 *
 * ##Vhost mounts and options
 */
///@{
/** struct lws_protocol_vhost_options - linked list of per-vhost protocol
 * 					name=value options
 *
 * This provides a general way to attach a linked-list of name=value pairs,
 * which can also have an optional child link-list using the options member.
 */
struct lws_protocol_vhost_options {
	const struct lws_protocol_vhost_options *next; /**< linked list */
	const struct lws_protocol_vhost_options *options; /**< child linked-list of more options for this node */
	const char *name; /**< name of name=value pair */
	const char *value; /**< value of name=value pair */
};

/** enum lws_mount_protocols
 * This specifies the mount protocol for a mountpoint, whether it is to be
 * served from a filesystem, or it is a cgi etc.
 */
enum lws_mount_protocols {
	LWSMPRO_HTTP		= 0, /**< http reverse proxy */
	LWSMPRO_HTTPS		= 1, /**< https reverse proxy */
	LWSMPRO_FILE		= 2, /**< serve from filesystem directory */
	LWSMPRO_CGI		= 3, /**< pass to CGI to handle */
	LWSMPRO_REDIR_HTTP	= 4, /**< redirect to http:// url */
	LWSMPRO_REDIR_HTTPS	= 5, /**< redirect to https:// url */
	LWSMPRO_CALLBACK	= 6, /**< handle by named protocol's callback */
	LWSMPRO_NO_MOUNT        = 7, /**< matches fall back to no match processing */
	LWSMPRO_CONNECT		= 8, /**< an h1 CONNECT to the authority
				      * "host:port" in .mountpoint becomes a
				      * raw connection bound to the protocol
				      * named in .origin (or .protocol) */
};

/** enum lws_authentication_mode
 * This specifies the authentication mode of the mount. The basic_auth_login_file mount parameter
 * is ignored unless LWSAUTHM_DEFAULT is set.
 */
enum lws_authentication_mode {
	LWSAUTHM_DEFAULT = 0, /**< default authenticate only if basic_auth_login_file is provided */
	LWSAUTHM_BASIC_AUTH_CALLBACK = 1 << 28, /**< Basic auth with a custom verifier */
	LWSAUTHM_DIGEST_AUTH = 2 << 28
	/**< Digest auth (RFC 7616) against the htdigest format file named in
	 * basic_auth_login_file: lines of user:realm:HA1, HA1 being the hex
	 * MD5 or SHA-256 of "user:realm:password".  Needs both
	 * LWS_WITH_HTTP_BASIC_AUTH and LWS_WITH_HTTP_DIGEST_AUTH, otherwise
	 * the vhost is refused. */
};

/** The authentication mode is stored in the top 4 bits of lws_http_mount.auth_mask */
#define AUTH_MODE_MASK 0xF0000000

/** struct lws_http_mount
 *
 * arguments for mounting something in a vhost's url namespace
 */
struct lws_http_mount {
	const struct lws_http_mount *mount_next;
	/**< pointer to next struct lws_http_mount */
	const char *mountpoint;
	/**< mountpoint in http pathspace, eg, "/" */
	const char *origin;
	/**< path to be mounted, eg, "/var/www/warmcat.com" */
	const char *def;
	/**< default target, eg, "index.html" */
	const char *protocol;
	/**<"protocol-name" to handle mount */

	const struct lws_protocol_vhost_options *cgienv;
	/**< optional linked-list of cgi options.  These are created
	 * as environment variables for the cgi process
	 */
	const struct lws_protocol_vhost_options *extra_mimetypes;
	/**< optional linked-list of mimetype mappings */
	const struct lws_protocol_vhost_options *interpret;
	/**< optional linked-list of files to be interpreted */

	int cgi_timeout;
	/**< seconds cgi is allowed to live, if cgi://mount type */
	int cache_max_age;
	/**< max-age for reuse of client cache of files, seconds */
	unsigned int auth_mask;
	/**< bits set here must be set for authorized client session.  Other than
	 * the LWSAUTHM_ mode, only on a LWSMPRO_CALLBACK mount: its protocol is
	 * asked LWS_CALLBACK_CHECK_ACCESS_RIGHTS, for http and for ws upgrades
	 * to paths in the mount.  Otherwise the vhost is refused. */

	unsigned int cache_reusable:1; /**< set if client cache may reuse this */
	unsigned int cache_revalidate:1; /**< set if client cache should revalidate on use */
	unsigned int cache_intermediaries:1; /**< set if intermediaries are allowed to cache */
	unsigned int cache_no:1; /**< set if client should check cache always*/
	unsigned int exact_match:1; /**< set if mountpoint must match exactly */
	unsigned int append_path:1; /**< set if we should append the rest of the path during a redirect */
	unsigned int no_ws_upgrades:1; /**< set to ignore this mount for ws upgrades
					* (Upgrade: websocket), not for h2c.  The
					* mount around it serves them, but they
					* still meet this mount's gates too */

	unsigned char origin_protocol; /**< one of enum lws_mount_protocols */
	unsigned char mountpoint_len; /**< length of mountpoint string */

	const char *basic_auth_login_file;
	/**<NULL, or filepath to check logins against: user:password lines for
	 * basic auth (LWSAUTHM_DEFAULT), or the htdigest file for digest auth
	 * (LWSAUTHM_DIGEST_AUTH) */

	const char *cgi_chroot_path;
	/**< NULL, or chroot patch for child cgi process */

	const char *cgi_wd;
	/**< working directory to cd to after fork of a cgi process,
	 * NULL defaults to /tmp
	 */

	const struct lws_protocol_vhost_options *headers;
		/**< NULL, or pointer to optional linked list of
		 * canned headers that are added to server responses.
		 * If given, these override the headers given at
		 * the vhost and are used instead of those when
		 * the mountpoint matches.  This allows to control,
		 * eg, CSP on a per-mount basis.
		 */
	unsigned int keepalive_timeout;
		/**< 0 or seconds http stream should stay alive while
		 * idle.  0 means use the vhost value for keepalive_timeout.
		 */
	const char *interceptor_path;
	/**< NULL, or an alternative mount path to divert the connection to
	 * if the protocol on that mount says we are not authorized.  It must
	 * be exactly the mountpoint of a callback mount on the vhost, whose
	 * protocol is on the vhost, and a chain of them must not loop or be
	 * more than 8 deep, else the vhost is refused.
	 */

	uint64_t max_http_body_size;
	/**< 0 for default (100MB), or the desired max HTTP body size */

	const char *basic_auth_realm;
	/**< NULL for "lwsws", or the realm the mount's Basic or Digest
	 * challenge names, up to 64 printable characters other than " and \.
	 * For digest auth it selects the htdigest file's lines, so it must be
	 * the realm they were made with, and can't have a colon. */

	/* Add new things just above here ---^
	 * This is part of the ABI, don't needlessly break compatibility
	 */
};

/**
 * lws_vhost_set_mounts() - replace the vhost's mounts
 *
 * \param v: the vhost
 * \param mounts: the new list of mounts
 *
 * Returns 0, or nonzero, leaving the vhost's mounts as they were, if the new
 * mounts have gates that would not be enforced as they say, as
 * lws_create_vhost() refuses them (eg, an interceptor_path that is no mount's
 * mountpoint, or basic auth in a build without it).
 */
LWS_VISIBLE LWS_EXTERN int
lws_vhost_set_mounts(struct lws_vhost *v, const struct lws_http_mount *mounts);

///@}
///@}
