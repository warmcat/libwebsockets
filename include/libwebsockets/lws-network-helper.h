/*
 * libwebsockets - small server side websockets and web server implementation
 *
 * Copyright (C) 2010 - 2023 Andy Green <andy@warmcat.com>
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

/** \defgroup net Network related helper APIs
 * ##Network related helper APIs
 *
 * These wrap miscellaneous useful network-related functions
 */
/**
 * lws_routing_table_get() - the context's routing table, unlocked
 *
 * \param cx: the lws context
 *
 * Returns the list of lws_route_t the context keeps.  It is changed by the
 * context's netlink connection, on a service thread, so with more than one
 * service thread it may change while another walks it: use
 * lws_routing_table_foreach() to look at it.  This is for a context with one
 * service thread, called on it, or for tests to set up the table.
 */
LWS_VISIBLE LWS_EXTERN struct lws_dll2_owner *
lws_routing_table_get(struct lws_context *cx);

#if defined(LWS_WITH_NETLINK)
/**
 * lws_netlink_inject() - act on route messages as if netlink sent them
 *
 * \param cx: the lws context
 * \param buf: one or more netlink messages, eg, RTM_NEWROUTE
 * \param len: how many bytes are at buf
 *
 * The context keeps its routing table from the route messages the kernel
 * sends it over netlink.  This acts on the messages at buf as if they had come
 * from the kernel, updating the table, and closing connections it finds no
 * longer routable.  Call it from the context's service thread.
 *
 * Only needed for testing.  Returns 0 if it acted on them, or nonzero if they
 * could not be taken.
 */
LWS_VISIBLE LWS_EXTERN int
lws_netlink_inject(struct lws_context *cx, const void *buf, size_t len);
#endif

///@{

#if defined(LWS_ESP_PLATFORM)
#include <lwip/sockets.h>
#endif

/* cope with large amounts of route information */
typedef uint16_t lws_route_uidx_t;

typedef struct lws_dns_score {
	uint8_t precedence;
	uint8_t label;
} lws_dns_score_t;

/*
 * This represents an entry in the system routing table
 */

typedef struct lws_route {
	lws_dll2_t		list;

	lws_sockaddr46		src; /* lws_dns_sort_t: the source route's src */
	lws_sockaddr46		dest;
	lws_sockaddr46		gateway;

	lws_dns_score_t		score; /* when used as lws_dns_sort_t */

	int			if_idx;
	int			priority;
	int			ifa_flags; /* if source_ads */
	uint32_t		table; /* routing table id, eg, RT_TABLE_MAIN */

	lws_route_uidx_t	uidx; /* unique index for this route */

	uint8_t			proto;
	uint8_t			dest_len;
	uint8_t			src_len;
	uint8_t			scope; /* if source_ads */
	uint8_t			af; /* if source_ads */

	uint8_t			source_ads:1;
	uint8_t			has_source:1; /* lws_dns_sort_t: src is set */
} lws_route_t;

typedef int (*lws_routing_table_foreach_cb_t)(const lws_route_t *rou,
					      void *user);

/**
 * lws_routing_table_foreach() - call back with each route the context knows
 *
 * \param cx: the lws context
 * \param user: passed to cb
 * \param cb: called with each route, returns nonzero to stop
 *
 * May be called from any thread.  The table is locked while cb is called, so
 * the routes stay as they are until it returns: cb must copy out what it wants
 * of them, and not block or call back into lws.  Returns 1 if cb stopped the
 * walk, else 0.
 */
LWS_VISIBLE LWS_EXTERN int
lws_routing_table_foreach(struct lws_context *cx, void *user,
			  lws_routing_table_foreach_cb_t cb);

/*
 * We reuse the route object as the dns sort granule, so there's only one
 * struct needs to know all the gnarly ipv6 details
 */

typedef lws_route_t lws_dns_sort_t;

/**
 * lws_canonical_hostname() - returns this host's hostname
 *
 * This is typically used by client code to fill in the host parameter
 * when making a client connection.  You can only call it after the context
 * has been created.
 *
 * \param context:	Websocket context
 */
LWS_VISIBLE LWS_EXTERN const char * LWS_WARN_UNUSED_RESULT
lws_canonical_hostname(struct lws_context *context);

/**
 * lws_get_peer_addresses() - Get client address information
 * \param wsi:	Local struct lws associated with
 * \param fd:		Connection socket descriptor
 * \param name:	Buffer to take client address name
 * \param name_len:	Length of client address name buffer
 * \param rip:	Buffer to take client address IP dotted quad
 * \param rip_len:	Length of client address IP buffer
 *
 *	This function fills in name and rip with the name and IP of
 *	the client connected with socket descriptor fd.  Names may be
 *	truncated if there is not enough room.  If either cannot be
 *	determined, they will be returned as valid zero-length strings.
 *
 *	While a client is still connecting on fd, it is the address it is
 *	trying, as lws_get_peer_simple() reports: with several attempts
 *	racing, the one started last.
 *
 *	A peer that is not yet known, as lws_get_peer_simple() describes,
 *	gives zero-length strings, and nonzero is returned.
 */
LWS_VISIBLE LWS_EXTERN int LWS_WARN_UNUSED_RESULT
lws_get_peer_addresses(struct lws *wsi, lws_sockfd_type fd, char *name,
		       int name_len, char *rip, int rip_len);

/**
 * lws_get_peer_simple() - Get client address information without RDNS
 *
 * \param wsi:	Local struct lws associated with
 * \param name:	Buffer to take client address name
 * \param namelen:	Length of client address name buffer
 *
 * This provides a 123.123.123.123 type IP address in name from the
 * peer that has connected to wsi.  Returns name, or NULL with name empty if
 * wsi has no connection, or its peer is not yet known.
 *
 * The peer of a connection that came to us is not yet known until something
 * proved its address (lws_peer_effective() is at least
 * LWS_PEER_CRED_VOUCHED): until then, it is only where datagrams that anyone
 * could have written say they are from.  Eg, a QUIC server connection's peer
 * is not yet known until QUIC validated the client's address, and requests
 * in 0-RTT early data (LWS_SERVER_OPTION_ALLOW_EARLY_DATA) come before that.
 * Whatever matches the address against an allow list, binds something to
 * it or counts it must treat NULL as not knowing who the peer is, never as
 * some address.
 *
 * While a client is still connecting, it is the address it is trying, as
 * told to LWS_CALLBACK_CONNECTING for each address in turn.  With several
 * attempts racing, it is the one started last.
 */
LWS_VISIBLE LWS_EXTERN const char *
lws_get_peer_simple(struct lws *wsi, char *name, size_t namelen);

LWS_VISIBLE LWS_EXTERN const char *
lws_get_peer_simple_fd(lws_sockfd_type fd, char *name, size_t namelen);

#define LWS_ITOSA_USABLE	0
#define LWS_ITOSA_NOT_EXIST	-1
#define LWS_ITOSA_NOT_USABLE	-2
#define LWS_ITOSA_BUSY		-3 /* only returned by lws_socket_bind() on
					EADDRINUSE */

/**
 * lws_interface_to_sa() - Convert interface name or IP to sockaddr struct
 *
 * \param ipv6:		Allow IPV6 addresses
 * \param ifname:	Interface name or IP
 * \param addr:		struct sockaddr_in * to be written
 * \param addrlen:	Length of addr
 *
 * This converts a textual network interface name to a sockaddr usable by
 * other network functions.
 *
 * If the network interface doesn't exist, it will return LWS_ITOSA_NOT_EXIST.
 *
 * If the network interface is not usable, eg ethernet cable is removed, it
 * may logically exist but not have any IP address.  As such it will return
 * LWS_ITOSA_NOT_USABLE.
 *
 * If the network interface exists and is usable, it will return
 * LWS_ITOSA_USABLE, and only then has \p addr been written.
 *
 * If the interfaces can't be listed (eg, the process is out of fds), a
 * numeric address is still converted, but an interface name reads as
 * LWS_ITOSA_NOT_EXIST, since it may be there when asked again later.
 *
 * On FreeRTOS, interface names are lwIP's, eg "st1" or "ap2" (as
 * netif_find() takes them).  OP-TEE has no interfaces to look up, so it
 * always returns LWS_ITOSA_NOT_EXIST, and a vhost iface there fails.
 */
LWS_VISIBLE LWS_EXTERN int
lws_interface_to_sa(int ipv6, const char *ifname, struct sockaddr_in *addr,
		    size_t addrlen);

/**
 * lws_sa46_compare_ads() - checks if two sa46 have the same address
 *
 * \param sa46a: first
 * \param sa46b: second
 *
 * Returns 0 if the address family is INET or INET6 and the address is the same,
 * or if the AF is the same but not INET or INET6, otherwise nonzero.
 */
LWS_VISIBLE LWS_EXTERN int
lws_sa46_compare_ads(const lws_sockaddr46 *sa46a, const lws_sockaddr46 *sa46b);

/**
 * lws_sa46_compare_sin6_addr() - compare two sin6_addr objects safely
 *
 * \param a: first
 * \param b: second
 *
 * Returns 0 if equal, else non-zero.  Operates directly on the s6_addr
 * array to avoid static analysis warnings about padding in the struct.
 */
#if defined(LWS_WITH_IPV6)
#define lws_sa46_compare_sin6_addr(a, b) memcmp((a)->s6_addr, (b)->s6_addr, 16)
#endif

/**
 * lws_sa46_on_net() - checks if an sa46 is on the subnet represented by another
 *
 * \param sa46a: first
 * \param sa46_net: network
 * \param net_len: length of network non-mask
 *
 * Returns 0 if sa46a belongs on network sa46_net/net_len
 *
 * If there is an ipv4 / v6 mismatch between the ip and the net, the ipv4
 * address is promoted to ::ffff:x.x.x.x before the comparison.
 */
LWS_VISIBLE LWS_EXTERN int
lws_sa46_on_net(const lws_sockaddr46 *sa46a, const lws_sockaddr46 *sa46_net,
			int net_len);

/**
 * lws_sa46_scope_t - how far an address reaches, narrowest first
 *
 * The values are ordered, so a scope can be compared with another: a scope
 * less than another's is narrower.
 */
typedef enum {
	LWS_SA46_SCOPE_UNUSABLE,
	/**< never a unicast peer's: unspecified, multicast, broadcast,
	 * reserved, discard, or not IPv4 / IPv6 at all */
	LWS_SA46_SCOPE_DOCUMENTATION,
	/**< reserved for examples and documentation, so never a real peer's
	 * either, but unrouted stand-ins for public hosts in tests:
	 * 192.0.2/24, 198.51.100/24, 203.0.113/24, 2001:db8::/32, 3fff::/20 */
	LWS_SA46_SCOPE_LOOPBACK,
	/**< this host: 127/8, ::1 */
	LWS_SA46_SCOPE_LINK_LOCAL,
	/**< this link: 169.254/16, fe80::/10 */
	LWS_SA46_SCOPE_PRIVATE,
	/**< a private network: RFC 1918, RFC 6598 shared (CGNAT) space,
	 * benchmarking (198.18/15, 2001:2::/48), ULA fc00::/7, deprecated
	 * site-local fec0::/10, local-use NAT64 64:ff9b:1::/48 */
	LWS_SA46_SCOPE_GLOBAL,
	/**< anything else that the IANA special-purpose registries leave as
	 * global unicast */
} lws_sa46_scope_t;

/**
 * lws_sa46_scope() - how far an address reaches
 *
 * \param sa46: the address, AF_INET or AF_INET6
 *
 * Classifies the address by the IANA IPv4 and IPv6 special-purpose address
 * registries.  An IPv6 address that carries an IPv4 one, IPv4-mapped
 * (::ffff:0:0/96), NAT64 (64:ff9b::/96) or 6to4 (2002::/16), has the scope
 * of the IPv4 address it carries, since that is where it leads.  IPv6 outside
 * 2000::/3 and the ranges above is not assigned for unicast, and is unusable.
 *
 * Use it before sending anything to an address somebody else chose, eg, a
 * peer's ICE candidate or a server's preferred_address: a global peer has no
 * business directing us at our own host or network.
 */
LWS_VISIBLE LWS_EXTERN lws_sa46_scope_t
lws_sa46_scope(const lws_sockaddr46 *sa46);

/*
 * lws_parse_numeric_address() - converts numeric ipv4 or ipv6 to byte address
 *
 * \param ads: the numeric ipv4 or ipv6 address string
 * \param result: result array
 * \param max_len: max length of result array
 *
 * Converts a 1.2.3.4 or 2001:abcd:123:: or ::ffff:1.2.3.4 formatted numeric
 * address into an array of network ordered byte address elements.
 *
 * The parse is as strict as inet_pton(): the string must contain nothing but
 * the address, and an ipv4 octet may not have a leading zero, since libc's
 * resolver reads one as octal (to it "012.0.0.1" is 10.0.0.1).
 *
 * Returns < 0 on error, else length of result set, either 4 or 16 for ipv4 /
 * ipv6.
 */
LWS_VISIBLE LWS_EXTERN int
lws_parse_numeric_address(const char *ads, uint8_t *result, size_t max_len);

/**
 * lws_host_is_ambiguous_numeric() - a host libc would take as ipv4 but we don't
 *
 * \param host: the host name or address string
 *
 * libc's getaddrinfo() also takes a host whose last label is a number as an
 * ipv4 address, in the inet_aton() forms lws_parse_numeric_address() refuses:
 * octets with a leading zero are octal, 0x is hex, and fewer than four parts
 * are allowed ("012.0.0.1", "10.1" and "167772161" are all 10.0.0.1 to it).
 * Such a host means different things to different resolvers, so lws refuses
 * to resolve it for a client connection; a filter deciding whether a host is
 * acceptable should refuse it too.
 *
 * Returns 1 if \p host is not a strict numeric address, but its last label
 * (ignoring one trailing '.') is all decimal digits, or "0x" and hex digits;
 * else 0.
 */
LWS_VISIBLE LWS_EXTERN int
lws_host_is_ambiguous_numeric(const char *host);

/**
 * lws_host_is_localhost() - a host lws resolves to loopback itself
 *
 * \param host: the host name
 *
 * RFC 6761 6.3 reserves "localhost" and every name under it for the loopback
 * interface, and asks that queries for them are never sent to a nameserver.
 * lws resolves such a host to loopback itself, whether through libc or async
 * dns, so eg, "other.localhost" reaches a local server on every platform.
 *
 * Returns 1 if the last label of \p host (ignoring one trailing '.') is
 * "localhost", in any case, else 0.
 */
LWS_VISIBLE LWS_EXTERN int
lws_host_is_localhost(const char *host);

/*
 * lws_sa46_parse_numeric_address() - converts numeric ipv4 or ipv6 to sa46
 *
 * \param ads: the numeric ipv4 or ipv6 address string
 * \param sa46: pointer to sa46 to set
 *
 * Converts a 1.2.3.4 or 2001:abcd:123:: or ::ffff:1.2.3.4 formatted numeric
 * address into an sa46, a union of sockaddr_in or sockaddr_in6 depending on
 * what kind of address was found.  sa46->sa4.sin_fmaily will be AF_INET if
 * ipv4, or AF_INET6 if ipv6.
 *
 * Returns 0 if the sa46 was set, else < 0 on error.
 */
LWS_VISIBLE LWS_EXTERN int
lws_sa46_parse_numeric_address(const char *ads, lws_sockaddr46 *sa46);

/**
 * lws_sa46_is_ipv4_mapped() - is an AF_INET6 sa46 an IPv4-mapped address?
 *
 * \param sa46: the sa46 to test
 *
 * Returns 1 if \p sa46 is AF_INET6 and holds an IPv4-mapped IPv6 address
 * (::ffff:a.b.c.d), else 0.  Useful for deciding that an AF_INET6 socket
 * targeting this address must be dual-stack (IPV6_V6ONLY = 0) to actually
 * reach the IPv4 peer through the mapping.
 */
LWS_VISIBLE LWS_EXTERN int
lws_sa46_is_ipv4_mapped(const lws_sockaddr46 *sa46);

/*
 * Room for any key lws_sa46_host_key() / lws_get_peer_host_key() writes,
 * including the terminating NUL
 */
#define LWS_HOST_KEY_LEN	32
/* the one key every peer whose address is not IPv4 or IPv6 shares */
#define LWS_HOST_KEY_UNKNOWN	"unknown"
/*
 * the one key every peer whose address nothing proved shares, see
 * lws_get_peer_host_key()
 */
#define LWS_HOST_KEY_UNPROVEN	"unproven"

/**
 * lws_sa46_host_key() - the key a peer's host is accounted under
 *
 * \param sa46: the peer address
 * \param key: buffer for the key, at least LWS_HOST_KEY_LEN
 * \param len: size of \p key
 *
 * Per-peer admission caps, strikes and rate limits must count one host as
 * one peer.  For IPv4 that is the address, but an IPv6 host commands its
 * whole /64 (2^64 source addresses), so counting per address does not bound
 * it at all.  The key is therefore:
 *
 *  - IPv4, or IPv4-mapped IPv6: the dotted quad, eg "192.0.2.1"
 *  - other IPv6: the /64, eg "2001:db8:1:2::/64"
 *  - anything else (eg, an unset sa46): LWS_HOST_KEY_UNKNOWN, one bucket
 *    shared by every such peer, so they are counted together rather than
 *    not at all
 *
 * Keys compare equal with strcmp() exactly when the hosts are the same.
 * LWS_WITH_PEER_LIMITS (.ip_limit_wsi, .ip_limit_ah) counts hosts the same
 * way.
 *
 * Returns 0 if the key is a host's, or 1 if it is LWS_HOST_KEY_UNKNOWN.
 */
LWS_VISIBLE LWS_EXTERN int
lws_sa46_host_key(const lws_sockaddr46 *sa46, char *key, size_t len);

/**
 * lws_get_peer_host_key() - the host key of the client connected to wsi
 *
 * \param wsi: the connection
 * \param key: buffer for the key, at least LWS_HOST_KEY_LEN
 * \param len: size of \p key
 *
 * lws_sa46_host_key() of the address lws_get_peer_simple() gives, ie, the
 * client a trusted PROXY v2 proxy named where there is one.  A peer whose
 * address can't be determined or parsed gets LWS_HOST_KEY_UNKNOWN.
 *
 * But only if the address is believable, ie, the connection's effective
 * peer entry (lws_peer_effective()) is at least LWS_PEER_CRED_VOUCHED.  If
 * it is only hearsay, eg, the source of a datagram, or a QUIC connection's
 * before QUIC validated its address, anyone may have written it: it is
 * neither keyed as its own host, which would let a sender spread itself
 * over keys of its choice or spend a victim's budget, nor as unknown, but
 * as LWS_HOST_KEY_UNPROVEN, one key shared by all such peers, which a
 * caller should give a budget sized for the unproven traffic it expects.
 * Peer limits (LWS_WITH_PEER_LIMITS) make the same decision, the same way.
 *
 * Use this to key per-client admission decisions, so they all agree on who
 * the client is.
 *
 * Returns \p key.
 */
LWS_VISIBLE LWS_EXTERN const char *
lws_get_peer_host_key(struct lws *wsi, char *key, size_t len);

/*
 * The peer address stack
 *
 * Who a connection's peer is may be known at several layers, each believed
 * to a different degree: the transport's own peer (the address a TCP
 * handshake completed with, or a datagram's source), and above it a claim
 * about the real client (eg, the PROXY v2 header of a trusted front).  lws
 * keeps these as a stack per connection, top (the most specific claim)
 * first, each entry tagged with how far it can be believed.
 */

/**
 * enum lws_peer_cred - how far a peer address entry can be believed
 *
 * The levels are ordered, so they compare with >= : what we saw ourselves
 * (ROUTABLE) ranks above what an intermediary we trust tells us (VOUCHED).
 */
typedef enum lws_peer_cred {
	LWS_PEER_CRED_NONE,	/**< empty slot */
	LWS_PEER_CRED_HEARSAY,	/**< nothing proves it: a datagram's source, a
				 *   claim carried in one, an untrusted header */
	LWS_PEER_CRED_VOUCHED,	/**< an intermediary we trust says so, over a
				 *   link that is itself >= ROUTABLE: PROXY v2
				 *   from a trusted front on TCP */
	LWS_PEER_CRED_ROUTABLE,	/**< we saw it ourselves: a round trip carrying a
				 *   value it could not guess (a TCP handshake,
				 *   QUIC address validation, or a protocol's
				 *   evidence via lws_peer_raise()) */
	LWS_PEER_CRED_CRYPTO,	/**< bound to a key the peer proved: a QUIC
				 *   handshake done on a validated path */
} lws_peer_cred_t;

/**
 * enum lws_peer_kind - where a peer address entry came from
 */
typedef enum lws_peer_kind {
	LWS_PEER_KIND_SOCKET,	/**< the transport's own peer */
	LWS_PEER_KIND_LOCAL,	/**< AF_UNIX, attested by the kernel: no address */
	LWS_PEER_KIND_PROXY_V2,	/**< PROXY v2 source from a trusted TCP front */
	LWS_PEER_KIND_RELAY,	/**< PROXY v2 source in a relayed datagram */
	LWS_PEER_KIND_XFF,	/**< X-Forwarded-For or similar on a stream */
	LWS_PEER_KIND_DATAGRAM,	/**< the last datagram's source, on a socket
				 *   with no peer of its own (eg, bound and
				 *   not connected): not who it talks to */
} lws_peer_kind_t;

/**
 * struct lws_peer_entry - one layer of who the peer is
 */
typedef struct lws_peer_entry {
	lws_sockaddr46		sa46;	/**< the address, port 0 if unknown */
	uint8_t			cred;	/**< lws_peer_cred_t */
	uint8_t			kind;	/**< lws_peer_kind_t */
} lws_peer_entry_t;

/*
 * The most entries lws_peer_walk() can give: a stream's own claim, a claim
 * about the client on the connection, and the transport's peer
 */
#define LWS_PEER_WALK_MAX	3

/**
 * lws_peer_walk() - copy out the peer address stack of a connection
 *
 * \param wsi: the connection, or a stream on it
 * \param dest: array to take the entries
 * \param max: number of entries \p dest has room for
 *
 * Copies the stack top first, so dest[0] is the most specific claim and the
 * last entry is the transport's own peer.  Given a stream (an h1
 * transaction, an h2 / h3 stream), the stack is its connection's.
 *
 * Returns the number of entries copied, at most \p max and at most
 * LWS_PEER_WALK_MAX, 0 if the connection has no peer (yet).
 */
LWS_VISIBLE LWS_EXTERN int
lws_peer_walk(struct lws *wsi, lws_peer_entry_t *dest, int max);

/**
 * lws_peer_effective() - the entry that stands for who the peer is
 *
 * \param wsi: the connection, or a stream on it
 * \param dest: the entry to fill
 *
 * The effective entry is the first one, walking from the top, that is at
 * least LWS_PEER_CRED_VOUCHED.  If none is, it is the top entry, which is
 * then only hearsay: a caller making per-client decisions must look at its
 * cred and not let it stand for a proven peer.  So a hearsay claim above a
 * believable entry is never taken as the peer's identity, and cannot move a
 * client into another client's accounting.
 *
 * lws_get_peer_simple() gives the effective entry's address for a
 * connection carrying a claim.
 *
 * Returns 0 with \p dest filled, or nonzero if there is no peer.
 */
LWS_VISIBLE LWS_EXTERN int
lws_peer_effective(struct lws *wsi, lws_peer_entry_t *dest);

/**
 * lws_peer_entries_effective() - which of some peer entries is effective
 *
 * \param e: the entries, top first, as lws_peer_walk() gives them
 * \param count: the number of entries in \p e
 *
 * The rule of lws_peer_effective(), on entries the caller has, eg a
 * connection's stack with a layer of its own on top: the first entry from
 * the top at LWS_PEER_CRED_VOUCHED or better, else the top one.
 *
 * Returns the index of the effective entry in \p e, or -1 if \p count is
 * not positive.
 */
LWS_VISIBLE LWS_EXTERN int
lws_peer_entries_effective(const lws_peer_entry_t *e, int count);

/* lws_peer_describe() flags */
#define LWS_PEER_DESC_TOKEN	(1 << 0) /* one token, no spaces, see below */
#define LWS_PEER_DESC_BARE_SINGLE (1 << 1) /* one proven entry: its address */

/*
 * Room for any description of what lws_peer_walk() can give, including the
 * terminating NUL
 */
#define LWS_PEER_DESC_LEN	224

/**
 * lws_peer_entries_describe() - format peer address entries as text
 *
 * \param e: the entries, top first, as lws_peer_walk() gives them
 * \param count: the number of entries in \p e
 * \param buf: the buffer for the text
 * \param len: the size of \p buf
 * \param flags: 0, or LWS_PEER_DESC_TOKEN and / or LWS_PEER_DESC_BARE_SINGLE
 *
 * By default, for logs, each entry is "<address>[:<port>] <kind>/<cred>",
 * joined top first with " < ", eg
 *
 *   "203.0.113.9:51234 proxy-v2/vouched < 10.0.0.2:40122 socket/routable"
 *
 * With LWS_PEER_DESC_TOKEN, for a single field of a log line, there are no
 * spaces: each entry is "<address>[:<port>]~<h|v|r|c>" (the cred's initial),
 * joined with "<", eg
 *
 *   "203.0.113.9:51234~v<10.0.0.2:40122~r"
 *
 * With LWS_PEER_DESC_BARE_SINGLE, a single entry the transport proved, at
 * LWS_PEER_CRED_ROUTABLE or better, or an AF_UNIX (LWS_PEER_KIND_LOCAL) one,
 * is just its bare address, without port, kind or cred, eg "10.0.0.2": the
 * peer is usually only the transport's, and that is what logs have always
 * shown for it.  A single entry below ROUTABLE, eg a datagram's source, is
 * still described in full, so that hearsay never looks like a proven peer in
 * a log, and so are deeper stacks, since then the other layers are exactly
 * what a log needs to show.
 *
 * An IPv6 address with a port is bracketed, eg "[2001:db8::1]:443".  An
 * AF_UNIX (LWS_PEER_KIND_LOCAL) entry's address is "unix", and an address of
 * any other family that is not IPv4 or IPv6 is "unknown", so that a token
 * never contains spaces.
 *
 * The result is always NUL-terminated if \p len is nonzero, and ends with
 * "..." if it was cut short.  A buffer of LWS_PEER_DESC_LEN is never cut
 * short.
 *
 * Returns \p buf.
 */
LWS_VISIBLE LWS_EXTERN const char *
lws_peer_entries_describe(const lws_peer_entry_t *e, int count, char *buf,
			  size_t len, int flags);

/**
 * lws_peer_describe() - format the peer address stack of a connection
 *
 * \param wsi: the connection, or a stream on it
 * \param buf: the buffer for the text
 * \param len: the size of \p buf
 * \param flags: 0, or LWS_PEER_DESC_TOKEN and / or LWS_PEER_DESC_BARE_SINGLE
 *
 * lws_peer_entries_describe() of what lws_peer_walk() gives for \p wsi; a
 * connection with no peer gives "unknown".
 *
 * The description comes only from the stack, what the connection recorded
 * when it was accepted or connected: the socket is not asked again, so it
 * is the same when the connection is being closed, after the peer reset it,
 * or (for a stream) after its connection's socket was closed.
 *
 * With LWS_PEER_DESC_BARE_SINGLE, a connection whose only entry is its
 * proven IP peer is described by its bare address, the text
 * lws_get_peer_simple() gives for it, so that a log or access log line is
 * the same as it always was in the usual case, and only grows the other
 * layers when there are some.  An AF_UNIX peer is "unix".  This is how lws
 * describes the peer in its own logs and access log.
 *
 * Returns \p buf.
 */
LWS_VISIBLE LWS_EXTERN const char *
lws_peer_describe(struct lws *wsi, char *buf, size_t len, int flags);

/**
 * lws_peer_raise() - raise the cred of an entry a protocol has evidence for
 *
 * \param wsi: the connection, or a stream on it
 * \param seen: the address the evidence came from
 * \param cred: the level the evidence supports
 *
 * A protocol can prove an address as it goes, eg an answer that echoes a
 * value we only sent to that address shows the address is really there.
 * This raises every entry on the connection's stack whose address equals
 * \p seen's (and whose port does too, unless \p seen's port is 0) to
 * \p cred.  A cred is never lowered.
 *
 * The address is the evidence, so it must be the one the evidence was seen
 * from: an entry that has since moved on to another address (eg, a raw UDP
 * socket's last datagram source) is not raised by an answer from the old
 * one.
 *
 * The raise covers only what the entry stands for now.  On a UDP socket
 * each datagram is a new observation of its source, which anyone can write,
 * so the next datagram, even from the same address and port, is hearsay
 * again; and a client connection dialling again (eg, after a redirect)
 * starts over.
 *
 * Returns 0 if an entry matched, or nonzero if none did (or \p cred is not
 * a level).
 */
LWS_VISIBLE LWS_EXTERN int
lws_peer_raise(struct lws *wsi, const lws_sockaddr46 *seen,
	       lws_peer_cred_t cred);

/**
 * lws_peer_cred_name() - the name of a cred level, eg "routable"
 *
 * \param cred: the level
 *
 * Returns a constant string, "?" for an unknown level.
 */
LWS_VISIBLE LWS_EXTERN const char *
lws_peer_cred_name(lws_peer_cred_t cred);

/**
 * lws_peer_kind_name() - the name of an entry kind, eg "proxy-v2"
 *
 * \param kind: the kind
 *
 * Returns a constant string, "?" for an unknown kind.
 */
LWS_VISIBLE LWS_EXTERN const char *
lws_peer_kind_name(lws_peer_kind_t kind);

/**
 * lws_write_numeric_address() - convert network byte order ads to text
 *
 * \param ads: network byte order address array
 * \param size: number of bytes valid in ads
 * \param buf: result buffer to take text format
 * \param len: max size of text buffer
 *
 * Converts an array of network-ordered byte address elements to a textual
 * representation of the numeric address, like "1.2.3.4" or "::1".  Returns the
 * number of chars written into buf, else < 0.  ipv6 only supported with
 * LWS_IPV6=1 at cmake.
 */
LWS_VISIBLE LWS_EXTERN int
lws_write_numeric_address(const uint8_t *ads, int size, char *buf, size_t len);

/**
 * lws_sa46_write_numeric_address() - convert sa46 ads to textual numeric ads
 *
 * \param sa46: the sa46 whose address to show
 * \param buf: result buffer to take text format
 * \param len: max size of text buffer
 *
 * Converts the ipv4 or ipv6 address in an lws_sockaddr46 to a textual
 * representation of the numeric address, like "1.2.3.4" or "::1".  Returns the
 * number of chars written into buf, else < 0.  ipv6 only supported with
 * LWS_IPV6=1 at cmake.
 */
LWS_VISIBLE LWS_EXTERN int
lws_sa46_write_numeric_address(lws_sockaddr46 *sa46, char *buf, size_t len);

/**
 * lws_parse_mac() - convert XX:XX:XX:XX:XX:XX to 6-byte MAC address
 *
 * \param ads: mac address as XX:XX:XX:XX:XX:XX string
 * \param result_6_bytes: result buffer to take 6 bytes
 *
 * Converts a string representation of a 6-byte hex mac address to a 6-byte
 * array.
 */
LWS_VISIBLE LWS_EXTERN int
lws_parse_mac(const char *ads, uint8_t *result_6_bytes);

LWS_VISIBLE LWS_EXTERN int
lws_parse_cidr(const char *cidr, lws_sockaddr46 *sa46, int *len);

/**
 * lws_is_lan_address() - checks if the given string represents a LAN address
 *
 * \param ads: The address string
 *
 * Returns 1 if the address is a local/LAN unroutable address
 */
LWS_VISIBLE LWS_EXTERN int
lws_is_lan_address(const char *ads);

/*
 * lws_is_local_address() - checks if the given string represents a local address
 *
 * \param ads: the address string to check
 *
 * Returns 1 if the address is a recognized local address like "localhost" or "127.0.0.1",
 * or a name under "localhost" (see lws_host_is_localhost()), else 0.
 */
LWS_VISIBLE LWS_EXTERN int
lws_is_local_address(const char *ads);

/**
 * lws_is_lan_address() - checks if the given string represents a LAN address
 *
 * \param ads: The address string
 *
 * Returns 1 if the address is a local/LAN unroutable address
 */
LWS_VISIBLE LWS_EXTERN int
lws_is_lan_address(const char *ads);

///@}
