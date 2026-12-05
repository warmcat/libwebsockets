# Libwebsockets Distributed Hash Table (DHT)

Libwebsockets provides an implementation of a Kademlia-based Distributed Hash Table (DHT) compatible with the BitTorrent DHT network. It is useful for decentralized node discovery, configuration fetching, and peer-to-peer metadata storage without relying on centralized infrastructure.

## CMake Build Options

The DHT functionality is physically split into client and backend blocks to allow resource-constrained devices to participate as clients without maintaining full routing tables and storage on the device.

*   `LWS_WITH_DHT`: Enables the DHT frontend and client API. This provides the core functionality to manage a DHT node ID (`dht-id.c`), serialize and parse base DHT protocol messages (`dht-bencode.c`), and manage networking and queries (`dht-tx.c`, `dht.c`).
*   `LWS_WITH_DHT_BACKEND`: Enables the full DHT backend. This includes managing buckets, maintaining the complex routing table, coordinating decentralized searches, maintaining in-memory storage, and automatically responding to incoming RPCs like `ping`, `find_node`, `get_peers`, and `announce_peer`. This is automatically enabled by default when `LWS_WITH_DHT` is enabled, but can be forced off with `-DLWS_WITH_DHT_BACKEND=0`.

## lwsws configuration

A vhost's `"dht": [{...}]` block in lwsws JSON takes `"v"` (version string),
`"name"`, `"port"` (default 7682), `"ipv6"`, `"hash"` (`sha1`, `sha256`,
`sha512` or `blake3`), `"legacy"` and `"allow-private"`.  `"legacy"` selects
the original fixed 20-byte id wire encoding for peers that predate the
multihash one; it is off by default and needs a sha1 hash.  `"allow-private"`
admits peers at private, loopback or link-local addresses, for a LAN
deployment; by default only public addresses are kept, as BEP42 expects.

A vhost has at most one dht: creating a second on a vhost fails.  Protocols
that run over a dht, each with its own verbs, can share the vhost's one with
`lws_dht_attach()`, and each then gets the dht's events at its own callback.
The `lws-dht-dnssec` and `lws-dht-object-store` plugins do this: they attach to
the vhost's dht if it has one, a `"dht"` block's or the other plugin's, and
create it from their own dht pvos only if it has none.  The dht's settings are
those of whatever created it.

## Looking at the nodes' logs together

A DHT's problems are usually between nodes, and their logs are on each node.
A node's lwsws can ship its log lines to a log ingestor when one asks, with
`"lws-log-ship"` in its vhost's `"ws-protocols"`, so the logs of all the nodes,
and the server, can be looked at together in UTC; see
[README.log-ship.md](README.log-ship.md).  `LWS_WITH_DHT` builds include it,
and it does nothing unless the config asks for it.

## Node ids and BEP42

A node that is not given an id starts with a random one and, once a quorum of
peers has told it its external address, replaces it with one bound to that
address as BEP42 describes (the first 21 bits derive from the masked IP and a
random byte that ends the id).  Peers' ids are checked the same way when they
enter the routing table: an id that is not bound to its address is still kept
while a bucket has room, since a node may not know its address yet, but a
bound one displaces it when the bucket is full and it is not a good node, and
no address may hold more than two entries in a bucket however many ids it
presents.
`lws_dht_bep42_id()` and `lws_dht_bep42_check()` are available to applications
that supply their own ids.

## External address

The node asks up to 8 of its good nodes of each address family what its
address looks like from where they are, every ten minutes.  An address is
agreed, and reported with `LWS_DHT_EVENT_EXTERNAL_ADDR` / `..._ADDR6`, when
three hosts say the same (or every host asked, in a smaller network), and
more of them than say anything else.

A family with no agreed address yet doesn't wait ten minutes: the node may be
unreachable on it meanwhile, and at startup it usually has nobody to ask yet,
or too few answer.  That family alone is asked about again after 5s, doubling
to every 60s, for as long as it stays that way.  Answers stay good for 25
minutes, so hosts that answered an earlier round still count.

## Replies and the routing table

A reply is only taken if it answers a request this node sent, from the
endpoint it was sent to, within the ping timeout, and only once; anything
else claiming to be a reply is dropped whole.  Only such an answer proves a
node is at its endpoint, so only a node that gave one may take over a
routing-table entry: a dead one, or, for a BEP42-bound newcomer, an unbound
one that is not good.  Nodes named in a nodes list, or that only sent us a
request, may take a free slot, or wait in the bucket's cache to be pinged.
A live, good entry is never evicted.

## Configuration Options (`lws_dht_info_t`)

To interact with the DHT, you must declare and configure an instance of `lws_dht_info` and pass it to `lws_dht_create()`, which allocates the active `lws_dht_ctx` tracking structural state.

```c
struct lws_dht_info {
	struct lws_context *ctx;    // the overarching lws_context
	const char *vhost;          // the vhost name to bind to
	const char *interface_name; // the network interface for the socket
	int port;                   // the port to bind to (0 = random)
	uint8_t *myid;              // 20-byte persistent node ID (or NULL for random)
	lws_dht_cb_t *cb;           // callback function for DHT events
	void *closure;              // opaque user pointer passed back in the callback
	int capture_announce_cb;    // non-zero to trigger callbacks on announce_peer
};
```

When building exclusively as a client (`LWS_WITH_DHT_BACKEND=0`), certain hidden structural attributes used exclusively for routing tables and storage coordination inside `lws_dht_ctx` will be omitted from the build to minimize memory footprint.

## APIs

*   `lws_dht_create(const struct lws_dht_info *info)`: Allocates and initializes the overarching DHT context.
*   `lws_dht_destroy(struct lws_dht_ctx **ctx)`: Destroys the active DHT object and frees its allocations.

A typical DHT client needs to formulate queries and dispatch them:
*   `lws_dht_send_ping(...) `: Transmits a minimal standard `ping` query to confirm a node is active.
*   `lws_dht_send_find_node(...)`: Requests closest nodes to a specified target ID from an external peer.
*   `lws_dht_send_get_peers(...)`: Queries peers holding specific metadata/values matching an `info_hash`.
*   `lws_dht_send_announce_peer(...)`: Announces to peers that your node is currently serving a resource corresponding to an `info_hash`.
*   `lws_dht_send_subscribe(...)`: Initiates a long-poll request to be notified when a value at a given `info_hash` is modified or deleted.
*   `lws_dht_send_subscribe_confirm(...)`: Formulates a valid challenge-response to complete a subscription utilizing a generated security token securely fetched from the target.
*   `lws_dht_send_ack(...)`: Dispatches an empty `DHT_REPLY` back to a sender matching a 16-byte tracking cookie, commonly used to acknowledge asynchronous notification updates.

## Handling Events and Verb Handlers

Libwebsockets allows deep interception of typical DHT lifecycles using structured external callbacks (`lws_dht_cb_t`). This provides custom logic for arbitrary events like resolving your consensus external IP, processing peer payloads, or implementing plugin-provided features.

You can easily handle payloads by placing your logic inside an LWS protocol handler or a standalone plugin.
To intercept incoming announcements explicitly:
1. Ensure your build enabled `LWS_WITH_DHT_BACKEND=1` alongside `LWS_WITH_DHT=1`.
2. Configure `capture_announce_cb` to `1` in the `lws_dht_info` passed to creation.
3. Define a matching function according to the `lws_dht_cb_t` signatute.
4. Execute custom logic on respective payload codes like `LWS_DHT_EVENT_ANNOUNCE` and `LWS_DHT_EVENT_EXTERNAL_ADDR`.

```c
static int
my_dht_callback(void *closure, int event, const uint8_t *id,
		const uint8_t *values, size_t values_len,
		const struct sockaddr *from, size_t fromlen)
{
	switch (event) {
	case LWS_DHT_EVENT_ANNOUNCE:
		// Triggered every time a peer announces they hold a resource
		break;
	case LWS_DHT_EVENT_VALUES:
		// Process newly received IPv4 storage values from a get_peers request
		break;
	case LWS_DHT_EVENT_VALUES6:
		// Process newly received IPv6 storage values from a get_peers request
		break;
	case LWS_DHT_EVENT_EXTERNAL_ADDR:
		// Update localized behavior when consensus external apparent address is found
		break;
	}
	return 0;
}
```
