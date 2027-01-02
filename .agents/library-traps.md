# Library rules and recurring bug classes

These are rules about lws internals that are not obvious from any one
file, and classes of bug that have recurred.  The state machine and
sansIO design is documented properly in
`READMEs/README.wsi-state-machines.md`, `READMEs/README.sans-io-split.md`
and `READMEs/README.sans-io-port.md`; read those before changing either.

## Bug classes worth hunting for

 - **`lws_json_simple_find()` returns a quoted value without its quotes**:
   comparing against `"\"value\""` never matches (the webcam example did,
   G-481).
 - **`lws_b64_encode_string()` returns -1 on overflow and leaves the output
   unterminated**: a caller that ignores the return and uses the buffer as
   a string over-reads (G-656).

 - **SMP (`LWS_MAX_SMP > 1`) is lightly exercised and has had live
   races** (G-522, G-526, G-527, G-536..G-539, G-638).  Since a3dfdb9b3
   every change to a pt's sul list happens under that pt's lock:
   `lws_sul_cancel()` finds the sul's pt and locks it itself (so
   `lws_sul_cancel_tsi()` is equivalent), and debug SMP builds assert pt
   sul inserts hold the pt lock.  A sul on a user's own list (inserted with
   `__lws_sul_insert()`) must not be cancelled with `lws_sul_cancel()`.  A
   thread holding a pt lock never takes the context lock.  Debug SMP builds
   assert the lock order as locks are taken (33de499b8), so any inversion a
   test reaches aborts deterministically: run SMP work in a DEBUG
   `LWS_MAX_SMP=2` tree, with `LWS_WITH_LWSWS=1` too: lwsws forces
   PEER_LIMITS on, whose ah attach/detach path inverted pt -> cx (G-691)
   and was invisible to sweeps without it (before G-691 such a suite
   failed ~335/449 and masked everything else).  The G-638 fence asserts
   the pt lock only on sul *inserts*: unlocked removals
   (`__lws_wsi_remove_from_sul()`) stay invisible; G-698 surfaced only via
   the new held-assert in `__lws_header_table_detach()`.  Both the cx and
   pt locks are recursive (`lws_mutex_refcount`).  Client failures before
   the wsi reaches the fds table were undriven until G-701 (a manual
   `.invalid` run found `__lws_free_wsi()` reached holding only cx);
   api-test-client-early-fail now covers them with a fake NXDOMAIN
   nameserver (`LWS_ASYNCDNS_PORT`), and `__lws_free_wsi()` /
   `__lws_reset_wsi()` assert cx then pt held (e133879ad).  A failure inside
   the `lws_client_connect_via_info()` call itself sets
   `client_suppress_CONNECTION_ERROR`: the app hears only the NULL return,
   so a test of an early failure must not wait for CONNECTION_ERROR (a later
   one, eg an async NXDOMAIN, does get it).  To survey a class of unlocked list changes across
   the whole suite, log them with `dladdr` offsets and resolve with
   `addr2line` (B109).  Hand work about a wsi to the thread servicing it
   with `lws_wsi_handoff()` (public) or `lws_pt_handoff()` (internal, runs
   under cx, has a drop cb for purged items, can be about a vhost instead):
   `lib/core-net/handoff.c`, a per-pt list under a leaf `handoff_lock`,
   woken by the pt's event pipe and drained in its POLLIN handler, purged
   when the wsi starts to close, is freed, or its vhost starts to go.  The
   caller still has to keep the wsi alive across the call (user mutex that
   CLOSED takes; the leaf lock makes that legal).  api-test-wsi-handoff and
   api-test-async-dns-smp are the red/green patterns.  For a deterministic red on an SMP timer bug, assert in the
   timer callback (debug only) that `lws_pthread_self_to_tsi(cx)` is the
   owning wsi's tsi: 3/3 aborts where ASan alone saw nothing (G-536).
   Vhost locks are not checked (G-543): a vhost lock then a pt lock is
   only safe because every such path holds the context lock first, and
   nothing asserts that.  Scheduling a sul onto another pt's list wakes
   that pt if the sul became its earliest deadline
   (`__lws_sul_insert_pt()`).
   A vhost's QUIC listeners are kept on one thread (G-544), and
   connection reuse only matches the asking thread (G-545).
   Lifecycle tags take the context lock since G-549 (142330c70).  Sul
   callbacks run under the cx lock, so an SMP race test must create wsi
   from service-thread callbacks (eg CONNECTED), not suls, or the locked
   path hides the race.  The small fd lookup table (`fd_limit_per_thread`
   below the process limit) is per thread since G-635 (db0599864);
   api-test-async-dns-smp-fd-limit covers it (keep fd_limit x threads under
   the process fd limit, or lws silently uses the fd-indexed table).
   `wsi_from_fd()` only searches the calling thread's slots there, since
   it dereferences each wsi; code working on another pt's table (destroy,
   route cull, dumps) uses `wsi_from_fd_tsi()` / `delete_from_fd_tsi()` with
   that pt's tid, under its lock.  The Windows fd hash table still has the
   same race (G-641).
   An accepted fd goes on the idlest pt, but is adopted by that pt's own
   thread: the listener hands it over (`lws_accept_handoff()` in
   ops-listen.c), so ADOPT / ESTABLISHED run on the owner.  A no-parent
   adopt with tsi -1 from a service thread stays on that thread if it has
   room (`lws_create_new_server_wsi()`), and a client connect always goes
   on the calling service thread, so a plugin's onward connections are on
   its own pt by default.
   `lws_protocol_init()` is serialised under the context lock (G-542).
   `lws_client_connect_via_info()` asserts in SMP when called
   from a non-service thread.
   Even with SMP=1, two contexts serviced on two threads share the
   process-wide `log_cx` refcount (unlocked there, G-670) and the
   `alloc.c` `allocated` counter (relaxed atomics since #3698).  Context destroy closes the pt event
   pipes before PROTOCOL_DESTROY, so a producer thread joined in
   PROTOCOL_DESTROY can still call `lws_cancel_service()` on a closed (or
   reused) fd (G-674): stop producers before destroy.
   With `LWS_MAX_SMP` 1, `lws_context_lock()` is a no-op, so "takes the
   cx lock" makes no API safe to call from a foreign thread in default
   builds: only hand-off paths (SMD, `lws_cancel_service()`) are (G-661).
   A thread-ownership fix needs an inventory of every public entry point,
   setters included.
   `lws_set_timeout()` / `_us()` may be used on another pt's wsi since
   16208fae8 (all under the pt lock, `close_decided` a byte, the sul insert
   wakes the owner); from another thread `LWS_TO_KILL_SYNC` acts as
   `LWS_TO_KILL_ASYNC`.  Most other wsi apis may not: a bitfield store from
   a foreign thread races the owner's unlocked writes of the neighbouring
   bits (#3698).  The same goes for the cx and pt: their flags written at
   runtime are `uint8_t`, and only flags set while the context is created
   stay bitfields; keep it that way when adding one.  A `pthread_t` read by
   other threads (lock owner, `pt->self`) goes through `lws_pthread_t_get()`
   / `_set()`.  Async-dns resolver sockets are per pt since 2e6c7c891, so a
   lookup only touches its own pt's wsi.  TSan: clang `-fsanitize=thread`
   DEBUG `LWS_MAX_SMP=4 LWS_WITH_SSL=0`, run with
   `TSAN_OPTIONS=suppressions=contrib/tsan.supp` (absolute path); then
   api-test-async-dns-smp (default, `--fd-limit-per-thread 256`, `--stall`)
   and api-test-wsi-handoff report nothing.  The suppressions only cover
   pt<->pt and SMD<->pt cycles that the context lock gates, which TSan
   can't see; the debug lock checks assert that gate instead.
   SMD's `lock_peers` / `lock_messages` come after cx: delivery holds cx
   and `lock_peers` while its callbacks take pt locks, so code holding a
   pt lock without cx must not send, register or unregister
   (`lws_lock_order_check_gated()` asserts it in debug).
   `lws_set_timeout()` takes the context lock and `LWS_CALLBACK_CLOSED`
   runs with the cx and pt locks held: a protocol mutex that CLOSED takes
   must never be held while calling `lws_set_timeout()` (or any lws api),
   or the order inverts.
 - **libdbus aborts the process on an invalid-UTF-8 string argument**
   (`dbus_message_append_args()` / `_iter_append_basic()` checks are fatal
   by default): validate or send outside bytes as a byte array (G-627).
 - **FreeRTOS builds force `LWS_MAX_SMP 1`, so `lws_pt_lock()` and
   `lws_context_lock()` compile to nothing there.**  esp-idf event
   handlers, the timer daemon and ISRs run outside the lws thread and
   must hand work to it (SMD, `lws_cancel_service()`), never touch lws
   state directly (G-475, G-478).

 - **A fix to one backend's helper rarely reaches its siblings.**  The
   C-314 `lws_x509_create_cert()` double-free fix went into mbedtls only
   and stayed open on openssl and gnutls for months (G-403).  When fixing
   or verifying a TLS / gencrypto backend function, grep the same
   function in every backend under lib/tls/.

 - **Staged failures.**  A fatal condition detected synchronously but
   enforced asynchronously, with success returned meanwhile.  The h2
   parser's GOAWAY used to queue the frame and return 0 ("carry on"), so
   parsing continued on a connection already judged fatal; connection-
   scoped hpack state then drove per-stream header storage out of bounds.
   Every individual check was correct; the defect was the contract
   between files.  When reviewing, ask "what does the caller do with
   this verdict?", and look for connection-scoped parser state driving
   per-stream storage.  Hunt by driver / inner-parser pairs, and compare
   h1 / h2 / h3 sibling guards.
 - **Eating the tx half.**  `lws_is_flowcontrolled()` is about rx only.  A
   role's handle_POLLIN that early-returns on it before looking at revents
   also suppresses POLLOUT, which wedges anything whose only way forward
   is the writeable.
 - **Iterator invalidation by rotation.**  Fair-share child walks that do
   remove + add_tail of the serviced child under
   `lws_start_foreach_dll_safe` can loop forever (the cached next points
   back).  Bound such walks by the child count at pass start.
 - **Synchronous completion.**  Paths that are usually asynchronous can
   complete inside the call: a TLS client handshake step (resumed TLS 1.3
   on loopback), or an async DNS cache hit, or an NXDOMAIN from the
   blocking resolver (connect2.c / connect3.c), making
   `lws_client_connect_via_info()` deliver the CCE before it returns NULL.
   (Async dns caches an NXDOMAIN but never serves an A/AAAA lookup from
   it, so a test cannot get an in-call CCE that way.)  Every plugin caller needs the guard (G-043).
   `lws_create_adopt_udp()` likewise delivers RAW_CLOSE inside the call
   when the UDP connect() of a numeric address fails (adopt.c), so state
   its callback can already reach must not be used after it (G-067).
   `*i->pwsi` is only stored after the client bind (io/client/connect.c),
   so a CCE handler that identifies its connection by `wsi == *pwsi` does
   not recognise one delivered inside the connect call.
   Callers that touch state after the call (or free it in the CCE
   handler) break.  The pattern used: an `in_connect` flag that the CCE
   handler checks, deferring to the connect caller.
 - **Per-level budgets that multiply.**  A work or depth budget reset
   inside each nested construct bounds one level but not the total: k
   levels of a 4096-step budget is 4096^k.  lhp's `:is()` / `:where()` /
   `:not()` selector budget and calc() `var()` expansion had this shape
   (G-080, G-082).  Bound total work per document / request, not per level.
 - **Resolving untrusted URLs.**  `lws_http_rel_to_url()` copies an
   absolute `file://` URL whatever the base's scheme, and SS opens any
   `file://` endpoint, so a remote document can name local files (G-088).
   Callers resolving untrusted URLs need their own scheme policy.
 - **Per-host limits on IPv6.**  One IPv6 host commands a whole /64.  In
   the DHT, `dht_source_key()` (dht.c) is the per-host key used by
   admission, the bucket cap and BEP 42; anything counting distinct peers
   (votes, quorums, rate limits) must key on it, not on the full address
   (G-094).
 - **Heuristics driven by unauthenticated input.**  A counter or state
   change moved by packets that never authenticated is an attacker's
   lever: QUIC's consecutive-decrypt-failure close and key-phase probe
   counters (ops-quic.c) let an injector kill a connection (G-104).  Only
   authenticated packets may change connection state.  Likewise a DHT
   routing-table entry may only change on proof from the endpoint itself
   (its reply to a request we sent there), never because it was named in
   a nodes list or sent one unsolicited datagram (G-119).  DHT replies are
   now only taken against `req_pending`, so a new request sender must go
   through `dht_send_request()` or its replies are dropped.
 - **Jumps past initialisers.**  A `goto` (or `switch` case) that jumps
   past `char buf[N] = {0};` skips the initialiser: the buffer is
   indeterminate at the label.  -Wall -Wextra are silent; gcc's
   -Wjump-misses-init finds it (C only: g++ rejects it under -Werror,
   clang accepts and ignores it).  Declare everything a label's path uses
   before the first jump (G-105 sent stack to the peer as Set-Cookie).
 - **Two parsers deciding identity.**  When a signed payload is checked by
   one parser and consumed by another, they must agree on what it is.
   dht-dnssec bound a zone to its first `$ORIGIN` while auth-dns installs
   it under its last one, so a zone signed for one domain was served as
   another (G-117).  The consumer must re-derive the identity with the
   parser that will serve it and compare.
 - **Fixed quorums.**  Any consensus threshold written as a fixed count
   of peers is wrong for small deployments.  Derive it from what the
   routing table can actually supply.
 - **ANY-from state rows hide bugs.**  Prefer explicit source states in
   the state tables.
 - **Before filing "unbounded buflist"**: every `lws_buflist` refuses to
   grow past `LWS_BUFLIST_OOM_LIMIT` (2MB, `lws_buflist_check_room()`),
   so check the append's failure handling instead (G-076, disputed).
 - **DNS name encoders trust their input.**  In the auth-dns signer a
   passing NSEC3 pre-pass does not cover every owner (NSEC3 owners are
   added afterwards with one more label), so every `name_to_wire()`
   failure must be checked where it is called (G-162); name syntax
   (labels 1..63, total <= 255, no empty labels) is validated nowhere in
   the zone parser.  The async-dns query encoder is bounded only by
   `DNS_MAX` in `lws_async_dns_query()` (G-161): raising it needs real
   checks in `lws_async_dns_writeable()`.
 - **`lws_auth_dns_verify_zone()` is a self-consistency check, not
   authentication** (G-163): it trusts DNSKEYs in the zone text itself.
 - **Varint-length encoders:** bounding a whole field up front with
   "len + length + small slack" is wrong once both length varints go
   multi-byte; bound each piece just before writing it (G-154, hpack).
 - **`lws_dir()` returns 1 both when it listed everything and when it
   couldn't open the dir** (0 only when the callback stopped it), so its
   return can't tell you the dir was there: check what the callback found.
   A recursive callback that returns the nested `lws_dir()`'s result stops
   the outer listing after the first subdir.
 - **`LWS_TOKENIZE_F_COMMA_SEP_LIST` refuses any other delimiter after a
   token** (`LWS_TOKZE_ERR_COMMA_LIST`): "0000-0005,0020" fails at the
   '-'.  Leave the flag off and check the commas yourself when list items
   have their own punctuation (the dlo font manifest pages, eb5a632c1).
 - **`lws_get_effective_uid_gid()` gives uid 0 when no uid is configured**,
   ie, "not dropping privileges", not root: passing it on to chown()
   (`lws_diskcache_prepare()` does) fails noisily for a non-root process.
   Use `getuid()` when it's 0, as `lws-struct-sqlite.c` skips the chown.
 - **The font chooser matches `font-family` by its first word**:
   `lws_fonts_score()` tokenizes it, so "Fira Sans Condensed Bold" gives
   the token "Fira", a prefix of every Fira face's name.  Asking for a
   family by its full name doesn't exclude its other weights; weight only
   adds (difference / 100) to the score, while each pixel of line height
   off adds 10, so a regular face at the right height beats a bold one a
   pixel off.  `fixed_height` is the line height, for built-in and remote
   faces alike, and on a tie the face registered first (the built-in one)
   wins (api-test-mcufonts-plugin's table works around both).

## Addresses and PROXY v2

 - **A context's netlink coldplug can take 2s to reach OPERATIONAL:** if
   the route dump's end never arrives (seen under load on riscv), only
   `LWS_NL_COLDPLUG_FALLBACK_US` moves the system state on, so a process
   among several started together can be operational 2s after the others.
   Tests coordinating processes must not assume a fixed join delay
   (minimal-secure-streams-smd --multi, 648f841f9).
 - **The netlink routing table holds no interface addresses**:
   `RTM_NEWADDR` is parsed but never added (ops-netlink.c, "nothing to
   do"), so walking `lws_routing_table_get()` for `source_ads` entries
   finds none.  Take a host's own addresses from `getifaddrs()`; on Linux
   the IPv6 temporary / deprecated / tentative flags it lacks are in
   `/proc/net/if_inet6` (protocol_lws_extip_router does both).
 - **What the kernel's route messages really say** (seen in an
   `unshare -rn` netns, 2026-11-03): `RTA_TABLE` is always there, and a
   table id over 255 comes as `rtm_table` `RT_TABLE_COMPAT` (252) with the
   real id in `RTA_TABLE`.  `ip route replace` / `change` send a lone
   `RTM_NEWROUTE` with `NLM_F_REPLACE` and no DELROUTE for the route it
   replaced, even with another gateway.  A different metric is a different
   route (both coexist).  IPv4 metric 0 has no `RTA_PRIORITY`.  Deleting an
   address sends DELROUTEs for its /24, broadcast and local routes, but none
   for default routes via a gateway on it.  `ip -6 route append` sends an
   `RTA_MULTIPATH` NEWROUTE with no `RTA_OIF` / `RTA_GATEWAY`.  Synthetic
   messages can be fed to a context with `lws_netlink_inject()`
   (api-test-route-tables).
 - **`lws_b64_encode_string_url()` still pads with `=`**: a token built
   from random bytes for a url or JSON needs a byte count that is a
   multiple of 3, or the padding stripped.
 - **Two identities behind PROXY v2:** `lws_get_peer_simple()`,
   `lws_io_peer_address()` and `lws_get_peer_addresses()` return the
   forwarded client (the effective entry of the peer stack,
   `pstack_count > 1`, `lws_peer_effective()`, since G-199 P1
   8ad13a51f / ae12f5f60); anything calling `getpeername()` directly gets
   the proxy.  Each stack entry has a credibility level (HEARSAY <
   VOUCHED < ROUTABLE < CRYPTO); per-client policy must not key on
   HEARSAY, see security-audit/reports/peer-address-stack.md.  Since
   500f08eab `lws_io_peer_policy()` decides: an effective entry at VOUCHED
   or better is believed; otherwise `lws_get_peer_host_key()` returns
   `LWS_HOST_KEY_UNPROVEN` and peer limits count it in one context-wide
   unproven pseudo-peer (`.unproven_limit_wsi`).  QUIC entries rise to
   ROUTABLE / CRYPTO as QUIC proves them (1a9eb394b).  Peer limits key on the named client since
   G-196 (a trusted proxy's connection counts against nobody until its
   header arrives).  New per-client
   policy must use the helpers, and anything evaluated at adopt runs
   before the PROXY header has been read.
 - **The h1 role attaches an ah at adoption, before pre-accept, on a
   plaintext connection** (a tls one takes it when its handshake
   completes, `lws_tls_server_accept_completed()`): anything
   that changes `wsi->peer` later must detach and re-attach the ah, or
   `lws_peer_track_ah_detach()` asserts (G-196).  The ah wait list takes
   POLLIN off on every refused attach, and pre-accept leaves an ah waiter
   deaf (G-209); POLLIN returns when the ah is granted.
 - **Numeric hosts vs libc:** `lws_parse_numeric_address()` is
   inet_pton-strict since G-197, but glibc `getaddrinfo()` still resolves
   inet_aton forms (`012.0.0.1` as 10.0.0.1, `10.1`, `167772161`,
   `0xa.0.0.1`).  `lws_host_is_ambiguous_numeric()` detects those, and the
   client resolve paths refuse them; use it before trusting any filter
   decision on a host string the platform will resolve.  The client
   connect refuses them in `lws_client_connect_2_dnsreq_MAY_CLOSE_WSI()`
   before the proxy decision, so SOCKS5 / HTTP CONNECT are covered (G-212).

## HTTP

 - **A ws upgrade on h2 / h3 has no `WSI_TOKEN_GET_URI`**: it is an
   extended CONNECT, and lws copies `:path` into `WSI_TOKEN_CONNECT`.
   Code that finds the request URI by scanning the method tokens must
   include `WSI_TOKEN_CONNECT` (and `WSI_TOKEN_HTTP_COLON_PATH`), as
   `lws_http_get_uri_and_method()` does; lws-login missed it and judged
   every ws-over-h2 upgrade by the vhost-wide service-name instead of its
   mount's PMO (api-test-lws-login-ws-h2).
 - **h2 RST_STREAM / GOAWAY latch on their own bits** (`h2.rst_queued`,
   `goaway_queued`) since G-645 (30fa910ab), never the parser's
   `h2n->type`.  The lws h2 client sends RST NO_ERROR "client done" on
   streams already CLOSED and keep-warm depends on it, so "skip RST if
   CLOSED" is not a usable latch.
 - **`LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP` also fires when an h2/h3 client
   stream joins a live mux connection**, before any response: check
   `lws_http_client_http_response(wsi)` before failing there.  A raw h2
   test client must ACK the server's SETTINGS before sending split frames.
 - **With Secure Streams on, an EXPLICIT_VHOSTS context always gets an
   `_ss_default` vhost**, so "the app created no vhost" is only reachable in
   SS-off builds, or by destroying `_ss_default` before anything binds to it
   (api-test-client-no-vhost, G-694).  A refused WebTransport CONNECT
   reaches the client as CLIENT_CONNECTION_ERROR "HS: WT CONNECT refused
   <status>"; a wt client needs a client-vhost protocol named
   "webtransport".
 - **`lws_is_ssl()` on an h2 client child stream returns 0**: `use_ssl` is
   not copied to client mux children (the https->http redirect guard read
   it and was bypassed over h2, G-699, fixed in 1e736db26).  h2 server
   streams come from `lws_create_new_server_wsi()`, which sets `use_ssl`
   from the vhost (sansio/wsi.c), so server-side reads are right (V119).
   A TLS vhost with the default ALPN in an HTTP3 build also listens on
   QUIC/UDP on the same port, so an h1/h2 test fixture serves `--h3`
   clients unchanged.  Use `lws_is_ssl(lws_get_network_wsi(wsi))`
   (G-686 fix).  Closing an h2 ws client stream from ESTABLISHED by
   returning -1 logs "no state for event CONN_FAILED"; closing via
   `lws_set_timeout(wsi, PENDING_TIMEOUT_USER_OK, LWS_TO_KILL_ASYNC)` and
   returning 0 is clean (B125, not chased).
 - **Every http server pss is bracketed by HTTP_BIND / HTTP_DROP_PROTOCOL**
   since G-556 (98414f2c4): the protocol a request arrives on, protocols[0]
   included, is bound at the request gates, and DROP comes exactly once per
   BIND before the pss is freed (keepalive transaction end, rebind, or
   close, before CLOSED_HTTP).  Before that, protocols[0] pss on the first
   h1 transaction and on every h2 stream were freed with no DROP (G-554).
   Clients still have a gap: a client wsi with no protocol sits unbound on
   protocols[0], and client_reset on redirect frees its pss with no DROP.
 - **Testing keepalive turnover:** an h1 client request without
   `LCCSCF_PIPELINE` sends `Connection: close`, so a single-request test
   never exercises it; use `LCCSCF_PIPELINE` plus `keep_warm_secs`.  An h2
   server stream has no pss until its request reaches the gates, which
   allocate it with its HTTP_BIND (G-690, e311b6886); a stream closed
   before then gives protocols[0] CLOSED_HTTP with user NULL, as h1 does.
   lws queues a WINDOW_UPDATE for every new h2 stream, which asks for the
   stream to be writeable while its headers are still arriving, so any
   per-child POLLOUT servicing has to cope with a stream that has no
   request yet.
 - **`lws_filename_purify_inplace()` yields one safe path component** since
   G-553 (78819fef0); the caller must still refuse an empty name, bound
   the length and create with O_EXCL | O_NOFOLLOW (G-552).
 - **An lwsac-mode spa never writes into the caller's `param_names`** since
   G-555 (06fdd8cad): names for NULL (open) slots come from
   `lws_spa_get_name()`.
 - **On h1, `lws_return_http_status()` doesn't set `sent_response_headers`**
   for a POST on protocols[0] (it writes with LWS_WRITE_HTTP): falling
   through to `lws_callback_http_dummy` at BODY_COMPLETION sends a second
   response, so call `lws_http_transaction_completed()` yourself after it.
 - **A ws upgrade never passes `lws_http_action_gates()`.**  On h1, h2
   and h3 it only gets the interceptor chain, and a proxied upgrade
   leaves from `lws_process_ws_upgrade()` before any auth or filter
   callback (G-489).  Any new mount gate needs a ws twin.
 - **`lws_hdr_simple_create()` deletes the header when given an empty
   value** (parsers.c).  h3 feeds it peer data, so an empty `:authority`
   or `Host` reads as absent there (G-511); any new peer-data path
   through it inherits that.
 - **An h1 wsi carries per-request state across keep-alive
   transactions**: anything set per request must be cleared in
   `lws_http_transaction_completed()` (`interpreting`, `cache_*` were not:
   G-493).  h2/h3 streams get fresh wsis, so a fix tested only there
   misses this.
 - **qpack decoder:** the only bound on a peer-chosen dynamic index is the
   late `insert_count` / `used_entries` check; Required Insert Count and
   Base are not validated (G-191).  Any new path resolving a dynamic
   reference must go through `lws_qpack_get_dynamic_entry()`.
 - **h2/h3 trailers never reach the request headers:**
   `lws_h2_hpack_no_store()` gates every hpack store once the stream has
   left `LRS_HEADERS`, and h3 drops trailer fields after validating them.
 - **The hpack dynamic table is a slot array of its size / 8 entries**,
   8192 slots and ~200KiB at the 65536 lws advertises, allocated per
   connection.  Nothing a byte of a header block can ask for may allocate,
   clear or walk all of it: a table size update of 0 (`0x20`) did all
   three, and one frame of them took seconds.  Size updates are now only
   taken at the start of a header block, at most two (RFC 7541 4.2), and
   one of 0 evicts the entries in use and keeps the slots.  Cost any new
   hpack / qpack instruction by what the peer paid to send it.
 - **JWT cookies are interchangeable across purposes.**
   `lws_jwt_get_http_cookie_validate_jwt()` checks signature, iss, aud,
   nbf, exp and sub only; the client chooses the cookie name.  Two cookies
   signed with one jwk for different purposes need a claim that tells
   them apart (G-171, interceptor visit vs pass).  The library now has
   `purpose` in `struct lws_jwt_sign_set_cookie`, written as a `"pur"`
   claim and required by `lws_jwt_get_http_cookie_validate_jwt()` (a NULL
   purpose refuses tokens that carry one).  Session tokens too, since
   G-188: `lws_jwt_auth_create_via_info()` can require iss / aud /
   purpose, `lws_jwt_auth_create()` refuses tokens carrying `pur`, and the
   auth server's tokens carry `"pur":"sso"` (`LWS_JWT_AUTH_PURPOSE_SSO`):
   tests minting session tokens for lws-login or the auth server must
   include it.  `lws_json_simple_find()` ignores JSON
   structure (first textual `"name":` at any depth, even a top-level key
   spelled `"\"name"`).  `lws_jwt_token_sanity()` no longer uses it: it
   parses with lejp and takes only top-level members.  But the cookie
   reader's `pur` and `ext`, the interceptor's `sub` / `iat` and the OTA
   manifest reads still do, so those claims stay unforgeable only because
   the signer purifies sub and refuses `"pur":` elsewhere: a new free-text
   claim in `jwt_sign_cookie_value()` needs the same treatment.  Don't
   use it on tokens an outside issuer shaped.
 - **JWS / JWE parts decode with `lws_b64_decode_string_len_url_strict()`**
   (one spelling per token).  JOSE header members (jose.c) and JWK members
   must stay on the general decoder: `x5c` is plain base64, and
   `lws_jose_render()` and the ECDH-ES code write `apu` / `apv` / `iv` /
   `tag` with `=` padding.
 - **JWT numbers go through `lws_jwt_json_u64()`**, never `atol()` /
   `atoi()` on `ctx->buf`: those turn `-1` into the largest unsigned
   value, stop at the `e` of `1e30`, and are undefined on overflow.
 - **A Location built from `WSI_TOKEN_*_URI` needs a backslash check:**
   the URI parser decodes `%5C` to `\` and keeps it while collapsing `//`,
   and browsers follow `/\host` as `//host` (G-173).
 - **HEAD bodies:** since G-190 the role write paths drop a HEAD answer's
   body bytes and keep END_STREAM / FIN, so handlers need no HEAD check
   of their own; a HEAD's headers still match the GET's (including any
   coding).
 - **The control-byte check on outgoing headers**
   (`lws_hdr_add_value_bad()`) lives only in the role-agnostic
   `lws_add_http_header_by_name()` / `_by_token()` wrappers.  Code calling
   `lws_add_http2_*` / `lws_add_http3_*` directly, or composing with
   `lws_snprintf()` (the h1 client request line), gets no check (G-156).
 - **Per-host keys in plugins:** `lws_get_peer_simple()` resolves h2/h3
   stream wsis to the connection's real peer (the QUIC netconn address on
   h3) and honours PROXY v2.
 - **`content_length_explicitly_zero` is the per-request "no body" signal**
   on every role, except h3 FIN-without-CL, which ends through
   `lws_h3_rx_fin_server()` and the body path.
   `lws_return_http_status()` never applies stream compression.
 - **h2 server dispatch is deferred to the writeable walk:** every HEADERS
   in one read is decoded, each taking an ah, before any is dispatched.
   Per-connection ah accounting must exclude streams the peer has
   finished (END_STREAM / half-closed remote; h3 `qs->fin_received`), as
   `lws_mux_ah_cap_reached()` does (G-028 2a, cap
   `max_http_header_pool_per_mux`, default 8).
 - **Request bodies have a minimum rate on every role** since G-028 2b
   (`http_body_min_rate` 500 B/s after `http_body_grace_secs` 20s): a test
   trickling a body slower than that past 20s must raise the grace or use
   `LWS_HTTP_BODY_MIN_RATE_NONE`.
 - **h3 has no destroy_role:** per-stream state that h1/h2 free in
   destroy_role (eg, the stream compressor) must be freed in
   `rops_close_kill_connection_h3()`.
 - **Snapshots taken at dispatch (G-151 stage 1):** Content-Type
   (`wsi->http.content_type`, used by lws_spa), Range, gzip-acceptable,
   stream coding (validated in the gate, so h3 too), basic-auth user
   (`lws_http_basic_auth_user()`), method_post, expect_continue.  New code
   must use these, not the ah, after LWS_CALLBACK_HTTP.
 - **`rx_policy()` runs only on POLLIN / POLLOUT revents** (io/service.c),
   so an h1 ah re-attach after a release happens at the next poll event,
   not every service pass.  Pipeline depth in
   `lws_http_transaction_completed()` is counted only on the branch that
   still has the ah (G-151 stage 0 notes).
 - **A cgi takes no BODY / BODY_COMPLETION callbacks**: its body ends via
   `lws_cgi_stdin_body_end()`.  `lws_get_child()` is true for a cgi wsi
   (the stdwsis are its children), so the proxy branches in
   `lws_callback_http_dummy()` trigger for cgi too.
 - **Header (ah) lifetime.**  User code may read request headers in
   `LWS_CALLBACK_HTTP` and, for a request with a body, through
   `LWS_CALLBACK_HTTP_BODY` to `LWS_CALLBACK_HTTP_BODY_COMPLETION`; after
   that they are not guaranteed.  h2 / h3 streams release the ah after
   `LWS_CALLBACK_HTTP` for a bodyless request, or after
   `HTTP_BODY_COMPLETION` (lws_http_ah_release_after_dispatch(), server.c);
   h1 currently holds it to transaction completion, but that is not
   promised.  Library code must not read the ah after
   dispatch: snapshot what it needs onto the wsi.  Never gate body
   delivery, or a check on the body's state ("body already complete",
   "more than content-length"), on `wsi->http.ah` being present: the
   check silently stops applying once the ah goes (G-016), and on h3 a
   trailers HEADERS block attaches a fresh ah (G-022).  Test any new ah reader
   against an h2 stream in HTTP_WRITEABLE.
 - Deliver `LWS_CALLBACK_HTTP_BODY_COMPLETION` only through
   `lws_http_body_completion()`, which latches `wsi->http.rx_body_done`
   so completion happens at most once per request on every role (G-016,
   G-022).  Calling the protocol callback directly reopens that bug.
 - `WSI_TOKEN_HTTP_COLON_AUTHORITY` exists only in builds with h2 or h3
   (or `LWS_HTTP_HEADERS_ALL`): library code reading it needs that guard
   or the h1-only build breaks.
 - async-dns caps every reply at 1500 bytes, TCP included
   (`LWS_ADNS_MAX_PAYLOAD`).  That cap is currently the only bound on
   DNSSEC verification work per response (G-113): raising it needs a
   verification budget at the same time.
 - A prior-knowledge h2 network connection holds a pool ah for its whole
   life (attached at connect, detached at destroy), so every h2
   connection costs one ah before any stream.  Contexts with SS ConMon
   also run a captive-portal check whose client takes one: tests that
   size the ah pool need `LWS_SERVER_OPTION_CPD_BYPASS`.
 - On h3, a header block started with `lws_add_http_header_status()`
   must be finalized (`lws_finalize_write_http_header()` /
   `lws_finalize_http_header()`) before it is written: the QPACK prefix is
   only filled in then, and `LWS_WRITE_HTTP_HEADERS_CONTINUATION` is not
   framed on h3 (qpack.c, ops-h3.c; G-101).
 - **`lws_hdr_extant()`** reads `frags[n].flags & 2`, not just whether a
   fragment index is set.  Anything creating ah fragments itself must set
   the flag, or the header reads as absent (or as the ah's previous
   user's).
 - **Body framing (RFC 9112 6.3).**  An h1 request with neither
   Content-Length nor Transfer-Encoding has no body.  The lws client sends
   a body with no Content-Length as chunked.  The h1 server accepts only a
   lone `chunked` transfer coding.
 - Whatever follows the headers in the same read is stashed on the
   buflist *before* `lws_http_action()`, because `pt->serv_buf` is reused
   by status / file / redirect responses.
 - **Ranges / multipart**: delimiters are built from the same format
   macros for both the bytes sent and the Content-Length sizing, so the
   two cannot drift.  Keep it that way.  A response whose last range ends
   short of EOF must still be the final write (END_STREAM on h2 / h3).
 - **Proxy mounts** (`LWSMPRO_HTTP`): the vhost must use the default http
   protocol, or one whose callback defers to `lws_callback_http_dummy()`,
   which carries the proxy's header relay.  The onward request is composed
   from the decoded URI, so it must be re-encoded.  A file mount falls
   through to the mount protocol's `LWS_CALLBACK_HTTP` when the file is
   missing.
 - **SSE** connections sit in an established state that looks like idle
   keepalive to the h1 rx policy; `wsi->http_carries_sse` keeps the idle
   timeout and response watchdog off them.
 - Any transfer must renew its timeout per piece sent.
 - A request joining a kept-warm h2 / h3 connection gets
   `LWS_CALLBACK_ESTABLISHED_CLIENT_HTTP` at the join with status 0,
   before any response.  This is a known open design question; tests
   skip a status-0 established.
 - Non-pipelining h1 clients default to keeping the connection warm for 5s
   even after sending `connection: close`.

 - **`lws_tokenize()` tokens live in the tokenizer's own `collect[]`**
   (255 bytes): `ts.token` is only good until the next call, so copy a
   value out rather than keep the pointer, and a longer token is
   `LWS_TOKZE_TOO_LONG` unless `LWS_TOKENIZE_F_CHUNK` is set and the
   `_CHUNK` pieces are joined (the server digest auth parser kept
   pointers and every parameter read as the last one).
 - **A client wsi that restarts (redirect, digest auth retry) is reset,
   and on h2 its request then migrates to a new stream wsi**: anything
   that must survive the round has to be kept in `lws_client_reset()` /
   the restart in close.c, and copied at the migration in http2.c (the
   `redirects` count was not, so an h2 redirect or auth loop had no
   limit; h3 lost `do_ws` and retried a ws ask as a GET).
 - **A repeated h1 header's later fragments keep the whitespace after
   their colon** (`lws_hdr_copy_fragment()` gives `" Digest ..."` for
   the second `WWW-Authenticate`); h2 / h3 ones do not.
 - **`lws_add_http_header_content_length()` adds no `Connection:`
   header**: an h1 response built with it says nothing when the server
   goes on to close because the client asked `Connection: close`.  The
   lws client's digest auth retry reuses the connection unless the 401
   says `close` (a non-pipelined lws client always asks for close), so
   the auth 401 adds the header itself.

## Writeable and POLLOUT

 - WRITEABLE can arrive unrequested (h3 stream writes re-arm the writer;
   h2 WINDOW_UPDATE on stream 0 wakes every child).  Code that parks a wsi
   waiting on a side channel must track completion itself.
 - `lws_has_buffered_out()` counts in-flight (sent, unacked) data as well
   as unsent; `lws_has_unsent_buffered_out()` counts only pending tx.
   Close-flush and deferred completion want the first; "may I write"
   decisions want the second.  Using the first on QUIC streams serialises
   to one fragment per round trip.
 - A server QUIC netconn shares the listen UDP socket and is not in the
   fds table, so `lws_change_pollfd()` on it is a silent no-op.  POLLOUT
   requested by any child during a pass latches
   `io.leave_pollout_active`, overriding a DROP; a child that re-arms while
   it cannot progress spins the loop on the always-writable UDP socket.
 - On a server, every QUIC connection that completed its handshake has a
   bidi stream child from the ALPN migration onwards
   (`rops_alpn_negotiated_quic()`: the old wsi becomes stream 0 under the
   new netconn), whether or not the peer ever opens a stream.  "Idle" or
   "has requests" decided by counting bidi children is therefore always
   "busy" after the handshake.
 - A failed `lws_write()` marks the socket unusable and leaves closing it
   to the caller, and `lws_callback_on_writable()` refuses an unusable
   wsi.  A protocol that keeps such a wsi (a long-lived UDP socket, say)
   waits forever for writeables it will never get.

## TLS

 - **On the OpenSSL family a CA given to a client vhost is added to the OS
   trust store, not used alone** (GnuTLS and Schannel use it alone): the
   vhost still accepts a cert any OS root signed, unless it has
   `LWS_SERVER_OPTION_DISABLE_OS_CA_CERTS`.  Secure Streams trust store
   vhosts have it (api-test-tls-client-trust `--os-trust`, which stands
   the OS store in with `SSL_CERT_FILE`); plain client vhosts and JIT
   trust vhosts are as the app made them.
 - **The OS trust store is loaded by a client ctx's first connection, not
   with the ctx** (OpenSSL family; GnuTLS with
   `LWS_SSL_CLIENT_DEFER_OS_CA_CERTS`), and it blocks the event loop for
   as long as the tls library takes: ~10ms for OpenSSL on linux, ~600ms on
   windows, seconds for wolfSSL 5.9.  It happens in
   `lws_client_connect_2_dnsreq()`, before there is a peer.  Anything that
   moves it later than the connect has a server timing the handshake
   while the client is parsing certs.
 - Never close the fd a TLS object was created with as if it were still
   the wsi's socket: QUIC client TLS is created lazily, and racer
   promotion or socket swaps reuse fd numbers.
 - The TLS close stage must not close over unread rx: send close_notify
   (SHUT_WR), then read and discard until FIN, as for plaintext.
   Otherwise the kernel aborts the connection and drops the tail of what
   was flushed just before.
 - All ALPN handling happens once, in `lws_ssl_client_connect2()`, after
   the peer is confirmed; backends don't do it.
 - Running vhosts pick up renewed certs without restart: vhosts watch
   their cert files and swap the TLS ctx (old one retired by refcount).
   Grace period is `info->tls_cert_grace_secs`.
 - A backend refuses an unsafe mTLS vhost config in
   `lws_tls_server_client_cert_verify_config()`, called from
   `lws_tls_server_vhost_ctx_setup()` at creation and at cert rotation,
   not in `certs_load`: look there before filing a missing refusal.
 - **openssl client SSL_CTXs are shared** between client vhosts whose
   creation parameters hash the same, so a per-vhost trust change after
   creation (`lws_tls_client_vhost_extra_cert_mem()`) reaches every vhost
   sharing it (G-392).
 - **An http tls server's handshake is bounded by `timeout_secs`
   (`PENDING_TIMEOUT_SSL_ACCEPT`), its request head by the header table
   hold:** the ah is attached only when the accept completes, arming
   `PENDING_TIMEOUT_HOLDING_AH` (`timeout_secs_ah_idle`, 10s) from there.
   Before that, the ah came at adoption and its hold covered the
   handshake too, so a burst of accepts signed serially on a slow board
   (riscv mbedtls 2.28, Windows Debug mbedtls) was killed at ~10s as
   TIMEDOUT WAITING 25, and a peer that never finished its handshake
   pinned an ah.  A connection alpn made h2 takes no ah of its own at
   all, only its streams do, and waits for the peer's first frames under
   `timeout_secs`.  api-test-http-tls-ah covers both.  A slow handshake can
   be reproduced with a slow key and the process on one shared core
   (`taskset -c 3` with two busy loops on that core).
 - **BearSSL judges a chain fail-fast, dates first**: `br_x509_minimal`
   stops at the first problem, and in each cert it reads the dates before
   the subject, the key (which is what verifies the cert below) and the
   SAN.  So `BR_ERR_X509_EXPIRED` means nothing after the dates was
   checked, and BearSSL's `get_pkey()` is NULL for any result but OK /
   NOT_TRUSTED.  A relaxation can't be done by forgiving the result in
   `wrap_end_chain()`: it has to stop the error arising, as the time
   source `lws_tls_client_connect()` sets for `LCCSCF_ALLOW_EXPIRED` /
   `LCCSCF_ALLOW_INSECURE` does.  A cert naming a trust anchor as its
   issuer but signed by another key ends as NOT_TRUSTED there, not
   BAD_SIGNATURE.
 - **`LCCSCF_ALLOW_INSECURE` is not the same everywhere**: gnutls,
   mbedtls and bearssl forgive every chain problem for it; the openssl
   backend forgives only an unknown issuer / unverifiable leaf, so an
   expired cert is still refused there without `LCCSCF_ALLOW_EXPIRED`.
   api-test-tls-client-expired pins what the flags forgive.
 - **A server reached by its address** needs the cert to have it as an
   iPAddress SAN, and not every library looks: BearSSL never does, nor
   mbedtls before 3.5 (Sai still builds 2.28).  lws matches it itself
   there, from the cert the backend already holds
   (`lws_mbedtls_verify_result()`, bearssl's `wrap_end_chain()`).  A tls
   test that dials an address passes on the big libraries and fails on
   those two if a new backend path forgets it; api-test-tls-client-trust
   has both the address the cert has and one it lacks.

## Raw connections

 - **`listen_accept_role` / `listen_accept_protocol` do nothing without
   `LWS_SERVER_OPTION_ADOPT_APPLY_LISTEN_ACCEPT_CONFIG`** on the vhost:
   what it accepts is http, which answers a tls hello or anything else
   that isn't a request with a 400 at once.  A test's "server that never
   says anything" made without it is not silent (api-test-dlo-ui was
   passing only because of that 400).
 - **Raw-skt connections get no timeout at all**: accepted or reached by
   http fallback, they have `NO_PENDING_TIMEOUT` set before the adoption
   callback (ops-raw-skt.c, server.c `lws_http_to_raw()`), so a raw
   protocol must set its own idle timeout (the raw-proxy plugin does,
   G-295) and flow-control its rx (G-586, G-587).
 - **CONNECT needs a CONNECT mount** (`LWSMPRO_CONNECT`,
   `"origin": "connect://<protocol>"`, mountpoint = `host:port`) since
   G-002; anything else gets 405.  A raw connection has a validity timer
   only where lws started one (today, a CONNECT mount): there
   `lws_validity_confirmed()` restarts it via
   `_lws_validity_raw_keepalive()`, elsewhere it does nothing.  Raw has no
   ping of its own, so the protocol must confirm more often than the
   hangup time (default 50s).  A rebind (SNI, Host:, :authority) moves a
   server wsi's inherited `retry_policy` to the new vhost's and re-arms a
   running validity timer (G-222).

## WebSocket rx

 - **ws RECEIVE data is never NUL-terminated**, and the client rx buffer is
   malloc'd once and reused: `%s` on it prints stale bytes or reads past
   the end (G-621).  Log with `%.*s` and the length.
 - **An unsolicited ws PONG calls `lws_validity_confirmed()`** (ops-ws.c):
   a peer that never reads but sends PONGs is never hung up by the
   validity timer, so tx-stall protection has to be the protocol's own
   (G-576).  Conversely a ws peer paused with `lws_rx_flow_control()` is
   hung up by the validity timer (default ping 40s, hangup 50s), on both
   server and client sides: a test pausing a connection longer sees it
   closed.  And a paused peer can leave many MB queued in an autotuned
   loopback buffer that takes seconds to drain once resumed: bound what a
   test sends into a paused connection (G-681).
 - **A RECEIVE is not a message, and its UTF-8 may be partial.**  ws rx
   UTF-8 validation (default for TEXT) only insists on a complete
   sequence at the end of the final fragment: a non-final fragment, or a
   chunk of a frame bigger than the rx buffer, can end mid-character
   (ops-ws.c).  A protocol that stores or relays each RECEIVE as a whole
   message must reassemble (`lws_is_final_fragment()`) or validate it
   itself with `lws_check_utf8()` before echoing it as TEXT (G-379).
   BINARY frames are never UTF-8 validated: relaying one as TEXT without
   checking `lws_frame_is_binary()` breaks every receiver (G-450).
 - A server's ws RECEIVE is capped by one read, `pt_serv_buf_size -
   LWS_PRE` (4096 by default, 8192 in lwsws), not by the protocol's
   `rx_buffer_size`: anything bigger always arrives in pieces
   (io/service.c).  A protocol that refuses pieces caps its messages there.

## Logging secrets

 - Header values go through `lws_http_hdr_log_value()` (credential
   headers, urlargs and unknown names: length only; paths lose the
   query) and paths through `lws_http_log_path()` since G-350 / G-351.
   New log sites must use them; never hexdump key, PEM, cookie, token or
   metadata buffers at any level (G-345, G-349).

 - Secret buffers (keys, DER, PEM, session tickets, ECDH secrets) are
   wiped before free in every TLS backend since G-349 (24e8da514 openssl,
   45ce40b50 gnutls, f60d12dad mbedtls, 5c59cdb13 bearssl, ce6ca0b17
   schannel, b94714bff openhitls); the last four were not compiled here,
   only in Sai.
 - `private-lib-tls.h` and the backend headers are included early in
   `private-lib-core.h`, before `lws_free` / `lws_free_set_NULL` are
   defined: a static inline in a TLS backend header can't use them, put
   such helpers in a .c file.

## QUIC io state

 - **Resource bounds must be per connection, not per pass or per frame**:
   h2 and h3 now spend a per-connection reset budget
   (`lws_mux_reset_budget_spend()`, vhost `mux_reset_limit` /
   `mux_reset_window_secs`; G-646, G-647), and QUIC holds peers to the
   advertised stream limit (`max_streams_*_adv`, coalesced MAX_STREAMS).
   Since G-648/G-649 an ACK frame is one walk of the in-flight lists (kept
   in packet-number order; a Retry puts in-flight Initials back in
   pending), only a packet's first ACK frame is acted on, in-flight is
   capped at `LWS_QUIC_IN_FLIGHT_MAX`, only the last PATH_CHALLENGE is
   answered, and an owed ACK never lets other frames past cwnd/pacing.
 - The close flow (sansio/close.c) skips `close_via_role_protocol` at
   `LWS_CLOSE_STATUS_NOSTATUS_CONTEXT_DESTROY`.  QUIC has no transport
   close, so `rops_close_kill_connection_quic()` sends the one
   CONNECTION_CLOSE itself then (a55fa7510); without it, a peer whose
   last packet from us crossed a NAT rebinding probed a dead path, and
   qir's rebind-port failed with "PATH_CHALLENGE without a PATH_RESPONSE".
 - When a QUIC connection moves to a new wsi on ALPN negotiation (h3,
   lws-quic), only what `lws_io_udp_transfer_socket()` copies explicitly
   moves: any new per-connection io state (peer stack, relay port, relay
   proof...) must be added there too (G-359, 7e91787ff).
 - An event lib without `migrate_wsi` gets its per-wsi data `memcpy`d to
   the new wsi.  Any evlib whose per-wsi data names its wsi, or is
   registered with the loop by address, must implement it (uloop does
   not: G-471).
 - **QUIC connection IDs** (cid-quic.c, 0c690b406): only a CID in
   `qn->loc_cids` reaches a connection, both in the listener's
   `lws_quic_find_child_by_dcid()` and in the short header check, so a new
   kind of CID must be added there.  Every CID lws issues is
   `LWS_QUIC_CID_LEN` (8): short header DCIDs are read at that length before
   the connection is known.  Reset tokens for them use the listener's vhost
   secret, as the resets the listener sends do.  Watch CIDs on the wire with
   `quic_cid_rotate` (api-test-quic-cid).
 - **QUIC passthrough relay state is under the context lock** since
   G-482 (161039597): entry points take `lws_context_lock()`, helpers
   assert it, and a pending Initial is driven only by the listener it
   arrived on.  Keep the cx -> pt -> vhost lock order when adding paths.

## Accept gating

 - Only TCP listen sockets (`role_ops_listen`) are ever paused; QUIC and
   passthrough relay UDP sockets carry established flows and never are
   (G-361, eac559ac5).  `lws_accept_listener_open()` is the single
   decision for both the TLS restriction gate and the fds-full pause.
   A server QUIC connection takes its TLS slot only at address validation
   (io op `tls_quic_admit`, `LWS_IO_OPS_ABI_VERSION` 4): spoofed Initials
   never consume slots.

## Vhost selection

 - Host / :authority / SNI / passthrough vhost selection is scoped to the
   accepting listener since G-329 (36126a218): `lws_select_vhost*()` take
   the accepting vhost and only consider `lws_vhost_shares_listener()`
   vhosts.  `lws_vhost_bind_wsi()` returns nonzero when it refuses a move
   (a connection bound to a protocol the new vhost lacks, G-330): every
   caller must act on it (drop, 421, reject).
 - An h3 vhost with `iface` had no quic listener before 65b2f2a40 (the
   quic listener did SO_BINDTODEVICE unconditionally: "unable to create
   INET socket 19"); now only with `.bind_iface`, like tcp.
 - **`lws_create_adopt_udp()` looks its `ads` up in DNS unless it is a
   numeric address**, and an address string can't carry an ipv6 scope.  An
   h3 vhost whose `iface` is a name gave it that name, so it had no quic
   listener (`q: 'eth0'` in the adns dump at `-d 1039`).  Its quic
   listeners now bind what getsockname() says of its tcp ones, with
   `lws_create_adopt_udp_sa46()`.  A vhost being created is not on the
   context's vhost list yet: `lws_vhost_foreach_listen_wsi()` doesn't
   see its listeners.
 - **A vhost with an `iface` name listens on one address of it per af**,
   the one `lws_interface_to_sa()` gives: the last ipv4 one and the first
   ipv6 one in getifaddrs() order.  Linux lists ipv6 ones widest scope
   first, and the newest first among those, so a global one wins over the
   link-local, and a new global one over an older.  With netlink, the
   listen socket moves when the iface loses its address, or has a wider
   ipv6 one than link-local, not when it only gets another
   (`lws_listen_wsi_iface_moved()`).  To see it: `unshare -rn`, a dummy
   iface, the test server with `-i`, and `ss -Htln` after each `ip addr`.
 - A raw TLS client (method "RAW" with `LCCSCF_USE_SSL`) gets
   RAW_CONNECTED after the handshake, SNI from `i.host`; delaying the
   request from a sul lets a test destroy a vhost in between
   (api-test-vhost-listener-scope proto-moved).

## Lists

 - `lws_start_foreach_dll_safe` survives removal of the current entry
   only.  Removing the cached next inside the body trips the dll2
   generation guard: an assert abort in builds with asserts (Debug, or
   CMake build type None), a log and restart from the head with NDEBUG.
   A "UAF from a stale _safe next" is really an assert DoS / revisit
   (G-312, api-test-h2-parked-rx).  Walks whose body can free arbitrary
   members move the list to a local owner and take from its head.
 - A sweep that fails queued work must not call its owners back from
   inside the sweep.  The callback is user code: it can add to the head of
   the list being walked, which the walk doesn't revisit, free the cached
   next, re-enter whoever called the sweep, or be the very completion the
   sweep was called from.  Take the thing going away out of reach first,
   then hand each victim to its own event loop.  Async-dns removing a
   nameserver does it with `lws_adns_q_finish_later()`, and leaves a query
   with `q->completing` to whoever is finishing it
   (api-test-async-dns-ns-remove).

## Client connect

 - **Headers user code adds in `CLIENT_APPEND_HANDSHAKE_HEADER` are re-sent
   to any redirect target**: only the cookie jar and digest credentials go
   through `lws_client_redirect_creds_ok()` (G-614).  Use the
   CLIENT_HTTP_REDIRECT callback / `lws_client_redirect_info()` to judge.
   `lws_http_rel_to_url()` passes absolute `file://` references through.
 - **A restart is a second connect for vhost choice.**  Redirects, auth
   retries, QUIC->TCP and address fallback go through
   `lws_client_transport_rebind()` (close.c), not connect.c: a rule like
   "JIT trust only when the app gave no `i.vhost`" enforced only at
   connect is bypassed by a 302 (G-407).

 - **`i.pwsi` is not cleared when the client wsi closes**: it is written
   at connect and NULLed only on a connect failure.  Track closure by
   the wsi's final callback on its own protocol, not by watching `*pwsi`:
   since G-298 (ccd5e26a0) every client wsi gets exactly one
   CLIENT_CONNECTION_ERROR (never connected) or CLOSED, including during
   context destroy.  `LWS_CALLBACK_WSI_DESTROY` only goes to
   protocols[0].  A wsi's timers are cancelled after its vhost unbind
   (1af9d316b), so PROTOCOL_DESTROY arming one on a dying wsi is safe.
 - `lws_client_stash_to_headers()` keeps `wsi->stash` until close in
   every build (it used to free it early with SOCKS5).  Read the address
   with
   `lws_wsi_client_stash_item(wsi, CIS_ADDRESS, _WSI_TOKEN_CLIENT_PEER_ADDRESS)`.
 - Whether credentials may follow a client redirect is decided only by
   `lws_client_redirect_creds_ok()` (https with strict verification, same
   host or a subdomain, or an SS policy `redirect_credentials_to` entry).
   New credential-bearing paths must go through it (G-027).
 - Happy-eyeballs racers for a QUIC-first attempt are TCP.  Client job
   drivers that advance on COMPLETED must ignore a previous job's late
   CLOSED: after an h3 → h2 fallback, the h2 stream's CLOSED arrives a
   service pass after its COMPLETED.
 - An h2 client request moves to a new stream wsi at the SETTINGS
   migration (http2.c, `h2n->swsi`), so per-request state kept on the
   client wsi must be copied there explicitly.  `client_no_follow_redirect`
   is; the redirect counter was not, and reset to 0 on every redirect that
   needed a new connection (G-026).  h1 and h3 keep the request on the
   same wsi.
 - **A role's `client_bind` returns 1 for "I took the wsi"**, 0 for "not
   mine", and below zero to fail the connect.  Returning 1 on an error
   path, as the quic one did, has the caller go on with a wsi whose
   `role_ops` is NULL and crash on it.  `connect2.c` binds a wsi again
   that is already in the quic role (a learned alt-svc): a failure there
   must leave what the role's close will free, a failure before the role
   was set must free what the bind made.

## State machines

 - Attribute bits in the wsi state word must survive
   `lws_role_transition()`, which rewrites the whole word.
 - Bools that some resets clear and some don't are a hazard; prefer state.
 - The halves are called "sansIO" and "IO" (not "core", which means
   `lib/core`).  Transmit is a pull: IO asks the role for bytes; app data
   from `lws_write()` is the one push, framed in place in `LWS_PRE`.
 - A no-socket harness must never call `lws_service()`: it enters the real
   poll() and blocks until the next sul.
 - Renaming member accesses across the tree: never include `plugins/`
   (they can't see `struct lws`), and audit directories no local build
   compiles (`plat/windows`, freertos, optee, ...) before committing.
 - ws has two writeable paths, h1 (`rops_handle_POLLOUT_ws()`) and the mux
   one ws over h2 / h3 uses (`lws_ws_mux_child_pollout()`), and two rx
   parsers, server (`server-ws.c` / `ops-ws.c`) and client
   (`client-parser-ws.c`).  The client handshake offer is composed twice
   too (h1 in `client-ws.c`, h2 / h3 in `http2.c`), with the accept checks
   in a third place.  Fixes have repeatedly landed in only one of each set
   (G-036, G-040, G-041, G-042, G-044): check the twins.
 - At MQTT CONNACK the whole `wsi->mqtt` struct, including per-connection
   client settings (`client.qos2_state_ops`, `id`, `aws_iot`), moves to
   the sid 1 child and the network wsi gets a fresh zeroed one
   (`mqtt.c`, after `w->mqtt = wsi->mqtt`).  Parser code reading
   `wsi->mqtt->client.*` on the network wsi after CONNACK sees nothing
   (G-037).

## Secure Streams

 - **A streamtype's `tls_trust_store` is all it trusts**: the vhost made
   for the store has the OS trust off on every tls library.  A streamtype
   with no trust store uses the OS trust, on `_ss_default`.
 - **The SS proxy's peer-credential check covers only abstract (`@`)
   sockets**: a filesystem-path proxy socket with no `ss_proxy_perms` is
   protected only by the umask (G-599).  An SS tx callback's returned
   `*len` is not checked against the length offered (G-598).
 - **`__default`'s endpoint is `${endpoint}`, and an app setting it to a
   `file://` url is a designed use** (lhp/dlo, 39 api-test-lhp-dlo tests).
   A rule treating any substituted endpoint as untrusted breaks it; trust
   has to follow where the metadata came from (G-372).  Since G-600, an
   outside value substituted into a partly-literal endpoint (any template
   other than exactly `${name}`) cannot carry `: / \ @ ? # [ ] %` or NUL,
   so it can't give a port, IPv6 literal or path; a whole-`${name}`
   endpoint is exempt (msspc-hello_world-local relies on it).
 - An SS rx callback can get `len == 0` with a NULL `buf` at EOM; a
   `memcpy` from it is a bare SIGTRAP under UBSan (nonnull).
 - An SS handle sees `LWSSSCS_CREATING` exactly once; user code does
   one-time init there.  In sspc, a `DISCONNECT_ME` from any proxied state
   drops the whole proxy link, unlike direct SS.
 - `lws_ss_set_metadata()` binds by reference: don't pass stack buffers.
   The value must outlive every reconnect, not just the first connect;
   use `lws_ss_alloc_set_metadata()` for anything the caller owns (G-143,
   seen by ASan only on the retry path).
 - SS flow windows (`manual_initial_tx_credit`,
   `lws_ss_add_peer_tx_credit()`) only act on protocols with `tx_cr_add`,
   ie, h2 and h3.  On h1 nothing holds the peer back (G-144).  On h3 the
   DATA framing comes out of the stream credit (1024 credit gives ~1022
   payload), so don't wait for an estimated credit of exactly 0 before
   adding more.
 - With retry policy `"none"` (no backoff), an h1 asset fetch whose
   connection closes after the transaction ("transaction completed says
   -1") hits an illegal SS state transition CONNECTED ->
   ALL_RETRIES_FAILED and asserts.  Seen with lws-api-test-lhp-image-flow
   `--alpn h1`, which is why its ctests only cover h2 and h3.
 - The builtin `__default` streamtype is TLS-only and ignores `http://`
   endpoints ("ignoring non-tls scheme"); in-process plain-http tests
   need their own `pss_policies_json` (see api-test-lhp-doc-cache).
 - **How a fetch ends differs by scheme:** http gives rx with EOM (often a
   trailing zero-length one), then `QOS_ACK_REMOTE` or `QOS_NACK_REMOTE`;
   file:// gives rx with EOM then `DISCONNECTED` (before b2b5db174 it gave
   nothing and hung).  An http error page arrives through rx like a good
   payload, so only use what arrived once the stream has ended well (see
   `fontss_finished()` in dlo-font-remote.c).  lws' own file mounts answer
   415 for an extension they have no mimetype for, eg `.mcufont`: give
   the mount `extra_mimetypes`.
 - **lws_dsh flags reshape records:** with `LWS_DSHFLAG_ENABLE_COALESCE`,
   `lws_dsh_alloc_tail()` appends onto the existing tail object; with
   `ENABLE_SPLIT` and `splitat` it cuts a record into several objects and
   only the first carries the header.  Flags are per kind since
   2acd3aa4c: give a record-structured kind
   `lws_dsh_set_kind_flags(dsh, kind, 0)` (G-186); `lws_dsh_empty()` keeps
   them.  A pointer from `lws_dsh_get_head()` has no LWS_PRE headroom
   (the object header sits right before it), so never pass one to a
   transport `_write` / `proxy_write`: copy behind `LWS_PRE` first, as
   `lws_ssproxy_stage_dsh_head()` does.  Transports under the mux get
   `LWS_PRE - 4` (G-203).
 - **Peer credential checks are one-sided by design:** C-630 checks client
   peer ids on the proxy side; the sspc client only logs the proxy's
   uid/gid and does not require it to match (maintainer, G-185).  Any
   local user can squat an abstract UDS name: where the proxy's identity
   matters, use a filesystem-path UDS.
 - **The SS tcp proxy listens on loopback by default** (G-187): with
   `ss_proxy_port` and no `ss_proxy_bind` it binds 127.0.0.1 (::1 with no
   IPv4), and any bind that is not a numeric loopback address (including
   interface names like "lo") is refused unless
   `.ss_proxy_tcp_allow_remote` is set.  The tcp link has no client
   authentication.
 - **A stream's state callback may connect again from inside
   DISCONNECTED or UNREACHABLE**, while the old wsi is still inside
   `__lws_close_free_wsi()`: the handle then has a new wsi and the old
   one still points at the handle.  Whatever reaches a handle through a
   closing wsi must check `h->wsi == wsi` before clearing `h->wsi` or
   telling the handle anything; the ss protocol handlers and the close
   path both do (api-test-ss-reconnect-in-state).  The same callbacks
   come from inside `lws_ss_destroy()`: there `lws_ss_client_connect()`
   and `lws_ss_request_tx()` return DESTROY_ME and start nothing.  sspc
   only reconnects its proxy link from a sul, so it has no equivalent.
 - Server `LWSSSCS_SERVER_UPGRADE` goes to the accepted stream: CREATING,
   CONNECTING, SERVER_UPGRADE, CONNECTED.
 - A body-carrying SS method with a tx callback but no known length is
   sent chunked on h1.

## lhp (html / css)

 - **One context can be laying out several documents at once** (a dlo
   ui's title strip and the page in its body), and the asset lists are
   the context's.  Anything a document does about "assets" must pick its
   own by `ds->lhp`: an asset resumes only the document that asked for
   it, so a document that waits on another's is never woken (it deferred
   its completion on `lws_dlo_ss_assets_active()`, over the whole context,
   until "lhp: a document waits for its own assets only").  api-test-dlo-ui's steps 16 - 18 are the two-document
   case.
 - **`lws_fx_t` between -1 and 0 has `whole == 0` and a negative `frac`**,
   so test the sign with `lws_neg()`, never `whole < 0`.  dlo-rect's
   `isect()` took the square root of -0.25 that way, drawing the top row of
   every unrounded rect ~6.5px left (a9c3ed94e).

 - **An `<img>` that is itself a flex item isn't placed by
   `justify-content` / `align-items`**: it stays at the container's top left
   while text items beside it are placed.  Wrap it in a div (dlo-ui.c does).

 - **lhp drops text laid out below the surface** (`dlo-lhp.c`, "text that
   lands below the surface can never be seen"), and stops there, so content
   meant to be scrolled into view, eg, dlo-ui's dialog panel moved by its
   dlo, silently ends at the display's bottom edge.  Lay it out on a taller
   surface with `rs->layout_h` (the viewport stays the display); dlo-ui sets
   it for the dialog page.  Symptom: the links found after layout stop at
   the last one wholly above the display's height.

 - **A `display: block` `<a>` drew no border** with either `border:` or
   the `border-style` / `-width` / `-color` longhands, in a dlo-ui dialog
   rendered by api-test-dlo-ui; `background-color` on it draws.  The lhp
   settings example shades its hostname "editbox" that way.

 - **The context makes things the first time lhp browses**: the secure
   streams vhost and its tls context, a few KB.  A test checking an lhp user
   gives back its heap must measure across a second pass, as
   api-test-dlo-ui does, or it blames them on the code under test.

 - `lws_display_list_render_line()` calls a dlo's render from the line
   *before* its top (`curr >= co.y - 1`), and skips it (destroying it, if
   not retained) only once `curr > roundup(bottom)`: a dlo's own render
   sees line `bottom` and is where it can tell the raster has left it.  A
   harness sampling per line must count line `top - 1` as "on" the image,
   and a render that yields there is re-entered on the same line.

 - **An asset's flow control window is only enforced over h2 and h3**:
   `manual_initial_tx_credit` means nothing to h1 or `file://`, so a fetch
   that is never given more credit works in api-test-lhp-dlo's local cases
   and stalls for real.  Only api-test-lhp-image-flow (its own tls server,
   h2 / h3, 4KB window) sees it.  Stylesheets bigger than a window stalled
   that way until their fetch was given credit as they were parsed.

 - **lhp looks an image up again by url** (`lws_dlo_ss_find()`) each
   time the parse comes back to its element, eg, retrying while it waits
   for something else, and for a css background each time its element is
   laid out.  An image whose fetch is given back must stay findable
   (`cx->released_images`), or it's fetched again, or duplicated.

 - lwsac chunks come from `lws_malloc()`, so `lws_get_allocated_heap()`
   and `lws_heap_limit_set()` see them (before 4a6f808db they didn't).
   To measure an svg's cost, use `lws_svg_get_heap_peak()`.

 - **lhp / dlo allocate in the bulk arena** (`lws_alloc_arena_set()`,
   PSRAM on ESP32) because their SS callbacks, sul callbacks,
   `lws_lhp_ss_browse_filter()` and `lws_display_list_render_line()` set
   it around themselves.  A new entry point into lhp / dlo needs the same
   wrapper, or what it allocates lands in the scarce internal RAM.  The
   app's render callback is deliberately left out: it blits, and panel
   drivers may allocate DMA buffers lazily.

 - **A retained render skips subtrees by their noted extents**
   (`dlo->ext[]`), noted afresh only by a scan from line 0, or when the
   list's head has none yet.  A band scan lower down (dlo-ui) uses the old
   ones, so a dlo moved between scans must be inside a clipping dlo (whose
   children are never skipped).  Otherwise it's drawn where it was.  Red
   check: api-test-dlo-ui's half-row keyboard drag fails if clipped
   subtrees are pruned.  api-test-lhp-dlo-pan-extents-render compares a
   pruned retained pan against the streaming render, which visits every dlo.

 - **Every loop over document css data counts in `ctx->cascade_ops`**,
   and the work and heap limits all end through `lhp_css_doc_spent()`
   (G-090, G-488, G-520..G-524).  A new loop needs a count and an entry
   in the per-loop bounds comment block in lhp.c, or it becomes the next
   bypass.  Still open: the css kept before the cut-off is bounded only by
   input size (G-089).  One budget step must be O(1) work: a step
   that hides a walk (eg each simple selector scanning all 64 attributes)
   makes the budget meaningless (G-529).  A test bounding `cascade_ops`
   only fences work the fix itself counts: red it by removing the charge,
   not only by reverting to the old library (G-530).  api-test-lhp-dlo
   nesting tops out near 125 user levels (html/body count).
 - **`lhp-ua-css.h` carries compiled selector programs** (G-540): regenerate
   it with lhp-ua-gen from a build with `LWS_WITH_LHP_UA_FLASH` off whenever
   the program format, `LHP_SEL_PROG_FORMAT` or the default css changes.
   Since G-548 a stale header fails the build (`#error`) and the decoder
   bounds-checks and fails closed.  A selector step is at most
   `LHP_SEL_STEP_WORK` (32) units of `sel_work` by construction, so test
   allowances must be tighter than that, with short-value pages, to catch
   anything (G-541, G-547).  `lhp_css_doc_spent()` frees `idxac` the first time it
   finds the budget spent, so never call it inside a cascade's nested
   `style=""` parse.  HTML tag and attribute names are compared ignoring
   case (`lhp_buf_is_tag()`, G-667).  Red-check a charge by turning it into a bare
   `ctx->sel_work += n`: deleting the call also deletes the count, so the
   test can't see it.  The `#id`, tag and `=`-family charges have no
   fencing test yet (G-606).  To test private lhp functions against old/new
   lhp.c, a harness can `#include` lhp.c and link ahead of the static
   library.

## lejp

 - Since 2021, element paths of a scalar array `x` are `x[]`, which never
   match a reflex spelled `x`.  When adding a scalar-array key to a lejp
   token list, add the `key[]` reflex too.  Otherwise a later
   trailing-wildcard reflex (`s[].*`) silently hijacks elements 2..n.
 - A catch-all like `"s[].*"` matches every deeper path.  Every nested key
   needs its bare `"s[].*.<key>"` entry too.
 - A trailing `*` eats everything including dots: put `"x.*.*"` before
   `"x.*"`.
 - '#' comments are opt-in (`LEJP_FLAG_FEAT_COMMENTS`).  Out-of-tree users
   parsing hand-edited JSON need to set it after `lejp_construct()`.
 - Callbacks must not return positive values for things that aren't
   errors: positive returns at value end abort the parse.
 - Scheme / keyword tables indexed by position drift from their enums; use
   `{prefix, ENUM}` pairs.
 - **Without `LEJP_FLAG_FEAT_STRICT_KEY_CHARS` a key containing '.' can
   match a deeper member pattern** while the enclosing object was never
   opened (SS policy, lejp-conf: G-395, G-399).  lwsws can't set the
   flag (it needs keys like `".zip"`), so callbacks that write to a
   "current object" must check it exists (and is the right depth).
   At PAIR_NAME `ctx->sp` is the depth of the object holding the key
   (document 0, array 1, element 2); a string value adds one.  A middle
   `*` in a match pattern stops at `.` or `[`.  `path_match` is not
   cleared when nothing matches, so a stale match can survive into the
   next key (policy-json.c checks depth for this, G-395).  The same way,
   the elements of `"x":[1,2]` arrive with `path_match` still at `x`
   unless `x[]` is in the path list: a scalar claim's callback must check
   `ctx->sp` (0 for the value of a top-level member; a number in an array
   below it has 1).

## lws_struct

 - **A struct parsed from peer JSON is not validated.**  String members
   the peer omits stay NULL, integers go through atoi() with no range or
   sign check, and malformed nesting can build a different tree from the
   document (G-437, G-440, G-441, G-442).  Consumers NULL-check every
   string member and range-check integers themselves.

## DHT transport sequencer

 - **Since G-496 (77f521905) a sequencer in use is never recycled**:
   `dht_ts_in_use()` (in a callback, a proven rx session, or unacked tx)
   protects it, and when every slot is in use a newcomer is refused (first
   chunk dropped, send gets `LWS_DHT_SEND_REFUSED`).  Recycling and
   idle-out of a sequencer with unacked data end through
   `dht_on_state_change()` (WRITE_FAILED).  Since G-518 (cece1fe81) a
   proven rx session counts as in use only within 3s of in-order new
   data (duplicates don't refresh it), unproven sequencers are recycled
   first, and a failed sequencer leaves the table before WRITE_FAILED so
   a resend from the handler is QUEUED.  A consumer that fans out
   (eg a dht-dnssec zone fetch, up to 65 hosts) must handle REFUSED
   (G-508).
 - **Strangers (peer spoke first, not a good routing node at that
   endpoint) may hold at most `LWS_DHT_TS_STRANGERS_MAX` (32 of 64)
   sequencers**, and the oldest stranger gives way after 10s even in use
   (G-525).  Since aefb7f447 stranger status is decided when a receive
   session is proven (`lws_dht_ts_session_admit()`), not at creation, so a
   peer proving a session on one of our sequencers counts too; `born` is
   when the slot was taken.

 - **Session model (G-133 / G-141):** a receive half binds to the tid of
   the first chunk it takes; only that tid feeds it and our acks echo it.
   A chunk with another tid gets a `"ch"` challenge, and only a chunk
   echoing `ch` replaces the session (reset to offset 0).  Look up with
   `lws_dht_ts_find()` (no refresh) and call `lws_dht_ts_touch()` only
   after the session or nonce check, or stale sequencers stay alive.
 - `stats.ack_offset` belongs to the send half, `stats.rx_offset` to the
   receive half (G-140).
 - **Sequencer callback contract** (G-181): `on_rx_data` and
   `on_state_change` are called last and may destroy the sequencer;
   `tx_chunk` and `tx_ack` must not.  In the DHT, `lws_dht_ts_t.in_cb`
   keeps a sequencer that is calling back from being recycled by the LRU
   cap in `dht_ts_create()`; new code calling back into a consumer from a
   sequencer must set it, and pass a copy of the peer address, never
   `&dts->sa`.
 - **`peer_proven` is about the send half only.**  Every receive session,
   first or replacement, binds only to a chunk echoing the `"ch"`
   challenge (G-204); "known good node at that endpoint" proves the
   routing entry, not that a datagram came from that node.  Hand-driven
   raw test peers must answer the challenge on their first chunk: copy the
   8 bytes after `d1:rd2:ch8:` and resend with `2:ch8:<ch>` ahead of
   `4:data` (`sr_challenge()` in api-test-dht-seq-reentry,
   `q_queue_chunk()` in api-test-dht-krpc).
 - **Only 10-byte "sq" + nonce tids are answered** (G-213): a chunk with
   any other tid (v5.0.0's fixed `sqnc`, forgeries) gets no reply, since
   v5.0.0 read a challenge as an ack of offset 0 that reset its
   retry count (endless retransmit).  Note `parse_message()` zeroes `mp`,
   so a missing offset parses as 0, not ~0, whatever the caller preset
   (G-217).  Hand-driven raw test
   peers must use "sq" + 8 bytes as their session tid or they are ignored.
 - **Search policy (G-158 / G-211 / G-216):** a get_peers reply is
   recorded through `search_record_reply()`, for the entry asked at that
   endpoint whatever id it claims; an endpoint introduces once per search;
   the replier is recorded before its
   nodes list; only the 8 closest replied candidates are protected; the
   backlog keeps failure counts; failed endpoints are remembered per
   search; a search ends `LWS_DHT_SEARCH_MAX_SECS` (300s) after it starts.
 - **Unproven peers** get their first chunk plus at most
   `LWS_TS_UNPROVEN_TX_ALLOWANCE` (1536) bytes beyond what they sent us
   until they ack; the rest is held and flushed on proof (G-182).
 - **`find_node()` matches by id only:** any `find_node(id)` then
   `mark_as_pinged()` must also check the node's endpoint is the one the
   request went to (G-179).

## Plugins and stubs

 - **Every vhost lists every plugin protocol, but one is instantiated only
   where it is asked for** (a pvo naming it, or
   `LWS_SERVER_OPTION_VH_INSTANTIATE_ALL_PROTOCOLS`).  lws's own "system"
   vhost asks for none (api-test-system-vhost).  With
   `LWS_WITH_PLUGINS_BUILTIN`, which `LWS_WITH_DISTRO_RECOMMENDED` turns
   on, every context of every test has all the plugins, so a
   `PROTOCOL_INIT` that does real work costs every vhost that
   instantiates it: protocol_webtransport_test fills and hashes 4MB, 80 -
   100ms here and up to 2.7s under gcov on an arm builder.
 - **dht-dnssec `fetch_zone`:** the fetch cb is called while the request
   is still listed, so cancelling from inside cb is a use-after-free; a
   cancel with domain NULL drops every request with that opaque (G-220).
   auth-dns with dht-dnssec only works on the same vhost:
   `get_dnssec_vhd()` resolves to the caller's own vhost.  `is_fail`
   in the fetch args fails an opaque's requests with one
   `LWS_DHT_DNSSEC_FETCH_TIMEOUT` cb each; auth-dns uses it when the last
   query waiting on a domain times out (G-224).  The stand-in
   lws-dht-dnssec protocol in api-test-auth-dns-zonedir can take fetches
   that never answer, to test auth-dns fetch handling without a DHT.
 - **dht-dnssec fetches open only for an RSP from a host the GET went to**
   (G-153): tests that hand-make a `lws_dht_dnssec_fetch_req` must record
   the responder with `dht_dnssec_fetch_req_send()`.
 - **vhost destroy order:** every instantiated protocol's PROTOCOL_DESTROY
   runs before any per-vhost data is freed (lib/io/vhost.c), so a
   protocol's destroy may still use another protocol's per-vhost data on
   the same vhost.
 - **lws-login renewal objects** (`pending_login_refresh`) are bounded per
   vhd and per host, released when their browser leg closes, and at
   PROTOCOL_DESTROY (G-166, G-167).  A new path that parks a browser wsi
   on a side channel must do the same.  Renewals start only for an
   `auth_refresh_session` of exactly 64 hex characters, so test fixtures
   expecting one must use that shape.
 - **lws-login uses the page URL itself as redirect_uri** and posts the
   token to `<page path>/.lws-login-sso`; changing redirect_uri matching
   in the auth server changes lws-login's contract too (G-112).
 - **auth-server 2FA in tests:** a TOTP code is good for one login per
   30 s, so back-to-back two-step logins in a test use backup codes (the
   lwsws-oauth "limits" scenario does).  Step 1 of a two-step login
   strikes the host; a completed step 2 from the same host and account
   within 120 s gives exactly that strike back (G-223).
 - **lws-login's cookies (`auth_session`, `auth_csrf`) are unprefixed and
   usually Domain-scoped**, so siblings can write them: shape-check values
   read from them before re-emitting them anywhere (G-168).
 - In a privileged stub, when one request type hardens its file access
   (private-dir fd checks, O_NOFOLLOW, regular-file and size checks),
   check every other request type in the same stub: they usually still
   open paths directly (G-098, cert-dist client `get_hash`).

 - The interceptor's cookies carry a `__Host-` prefix even over plain
   http and must be sent back under that name (B56, api-test-captcha-login).
 - Seen by B56: a plugin protocol's init (and its vhd) happened after the
   first service turn, not at `lws_create_vhost()`; a test that needs the
   vhd must service once first.
 - `PROTOCOL_INIT` comes once per vhost instantiating the protocol, so it
   is wrong for once-per-process work.  Use `lws_plugin_protocol_t`
   `.init` / `.deinit` (called once per context).
 - **A `PROTOCOL_INIT` that returns nonzero gets no `PROTOCOL_DESTROY`**:
   `lws_protocol_init_vhost()` just frees the vh priv.  Anything init did
   before the step that failed, a sul inside the vhd, a global or another
   object pointing at it, an attach, has to be undone on the way out, or
   it is a use-after-free that only shows when the sul fires
   (lws-dht-dnssec's 300s rotation, seen only on a builder whose ctest
   run lasts that long).  Route init failures through the same teardown
   PROTOCOL_DESTROY uses.
 - **An app running its own poll loop (`LWS_WITH_EXTERNAL_POLL`) must poll
   `lws_service_wake_fd()` itself**: it belongs to no vhost, so
   `LWS_CALLBACK_ADD_POLL_FD` never announces it.  Without it, whatever
   arrives by `lws_cancel_service()` (async queue file reads, smd,
   `lws_wsi_handoff()`) waits for an unrelated wake: "headers at once,
   body seconds later" on Sai's sys-extras, which has EXTERNAL_POLL and
   ASYNC_QUEUE together.  A short usleep in the worker before it posts its
   result makes such a race show on a fast machine.
 - Composing a plugin (`LWS_PLUGIN_STATIC`, listed in `info->plugins`) is
   legitimate; lws then drops a builtin or dlopened plugin of the same
   name.  Composed plugins' protocols go on vhosts via `info.pprotocols`.
   `_BUILTIN` plus composed gives two copies with separate statics.
 - A test-built protocol plugin (`libprotocol_<base>.so`) needs
   `target_compile_definitions(... LWS_BUILDING_SHARED)`, or
   `-fvisibility=hidden` hides its export.
 - Stubs don't take pvos.  Spawned stub children get cwd `/` and no
   environment, so relative plugin dirs don't work in them.
 - `PROTOCOL_DESTROY` is not delivered to protocols a plugins-build vhost
   never instantiated: core protocols injected into every vhost tear down
   their per-vhost state in vhost destroy instead.
 - `lwsac_unreference()` only frees (and NULLs the caller's pointer)
   when the lwsac is detached and the count reaches 0; otherwise the
   caller's pointer is left set.  Clear your own copy after unreferencing
   or a later use is a use-after-free (seen under ASan in B42's deaddrop
   work).
 - `lws_serve_http_file()` takes its extra headers already encoded with
   `lws_add_http_header_by_name()` on the same wsi; that works on h2 too.
   A `callback://` mount gets the GET with the URL part after the
   mountpoint as `in`.
 - deaddrop serves downloads itself from a `callback://lws-deaddrop`
   `get` mount (G-282), never as a file mount: deployments using a file
   mount on the upload dir must change it.
 - A test that drives plugin internals with a `struct vhd` of its own
   (eg on the stack) must run that plugin's PROTOCOL_DESTROY teardown
   itself on every exit, or LSan fails it on allocations the plugin
   frees in real use (G-226, api-test-dnssec-monitor-inventory).
 - Logic in plugins with no end-to-end test (eg ACME) goes in a separate
   testable file (`acme-json.c`) that an api-test compiles in.
 - On esp32, `esp_get_free_heap_size()` (the footprint dump's "heap free")
   is summed over several regions and the holes between allocations: a
   29KB request failed with 47KB free.  Judge whether a big buffer (png
   inflate window, jpeg line buffer, mbedtls in-buffer) fits by the dump's
   "largest free block" line, not the free total.
 - Shared stream state (`wsi->txc`, `mux`) exists for h2 *or* QUIC, but
   older code that fills it may be guarded by `LWS_ROLE_H2` alone: in an
   h3-without-h2 build (the esp32 lhp examples) that silently dropped
   `manual_initial_tx_credit`, so h3 streams had no rx flow control.
   Host CI builds have h2 too and won't show it; build-claude-noh2 does.
 - mbedtls `MBEDTLS_SSL_KEEP_PEER_CERTIFICATE` (~6.7KB per connection on
   esp32) looks droppable but isn't: the mTLS server gate, the public
   `lws_tls_peer_cert_info()` and the TCP JIT-trust decision
   (`tls-client.c`, only when a peer cert is present) all read it after
   the handshake.  Turning it off silently disables JIT trust.
 - A client's response status lives in the ah (`ah->http_response`).
   Anything that lets a client wsi's ah go before the transaction ends
   must snapshot it (h2 / h3 do, into `wsi->http.cli_response`).  On an
   h1 client, `lws_http_headers_detach()` at ESTABLISHED looks, from the
   code, to still free the ah under
   `lws_client_interpret_server_handshake()`, which puts it back on the wsi
   after the callback; on h2 that was an ASan heap UAF until 0c202edae.
 - Our h3 qpack encoder / decoder streams are opened on first use by
   `lws_h3_qpack_stream()` and are NULL until then; lws' encoder never
   inserts, so normally only the decoder one ever opens, after a peer
   insert.  Don't assume `cwsi_qpack_enc` / `_dec` exist.
 - Only poll() (and glib) report a pipe's far end closing while no events
   are asked for on it.  libuv stops the watcher when lws asks for no
   events, so the write side of a spawn's stdin never sees HUP: the reap
   must not wait on it (ccf735b83).  Any idle write-only fd has the same
   problem.  Re-run a suite on another event lib with `LWS_EVLIB=uv ctest
   ...`; api-test-spawn-resources has a variant for each built event lib.
 - A spawned child that exits while something it started still holds its
   stdio is not noticed until its timeout: the reap only runs `wait4()`
   when a pipe closes, its sul_reap or the timeout fires.
