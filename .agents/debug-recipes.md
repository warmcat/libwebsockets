# Debug recipes

Ways to force or observe behaviour that local runs normally hide.  Prefer
these, plus reading, over brute-force looping.

## Network conditions without root

 - `unshare -rn` gives a private network namespace with no root.  Bring
   `lo` up, then use netem on it (give the full path, `/sbin/tc`, since it
   may not be on PATH there):

   ```
   unshare -rn sh -c 'ip link set lo up; /sbin/tc qdisc add dev lo root netem delay 750ms rate 10mbit limit 25; ...'
   ```

   This reproduces QUIC interop delay / bandwidth / loss cases.  It cannot
   simulate NAT rebinding.  Some kernels have neither `netem` nor `prio`:
   `tc` says "Specified qdisc kind is unknown".  `nft` may still work in
   the namespace.
 - **The lws DHCP client end to end**: it has no ctest (it needs a
   `PF_PACKET` socket and to configure an interface), but `unshare -Urn`
   gives both.  In the namespace, `ip link add v0 type veth peer name v1`,
   bring both up, answer DISCOVER / REQUEST on `v0` from a small scratch
   responder on an `AF_PACKET`, `SOCK_DGRAM` socket (it sees the IP header
   on, as the client does), and run `lws-api-test-dhcpc -i v1`, or a
   scratch client built with the library's `flags.make` against
   `libwebsockets.a` to see private state.  A lease of 20s renews at 10s.
   Don't give `v0` an address in the leased subnet: the lease's router is
   then local and `SIOCADDRT` fails with ENETUNREACH.  `ip -ts monitor
   route` shows what a renewal does to the routes; the kernel reports no
   deletion for routes lost to an interface going down, only their
   return.
 - **Force h3 → h2 fallback**: loopback QUIC always wins otherwise.  In
   the namespace, drop UDP to the server's port with nft:

   ```
   unshare -rn sh -c 'ip link set lo up; nft add table inet t;
     nft add chain inet t out "{ type filter hook output priority 0; }";
     nft add rule inet t out udp dport 7681 drop; exec ./the-test ...'
   ```

   With netem and prio, a `prio` qdisc with netem `loss 100%` on one band
   and u32 filters `match ip protocol 17 0xff` steering to it does the
   same.  In a test, put the `udp_tx_loss` fault on one client connection's
   `lws_client_connect_info.fic`, as api-test-ws-close's fallback legs do.
 - **Close-path data loss**: clamp the receiver's `SO_RCVBUF` (or small
   `tcp_rmem` / `tcp_wmem` in a namespace) to make Linux behave like
   macOS, then check the receiver got every byte.
 - **A real send error on demand**: send twice in one pass on a
   `connect()`ed UDP socket to a loopback port nothing listens on.  On
   Linux the first datagram's icmp port unreachable is back before the
   second `sendto()`, which fails with `ECONNREFUSED`; no fault injection
   needed.  Bind the port again afterwards to let the peer "come back".
 - Bisecting by throughput / long RTT works well in a detached
   `git worktree` outside the shared tree.  Cross good / bad server and
   client builds to find which side regressed.

## Fault injection

`LWS_WITH_SYS_FAULT_INJECTION` (see `READMEs/README.fault-injection.md`)
forces rare paths, eg `--fault-injection "wsi/udp_tx_loss(30%)"` for
grace expiries, PTOs and lost frames.  At context level that loses every
wsi's UDP, async DNS's too, which can stop a test before it starts: put it
on the one connection instead where you can.  Watch a suspected spin by sampling
the process's utime (`/proc/PID/stat` field 14) at intervals, and get
its stack with `gdb -batch -p PID`.

Fault injection state is per object: each wsi inheriting a pattern gets
its own counter, so a pattern cannot fail "only the first socket" when
the code under test replaces the socket.

To spot a spin from inside a test, measure cpu time (`getrusage()`), not
`lws_service()` returns: the poll loop rounds the wait down to whole
milliseconds and returns many times polling with timeout 0 through the
last fraction of a millisecond before each timer is due.  With an event
library, `gdb -batch -p PID -ex 'break lws_handle_POLLOUT_event'
-ex continue -ex bt -ex 'p/x wsi->wsistate' -ex 'p *wsi->a.protocol'`
names the wsi a spinning `epoll_pwait()` is reporting.

## Forcing synchronous completion

To hit a path that is normally async (eg the first TLS client handshake
step completing in the call), temporarily patch the backend to sleep
and retry inside the call.  Looping the test rarely reproduces it.
Revert and check `git diff` afterwards.

To force a version-gated branch (eg the GnuTLS < 3.8.4 0-RTT refusal)
on a newer library, bump the version gate temporarily in a scratch
worktree.

## Starving one service thread

Burners pinned with the test (see build-and-ctest.md) slow every thread
alike, and stopping the whole process with SIGSTOP leaves each thread in
poll(), which on resume sees its fds before its timers.  Neither shows an SMP
failure that needs one service thread to lose the cpu while the others run.
Start the test, and once its threads exist (a few hundred ms in), for each
`/proc/<pid>/task/<tid>` other than the main one run `taskset -p -c 5 <tid>`
and `chrt -i -p 0 <tid>` (SCHED_IDLE), with two or three burners on cpu 5.
That brought back api-test-async-dns-smp's riscv64 failure about 1 run in 8.
Too many burners keep those threads off the cpu for many seconds, which only
shows the test's own deadline.  For a regression test, block a service
thread in one of its own callbacks instead (api-test-async-dns-smp
`--stall`).

## LD_PRELOAD shims

 - **Darwin poll semantics on Linux**: wrap `poll()` via
   `dlsym(RTLD_NEXT)`.  Before the real call, give each fd with no
   POLLIN / POLLOUT / POLLPRI in events `fd = ~fd`; afterwards restore it
   with `revents = 0`.  Any other fd with POLLHUP in revents and POLLIN in
   events gets POLLIN ORed in.  Reproduces mac-only spins (it found a cgi
   stderr pipe being read for 0 bytes every pass).
 - **Windows FIN semantics on Linux**: in a scratch copy of the tree, make
   the unix `LWS_POLLHUP` in `include/libwebsockets.h` plain `(POLLHUP)`, as
   on Windows.  Then wrap `poll()`: add POLLRDHUP to the events of every
   SOCK_STREAM fd, and afterwards turn a POLLRDHUP into POLLHUP (plus POLLIN
   if POLLIN was asked, as `windows-service.c` does), and add POLLHUP to any
   POLLERR.  This reproduced api-test-h2-client-queue's w11-only "no
   GOAWAY" failure exactly.  Making a FIN POLLHUP | POLLERR on an unchanged
   tree instead also reproduces it, but can't tell a FIN from a reset.
 - **NULL `%s` finder**: wrap `vsnprintf` / `vfprintf` / `vsprintf` /
   `__vsnprintf_chk` and their variadic wrappers, walk the format with
   `va_copy`, and log the format plus `backtrace_symbols_fd` whenever a
   `%s` argument is NULL.  Run the full ctest under it and symbolize the
   hits.  It only sees log levels the tests emit.  Rerun after large log
   or tag changes, or when an esp32 / QNX crash smells like printf.

## Tracing and coverage

 - `LWS_WITH_STATE_TRACE` / `LWS_WITH_STATE_CHECK` trace and check wsi
   state transitions; `scripts/state-row-coverage.sh` reports which table
   rows tests fire.  See `READMEs/README.wsi-state-machines.md`.
 - `LWS_WITH_SERVBUF_CHECK` aborts on two owners of one range of
   `pt->serv_buf`, or on a claim still held when a service pass starts.
 - `LWS_WITH_SUL_DEBUGGING` aborts when a wsi is closed with a sul still
   scheduled inside the user space it is freeing.  It is a range test, so
   it is only as good as the two things it is given: the sul's distance
   from the object and the object's length.  Both have been wrong --
   `lws_ptr_diff()` is an `int`, and `user_space_len` was not carried
   across the h2 and mqtt wsi-to-wsi user space transfers -- and each
   time it produced hundreds of reports that were not zombies.  Check
   the oracle's inputs before believing a report from it.
 - `LWS_WITH_STATE_CHECK`, `LWS_WITH_SERVBUF_CHECK` and
   `LWS_WITH_SUL_DEBUGGING` are in the Sai's `debug-oracles` config, with
   ASan; before that none of them were in any config.
 - `LWS_WITH_GCOV=1` + `make coverage` after ctest
   (`READMEs/README.coverage.md`).  Counters accumulate until the `.gcda`
   files are deleted.
 - `scripts/sans-io-check.sh` and `scripts/sans-io-link-check.sh` find
   leaks across the sansIO / IO boundary.  The link check scans every
   `.o`: delete stale objects after file moves.
 - api-test-sansio transcripts are the spec the sans-IO port is checked
   against.  Transcript times only move forwards: add new cases at the
   end with later times.  Record them from a fault-injection build.
 - No `perf`?  `valgrind --tool=callgrind` works for profiling, and
   gdb-attach sampling for where a parse spends its time.
 - A flake that needs load: run the test binary many times at once, eg
   `seq 1 400 | xargs -P 64 -I{} ...`, giving each copy its own `-p` from
   a range below `/proc/sys/net/ipv4/ip_local_port_range`, or some copies
   fail with EADDRINUSE on ports other sockets got from the OS.
 - Debug lines added for tracing that repeat one format are dropped by the
   log dupe and spew limiters even with `--log-spew-tail`; a temporary
   `fprintf(stderr, ...)` with a gettimeofday() stamp keeps every one.

## Hand-testing pieces

 - **lhp / DLO layout**: `lws-api-test-lhp-dlo file://$PWD/x.html --bmp
   out.bmp -d 1031` renders a local page and dumps the DLO tree.  The
   golden cases and vectors under the api-test are ctests.
 - **Stubs**: stubs bind under `/var/run`; test by hand with `unshare -rm`
   plus a tmpfs mounted on `/var/run`, secret and payload on stdin, JSON on
   the UDS.
 - **Plugin UI pages**: serve `assets/` with a local http server, open
   them in a browser, and drive the page's render functions from the JS
   console with synthetic data.
 - `lws-minimal-http-server` needs at least one argument or it prints help
   and exits; it takes `--port`, not `-p`.

## A crash on a builder you can't reach

 - Examples and api tests built with `LWS_WITH_CRASH_BACKTRACE` (on with the
   minimal examples) print their call stack to stderr when they crash, between
   `*** lws: fatal signal N, backtrace:` and `*** lws: end of backtrace`, so it
   is in the ctest output of the Sai task log.  macOS frames have function
   names; glibc ones may be `lib.so(+0xoffset)`, for `addr2line -f -e lib.so
   0xoffset` in a matching local build.  On windows a fault shows as `fatal
   exception 0xc0000005` with DbgHelp's names and lines, and it was written
   without a windows toolchain here, so its first real run was on w11.
 - The Sai fleet logs only hold the sai daemons' own lws lines, never a test's.
 - On a Mac, macOS also writes `~/Library/Logs/DiagnosticReports/<exe>-*.ips`
   in the home of the user that crashed; lldb as the `_sai` user fails ("cannot
   get permission to debug processes") unless it is in `_developer`.
 - A test's log at info is mostly swallowed by the log spew limiter: give it
   `--log-spew-tail 65536` as well as `-d`.

## A QUIC interop runner (qir) failure

 - The qir logs of a failed case hold the sim's pcaps and the client's
   `keys.log`, so the whole exchange decrypts:
   `tshark -r trace_node_left.pcap -o tls.keylog_file:client/keys.log -Y quic -V`.
   Follow one connection by its client port, then read its ACK frames
   (Largest, ranges, ACK Delay) and the server's PNs against them: loss
   and congestion bugs show there, not in lws' own logs.
 - To replay a pattern locally, put a UDP relay between client and server
   (`lws_create_adopt_udp`, as api-test-quic-lost-probes and
   api-test-peer-stack-quic do) that drops datagrams by size or order, and
   check the server's `quic_stats` line (needs
   `LWS_WITH_SYS_FAULT_INJECTION`), eg `persistent congestion`, `pto fresh`.
   Fixed FI patterns can't reproduce a geometry that depends on which
   datagram is a probe; the relay can.
