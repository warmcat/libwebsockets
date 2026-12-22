# lws api test quic ack work

What a QUIC peer's ACKs cost must be bounded by what they say, not by what
they say times what we have in flight (G-648).  Each ACK range used to cost a
walk of the whole in-flight list, and nothing limited the ACK frames in a
packet.

An h3 server and its client run in this process, built with
`LWS_WITH_SYS_FAULT_INJECTION`.  The client GETs 768KiB, with the faults
`wsi/quic_ack_ranges` (ACKs carry ~100 extra one-PN ranges, three copies a
packet, every other one lagging 16 PNs so frames stay in flight),
`wsi/quic_ack_late` (ACKs every 32 packets) and `wsi/quic_stats` (each
connection logs what the ACKs it got cost it).

The transfer must complete, the server must have ignored the copies, and no
ACK frame may have looked at more in-flight frames than one per range plus
two per frame in flight when it came, plus a few where the walks stop.

Nothing may go with frames in it while congestion control holds them: an ACK
we owe goes on its own then (G-649).

With `--path-challenges`, the client and server instead add 16 PATH_CHALLENGEs
to each packet with frames in it (`wsi/quic_path_challenge_flood`), and
neither may have more than 12 PATH_RESPONSEs waiting or in flight at once
(G-649).

With `--lost-finished`, the client's Handshake packet with its Finished in it
is damaged on the way the first three times (`wsi/quic_corrupt_finished`), so
the server holds the client's 1-RTT packets that came after it until the
client's PTO sends the Finished again.  The server must have held the last of
them to come, the largest, for at least 50ms, and reported that wait in the
ACK Delay of its ACK (RFC 9000 13.2.5), and the client must have taken all of
it, far past the 25ms max_ack_delay, since its handshake was not confirmed yet
(RFC 9002 5.3).  Taking the wait for
path RTT instead backs the client's PTO off by as much, so a request lost then
goes again too late.  The server sends nothing in 1-RTT until its handshake
completes (`wsi/quic_no_half_rtt`), so the largest client packet it holds,
whose hold its ACK Delay reports, is one the client takes an RTT sample from,
not an ACK.

Each end's 1-RTT ACKs also report 10ms more ACK Delay than they held them for
(`wsi/quic_ack_delay_over`), so the client's RTT sample less the server's ACK
Delay is below its min_rtt, as it is by jitter alone half the time when the
server reports its hold exactly.  The client must still have taken at least
half the hold off its RTT sample, flooring it at min_rtt, rather than taking
the whole sample for path RTT.  Its smoothed RTT must also have stayed below a
twelfth of the hold: the congestion controller used to run the RTT estimator
again on each sample, without the ACK Delay taken off, putting an eighth of
the hold in it anyway.

With `--first-sample`, the faults are those of `--lost-finished`, and the
server also acks nothing in the Initial and Handshake PN spaces
(`wsi/quic_no_hs_ack`), so the client's first RTT sample is the server's ACK
of the 1-RTT packets it held, as when the interop runner's handshakeloss case
lost all of those ACKs.  The same must hold of the client: RFC 9002 5.3 takes
the first sample whole, with no min_rtt yet to guard it, and that used to make
the hold path RTT.

With `--finished-streak`, the only fault besides `wsi/quic_stats` is
`wsi/quic_corrupt_finished`, the first nine times, and the transfer must
complete.  The client's handshake is done once it has sent its Finished, but
it is not confirmed until the server's HANDSHAKE_DONE says the Finished
arrived (RFC 9001 4.1.2).  Until then it must go on sending it again at the
capped interval a handshake's probes have: it used to double the interval
each time and give the connection up at the eighth PTO, and in the interop
runner's handshakeloss case a connection whose Finished was lost eight times
in a row never got its file.  The copies are 4x the client's PTO apart, which
is seconds on a slow builder, so this mode raises the context's `timeout_secs`
and the QUIC idle timeout to 120s.

```
$ ./lws-api-test-quic-ack-work -p 7681 --cert ../api-test-ws-close/localhost-100y.cert \
	--key ../api-test-ws-close/localhost-100y.key
$ ./lws-api-test-quic-ack-work -p 7681 --cert ../api-test-ws-close/localhost-100y.cert \
	--key ../api-test-ws-close/localhost-100y.key --path-challenges
$ ./lws-api-test-quic-ack-work -p 7681 --cert ../api-test-ws-close/localhost-100y.cert \
	--key ../api-test-ws-close/localhost-100y.key --lost-finished
$ ./lws-api-test-quic-ack-work -p 7681 --cert ../api-test-ws-close/localhost-100y.cert \
	--key ../api-test-ws-close/localhost-100y.key --first-sample
$ ./lws-api-test-quic-ack-work -p 7681 --cert ../api-test-ws-close/localhost-100y.cert \
	--key ../api-test-ws-close/localhost-100y.key --finished-streak
```
