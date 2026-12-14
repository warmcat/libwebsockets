# lws-api-test-auth-dns-zone-load

Zone text can come from the DHT, so loading it must not take time quadratic in
what it holds: each RR line finds its RRset in an index the load keeps.

The test loads a zone of 20000 owner names, each given two A RRs in two
passes over them, and every other one an AAAA in between, so one RRset's RRs
are far apart in the text.  It checks every RR went to the right RRset, and
the RRsets are in the order they first appeared.

It also loads the zone for a sixteenth of the owners: sixteen times the text
must take about sixteen times as long, not 256, and fails if it takes more
than 64 times.  The loads are timed by the cpu time the process used (wall
time on Windows), so other jobs on a busy host don't count.  The two sizes
are loaded back to back as a pair, three times, and the pair that grew least
is taken, so a move to a slower core (eg, the M1's efficiency cores) spoils
only the pair it lands in.

```
ctest -R api-test-auth-dns-zone-load --output-on-failure
```
