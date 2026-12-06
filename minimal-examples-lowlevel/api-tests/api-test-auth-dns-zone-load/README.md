# lws-api-test-auth-dns-zone-load

Zone text can come from the DHT, so loading it must not take time quadratic in
what it holds: each RR line finds its RRset in an index the load keeps.

The test loads a zone of 20000 owner names, each given two A RRs in two
passes over them, and every other one an AAAA in between, so one RRset's RRs
are far apart in the text.  It checks every RR went to the right RRset, and
the RRsets are in the order they first appeared.

It also loads the zone for a quarter of the owners: four times the text must
take about four times as long, and fails if it takes more than eight times.
The two sizes are loaded back to back as a pair, three times, and the pair
that grew least is taken, so a stall on a busy host, or a move to a slower
core (eg, the M1's efficiency cores), spoils only the pair it lands in.

```
ctest -R api-test-auth-dns-zone-load --output-on-failure
```
